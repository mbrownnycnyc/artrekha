// Fleet version control API (/api/vcs). All calls are audited under category "vcs".
import express, { type Request, type Response } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity } from "../types.js";
import { requireRole } from "../engine/auth.js";
import { VcsError, type FleetRepo } from "../engine/vcs.js";

export function createVcsRouter(config: AppConfig, repo: FleetRepo, store: StateStore): express.Router {
  const router = express.Router();
  const who = (req: Request) => (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser!;
  const audit = (req: Request, action: string, outcome: "OK" | "BLOCKED" | "ERROR", summary: string) =>
    store.appendAudit({ category: "vcs", action, actor: who(req).username, outcome, summary });
  const fail = (req: Request, res: Response, action: string, e: unknown) => {
    if (e instanceof VcsError) {
      audit(req, action, e.status >= 500 && e.available ? "ERROR" : "BLOCKED", e.message.slice(0, 300));
      res.status(e.status).json({ error: e.message, ...(e.available ? {} : { available: false }) });
    } else {
      audit(req, action, "ERROR", "internal error");
      res.status(500).json({ error: "internal error" });
    }
  };
  const param = (v: unknown) => String(Array.isArray(v) ? v.join("/") : v ?? "");
  const viewer = requireRole(config, "viewer");
  const operator = requireRole(config, "operator");
  const approver = requireRole(config, "approver");
  const admin = requireRole(config, "admin");

  router.get("/vcs/status", viewer, async (_req, res) => {
    try { res.json(await repo.status()); } catch (e) { res.status(500).json({ error: e instanceof Error ? e.message : "error" }); }
  });

  router.get("/vcs/log", viewer, async (req, res) => {
    try { res.json(await repo.log(Number(req.query.limit) || 100)); } catch (e) { res.status(500).json({ error: e instanceof Error ? e.message : "error" }); }
  });

  router.get("/vcs/commits/:sha", viewer, async (req, res) => {
    try { res.json(await repo.show(param(req.params.sha))); } catch (e) { fail(req, res, "show", e); }
  });

  router.get("/vcs/diff", viewer, async (_req, res) => {
    try { res.json(await repo.workingDiff()); } catch (e) { res.status(500).json({ error: e instanceof Error ? e.message : "error" }); }
  });

  router.get("/vcs/files/*", viewer, async (req, res) => {
    try { res.json(await repo.readFile(param((req.params as Record<string, unknown>)[0]))); } catch (e) { fail(req, res, "read_file", e); }
  });

  router.put("/vcs/files/*", operator, async (req, res) => {
    const p = param((req.params as Record<string, unknown>)[0]);
    try {
      const out = await repo.writeFile(p, (req.body ?? {}).content);
      audit(req, "stage_file", "OK", `Edited ${out.path} (${out.bytes} bytes, uncommitted)`);
      res.json(out);
    } catch (e) { fail(req, res, "stage_file", e); }
  });

  router.post("/vcs/commit", operator, async (req, res) => {
    try {
      const out = await repo.commit((req.body ?? {}).message, who(req).username);
      audit(req, "commit", "OK", `Committed ${out.short}`);
      res.status(201).json(out);
    } catch (e) { fail(req, res, "commit", e); }
  });

  router.post("/vcs/commits/:sha/approve", approver, async (req, res) => {
    try {
      const note = await repo.approve(param(req.params.sha), who(req).username, config.auth.mode);
      audit(req, "approve", "OK", `Approved ${note.sha.slice(0, 7)} (signed ${note.key_fingerprint})`);
      res.status(201).json(note);
    } catch (e) { fail(req, res, "approve", e); }
  });

  router.post("/vcs/commits/:sha/revert", operator, async (req, res) => {
    try {
      const out = await repo.revert(param(req.params.sha), who(req).username);
      audit(req, "revert", "OK", `Reverted ${out.reverted.slice(0, 7)} in ${out.short}`);
      res.status(201).json(out);
    } catch (e) { fail(req, res, "revert", e); }
  });

  // Called by the deploy flow (or an approver by hand) once a target runs an approved commit.
  router.post("/vcs/commits/:sha/applied", approver, async (req, res) => {
    try {
      const out = await repo.markApplied(param(req.params.sha), String((req.body ?? {}).target ?? ""), who(req).username);
      audit(req, "mark_applied", "OK", `${out.tag} -> ${out.sha.slice(0, 7)}`);
      res.status(201).json(out);
    } catch (e) { fail(req, res, "mark_applied", e); }
  });

  router.get("/vcs/remote", viewer, async (_req, res) => {
    try { res.json(await repo.getRemote()); } catch (e) { res.status(500).json({ error: e instanceof Error ? e.message : "error" }); }
  });

  router.put("/vcs/remote", admin, async (req, res) => {
    try {
      const out = await repo.setRemote(req.body ?? {});
      audit(req, "set_remote", "OK", `Remote set to ${"url" in out ? out.url || "(none)" : "-"} (token ${"hasToken" in out && out.hasToken ? "stored" : "not set"})`);
      res.json(out);
    } catch (e) { fail(req, res, "set_remote", e); }
  });

  router.post("/vcs/push", operator, async (req, res) => {
    try {
      const out = await repo.push(who(req).username);
      audit(req, "push", "OK", `Pushed main, notes and tags (${out.pushed} refs)`);
      res.json(out);
    } catch (e) { fail(req, res, "push", e); }
  });

  return router;
}
