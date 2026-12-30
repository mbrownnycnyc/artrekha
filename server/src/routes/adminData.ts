// Delete all data (admin; same contract as the ANTEX console):
//   GET  /api/admin/data                         status: keep-list, backups, pending/failed request
//   POST /api/admin/data/wipe|restore            { password, confirm: "ARTREKHA"[, from] }
//   POST /api/admin/data/cancel                  { password }
//   POST /api/admin/data/backups/:name/delete    { password }
// The request is stored and applied at the next start (server/src/index.ts), backup first and verified;
// then the console restarts into the setup wizard. Fleet containers and cells are NOT touched.
import express, { type Request } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity } from "../types.js";
import type { AccountStore } from "../engine/accounts.js";
import { requireRole } from "../engine/auth.js";
import { cancelWipe, deleteBackup, failedWipe, listBackups, pendingWipe, requestWipe, topLevelUnder } from "../engine/wipe.js";

// What "delete all data" keeps: the staged deploy tree (re-staged at every start), the Terraform state of
// the fleet the wizard deployed (without it a new setup collides with the running fleet), anything under
// the data dir that holds the signing keys or TLS material, the backups, and ARTREKHA_WIPE_KEEP entries.
export function artrekhaWipeKeep(config: AppConfig, env: NodeJS.ProcessEnv = process.env): string[] {
  const extra = String(env.ARTREKHA_WIPE_KEEP ?? "").split(",").map((x) => x.trim()).filter((x) => x && !/[\\/]/.test(x) && x !== "." && x !== "..");
  return [...new Set(["stage", "tfstate", ...topLevelUnder(config.dataDir, [config.keysDir, config.tls?.certPath, config.tls?.keyPath, env.ARTREKHA_STAGE_DIR]), ...extra])];
}

export function createAdminDataRouter(config: AppConfig, accounts: AccountStore, store: StateStore, restart?: () => void): express.Router {
  const router = express.Router();
  const admin = requireRole(config, "admin");
  const who = (req: Request) => (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser!;
  const fails = new Map<string, { n: number; until: number }>();
  const audit = (action: string, actor: string, outcome: "OK" | "BLOCKED", summary: string, details?: Record<string, unknown>) =>
    store.appendAudit({ category: "auth", action, actor, outcome, summary, details });
  // A signed-in admin AND their password again (5 tries per 5 minutes). Accounts mode only.
  const reauth = (req: Request): { ok: true; user: string } | { ok: false; status: number; error: string } => {
    if (config.auth.mode !== "accounts") return { ok: false, status: 409, error: "needs ARTREKHA_AUTH_MODE=accounts; use tools/Reset-ArtrekhaData on the host instead" };
    const user = who(req).username;
    const t = Date.now();
    let f = fails.get(user);
    if (!f || f.until < t) { f = { n: 0, until: t + 300_000 }; fails.set(user, f); }
    if (f.n >= 5) return { ok: false, status: 429, error: "too many attempts: wait a few minutes" };
    if (!accounts.checkPassword(user, String((req.body ?? {}).password ?? ""))) {
      f.n++;
      audit("reauth_failed", user, "BLOCKED", "Wrong password for a data action");
      return { ok: false, status: 403, error: "password incorrect" };
    }
    return { ok: true, user };
  };

  router.get("/admin/data", admin, (_req, res) => {
    res.json({ product: "ARTREKHA", keep: artrekhaWipeKeep(config), backups: listBackups(config.dataDir), pending: pendingWipe(config.dataDir), failed: failedWipe(config.dataDir), restarts: !!restart });
  });

  const request = (action: "wipe" | "restore") => (req: Request, res: express.Response) => {
    const r = reauth(req);
    if (!r.ok) return res.status(r.status).json({ error: r.error });
    const b = (req.body ?? {}) as { confirm?: unknown; from?: unknown };
    if (String(b.confirm ?? "").trim() !== "ARTREKHA") return res.status(400).json({ error: "type ARTREKHA to confirm" });
    if (pendingWipe(config.dataDir)) return res.status(409).json({ error: "a request is already pending: it is applied at the next start" });
    try {
      requestWipe(config.dataDir, { action, by: r.user, at: new Date().toISOString(), ...(action === "restore" ? { from: String(b.from ?? "") } : {}) });
    } catch (e) { return res.status(400).json({ error: (e as Error).message }); }
    audit(`data_${action}_requested`, r.user, "OK", action === "wipe" ? "Delete all data requested" : `Restore of ${String(b.from)} requested`);
    console.log(`[artrekha] ${action} of all data requested by ${r.user}${restart ? ": restarting to apply it" : ": applied at the next start"}`);
    res.status(202).json({ ok: true, action, restarting: !!restart });
    if (restart) setTimeout(restart, 400).unref?.();
  };
  router.post("/admin/data/wipe", admin, request("wipe"));
  router.post("/admin/data/restore", admin, request("restore"));

  router.post("/admin/data/cancel", admin, (req, res) => {
    const r = reauth(req);
    if (!r.ok) return res.status(r.status).json({ error: r.error });
    if (!cancelWipe(config.dataDir)) return res.status(404).json({ error: "no pending request" });
    audit("data_request_cancelled", r.user, "OK", "Pending data request cancelled");
    res.json({ ok: true });
  });

  router.post("/admin/data/backups/:name/delete", admin, (req, res) => {
    const r = reauth(req);
    if (!r.ok) return res.status(r.status).json({ error: r.error });
    try { deleteBackup(config.dataDir, req.params.name); } catch (e) { return res.status(400).json({ error: (e as Error).message }); }
    audit("data_backup_deleted", r.user, "OK", `Deleted backup ${req.params.name}`);
    res.json({ ok: true });
  });

  return router;
}
