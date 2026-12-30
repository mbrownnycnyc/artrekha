import express, { type NextFunction, type Request, type Response } from "express";
import type { SetupWizard } from "../setup/wizard.js";
import { isLoopbackRequest, tokenFromRequest, type SetupAccess } from "../setup/access.js";
import { hostRootsFromEnv, toHostPath } from "../setup/hostPaths.js";
import { listModels } from "../setup/models.js";
import { existsSync } from "node:fs";
import path from "node:path";

export { isLoopbackRequest };

// Docker creates /.dockerenv; Podman and systemd-nspawn set $container.
const inContainer = (): boolean => existsSync("/.dockerenv") || !!process.env.container;

// First-run setup API. Anything beyond /status needs BOTH:
//   1. setup is still active (not COMPLETE/SKIPPED, unless ARTREKHA_SETUP_WIZARD=reopen), and
//   2. the request comes from this machine (loopback socket) OR carries the one-time setup token
//      (X-Setup-Token) that is printed on stdout and written to <data>/setup-token at first start.
// The token is what makes setup possible behind Docker NAT, where the client is never loopback.
export function createSetupRouter(wizard: SetupWizard, access?: SetupAccess, onSettle?: () => void): express.Router {
  const router = express.Router();

  router.get("/status", (req, res) => {
    // loopback tells the console whether to ask for the token.
    // tokenFile: the path of the setup token as this process sees it (a path, never the token);
    // hostTokenFile: the same file on the Docker host when ARTREKHA_HOST_DATA_ROOT maps the data dir;
    // container: whether the console runs in a container (where "this machine" is the container).
    const file = access?.token ? access.file : null;
    const host = file ? toHostPath(hostRootsFromEnv(path.dirname(file)), file) : null;
    res.json({
      ...wizard.publicStatus(),
      loopback: isLoopbackRequest(req),
      tokenFile: file,
      hostTokenFile: host && host !== file ? host : null,
      container: inContainer()
    });
  });

  const tokenOk = (candidate: string) => (access ? access.check(candidate) : wizard.checkToken(candidate));

  const guard = (req: Request, res: Response, next: NextFunction) => {
    if (!wizard.isActive()) {
      res.status(410).json({ error: "SETUP_CLOSED: setup is finished. Restart the console with ARTREKHA_SETUP_WIZARD=reopen to change it." });
      return;
    }
    if (!isLoopbackRequest(req) && !tokenOk(tokenFromRequest(req))) {
      res.status(401).json({ error: "SETUP_TOKEN_REQUIRED: enter the setup token from the console log (line 'ARTREKHA setup token: ...') or the setup-token file named by /api/setup/status (tokenFile)." });
      return;
    }
    next();
  };

  router.post("/verify-token", guard, (_req, res) => {
    res.json({ ok: true });
  });

  router.get("/state", guard, (_req, res) => {
    res.json(wizard.view());
  });

  router.put("/answers", guard, (req, res) => {
    const body = (req.body ?? {}) as { answers?: unknown; secrets?: unknown };
    const out = wizard.setAnswers(body.answers, body.secrets);
    if (!out.ok) {
      res.status(400).json({ error: "Please fix the highlighted answers.", errors: out.errors });
      return;
    }
    res.json(wizard.view());
  });

  // Ask the chosen upstream which models it serves (for the wizard's model pick list).
  router.post("/models", guard, async (req, res) => {
    const body = (req.body ?? {}) as { provider?: unknown; baseUrl?: unknown; apiKey?: unknown };
    const typed = typeof body.apiKey === "string" ? body.apiKey.trim() : "";
    const out = await listModels(String(body.provider ?? ""), String(body.baseUrl ?? ""), typed || wizard.savedModelKey());
    if (!out.ok) {
      res.status(out.status).json({ error: out.error });
      return;
    }
    res.json({ models: out.models });
  });

  router.get("/steps/:id/preview", guard, (req, res) => {
    const p = wizard.preview(String(req.params.id));
    if (!p) {
      res.status(404).json({ error: "unknown step" });
      return;
    }
    res.json(p);
  });

  router.post("/steps/:id/run", guard, (req, res) => {
    const confirmHash = String((req.body ?? {}).previewHash ?? "");
    const out = wizard.run(String(req.params.id), confirmHash);
    if (!out.ok) {
      res.status(out.status).json({ error: out.error });
      return;
    }
    res.status(202).json({ started: req.params.id });
  });

  router.post("/cancel", guard, (_req, res) => {
    const out = wizard.cancel();
    if (!out.ok) {
      res.status(out.status).json({ error: out.error });
      return;
    }
    res.status(202).json({ cancelling: out.step });
  });

  router.post("/complete", guard, (_req, res) => {
    const out = wizard.complete();
    if (!out.ok) {
      res.status(409).json({ error: out.error });
      return;
    }
    onSettle?.();
    res.json(wizard.publicStatus());
  });

  router.post("/skip", guard, (_req, res) => {
    wizard.skip();
    onSettle?.();
    res.json(wizard.publicStatus());
  });

  return router;
}
