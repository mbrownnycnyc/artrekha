import type express from "express";
import type { Request } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity, ServiceName } from "../types.js";
import { requireAnyRole, requireRole } from "../engine/auth.js";
import {
  addPath,
  addStrategy,
  diffEgressStates,
  emptyEgressState,
  hasUnsignedChanges,
  removeBinding,
  removePath,
  removeStrategy,
  renderEgressComposeOverlay,
  renderEgressNftRules,
  setBinding,
  signOffEgressState,
  updateStrategy,
} from "../engine/egressRouter.js";

function actorOf(req: Request): string {
  return (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser?.username || "operator";
}

function currentEgress(store: StateStore) {
  return store.getState().egressRouter ?? emptyEgressState();
}

export function registerEgressRoutes(
  router: express.Router,
  deps: { config: AppConfig; store: StateStore; onPolicyRebuild?: () => void }
): void {
  const { config, store } = deps;

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------

  router.get("/egress", requireRole(config, "viewer"), (_req, res) => {
    const state = currentEgress(store);
    res.json({
      ...state,
      nftRulesPreview: renderEgressNftRules(state),
      composePreview: renderEgressComposeOverlay(state),
    });
  });

  // ---------------------------------------------------------------------------
  // Paths CRUD
  // ---------------------------------------------------------------------------

  router.post("/egress/paths", requireRole(config, "operator"), (req, res) => {
    const result = addPath(currentEgress(store), req.body, actorOf(req));
    if (!result.ok) {
      res.status(400).json({ errors: result.errors, warnings: result.warnings });
      return;
    }
    store.updateState((draft) => { draft.egressRouter = result.state; }, "egress_path_add");
    store.appendAudit({
      category: "nftables",
      action: "egress_path_add",
      actor: actorOf(req),
      outcome: result.warnings.length > 0 ? "WARN" : "OK",
      summary: `Added egress path '${result.path.label}' (${result.path.type})`,
      details: { warnings: result.warnings },
    });
    res.json({ path: result.path, warnings: result.warnings });
  });

  router.delete("/egress/paths/:id", requireRole(config, "operator"), (req, res) => {
    const state = removePath(currentEgress(store), req.params.id, actorOf(req));
    store.updateState((draft) => { draft.egressRouter = state; }, "egress_path_remove");
    store.appendAudit({
      category: "nftables",
      action: "egress_path_remove",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Removed egress path ${req.params.id}`,
    });
    res.json({ ok: true });
  });

  // ---------------------------------------------------------------------------
  // Strategies CRUD
  // ---------------------------------------------------------------------------

  router.post("/egress/strategies", requireRole(config, "operator"), (req, res) => {
    const result = addStrategy(currentEgress(store), req.body, actorOf(req));
    if (!result.ok) {
      res.status(400).json({ errors: result.errors });
      return;
    }
    store.updateState((draft) => { draft.egressRouter = result.state; }, "egress_strategy_add");
    store.appendAudit({
      category: "nftables",
      action: "egress_strategy_add",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Added egress strategy '${result.strategy.name}' (${result.strategy.mode})`,
    });
    res.json({ strategy: result.strategy });
  });

  router.put("/egress/strategies/:id", requireRole(config, "operator"), (req, res) => {
    const result = updateStrategy(currentEgress(store), req.params.id, req.body, actorOf(req));
    if (!result.ok) {
      res.status(result.notFound ? 404 : 400).json({ errors: result.errors });
      return;
    }
    store.updateState((draft) => { draft.egressRouter = result.state; }, "egress_strategy_update");
    store.appendAudit({
      category: "nftables",
      action: "egress_strategy_update",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Updated egress strategy '${result.strategy.name}' (${result.strategy.mode}, ${result.strategy.paths.length} paths)`,
    });
    res.json({ strategy: result.strategy });
  });

  router.delete("/egress/strategies/:id", requireRole(config, "operator"), (req, res) => {
    const state = removeStrategy(currentEgress(store), req.params.id, actorOf(req));
    store.updateState((draft) => { draft.egressRouter = state; }, "egress_strategy_remove");
    store.appendAudit({
      category: "nftables",
      action: "egress_strategy_remove",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Removed egress strategy ${req.params.id}`,
    });
    res.json({ ok: true });
  });

  // ---------------------------------------------------------------------------
  // Bindings CRUD
  // ---------------------------------------------------------------------------

  router.post("/egress/bindings", requireRole(config, "operator"), (req, res) => {
    const result = setBinding(currentEgress(store), req.body, actorOf(req));
    if (!result.ok) {
      res.status(400).json({ errors: result.errors });
      return;
    }
    store.updateState((draft) => { draft.egressRouter = result.state; }, "egress_binding_set");
    const binding = (req.body as { service?: string; strategyId?: string });
    store.appendAudit({
      category: "nftables",
      action: "egress_binding_set",
      actor: actorOf(req),
      outcome: result.warnings.length > 0 ? "WARN" : "OK",
      summary: `Bound ${binding.service} -> strategy ${binding.strategyId}`,
      details: { warnings: result.warnings },
    });
    res.json({ ok: true, warnings: result.warnings });
  });

  router.delete("/egress/bindings/:service", requireRole(config, "operator"), (req, res) => {
    const state = removeBinding(currentEgress(store), req.params.service as ServiceName, actorOf(req));
    store.updateState((draft) => { draft.egressRouter = state; }, "egress_binding_remove");
    store.appendAudit({
      category: "nftables",
      action: "egress_binding_remove",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Removed egress binding for ${req.params.service}`,
    });
    res.json({ ok: true });
  });

  // ---------------------------------------------------------------------------
  // Preview, diff, and sign-off
  // ---------------------------------------------------------------------------

  router.get("/egress/preview", requireRole(config, "viewer"), (_req, res) => {
    const state = currentEgress(store);
    res.json({
      revision: state.revision,
      signedRevision: state.signedRevision,
      unsigned: hasUnsignedChanges(state),
      nftRules: renderEgressNftRules(state),
      composeOverlay: renderEgressComposeOverlay(state),
    });
  });

  router.get("/egress/diff", requireRole(config, "viewer"), (_req, res) => {
    const state = currentEgress(store);
    res.json(diffEgressStates(state, state));
  });

  router.post("/egress/signoff", requireRole(config, "approver"), (req, res) => {
    const state = currentEgress(store);
    if (!hasUnsignedChanges(state)) {
      res.status(400).json({ error: "No unsigned changes to sign off" });
      return;
    }

    const signed = signOffEgressState(state, actorOf(req));
    store.updateState((draft) => { draft.egressRouter = signed; }, "egress_signoff");
    store.appendAudit({
      category: "nftables",
      action: "egress_signoff",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Signed off egress policy revision ${signed.signedRevision} ` +
        `(${signed.signedSnapshot!.paths.length} paths, ${signed.signedSnapshot!.bindings.length} bindings)`,
      details: {
        signedRevision: signed.signedRevision,
        nftRulesLines: signed.signedSnapshot!.nftRules.split("\n").length,
      },
    });
    // Trigger a policy rebuild so the egress nftables rules are included.
    deps.onPolicyRebuild?.();

    res.json({
      ok: true,
      signedRevision: signed.signedRevision,
      signedAt: signed.signedSnapshot!.signedAt,
      signedBy: signed.signedSnapshot!.signedBy,
    });
  });
}
