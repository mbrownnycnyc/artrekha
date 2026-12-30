import crypto from "node:crypto";
import type express from "express";
import type { Request } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity, EnrichmentRequest, ScanPlan } from "../types.js";
import { requireRole } from "../engine/auth.js";
import {
  buildScanPlan,
  findEnrichmentTargets,
  getModuleCatalogue,
  isTargetInScope,
  planToModuleList,
} from "../engine/scanPlanner.js";
import {
  startPassiveSpiderFootScan,
} from "../engine/spiderfoot.js";

function actorOf(req: Request): string {
  return (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser?.username || "operator";
}

export function registerReconRoutes(
  router: express.Router,
  deps: { config: AppConfig; store: StateStore }
): void {
  const { config, store } = deps;

  // ---------------------------------------------------------------------------
  // Module catalogue
  // ---------------------------------------------------------------------------

  router.get("/recon/modules", requireRole(config, "viewer"), (_req, res) => {
    res.json({ modules: getModuleCatalogue() });
  });

  // ---------------------------------------------------------------------------
  // Scan plans
  // ---------------------------------------------------------------------------

  router.get("/recon/plans", requireRole(config, "viewer"), (_req, res) => {
    res.json({ plans: store.getState().scanPlans ?? [] });
  });

  router.post("/recon/plan", requireRole(config, "operator"), (req, res) => {
    const body = req.body as { target?: string; apiKeys?: string[] };
    const target = (body.target ?? "").trim();
    const availableApiKeys = new Set(body.apiKeys ?? []);

    const result = buildScanPlan({
      target,
      scope: store.getState().scope,
      availableApiKeys,
      actor: actorOf(req),
    });

    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }

    store.updateState((draft) => {
      if (!draft.scanPlans) draft.scanPlans = [];
      draft.scanPlans.push(result.plan);
    }, "scan_plan_create");

    store.appendAudit({
      category: "spiderfoot",
      action: "scan_plan_create",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Scan plan for '${target}': ${result.plan.modules.length} modules, est. ${result.plan.estimatedMinutes} min`,
    });

    res.json({ plan: result.plan });
  });

  router.post("/recon/plan/:id/approve", requireRole(config, "approver"), (req, res) => {
    const planId = req.params.id;
    const plans = store.getState().scanPlans ?? [];
    const plan = plans.find((p) => p.id === planId);
    if (!plan) {
      res.status(404).json({ error: `Scan plan '${planId}' not found` });
      return;
    }
    if (plan.status !== "draft") {
      res.status(400).json({ error: `Scan plan is already ${plan.status}` });
      return;
    }

    store.updateState((draft) => {
      const draftPlan = (draft.scanPlans ?? []).find((p) => p.id === planId);
      if (draftPlan) {
        draftPlan.status = "approved";
        draftPlan.approvedBy = actorOf(req);
        draftPlan.approvedAt = new Date().toISOString();
      }
    }, "scan_plan_approve");

    store.appendAudit({
      category: "spiderfoot",
      action: "scan_plan_approve",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Approved scan plan '${planId}' for target '${plan.target}'`,
    });

    res.json({ ok: true });
  });

  router.post("/recon/plan/:id/run", requireRole(config, "operator"), async (req, res) => {
    const planId = req.params.id;
    const plans = store.getState().scanPlans ?? [];
    const plan = plans.find((p) => p.id === planId);
    if (!plan) {
      res.status(404).json({ error: `Scan plan '${planId}' not found` });
      return;
    }
    if (plan.status !== "approved") {
      res.status(400).json({ error: `Scan plan must be approved before running (current: ${plan.status})` });
      return;
    }

    const sfConfig = store.getState().spiderfootConfig;
    if (sfConfig.mode === "demo") {
      res.status(400).json({ error: "Cannot run scans in demo mode" });
      return;
    }

    try {
      const scanResult = await startPassiveSpiderFootScan({
        url: sfConfig.url,
        user: config.spiderfoot.user,
        pass: config.spiderfoot.pass,
        target: plan.target,
        scanName: `artrekha-${plan.id}`,
        scope: store.getState().scope,
      });

      store.updateState((draft) => {
        const draftPlan = (draft.scanPlans ?? []).find((p) => p.id === planId);
        if (draftPlan) {
          draftPlan.status = "running";
          draftPlan.scanId = scanResult.scanId;
        }
      }, "scan_plan_run");

      store.appendAudit({
        category: "spiderfoot",
        action: "scan_plan_run",
        actor: actorOf(req),
        outcome: "OK",
        summary: `Started scan '${scanResult.scanId}' for plan '${planId}'`,
      });

      res.json({ scanId: scanResult.scanId });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // ---------------------------------------------------------------------------
  // Post-attack enrichment
  // ---------------------------------------------------------------------------

  router.get("/recon/enrichment", requireRole(config, "viewer"), (_req, res) => {
    res.json({ requests: store.getState().enrichmentRequests ?? [] });
  });

  router.post("/recon/enrich", requireRole(config, "operator"), (req, res) => {
    const body = req.body as { hosts?: string[]; source?: string };
    const hosts = body.hosts ?? [];
    const source = body.source === "artex-report" ? "artex-report" as const : "operator" as const;

    const scope = store.getState().scope;
    const assets = store.getState().assets;
    const newTargets = findEnrichmentTargets(hosts, assets, scope);

    if (newTargets.length === 0) {
      res.json({ newTargets: [], message: "No new in-scope targets to enrich" });
      return;
    }

    const enrichReq: EnrichmentRequest = {
      id: crypto.randomUUID().slice(0, 8),
      source,
      newTargets,
      scopeChecked: true,
      status: "pending",
      createdAt: new Date().toISOString(),
    };

    store.updateState((draft) => {
      if (!draft.enrichmentRequests) draft.enrichmentRequests = [];
      draft.enrichmentRequests.push(enrichReq);
    }, "enrichment_request");

    store.appendAudit({
      category: "spiderfoot",
      action: "enrichment_request",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Enrichment request: ${newTargets.length} new target(s) from ${source}`,
    });

    res.json({ request: enrichReq, newTargets });
  });

  router.post("/recon/enrichment/:id/approve", requireRole(config, "approver"), (req, res) => {
    const reqId = req.params.id;
    const requests = store.getState().enrichmentRequests ?? [];
    const enrichReq = requests.find((r) => r.id === reqId);
    if (!enrichReq) {
      res.status(404).json({ error: `Enrichment request '${reqId}' not found` });
      return;
    }

    store.updateState((draft) => {
      const draftReq = (draft.enrichmentRequests ?? []).find((r) => r.id === reqId);
      if (draftReq) {
        draftReq.status = "approved";
        draftReq.approvedBy = actorOf(req);
      }
    }, "enrichment_approve");

    store.appendAudit({
      category: "spiderfoot",
      action: "enrichment_approve",
      actor: actorOf(req),
      outcome: "OK",
      summary: `Approved enrichment request '${reqId}'`,
    });

    res.json({ ok: true });
  });
}
