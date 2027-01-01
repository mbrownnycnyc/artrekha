import type express from "express";
import type { Request } from "express";
import type { AppConfig } from "../config.js";
import type { StateStore } from "../store.js";
import type { AuthIdentity } from "../types.js";
import { requireAnyRole, requireRole } from "../engine/auth.js";
import { emptySteeringState, type ArtexSteerTarget } from "../engine/steering.js";
import { draftsInUse, emptyTradecraft, receiveDraft, TradecraftSender, validateDraft } from "../engine/tradecraft.js";

// The intel cycle: drafts out to ANTEX and GTFO, drafts in from ANTEX (docs/INTEL-CYCLE.md).
export function registerTradecraftRoutes(router: express.Router, deps: { config: AppConfig; store: StateStore; target: ArtexSteerTarget | null; send?: typeof fetch }): TradecraftSender {
  const { config, store, target } = deps;
  const peers = config.tradecraftPeers ?? {};
  const inUse = () => draftsInUse(store.getState().steering ?? emptySteeringState(), target?.tools?.() ?? []);
  const sender = new TradecraftSender(store, peers, inUse, deps.send);

  router.get("/tradecraft", requireRole(config, "viewer"), (_req, res) => {
    const t = store.getState().tradecraft ?? emptyTradecraft();
    res.json({
      peers: { antex: Boolean(peers.antex), gtfo: Boolean(peers.gtfo) },
      outbox: inUse().map((d) => ({ ...d, sent: t.sent[d.id] ?? null })),
      inbox: t.inbox
    });
  });

  router.post("/tradecraft/inbox", requireAnyRole(config, ["submitter", "operator", "approver"]), (req, res) => {
    const parsed = validateDraft(req.body);
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const got = receiveDraft(store.getState().tradecraft ?? emptyTradecraft(), parsed.value, new Date().toISOString());
    if (got.result === "full") {
      res.status(503).json({ error: "the inbox is full: review the waiting drafts" });
      return;
    }
    if (got.result === "received") {
      store.updateState((draft) => { draft.tradecraft = got.state; }, "tradecraft_inbox");
      store.appendAudit({ category: "steering", action: "tradecraft_received", actor: "antex", outcome: "OK", summary: `Draft from ANTEX waits for review: ${parsed.value.title}`, details: { id: parsed.value.id } });
    }
    res.json({ id: parsed.value.id, result: got.result });
  });

  router.post("/tradecraft/inbox/review", requireRole(config, "approver"), (req, res) => {
    const b = (req.body ?? {}) as { id?: unknown; decision?: unknown; note?: unknown };
    const note = String(b.note ?? "").trim();
    if (b.decision !== "accepted" && b.decision !== "rejected") {
      res.status(400).json({ error: "decision must be accepted or rejected" });
      return;
    }
    if (note.length < 5 || note.length > 500) {
      res.status(400).json({ error: "note: 5 to 500 characters" });
      return;
    }
    const t = store.getState().tradecraft ?? emptyTradecraft();
    const item = t.inbox.find((i) => i.draft.id === b.id);
    if (!item) {
      res.status(404).json({ error: "no such draft" });
      return;
    }
    if (item.status !== "waiting") {
      res.status(409).json({ error: `this draft was already ${item.status}` });
      return;
    }
    const actor = (req as Request & { artrekhaUser?: AuthIdentity }).artrekhaUser?.username || "operator";
    const next = { ...item, status: b.decision, decidedBy: actor, decidedAt: new Date().toISOString(), note } as typeof item;
    store.updateState((draft) => { draft.tradecraft = { ...t, inbox: t.inbox.map((i) => (i === item ? next : i)) }; }, "tradecraft_review");
    store.appendAudit({ category: "steering", action: `tradecraft_${b.decision}`, actor, outcome: "OK", summary: `Draft from ANTEX ${b.decision}: ${item.draft.title}`, details: { id: item.draft.id, note } });
    res.json(next);
  });

  return sender;
}
