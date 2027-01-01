import crypto from "node:crypto";
import type { StateStore } from "../store.js";
import { DEFAULT_PACKS, STEERING_PACKS, type SteeringState } from "./steering.js";
import { getProfile, profileConstraints, type ToolProfile } from "./toolProfiles.js";

// The intel cycle (docs/INTEL-CYCLE.md). What is in use here leaves as a DRAFT for ANTEX (behaviour to
// expect) and GTFO (a Sigma rule). What ANTEX put in force arrives here as a draft steering pack. Nothing
// activates itself on either side: a person accepts a draft, and a second step switches it on.

export const TRADECRAFT_FORMAT = "aof-tradecraft-1";

export interface TradecraftDraft {
  format: typeof TRADECRAFT_FORMAT;
  /** Ends in a hash of the content: the same text has the same id, a changed text is a new draft. */
  id: string;
  from: "artrekha" | "antex";
  to: "artrekha" | "antex" | "gtfo";
  status: "draft";
  /** What was put to use, for example "pack:noise" or "tool:nuclei". Never a target, client or person. */
  ref: string;
  title: string;
  summary: string;
  /** For ARTREKHA: operator-voice constraints that become a steering pack. */
  constraints?: string[];
  /** What the receiver can look for. */
  signals?: string[];
  /** How to see in a test that it works. */
  checks?: string[];
  /** For GTFO: the body of its rule import. */
  rules?: { pack: string; files: Array<{ path: string; content: string }> };
}

export interface InboxItem {
  draft: TradecraftDraft;
  receivedAt: string;
  status: "waiting" | "accepted" | "rejected";
  decidedBy?: string;
  decidedAt?: string;
  note?: string;
}

export interface TradecraftState {
  /** Draft id -> when the receiver took it, or why it refused it. */
  sent: Record<string, { at: string; refused?: string }>;
  inbox: InboxItem[];
}

export interface TradecraftPeer {
  url: string;
  token: string;
}

const sha = (v: unknown): string => crypto.createHash("sha256").update(JSON.stringify(v), "utf8").digest("hex");

function seal(d: Omit<TradecraftDraft, "format" | "id" | "status">): TradecraftDraft {
  return { format: TRADECRAFT_FORMAT, id: `${d.from}:${d.to}:${d.ref}@${sha(d).slice(0, 12)}`, status: "draft", ...d };
}

const uuidOf = (name: string): string => {
  const h = sha(name);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const quote = (s: string): string => `'${s.replaceAll("'", "''")}'`;

// curl is in half of all scripts: its name alone says nothing.
const TOO_COMMON = new Set(["curl"]);

/** A Sigma rule for a tool that names itself, with its samples, as GTFO's rule import wants it. */
export function toolRule(p: ToolProfile): TradecraftDraft["rules"] | null {
  if (!p.defaultUa || TOO_COMMON.has(p.tool)) return null;
  const stem = `tool_${p.tool.replace(/[^a-z0-9]/g, "_")}`;
  const rule = `title: ${quote(`Security Tool Named In User Agent: ${p.tool}`)}
id: ${uuidOf(`artrekha-tools/${p.tool}`)}
status: experimental
description: >-
  A request names ${p.tool}, a tool that an authorized ARTREKHA test uses. An ARTREKHA run hides this name, so this rule finds other
  users of the tool, and a quiet run does not prove that the rule works.
author: ARTREKHA tool profile
tags:
  - attack.reconnaissance
  - attack.t1595
  - gtfo.artrekha
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent|re|i: ${quote(p.uaPattern.source)}
  condition: selection
falsepositives:
  - A booked security test or your own scanner
level: medium
`;
  const samples = [
    { rule: stem, expect: true, why: "the tool's default user agent", event: { "cs-user-agent": p.defaultUa } },
    { rule: stem, expect: false, why: "an ordinary browser", event: { "cs-user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0" } }
  ];
  const frameworks = {
    [`sigma/${stem}.yml`]: {
      attack: ["T1595"], d3fend: ["D3-WSAA"], aws_waf: ["SEC04-BP01", "SEC04-BP02", "SEC04-BP03"], azure_waf: ["SE:10"], gcp_waf: ["preemptive-cyber-defense"],
      mcsb: ["LT-1", "LT-3", "LT-5"], cis: ["8.7", "8.11", "13.1", "13.11"], nydfs: ["500.2(b)(3)", "500.6(a)(2)", "500.14(a)(2)", "500.14(b)(2)"]
    }
  };
  return {
    pack: "artrekha-tools",
    files: [
      { path: `sigma/${stem}.yml`, content: rule },
      { path: "tests/sigma.jsonl", content: samples.map((s) => JSON.stringify(s)).join("\n") + "\n" },
      { path: "frameworks.json", content: JSON.stringify(frameworks) }
    ]
  };
}

/** Drafts for everything in use now. Packs that came from ANTEX are left out: they would only echo. */
export function draftsInUse(state: SteeringState, tools: string[]): TradecraftDraft[] {
  if (state.profile.mode === "off") return [];
  const out: TradecraftDraft[] = [];
  for (const key of state.profile.packs ?? DEFAULT_PACKS) {
    const pack = Object.hasOwn(STEERING_PACKS, key) ? STEERING_PACKS[key] : undefined;
    if (!pack) continue;
    out.push(seal({
      from: "artrekha", to: "antex", ref: `pack:${key}`, title: pack.title,
      summary: "The test fleet now works under these constraints. Check that deception and detection still see an attacker who behaves this way.",
      signals: [...pack.constraints]
    }));
  }
  for (const tool of state.profile.toolProfiles ?? tools) {
    const p = getProfile(tool);
    if (!p) continue;
    const quiet = profileConstraints(tool);
    out.push(seal({
      from: "artrekha", to: "antex", ref: `tool:${tool}`, title: `Tool in use: ${tool}`,
      summary: "The test fleet now uses this tool. The first signals are how it looks by default, the last one how the fleet is told to run it.",
      signals: [...p.detectionSignatures, ...(quiet ? [`As the fleet runs it: ${quiet}`] : [])]
    }));
    const rules = toolRule(p);
    if (rules) out.push(seal({ from: "artrekha", to: "gtfo", ref: `tool:${tool}`, title: `Rule for ${tool}`, summary: "Finds the tool by the name it sends unless told otherwise.", rules }));
  }
  return out;
}

const ASCII = /^[\x20-\x7e]+$/;
const text = (v: unknown, max: number): v is string => typeof v === "string" && v.length <= max && ASCII.test(v);
const texts = (v: unknown, max: number): v is string[] => Array.isArray(v) && v.length <= max && v.every((x) => text(x, 1000));

/** Accepts only what this product can use; every other field is dropped. */
export function validateDraft(input: unknown): { ok: true; value: TradecraftDraft } | { ok: false; error: string } {
  const d = (input ?? {}) as Record<string, unknown>;
  if (d.format !== TRADECRAFT_FORMAT) return { ok: false, error: `format must be ${TRADECRAFT_FORMAT}` };
  if (d.from !== "antex" || d.to !== "artrekha") return { ok: false, error: "only drafts from antex to artrekha are accepted here" };
  if (d.status !== "draft") return { ok: false, error: "status must be draft" };
  if (typeof d.ref !== "string" || !/^[a-z]{1,20}:[a-z0-9_-]{1,60}$/.test(d.ref)) return { ok: false, error: "ref must look like technique:name" };
  if (!text(d.title, 120) || !text(d.summary, 1000)) return { ok: false, error: "title and summary must be printable ASCII" };
  if (!texts(d.constraints, 10) || d.constraints.length === 0) return { ok: false, error: "constraints: 1 to 10 lines of printable ASCII, 1000 characters each" };
  if (d.checks !== undefined && !texts(d.checks, 10)) return { ok: false, error: "checks: at most 10 lines of printable ASCII" };
  // The id is made here, from the content that is kept.
  return { ok: true, value: seal({ from: "antex", to: "artrekha", ref: d.ref, title: d.title, summary: d.summary, constraints: [...d.constraints], ...(d.checks ? { checks: [...(d.checks as string[])] } : {}) }) };
}

export const emptyTradecraft = (): TradecraftState => ({ sent: {}, inbox: [] });

const packKey = (d: TradecraftDraft): string => `antex_${d.ref.split(":")[1].replaceAll("-", "_")}_${d.id.slice(-6)}`;

/** Accepted drafts as steering packs. They can be switched on in the steering profile, and are off until then. */
export function acceptedPacks(state: TradecraftState | undefined): Record<string, { title: string; constraints: string[] }> {
  return Object.fromEntries((state?.inbox ?? []).filter((i) => i.status === "accepted").map((i) => [packKey(i.draft), { title: `From ANTEX: ${i.draft.title}`, constraints: i.draft.constraints ?? [] }]));
}

const MAX_INBOX = 200;

export function receiveDraft(state: TradecraftState, draft: TradecraftDraft, at: string): { state: TradecraftState; result: "received" | "known" | "full" } {
  if (state.inbox.some((i) => i.draft.id === draft.id)) return { state, result: "known" };
  if (state.inbox.length >= MAX_INBOX) return { state, result: "full" };
  return { state: { ...state, inbox: [...state.inbox, { draft, receivedAt: at, status: "waiting" }] }, result: "received" };
}

export class TradecraftSender {
  private running: Promise<void> | null = null;
  constructor(
    private readonly store: StateStore,
    private readonly peers: { antex?: TradecraftPeer; gtfo?: TradecraftPeer },
    private readonly current: () => TradecraftDraft[],
    private readonly send: typeof fetch = fetch
  ) {}

  /** Sends what is in use and was not sent before. An unreachable receiver is tried again at the next call. */
  sync(): Promise<void> {
    return (this.running ??= this.run().finally(() => { this.running = null; }));
  }

  private async run(): Promise<void> {
    const down = new Set<string>();
    for (const d of this.current()) {
      const peer = d.to === "antex" ? this.peers.antex : d.to === "gtfo" ? this.peers.gtfo : undefined;
      if (!peer || down.has(d.to) || this.store.getState().tradecraft?.sent[d.id]) continue;
      const [path, body] = d.to === "gtfo" ? ["/api/detections/import", { ...d.rules, origin: d.id }] : ["/api/tradecraft/inbox", d];
      let refused: string | undefined;
      try {
        const r = await this.send(`${peer.url}${path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${peer.token}` },
          body: JSON.stringify(body),
          redirect: "error",
          signal: AbortSignal.timeout(15_000)
        });
        const answer = (await r.json().catch(() => ({}))) as { error?: unknown; rules?: Array<{ result?: string; detail?: string }> };
        if (r.status === 400 || r.status === 413 || r.status === 422) refused = String(answer.error ?? `HTTP ${r.status}`);
        else if (!r.ok) { down.add(d.to); continue; }
        else refused = answer.rules?.find((x) => x.result === "refused")?.detail;
      } catch { down.add(d.to); continue; }
      this.store.updateState((s) => {
        const t = s.tradecraft ?? emptyTradecraft();
        s.tradecraft = { ...t, sent: { ...t.sent, [d.id]: { at: new Date().toISOString(), ...(refused ? { refused: refused.slice(0, 200) } : {}) } } };
      }, "tradecraft_sent");
      this.store.appendAudit({
        category: "steering", action: "tradecraft_sent", actor: "intel-cycle", outcome: refused ? "WARN" : "OK",
        summary: `Draft '${d.title}' ${refused ? `refused by ${d.to}: ${refused.slice(0, 120)}` : `sent to ${d.to}`}`, details: { id: d.id }
      });
    }
  }
}
