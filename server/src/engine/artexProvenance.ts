// The ARTEX fork the fleet builds and runs, pinned to reviewed commits.
//
// A cell builds ARTEX from a local checkout, never a pulled image: backdoored ARTEX images and
// forks have circulated (Reddit r/pwnhub, badbyte.io), and forks diverge fast in exactly the part
// that matters for an engagement's accuracy and safety. So the fork is fixed to BaaRai/ARTEX -- the
// community continuation the steering layer is written against -- and the operation-risk plan
// records which commit a cell is built from. The Discover check (engine/opsec.ts: artex-provenance)
// compares that commit against the list below and refuses to treat an unreviewed one as trusted.
//
// Add a row only after reading the diff for that release and confirming the steering assumptions
// still hold (ARTEX's own API shapes, guard/goal rules, and the honeypot-detection checks in
// traffic/ that ../ANTEX is hardened against). See docs/steering/ARTEX-STEERING-PLAN.md (N9).

export interface ArtexRelease {
  repo: string;
  version: string;
  commit: string; // full 40-hex commit of the reviewed release tag
  reviewedAt: string; // ISO date the diff was reviewed
  note: string;
}

export const REVIEWED_ARTEX: readonly ArtexRelease[] = [
  {
    repo: "BaaRai/ARTEX",
    version: "v0.7.3.1",
    commit: "018d715387ca9825f1acefe0114e4891cfa477c4",
    reviewedAt: "2027-01-02",
    note: "Adds the passive honeypot-detection checks in traffic/ (guessed/hidden path, llm-honeypot); ../ANTEX is hardened against them and tested against a port of these checks.",
  },
];

// The fork and commit a plan records when the operator has not named another reviewed build.
export const DEFAULT_ARTEX: ArtexRelease = REVIEWED_ARTEX[0];

// A commit string as a plan or build might carry it: trim, lowercase, drop any "repo@" or "ref:"
// prefix, keep the hex. Returns "" when nothing hex-looking remains.
export function normalizeCommit(raw: string): string {
  const m = /[0-9a-f]{7,40}/i.exec(String(raw).trim().toLowerCase());
  return m ? m[0] : "";
}

// The reviewed release a commit names, matched by prefix so a short SHA (>= 7 hex) resolves; null
// when it matches none.
export function reviewedByCommit(commit: string): ArtexRelease | null {
  const c = normalizeCommit(commit);
  if (c.length < 7) return null;
  return REVIEWED_ARTEX.find((r) => r.commit.startsWith(c) || c.startsWith(r.commit)) ?? null;
}
