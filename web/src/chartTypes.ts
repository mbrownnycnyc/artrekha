// Shapes returned by the read-only chart endpoints (GET /api/fleet/decisions, /api/fleet/spend).
export interface DecisionRow {
  id: string;
  at: string;
  cellId: string;
  pendingId: number | null;
  tool: string;
  hosts: string[];
  decision: "allowed" | "denied" | "escalated";
  reason: string;
}

export interface SpendRow {
  bucket: string;
  cellId: string;
  model: string;
  usd: number;
  requests: number;
  tokens: number;
}

export interface SpendReport {
  configured: boolean;
  source: "litellm";
  hours: number;
  bucketMs: number;
  rows: SpendRow[];
  totalUsd: number;
  error?: string;
}
