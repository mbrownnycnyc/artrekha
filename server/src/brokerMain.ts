import express from "express";
import { loadConfig } from "./config.js";
import { buildResearchContract, executeArgusFetch } from "./engine/researchBroker.js";
import type { ResearchAuditEntry, ResearchFetchRequest } from "./types.js";

const config = loadConfig();
const contract = buildResearchContract(config.researchBroker);
const auditTrail: ResearchAuditEntry[] = [];

const app = express();
app.use(express.json({ limit: "256kb" }));

app.get("/health", (_req, res) => {
  res.json({ ok: true, role: "argus-research-broker", port: config.researchBroker.port });
});

app.get("/contract", (_req, res) => {
  res.json(contract);
});

app.get("/audit", (_req, res) => {
  res.json({ entries: auditTrail });
});

app.post("/fetch", async (req, res) => {
  const payload = req.body as ResearchFetchRequest;
  if (!payload || typeof payload.url !== "string" || !payload.url.trim()) {
    res.status(400).json({ error: "url is required" });
    return;
  }
  const entry = await executeArgusFetch(payload, contract);
  auditTrail.unshift(entry);
  if (auditTrail.length > 200) {
    auditTrail.length = 200;
  }
  res.status(entry.decision === "ALLOWED" ? 200 : 403).json({
    ok: entry.decision === "ALLOWED",
    entry
  });
});

const server = app.listen(config.researchBroker.port, "0.0.0.0", () => {
  console.log(
    `[argus-broker] Listening on 0.0.0.0:${config.researchBroker.port} (HTTPS/443 GET/HEAD only, no credentials)`
  );
});

const shutdown = () => {
  server.close(() => process.exit(0));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
