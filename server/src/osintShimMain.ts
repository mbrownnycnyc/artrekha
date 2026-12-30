import express from "express";
import { loadConfig } from "./config.js";
import { handleMcpMessage, parseCellTokens, type ShimDeps } from "./engine/osintShim.js";

// OSINT / research MCP shim (Streamable HTTP, JSON responses) for ARTEX cells.
// Network position: research_net only. It can reach the control plane (as role
// "submitter") and the Argus broker. It cannot reach targets and cannot change scope.
const config = loadConfig();
const cellTokens = parseCellTokens(process.env.OSINT_SHIM_CELL_TOKENS || "");
if (cellTokens.size === 0) {
  console.error("[osint-shim] OSINT_SHIM_CELL_TOKENS is empty; refusing to start without per-cell auth");
  process.exit(1);
}
if (!config.osintShim.submitterToken) {
  console.error("[osint-shim] OSINT_SHIM_SUBMITTER_TOKEN is empty; refusing to start");
  process.exit(1);
}

const deps: ShimDeps = {
  controlPlaneUrl: config.osintShim.controlPlaneUrl,
  submitterToken: config.osintShim.submitterToken,
  brokerUrl: config.osintShim.brokerUrl,
  fetchImpl: fetch
};

const app = express();
app.use(express.json({ limit: "64kb" }));

app.get("/health", (_req, res) => {
  res.json({ ok: true, role: "osint-mcp-shim", cells: cellTokens.size });
});

app.post("/mcp", async (req, res) => {
  const auth = String(req.headers.authorization || "");
  const cellId = auth.toLowerCase().startsWith("bearer ") ? cellTokens.get(auth.slice(7).trim()) : undefined;
  if (!cellId) {
    res.status(401).json({ jsonrpc: "2.0", id: null, error: { code: -32001, message: "cell token required" } });
    return;
  }
  const reply = await handleMcpMessage(req.body, { cellId }, deps);
  if (reply === null) {
    res.status(202).end(); // notification
    return;
  }
  res.json(reply);
});

app.listen(config.osintShim.port, "0.0.0.0", () => {
  console.log(`[osint-shim] MCP on 0.0.0.0:${config.osintShim.port}/mcp for ${cellTokens.size} cell(s)`);
});
