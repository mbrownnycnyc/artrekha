import https from "node:https";
import { readTls } from "./tls.js";
import { assertBindAuthSafe, loadConfig } from "./config.js";
import { createApp } from "./app.js";
import type { AccountRole } from "./engine/accounts.js";
import { applyPendingWipe } from "./engine/wipe.js";
import { artrekhaWipeKeep } from "./routes/adminData.js";

const config = loadConfig();
assertBindAuthSafe(config);

// "Delete all data" / restore (console or tools/Reset-ArtrekhaData): applied here, before anything reads
// the data dir. Backup first (verified), keep-list from artrekhaWipeKeep.
applyPendingWipe(config.dataDir, {
  keep: artrekhaWipeKeep(config),
  maxBackups: Number(process.env.ARTREKHA_WIPE_BACKUPS || 3),
  log: (s) => console.log(`[artrekha] ${s}`)
});

const { app, ttlMonitor, signer, wizard, gatewayStatus, accounts, setupAccess } = createApp(config, {
  // Exit after a data request: Docker (restart: unless-stopped) starts the console again and the request
  // is applied first thing. Run by hand, start it again yourself.
  restart: () => {
    console.log("[artrekha] exiting to apply the data request; restart: unless-stopped brings the console back");
    process.exit(0);
  }
});

// Optional first accounts (same format as ANTEX): ARTREKHA_BOOTSTRAP_USERS="name:role:password,..."
if (config.auth.mode === "accounts") {
  for (const spec of (process.env.ARTREKHA_BOOTSTRAP_USERS || "").split(",").filter(Boolean)) {
    const [name, role, ...pw] = spec.split(":");
    try {
      accounts.create(name, pw.join(":"), role as AccountRole, "bootstrap");
      console.log(`[artrekha] bootstrap account ${name} (${role})`);
    } catch {
      /* exists or invalid: never print the password */
    }
  }
}

const scheme = config.tls ? "https" : "http";
const onListening = () => {
  console.log(
    `[artrekha] Control plane listening on ${scheme}://${config.bindAddr}:${config.port}`
  );
  console.log(
    `[artrekha] Deployment target=${config.deploymentTarget} | auth=${config.auth.mode} | Ed25519 key=${signer.getFingerprint()}`
  );
  console.log(`[artrekha] Policy output dir: ${config.policyOutputDir}`);
  // Bootstrap accounts may have closed first-run setup already.
  if (!wizard.isActive() && (config.auth.mode !== "accounts" || accounts.count > 0)) setupAccess.release();
  if (config.auth.mode === "accounts" && accounts.count === 0) {
    console.log(`[artrekha] No console accounts yet: open the console to create the first admin.`);
  }
  if (setupAccess.token) {
    // One ASCII line on stdout (read it with `docker logs`); also in <data>/setup-token (0600).
    console.log(`ARTREKHA setup token: ${setupAccess.token}`);
    console.log(`[artrekha] First-run setup is open. From this machine no token is needed; from anywhere else enter the token above (file: ${setupAccess.file}).`);
  }
};
const server = config.tls
  ? https.createServer({ ...readTls(config.tls), minVersion: "TLSv1.2" }, app).listen(config.port, config.bindAddr, onListening)
  : app.listen(config.port, config.bindAddr, onListening);

const shutdown = (sig: string) => {
  console.log(`[artrekha] Received ${sig}, shutting down cleanly...`);
  ttlMonitor.stop();
  gatewayStatus.stop();
  server.close(() => process.exit(0));
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
