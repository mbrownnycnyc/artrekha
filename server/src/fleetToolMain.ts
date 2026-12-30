// Entry point for `node server/dist/fleetToolMain.js <command>`; JSON input on stdin.
//   idle            keep the fleet-tool container running so the wizard can exec into it
//   register-cell   LiteLLM virtual key + Tyk key for one cell (shared stack only)
//   artex-bootstrap claim ARTEX and add the Artrekha MCP server (cell control plane only)
import { bootstrapArtex, registerCell, validateRegisterInput } from "./engine/fleetTool.js";

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

async function main(): Promise<void> {
  const cmd = process.argv[2] ?? "";
  if (cmd === "idle") {
    setInterval(() => undefined, 1 << 30);
    return;
  }
  const input = JSON.parse((await readStdin()) || "{}") as unknown;
  if (cmd === "register-cell") {
    const out = await registerCell(validateRegisterInput(input), {
      litellmUrl: (process.env.LITELLM_ADMIN_URL || "http://litellm:4000").replace(/\/$/, ""),
      litellmMasterKey: process.env.LITELLM_MASTER_KEY || "",
      tykUrl: (process.env.TYK_ADMIN_URL || "http://tyk-gateway:9696").replace(/\/$/, ""),
      tykSecret: process.env.TYK_GW_SECRET || ""
    });
    console.log(JSON.stringify(out));
    return;
  }
  if (cmd === "artex-bootstrap") {
    const r = (input ?? {}) as { setupToken?: string; mcpUrl?: string; mcpAuthorization?: string; hexstrike?: { mcpUrl?: string; authorization?: string } };
    const hexstrike = r.hexstrike?.mcpUrl
      ? { mcpUrl: String(r.hexstrike.mcpUrl), authorization: String(r.hexstrike.authorization ?? "") }
      : undefined;
    const out = await bootstrapArtex(
      { setupToken: String(r.setupToken ?? ""), mcpUrl: String(r.mcpUrl ?? ""), mcpAuthorization: String(r.mcpAuthorization ?? ""), hexstrike },
      { artexUrl: (process.env.ARTEX_ENFORCER_URL || "").replace(/\/$/, ""), adminPassword: process.env.ARTEX_ENFORCER_PASSWORD || "" }
    );
    console.log(JSON.stringify(out));
    if (!out.ok) process.exitCode = 1;
    return;
  }
  throw new Error(`unknown command '${cmd}' (idle | register-cell | artex-bootstrap)`);
}

main().catch((err: unknown) => {
  console.error(`[fleet-tool] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
