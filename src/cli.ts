#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { parseCiArgs, runCi } from "./ci.js";
import { DerScannerClient } from "./client.js";
import { Config, loadConfig, redact } from "./config.js";
import { buildServer, VERSION } from "./index.js";
import { ScanService } from "./service.js";

const USAGE = `derscanner-mcp ${VERSION}
Usage:
  derscanner-mcp                 Run the MCP server on stdio (for Claude Code, Cursor, Codex, Copilot...)
  derscanner-mcp ci [options]    Scan once for CI and exit
     --path <dir|archive>        What to scan (default .)
     --sarif <file>              Write SARIF 2.1.0 results to this file
     --fail-on <level>           critical | medium | low | info | none (default critical)
     --project-name <name>       DerScanner project name (default: folder name)
     --languages <A,B>           DerScanner language ids (default: detected)
     --repo-root <dir>           Root for SARIF paths (default .)
Environment: DERSCANNER_API_KEY (required), DERSCANNER_URL (default https://cloud.derscanner.com)
Exit codes (ci): 0 passed, 1 findings at --fail-on or above, 2 scan or configuration error`;

async function main(): Promise<number | undefined> {
  const argv = process.argv.slice(2);
  if (argv.includes("--version")) { process.stdout.write(`${VERSION}\n`); return 0; }
  if (argv.includes("--help") || argv.includes("-h")) { process.stdout.write(`${USAGE}\n`); return 0; }
  const ci = argv[0] === "ci";
  let cfg: Config;
  let configError: string | undefined;
  try {
    cfg = loadConfig();
  } catch (e) {
    configError = (e as Error).message;
    process.stderr.write(`derscanner-mcp: ${configError}\n`);
    if (ci) return 2;
    // Keep serving MCP so every tool can return the configuration error to the agent.
    cfg = loadConfig({ DERSCANNER_API_KEY: "unset", DERSCANNER_URL: "http://localhost" });
  }
  const service = new ScanService(new DerScannerClient(cfg), cfg);
  if (ci) {
    try {
      return await runCi(service, parseCiArgs(argv.slice(1)), (s) => process.stdout.write(`${redact(s, cfg.token)}\n`));
    } catch (e) {
      process.stderr.write(`derscanner-mcp: ${redact((e as Error).message, cfg.token)}\n`);
      return 2;
    }
  }
  const server = buildServer(cfg, service, configError);
  await server.connect(new StdioServerTransport());
  process.stderr.write(`derscanner-mcp ${VERSION} ready (${new URL(cfg.baseUrl).host})\n`);
  return undefined;
}

main().then((code) => { if (code !== undefined) process.exit(code); })
  .catch((e) => { process.stderr.write(`derscanner-mcp: ${(e as Error).message}\n`); process.exit(1); });
