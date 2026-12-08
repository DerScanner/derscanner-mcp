#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { DerScannerClient } from "./client.js";
import { Config, loadConfig } from "./config.js";
import { buildServer, VERSION } from "./index.js";
import { ScanService } from "./service.js";

async function main(): Promise<void> {
  if (process.argv.includes("--version")) { process.stdout.write(`${VERSION}\n`); return; }
  let cfg: Config;
  try {
    cfg = loadConfig();
  } catch (e) {
    process.stderr.write(`derscanner-mcp: ${(e as Error).message}\n`);
    process.exit(1);
  }
  const service = new ScanService(new DerScannerClient(cfg), cfg);
  const server = buildServer(cfg, service);
  await server.connect(new StdioServerTransport());
  process.stderr.write(`derscanner-mcp ${VERSION} ready (${new URL(cfg.baseUrl).host})\n`);
}

main().catch((e) => { process.stderr.write(`derscanner-mcp: ${(e as Error).message}\n`); process.exit(1); });
