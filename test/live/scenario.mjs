// Live scenario, not part of `npm test`: a scripted agent drives the MCP server over stdio
// against a real DerScanner and records every MCP message.
//
//   DERSCANNER_API_KEY=... DERSCANNER_URL=... node test/live/scenario.mjs <server-cmd...> -- <out-dir>
//
// Steps: list tools -> derscanner_scan (demo app copy) -> derscanner_findings -> apply the fix an
// agent would write -> derscanner_rescan -> derscanner_summary. Exit 0 only if the first scan
// finds the known flaws and the rescan reports them fixed with nothing remaining.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { cpSync, mkdirSync, writeFileSync, appendFileSync, readFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const sep = argv.indexOf("--");
const [command, ...args] = argv.slice(0, sep);
const outDir = argv[sep + 1];
mkdirSync(outDir, { recursive: true });
const jsonl = join(outDir, "transcript.jsonl");
const md = join(outDir, "transcript.md");
writeFileSync(jsonl, "");
const token = process.env.DERSCANNER_API_KEY ?? "";
const scrub = (s) => (token ? s.split(token).join("***") : s);
const log = (dir, msg) => appendFileSync(jsonl, scrub(JSON.stringify({ t: new Date().toISOString(), dir, msg })) + "\n");
const lines = [];
const say = (s) => { lines.push(s); console.log(s); };

const work = mkdtempSync(join(tmpdir(), "ds-scenario-"));
const app = join(work, "live-demo");
cpSync(join(here, "..", "..", "examples", "vulnerable-app"), app, { recursive: true });

const transport = new StdioClientTransport({
  command, args,
  env: { PATH: process.env.PATH, HOME: process.env.HOME, DERSCANNER_API_KEY: token, DERSCANNER_URL: process.env.DERSCANNER_URL ?? "", DERSCANNER_POLL_SECONDS: "10", DERSCANNER_ALLOWED_PATHS: work },
  stderr: "pipe",
});
const origSend = transport.send.bind(transport);
transport.send = (m) => { log("client->server", m); return origSend(m); };
const client = new Client({ name: "derscanner-scenario", version: "1" });
await client.connect(transport);
const origOnMessage = transport.onmessage;
transport.onmessage = (m) => { log("server->client", m); origOnMessage?.(m); };

async function call(name, a) {
  say(`\n### ${name}\n\`\`\`json\n${JSON.stringify(a, null, 2)}\n\`\`\``);
  const r = await client.callTool({ name, arguments: a }, undefined, { timeout: 30 * 60 * 1000, resetTimeoutOnProgress: true });
  const text = r.content[0].text;
  say(`Result${r.isError ? " (error)" : ""}:\n\`\`\`json\n${scrub(text)}\n\`\`\``);
  if (r.isError) throw new Error(`${name} failed: ${text}`);
  return JSON.parse(text);
}

let ok = false;
try {
  say(`# DerScanner MCP scenario\n\nStarted ${new Date().toISOString()} against ${process.env.DERSCANNER_URL}. User request: "scan this with DerScanner, fix what it finds, then rescan".`);
  const tools = (await client.listTools()).tools.map((t) => t.name);
  say(`\nTools offered: ${tools.join(", ")}`);
  const scan = await call("derscanner_scan", { path: app, project_name: "live-demo" });
  const f = await call("derscanner_findings", { scan_id: scan.scan_id, min_severity: "low" });
  const rules = f.findings.map((x) => x.rule_id).sort();
  say(`\nAgent: ${f.total} findings. Fixing app.py: parameterized SQL, argument list for ping with host validation, password from environment, PBKDF2 instead of MD5, debug from environment.`);
  writeFileSync(join(app, "app.py"), readFileSync(join(here, "fixed-app.py"), "utf8"));
  const re = await call("derscanner_rescan", { path: app, project_id: scan.project_id, previous_scan_id: scan.scan_id });
  const sum = await call("derscanner_summary", { scan_id: re.scan_id });
  const c = re.comparison;
  ok = f.total >= 3 && rules.includes("PYTHON_INJECTION_SQL") && c.fixed.total === f.total && c.new.total === 0 && c.remaining.total === 0 && sum.findings_total === 0;
  say(`\n## Result: ${ok ? "PASS" : "FAIL"}\nFirst scan ${f.total} findings (${rules.join(", ")}), score ${scan.score}. After the fix: fixed ${c.fixed.total}, new ${c.new.total}, remaining ${c.remaining.total}, score ${re.score}.`);
} catch (e) {
  say(`\n## Result: FAIL\n${scrub(String(e))}`);
} finally {
  await client.close();
  writeFileSync(md, lines.join("\n") + "\n");
}
process.exit(ok ? 0 : 1);
