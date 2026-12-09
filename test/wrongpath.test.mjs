// DEF-MCP-01: DERSCANNER_URL pointing at a host that answers but is not the DerScanner API
// (wrong path → web page or other JSON) must give a clear error from every tool, not zeros.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let html, json;

before(async () => {
  const listen = (h) => new Promise((res) => { const s = createServer(h); s.listen(0, "127.0.0.1", () => res(s)); });
  html = await listen((q, r) => { r.writeHead(200, { "content-type": "text/html" }); r.end("<!doctype html><html><body>App</body></html>"); });
  json = await listen((q, r) => { r.writeHead(200, { "content-type": "application/json" }); r.end('{"hello":"world"}'); });
});
after(() => { html.close(); json.close(); });

async function call(base, name, args) {
  const t = new StdioClientTransport({ command: process.execPath, args: [join(root, "dist", "cli.js")],
    env: { PATH: process.env.PATH, DERSCANNER_API_KEY: "k", DERSCANNER_URL: base, DERSCANNER_ALLOWED_PATHS: root }, stderr: "pipe" });
  const c = new Client({ name: "t", version: "1" });
  await c.connect(t);
  try { return await c.callTool({ name, arguments: args }); } finally { await c.close(); }
}

for (const kind of ["html", "json"]) {
  test(`wrong path answering ${kind}: every tool reports "not a DerScanner API"`, async () => {
    const base = `http://127.0.0.1:${(kind === "html" ? html : json).address().port}/wrong`;
    for (const [name, args] of [
      ["derscanner_summary", { scan_id: "s" }],
      ["derscanner_scan_status", { scan_id: "s" }],
      ["derscanner_findings", { scan_id: "s" }],
      ["derscanner_scan", { path: join(root, "examples", "vulnerable-app"), wait: false }],
    ]) {
      const r = await call(base, name, args);
      assert.equal(r.isError, true, `${name}: ${r.content[0].text.slice(0, 200)}`);
      assert.match(r.content[0].text, /not a DerScanner API/, name);
    }
  });
}
