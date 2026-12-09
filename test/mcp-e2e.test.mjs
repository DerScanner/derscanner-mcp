// End-to-end over stdio: a real MCP client talks to dist/cli.js, which talks to a fake DerScanner API.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { startFake, TOKEN } from "./fake-derscanner.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const demo = join(root, "examples", "vulnerable-app");
let fake, client, stderr = "";

async function connect(env) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(root, "dist", "cli.js")],
    env: { PATH: process.env.PATH, ...env },
    stderr: "pipe",
  });
  transport.stderr?.on("data", (d) => { stderr += d.toString(); });
  const c = new Client({ name: "test", version: "1" });
  await c.connect(transport);
  return c;
}

const call = async (name, args) => {
  const r = await client.callTool({ name, arguments: args });
  return { isError: r.isError, data: r.isError ? r.content[0].text : JSON.parse(r.content[0].text) };
};

before(async () => {
  fake = await startFake();
  client = await connect({ DERSCANNER_URL: fake.url, DERSCANNER_API_KEY: TOKEN, DERSCANNER_POLL_SECONDS: "0.05", DERSCANNER_TEST_FAST_POLL: "1" });
});
after(async () => { await client?.close(); fake?.server.close(); });

test("lists the five tools", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(),
    ["derscanner_findings", "derscanner_rescan", "derscanner_scan", "derscanner_scan_status", "derscanner_summary"]);
});

let first;
test("scan -> findings -> summary -> rescan with comparison", async () => {
  const s = await call("derscanner_scan", { path: demo });
  assert.equal(s.isError, undefined, s.data);
  first = s.data;
  assert.equal(first.status, "COMPLETE");
  assert.deepEqual(first.languages, ["PYTHON"]);
  assert.equal(first.project_name, "vulnerable-app");
  assert.deepEqual(first.counts, { critical: 1, medium: 1, low: 1, info: 0 });
  const up = fake.state.uploads[0];
  assert.equal(up.fileName, "vulnerable-app.zip");
  assert.equal(up.langs, "PYTHON");
  assert.equal(up.name, "vulnerable-app");
  assert.ok(up.zipMagic);

  const f = await call("derscanner_findings", { scan_id: first.scan_id });
  assert.equal(f.data.total, 2); // the REJECTED one is hidden
  const top = f.data.findings[0];
  assert.deepEqual(
    { severity: top.severity, rule: top.rule, file: top.file, line: top.line, cwe: top.cwe, status: top.status },
    { severity: "critical", rule: "SQL injection", file: "app.py", line: 18, cwe: ["CWE-89"], status: "not_processed" });
  assert.equal(top.description, "User input reaches a SQL query.");
  assert.equal(top.recommendation, "Use parameterized queries.");

  const crit = await call("derscanner_findings", { scan_id: first.scan_id, min_severity: "critical" });
  assert.equal(crit.data.total, 1);
  const withFp = await call("derscanner_findings", { scan_id: first.scan_id, include_rejected: true, limit: 1 });
  assert.equal(withFp.data.total, 3);
  assert.equal(withFp.data.next_offset, 1);

  const sum = await call("derscanner_summary", { scan_id: first.scan_id });
  assert.equal(sum.data.findings_total, 2);
  assert.equal(sum.data.top_rules[0].rule, "SQL injection");

  const r = await call("derscanner_rescan", { path: demo, project_id: first.project_id, previous_scan_id: first.scan_id });
  assert.equal(r.isError, undefined, r.data);
  assert.equal(fake.state.uploads[1].uuid, first.project_id);
  assert.equal(fake.state.uploads[1].langs, "PYTHON");
  assert.equal(r.data.comparison.fixed.total, 2);
  assert.deepEqual(r.data.comparison.fixed.items[0], { issue_id: "i-sql", severity: "critical", rule: "SQL injection", file: "app.py", line: 18 });
  assert.equal(r.data.comparison.new.total, 1);
  assert.equal(r.data.comparison.remaining.total, 1);
});

test("existing project with the same name is reused", async () => {
  const s = await call("derscanner_scan", { path: demo, project_name: "existing-app", wait: false });
  assert.equal(s.data.project_id, "p-existing");
  assert.equal(fake.state.uploads.at(-1).uuid, "p-existing");
});

test("unlicensed language is refused with a clear message", async () => {
  const s = await call("derscanner_scan", { path: demo, languages: ["GO"] });
  assert.equal(s.isError, true);
  assert.match(s.data, /cannot scan GO/);
});

test("bad token: error is readable and the token never leaks", async () => {
  const bad = await connect({ DERSCANNER_URL: fake.url, DERSCANNER_API_KEY: "wrong-secret-xyz" });
  const r = await bad.callTool({ name: "derscanner_scan_status", arguments: { scan_id: "s-1" } });
  await bad.close();
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /rejected the API token \(401\)/);
  assert.ok(!r.content[0].text.includes("wrong-secret-xyz"));
  assert.ok(!stderr.includes("wrong-secret-xyz") && !stderr.includes(TOKEN));
});

test("config error (missing key, http URL) is returned by every tool, not only logged", async () => {
  for (const env of [{}, { DERSCANNER_API_KEY: "k", DERSCANNER_URL: "http://example.com" }]) {
    const c = await connect(env);
    const { tools } = await c.listTools();
    assert.equal(tools.length, 5);
    for (const name of ["derscanner_scan_status", "derscanner_summary"]) {
      const r = await c.callTool({ name, arguments: { scan_id: "s" } });
      assert.equal(r.isError, true);
      assert.match(r.content[0].text, /DERSCANNER_API_KEY is not set|must use https/);
    }
    await c.close();
  }
});
