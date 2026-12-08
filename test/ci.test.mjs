import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { startFake, TOKEN } from "./fake-derscanner.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let fake;
before(async () => { fake = await startFake(); });
after(() => fake.server.close());

// spawnSync would block the fake server in this process, so run the CLI asynchronously.
import { spawn } from "node:child_process";
function run(args, env = {}) {
  return new Promise((res) => {
    const p = spawn(process.execPath, [join(root, "dist", "cli.js"), ...args], {
      cwd: root, env: { PATH: process.env.PATH, DERSCANNER_URL: fake.url, DERSCANNER_API_KEY: TOKEN, DERSCANNER_POLL_SECONDS: "0.05", DERSCANNER_TEST_FAST_POLL: "1", ...env },
    });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => res({ code, out, err }));
  });
}

test("ci: writes SARIF and fails on critical", async () => {
  const sarif = join(mkdtempSync(join(tmpdir(), "dsci-")), "r.sarif");
  const r = await run(["ci", "--path", "examples/vulnerable-app", "--sarif", sarif]);
  assert.equal(r.code, 1, r.out + r.err);
  assert.match(r.out, /1 finding\(s\) at critical or above/);
  const s = JSON.parse(readFileSync(sarif, "utf8"));
  assert.equal(s.version, "2.1.0");
  const run0 = s.runs[0];
  assert.equal(run0.results.length, 2);
  const sql = run0.results.find((x) => x.ruleId === "101");
  assert.equal(sql.level, "error");
  assert.equal(sql.locations[0].physicalLocation.artifactLocation.uri, "examples/vulnerable-app/app.py");
  assert.equal(sql.locations[0].physicalLocation.region.startLine, 18);
  assert.ok(sql.partialFingerprints["derscanner/v1"]);
  const rule = run0.tool.driver.rules.find((x) => x.id === "101");
  assert.equal(rule.properties["security-severity"], "9.5");
  assert.deepEqual(rule.properties.tags, ["security", "external/cwe/cwe-89"]);
  assert.ok(!JSON.stringify(s).includes(TOKEN));
});

test("ci: --fail-on none passes", async () => {
  const r = await run(["ci", "--path", "examples/vulnerable-app", "--fail-on", "none"]);
  assert.equal(r.code, 0, r.out + r.err);
});

test("ci: bad key exits 2 without leaking it", async () => {
  const r = await run(["ci", "--path", "examples/vulnerable-app"], { DERSCANNER_API_KEY: "leak-me-123" });
  assert.equal(r.code, 2);
  assert.match(r.err, /401/);
  assert.ok(!(r.out + r.err).includes("leak-me-123"));
});

test("ci: bad --fail-on exits 2", async () => {
  const r = await run(["ci", "--fail-on", "severe"]);
  assert.equal(r.code, 2);
});
