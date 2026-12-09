// On-prem DerScanner often uses a self-signed or private-CA certificate: the error must say what to do.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:https";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DerScannerClient } from "../dist/client.js";
import { loadConfig } from "../dist/config.js";

function selfSigned() {
  const d = mkdtempSync(join(tmpdir(), "dstls-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(d, "k.pem"), "-out", join(d, "ca.pem"),
    "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], { stdio: "ignore" });
  return d;
}

test("self-signed certificate: error names NODE_EXTRA_CA_CERTS; with it the request works", async () => {
  const d = selfSigned();
  const srv = createServer({ key: readFileSync(join(d, "k.pem")), cert: readFileSync(join(d, "ca.pem")) },
    (q, r) => { r.writeHead(200, { "content-type": "application/json" }); r.end('{"uuid":"s1","status":"COMPLETE"}'); });
  await new Promise((res) => srv.listen(0, "127.0.0.1", res));
  const url = `https://localhost:${srv.address().port}`;
  try {
  const c = new DerScannerClient(loadConfig({ DERSCANNER_API_KEY: "k", DERSCANNER_URL: url }));
  await assert.rejects(c.scan("s1"), (e) => /NODE_EXTRA_CA_CERTS/.test(e.message) && !/REJECT_UNAUTHORIZED/.test(e.message));
  // A fresh process with the CA file trusts the server (NODE_EXTRA_CA_CERTS is read at start-up).
  const out = await new Promise((res) => {
    const p = spawn(process.execPath, ["--input-type=module", "-e",
      `import { DerScannerClient } from ${JSON.stringify(new URL("../dist/client.js", import.meta.url).href)};
       import { loadConfig } from ${JSON.stringify(new URL("../dist/config.js", import.meta.url).href)};
       const c = new DerScannerClient(loadConfig({ DERSCANNER_API_KEY: "k", DERSCANNER_URL: ${JSON.stringify(url)} }));
       console.log((await c.scan("s1")).status);`], { env: { PATH: process.env.PATH, NODE_EXTRA_CA_CERTS: join(d, "ca.pem") } });
    let o = ""; p.stdout.on("data", (x) => (o += x)); p.stderr.on("data", (x) => (o += x)); p.on("close", () => res(o));
  });
  assert.match(out, /COMPLETE/);
  } finally { srv.closeAllConnections(); srv.close(); }
});
