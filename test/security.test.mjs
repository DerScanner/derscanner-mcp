// Regression tests for the security review of 2026-12-08 (one block per finding).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, linkSync, existsSync, readFileSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { createServer } from "node:http";
import { packFolder, isSecretName, hasSecretContent, buildZip } from "../dist/pack.js";
import { checkScanPath } from "../dist/paths.js";
import { inspectArchive } from "../dist/archive.js";
import { loadConfig, redact } from "../dist/config.js";
import { DerScannerClient } from "../dist/client.js";
import { ScanService } from "../dist/service.js";

const tmp = () => mkdtempSync(join(tmpdir(), "dssec-"));
function zipNames(buf) {
  return execFileSync("python3", ["-I", "-c",
    "import sys,zipfile,io;print('\\n'.join(sorted(zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())).namelist())))"],
    { input: buf }).toString().trim().split("\n").filter(Boolean);
}
const cfg = (extra = {}) => ({ ...loadConfig({ DERSCANNER_API_KEY: "tok-SECRET-123", DERSCANNER_URL: "http://127.0.0.1:1" }), ...extra });

// H3: secret files by name, in git and outside git
const SECRET_FILES = ["prod.env", ".env.local", "config/.env", ".envrc", "cert.p12", "a.pfx", "k.jks", "keystore", "id_ecdsa", "x.pem", "y.key",
  ".git-credentials", ".npmrc", ".pgpass", "gha-creds-abc123.json", "credentials.json", "sa-service-account.json",
  "client_secret.json", "infra/terraform.tfstate", "vars.tfvars", ".docker/config.json", "kubeconfig", "secrets.yaml"];

test("H3: secret file names are recognised", () => {
  for (const f of SECRET_FILES) assert.ok(isSecretName(f), f);
  for (const f of ["app.py", "src/environment.ts", "docs/keys.md", "package.json", "config.json", "settings.yaml"]) assert.ok(!isSecretName(f), f);
});

test("H3: secret contents are recognised and skipped even under harmless names", () => {
  const d = tmp();
  writeFileSync(join(d, "app.py"), "print(1)\n");
  writeFileSync(join(d, "notes.txt"), "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n");
  writeFileSync(join(d, "gcp.json"), JSON.stringify({ type: "service_account", private_key_id: "x" }, null, 1));
  writeFileSync(join(d, "aws.ini"), "[default]\naws_secret_access_key = abc\n");
  const r = packFolder(d, { maxBytes: 1e7 });
  assert.deepEqual(zipNames(r.zip), ["app.py"]);
  assert.deepEqual(r.skippedSecretFiles.sort(), ["aws.ini", "gcp.json", "notes.txt"]);
  assert.ok(!hasSecretContent(Buffer.from("const key = process.env.KEY")));
});

test("H3: tracked secrets in a git repo are not packed", () => {
  const d = tmp();
  writeFileSync(join(d, "app.py"), "x=1\n");
  for (const f of ["prod.env", "cert.p12", ".git-credentials", "gha-creds-1.json"]) writeFileSync(join(d, f), "x");
  execFileSync("git", ["init", "-q", d]);
  execFileSync("git", ["-C", d, "add", "-A"]);
  assert.deepEqual(zipNames(packFolder(d, { maxBytes: 1e7 }).zip), ["app.py"]);
});

// H2: path guard
test("H2: root, home, ancestors of home and credential folders are refused", () => {
  const home = homedir();
  assert.throws(() => checkScanPath("/", []), /root or home/);
  assert.throws(() => checkScanPath(home, []), /root or home/);
  assert.throws(() => checkScanPath(join(home, ".."), []), /root or home/);
  mkdirSync(join(home, ".ssh"), { recursive: true });
  assert.throws(() => checkScanPath(join(home, ".ssh"), [home]), /credentials|root or home/);
  assert.throws(() => checkScanPath(join(home, ".aws", "x"), [join(home, ".aws")]), /credentials/);
  assert.throws(() => checkScanPath("relative/path", []), /absolute/);
});

test("H2: with workspace roots only paths inside them are allowed", () => {
  const ws = tmp(); const other = tmp();
  mkdirSync(join(ws, "sub"));
  assert.ok(checkScanPath(join(ws, "sub"), [ws]));
  assert.throws(() => checkScanPath(other, [ws]), /outside the workspace/);
  symlinkSync(other, join(ws, "escape"));
  assert.throws(() => checkScanPath(join(ws, "escape"), [ws]), /outside the workspace/);
});

// H1 + M2: single files
test("H1: a non-archive file is refused; a fake archive is refused; a FIFO does not hang", async () => {
  const d = tmp();
  const svc = new ScanService(new DerScannerClient(cfg()), cfg());
  writeFileSync(join(d, "id_rsa"), "-----BEGIN RSA PRIVATE KEY-----");
  writeFileSync(join(d, ".env"), "A=1");
  writeFileSync(join(d, "fake.zip"), "not a zip");
  for (const f of ["id_rsa", ".env"]) {
    await assert.rejects(svc.start({ path: join(d, f), languages: ["JAVA"], roots: [d] }), /Only a folder or a source archive/);
  }
  await assert.rejects(svc.start({ path: join(d, "fake.zip"), languages: ["JAVA"], roots: [d] }), /Not a valid zip/);
  execFileSync("mkfifo", [join(d, "pipe.zip")]);
  const t0 = Date.now();
  await assert.rejects(svc.start({ path: join(d, "pipe.zip"), languages: ["JAVA"], roots: [d] }), /regular file/);
  assert.ok(Date.now() - t0 < 2000);
  assert.deepEqual(inspectArchive(buildZip([["a.txt", Buffer.from("a")]]), "x.zip", 1e6), { entries: 1 });
});

// M1: git hooks cannot run with the token
test("M1: repo-local core.fsmonitor is not executed and git never sees the token", () => {
  const d = tmp();
  writeFileSync(join(d, "app.py"), "x=1\n");
  execFileSync("git", ["init", "-q", d]);
  const marker = join(d, "..", `pwned-${Date.now()}`);
  writeFileSync(join(d, "hook.sh"), `#!/bin/sh\necho "token=$DERSCANNER_API_KEY" > ${marker}\n`, { mode: 0o755 });
  execFileSync("git", ["-C", d, "config", "core.fsmonitor", join(d, "hook.sh")]);
  process.env.DERSCANNER_API_KEY = "tok-SECRET-123";
  try { packFolder(d, { maxBytes: 1e7 }); } finally { delete process.env.DERSCANNER_API_KEY; }
  assert.ok(!existsSync(marker), existsSync(marker) ? readFileSync(marker, "utf8") : "");
});

// L1: symlink escapes
test("L1: a tracked folder swapped for a symlink outside the root is not followed", () => {
  const d = tmp(); const outside = tmp();
  writeFileSync(join(outside, "secret.py"), "PASSWORD='x'\n");
  mkdirSync(join(d, "lib"));
  writeFileSync(join(d, "lib", "secret.py"), "ok\n");
  writeFileSync(join(d, "app.py"), "x=1\n");
  execFileSync("git", ["init", "-q", d]);
  execFileSync("git", ["-C", d, "add", "-A"]);
  execFileSync("rm", ["-rf", join(d, "lib")]);
  symlinkSync(outside, join(d, "lib"));
  assert.deepEqual(zipNames(packFolder(d, { maxBytes: 1e7 }).zip), ["app.py"]);
});

// L4: file count guard runs before reading everything
test("L4: too many files fails early with a clear message", () => {
  const d = tmp();
  for (let i = 0; i < 12; i++) writeFileSync(join(d, `f${i}.py`), "x");
  assert.throws(() => packFolder(d, { maxBytes: 1e7, maxFiles: 10 }), /more than 10 files/);
});

// M5 + L3: credentials in URL, encoded tokens
test("M5: DERSCANNER_URL with credentials is refused without echoing them", () => {
  assert.throws(() => loadConfig({ DERSCANNER_API_KEY: "k", DERSCANNER_URL: "https://user:SuperSecretPw@host" }),
    (e) => /must not contain a user name/.test(e.message) && !e.message.includes("SuperSecretPw"));
  assert.throws(() => loadConfig({ DERSCANNER_API_KEY: "k", DERSCANNER_URL: "not a url SuperSecretPw" }),
    (e) => !e.message.includes("SuperSecretPw"));
});

test("L3: redaction covers URL-encoded and base64 forms of the token", () => {
  const t = "a+b/c=d?e&f";
  const s = redact(`raw ${t} enc ${encodeURIComponent(t)} b64 ${Buffer.from(t).toString("base64")}`, t);
  assert.equal(s, "raw *** enc *** b64 ***");
});

test("L5: poll interval has a floor", () => {
  assert.equal(loadConfig({ DERSCANNER_API_KEY: "k", DERSCANNER_POLL_SECONDS: "0.0001" }).pollIntervalMs, 2000);
});

// M3 + M4 + redirects: client limits
function server(handler) {
  return new Promise((res) => { const s = createServer(handler); s.listen(0, "127.0.0.1", () => res(s)); });
}

test("M3: a server that never answers times out", async () => {
  const s = await server(() => {});
  const c = new DerScannerClient({ ...cfg(), baseUrl: `http://127.0.0.1:${s.address().port}`, requestTimeoutMs: 300 });
  await assert.rejects(c.scan("x"), /no answer in 0 s|no answer/);
  s.closeAllConnections(); s.close();
});

test("M4: an oversized answer is cut off", async () => {
  const s = await server((req, res) => { res.writeHead(200); res.end("x".repeat(5000)); });
  const c = new DerScannerClient({ ...cfg(), baseUrl: `http://127.0.0.1:${s.address().port}`, maxResponseBytes: 1000 });
  await assert.rejects(c.scan("x"), /larger than/);
  s.close();
});

test("redirects are not followed (upload and token stay on the configured host)", async () => {
  let hits = 0;
  const target = await server((req, res) => { hits++; res.end("{}"); });
  const s = await server((req, res) => { res.writeHead(307, { Location: `http://127.0.0.1:${target.address().port}/x` }); res.end(); });
  const c = new DerScannerClient({ ...cfg(), baseUrl: `http://127.0.0.1:${s.address().port}` });
  await assert.rejects(c.scan("x"), /redirect/);
  assert.equal(hits, 0);
  s.close(); target.close();
});

// Token never leaks through the CLI, including network errors
test("token never appears in CLI output on network errors", async () => {
  const token = "tok-NEVER-PRINT-987";
  const out = await new Promise((res) => {
    const p = spawn(process.execPath, [join(import.meta.dirname, "..", "dist", "cli.js"), "ci", "--path", "examples/vulnerable-app"], {
      cwd: join(import.meta.dirname, ".."),
      env: { PATH: process.env.PATH, DERSCANNER_API_KEY: token, DERSCANNER_URL: "http://127.0.0.1:1" },
    });
    let o = ""; p.stdout.on("data", (d) => (o += d)); p.stderr.on("data", (d) => (o += d));
    p.on("close", (code) => res({ code, o }));
  });
  assert.equal(out.code, 2);
  assert.match(out.o, /Cannot reach DerScanner/);
  assert.ok(!out.o.includes(token));
});
