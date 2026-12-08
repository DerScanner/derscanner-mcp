// Regression tests for the second (red-team) review of 2026-12-08: B1-B8.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { packFolder, isSecretName, hasSecretContent, buildZip } from "../dist/pack.js";
import { checkScanPath, defaultRoots, rootsFromUris } from "../dist/paths.js";
import { inspectArchive } from "../dist/archive.js";

const tmp = () => mkdtempSync(join(tmpdir(), "dsrt-"));
const names = (buf) => execFileSync("python3", ["-I", "-c",
  "import sys,zipfile,io;print('\\n'.join(sorted(zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())).namelist())))"],
  { input: buf }).toString().trim().split("\n").filter(Boolean);
const PEM = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\n";

// B1: fail closed
test("B1: no known workspace means nothing is uploaded", () => {
  const d = tmp();
  assert.throws(() => checkScanPath(d, []), /no workspace folder is known/);
  assert.deepEqual(defaultRoots(homedir(), []), []);
  assert.deepEqual(defaultRoots("/", []), []);
});

test("B1: one malformed root URI does not drop the valid ones", () => {
  const d = tmp();
  const roots = rootsFromUris(["file:///x%2Fy", `file://${d}`, "https://example.invalid/"]);
  assert.ok(roots.includes(d));
  assert.ok(checkScanPath(d, roots));
});

// B2: case tricks (macOS and Windows file systems ignore case)
test("B2: home and credential folders in another case are refused", { skip: process.platform !== "darwin" }, () => {
  const home = homedir();
  const upper = home.toUpperCase();
  assert.throws(() => checkScanPath(upper, [tmp()]), /root or home/);
  assert.throws(() => checkScanPath(join(home, ".SSH"), [join(home, ".SSH")]), /credentials|outside/);
  assert.deepEqual(defaultRoots(upper, []), []);
});

// B3: roots of "/" or home are dropped
test("B3: '/' and home as roots do not open the guard", () => {
  const d = tmp();
  assert.throws(() => checkScanPath(d, ["/"]), /no workspace folder is known/);
  assert.throws(() => checkScanPath(d, [homedir()]), /no workspace folder is known/);
  assert.deepEqual(defaultRoots("/", ["/", homedir()]), []);
});

// B4: archives are inspected
test("B4: a real zip with secret entries is refused", () => {
  assert.throws(() => inspectArchive(buildZip([["a.py", Buffer.from("x")], [".env", Buffer.from("A=1")]]), "x.zip", 1e7), /secret file \(\.env\)/);
  assert.throws(() => inspectArchive(buildZip([["a.py", Buffer.from("x")], [".aws/config", Buffer.from("[x]")]]), "x.zip", 1e7), /credentials folder/);
  assert.throws(() => inspectArchive(buildZip([["notes.txt", Buffer.from(PEM)]]), "x.zip", 1e7), /private key/);
  assert.deepEqual(inspectArchive(buildZip([["src/a.py", Buffer.from("print(1)")]]), "x.jar", 1e7), { entries: 1 });
});

test("B4: fake archives made of plain text are refused", () => {
  assert.throws(() => inspectArchive(Buffer.concat([Buffer.from([0x50, 0x4b, 3, 4]), Buffer.from(PEM)]), "poly.zip", 1e7), /Not a valid zip/);
  const fakeTar = Buffer.alloc(1024, 0x20); fakeTar.write(PEM, 0); fakeTar.write("ustar", 257);
  assert.throws(() => inspectArchive(fakeTar, "notes.tar", 1e7), /Not a valid tar/);
});

test("B4: a real tar.gz is inspected entry by entry", () => {
  const d = tmp();
  mkdirSync(join(d, "src"));
  writeFileSync(join(d, "src", "a.py"), "print(1)\n");
  execFileSync("tar", ["-czf", join(d, "ok.tar.gz"), "-C", d, "src"]);
  assert.equal(inspectArchive(execFileSync("cat", [join(d, "ok.tar.gz")]), "ok.tar.gz", 1e7).entries >= 1, true);
  writeFileSync(join(d, "src", "id_ed25519"), "x");
  execFileSync("tar", ["-czf", join(d, "bad.tgz"), "-C", d, "src"]);
  assert.throws(() => inspectArchive(execFileSync("cat", [join(d, "bad.tgz")]), "bad.tgz", 1e7), /secret file/);
});

// B5: secret names
test("B5: more credential file names are recognised", () => {
  for (const f of [".netrc.bak", "netrc", "pgpass.conf", ".pgpass.old", "vpn/client.ovpn", "wallet.dat", "keystore/UTC--2020-01-01T00-00-00.0Z--abc",
    "gh/hosts.yml", "admin.conf", "application_default_credentials.json", "accessKeys.csv", ".vault-token", ".terraformrc",
    "credentials.tfrc.json", ".cargo/credentials.toml", ".s3cfg", ".boto", ".my.cnf", ".yarnrc", "passwords.kdbx"]) {
    assert.ok(isSecretName(f), f);
  }
});

// B6: credential folders in git mode, any case outside git
test("B6: tracked files inside credential folders are not packed; folder case does not matter", () => {
  const d = tmp();
  writeFileSync(join(d, "app.py"), "x=1\n");
  for (const f of [".ssh/authorized_keys", ".kube/config", ".config/gh/hosts.yml"]) {
    mkdirSync(join(d, f, ".."), { recursive: true }); writeFileSync(join(d, f), "x");
  }
  execFileSync("git", ["init", "-q", d]);
  execFileSync("git", ["-C", d, "add", "-A"]);
  assert.deepEqual(names(packFolder(d, { maxBytes: 1e7 }).zip), ["app.py"]);
  const p = tmp();
  writeFileSync(join(p, "app.py"), "x=1\n");
  mkdirSync(join(p, ".Aws")); writeFileSync(join(p, ".Aws", "config"), "[default]");
  assert.deepEqual(names(packFolder(p, { maxBytes: 1e7 }).zip), ["app.py"]);
});

// B7: content check
test("B7: keys are found anywhere in a file, in UTF-16, and in other key formats", () => {
  assert.ok(hasSecretContent(Buffer.concat([Buffer.alloc(2 * 1024 * 1024, 0x61), Buffer.from(PEM)])), "after 2 MB");
  assert.ok(hasSecretContent(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(PEM, "utf16le")])), "UTF-16 with BOM");
  assert.ok(hasSecretContent(Buffer.from("x\n" + PEM, "utf16le")), "UTF-16 without BOM");
  assert.ok(hasSecretContent(Buffer.from("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n")), "PuTTY");
  assert.ok(hasSecretContent(Buffer.from("AGE-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQS3290GG\n")), "age");
  assert.ok(hasSecretContent(Buffer.from("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n")), "ssh.com");
  assert.ok(hasSecretContent(Buffer.from([0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2])), "JKS");
  assert.ok(hasSecretContent(Buffer.from([0x30, 0x82, 0x0a, 0x01, 0x02, 0x01, 0x03, 0x30, 0x82])), "PKCS#12");
  assert.ok(hasSecretContent(Buffer.from('{"typ\\u0065": "service_account", "private_key": "x"}')), "escaped SA");
  assert.ok(hasSecretContent(Buffer.from("<servers><server><password>hunter2</password></server></servers>"), "settings.xml"));
  assert.ok(!hasSecretContent(Buffer.from("<password>${env.PASS}</password>"), "settings.xml"));
  assert.ok(hasSecretContent(Buffer.from("signing.password=hunter2\n"), "gradle.properties"));
  assert.ok(hasSecretContent(Buffer.from("AWS_SECRET_KEY=abc\n"), "deploy.ini"));
  // A hard-coded key in source code is a finding the scan must see, so the file is still sent.
  assert.ok(!hasSecretContent(Buffer.from('aws_secret_access_key = "abc"\n'), "app.py"));
});
