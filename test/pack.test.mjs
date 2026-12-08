import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { packFolder, crc32 } from "../dist/pack.js";

function fixture() {
  const d = mkdtempSync(join(tmpdir(), "dsmcp-"));
  mkdirSync(join(d, "src"));
  mkdirSync(join(d, "node_modules", "x"), { recursive: true });
  writeFileSync(join(d, "src", "app.py"), "import os\nos.system(input())\n".repeat(50));
  writeFileSync(join(d, "node_modules", "x", "i.js"), "x");
  writeFileSync(join(d, ".env"), "SECRET=1");
  writeFileSync(join(d, "README.md"), "hi");
  return d;
}

function zipNames(buf) {
  const out = execFileSync("python3", ["-I", "-c",
    "import sys,zipfile,io;z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read()));assert z.testzip() is None;print('\\n'.join(sorted(z.namelist())))"],
    { input: buf });
  return out.toString().trim().split("\n");
}

test("crc32 matches known value", () => {
  assert.equal(crc32(Buffer.from("123456789")), 0xcbf43926);
});

test("plain folder: skips dependency dirs and secret files, zip is valid", () => {
  const d = fixture();
  const r = packFolder(d, { maxBytes: 10_000_000 });
  assert.deepEqual(zipNames(r.zip), ["README.md", "src/app.py"]);
  assert.deepEqual(r.skippedSecretFiles, [".env"]);
  assert.equal(r.fileCount, 2);
});

test("git folder: respects .gitignore", () => {
  const d = fixture();
  writeFileSync(join(d, ".gitignore"), "node_modules/\nREADME.md\n");
  execFileSync("git", ["init", "-q", d]);
  const r = packFolder(d, { maxBytes: 10_000_000 });
  assert.deepEqual(zipNames(r.zip), [".gitignore", "src/app.py"]);
});

test("size limit is enforced", () => {
  const d = fixture();
  assert.throws(() => packFolder(d, { maxBytes: 100 }), /more than/);
});

test("empty folder is an error", () => {
  const d = mkdtempSync(join(tmpdir(), "dsmcp-"));
  assert.throws(() => packFolder(d, { maxBytes: 100 }), /No source files/);
});
