// Packs a source folder into a zip archive in memory, without third-party dependencies.
// Inside a git work tree only tracked and untracked-but-not-ignored files are taken
// (`git ls-files -co --exclude-standard`), so .gitignore is respected. Outside git a
// fixed list of dependency/build folders is skipped. In both modes secret files are never
// packed: by name, and by content for small text files.
import { execFileSync } from "node:child_process";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, readdirSync, realpathSync, statSync } from "node:fs";
import { CREDENTIAL_DIRS } from "./paths.js";
import { join, relative, sep, isAbsolute } from "node:path";
import { deflateRawSync } from "node:zlib";

export const DEFAULT_EXCLUDED_DIRS = new Set([
  ".git", ".hg", ".svn", "node_modules", "bower_components", ".venv", "venv", "__pycache__",
  ".mypy_cache", ".pytest_cache", ".tox", ".gradle", ".idea", ".vscode", "target", "build",
  "dist", "out", ".next", ".nuxt", "coverage", "vendor/bundle", ".terraform", "Pods",
  // credential folders that must never be walked into
  ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".config", ".password-store",
]);

// Never send these, even if tracked.
const SECRET_NAME = new RegExp(
  "(^|/)(" + [
    "\\.env", "\\.env\\..*", ".*\\.env", "\\.envrc", ".*\\.env\\.[^/]*",
    ".*\\.pem", ".*\\.key", ".*\\.p12", ".*\\.pfx", ".*\\.jks", ".*\\.jceks", ".*\\.keystore", "keystore", ".*\\.p8", ".*\\.ppk",
    ".*\\.kdbx?", ".*\\.ovpn", "wallet\\.dat", "utc--.*", ".*\\.asc", ".*\\.gpg", "secring\\..*",
    "id_rsa.*", "id_dsa.*", "id_ecdsa.*", "id_ed25519.*",
    "\\.?netrc(\\..*)?", "_netrc", "\\.?pgpass(\\..*)?", "pgpass\\.conf", "\\.git-credentials", "\\.my\\.cnf", "\\.s3cfg", "\\.boto",
    "\\.npmrc", "\\.yarnrc(\\.yml)?", "\\.pypirc", "\\.vault-token", "\\.terraformrc", "credentials\\.tfrc\\.json",
    "credentials", "credentials\\.(json|toml|csv|xml|ya?ml)", "accesskeys\\.csv", "client_secrets?\\.json",
    ".*service[-_]?account.*\\.json", "gha-creds-.*\\.json", "application_default_credentials\\.json",
    "kubeconfig", ".*\\.kubeconfig", "admin\\.conf", "\\.dockercfg", "\\.docker/config\\.json", "gh/hosts\\.yml",
    ".*\\.tfstate", ".*\\.tfstate\\.backup", ".*\\.tfvars",
    "secrets?\\.ya?ml", "\\.htpasswd",
  ].join("|") + ")$",
  "i",
);

const SECRET_CONTENT = [
  /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/,
  /---- BEGIN SSH2 (?:ENCRYPTED )?PRIVATE KEY ----/,
  /PuTTY-User-Key-File-\d/,
  /AGE-SECRET-KEY-1[0-9A-Za-z]{10,}/,
  /"type"\s*:\s*"service_account"/,
  /"service_account"[\s\S]{0,4000}private_key|private_key[\s\S]{0,4000}"service_account"/,
  /\\u0074ype|"private_key_id"\s*:/,
];

// AWS secret keys are blocked in configuration files. In source code a hard-coded key is a finding
// the scan must report, so source files are not skipped for it.
const AWS_SECRET = /aws_?secret_?(?:access_?)?key(?:_?id)?["']?\s*[=:]|"SecretAccessKey"\s*:/i;
const SOURCE_EXT = /\.(py|js|mjs|cjs|ts|tsx|jsx|java|kt|kts|scala|groovy|go|rb|php|cs|vb|c|cc|cpp|h|hpp|m|mm|swift|rs|dart|pl|pm|lua|ex|exs|clj|r|jl|sql|pas|cbl|cob|abap|cls|sol|vy|bsl)$/i;

// Files whose secrets are recognised by content only when they have these names.
const NAMED_CONTENT: Array<[RegExp, RegExp]> = [
  [/(^|\/)settings(-security)?\.xml$/i, /<password>(?!\s*\$\{)[^<\s][^<]*<\/password>/i],
  [/(^|\/)gradle\.properties$/i, /^\s*[\w.]*(password|secret|token|apikey|api_key)[\w.]*\s*[=:]\s*\S/im],
];

const JKS_MAGIC = [0xfe, 0xed, 0xfe, 0xed];
const JCEKS_MAGIC = [0xce, 0xce, 0xce, 0xce];

function startsWith(b: Buffer, sig: number[]): boolean {
  return b.length >= sig.length && sig.every((x, i) => b[i] === x);
}

/** PKCS#12: DER SEQUENCE then INTEGER version 3. */
function looksLikePkcs12(b: Buffer): boolean {
  if (b.length < 8 || b[0] !== 0x30) return false;
  const lenBytes = b[1] & 0x80 ? b[1] & 0x7f : 0;
  const i = 2 + lenBytes;
  return lenBytes >= 1 && lenBytes <= 4 && b[i] === 0x02 && b[i + 1] === 0x01 && b[i + 2] === 0x03;
}

function asText(data: Buffer): string {
  if (data.length >= 2 && ((data[0] === 0xff && data[1] === 0xfe) || (data[0] === 0xfe && data[1] === 0xff))) {
    const le = data[0] === 0xff;
    const body = data.subarray(2);
    const b = le ? body : Buffer.from(body).swap16();
    return b.toString("utf16le");
  }
  // UTF-16 without a BOM: many zero bytes at odd or even positions.
  const sample = data.subarray(0, 4096);
  let zeros = 0;
  for (let i = 1; i < sample.length; i += 2) if (sample[i] === 0) zeros++;
  if (sample.length > 64 && zeros > sample.length / 4) return data.subarray(0, data.length - (data.length % 2)).toString("utf16le");
  return data.toString("latin1");
}

export function isSecretName(rel: string): boolean {
  return SECRET_NAME.test(rel);
}

/** True when any folder in the relative path is a credentials folder (any case). */
export function inCredentialDir(rel: string): boolean {
  return rel.split("/").slice(0, -1).some((s) => CREDENTIAL_DIRS.has(s.toLowerCase()));
}

export function hasSecretContent(data: Buffer, name = ""): boolean {
  if (startsWith(data, JKS_MAGIC) || startsWith(data, JCEKS_MAGIC) || looksLikePkcs12(data)) return true;
  const text = asText(data);
  if (SECRET_CONTENT.some((re) => re.test(text))) return true;
  if (!SOURCE_EXT.test(name) && AWS_SECRET.test(text)) return true;
  return NAMED_CONTENT.some(([n, re]) => n.test(name) && re.test(text));
}

export interface PackResult {
  zip: Buffer;
  fileCount: number;
  skippedSecretFiles: string[];
  totalBytes: number;
}

export interface PackOptions {
  maxBytes: number;
  maxFiles?: number;
}

/** Environment for child git processes: no DerScanner settings, no inherited git overrides. */
function gitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (k.startsWith("DERSCANNER_") || k.startsWith("GIT_")) continue;
    if (/token|secret|password|api_?key/i.test(k)) continue;
    env[k] = v;
  }
  env.GIT_CONFIG_NOSYSTEM = "1";
  env.GIT_TERMINAL_PROMPT = "0";
  return env;
}

// Repo-local config could run commands (core.fsmonitor) on `git ls-files`; switch them off.
const SAFE_GIT = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false"];

function gitFiles(root: string): string[] | null {
  try {
    const opts = { stdio: ["ignore", "pipe", "ignore"] as ("ignore" | "pipe")[], env: gitEnv(), maxBuffer: 256 * 1024 * 1024 };
    const inside = execFileSync("git", [...SAFE_GIT, "-C", root, "rev-parse", "--is-inside-work-tree"], opts).toString().trim();
    if (inside !== "true") return null;
    const out = execFileSync("git", [...SAFE_GIT, "-C", root, "ls-files", "-co", "--exclude-standard", "-z", "--", "."], opts);
    return out.toString("utf8").split("\0").filter(Boolean);
  } catch {
    return null;
  }
}

function walk(root: string, dir: string, acc: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, entry.name);
    const rel = relative(root, abs).split(sep).join("/");
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (DEFAULT_EXCLUDED_DIRS.has(entry.name) || DEFAULT_EXCLUDED_DIRS.has(rel) || CREDENTIAL_DIRS.has(entry.name.toLowerCase())) continue;
      walk(root, abs, acc);
    } else if (entry.isFile()) {
      acc.push(rel);
    }
  }
}

function inside(root: string, p: string): boolean {
  const r = relative(root, p);
  return r !== "" && !r.startsWith("..") && !isAbsolute(r);
}

/** Regular files under root whose real path stays under root (no symlink escapes). */
export function listSourceFiles(root: string): string[] {
  const realRoot = realpathSync(root);
  const fromGit = gitFiles(realRoot);
  const files = fromGit ?? (() => { const acc: string[] = []; walk(realRoot, realRoot, acc); return acc; })();
  return files
    .filter((f) => {
      if (isAbsolute(f) || f.split("/").includes("..")) return false;
      const abs = join(realRoot, f);
      try {
        if (!lstatSync(abs).isFile()) return false;
        return inside(realRoot, realpathSync(abs));
      } catch {
        return false;
      }
    })
    .sort();
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export const ZIP_MAX_ENTRIES = 0xffff;

/** Builds a zip (deflate, no zip64) from [name, content] pairs. */
export function buildZip(entries: Array<[string, Buffer]>): Buffer {
  if (entries.length > ZIP_MAX_ENTRIES) throw new Error(`Too many files (${entries.length}); the limit is ${ZIP_MAX_ENTRIES}. Scan a smaller folder.`);
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const [name, data] of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const compressed = deflateRawSync(data);
    const useDeflate = compressed.length < data.length;
    const body = useDeflate ? compressed : data;
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(useDeflate ? 8 : 0, 8);
    local.writeUInt32LE(0, 10); // time/date
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    parts.push(local, nameBuf, body);

    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0);
    cen.writeUInt16LE(20, 4);
    cen.writeUInt16LE(20, 6);
    cen.writeUInt16LE(0x0800, 8);
    cen.writeUInt16LE(useDeflate ? 8 : 0, 10);
    cen.writeUInt32LE(0, 12);
    cen.writeUInt32LE(crc, 16);
    cen.writeUInt32LE(body.length, 20);
    cen.writeUInt32LE(data.length, 24);
    cen.writeUInt16LE(nameBuf.length, 28);
    cen.writeUInt32LE(offset, 42);
    central.push(cen, nameBuf);
    offset += local.length + nameBuf.length + body.length;
    if (offset > 0xffffffff) throw new Error("Project too large for a zip without zip64.");
  }
  const cenBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cenBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, cenBuf, end]);
}

/**
 * Reads a regular file. The last path element is opened without following symlinks, and when
 * `expect` (an earlier lstat) is given the opened file must be that same file, so a file swapped
 * between the check and the read is refused.
 */
export function readRegularFile(abs: string, maxBytes: number, expect?: { dev: number; ino: number }): Buffer {
  const fd = openSync(abs, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`Not a regular file: ${abs}`);
    if (expect && (st.dev !== expect.dev || st.ino !== expect.ino)) throw new Error(`File changed while reading: ${abs}`);
    if (st.size > maxBytes) throw new Error(`File is larger than the upload limit: ${abs}`);
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = readSync(fd, buf, off, st.size - off, off);
      if (n === 0) break;
      off += n;
    }
    return off === st.size ? buf : buf.subarray(0, off);
  } finally {
    closeSync(fd);
  }
}

export function packFolder(root: string, opts: PackOptions): PackResult {
  if (!statSync(root).isDirectory()) throw new Error(`Not a folder: ${root}`);
  const realRoot = realpathSync(root);
  const maxFiles = opts.maxFiles ?? ZIP_MAX_ENTRIES;
  const files = listSourceFiles(realRoot);
  const entries: Array<[string, Buffer]> = [];
  const skippedSecretFiles: string[] = [];
  let totalBytes = 0;
  for (const rel of files) {
    if (isSecretName(rel) || inCredentialDir(rel)) { skippedSecretFiles.push(rel); continue; }
    if (entries.length >= maxFiles) throw new Error(`The folder has more than ${maxFiles} files. Scan a smaller folder.`);
    const abs = join(realRoot, rel);
    let st: ReturnType<typeof lstatSync>;
    try { st = lstatSync(abs); } catch { continue; }
    if (!st.isFile()) continue;
    const size = st.size;
    if (totalBytes + size > opts.maxBytes) {
      throw new Error(
        `The folder holds more than ${Math.round(opts.maxBytes / 1048576)} MB of source files. ` +
        `Scan a smaller folder or raise DERSCANNER_MAX_UPLOAD_MB.`,
      );
    }
    let data: Buffer;
    try { data = readRegularFile(abs, opts.maxBytes, { dev: st.dev, ino: st.ino }); } catch { continue; }
    if (hasSecretContent(data, rel)) { skippedSecretFiles.push(rel); continue; }
    totalBytes += data.length;
    entries.push([rel, data]);
  }
  if (entries.length === 0) throw new Error(`No source files found in ${root}.`);
  return { zip: buildZip(entries), fileCount: entries.length, skippedSecretFiles, totalBytes };
}
