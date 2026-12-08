// Packs a source folder into a zip archive in memory, without third-party dependencies.
// Inside a git work tree only tracked and untracked-but-not-ignored files are taken
// (`git ls-files -co --exclude-standard`), so .gitignore is respected. Outside git a
// fixed list of dependency/build folders is skipped.
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, statSync, lstatSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { deflateRawSync } from "node:zlib";

export const DEFAULT_EXCLUDED_DIRS = new Set([
  ".git", ".hg", ".svn", "node_modules", "bower_components", ".venv", "venv", "__pycache__",
  ".mypy_cache", ".pytest_cache", ".tox", ".gradle", ".idea", ".vscode", "target", "build",
  "dist", "out", ".next", ".nuxt", "coverage", "vendor/bundle", ".terraform", "Pods",
]);

// Never send these, even if tracked: secrets that an agent workspace often holds.
const SECRET_FILE = /(^|\/)(\.env(\..*)?|.*\.pem|.*\.key|id_rsa.*|id_ed25519.*|\.npmrc|\.pypirc|\.netrc)$/i;

export interface PackResult {
  zip: Buffer;
  fileCount: number;
  skippedSecretFiles: string[];
  totalBytes: number;
}

export interface PackOptions {
  maxBytes: number;
}

function gitFiles(root: string): string[] | null {
  try {
    const inside = execFileSync("git", ["-C", root, "rev-parse", "--is-inside-work-tree"], {
      stdio: ["ignore", "pipe", "ignore"],
    }).toString().trim();
    if (inside !== "true") return null;
    const out = execFileSync("git", ["-C", root, "ls-files", "-co", "--exclude-standard", "-z", "."], {
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 256 * 1024 * 1024,
    });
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
      if (DEFAULT_EXCLUDED_DIRS.has(entry.name) || DEFAULT_EXCLUDED_DIRS.has(rel)) continue;
      walk(root, abs, acc);
    } else if (entry.isFile()) {
      acc.push(rel);
    }
  }
}

export function listSourceFiles(root: string): string[] {
  const fromGit = gitFiles(root);
  const files = fromGit ?? (() => { const acc: string[] = []; walk(root, root, acc); return acc; })();
  return files
    .filter((f) => {
      try { return lstatSync(join(root, f)).isFile(); } catch { return false; }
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

/** Builds a zip (deflate, no zip64) from [name, content] pairs. */
export function buildZip(entries: Array<[string, Buffer]>): Buffer {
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
  }
  const cenBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cenBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  if (entries.length > 0xffff || offset > 0xffffffff) throw new Error("Project too large for a zip without zip64.");
  return Buffer.concat([...parts, cenBuf, end]);
}

export function packFolder(root: string, opts: PackOptions): PackResult {
  if (!statSync(root).isDirectory()) throw new Error(`Not a folder: ${root}`);
  const entries: Array<[string, Buffer]> = [];
  const skippedSecretFiles: string[] = [];
  let totalBytes = 0;
  for (const rel of listSourceFiles(root)) {
    if (SECRET_FILE.test(rel)) { skippedSecretFiles.push(rel); continue; }
    const data = readFileSync(join(root, rel));
    totalBytes += data.length;
    if (totalBytes > opts.maxBytes) {
      throw new Error(
        `The folder holds more than ${Math.round(opts.maxBytes / 1048576)} MB of source files. ` +
        `Scan a smaller folder or raise DERSCANNER_MAX_UPLOAD_MB.`,
      );
    }
    entries.push([rel, data]);
  }
  if (entries.length === 0) throw new Error(`No source files found in ${root}.`);
  return { zip: buildZip(entries), fileCount: entries.length, skippedSecretFiles, totalBytes };
}
