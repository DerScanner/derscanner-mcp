// Guards on what an agent may ask the server to upload. An agent can be steered by text it reads
// (prompt injection), so the `path` argument is checked here and not trusted.
import { homedir } from "node:os";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { realpathSync } from "node:fs";

const CREDENTIAL_DIRS = new Set([".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".password-store", ".config", "Library", "Keychains"]);

export const ARCHIVE_EXTENSIONS = /\.(zip|jar|war|ear|aar|apk|ipa|tar|tgz|tar\.gz|7z)$/i;

function within(root: string, p: string): boolean {
  const r = relative(root, p);
  return r === "" || (!r.startsWith("..") && !isAbsolute(r));
}

function real(p: string): string {
  try { return realpathSync(p); } catch { return resolve(p); }
}

/** Folders the user's tools have declared as the workspace. Empty means "no restriction known". */
export function defaultRoots(cwd: string, extra: string[]): string[] {
  const home = real(homedir());
  const roots = extra.filter(Boolean).map(real);
  const c = real(cwd);
  // A server started from the home folder or "/" has no meaningful workspace.
  if (c !== "/" && !within(c, home)) roots.push(c);
  return roots;
}

/**
 * Returns the real path to scan, or throws with a reason. `roots` are the allowed workspace
 * folders (MCP roots, DERSCANNER_ALLOWED_PATHS, the server's working folder).
 */
export function checkScanPath(path: string, roots: string[]): string {
  if (!isAbsolute(path)) throw new Error(`Give an absolute path (got "${path}").`);
  const p = real(path);
  const home = real(homedir());
  // p is "/", the home folder, or a folder that contains the home folder.
  if (p === "/" || within(p, home)) {
    throw new Error(`Refusing to upload ${p}: that is the root or home folder (or contains it), not a project. Pass the project folder.`);
  }
  const parts = p.split(sep);
  const bad = parts.find((x) => CREDENTIAL_DIRS.has(x));
  if (bad && within(home, p)) {
    throw new Error(`Refusing to upload ${p}: it is inside ${bad}, which holds credentials or settings.`);
  }
  const realRoots = roots.map(real);
  if (realRoots.length > 0 && !realRoots.some((r) => within(r, p))) {
    throw new Error(
      `Refusing to upload ${p}: it is outside the workspace (${realRoots.join(", ")}). ` +
      `Open that project in your editor, or add it to DERSCANNER_ALLOWED_PATHS.`,
    );
  }
  return p;
}

/** Checks the first bytes of an archive so only real archives are uploaded as-is. */
export function looksLikeArchive(head: Buffer, name: string): boolean {
  const n = name.toLowerCase();
  const zip = head.length >= 4 && head.readUInt32LE(0) === 0x04034b50;
  if (/\.(zip|jar|war|ear|aar|apk|ipa)$/.test(n)) return zip;
  if (/\.(tgz|tar\.gz)$/.test(n)) return head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b;
  if (n.endsWith(".7z")) return head.length >= 6 && head.subarray(0, 6).equals(Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]));
  if (n.endsWith(".tar")) return head.length >= 262 && head.subarray(257, 262).toString("latin1") === "ustar";
  return false;
}
