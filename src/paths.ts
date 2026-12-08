// Guards on what an agent may ask the server to upload. An agent can be steered by text it reads
// (prompt injection), so the `path` argument is checked here and not trusted. The guard fails
// closed: when no workspace folder is known, nothing is uploaded.
import { homedir } from "node:os";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** Folders that hold credentials or personal settings (compared in lower case). */
export const CREDENTIAL_DIRS = new Set([
  ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".password-store", ".config", ".gcloud",
  "library", "keychains", ".vault", ".terraform.d", ".cargo", ".m2", ".gradle", ".npm", ".claude", ".codex",
  "appdata",
]);

// 7z and rar cannot be inspected without third-party code, so they are not accepted.
export const ARCHIVE_EXTENSIONS = /\.(zip|jar|war|ear|aar|apk|ipa|tar|tgz|tar\.gz)$/i;

// macOS and Windows file systems ignore case by default.
const CASE_INSENSITIVE = process.platform === "darwin" || process.platform === "win32";
const norm = (p: string) => (CASE_INSENSITIVE ? p.toLowerCase() : p);

function within(root: string, p: string): boolean {
  const r = relative(norm(root), norm(p));
  return r === "" || (r !== ".." && !r.startsWith(".." + sep) && !isAbsolute(r));
}

/** Real path with the on-disk spelling (realpathSync.native resolves case on macOS). */
export function real(p: string): string {
  try { return realpathSync.native(p); } catch { return resolve(p); }
}

const home = () => real(homedir());

/** "/" , the home folder, or a folder that contains it. */
function tooBroad(p: string): boolean {
  return p === sep || p === "/" || within(p, home());
}

/** Turns MCP root URIs into folders; a bad URI is skipped, not fatal for the others. */
export function rootsFromUris(uris: string[]): string[] {
  const out: string[] = [];
  for (const u of uris) {
    if (!u.startsWith("file://")) continue;
    try { out.push(fileURLToPath(u)); } catch { /* skip malformed root */ }
  }
  return out;
}

/** Workspace folders; roots that are "/" or the home folder (or contain it) are dropped. */
export function defaultRoots(cwd: string, extra: string[]): string[] {
  return [...extra, cwd].filter(Boolean).map(real).filter((r) => !tooBroad(r));
}

/**
 * Returns the real path to scan, or throws with a reason. `roots` are the allowed workspace
 * folders (MCP roots, DERSCANNER_ALLOWED_PATHS, the server's working folder).
 */
export function checkScanPath(path: string, roots: string[]): string {
  if (!isAbsolute(path)) throw new Error(`Give an absolute path (got "${path}").`);
  const p = real(path);
  if (tooBroad(p)) {
    throw new Error(`Refusing to upload ${p}: that is the root or home folder (or contains it), not a project. Pass the project folder.`);
  }
  if (within(home(), p)) {
    const bad = relative(home(), p).split(sep).find((x) => CREDENTIAL_DIRS.has(x.toLowerCase()));
    if (bad) throw new Error(`Refusing to upload ${p}: it is inside ${bad}, which holds credentials or settings.`);
  }
  const allowed = roots.map(real).filter((r) => !tooBroad(r));
  if (allowed.length === 0) {
    throw new Error(
      `Refusing to upload ${p}: no workspace folder is known, so DerScanner cannot tell which folders are yours to upload. ` +
      `Start the MCP server from the project folder, use a client that shares its workspace (MCP roots), ` +
      `or set DERSCANNER_ALLOWED_PATHS to the project folder.`,
    );
  }
  if (!allowed.some((r) => within(r, p))) {
    throw new Error(
      `Refusing to upload ${p}: it is outside the workspace (${allowed.join(", ")}). ` +
      `Open that project in your editor, or add it to DERSCANNER_ALLOWED_PATHS.`,
    );
  }
  return p;
}
