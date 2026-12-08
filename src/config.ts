import { delimiter } from "node:path";
// Configuration comes only from environment variables. The API token is kept in this module
// and is never written to stdout/stderr, tool results or error messages.

export interface Config {
  baseUrl: string;
  token: string;
  maxUploadBytes: number;
  pollIntervalMs: number;
  waitTimeoutMs: number;
  allowedPaths: string[];
  requestTimeoutMs: number;
  uploadTimeoutMs: number;
  maxResponseBytes: number;
}

export const DEFAULT_URL = "https://cloud.derscanner.com";

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const token = (env.DERSCANNER_API_KEY ?? env.DERSCANNER_API_TOKEN ?? "").trim();
  if (!token) {
    throw new Error(
      "DERSCANNER_API_KEY is not set. Create an API token in DerScanner (Account > Access Data > Token & Password) " +
      "and pass it to the MCP server as the DERSCANNER_API_KEY environment variable.",
    );
  }
  const raw = (env.DERSCANNER_URL ?? DEFAULT_URL).trim().replace(/\/+$/, "");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("DERSCANNER_URL is not a valid URL.");
  }
  if (url.username || url.password) {
    throw new Error("DERSCANNER_URL must not contain a user name or password. Use DERSCANNER_API_KEY for authentication.");
  }
  if (url.search || url.hash) throw new Error("DERSCANNER_URL must be just the DerScanner address, without ? or #.");
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocal(url.hostname))) {
    throw new Error("DERSCANNER_URL must use https:// (plain http is allowed only for localhost).");
  }
  return {
    baseUrl: url.origin + url.pathname.replace(/\/+$/, ""),
    token,
    maxUploadBytes: num(env.DERSCANNER_MAX_UPLOAD_MB, 200) * 1024 * 1024,
    pollIntervalMs: Math.max(num(env.DERSCANNER_POLL_SECONDS, 10), env.DERSCANNER_TEST_FAST_POLL === "1" ? 0.01 : 2) * 1000,
    waitTimeoutMs: Math.min(num(env.DERSCANNER_WAIT_MINUTES, 20), 24 * 60) * 60 * 1000,
    allowedPaths: (env.DERSCANNER_ALLOWED_PATHS ?? "").split(delimiter).map((s) => s.trim()).filter(Boolean),
    requestTimeoutMs: 60 * 1000,
    uploadTimeoutMs: 30 * 60 * 1000,
    maxResponseBytes: 200 * 1024 * 1024,
  };
}

function isLocal(host: string): boolean {
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host.endsWith(".localhost");
}

function num(v: string | undefined, dflt: number): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : dflt;
}

/** Removes the token from any text before it leaves the process. */
export function redact(text: string, token: string): string {
  if (!token) return text;
  let out = text;
  for (const form of new Set([token, encodeURIComponent(token), Buffer.from(token).toString("base64")])) {
    if (form.length >= 4) out = out.split(form).join("***");
  }
  return out;
}
