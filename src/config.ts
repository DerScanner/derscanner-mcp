// Configuration comes only from environment variables. The API token is kept in this module
// and is never written to stdout/stderr, tool results or error messages.

export interface Config {
  baseUrl: string;
  token: string;
  maxUploadBytes: number;
  pollIntervalMs: number;
  waitTimeoutMs: number;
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
    throw new Error(`DERSCANNER_URL is not a valid URL: ${raw}`);
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocal(url.hostname))) {
    throw new Error("DERSCANNER_URL must use https:// (plain http is allowed only for localhost).");
  }
  return {
    baseUrl: raw,
    token,
    maxUploadBytes: num(env.DERSCANNER_MAX_UPLOAD_MB, 200) * 1024 * 1024,
    pollIntervalMs: num(env.DERSCANNER_POLL_SECONDS, 10) * 1000,
    waitTimeoutMs: num(env.DERSCANNER_WAIT_MINUTES, 20) * 60 * 1000,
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
  return token ? text.split(token).join("***") : text;
}
