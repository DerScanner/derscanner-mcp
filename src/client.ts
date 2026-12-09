// Thin client for the DerScanner REST API (<host>/app/api/v1). No analysis logic lives here.
import { Config, redact } from "./config.js";

export const SEVERITY_NAMES = ["info", "low", "medium", "critical"] as const;
export type SeverityName = (typeof SEVERITY_NAMES)[number];

export const FINAL_STATUSES = new Set(["COMPLETE", "ERROR", "CANCELED"]);

export interface ScanCompact {
  uuid: string;
  status: string;
  progress?: string | null;
  currentStep?: number | null;
  totalSteps?: number | null;
  langs?: unknown;
  loc?: number | null;
  dateTime?: string | null;
  dateTimeEnd?: string | null;
  critical?: number | null;
  medium?: number | null;
  low?: number | null;
  info?: number | null;
  score?: number | null;
  error?: unknown;
  errorCode?: string | null;
  stopReason?: string | null;
}

export interface Source {
  uuid: string;
  name: string; // "path/file.ext:LINE" or ":START#END"
  severity: number;
  confidence?: number | null;
  verification?: string | null; // CONFIRMED | REJECTED | NOT_PROCESSED
  patternId?: string | null;
}

export interface Classification {
  name?: string;
  links?: Array<{ name?: string; link?: string }>;
}

export interface Vulnerability {
  ruleId: number | string;
  title: string;
  lang?: string;
  langTitle?: string;
  description?: string | null;
  recommendations?: string | null;
  example?: string | null;
  links?: string | null;
  classifications?: Classification[] | null;
  sources: Source[];
}

export interface SeveritiesComparison {
  type: "NEW" | "FIXED" | "SAVED" | "SAVED_PREV" | string;
  cr: number;
  med: number;
  low: number;
  info: number;
}

export interface IssuesComparison {
  newIssues?: string[];
  savedIssues?: string[];
  fixedIssues?: string[];
}

export interface VulnerabilitySource {
  uuid: string;
  name: string;
  severity: number;
  verification?: string | null;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

const ERROR_HINTS: Record<string, string> = {
  NO_LANGS: "No scannable language was selected or licensed. Pass `languages` explicitly.",
  BAD_SIZE: "The archive is larger than the server allows.",
  INVALID_FILE: "The server did not recognise the uploaded archive.",
  PROJECT_NAME_EXISTS: "A project with this name already exists. Pass its project_id or another project_name.",
  RULES_NOT_FOUND: "The DerScanner server has no rules loaded. Contact your DerScanner administrator.",
  LICENSE_NO_SCANS: "The DerScanner license has no scans left.",
  LICENSE_NO_LANGS: "The DerScanner license does not cover the selected languages.",
  LICENSE_EXPIRED: "The DerScanner license has expired.",
  NO_PERMISSION: "The API token's user lacks a permission for this action.",
};

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export class DerScannerClient {
  private readonly api: string;

  constructor(private readonly cfg: Config, private readonly fetchImpl: FetchLike = fetch) {
    this.api = `${cfg.baseUrl}/app/api/v1`;
  }

  private async request<T>(method: string, path: string, body?: BodyInit, contentType?: string): Promise<T> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.cfg.token}`,
      Accept: "application/json",
      "User-Agent": "derscanner-mcp",
    };
    if (contentType) headers["Content-Type"] = contentType;
    const timeout = body instanceof FormData ? this.cfg.uploadTimeoutMs : this.cfg.requestTimeoutMs;
    let res: Response;
    try {
      res = await this.fetchImpl(this.api + path, {
        method, headers, body,
        // Never follow redirects: the upload or the token must not go to another address.
        redirect: "manual",
        signal: AbortSignal.timeout(timeout),
      });
    } catch (e) {
      const err = e as Error & { cause?: Error };
      const why = err.name === "TimeoutError" ? `no answer in ${Math.round(timeout / 1000)} s` : `${err.message}${err.cause ? `: ${err.cause.message}` : ""}`;
      const tls = /certificate|self[- ]signed|unable to verify|CERT_|UNABLE_TO_GET_ISSUER/i.test(`${why} ${(err.cause as { code?: string } | undefined)?.code ?? ""}`);
      const hint = tls
        ? " If your DerScanner server uses a self-signed or private-CA certificate, set NODE_EXTRA_CA_CERTS to the path of that CA certificate (PEM) in the MCP server's environment."
        : "";
      throw new ApiError(0, "NETWORK", redact(`Cannot reach DerScanner at ${this.cfg.baseUrl}: ${why}.${hint}`, this.cfg.token));
    }
    if (res.status >= 300 && res.status < 400) {
      throw new ApiError(res.status, "REDIRECT", `DerScanner at ${this.cfg.baseUrl} answered with a redirect (${res.status}). Set DERSCANNER_URL to the final https address.`);
    }
    const text = await this.readCapped(res);
    if (!res.ok) throw this.toError(res.status, text);
    if (!text) return undefined as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      throw this.notApi("the answer is not JSON (a web page or another service)");
    }
  }

  /** The address answers, but not as the DerScanner API (wrong path, proxy page, another app). */
  private notApi(why: string): ApiError {
    return new ApiError(0, "NOT_API",
      `${this.cfg.baseUrl} is not a DerScanner API: ${why}. Set DERSCANNER_URL to the DerScanner address ` +
      `only (for example https://derscanner.example.corp), without /app/api/v1 or any other path.`);
  }

  /** Checks the answer has the shape DerScanner returns, so a wrong server never looks like an empty result. */
  private shaped<T>(value: unknown, ok: (v: any) => boolean, what: string): T {
    if (!ok(value)) throw this.notApi(`the answer to ${what} has an unexpected format`);
    return value as T;
  }

  private async readCapped(res: Response): Promise<string> {
    const max = this.cfg.maxResponseBytes;
    const len = Number(res.headers.get("content-length") ?? "0");
    if (len > max) {
      await res.body?.cancel();
      throw new ApiError(res.status, "TOO_LARGE", `DerScanner answer is larger than ${Math.round(max / 1048576)} MB.`);
    }
    if (!res.body) return "";
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = res.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > max) {
        await reader.cancel();
        throw new ApiError(res.status, "TOO_LARGE", `DerScanner answer is larger than ${Math.round(max / 1048576)} MB.`);
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
  }

  private toError(status: number, text: string): ApiError {
    let code = "";
    let detail = "";
    try {
      const j = JSON.parse(text) as Record<string, unknown>;
      code = String(j.errorMessage ?? j.message ?? j.error ?? j.code ?? "");
      detail = String(j.statusDescription ?? "");
    } catch {
      code = text.trim().slice(0, 200);
    }
    let msg: string;
    if (status === 401) msg = "DerScanner rejected the API token (401). Check DERSCANNER_API_KEY and DERSCANNER_URL.";
    else if (status === 403) msg = `DerScanner refused the request (403${code ? `, ${code}` : ""}). ${ERROR_HINTS[code] ?? "The token's user may lack a role or license for this."}`;
    else msg = `DerScanner API error ${status}${code ? ` ${code}` : ""}${detail ? ` (${detail})` : ""}. ${ERROR_HINTS[code] ?? ""}`.trim();
    return new ApiError(status, code, redact(msg, this.cfg.token));
  }

  async languages(): Promise<Array<{ id: string; name: string; hasRole: boolean; hasLicense: boolean }>> {
    return this.shaped(await this.request("GET", "/languages/filtered"),
      (v) => Array.isArray(v) && v.every((x) => x && typeof x.id === "string"), "the language list");
  }

  async findProjectsByName(name: string): Promise<Array<{ uuid: string; name: string }>> {
    const q = new URLSearchParams({ search: name, limit: "50", offset: "0" });
    return this.shaped(await this.request("GET", `/projects/brief?${q}`),
      (v) => Array.isArray(v) && v.every((x) => x && typeof x.uuid === "string"), "the project search");
  }

  async startScan(args: {
    zip: Buffer;
    fileName: string;
    projectUuid?: string;
    projectName?: string;
    languages: string[];
  }): Promise<{ projUuid: string; scanUuid: string }> {
    const form = new FormData();
    form.append("file", new Blob([new Uint8Array(args.zip)], { type: "application/zip" }), args.fileName);
    if (args.projectUuid) form.append("uuid", args.projectUuid);
    else if (args.projectName) form.append("name", args.projectName);
    form.append("languages", args.languages.join(","));
    form.append("fileSelector", "**/*");
    form.append("saveFile", "true");
    return this.shaped(await this.request("POST", "/scan/start", form),
      (v) => v && typeof v.scanUuid === "string" && typeof v.projUuid === "string", "the scan start");
  }

  async scan(scanUuid: string): Promise<ScanCompact> {
    return this.shaped(await this.request("GET", `/scans/${encodeURIComponent(scanUuid)}/compact`),
      (v) => v && typeof v.status === "string" && typeof v.uuid === "string", "the scan status");
  }

  private vulnCache = new Map<string, Vulnerability[]>();

  /** Findings of a scan. Finished scans do not change, so their findings are cached (last 5). */
  async vulnerabilities(scanUuid: string, final = false): Promise<Vulnerability[]> {
    const hit = this.vulnCache.get(scanUuid);
    if (hit) return hit;
    const v = this.shaped<Vulnerability[]>(await this.request("GET", `/scans/${encodeURIComponent(scanUuid)}/vulnerabilities?lang=en&cq=false`),
      (x) => Array.isArray(x) && x.every((r) => r && Array.isArray(r.sources)), "the findings");
    if (final) {
      this.vulnCache.set(scanUuid, v);
      if (this.vulnCache.size > 5) this.vulnCache.delete(this.vulnCache.keys().next().value as string);
    }
    return v;
  }

  comparison(scanUuid: string, prevUuid: string): Promise<SeveritiesComparison[]> {
    const q = new URLSearchParams({ uuid: scanUuid, prevUuid, cq: "false" });
    return this.request("GET", `/scans/comparison?${q}`);
  }

  comparisonDetailed(scanUuid: string, prevUuid: string): Promise<IssuesComparison> {
    const q = new URLSearchParams({ uuid: scanUuid, prevUuid, cq: "false" });
    return this.request("GET", `/scans/comparison/detailed?${q}`);
  }

  issueSources(uuids: string[]): Promise<VulnerabilitySource[]> {
    if (uuids.length === 0) return Promise.resolve([]);
    return this.request("POST", "/issues/sources", JSON.stringify(uuids), "application/json");
  }

  sarif(scanUuid: string): Promise<unknown> {
    const q = new URLSearchParams({ scanUuid, locale: "en", snippets: "true", snippetsLinesPadding: "3" });
    return this.request("GET", `/report/sarif?${q}`);
  }
}
