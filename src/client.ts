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
    let res: Response;
    try {
      res = await this.fetchImpl(this.api + path, { method, headers, body });
    } catch (e) {
      const msg = e instanceof Error ? `${e.message}${(e as { cause?: Error }).cause ? `: ${(e as { cause?: Error }).cause?.message}` : ""}` : String(e);
      throw new ApiError(0, "NETWORK", redact(`Cannot reach DerScanner at ${this.cfg.baseUrl}: ${msg}`, this.cfg.token));
    }
    const text = await res.text();
    if (!res.ok) throw this.toError(res.status, text);
    if (!text) return undefined as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      return text as unknown as T;
    }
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

  languages(): Promise<Array<{ id: string; name: string; hasRole: boolean; hasLicense: boolean }>> {
    return this.request("GET", "/languages/filtered");
  }

  findProjectsByName(name: string): Promise<Array<{ uuid: string; name: string }>> {
    const q = new URLSearchParams({ search: name, limit: "50", offset: "0" });
    return this.request("GET", `/projects/brief?${q}`);
  }

  startScan(args: {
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
    return this.request("POST", "/scan/start", form);
  }

  scan(scanUuid: string): Promise<ScanCompact> {
    return this.request("GET", `/scans/${encodeURIComponent(scanUuid)}/compact`);
  }

  vulnerabilities(scanUuid: string): Promise<Vulnerability[]> {
    return this.request("GET", `/scans/${encodeURIComponent(scanUuid)}/vulnerabilities?lang=en&cq=false`);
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
