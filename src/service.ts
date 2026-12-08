// Scan workflow on top of the API client: pack -> start -> wait -> read results -> compare.
import { basename, resolve } from "node:path";
import { existsSync, lstatSync } from "node:fs";
import { DerScannerClient, FINAL_STATUSES, ScanCompact, SEVERITY_NAMES, SeverityName, Vulnerability } from "./client.js";
import { Config } from "./config.js";
import { detectLanguages, filterAllowed } from "./languages.js";
import { isSecretName, listSourceFiles, packFolder, readRegularFile } from "./pack.js";
import { ARCHIVE_EXTENSIONS, checkScanPath, defaultRoots } from "./paths.js";
import { inspectArchive } from "./archive.js";

export interface Finding {
  issue_id: string;
  severity: SeverityName;
  rule: string;
  rule_id: string;
  language?: string;
  file: string;
  line?: number;
  end_line?: number;
  status: string;
  cwe: string[];
  description?: string;
  recommendation?: string;
}

export interface Summary {
  scan_id: string;
  status: string;
  finished: boolean;
  score?: number | null;
  lines_of_code?: number | null;
  counts: Record<SeverityName, number>;
  error?: string;
  progress?: string;
}

export type ProgressFn = (message: string, step?: number, total?: number) => Promise<void> | void;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function stripHtml(s: string | null | undefined): string | undefined {
  if (!s) return undefined;
  return s
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|li|div|h\d)>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function parseLocation(name: string): { file: string; line?: number; end_line?: number } {
  const m = /^(.*):(\d+)(?:#(\d+))?$/.exec(name);
  if (!m) return { file: name };
  return { file: m[1], line: Number(m[2]), end_line: m[3] ? Number(m[3]) : undefined };
}

export function severityName(n: number): SeverityName {
  return SEVERITY_NAMES[Math.max(0, Math.min(3, n))] ?? "info";
}

function cwes(v: Vulnerability): string[] {
  const out = new Set<string>();
  for (const c of v.classifications ?? []) {
    for (const l of c.links ?? []) {
      const m = /CWE[-\s]?(\d+)/i.exec(`${l.name ?? ""} ${l.link ?? ""}`);
      if (m) out.add(`CWE-${m[1]}`);
    }
  }
  return [...out];
}

export function flattenFindings(vulns: Vulnerability[], withText: boolean): Finding[] {
  const out: Finding[] = [];
  for (const v of vulns) {
    const cwe = cwes(v);
    for (const s of v.sources ?? []) {
      const loc = parseLocation(s.name);
      out.push({
        issue_id: s.uuid,
        severity: severityName(s.severity),
        rule: v.title,
        rule_id: String(v.ruleId),
        language: v.langTitle ?? v.lang,
        ...loc,
        status: (s.verification ?? "NOT_PROCESSED").toLowerCase(),
        cwe,
        ...(withText ? { description: stripHtml(v.description), recommendation: stripHtml(v.recommendations) } : {}),
      });
    }
  }
  out.sort((a, b) =>
    SEVERITY_NAMES.indexOf(b.severity) - SEVERITY_NAMES.indexOf(a.severity) ||
    a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0));
  return out;
}

/** DerScanner returns scan errors as {en:{title,description}, ru:{...}}; keep the English text. */
export function errorText(e: unknown): string | undefined {
  if (!e) return undefined;
  if (typeof e === "string") return e;
  const o = e as Record<string, { title?: string; description?: string } | undefined>;
  const loc = o.en ?? Object.values(o).find((v) => v && typeof v === "object");
  if (loc) {
    const text = [loc.title, stripHtml(loc.description)].filter(Boolean).join(": ");
    return text || undefined;
  }
  return JSON.stringify(e);
}

export function toSummary(s: ScanCompact): Summary {
  const err = s.status === "COMPLETE" ? undefined : errorText(s.error);
  return {
    scan_id: s.uuid,
    status: s.status,
    finished: FINAL_STATUSES.has(s.status),
    score: s.score,
    lines_of_code: s.loc,
    counts: { critical: s.critical ?? 0, medium: s.medium ?? 0, low: s.low ?? 0, info: s.info ?? 0 },
    ...(err || s.errorCode || s.stopReason ? { error: [s.errorCode, s.stopReason, err].filter(Boolean).join(" | ") } : {}),
    ...(s.progress ? { progress: s.progress } : {}),
  };
}

export class ScanService {
  constructor(private readonly client: DerScannerClient, private readonly cfg: Config) {}

  async resolveLanguages(root: string, requested?: string[]): Promise<{ languages: string[]; note?: string }> {
    const wanted = requested && requested.length ? requested : detectLanguages(listSourceFiles(root));
    if (wanted.length === 0) {
      throw new Error("No supported source files were found. Pass `languages` explicitly if the code uses another extension.");
    }
    const server = await this.client.languages();
    const { allowed, refused } = filterAllowed(wanted, server);
    if (allowed.length === 0) {
      throw new Error(`Your DerScanner account cannot scan ${wanted.join(", ")} (no license or role). Languages available: ${server.filter((l) => l.hasRole && l.hasLicense).map((l) => l.id).join(", ") || "none"}.`);
    }
    return { languages: allowed, note: refused.length ? `Skipped languages not available to this account: ${refused.join(", ")}.` : undefined };
  }

  private prepareSource(path: string, roots: string[]): { zip: Buffer; fileName: string; root?: string; fileCount?: number; skipped: string[] } {
    const abs = checkScanPath(path, roots);
    if (!existsSync(abs)) throw new Error(`Path not found: ${abs}`);
    const st = lstatSync(abs);
    if (st.isDirectory()) {
      const p = packFolder(abs, { maxBytes: this.cfg.maxUploadBytes });
      return { zip: p.zip, fileName: `${basename(abs) || "source"}.zip`, root: abs, fileCount: p.fileCount, skipped: p.skippedSecretFiles };
    }
    const name = basename(abs);
    if (!st.isFile()) throw new Error(`Not a folder or a regular file: ${abs}`);
    if (!ARCHIVE_EXTENSIONS.test(name) || isSecretName(name) || isSecretName(name.replace(ARCHIVE_EXTENSIONS, ""))) {
      throw new Error(`Only a folder or a source archive (.zip, .jar, .war, .ear, .aar, .apk, .ipa, .tar, .tar.gz) can be scanned: ${name}`);
    }
    if (st.size > this.cfg.maxUploadBytes) throw new Error(`The archive is larger than ${Math.round(this.cfg.maxUploadBytes / 1048576)} MB.`);
    const data = readRegularFile(abs, this.cfg.maxUploadBytes, { dev: st.dev, ino: st.ino });
    inspectArchive(data, name, this.cfg.maxUploadBytes);
    return { zip: data, fileName: name, skipped: [] };
  }

  async start(args: { path: string; projectId?: string; projectName?: string; languages?: string[]; roots?: string[] }) {
    const src = this.prepareSource(args.path, args.roots ?? defaultRoots(process.cwd(), this.cfg.allowedPaths));
    if (!src.root && !(args.languages && args.languages.length)) {
      throw new Error("For an archive, pass `languages` (for example [\"JAVA\"]); they are detected automatically only for folders.");
    }
    const { languages, note } = src.root
      ? await this.resolveLanguages(src.root, args.languages)
      : { languages: args.languages!.map((l) => l.toUpperCase()), note: undefined };

    let projectUuid = args.projectId;
    let projectName = args.projectName ?? basename(src.root ?? resolve(args.path)).replace(/\.(zip|tar|tgz|tar\.gz|7z|rar|jar|war|ear|apk|ipa|aar)$/i, "");
    if (!projectUuid) {
      const found = await this.client.findProjectsByName(projectName);
      const exact = found.find((p) => p.name === projectName);
      if (exact) projectUuid = exact.uuid;
    }
    const res = await this.client.startScan({
      zip: src.zip,
      fileName: src.fileName,
      projectUuid,
      projectName: projectUuid ? undefined : projectName,
      languages,
    });
    return {
      project_id: res.projUuid,
      scan_id: res.scanUuid,
      ...(args.projectId ? {} : { project_name: projectName }),
      languages,
      files_uploaded: src.fileCount,
      skipped_secret_files: src.skipped,
      note,
    };
  }

  async wait(scanId: string, onProgress?: ProgressFn, timeoutMs = this.cfg.waitTimeoutMs): Promise<Summary> {
    const deadline = Date.now() + timeoutMs;
    let last: ScanCompact;
    for (;;) {
      last = await this.client.scan(scanId);
      if (FINAL_STATUSES.has(last.status)) return toSummary(last);
      if (onProgress) await onProgress(`Scan ${last.status.toLowerCase()}${last.progress ? ` ${last.progress}` : ""}`, last.currentStep ?? undefined, last.totalSteps ?? undefined);
      if (Date.now() + this.cfg.pollIntervalMs > deadline) return toSummary(last);
      await sleep(this.cfg.pollIntervalMs);
    }
  }

  async status(scanId: string): Promise<Summary> {
    return toSummary(await this.client.scan(scanId));
  }

  async findings(scanId: string, opts: { minSeverity: SeverityName; file?: string; limit: number; offset: number; includeRejected: boolean }) {
    const s = await this.client.scan(scanId);
    if (!FINAL_STATUSES.has(s.status) && !s.status.startsWith("AI_") && s.status !== "SOME") {
      return { scan_id: scanId, status: s.status, total: 0, findings: [] as Finding[], note: "The scan has not finished yet. Call derscanner_scan_status later." };
    }
    const min = SEVERITY_NAMES.indexOf(opts.minSeverity);
    let all = flattenFindings(await this.client.vulnerabilities(scanId, FINAL_STATUSES.has(s.status)), true)
      .filter((f) => SEVERITY_NAMES.indexOf(f.severity) >= min)
      .filter((f) => opts.includeRejected || f.status !== "rejected");
    if (opts.file) {
      const needle = opts.file.replace(/\\/g, "/");
      all = all.filter((f) => f.file.includes(needle));
    }
    const page = all.slice(opts.offset, opts.offset + opts.limit);
    return {
      scan_id: scanId,
      status: s.status,
      total: all.length,
      returned: page.length,
      offset: opts.offset,
      ...(opts.offset + page.length < all.length ? { next_offset: opts.offset + page.length } : {}),
      findings: page,
    };
  }

  async summary(scanId: string) {
    const s = await this.client.scan(scanId);
    const sum = toSummary(s);
    if (!sum.finished) return { ...sum, top_rules: [] };
    const flat = flattenFindings(await this.client.vulnerabilities(scanId, true), false).filter((f) => f.status !== "rejected");
    const byRule = new Map<string, { rule: string; severity: SeverityName; count: number }>();
    for (const f of flat) {
      const k = `${f.rule_id}`;
      const e = byRule.get(k) ?? { rule: f.rule, severity: f.severity, count: 0 };
      e.count++;
      if (SEVERITY_NAMES.indexOf(f.severity) > SEVERITY_NAMES.indexOf(e.severity)) e.severity = f.severity;
      byRule.set(k, e);
    }
    const top = [...byRule.values()].sort((a, b) => SEVERITY_NAMES.indexOf(b.severity) - SEVERITY_NAMES.indexOf(a.severity) || b.count - a.count).slice(0, 10);
    return { ...sum, findings_total: flat.length, files_affected: new Set(flat.map((f) => f.file)).size, top_rules: top };
  }

  async compare(scanId: string, previousScanId: string) {
    const [counts, detail, prevVulns, newVulns] = await Promise.all([
      this.client.comparison(scanId, previousScanId),
      this.client.comparisonDetailed(scanId, previousScanId),
      this.client.vulnerabilities(previousScanId, true),
      this.client.vulnerabilities(scanId, true),
    ]);
    const known = new Map<string, Finding>();
    for (const f of [...flattenFindings(prevVulns, false), ...flattenFindings(newVulns, false)]) known.set(f.issue_id, f);
    const row = (t: string) => {
      const r = counts.find((c) => c.type === t);
      return r ? { critical: r.cr, medium: r.med, low: r.low, info: r.info } : { critical: 0, medium: 0, low: 0, info: 0 };
    };
    const order = (a: { severity: SeverityName }, b: { severity: SeverityName }) => SEVERITY_NAMES.indexOf(b.severity) - SEVERITY_NAMES.indexOf(a.severity);
    const list = async (uuids: string[] | undefined) => {
      const ids = (uuids ?? []).slice(0, 100);
      const missing = ids.filter((id) => !known.has(id));
      const extra = new Map((await this.client.issueSources(missing)).map((s) => [s.uuid, s]));
      return ids.map((id) => {
        const k = known.get(id);
        if (k) return { issue_id: id, severity: k.severity, rule: k.rule, file: k.file, line: k.line };
        const s = extra.get(id);
        return s ? { issue_id: id, severity: severityName(s.severity), ...parseLocation(s.name) } : { issue_id: id, severity: "info" as SeverityName, file: "" };
      }).sort(order);
    };
    const [fixed, added] = await Promise.all([list(detail.fixedIssues), list(detail.newIssues)]);
    return {
      scan_id: scanId,
      previous_scan_id: previousScanId,
      fixed: { counts: row("FIXED"), total: detail.fixedIssues?.length ?? 0, items: fixed },
      new: { counts: row("NEW"), total: detail.newIssues?.length ?? 0, items: added },
      remaining: { counts: row("SAVED"), total: detail.savedIssues?.length ?? 0 },
    };
  }
}
