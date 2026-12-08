// `derscanner-mcp ci`: one-shot scan for CI pipelines. Writes SARIF 2.1.0 and exits non-zero
// when findings at or above the chosen severity remain.
import { writeFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import { createHash } from "node:crypto";
import { SEVERITY_NAMES, SeverityName } from "./client.js";
import { Finding, ScanService } from "./service.js";
import { VERSION } from "./index.js";

export interface CiArgs {
  path: string;
  sarif?: string;
  failOn: SeverityName | "none";
  projectName?: string;
  languages?: string[];
  repoRoot: string;
}

export function parseCiArgs(argv: string[], cwd = process.cwd()): CiArgs {
  const get = (name: string) => {
    const i = argv.indexOf(`--${name}`);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const failOn = (get("fail-on") ?? "critical").toLowerCase();
  if (failOn !== "none" && !SEVERITY_NAMES.includes(failOn as SeverityName)) {
    throw new Error(`--fail-on must be one of none, ${SEVERITY_NAMES.join(", ")}`);
  }
  const langs = get("languages");
  return {
    path: resolve(cwd, get("path") ?? "."),
    sarif: get("sarif"),
    failOn: failOn as CiArgs["failOn"],
    projectName: get("project-name") || undefined,
    languages: langs ? langs.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
    repoRoot: resolve(cwd, get("repo-root") ?? "."),
  };
}

const SECURITY_SEVERITY: Record<SeverityName, string> = { critical: "9.5", medium: "7.0", low: "4.0", info: "1.0" };
const LEVEL: Record<SeverityName, string> = { critical: "error", medium: "error", low: "warning", info: "note" };

export function toSarif(findings: Finding[], pathPrefix: string, scanUrl?: string): object {
  const rules = new Map<string, object>();
  const results: object[] = [];
  for (const f of findings) {
    if (!rules.has(f.rule_id)) {
      rules.set(f.rule_id, {
        id: f.rule_id,
        name: f.rule,
        shortDescription: { text: f.rule },
        fullDescription: { text: f.description ?? f.rule },
        help: { text: f.recommendation ?? f.description ?? f.rule },
        defaultConfiguration: { level: LEVEL[f.severity] },
        properties: {
          "security-severity": SECURITY_SEVERITY[f.severity],
          tags: ["security", ...f.cwe.map((c) => `external/cwe/${c.toLowerCase()}`)],
        },
      });
    }
    const uri = (pathPrefix ? `${pathPrefix}/${f.file}` : f.file).replace(/^\/+/, "");
    const line = f.line && f.line > 0 ? f.line : 1;
    results.push({
      ruleId: f.rule_id,
      level: LEVEL[f.severity],
      message: { text: `${f.rule}${f.recommendation ? `. ${f.recommendation.split("\n")[0]}` : ""}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri, uriBaseId: "%SRCROOT%" },
          region: { startLine: line, ...(f.end_line && f.end_line >= line ? { endLine: f.end_line } : {}) },
        },
      }],
      partialFingerprints: {
        "derscanner/v1": createHash("sha256").update(`${f.rule_id}|${uri}|${line}`).digest("hex").slice(0, 32),
      },
      properties: { "derscanner-severity": f.severity, "derscanner-issue-id": f.issue_id },
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "DerScanner",
          informationUri: "https://derscanner.com",
          semanticVersion: VERSION,
          rules: [...rules.values()],
        },
      },
      results,
      ...(scanUrl ? { properties: { scan: scanUrl } } : {}),
    }],
  };
}

export async function runCi(service: ScanService, args: CiArgs, log: (s: string) => void): Promise<number> {
  log(`DerScanner: scanning ${args.path}`);
  const started = await service.start({ path: args.path, projectName: args.projectName, languages: args.languages, roots: [args.repoRoot] });
  log(`DerScanner: project ${started.project_name}, scan ${started.scan_id}, languages ${started.languages.join(",")}`);
  if (started.note) log(`DerScanner: ${started.note}`);
  const summary = await service.wait(started.scan_id, (m) => log(`DerScanner: ${m}`));
  if (!summary.finished) {
    log(`DerScanner: the scan did not finish in time (status ${summary.status}).`);
    return 2;
  }
  if (summary.status !== "COMPLETE") {
    log(`DerScanner: scan ended with ${summary.status}${summary.error ? `: ${summary.error}` : ""}`);
    return 2;
  }
  const res = await service.findings(started.scan_id, { minSeverity: "info", limit: 25000, offset: 0, includeRejected: false });
  const findings = res.findings;
  const prefix = relative(args.repoRoot, args.path).split("\\").join("/");
  if (args.sarif) {
    writeFileSync(args.sarif, JSON.stringify(toSarif(findings, prefix.startsWith("..") ? "" : prefix), null, 2));
    log(`DerScanner: wrote ${findings.length} results to ${args.sarif}`);
  }
  const c = summary.counts;
  log(`DerScanner: critical ${c.critical}, medium ${c.medium}, low ${c.low}, info ${c.info}; score ${summary.score ?? "n/a"}`);
  if (args.failOn === "none") return 0;
  const min = SEVERITY_NAMES.indexOf(args.failOn);
  const blocking = findings.filter((f) => SEVERITY_NAMES.indexOf(f.severity) >= min).length;
  if (blocking > 0) {
    log(`DerScanner: ${blocking} finding(s) at ${args.failOn} or above. Failing the build.`);
    return 1;
  }
  return 0;
}
