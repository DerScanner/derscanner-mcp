// derscanner-mcp: MCP server (stdio) that lets an AI coding agent scan code with DerScanner.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { SEVERITY_NAMES } from "./client.js";
import { Config, redact } from "./config.js";
import { ProgressFn, ScanService } from "./service.js";
import { defaultRoots, rootsFromUris } from "./paths.js";

export const VERSION = "0.1.2";

type Extra = { _meta?: { progressToken?: string | number }; sendNotification: (n: any) => Promise<void> };

function progressFor(extra: Extra): ProgressFn | undefined {
  const token = extra._meta?.progressToken;
  if (token === undefined) return undefined;
  let n = 0;
  return async (message, step, total) => {
    n++;
    await extra.sendNotification({
      method: "notifications/progress",
      params: { progressToken: token, progress: step ?? n, ...(total ? { total } : {}), message },
    });
  };
}

export function buildServer(cfg: Config, service: ScanService, configError?: string): McpServer {
  const server = new McpServer({ name: "derscanner", version: VERSION });

  const ok = (data: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] });
  const fail = (e: unknown) => ({
    isError: true,
    content: [{ type: "text" as const, text: redact(e instanceof Error ? e.message : String(e), cfg.token) }],
  });
  // A configuration error is returned by every tool, so the user sees it in the agent, not only in a log.
  const guard = <A, X>(fn: (a: A, x: X) => Promise<unknown>) => async (a: A, x: X) => {
    if (configError) return fail(new Error(`derscanner-mcp is not configured: ${configError}`));
    try { return ok(await fn(a, x)); } catch (e) { return fail(e); }
  };

  // Allowed upload folders: the client's MCP roots (the open workspace), DERSCANNER_ALLOWED_PATHS
  // and the server's working folder unless that is the home folder.
  const workspaceRoots = async (): Promise<string[]> => {
    const roots = defaultRoots(process.cwd(), cfg.allowedPaths);
    if (server.server.getClientCapabilities()?.roots) {
      try {
        const { roots: r } = await server.server.listRoots(undefined, { timeout: 5000 });
        roots.push(...defaultRoots("/", rootsFromUris(r.map((x) => x.uri))));
      } catch { /* client did not answer: keep the other roots */ }
    }
    return roots;
  };

  const severity = z.enum(SEVERITY_NAMES);
  const languages = z.array(z.string()).optional()
    .describe("DerScanner language ids, e.g. [\"PYTHON\",\"JAVASCRIPT\"]. Detected from file extensions when omitted.");

  server.registerTool("derscanner_scan", {
    title: "Scan code with DerScanner",
    description:
      "Upload a source folder (or a .zip/.jar/.apk archive) to DerScanner and run a static security analysis (SAST). " +
      "Respects .gitignore and never uploads .env or key files. By default waits until the scan finishes and returns " +
      "the summary; then call derscanner_findings for details. Keep scan_id and project_id for derscanner_rescan.",
    inputSchema: {
      path: z.string().describe("Absolute path to the project folder (inside the open workspace) or a source archive to scan."),
      project_name: z.string().optional().describe("DerScanner project name. Defaults to the folder name; an existing project with this exact name is reused."),
      project_id: z.string().optional().describe("Existing DerScanner project id to scan into."),
      languages,
      wait: z.boolean().default(true).describe("Wait for the scan to finish (up to DERSCANNER_WAIT_MINUTES)."),
    },
  }, guard(async (a: { path: string; project_name?: string; project_id?: string; languages?: string[]; wait: boolean }, x: Extra) => {
    const started = await service.start({ path: a.path, projectId: a.project_id, projectName: a.project_name, languages: a.languages, roots: await workspaceRoots() });
    if (!a.wait) return { ...started, status: "started", next: "Call derscanner_scan_status with scan_id." };
    const summary = await service.wait(started.scan_id, progressFor(x));
    return {
      ...started,
      ...summary,
      next: summary.finished
        ? "Call derscanner_findings with scan_id to see each finding with file, line and fix advice."
        : "The scan is still running. Call derscanner_scan_status with scan_id later.",
    };
  }));

  server.registerTool("derscanner_scan_status", {
    title: "Get scan status",
    description: "Return the status of a DerScanner scan (PENDING, QUEUE, RUNNING, COMPLETE, ERROR, CANCELED) with severity counts. Set wait=true to block until it finishes.",
    inputSchema: {
      scan_id: z.string(),
      wait: z.boolean().default(false),
    },
  }, guard(async (a: { scan_id: string; wait: boolean }, x: Extra) =>
    a.wait ? service.wait(a.scan_id, progressFor(x)) : service.status(a.scan_id)));

  server.registerTool("derscanner_findings", {
    title: "List scan findings",
    description:
      "List findings of a finished DerScanner scan, most severe first: severity, rule, CWE, file, line, description and recommendation. " +
      "False positives marked in DerScanner are hidden unless include_rejected=true. Paginate with offset.",
    inputSchema: {
      scan_id: z.string(),
      min_severity: severity.default("low").describe("Lowest severity to include: info, low, medium, critical."),
      file: z.string().optional().describe("Only findings whose path contains this text."),
      limit: z.number().int().min(1).max(200).default(30),
      offset: z.number().int().min(0).default(0),
      include_rejected: z.boolean().default(false),
    },
    annotations: { readOnlyHint: true },
  }, guard(async (a: { scan_id: string; min_severity: (typeof SEVERITY_NAMES)[number]; file?: string; limit: number; offset: number; include_rejected: boolean }) =>
    service.findings(a.scan_id, { minSeverity: a.min_severity, file: a.file, limit: a.limit, offset: a.offset, includeRejected: a.include_rejected })));

  server.registerTool("derscanner_summary", {
    title: "Scan summary",
    description: "Short result of a DerScanner scan: status, security score, counts by severity, number of affected files and the top rules.",
    inputSchema: { scan_id: z.string() },
    annotations: { readOnlyHint: true },
  }, guard(async (a: { scan_id: string }) => service.summary(a.scan_id)));

  server.registerTool("derscanner_rescan", {
    title: "Rescan after fixes",
    description:
      "Scan the same folder again into the same project after fixing code, wait for the result and compare it with the previous scan: " +
      "which findings were fixed, which are new and how many remain.",
    inputSchema: {
      path: z.string().describe("Absolute path to the same project folder or archive."),
      project_id: z.string().describe("project_id returned by derscanner_scan."),
      previous_scan_id: z.string().describe("scan_id of the scan to compare with."),
      languages,
    },
  }, guard(async (a: { path: string; project_id: string; previous_scan_id: string; languages?: string[] }, x: Extra) => {
    const started = await service.start({ path: a.path, projectId: a.project_id, languages: a.languages, roots: await workspaceRoots() });
    const summary = await service.wait(started.scan_id, progressFor(x));
    if (summary.status !== "COMPLETE") {
      return { ...started, ...summary, next: summary.finished ? "The scan did not complete; see error." : "Still running. Call derscanner_scan_status with wait=true, then derscanner_findings." };
    }
    const comparison = await service.compare(started.scan_id, a.previous_scan_id);
    return { ...started, ...summary, comparison, next: "Call derscanner_findings with the new scan_id to see what remains." };
  }));

  return server;
}
