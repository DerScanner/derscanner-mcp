// A minimal fake of the DerScanner API used by the MCP server, for offline tests.
import { createServer } from "node:http";

export const TOKEN = "test-token-abc123";

export function startFake() {
  const state = { scans: new Map(), uploads: [], polls: 0, projects: [{ uuid: "p-existing", name: "existing-app" }] };
  let n = 0;
  const vuln = (fixed) => [
    {
      ruleId: 101, title: "SQL injection", lang: "PYTHON", langTitle: "Python",
      description: "<p>User input reaches a SQL query.</p>", recommendations: "Use <b>parameterized</b> queries.",
      classifications: [{ name: "CWE", links: [{ name: "CWE-89", link: "https://cwe.mitre.org/data/definitions/89.html" }] }],
      sources: fixed ? [] : [{ uuid: "i-sql", name: "app.py:18", severity: 3, confidence: 90, verification: "NOT_PROCESSED" }],
    },
    {
      ruleId: 202, title: "Weak hash", lang: "PYTHON", langTitle: "Python", description: "MD5 is weak.", recommendations: "Use SHA-256.",
      classifications: [],
      sources: [
        { uuid: fixed ? "i-md5-2" : "i-md5", name: "app.py:31", severity: 1, verification: "NOT_PROCESSED" },
        { uuid: "i-fp", name: "lib/x.py:5", severity: 2, verification: "REJECTED" },
      ],
    },
  ];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const url = new URL(req.url, "http://x");
    const send = (code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    if (req.headers.authorization !== `Bearer ${TOKEN}`) return send(401, { statusCode: 401, statusDescription: "Unauthorized", errorMessage: "No token" });
    const p = url.pathname.replace("/app/api/v1", "");
    if (p === "/languages/filtered") return send(200, [
      { id: "PYTHON", name: "Python", hasRole: true, hasLicense: true },
      { id: "JAVA", name: "Java", hasRole: true, hasLicense: true },
      { id: "GO", name: "Go", hasRole: true, hasLicense: false },
    ]);
    if (p === "/projects/brief") return send(200, state.projects.filter((x) => x.name.toLowerCase().startsWith(url.searchParams.get("search").toLowerCase())));
    if (p === "/scan/start" && req.method === "POST") {
      const text = body.toString("latin1");
      const field = (name) => { const m = new RegExp(`name="${name}"\\r\\n\\r\\n([^\\r]*)`).exec(text); return m ? m[1] : undefined; };
      const fileName = /name="file"; filename="([^"]+)"/.exec(text)?.[1];
      const langs = field("languages");
      if (!langs) return send(400, { statusCode: 400, errorMessage: "NO_LANGS" });
      const proj = field("uuid") ?? `p-${++n}`;
      if (!field("uuid")) state.projects.push({ uuid: proj, name: field("name") });
      const scan = `s-${++n}`;
      state.uploads.push({ fileName, langs, uuid: field("uuid"), name: field("name"), size: body.length, zipMagic: text.includes("PK\x03\x04") });
      state.scans.set(scan, { polls: 0, fixed: state.scans.size > 0 });
      return send(200, { projUuid: proj, scanUuid: scan });
    }
    let m;
    if ((m = /^\/scans\/([^/]+)\/compact$/.exec(p))) {
      const s = state.scans.get(m[1]);
      if (!s) return send(404, { errorMessage: "NOT_FOUND" });
      s.polls++;
      const status = s.polls < 2 ? "QUEUE" : s.polls < 3 ? "RUNNING" : "COMPLETE";
      return send(200, { uuid: m[1], status, progress: status === "RUNNING" ? "50%" : null, critical: s.fixed ? 0 : 1, medium: 1, low: 1, info: 0, score: s.fixed ? 80 : 40, loc: 40 });
    }
    if ((m = /^\/scans\/([^/]+)\/vulnerabilities$/.exec(p))) return send(200, vuln(state.scans.get(m[1])?.fixed));
    if (p === "/scans/comparison") return send(200, [
      { type: "FIXED", cr: 1, med: 0, low: 1, info: 0 }, { type: "NEW", cr: 0, med: 0, low: 1, info: 0 }, { type: "SAVED", cr: 0, med: 1, low: 0, info: 0 },
    ]);
    if (p === "/scans/comparison/detailed") return send(200, { fixedIssues: ["i-sql", "i-md5"], newIssues: ["i-md5-2"], savedIssues: ["i-fp"] });
    if (p === "/issues/sources") {
      const ids = JSON.parse(body.toString());
      const all = { "i-sql": ["app.py:18", 3], "i-md5": ["app.py:31", 1], "i-md5-2": ["app.py:31", 1] };
      return send(200, ids.map((id) => ({ uuid: id, name: all[id][0], severity: all[id][1] })));
    }
    send(404, { errorMessage: `no route ${p}` });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, state, url: `http://127.0.0.1:${server.address().port}` })));
}
