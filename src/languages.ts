// DerScanner needs the scan languages in every request; it does not auto-detect them.
// We pick them from file extensions and keep only those the server says the user may scan.

const EXT_TO_LANG: Record<string, string> = {
  py: "PYTHON",
  java: "JAVA",
  kt: "KOTLIN", kts: "KOTLIN",
  scala: "SCALA", sc: "SCALA",
  groovy: "GROOVY", gvy: "GROOVY", gy: "GROOVY", gsh: "GROOVY",
  js: "JAVASCRIPT", jsx: "JAVASCRIPT", mjs: "JAVASCRIPT", cjs: "JAVASCRIPT",
  ts: "TYPESCRIPT", mts: "TYPESCRIPT", cts: "TYPESCRIPT",
  tsx: "TSX",
  html: "HTML5", htm: "HTML5", vue: "HTML5",
  php: "PHP", phtml: "PHP",
  rb: "RUBY",
  go: "GO",
  rs: "RUST",
  cs: "CS", cshtml: "CS", aspx: "CS", ascx: "CS", asmx: "CS", ashx: "CS",
  vb: "VBNET",
  c: "CCPP", cc: "CCPP", cpp: "CCPP", cxx: "CCPP", h: "CCPP", hpp: "CCPP", hh: "CCPP",
  m: "OBJC", mm: "OBJC",
  swift: "SWIFT",
  dart: "DART",
  cbl: "COBOL", cob: "COBOL", cpy: "COBOL",
  abap: "ABAP",
  cls: "APEX",
  sol: "SOLIDITY",
  vy: "VYPER",
  pas: "PASCAL", dpr: "PASCAL", dpk: "PASCAL", pp: "PASCAL",
  pl: "PERL", pm: "PERL",
  lua: "LUA",
  ex: "ELIXIR", exs: "ELIXIR",
  clj: "CLOJURE", cljs: "CLOJURE", cljc: "CLOJURE",
  r: "R",
  jl: "JULIA",
  pks: "PLSQL", pkb: "PLSQL", pck: "PLSQL", prc: "PLSQL", fnc: "PLSQL", trg: "PLSQL", plsql: "PLSQL",
  bsl: "ONES", os: "ONES",
  vba: "VBA",
  vbs: "VBSCRIPT",
};

/** Languages found in the file list, most files first. */
export function detectLanguages(files: string[]): string[] {
  const counts = new Map<string, number>();
  for (const f of files) {
    const base = f.split("/").pop() ?? f;
    const dot = base.lastIndexOf(".");
    if (dot <= 0) continue;
    const lang = EXT_TO_LANG[base.slice(dot + 1).toLowerCase()];
    if (lang) counts.set(lang, (counts.get(lang) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([l]) => l);
}

export interface ServerLanguage { id: string; hasRole: boolean; hasLicense: boolean }

/** Splits wanted languages into those the server allows and those it does not. */
export function filterAllowed(wanted: string[], server: ServerLanguage[]): { allowed: string[]; refused: string[] } {
  const ok = new Set(server.filter((l) => l.hasRole && l.hasLicense).map((l) => l.id.toUpperCase()));
  const allowed: string[] = [];
  const refused: string[] = [];
  for (const w of wanted) (ok.has(w.toUpperCase()) ? allowed : refused).push(w.toUpperCase());
  return { allowed, refused };
}
