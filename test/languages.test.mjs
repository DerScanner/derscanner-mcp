import { test } from "node:test";
import assert from "node:assert/strict";
import { detectLanguages, filterAllowed } from "../dist/languages.js";

// Language list as returned by DerScanner 13.x cloud (/languages/filtered ids).
const CLOUD13 = ["ABAP","APEX","CS","CCPP","COBOL","CONFIG","DART","GO","GROOVY","HTML5","JAVA","JAVASCRIPT","LOTUS","OBJC","PASCAL","PHP","PLSQL","PYTHON","PERL","RUBY","RUST","SOLIDITY","SWIFT","TSX","VB","VYPER","ONES"]
  .map((id) => ({ id, hasRole: true, hasLicense: true }));

test("detects languages by extension, most files first", () => {
  assert.deepEqual(detectLanguages(["a.py", "b.py", "c.js", "README.md", "Makefile"]), ["PYTHON", "JAVASCRIPT"]);
});

test("13.x: TypeScript falls back to JAVASCRIPT; Kotlin, Scala, VB.NET are refused", () => {
  assert.deepEqual(filterAllowed(["KOTLIN", "SCALA", "JAVA"], CLOUD13), { allowed: ["JAVA"], refused: ["KOTLIN", "SCALA"] });
  assert.deepEqual(filterAllowed(["TYPESCRIPT", "TSX"], CLOUD13), { allowed: ["JAVASCRIPT", "TSX"], refused: [] });
  assert.deepEqual(filterAllowed(["TYPESCRIPT", "JAVASCRIPT"], CLOUD13), { allowed: ["JAVASCRIPT"], refused: [] });
  assert.deepEqual(filterAllowed(["VBNET", "PYTHON"], CLOUD13), { allowed: ["PYTHON"], refused: ["VBNET"] });
});

test("a language the server does not list and has no fallback is refused", () => {
  assert.deepEqual(filterAllowed(["LUA", "PYTHON"], CLOUD13), { allowed: ["PYTHON"], refused: ["LUA"] });
});

test("a newer server that lists the language itself gets it directly", () => {
  const s14 = [...CLOUD13, { id: "KOTLIN", hasRole: true, hasLicense: true }];
  assert.deepEqual(filterAllowed(["KOTLIN"], s14), { allowed: ["KOTLIN"], refused: [] });
});

test("scan error object becomes readable English text", async () => {
  const { errorText } = await import("../dist/service.js");
  assert.equal(errorText({ en: { title: "No code found for analysis", description: "<p>No files were found</p><ul><li>Check languages.</li></ul>" }, ru: { title: "x" } }),
    "No code found for analysis: No files were found\nCheck languages.");
});

test("empty scan error on a completed scan is dropped", async () => {
  const { errorText, toSummary } = await import("../dist/service.js");
  assert.equal(errorText({ en: { title: "", description: "" }, ru: { title: "", description: "" } }), undefined);
  assert.equal(toSummary({ uuid: "s", status: "COMPLETE", error: { en: { title: "x" } } }).error, undefined);
});
