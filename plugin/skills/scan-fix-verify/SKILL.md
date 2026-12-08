---
name: scan-fix-verify
description: Scan the project with DerScanner, fix the security findings in the code, then rescan to prove they are gone. Use when the user asks to scan code for vulnerabilities, check security before a commit or push, or "scan this with DerScanner".
argument-hint: "[folder]  (defaults to the project root)"
allowed-tools: mcp__plugin_derscanner_derscanner__derscanner_scan, mcp__plugin_derscanner_derscanner__derscanner_scan_status, mcp__plugin_derscanner_derscanner__derscanner_findings, mcp__plugin_derscanner_derscanner__derscanner_summary, mcp__plugin_derscanner_derscanner__derscanner_rescan
---

# Scan, fix, verify with DerScanner

The DerScanner tools upload the source folder to the DerScanner server set in the plugin
configuration (cloud.derscanner.com by default). Tell the user this before the first scan of a
project if they have not used DerScanner here before.

1. **Scan.** Call `derscanner_scan` with the absolute path of the folder (the argument, or the
   project root). It waits for the result. If it returns `finished: false`, call
   `derscanner_scan_status` with `wait: true`. Remember `scan_id` and `project_id`.
2. **Read findings.** Call `derscanner_findings` with the `scan_id`, start with
   `min_severity: "medium"`, and page with `offset` while `next_offset` is present.
   Show the user a short table: severity, rule, file:line.
3. **Fix.** For each finding, open the file at the line, read the description and
   recommendation, and change the code. Fix the cause (parameterized queries, input validation,
   safe APIs, secrets moved to configuration), not the symptom. Do not silence findings by
   deleting code that the program needs, and do not mark findings as false positives yourself.
   If a fix needs a design decision, ask the user.
4. **Verify.** Call `derscanner_rescan` with the same path, the `project_id`, and the previous
   `scan_id`. Report what was fixed, what is new, and what remains.
5. Repeat steps 2-4 for what remains, at most three rounds, then summarise: findings before,
   findings after, files changed, and anything left for the user to decide.

Never print the API key. If a tool reports 401, ask the user to check the DerScanner API key in
the plugin settings.
