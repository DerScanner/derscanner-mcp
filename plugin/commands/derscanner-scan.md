---
description: Scan this project with DerScanner and list security findings
argument-hint: "[folder]"
---

Scan the folder `$ARGUMENTS` (or the current project root if empty) with the `derscanner_scan`
tool, then call `derscanner_findings` for the scan and show the findings as a short table:
severity, rule, file:line. Do not change any code. End by offering to fix them with the
scan-fix-verify skill.
