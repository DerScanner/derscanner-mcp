# Changelog

## 0.1.2

- Fix (DEF-MCP-01): when `DERSCANNER_URL` points at a host that answers but is not the DerScanner API
  (wrong path, a web page, another service), every tool now returns "not a DerScanner API" instead of
  an empty result or a type error.
- Configuration errors (missing key, `http://` URL for a non-local host) are returned by every tool to
  the agent, not only written to the server log.
- derscanner.com links carry source tags (`utm_medium=agents`).

## 0.1.1

- On-premise: when the server's certificate is not trusted, the error says to set
  `NODE_EXTRA_CA_CERTS` to the CA certificate; README section for self-signed and private-CA
  servers and for redirects.
- Version used for acceptance testing and the first release.

## 0.1.0

First version.

- MCP server (stdio, `npx derscanner-mcp`) with five tools: `derscanner_scan`, `derscanner_scan_status`,
  `derscanner_findings`, `derscanner_summary`, `derscanner_rescan` (with fixed / new / remaining comparison).
- Works with DerScanner cloud and on-premise installations of the 13 line; scan languages are detected
  from file extensions and matched to what the server offers (TypeScript is scanned by the JavaScript
  analyzer).
- `ci` mode for pipelines: SARIF 2.1.0 output and a `--fail-on` severity threshold.
- Claude Code plugin: `/derscanner:derscanner-scan` command and the scan-fix-verify skill; the API key
  is stored in the system keychain.
- Upload safety: `.gitignore` respected; secret files never packed (by name, credential folder and
  content); archives inspected entry by entry; uploads limited to the open workspace and refused for
  the home folder, `/` and credential folders; symlinks outside the folder not followed.
- API key read only from the environment and kept out of tool results, logs, errors and SARIF;
  request timeouts, response size limit, no redirects.
