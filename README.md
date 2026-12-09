# DerScanner MCP server

Let your AI coding agent check its own code for security vulnerabilities.
`derscanner-mcp` connects Claude Code, Cursor, Codex, GitHub Copilot and any other
[MCP](https://modelcontextprotocol.io) client to [DerScanner](https://derscanner.com/?utm_source=github&utm_medium=agents), so the agent
can scan a project, read each finding with the file, line and fix advice, fix the code and scan
again to prove the fix.

```
You:    scan this with DerScanner and fix what it finds
Agent:  derscanner_scan  -> 3 findings: 1 critical (SQL injection, app.py:18), 1 medium, 1 low
        ...edits app.py...
        derscanner_rescan -> fixed 3, new 0, remaining 0
```

The server is a thin client of the DerScanner API. The analysis runs on your DerScanner server:
DerScanner cloud (`cloud.derscanner.com`) or your own on-premise installation.

## What you need

- Node.js 20 or newer (`npx` is used to start the server).
- A DerScanner account and an API token: in DerScanner open **Account > Access Data > Token & Password**.
  No account yet? Request a free pilot at [derscanner.com/agents](https://derscanner.com/agents?utm_source=github&utm_medium=agents).

## Install

Replace `YOUR_KEY` with your API token. For an on-premise DerScanner also set
`DERSCANNER_URL=https://your-derscanner.example.com`.

### Claude Code

```bash
claude mcp add --transport stdio --env DERSCANNER_API_KEY=YOUR_KEY derscanner -- npx -y derscanner-mcp@0.1.1
```

Or install the plugin, which adds the `/derscanner:derscanner-scan` command and a scan-fix-verify skill
and asks for the key once (it is stored in your system keychain):

```bash
claude plugin marketplace add DerScanner/derscanner-mcp
claude plugin install derscanner@derscanner
```

### Cursor

Add to `~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json` (one project):

```json
{
  "mcpServers": {
    "derscanner": {
      "command": "npx",
      "args": ["-y", "derscanner-mcp@0.1.1"],
      "env": { "DERSCANNER_API_KEY": "YOUR_KEY" }
    }
  }
}
```

### OpenAI Codex

```bash
codex mcp add derscanner --env DERSCANNER_API_KEY=YOUR_KEY -- npx -y derscanner-mcp@0.1.1
```

or in `~/.codex/config.toml`:

```toml
[mcp_servers.derscanner]
command = "npx"
args = ["-y", "derscanner-mcp@0.1.1"]
env = { DERSCANNER_API_KEY = "YOUR_KEY" }
startup_timeout_sec = 60
```

### GitHub Copilot in VS Code

Add to `.vscode/mcp.json`; VS Code asks for the key and keeps it out of the file:

```json
{
  "inputs": [
    { "type": "promptString", "id": "derscanner-key", "description": "DerScanner API key", "password": true }
  ],
  "servers": {
    "derscanner": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "derscanner-mcp@0.1.1"],
      "env": { "DERSCANNER_API_KEY": "${input:derscanner-key}" }
    }
  }
}
```

### Any other MCP client

Run `npx -y derscanner-mcp@0.1.1` as a stdio server with `DERSCANNER_API_KEY` in its environment.

## Tools

| Tool | What it does |
|---|---|
| `derscanner_scan` | Packs a folder (or takes a zip/jar/apk archive), uploads it to DerScanner, starts static analysis and waits for the result. Returns the scan and project ids and the counts by severity. |
| `derscanner_scan_status` | Status of a scan (queued, running, complete, error) with counts; can wait until it finishes. |
| `derscanner_findings` | Findings of a scan, most severe first: severity, rule, CWE, file, line, description and recommendation. Filters by severity and path; pages with `offset`. |
| `derscanner_summary` | Security score, counts by severity, number of affected files and the top rules. |
| `derscanner_rescan` | Scans the same folder again into the same project and compares with the previous scan: fixed, new and remaining findings. |

Severity levels are `critical`, `medium`, `low` and `info`. Findings marked as false positives in
DerScanner are hidden unless you ask for them.

## What is sent where

- When the agent calls `derscanner_scan` or `derscanner_rescan`, the server packs the folder into a
  zip archive and uploads it to the DerScanner address in `DERSCANNER_URL`
  (`https://cloud.derscanner.com` by default). Nothing else is uploaded and no other host is contacted.
- In a git repository only files that git tracks or would track are packed, so `.gitignore` is
  respected. Outside git, dependency and build folders (`node_modules`, `.venv`, `target`, `dist`
  and similar) are skipped.
- Secret files are never uploaded: `.env` files and their variants, private keys and certificates
  (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa*`...), credential files (`.npmrc`, `.netrc`,
  `.git-credentials`, cloud service-account files, Terraform state) and any small file that contains a
  private key or a cloud secret key. The tool result lists every file skipped for this reason.
- Only folders inside the open workspace can be uploaded: the folders your MCP client reports as
  workspace roots and the folder the server was started in. If neither is known (for example the
  client starts the server from your home folder and does not share its workspace), nothing is
  uploaded until you set `DERSCANNER_ALLOWED_PATHS` to your project folder. The home folder, `/` and
  credential folders such as `~/.ssh` are always refused.
- A single file is accepted only if it is a real source archive (`.zip`, `.jar`, `.war`, `.apk`,
  `.tar`, `.tar.gz`...). Each entry is checked the same way as a folder, and an archive that holds a
  secret file or cannot be checked (encrypted, zip64, 7z, rar) is refused.
- Symbolic links that point outside the folder are not followed, and git runs with repository hooks
  switched off and without the API key in its environment.
- The API key is read from the environment only. It is not written to tool results, logs or error
  messages.
- Scans and their results are stored in your DerScanner account like any other scan and are visible
  in the DerScanner web interface.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `DERSCANNER_API_KEY` | (required) | DerScanner API token. |
| `DERSCANNER_URL` | `https://cloud.derscanner.com` | DerScanner address. `https://` is required except for `localhost`; no user name or password in it. Redirects are not followed. |
| `DERSCANNER_WAIT_MINUTES` | `20` | How long a tool waits for a scan before returning "still running". |
| `DERSCANNER_POLL_SECONDS` | `10` | How often the scan status is checked while waiting (at least 2). |
| `DERSCANNER_MAX_UPLOAD_MB` | `200` | Largest folder size the server will pack and upload. |
| `DERSCANNER_ALLOWED_PATHS` | (empty) | Extra folders that may be uploaded, separated by `:` (`;` on Windows). |

DerScanner needs the scan languages with every scan. The server picks them from file extensions and
keeps those your DerScanner server offers and your account is licensed for; TypeScript files are
scanned with the JavaScript analyzer. Languages that are not available are listed in the tool result
instead of being skipped silently. Pass `languages` (for example `["JAVA","JAVASCRIPT"]`) to choose
them yourself.

## On-premise DerScanner

Set `DERSCANNER_URL` to your DerScanner address, for example `https://derscanner.example.corp`.

If the server uses a self-signed certificate or one from your company's private certificate
authority, give Node.js that CA certificate: save it as a PEM file and set `NODE_EXTRA_CA_CERTS` to
its path in the MCP server's environment, next to `DERSCANNER_API_KEY`:

```json
"env": {
  "DERSCANNER_API_KEY": "YOUR_KEY",
  "DERSCANNER_URL": "https://derscanner.example.corp",
  "NODE_EXTRA_CA_CERTS": "/path/to/company-ca.pem"
}
```

Do not switch certificate checks off (`NODE_TLS_REJECT_UNAUTHORIZED=0`): the API key and your source
code would then go to whoever answers at that address. When the certificate is not trusted, the tool
error says so and names `NODE_EXTRA_CA_CERTS`.

The server does not follow redirects. If your DerScanner address redirects (for example from `http`
to `https`, or to another host name), set `DERSCANNER_URL` to the final address.

## CI and GitHub

The same package has a one-shot mode for pipelines. It writes SARIF 2.1.0 and exits with 1 when
findings at the chosen severity or above remain:

```bash
DERSCANNER_API_KEY=... npx -y derscanner-mcp@0.1.1 ci --path . --sarif derscanner.sarif --fail-on critical
```

Exit codes: `0` passed, `1` findings at `--fail-on` or above, `2` scan or configuration error.
For GitHub Actions use [DerScanner/derscanner-scan-action](https://github.com/DerScanner/derscanner-scan-action),
which also uploads the results to the repository's Security tab.

## Try it

`examples/vulnerable-app` is a tiny Python service with deliberate flaws (SQL injection, OS command
injection, a hardcoded password, a weak hash). Open this repository in your agent and ask:
"Scan examples/vulnerable-app with DerScanner and fix the findings."

## Development

```bash
npm install
npm test        # builds, then runs unit tests and an end-to-end MCP test against a fake DerScanner API
```

## License

MIT. DerScanner itself is a commercial product; see [derscanner.com](https://derscanner.com/?utm_source=github&utm_medium=agents).
