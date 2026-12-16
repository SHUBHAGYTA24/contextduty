# ContextDuty — User Manual

> Complete guide for getting ContextDuty running from scratch, in the correct order.

---

## Prerequisites

- Python 3.10 or later
- pip
- git (for the pre-commit hook)

---

## Step 1 — Install ContextDuty

```bash
pip install contextduty
```

This installs the `contextduty` command and gives you:

- `contextduty scan` — scan files and directories
- `contextduty redact` — write a clean copy with secrets replaced
- `contextduty protect` — generate ignore files for all AI tools
- `contextduty install-hooks` — install git pre-commit hook
- `contextduty dashboard` — local audit UI
- `contextduty-mcp` — MCP server for Claude / Cursor

---

## Step 2 — Go to your project root

**All commands must be run from your project root** — the folder that contains `.git/`.

```bash
cd ~/your-project
```

Running from a subfolder (or a git worktree) will cause `install-hooks` to fail with:
```
Error: No .git directory found at .. Is this a git repo?
```

---

## Step 3 — Create a policy file

```bash
contextduty init
```

Creates `.contextduty.json` in the current directory with sensible defaults:

```json
{
  "mode": "redact",
  "detectors": ["email", "phone", "aws_key", "openai_key", "github_pat", "postgres_dsn"],
  "custom_detectors": {},
  "detector_modes": {},
  "allow_patterns": {}
}
```

**Modes:**

| Mode | What it does |
|---|---|
| `redact` | Replaces matched values with deterministic masks |
| `warn` | Logs findings, does not modify anything |
| `block` | Exits non-zero — use for CI and hard stops in pre-commit |

You can set a different mode per detector:

```json
{
  "mode": "redact",
  "detector_modes": {
    "aws_key": "block",
    "openai_key": "block"
  }
}
```

---

## Step 4 — Try the demo

```bash
contextduty demo
```

Runs through a 20-second walkthrough: fake credentials get scanned, redacted, and a commit gets blocked. Good way to confirm everything is installed correctly.

---

## Step 5 — Protect your workspace from AI tools

```bash
contextduty protect
```

Scans your workspace for files containing secrets and writes ignore files for every major AI coding tool so they never index those files:

| File written | Protects |
|---|---|
| `.cursorignore` | Cursor |
| `.copilotignore` | GitHub Copilot |
| `.codeiumignore` | Codeium / Windsurf |
| `.tabnine_ignore` | Tabnine |
| `.amazonq/ignore` | Amazon CodeWhisperer |
| `.cody/ignore` | Sourcegraph Cody |

Re-run whenever you add new sensitive files. Or run it continuously:

```bash
contextduty protect watch
```

---

## Step 6 — Install the git pre-commit hook

```bash
contextduty install-hooks
```

After this, every `git commit` automatically scans staged files. If secrets are found in `block` mode, the commit is rejected before it touches history.

**Must be run from your project root** (the folder with `.git/`).

To remove:

```bash
contextduty uninstall-hooks
```

---

## Step 7 — Install proxy support (optional)

The HTTPS proxy intercepts all traffic from AI tools (Cursor, Copilot, Claude, etc.) and redacts secrets from prompts in real-time, before they leave your machine.

### 7a — Install proxy dependencies

```bash
pip install 'contextduty[proxy]'
```

This installs mitmproxy (~50 packages, ~100 MB). Only needed for proxy interception.

### 7b — Set up the CA certificate (one-time, per machine)

```bash
contextduty proxy setup
```

Generates a local CA certificate and installs it into your OS trust store. Requires `sudo`. Only needs to be done once.

### 7c — Start the proxy

```bash
contextduty proxy start
```

Output when working correctly:

```
──────────────────────────────────────────────────
  ContextDuty Proxy
──────────────────────────────────────────────────

  Listening on   127.0.0.1:8080
  Intercepting   21 AI API endpoints
  Policy         .contextduty.json
  Failure mode   fail-open (AI requests that can't be inspected are forwarded with a warning; --fail-closed blocks them)

  Press Ctrl+C to stop.
```

Set your system HTTP proxy to `127.0.0.1:8080` or run:

```bash
contextduty proxy start --set-system-proxy
```

When the proxy exits (Ctrl+C, or a crash in foreground mode), it restores your system proxy settings.

### 7d — Choose what happens when a request can't be inspected

Some AI traffic can't be inspected: Cursor sends protobuf rather than JSON, a body can be malformed, or ContextDuty itself can hit an error. By default the proxy is **fail-open**: it forwards those requests, logs `NOT INSPECTED`, shows them in the live feed, and writes a `proxy_uninspected` entry to the audit log.

To block them instead, start **fail-closed**:

```bash
contextduty proxy start --fail-closed       # remembered for later starts
contextduty proxy start --no-fail-closed    # back to fail-open
```

Blocked requests get an HTTP 403 with error code `inspection_failed`. Fail-closed blocks every request to an in-scope AI host that has a non-JSON body, which includes Cursor's chat traffic. Requests with no body, and traffic to hosts that aren't AI APIs, are never affected.

### 7e — If the proxy stops

`contextduty proxy status` shows whether the proxy is running, its failure mode, and whether the system proxy routes traffic through it. It exits with code 1 if the system proxy still points at ContextDuty but the proxy isn't running. In that state, apps that use the system proxy can't connect anywhere: nothing leaks, but nothing works. Fix it by restarting the proxy, or restore your settings:

```bash
contextduty proxy stop      # restores system proxy settings, even after a crash
```

Apps that ignore the system proxy, and apps you haven't pointed at it, are never inspected. Enforcing that every machine routes through an inspection point needs a central gateway: see [ENTERPRISE.md](../ENTERPRISE.md).

---

## Step 7f — Scrub secrets agents already stored (optional)

Coding agents save what they saw: Claude Code keeps session transcripts (including subagents), memory notes, prompt history, file snapshots and shell snapshots under `~/.claude` (or `$CLAUDE_CONFIG_DIR`). A secret that reached an agent before you installed the hooks is still in those files.

```bash
contextduty scrub                       # dry run: report what would be masked
contextduty scrub --apply               # rewrite the files
contextduty scrub path/to/dir --apply   # any files or folders, e.g. another agent's sessions
contextduty scrub --format json         # machine-readable report
```

How it behaves:

- **Dry run by default.** Nothing changes without `--apply`. There are no backups, because a backup would be another copy of the secret.
- **Formats stay valid.** In `.jsonl` and `.json` files only string values are redacted, and unchanged lines keep their exact bytes. This also finds secrets that a plain-text scan misses, such as a key stored right after an escaped newline (`\nAKIA…`).
- **Open sessions are left alone.** Files modified in the last 10 minutes are reported as "skipped, in use", because a running session may still be appending to them. Close the session and run again, or pass `--include-active` (which can lose that session's newest lines). A file that changes while it is being scrubbed is also skipped.
- **Policy.** Uses the built-in policy, or `--policy FILE`. As with the agent hooks, `email` and `phone` are reported but not masked unless your policy sets a mode for them.
- **Output.** Reports show paths, detector names and counts, never values or masks. Each rewritten file gets a `scrub` entry in the audit log.
- **Exit code.** 0, or 1 if a file couldn't be read or written.

Note: masked values in `file-history` snapshots stay masked if you later rewind to that snapshot.

---

## Step 8 — Add to Claude / Cursor as an MCP server (optional)

ContextDuty can run as an MCP server so it intercepts every file or database result that an AI agent reads via tools — before that data enters the prompt.

**For Claude Desktop** — create `~/.claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "contextduty": { "command": "contextduty-mcp" }
  }
}
```

**For Cursor** — create `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "contextduty": { "command": "contextduty-mcp" }
  }
}
```

Restart the app after saving. ContextDuty will scan every tool call response before the AI sees it.

---

## Step 9 — Add to CI/CD (optional)

Create `.github/workflows/contextduty.yml`:

```yaml
name: ContextDuty — secrets & PII scan

on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]

jobs:
  scan:
    name: Scan for secrets and PII
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install ContextDuty
        run: pip install contextduty
      - name: Scan source
        run: contextduty scan src/ --policy .contextduty.json
```

With `"mode": "block"` in your policy, the pipeline fails and the PR cannot merge if secrets are found.

---

## Complete install order (summary)

| Step | Command | Notes |
|---|---|---|
| 1 | `pip install contextduty` | Core install |
| 2 | `cd your-project/` | Must be at project root |
| 3 | `contextduty init` | Creates `.contextduty.json` |
| 4 | `contextduty demo` | Verify install works |
| 5 | `contextduty protect` | Block AI tools from reading secrets |
| 6 | `contextduty install-hooks` | Block secrets from git history |
| 7a | `pip install 'contextduty[proxy]'` | Optional — proxy dependencies |
| 7b | `contextduty proxy setup` | Optional — one-time CA cert (needs sudo) |
| 7c | `contextduty proxy start` | Optional — start HTTPS interception |
| 8a | `pip install 'contextduty[nlp]'` | Optional — NLP PII detection (spaCy) |
| 8b | `python -m spacy download en_core_web_sm` | Optional — download spaCy model (12 MB) |
| 9 | Add MCP config | Optional — intercept AI tool calls |
| 10 | Add CI/CD workflow | Optional — block secrets in PRs |

---

## Scanning and redacting manually

```bash
# Scan a single file
contextduty scan secrets.py

# Scan an entire directory
contextduty scan src/

# Output JSON report
contextduty scan src/ --format json

# Scan with a specific policy
contextduty scan src/ --policy team-policy.json

# Redact a file (original unchanged, clean copy written)
contextduty redact --in secrets.py --out secrets.clean.py
```

---

## NLP-based PII detection (optional)

Install the NLP extra to catch names, organisations, and dates that regex cannot see:

```bash
pip install 'contextduty[nlp]'
python -m spacy download en_core_web_sm
```

Then add `--nlp` to any scan:

```bash
contextduty scan --nlp src/
contextduty scan --nlp --nlp-confidence 0.7 notebook.ipynb
```

NLP findings appear alongside regex findings in the output:

```
🧠 NLP-detected PII:
  • nlp_person: John Smith [confidence: 0.95]
  • nlp_org: Acme Bank [confidence: 0.80]
```

**Context-aware scoring** — confidence is boosted near PII keywords (`patient`, `SSN`, `account`) and suppressed in code contexts (`import`, `def`, `localhost`).

---

## Audit log and dashboard

Every interception can be recorded to a JSONL audit log:

```bash
contextduty scan src/ --audit-log ~/.contextduty/audit.jsonl
```

Open the dashboard to browse findings:

```bash
contextduty dashboard                  # reads ~/.contextduty/audit.jsonl
contextduty dashboard --demo           # try with synthetic data
```

The dashboard shows a **detection method breakdown** (Regex vs NLP share) and **hotspot files** — the files generating the most findings. Use the **light/dark theme toggle** in the top-right corner. The activity table supports live filtering by filename, detector, user, or status.

---

## Custom detectors

Add your own regex patterns to `.contextduty.json`:

```json
{
  "custom_detectors": {
    "employee_id": "\\bEMP-[0-9]{6}\\b",
    "patient_mrn": "\\bMRN-[0-9]{8}\\b",
    "internal_token": "\\bINT-[A-Z0-9]{24}\\b"
  }
}
```

Set a mode per custom detector:

```json
{
  "detector_modes": {
    "patient_mrn": "block"
  }
}
```

---

## Allow patterns

Suppress specific false positives without disabling a whole detector:

```json
{
  "allow_patterns": {
    "email": ["@example\\.com$", "@test\\.internal$"],
    "phone": ["555-0[0-9]{3}"]
  }
}
```

---

## Encoded and partly masked secrets

A secret that has been base64-, hex- or URL-encoded doesn't look like a secret to a
regex, but any model can decode it. ContextDuty decodes such tokens and runs the same
detectors on the result:

| In the text | Found as |
|---|---|
| `creds: QUtJQUlPU0ZPRE5ON0VYQU1QTEU=` | `aws_key` |
| `blob=414b4941494f53464f444e4e374558414d504c45` | `aws_key` |
| `?db=postgres%3A%2F%2Fadmin%3A...` | `postgres_dsn` |
| base64 of base64 of a key | the key's detector (two levels deep at most) |

- A finding points at the encoded token (`file:line:col`), uses the policy mode of the
  detector that matched, and gets the same mask as the plain secret would.
- `allow_patterns` are checked against the decoded value.
- Only decodings that produce readable text count. Hashes, UUIDs, nonces, images and
  other binary data decode to bytes that aren't text, so they are ignored.
- Limits keep it fast on any input: tokens of 16–512 characters, at most 64 decode
  attempts a line, and a budget of 64 KiB of decoding per scan (set
  `CONTEXTDUTY_DECODE_BUDGET` to change it). Past the budget, the rest of that scan is
  matched as plain text only.
- Known limit: a secret split across a line break inside wrapped base64 isn't found
  unless each line decodes on its own (true for standard 76-character MIME lines).

To turn decoding off:

```json
{ "decode_encoded": false }
```

**Partly masked copies.** The `partial_secret` detector flags values like
`api_key = sk_live_4eC3****7dc` or `GITHUB_TOKEN="ghp_R8x...uQi"`: a key name, then a
real prefix and suffix around `****`, `...`, `…`, `••••` or `xxxx`. Masked copies often
mean the full value was shown somewhere else. It is a weak signal, so its default mode is
`warn` (reported, never blocked or changed) whatever your global `mode` is. Set it
explicitly to change that:

```json
{ "detector_modes": { "partial_secret": "block" } }
```

---

## Policy inheritance

Share a baseline policy across all repos:

```json
{
  "extends": "../../policies/org-baseline.json",
  "mode": "block",
  "detector_modes": {
    "email": "warn"
  }
}
```

The repo-level policy overrides the base. Included baselines: `policies/soc2-baseline.json`, `policies/hipaa-baseline.json`.

---

## Troubleshooting

### `install-hooks` fails with "No .git directory found"
You are not in your project root. Run:
```bash
cd /path/to/your/project    # the folder that contains .git/
contextduty install-hooks
```

### `proxy start` fails with `ModuleNotFoundError`
You have not installed the proxy extra. Run:
```bash
pip install 'contextduty[proxy]'
```

### `proxy start` shows "CA cert not installed yet"
Run the one-time setup first:
```bash
contextduty proxy setup     # requires sudo
```

### Proxy starts but AI tool still sends unredacted requests
Your system proxy is not set. Either:
```bash
contextduty proxy start --set-system-proxy
```
Or manually set HTTP/HTTPS proxy to `127.0.0.1:8080` in your OS network settings.

### No internet connection after the proxy stopped
The proxy process ended while your system proxy still pointed at it (for example, a daemon that crashed). Restore your settings:
```bash
contextduty proxy stop
```

### Requests to an AI tool fail with `inspection_failed`
The proxy is running fail-closed and couldn't inspect that tool's requests (for example, Cursor's protobuf traffic). Either accept the block, or switch to fail-open, which forwards them with a warning:
```bash
contextduty proxy stop && contextduty proxy start --no-fail-closed
```

### A detector is producing false positives
Add an allow pattern in `.contextduty.json`:
```json
{
  "allow_patterns": {
    "email": ["@yourdomain\\.com$"]
  }
}
```

---

## Getting help

- [GitHub Issues](https://github.com/SHUBHAGYTA24/contextduty/issues) — bug reports and feature requests
- [CONTRIBUTING.md](../CONTRIBUTING.md) — how to add a detector, AI tool, or API endpoint
- `contextduty --help` — full command reference
- `contextduty <command> --help` — help for a specific command
