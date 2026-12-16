<div align="center">

# ContextDuty

**The local-first prompt firewall for AI tools.**<br>
Stop secrets and PII from reaching AI assistants, coding agents and AI APIs, before anything leaves your machine.

[![PyPI version](https://img.shields.io/pypi/v/contextduty?label=PyPI)](https://pypi.org/project/contextduty/)
[![Latest release](https://img.shields.io/github/v/release/SHUBHAGYTA24/contextduty?label=release)](https://github.com/SHUBHAGYTA24/contextduty/releases/latest)
[![Total downloads](https://img.shields.io/pepy/dt/contextduty?label=downloads)](https://pepy.tech/projects/contextduty)
[![Monthly downloads](https://img.shields.io/pypi/dm/contextduty?label=downloads)](https://pypistats.org/packages/contextduty)
[![Python versions](https://img.shields.io/pypi/pyversions/contextduty)](https://pypi.org/project/contextduty/)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-ContextDuty-2088FF?logo=github)](https://github.com/marketplace/actions/contextduty-secrets-pii-scan)
[![CI](https://github.com/SHUBHAGYTA24/contextduty/actions/workflows/ci.yml/badge.svg)](https://github.com/SHUBHAGYTA24/contextduty/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13902/badge)](https://www.bestpractices.dev/projects/13902)

[Quick start](#quick-start) · [Documentation](docs/USER_MANUAL.md) · [Live demo](https://huggingface.co/spaces/shubhagyta-24/contextduty) · [Enterprise](ENTERPRISE.md) · [Releases](https://github.com/SHUBHAGYTA24/contextduty/releases) · [Changelog](CHANGELOG.md)

<img src="demo/contextduty-firewall.gif" alt="ContextDuty finding secrets with file:line:col, blocking a git commit, and blocking and masking secrets inside two live Claude Code sessions" width="820">

<sub>Every frame is a real command, including two live Claude Code sessions. Reproduce it with <code>bash demo/firewall_demo.sh</code>.</sub>

</div>

---

## Overview

Developers leak credentials and customer data into AI tools every day: a key pasted into a prompt, a `.env` file indexed by an IDE assistant, a coding agent that runs `cat config.py`. Traditional DLP never sees these flows.

ContextDuty enforces **one policy** everywhere that data can reach a model: your IDE, git, coding agents, MCP tools, AI-API traffic and CI. Detection combines 61 deterministic secret detectors, which also look inside base64, hex and URL-encoded text, with [Microsoft Presidio](https://github.com/microsoft/presidio) for NLP-based PII. Everything runs locally: no SaaS, no telemetry, MIT-licensed.

## Features

- **Coding-agent hooks:** blocks secrets in Claude Code prompts, file reads, writes and shell commands, and masks them in shell and MCP tool output before the model sees them.
- **Transcript scrubbing:** finds and masks secrets that agents already wrote to disk, in session transcripts, memory notes and prompt history.
- **Git pre-commit hook:** stops secrets from entering history and shows exactly where they are (`config.py:2:19  openai_key`).
- **IDE protection:** writes ignore files so 6 AI assistants never index sensitive files.
- **AI-API proxy:** redacts secrets from requests to 21 AI API hosts in flight.
- **MCP server:** gives agents scan and redact tools.
- **CI and GitHub code scanning:** a GitHub Action with PR annotations and SARIF 2.1.0 upload.
- **Policy as code:** one JSON file sets `block`, `warn` or `redact` per detector, with layered org baselines and hash-pinned remote policies.
- **Fleet visibility for teams:** a self-hosted dashboard built on metadata only. Matched values never leave the endpoint.

## Installation

```bash
pip install contextduty
```

Requires Python 3.10+. Optional extras:

| Extra | Adds |
|---|---|
| `contextduty[presidio]` | NLP PII detection: names, organisations, locations (recommended) |
| `contextduty[proxy]` | The HTTPS proxy for AI-API traffic (mitmproxy) |
| `contextduty[all]` | Everything above |

The NLP extras also need spaCy's English model, which isn't on PyPI: run `python -m spacy download en_core_web_sm` once after installing.

## Quick start

From the root of a git repository:

```bash
contextduty init                  # create a .contextduty.json policy
contextduty protect               # hide sensitive files from AI IDE assistants
contextduty install-hooks         # block commits that contain secrets
contextduty agent-hooks install   # enforce the policy inside Claude Code
```

Try it without touching your own code. This runs real scans in a temporary directory:

```bash
contextduty demo
```

## Usage

### Scan and redact

```bash
contextduty scan src/                         # JSON report
contextduty scan src/ --format text           # src/config.py:12:9  aws_key  block
contextduty scan src/ --format sarif > cd.sarif
contextduty scan src/ --nlp                   # add Presidio PII detection
contextduty scan src/ --verify                # check whether found keys are live (opt-in)
contextduty redact --in raw.txt --out clean.txt
```

`scan` exits with `2` when a `block`-mode detector fires, so it works as a gate in any CI system. `--verify` makes one read-only call to the key's own provider (GitHub, OpenAI, Stripe, Slack), never to ContextDuty.

### Coding agents (Claude Code)

```bash
contextduty agent-hooks install                 # this repo: .claude/settings.json
contextduty agent-hooks install --scope user    # every project on this machine
contextduty agent-hooks status
```

| Event | Result |
|---|---|
| A prompt contains a secret | Blocked before it is sent, and not echoed back |
| The agent reads a file with secrets | Denied; the agent is told to ask you |
| The agent writes a secret, or inlines one in a command | Denied, with guidance to use an environment variable |
| Shell or MCP tool output contains a secret | Masked (`<AWS_KEY_1a5d44a2dc>`) before the model sees it |

Hooks can't rewrite prompts, so `redact`-mode findings in prompts are blocked; `warn` findings are logged and allowed. On tool calls, `email` and `phone` default to `warn` unless your policy sets them. If the hook itself fails, the action is allowed with a warning; add `--fail-closed` to block instead. For organisation-wide enforcement through Claude Code's managed settings, see [ENTERPRISE.md](ENTERPRISE.md#pattern-5--managed-claude-code-hooks-org-wide-enforcement).

### Agent transcripts and memory

Coding agents keep what they saw on disk: session transcripts, memory notes, prompt history and file snapshots. A secret that reached an agent before the hooks were installed is still in those files.

```bash
contextduty scrub                 # dry run: Claude Code's files under ~/.claude
contextduty scrub --apply         # mask what it found
contextduty scrub path/to/sessions --apply     # any other agent's files or folders
```

JSON Lines and JSON files stay valid: only string values are rewritten. Files modified in the last 10 minutes are skipped, because an open session may still be writing them. Email addresses and phone numbers are reported but left in place. Reports list paths, detectors and counts only, never values.

### Git pre-commit hook

```bash
contextduty install-hooks       # remove with: contextduty uninstall-hooks
```

```text
[ContextDuty] BLOCKED: config.py
  config.py:1:17  postgres_dsn (block)
  config.py:2:19  openai_key (block)
```

### IDE assistants

```bash
contextduty protect             # also: protect watch | protect status
```

Writes ignore files for Cursor, GitHub Copilot, Codeium / Windsurf, Tabnine, Amazon Q and Sourcegraph Cody.

### AI-API proxy

```bash
pip install 'contextduty[proxy]'
contextduty proxy setup         # one-time: install the local CA and configure the system proxy
contextduty proxy start         # also: stop | status
contextduty proxy start --fail-closed   # block requests it can't inspect
```

Intercepts requests to 21 AI API hosts, including OpenAI, Anthropic, Google Gemini, Azure OpenAI and Mistral, and redacts secrets from request bodies before they leave the machine.

Requests the proxy can't inspect, such as non-JSON bodies, are forwarded with a warning and an audit entry by default; `--fail-closed` blocks them instead. If the proxy stops while it's set as the system proxy, apps that use it can't connect (nothing leaks); `contextduty proxy stop` restores your settings, and `contextduty proxy status` reports the state.

### MCP server

[![contextduty MCP server](https://glama.ai/mcp/servers/SHUBHAGYTA24/contextduty/badges/score.svg)](https://glama.ai/mcp/servers/SHUBHAGYTA24/contextduty)

Listed in the [Glama MCP server directory](https://glama.ai/mcp/servers/SHUBHAGYTA24/contextduty).

```json
{ "mcpServers": { "contextduty": { "command": "contextduty-mcp" } } }
```

Exposes `contextduty_scan_text`, `contextduty_scan` and `contextduty_redact` to any MCP client. To redact the output of *other* MCP servers automatically, use the [agent hooks](#coding-agents-claude-code).

### GitHub Action

Available on the [GitHub Marketplace](https://github.com/marketplace/actions/contextduty-secrets-pii-scan).

```yaml
name: ContextDuty
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # for the code-scanning upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: SHUBHAGYTA24/contextduty@v2.6.0
        with:
          path: .
          policy: .contextduty.json   # optional
          # upload-sarif: "false"     # private repos without GitHub Advanced Security
```

The action annotates findings on the PR, uploads SARIF to **Security → Code scanning**, and fails the job on `block`-mode findings. Outputs: `findings`, `blocked`, `sarif-file`. Reports contain path, line, column, detector and action only: never the matched value or a hash of it.

### Notebooks

```python
from contextduty.notebook import guard, redact

guard(text)            # prints a warning if the text contains secrets or PII
clean = redact(text)   # returns the text with sensitive values masked
```

Works in Jupyter, Colab and Databricks.

## Configuration

Policy lives in `.contextduty.json`; create one with `contextduty init`.

```jsonc
{
  "mode": "redact",                                    // default action: redact | warn | block
  "detectors": ["aws_key", "openai_key", "postgres_dsn", "email"],
  "detector_modes": { "aws_key": "block" },            // per-detector override
  "allow_patterns": { "email": ["@example\\.com$"] },  // known-safe values
  "custom_detectors": { "employee_id": "\\bEMP-[0-9]{6}\\b" },
  "extends": "../policies/org-baseline.json",          // inherit a team baseline
  "decode_encoded": true                               // also scan inside encoded text (default)
}
```

| Mode | Behaviour |
|---|---|
| `redact` | Replace matches with deterministic masks |
| `warn` | Log the finding; don't modify or block |
| `block` | Exit non-zero (CI, pre-commit) or deny the action (agent hooks) |

- **Central policy:** `extends` also accepts `{ "url": "https://…", "sha256": "…" }`. Remote policies must use HTTPS and match the pinned hash.
- **Baselines:** [SOC 2](policies/soc2-baseline.json) and [HIPAA](policies/hipaa-baseline.json) starting points are included.
- **Validation:** `contextduty policy validate` resolves and checks a layered policy.

## Detection

- **61 regex detectors:** cloud and infrastructure keys, VCS and CI tokens, payment, messaging and AI/ML keys, database DSNs, private keys, JWTs, IaC secrets, and PII such as card numbers and SSNs. See [`detectors.py`](src/contextduty/detectors.py).
- **Encoded secrets:** base64, base64url, hex and URL-encoded tokens are decoded (up to two levels deep) and scanned with the same detectors, so `QUtJQ...` is caught like the key it encodes and gets the same mask. Only decodings that produce readable text count, and work is capped per token, per line and per scan. Set `"decode_encoded": false` to turn it off.
- **Partly masked copies:** `partial_secret` flags a value like `sk_live_4eC3****7dc` next to a key name. It is a weak signal, so it defaults to `warn` and never blocks unless your policy sets its mode.
- **NLP PII:** [Microsoft Presidio](https://github.com/microsoft/presidio), with a spaCy fallback, finds names, organisations, locations and dates locally (`--nlp`).
- **Deterministic masks:** the same value always maps to the same mask, so logs stay correlatable without storing secrets.
- **Plugins:** separately installed packages can add detectors through the `contextduty.detectors` entry-point group, with no change to the core.

**Performance:** across 100k prompts, run fully locally, p99 latency is about 13 ms and precision is 1.000. Methodology is in [benchmarks/](benchmarks/README.md).

## Teams and enterprise

A self-hosted collector and fleet dashboard show which endpoints are protected, leaks prevented, top detectors, and commits that bypassed the hook with `--no-verify`. Endpoints report **counts and metadata only**: an allow-list sanitizer drops matched values, file contents and masks before anything is sent.

```bash
contextduty team serve --demo                                   # try it on a synthetic fleet
contextduty team serve --token <secret> --store fleet.jsonl     # self-hosted collector
contextduty team enroll --url https://collector.example.com --token <secret>
```

Deployment patterns, managed Claude Code hooks and rollout guidance are in [ENTERPRISE.md](ENTERPRISE.md).

## How it compares

| | Presidio | ggshield | Cloud DLP | **ContextDuty** |
|---|:-:|:-:|:-:|:-:|
| PII detection | ✅ | — | ✅ | ✅ via Presidio |
| Secret detection | partial | ✅ | ✅ | ✅ |
| Git pre-commit hook | — | ✅ | — | ✅ |
| Coding-agent hooks | — | — | — | ✅ |
| IDE indexing protection | — | — | — | ✅ |
| AI-API traffic redaction | — | — | network / browser | ✅ |
| MCP server | — | — | — | ✅ |
| Runs fully locally | ✅ | — | — | ✅ |
| Open source | ✅ | — | — | ✅ |

Presidio detects PII in text. ContextDuty builds on it and enforces the result wherever data reaches an AI tool.

## Documentation

| Guide | Covers |
|---|---|
| [User manual](docs/USER_MANUAL.md) | Full CLI and configuration reference |
| [Enterprise guide](ENTERPRISE.md) | Fleet rollout, managed settings, CI patterns |
| [Architecture](ARCHITECTURE.md) | How the engine, adapters and proxy fit together |
| [Threat model](THREAT_MODEL.md) | What ContextDuty protects against, and what it doesn't |
| [Changelog](CHANGELOG.md) | Release history |

## Roadmap

- [ ] Cursor and Codex agent hooks
- [ ] VS Code / Cursor extension
- [ ] Managed, per-enterprise team deployment
- [ ] Prometheus metrics endpoint
- [ ] International and domain-specific detector packs

## Contributing

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Commits need a DCO sign-off (`git commit -s`).

```bash
git clone https://github.com/SHUBHAGYTA24/contextduty && cd contextduty
pip install -e ".[dev]"
make check        # lint + tests
```

Found a missing or misfiring detector? [Open an issue](https://github.com/SHUBHAGYTA24/contextduty/issues). To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
