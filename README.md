# ContextDuty

> **The local-first prompt firewall — stop secrets and PII from reaching any AI tool, before the prompt ever leaves your machine.**

[![PyPI version](https://img.shields.io/pypi/v/contextduty.svg)](https://pypi.org/project/contextduty/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/SHUBHAGYTA24/contextduty/actions/workflows/ci.yml/badge.svg)](https://github.com/SHUBHAGYTA24/contextduty/actions/workflows/ci.yml)
[![MCP Compatible](https://img.shields.io/badge/MCP-compatible-purple.svg)](https://modelcontextprotocol.io)
[![Tests](https://img.shields.io/badge/tests-445%20passing-brightgreen.svg)](#)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13902/badge)](https://www.bestpractices.dev/projects/13902)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/13902/baseline)](https://www.bestpractices.dev/projects/13902)

**Try it live:** [ContextDuty demo on Hugging Face Spaces](https://huggingface.co/spaces/shubhagyta-24/contextduty) · **Detection brain:** [Microsoft Presidio](https://github.com/microsoft/presidio)

**For teams & enterprises:** metadata-only [fleet dashboard](#teams--fleet-visibility-metadata-only) · centrally-managed signed policy · [deployment guide →](ENTERPRISE.md)

```bash
pip install contextduty
contextduty protect          # stop all AI tools from indexing your secrets
contextduty install-hooks    # block commits that contain secrets
contextduty agent-hooks install   # stop secrets in Claude Code prompts, reads & commands
```

![ContextDuty live: scan with file:line:col, a blocked git commit, and real Claude Code sessions — a prompt with a key blocked, `cat .env` output masked](demo/contextduty-firewall.gif)

> **Every frame above is a real command** — including two live Claude Code sessions.
> Reproduce it: `bash demo/firewall_demo.sh` · or run the 30-second built-in tour: `contextduty demo`.
> Presidio detects PII in a string; ContextDuty **enforces** it — in your commits,
> inside the agent loop, on the wire.

### New in 2.4

- **Claude Code hooks** — `contextduty agent-hooks install` blocks secrets in prompts, file reads, writes and shell commands, and masks them in shell and **MCP tool output** before the model sees it. [→](#coding-agents--claude-code-hooks)
- **Exact locations + SARIF** — every finding now has `file:line:col`; `--format text|sarif`; and the repo is a **GitHub Action** that annotates PRs and uploads to code scanning. [→](#ci--github-code-scanning)
- **Pre-commit hook shows where** — blocked commits list `config.py:2:19  openai_key (block)` (and a bug that hid the hook's details is fixed).
- MCP server answers `ping`; directory scans skip `.git/`. Full list in the [changelog](CHANGELOG.md).

**Contents:** [Why](#why) · [What it is](#what-it-is-and-what-it-isnt) · [Enforcement surfaces](#the-six-enforcement-surfaces) · [Quick start](#quick-start) · [Detection](#detection) · [Policy](#policy) · [Coding agents](#coding-agents--claude-code-hooks) · [Teams](#teams--fleet-visibility-metadata-only) · [Commands](#commands) · [Roadmap](#roadmap)

---

## Why

By 2026, **34.8% of data developers paste into AI tools is sensitive** (Cyberhaven). A secret leaks the moment it's typed into a prompt — long before it ever reaches a repo. Traditional DLP can't see that flow, and enterprise AI plans don't stop an engineer pasting a key into Cursor.

ContextDuty closes every door a developer leaks through — the IDE, a git commit, what you type into a coding agent, live AI-API traffic, and MCP tool calls — with **one install, one policy, zero cloud**.

## What it is (and what it isn't)

ContextDuty is **not** a new PII detector. Detection is hard and already solved — so the NLP layer is powered by **[Microsoft Presidio](https://github.com/microsoft/presidio)** (with a spaCy fallback), plus 60 deterministic regex detectors for secrets.

ContextDuty is the **enforcement fabric around that detection**: it wires it into the places developers actually leak — git, the IDE, coding agents, AI-API traffic and MCP, governs everything with a portable block/warn/redact policy, and runs **100% locally** — no data leaves your machine, no SaaS, MIT-licensed.

> **Presidio is the brain. ContextDuty is the firewall.**

| | Microsoft Presidio | GitGuardian `ggshield` | Cloud DLP (Aona/Lasso/Nightfall) | **ContextDuty** |
|---|---|---|---|---|
| PII detection | ✅ (we use it) | ❌ | ✅ | ✅ via Presidio |
| Secret detection | partial | ✅ (secrets only) | ✅ | ✅ 60 detectors |
| Git pre-commit hook | ❌ | ✅ | ❌ | ✅ |
| IDE indexing block (`.cursorignore`…) | ❌ | ❌ | ❌ | ✅ |
| Live HTTPS proxy over AI-API traffic | ❌ | ❌ | network/browser | ✅ |
| MCP server | ❌ | ❌ | ❌ | ✅ |
| Coding-agent hooks (prompt / read / write / shell) | ❌ | ❌ | ❌ | ✅ Claude Code |
| Portable block/warn/redact policy | operators only | limited | cloud console | ✅ one JSON, all surfaces |
| Local-first — nothing leaves the machine | ✅ | cloud engine | ❌ SaaS | ✅ |
| Fleet visibility without shipping content | ❌ | partial (cloud) | ❌ raw data in SaaS | ✅ metadata-only |
| Open-source | ✅ | ❌ | ❌ | ✅ MIT |

---

## The six enforcement surfaces

```mermaid
flowchart LR
    WS["🗂️ Your workspace\n.env · keys/ · config"] --> CD

    subgraph CD["ContextDuty — 60 regex detectors + Presidio NLP"]
        L1["IDE ignore files"]
        L2["git pre-commit hook"]
        L3["HTTPS proxy (21 AI APIs)"]
        L4["MCP server"]
        L5["CI / CD"]
        L6["Coding-agent hooks"]
    end

    CD --> AI["✅ AI tools protected\nCursor · Copilot · Claude · Windsurf · Cody · Amazon Q · …"]
```

| Surface | What it does | Command |
|---|---|---|
| **IDE ignore** | Generates ignore files for 6 AI tools so secrets are never indexed | `contextduty protect` |
| **Git hook** | Pre-commit scan blocks secrets from entering history | `contextduty install-hooks` |
| **HTTPS proxy** | Intercepts 21 AI API hosts, redacts secrets from request bodies in-flight | `contextduty proxy start` |
| **MCP server** | Scan/redact tools an agent can call on text and files | `contextduty-mcp` |
| **Agent hooks** | Blocks secrets in Claude Code prompts, file reads, writes and shell commands; redacts command and MCP tool output before the model sees it | `contextduty agent-hooks install` |
| **CI/CD** | Policy-as-code gate — block-mode findings fail the build, with file:line annotations and SARIF for GitHub code scanning | [GitHub Action](#ci--github-code-scanning) · `contextduty scan src/` |

---

## Quick start

```bash
pip install contextduty          # core (regex detectors, hooks, CLI)
cd your-project/                 # run from your git root

contextduty init                 # create .contextduty.json policy
contextduty protect              # write ignore files for all 6 AI tools
contextduty install-hooks        # block secret-bearing commits
contextduty agent-hooks install  # enforce the same policy inside Claude Code
contextduty demo                 # 30-second tour, runs real scans in a temp dir

# Optional extras
pip install 'contextduty[presidio]'   # NLP PII detection (recommended)
pip install 'contextduty[proxy]'      # live HTTPS interception
```

Scan or redact anything:

```bash
contextduty scan src/                          # JSON: counts + every finding's file/line/column
contextduty scan src/ --format text            # src/config.py:12:9  aws_key  block
contextduty scan src/ --format sarif > cd.sarif   # SARIF 2.1.0 for code scanning
contextduty scan --nlp src/                    # add Presidio NLP PII detection
contextduty redact --in raw.txt --out clean.txt
```

---

## Detection

**60 built-in regex detectors** across Cloud/Infra, VCS/CI, Payment, Messaging, AI/ML, Databases, Generic secrets, IaC, PII, Healthcare, and Crypto/Web3 — including `aws_key`, `github_pat`, `stripe_secret`, `openai_key`, `postgres_dsn`, `ssh`/`pgp` keys, `credit_card`, `ssn`, `jwt_token`, and more. See [`detectors.py`](src/contextduty/detectors.py) for the full list.

**Presidio NLP** catches unstructured PII regex can't — person names, organizations, locations, dates — running entirely locally:

```bash
pip install 'contextduty[presidio]'
python -m spacy download en_core_web_sm
contextduty scan --nlp src/
```

**Live-key verification** (`--verify`, opt-in) — for the keys that support it (GitHub, OpenAI, Stripe, Slack), ContextDuty can make a single read-only call to the credential's *own* provider to tell an active secret from a revoked one, so you triage the real leaks first. It never phones home to ContextDuty — the check goes straight to the issuer.

```bash
contextduty scan --verify src/config.py   # 🔴 LIVE vs ⚪ inactive per finding
```

**Deterministic masks:** `AKIAIOSFODNN7EXAMPLE` always becomes `<AWS_KEY_1a5d44a2dc>` — same value, same mask, everywhere — so audit logs stay correlatable without storing raw secrets.

**Custom detectors** (no code, no redeploy):

```json
{ "custom_detectors": { "employee_id": "\\bEMP-[0-9]{6}\\b" } }
```

**Detector plugins** (for packaged, distributable detector sets) — a separately
installed package can contribute detectors without editing the core, by
registering a factory under the `contextduty.detectors` entry-point group:

```toml
# in the plugin package's pyproject.toml
[project.entry-points."contextduty.detectors"]
my_pack = "my_package.detectors:load"   # load() -> list[Detector]
```

They're discovered automatically and merged with the built-ins. With no plugin
installed, behavior is unchanged.

> 📊 **Benchmarked:** 100k prompts, fully local — p99 latency ~13 ms, precision 1.000, F1 0.94 (0.99 at threshold 0.4). See [benchmarks/README.md](benchmarks/README.md).

---

### CI & GitHub code scanning

The repo is also a GitHub Action. It annotates every finding on the PR diff, uploads SARIF to the **Security → Code scanning** tab, and fails the job when a `block`-mode detector fires:

```yaml
# .github/workflows/contextduty.yml
name: ContextDuty
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # for the code-scanning upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: SHUBHAGYTA24/contextduty@v2.4.0
        with:
          path: .                    # file or directory
          policy: .contextduty.json  # optional
          # upload-sarif: "false"    # private repos without GitHub Advanced Security
```

Outputs: `findings`, `blocked`, `sarif-file`. Reports contain only path, line, column, detector and policy action — never the matched value or any hash of it — so they're safe to upload. Exit codes for any other CI: `0` clean or non-blocking findings, `2` blocked.

---

## Policy

```jsonc
{
  "mode": "redact",                                  // redact | warn | block
  "detectors": ["email", "aws_key", "openai_key", "postgres_dsn"],
  "detector_modes": { "aws_key": "block" },          // per-detector override
  "allow_patterns": { "email": ["@example\\.com$"] },// known-safe values
  "extends": "../../policies/org-baseline.json"      // team baseline + repo override
}
```

| Mode | Behavior |
|---|---|
| `redact` | Replace matches with deterministic masks |
| `warn` | Log findings, don't modify or block |
| `block` | Exit non-zero — for CI and pre-commit hard stops |

Compliance baselines included: [`policies/soc2-baseline.json`](policies/soc2-baseline.json), [`policies/hipaa-baseline.json`](policies/hipaa-baseline.json).

**Central policy distribution** — `extends` also takes an HTTPS URL, so every repo can inherit one org baseline from a single source of truth. Remote policies are integrity-pinned with a SHA-256 hash and plain `http://` is rejected, so a tampered or man-in-the-middled baseline can't silently loosen everyone's rules:

```jsonc
{ "extends": { "url": "https://policies.acme.com/org-baseline.json",
               "sha256": "9f2c…" } }
```

---

## Notebooks, MCP & dashboard

**Jupyter / Colab / Databricks** — one import, zero config:

```python
from contextduty.notebook import guard, redact
guard("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")  # prints a warning
clean = redact("db = postgres://admin:secret@prod:5432/app")               # → <POSTGRES_DSN_…>
```

**MCP server** — gives an agent `scan_text` / `scan` / `redact` tools it can call on content before using it. (To redact *other* MCP servers' results automatically, use the [agent hooks](#coding-agents--claude-code-hooks).)

```json
{ "mcpServers": { "contextduty": { "command": "contextduty-mcp" } } }
```

**Audit dashboard** — local web UI, all data stays on your machine:

```bash
contextduty dashboard --demo   # synthetic data
contextduty dashboard          # reads ~/.contextduty/audit.jsonl
```

---

## Coding agents — Claude Code hooks

The git hook and the proxy never see what you **type** into an agent, or what the agent **reads and runs** on its own. Claude Code's [hooks](https://code.claude.com/docs/en/hooks) do, so ContextDuty plugs the same policy into them:

```bash
contextduty agent-hooks install            # this repo → .claude/settings.json (commit it to cover the team)
contextduty agent-hooks install --scope user   # every project on this machine
contextduty agent-hooks status
```

| When | What happens |
|---|---|
| You submit a prompt containing a secret | Blocked before it is sent — and the prompt isn't echoed back into the session |
| The agent reads a file containing secrets | Read denied; the agent is told to ask you instead |
| The agent writes a secret into a file, or inlines one in a shell command | Denied, with "use an environment variable" guidance |
| A shell command or **any MCP tool** returns a secret | Redacted to a deterministic `<DETECTOR_…>` mask before the model sees it |

Policy semantics: a hook can allow or deny a prompt but can't rewrite it, so `redact`-mode findings are blocked like `block` ones; `warn` findings are logged and allowed. On tool calls, `email` and `phone` default to `warn` (they're in every `pyproject.toml`, `git log` and commit trailer) unless your policy sets them explicitly — prompts get the policy exactly as written. Every decision is logged, metadata only, to `~/.contextduty/audit.jsonl` (`CONTEXTDUTY_AUDIT_LOG=off` to disable) and reported to your [team collector](#teams--fleet-visibility-metadata-only) if enrolled. A hook call takes ~0.1 s. If the hook itself fails (e.g. ContextDuty was uninstalled), the action is allowed with a warning; add `--fail-closed` to block instead. `--scope local`/`user` pin the absolute path of the install you ran it from; the shared project scope calls `contextduty` from PATH, so keep that up to date.

For fleets, `contextduty agent-hooks install --print` emits the hooks block for Claude Code's `managed-settings.json`, which users can't override — see [ENTERPRISE.md](ENTERPRISE.md#pattern-5--managed-claude-code-hooks-org-wide-enforcement).

---

## Teams — fleet visibility, metadata only

Everything above runs per-developer. For a team, ContextDuty adds a **self-hosted control plane** that answers "is the whole fleet actually protected?" — *without ever collecting the sensitive data itself*.

Each endpoint reports only **counts and metadata** — how many secrets were caught, which detectors fired, whether the pre-commit hook was bypassed with `--no-verify` — never the matched values, file contents, or masked tokens. The sanitizer allow-lists a fixed set of fields and drops everything else, so the metadata-only guarantee is enforced in code, not policy.

```bash
contextduty team serve --demo         # spin up the fleet dashboard on a synthetic fleet
contextduty team serve --token <secret> --store fleet.jsonl   # real, self-hosted collector
contextduty team enroll --url https://collector.acme.com --token <secret>   # point a repo at it
```

The dashboard shows **coverage** (which endpoints are live vs. dark >24h), **leaks prevented**, **top detectors**, and a **bypass feed** of `--no-verify` commits. It's single-tenant and self-hosted today; the roadmap is a managed, per-enterprise deployment. Because it's metadata-only, it gives security teams fleet oversight that cloud DLP can't — no source code or secrets ever leave the developer's machine.

---

## Commands

| Command | Description |
|---|---|
| `contextduty protect [watch\|status]` | Write/auto-update ignore files for all 6 AI tools |
| `contextduty install-hooks` / `uninstall-hooks` | Manage the git pre-commit hook |
| `contextduty agent-hooks [install\|uninstall\|status]` | Enforce the policy inside Claude Code (prompts, reads, writes, shell, MCP output) |
| `contextduty proxy [setup\|start\|stop\|status]` | Manage the HTTPS interception proxy |
| `contextduty scan <file\|dir> [--format json\|text\|sarif] [--nlp] [--verify]` | Scan; report each finding's file/line/column (`--verify` checks if found keys are live). Exit 2 if blocked |
| `contextduty redact --in <f> --out <f>` | Write a redacted copy |
| `contextduty dashboard` / `report` | Audit dashboard / log summary |
| `contextduty team serve [--demo]` | Self-hosted fleet dashboard (metadata-only) — try `--demo` |
| `contextduty team enroll --url <u>` | Point this repo's policy at a team collector |
| `contextduty policy validate` | Validate and resolve a layered policy |
| `contextduty init` | Create a default `.contextduty.json` |
| `contextduty demo` | 30-second walkthrough: real scan, redaction, blocked commit and Claude Code hook decisions in a temp dir |

---

## Local development

```bash
git clone https://github.com/SHUBHAGYTA24/contextduty
cd contextduty
pip install -e ".[dev]"
make check    # format + lint + tests
```

Architecture: `engine.py` (scan/redact), `detectors.py` (60 patterns), `policy.py` (layered policy), `nlp/` (Presidio + spaCy), `proxy/` (mitmproxy field-walker), `adapters/ide.py` (AI tool registry), `dashboard.py` (audit UI). See [docs/USER_MANUAL.md](docs/USER_MANUAL.md).

## Roadmap

- [x] 60 detectors · git hook · MCP · HTTPS proxy (21 APIs) · 6 IDE ignore files
- [x] Presidio NLP PII detection · notebook API · audit dashboard · policy layering
- [x] Local 100k-row latency/quality benchmark · hosted demo Space
- [x] Team layer — self-hosted, metadata-only fleet dashboard · `--no-verify` bypass detection
- [x] Opt-in live-key verification · signed (HTTPS + SHA-256) central policy distribution
- [ ] Managed, per-enterprise team deployment
- [x] Claude Code hooks — prompts, file reads, writes, shell commands, MCP output
- [ ] Cursor / Codex agent hooks
- [ ] VS Code / Cursor extension
- [x] File/line locations, text + SARIF output, GitHub Action with code-scanning upload
- [ ] Prometheus metrics endpoint
- [ ] International + domain-specific detector packs

## License

MIT. Built on [Microsoft Presidio](https://github.com/microsoft/presidio). Issues and PRs welcome — [open an issue](https://github.com/SHUBHAGYTA24/contextduty/issues) if a detector is missing or misfiring.
