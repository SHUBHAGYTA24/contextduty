# Changelog

All notable changes to ContextDuty are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
ContextDuty uses [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

## [2.6.0] — 2026-12-16

### Added
- **Decode-then-scan.** Base64, base64url, hex and URL-encoded tokens are decoded (up
  to two levels) and scanned with the same detectors, in every path: `scan`, `redact`,
  agent hooks, the proxy, `scrub`, the MCP server and `protect`. An encoded secret is
  reported at the token's location under the matching detector, follows that
  detector's mode and allow-patterns, and gets the same mask as the plain value. Only
  readable decodings count. Cost is capped per token (16–512 characters, entropy
  pre-filter), per line (64 attempts) and per scan (64 KiB budget,
  `CONTEXTDUTY_DECODE_BUDGET`); decodings are cached. Policy key `decode_encoded`
  (default `true`) turns it off.
- **`partial_secret` detector** for partly masked copies next to a key name
  (`api_key = sk_live_4eC3****7dc`). Defaults to `warn` regardless of the global mode.
- Labelled test corpus (`tests/encoded_corpus.py`): 28 planted variants, all found;
  23 lookalikes, no false positives across 4,600 randomized scans.

### Fixed
- `pip install 'contextduty[presidio]'` (and `[nlp]`, `[all]`) failed on PyPI: the
  extras required `en-core-web-sm`, which is published on GitHub, not PyPI. The extras
  now install spaCy only; download the model once with
  `python -m spacy download en_core_web_sm`, as the NLP error message already says.
- When two masked matches overlap, redaction now masks their combined span instead of
  leaving the tail of the shorter one in the output.

### Changed
- **MCP tool definitions rewritten** so agents can pick and call the right tool:
  each description now says what is detected, what comes back, when to use which
  tool, and what is written. They also state that results never include matched
  values (except detectors set to `warn`), that `contextduty_redact` overwrites
  `outputPath`, and that a missing `policyPath` falls back to the default policy.
- MCP tools now declare `outputSchema` (matching their `structuredContent`) and
  annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
- PyPI summary rewritten to say what the tool does.
- 61 detectors (was 60).

### Stats
- 611 tests

---

## [2.5.0] — 2026-12-16

### Added
- **`contextduty scrub`** — finds and masks secrets that AI agents already
  wrote to disk. With no arguments it covers Claude Code's transcripts
  (including subagents and workflows), memory notes, prompt history, file
  snapshots and shell snapshots; given paths, any files or folders. Dry run by
  default; `--apply` rewrites atomically. JSON Lines and JSON stay valid (only
  string values change), files an open session may still be writing are
  skipped, and reports never contain values
- **Proxy fail-closed mode** — `contextduty proxy start --fail-closed` blocks
  AI requests the proxy can't inspect (non-JSON bodies such as Cursor's
  protobuf traffic, malformed JSON, internal errors) with a 403
  `inspection_failed`, instead of forwarding them. Remembered for later starts;
  `--no-fail-closed` switches back
- `proxy status` shows the failure mode and whether the system proxy routes
  traffic through ContextDuty, and exits 1 when the system proxy points at a
  proxy that isn't running

### Fixed
- **Private keys are masked in full.** Redaction worked line by line and the
  key detectors match only the `-----BEGIN … PRIVATE KEY-----` header, so the
  key material on the following lines survived every redaction path:
  `redact`, notebooks, agent hooks, MCP, the proxy and `scrub`. Whole blocks
  (header, body, END line) are now masked as one finding, including keys with
  escaped `\n` in raw JSON, single-line keys and truncated keys. Covers RSA,
  EC, DSA, OpenSSH, PKCS#8 and PGP private keys
- `private_key_block` now also detects `-----BEGIN ENCRYPTED PRIVATE KEY-----`
- **Proxy no longer forwards uninspected requests silently.** In the default
  fail-open mode, requests it can't inspect are now logged as `NOT INSPECTED`,
  shown in the live feed and audited as `proxy_uninspected`; previously they
  passed without a trace, and an internal error passed the request on unchecked
- **`proxy stop` restores the system proxy after a crash.** It used to report
  "No ContextDuty proxy is running" and leave the system proxy pointing at a
  dead port, cutting off apps that use it
- **Foreground `proxy start` cleans up when it exits.** mitmproxy now runs as a
  child process with a PID file, so `proxy status` sees it, and
  `--set-system-proxy` settings are restored on Ctrl+C or a crash

### Changed
- README: release and download badges; GitHub Action pinned to `@v2.5.0`

### Stats
- 501 tests

---

## [2.4.1] — 2026-12-16

### Changed
- **GitHub Action is ready for the Marketplace** — `action.yml` description
  shortened to the Marketplace's 125-character limit; README, ENTERPRISE.md and
  `contextduty demo` now pin `SHUBHAGYTA24/contextduty@v2.4.1`
- **Releases publish without a personal access token** — the Release workflow
  pushes the tag and then starts `publish.yml` on it directly (`RELEASE_PAT` is
  no longer used)

No changes to the scanner, detectors or CLI.

---

## [2.4.0] — 2026-12-15

### Added
- **Claude Code agent hooks** — `contextduty agent-hooks install` registers
  ContextDuty with Claude Code's hook system (project, local or user scope):
  - `UserPromptSubmit`: blocks prompts containing secrets before they are sent,
    without echoing the prompt back into the session
  - `PreToolUse`: denies `Read` of files containing secrets, `Write`/`Edit`/
    `MultiEdit`/`NotebookEdit` that would hardcode a secret, and `Bash`
    commands that inline one
  - `PostToolUse`: redacts secrets from `Bash` output and from **any MCP tool's
    result** before the model sees it
  - Idempotent install that preserves existing settings and user hooks;
    `uninstall` removes only ContextDuty's entries; `status` shows each scope
  - `--print` emits the hooks block for `managed-settings.json` / MDM rollout;
    `--fail-closed` blocks actions if the hook itself errors; `--policy` pins a policy
  - Metadata-only audit entries (`~/.contextduty/audit.jsonl`, `CONTEXTDUTY_AUDIT_LOG`)
    and team-collector events with `tool: "agent"`
  - Robust to stale installs: `local`/`user` scopes pin this installation's absolute
    path; project scope (shared) uses `contextduty` by name and `install` warns if
    the one on PATH is a different version. Unless `--fail-closed`, any hook failure
    (e.g. an old `contextduty` without `agent-hooks`) is non-blocking instead of
    blocking every prompt

- **Finding locations** — every scan now records where each counted finding is
  (`path`, `line`, `column`, `end_column`, `detector`, `action`); JSON output gains
  a `findings` list. Locations never include the matched value or any hash of it
- **`contextduty scan --format text|sarif`** — `path:line:col` lines for humans, and
  SARIF 2.1.0 (validated against the OASIS schema) for GitHub code scanning and
  other SARIF consumers. `--report` writes the chosen format
- **GitHub Action** (`uses: SHUBHAGYTA24/contextduty@…`) — installs ContextDuty,
  annotates each finding on the PR, uploads SARIF to code scanning, and fails on
  block-mode findings; outputs `findings` / `blocked` / `sarif-file`. The repo's
  own scan workflow now runs it from the checkout
- **Pre-commit hook shows `file:line:col`** for every finding, on blocked and
  warning commits (re-run `contextduty install-hooks` to update existing hooks)

### Fixed
- **MCP server answers `ping`** with an empty result, as the MCP spec requires,
  instead of "Method not found" — clients that health-check servers no longer
  see it as broken
- **Pre-commit hook dropped its details:** it captured `scan`'s stderr together
  with its JSON, so the "BLOCKED by policy" line broke parsing — blocked commits
  showed no per-detector breakdown and findings were counted as 0. stderr is now
  kept separate (and shown only on real errors)

- **Directory scans skip version-control metadata** (`.git/`, `.hg/`, `.svn/`) —
  `scan .` no longer reports `.git/config` or reads compressed git objects as text

### Changed
- **Demo is now fully real.** `demo/firewall_demo.sh` replaces the scripted
  `firewall_demo.py`: it runs a scan, a blocked `git commit`, and two live Claude
  Code sessions, and is what the README GIF is recorded from. `contextduty demo`
  now shows `file:line:col` output and real Claude Code hook decisions, and keeps
  its events out of your audit log
- `--format text` aligns the location column
- README: the MCP server section now describes what it does (tools an agent can
  call); automatic redaction of other MCP servers' results comes from the agent hooks
- ENTERPRISE.md: managed Claude Code hooks deployment pattern; refreshed stale
  version pins and limitations

### Stats
- 445 tests

---

## [2.3.0] — 2026-08-01

### Added
- **Detector plugin entry point** — separately-installed packages can contribute
  detectors via the `contextduty.detectors` entry-point group (a zero-argument
  factory returning `list[Detector]`), discovered and merged automatically. Purely
  additive: with no plugin installed, behavior is identical. This is the extension
  point for distributable/premium detector packs.

### Stats
- 412 tests

---

## [2.2.0] — 2026-08-01

### Changed
- **`Development Status` classifier** bumped from `4 - Beta` to
  `5 - Production/Stable` — PyPI now reflects the project's 2.x maturity
- README: added the standard OpenSSF Best Practices badge alongside the Baseline badge

---

## [2.1.0] — 2026-07-31

### Added
- **Team reporting + enrollment** — `contextduty team enroll` writes a `report_to`
  target into a repo's policy; scans and hook events then emit **metadata-only**
  heartbeats to a self-hosted collector (fire-and-forget, flushed at process exit)
- **`--no-verify` bypass detection** — the git post-commit hook observes when the
  pre-commit scan was skipped and reports a metadata-only bypass event to the fleet feed
- **Signed central policy distribution** — `extends` accepts an HTTPS URL with a
  SHA-256 integrity pin (`{"url", "sha256"}`); `http://` is rejected (override with
  `CONTEXTDUTY_ALLOW_INSECURE_POLICY=1`), so a tampered baseline can't loosen rules
- Plain-English team pitch + one-command live demo (`demo/team-pitch.md`, `demo/team_demo.sh`)

### Changed
- README documents the team layer, live-key verification, and signed policy distribution;
  test badge 403 → 407

### Stats
- 407 tests

---

## [2.0.0] — 2026-07-31

Major release: adds a team control plane and hardens detection precision. The
detection **brain remains Microsoft Presidio**; this release deepens the
enforcement fabric around it.

### Added
- **Team layer (self-hosted, metadata-only)** — `contextduty team serve` runs a
  stdlib fleet collector + dashboard showing coverage (live vs. dark endpoints),
  leaks prevented, top detectors, and a bypass feed. Endpoints report **counts and
  metadata only**; the sanitizer allow-lists fields in code so raw values, file
  contents, and masked tokens never leave the developer's machine
- **Opt-in live-key verification** (`contextduty scan --verify`) — a read-only call
  to a credential's *own* provider (GitHub / OpenAI / Stripe / Slack) distinguishes
  active secrets from revoked ones; never phones home to ContextDuty
- **OpenSSF Best Practices Baseline** artifacts (`SECURITY.md` disclosure policy,
  `GOVERNANCE.md`, `THREAT_MODEL.md`, `ARCHITECTURE.md`, `DEPENDENCIES.md`, CLA/DCO)
- Signed releases — Sigstore signatures + CycloneDX SBOM attached to every GitHub Release

### Changed
- **Detection precision** — `credit_card` now requires a valid Luhn checksum,
  `dea_number` requires a valid check digit, and the bare `0x<64 hex>`
  `ethereum_private_key` branch was dropped, cutting false positives
- **Release automation** — version is derived from git tags via setuptools-scm
  (`dynamic = ["version"]`); a one-click Release workflow bumps → tags → publishes to PyPI
- All CodeQL alerts resolved (bounded regex quantifiers, explicit `__all__` exports)

---

## [1.0.0] — 2026-06-24

First stable release. Supersedes the unreleased 0.3.0 work (never published to
PyPI) — everything below ships together as 1.0.0, the first version after 0.2.6.

### Added
- **Microsoft Presidio** as the primary NLP detection backend (spaCy fallback retained) — local, hybrid regex + NLP PII recognition
- **NLP-based PII detection** (`pip install contextduty[nlp]` / `[presidio]`) — catches person names, organisations, locations, dates, and financial entities that regex cannot; context-aware confidence scoring suppresses false positives in code contexts
- **35 new detectors** (total: 60) — full coverage across Cloud/Infra, VCS/CI, Payment, Messaging, AI/ML, Databases, IaC, PII, Healthcare, and Crypto/Web3
- **Audit dashboard v2** — light/dark theme toggle with localStorage persistence, sticky activity table header, detection-method breakdown (Regex vs NLP), top hotspot files chart, client-side filter bar, auto-refresh, JSON API + CSV export
- **Jupyter / Colab / Databricks notebook API** — `guard()`, `redact()`, `scan()` with rich HTML warnings in Jupyter and plain-text fallback in terminals
- **`.ipynb` file scanning** — cell sources, markdown cells, outputs, `display_data`, and `execute_result` blocks all covered
- Local **100k-row NLP benchmark** (`benchmarks/`) measuring latency (p99 ~13 ms) and quality (precision 1.000, F1 0.94 / 0.99 at threshold 0.4)
- Hosted **try-it demo** (Gradio Space, `demo/space/`)

### Changed
- **README fully revamped** — repositioned as a local-first *prompt firewall* built on Presidio, with an honest moat/comparison table (Presidio / GitGuardian / cloud DLP); removed stale and duplicated sections
- Detection brain credited explicitly to Microsoft Presidio; ContextDuty positioned as the enforcement fabric (IDE + git + proxy + MCP + policy), not a new detector
- Dashboard dark theme is now the default; light theme available via toggle
- `_aggregate()` now returns `detection_methods` (regex/nlp split) and `target_totals` (top 10 files by finding count)
- Test count: 258 → 383

### Stats
- 383 tests · 60 built-in detectors · 21 AI API endpoints · 6 AI tool ignore files · 18 CLI commands

---

## [0.2.0] — 2026-05-16

### Added
- **Universal workspace protection** (`contextduty protect`) — one command generates ignore files for 6 AI tools: Cursor, GitHub Copilot, Codeium/Windsurf, Tabnine, Amazon Q, Sourcegraph Cody
- **HTTPS proxy** (`contextduty proxy start`) — intercepts traffic to 21 AI API endpoints, redacts secrets from request bodies in real-time
- **Declarative field walker** — knows where each AI provider puts user content in their JSON; adding a new provider = add field paths, zero code changes
- **Watch mode** (`contextduty protect watch`) — background daemon auto-updates all ignore files when workspace changes
- **Pre-commit hooks** (`contextduty install-hooks`) — blocks commits containing secrets
- **Interactive demo** (`contextduty demo`) — 5-scene walkthrough in 20 seconds
- **Audit dashboard** (`contextduty dashboard`) — local web UI with timeline, detector breakdown, CSV export
- **Per-detector modes** — block on API keys, warn on emails, redact everything else
- **Allow patterns** — whitelist known-safe values per detector
- **20 new detectors** (total: 25) — anthropic_key, openai_key, github_pat, gcp_service_account, huggingface_token, slack_token, stripe_webhook, sendgrid_key, mailchimp_key, npm_token, twilio_sid, azure_storage_key, db_dsn, ssh_private_key, pgp_private_key, private_key_pem, google_oauth_token, jwt, env_secret, aws_secret
- **Enterprise architecture** — centralized config, typed exception hierarchy, NO_COLOR-compliant UI, adapters layer

### Changed
- Restructured into domain packages: `core/`, `ui/`, `adapters/`, `proxy/`
- Policy errors now raise typed `PolicyValidationError`/`PolicyCycleError` (backward-compatible with `ValueError`)
- Engine uses centralized `BINARY_EXTENSIONS` and `SKIP_DIRECTORIES` from config

### Stats
- 258 tests (up from ~30 in v0.1.0)
- 18 CLI commands
- 21 AI API endpoints intercepted
- 6 AI tool ignore files generated

---

## [0.1.0] — 2026-05-02

### Added
- `contextduty scan` — scan a file and emit a JSON findings report
- `contextduty redact` — redact sensitive values and write a clean output file
- `contextduty init` — scaffold a `.contextduty.json` policy file
- `contextduty policy validate` — validate and resolve a layered policy, with optional `--strict` mode
- Five built-in detectors: `email`, `phone`, `api_key`, `aws_key`, `bearer_token`
- Custom detector support via `custom_detectors` in the policy file (regex, no code changes)
- Policy layering via `extends` (string or list of relative paths, cycle detection included)
- Three enforcement modes: `redact`, `warn`, `block`
- Deterministic masking — same input value always produces the same mask token
- MCP stdio server (`contextduty-mcp`) exposing `contextduty_scan` and `contextduty_redact` tools
- SOC 2 and HIPAA compliance policy pack baselines (`policies/`)
- MIT license, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT
