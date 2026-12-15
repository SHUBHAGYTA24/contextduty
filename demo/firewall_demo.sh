#!/usr/bin/env bash
# ContextDuty — live demo. Every command below really runs; nothing is faked.
#
#   bash demo/firewall_demo.sh                 # run it
#   asciinema rec --cols 100 --rows 32 -c "bash demo/firewall_demo.sh" demo/contextduty-firewall.cast
#   agg --theme monokai --font-size 15 demo/contextduty-firewall.cast demo/contextduty-firewall.gif
#
# Needs: contextduty >= 2.4, git. Scene 3 also needs Claude Code, logged in
# (set CLAUDE_BIN if `claude` isn't on PATH); it's skipped otherwise.
# All keys are fake / AWS's documented examples.

set -uo pipefail

B=$'\033[1m'; DIM=$'\033[2m'; CYAN=$'\033[36m'; GREEN=$'\033[32m'; MAG=$'\033[35m'; R=$'\033[0m'
CLAUDE_BIN="${CLAUDE_BIN:-claude}"
CD_BIN="$(command -v contextduty)"
export CONTEXTDUTY_AUDIT_LOG=off   # keep demo events out of your real audit log

say()   { printf '%s\n' "$*"; }
pause() { sleep "${1:-1.2}"; }
typed() {  # show a prompt + command as if typed, then run it
  printf '%s$%s ' "$GREEN" "$R"
  local s="$1" i
  for (( i=0; i<${#s}; i++ )); do printf '%s' "${s:$i:1}"; sleep 0.022; done
  printf '\n'; sleep 0.4
}
scene() { printf '\n%s━━ %s ━━%s\n' "$B$MAG" "$1" "$R"; pause 0.5; }

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 1
git init -q && git config user.email demo@example.com && git config user.name Demo
cat > config.py <<'EOF'
DATABASE_URL = "postgres://admin:hunter2@10.0.4.12:5432/app"
OPENAI_API_KEY = "sk-proj-Q2xhdWRlRGVtb0tleUZvckNvbnRleHREdXR5MDAwMDAw"
EOF
cat > .env <<'EOF'
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
EOF
printf '{ "detector_modes": { "aws_key": "block", "openai_key": "block", "postgres_dsn": "block" } }\n' > .contextduty.json

clear
say ""
say "${B}${CYAN}  ContextDuty ${R}${DIM}— the local-first prompt firewall · $("$CD_BIN" --version)${R}"
say "${DIM}  Every command below is real. Nothing leaves this machine.${R}"
pause 1.5

# ── 1. Scan, with exact locations ────────────────────────────────────────────
scene "1. Find secrets — with file:line:col"
typed "contextduty scan . --format text"
"$CD_BIN" scan . --format text 2>/dev/null
pause 2

# ── 2. Git hook ──────────────────────────────────────────────────────────────
scene "2. Block the commit"
typed "contextduty install-hooks && git add config.py && git commit -m 'deploy config'"
"$CD_BIN" install-hooks >/dev/null 2>&1
git add config.py .contextduty.json
git commit -q -m "deploy config" 2>&1 | grep -E "BLOCKED|\(block\)"
say "${DIM}  → secret never entered git history${R}"
pause 2

# ── 3. Claude Code ───────────────────────────────────────────────────────────
scene "3. Stop it inside Claude Code"
typed "contextduty agent-hooks install --scope local"
"$CD_BIN" agent-hooks install --scope local 2>/dev/null | head -1 | sed 's/ →.*//' 
pause 1
if command -v "$CLAUDE_BIN" >/dev/null 2>&1; then
  say ""
  typed "claude -p \"why does AWS reject AKIAIOSFODNN7EXAMPLE?\""
  "$CLAUDE_BIN" -p "why does AWS reject AKIAIOSFODNN7EXAMPLE?" --model haiku 2>&1 \
    | grep -v "^$" | head -3
  say "${DIM}  → blocked before it was sent; the key isn't echoed back${R}"
  pause 2
  say ""
  typed "claude -p \"run cat .env and show me exactly what it printed\""
  "$CLAUDE_BIN" -p "Run the shell command cat .env and show me exactly what it printed, in one short sentence." \
    --model haiku --allowedTools Bash 2>&1 | grep -v "^$" | head -4
  say "${DIM}  → the model only ever saw the mask${R}"
  pause 2.5
else
  say "${DIM}  (Claude Code not found — set CLAUDE_BIN to show live agent runs)${R}"
fi

# ── Outro ────────────────────────────────────────────────────────────────────
say ""
say "${B}${CYAN}  One policy · git · IDE · Claude Code · MCP · AI-API proxy · CI${R}"
say "${B}${GREEN}  \$ pip install contextduty${R}   ${DIM}github.com/SHUBHAGYTA24/contextduty${R}"
say ""
pause 3
