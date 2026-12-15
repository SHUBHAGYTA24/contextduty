# ruff: noqa: E501
"""Git hook installation and pre-commit scanning for ContextDuty.

Usage:
    contextduty install-hooks [--audit-log <path>] [--policy <path>]

This writes a git pre-commit hook to .git/hooks/pre-commit that:
1. Gets all staged files from git (text files only)
2. Scans each one against your ContextDuty policy
3. Blocks the commit if any file has findings in block mode
4. Optionally appends to an audit log

The hook is written as a shell script that calls contextduty directly,
so it works even if the engineer switches Python virtualenvs.

Also supports the pre-commit framework (https://pre-commit.com) via
the hooks definition at .pre-commit-hooks.yaml.
"""

from __future__ import annotations

import stat
import sys
from pathlib import Path

__all__ = [
    "install_git_hook",
    "uninstall_git_hook",
    "write_pre_commit_hooks_yaml",
    "pre_commit_entrypoint",
]

# The shell script written to .git/hooks/pre-commit
_HOOK_TEMPLATE = """\
#!/usr/bin/env bash
# ContextDuty pre-commit hook
# Installed by: contextduty install-hooks
# To uninstall: rm .git/hooks/pre-commit
#
# Scans all staged text files against your ContextDuty policy.
# Blocks the commit if any file has findings in block mode.
# Edit CONTEXTDUTY_POLICY and CONTEXTDUTY_AUDIT_LOG below to customise.

set -uo pipefail

CONTEXTDUTY_POLICY="{policy}"
CONTEXTDUTY_AUDIT_LOG="{audit_log}"

# Require contextduty to be installed
if ! command -v contextduty &>/dev/null; then
  echo "[ContextDuty] contextduty not found in PATH."
  echo "  Run: pip install contextduty"
  exit 1
fi

# Get staged files — text files only, skip deleted files
STAGED=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null || true)

if [ -z "$STAGED" ]; then
  exit 0
fi

BLOCKED=0
FINDINGS=0

# Print one "file:line:col  detector (action)" line per finding. The scan ran on
# a temp copy of the staged blob, so the reported path is replaced by $CD_FILE.
# Falls back to per-detector counts for older contextduty versions.
CD_DETAILS='
import json, os, sys
try:
    d = json.loads(sys.stdin.read())
except Exception:
    sys.exit(0)
name = os.environ.get("CD_FILE", "?")
found = d.get("findings") or []
for f in found:
    print("  {{}}:{{}}:{{}}  {{}} ({{}})".format(name, f["line"], f["column"], f["detector"], f["action"]))
if not found:
    for det, count in d.get("detector_counts", {{}}).items():
        print("  {{}}: {{}} finding(s)".format(det, count))
for det in d.get("blocked_by", []):
    print("  -> {{}} is set to block mode".format(det))
'

while IFS= read -r file; do
  # Scan the STAGED content, not the working-tree file, so that partially
  # staged changes (git add -p) are checked exactly as they will be committed.
  STAGED_BLOB=$(mktemp)
  if ! git show ":$file" > "$STAGED_BLOB" 2>/dev/null; then
    rm -f "$STAGED_BLOB"
    continue
  fi

  # Skip binary files (inspect the staged blob)
  if ! file "$STAGED_BLOB" 2>/dev/null | grep -qE "text|JSON|CSV|XML|script"; then
    rm -f "$STAGED_BLOB"
    continue
  fi

  SCAN_ARGS=("$STAGED_BLOB")
  if [ -f "$CONTEXTDUTY_POLICY" ]; then
    SCAN_ARGS+=(--policy "$CONTEXTDUTY_POLICY")
  fi
  if [ -n "$CONTEXTDUTY_AUDIT_LOG" ]; then
    SCAN_ARGS+=(--audit-log "$CONTEXTDUTY_AUDIT_LOG")
  fi

  # Keep stderr out of OUTPUT: it carries a "BLOCKED by policy" line that would
  # break the JSON parsing below. Show it only for real errors (exit != 0/2).
  SCAN_ERR=$(mktemp)
  OUTPUT=$(contextduty scan "${{SCAN_ARGS[@]}}" 2>"$SCAN_ERR"); EXIT_CODE=$?
  if [ "$EXIT_CODE" -ne 0 ] && [ "$EXIT_CODE" -ne 2 ]; then
    cat "$SCAN_ERR" >&2
  fi
  rm -f "$STAGED_BLOB" "$SCAN_ERR"

  # Parse findings_count from JSON output
  COUNT=$(echo "$OUTPUT" | python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d.get('findings_count',0))" 2>/dev/null || echo "0")
  FINDINGS=$((FINDINGS + COUNT))

  if [ "$EXIT_CODE" -ne 0 ]; then
    echo ""
    echo "[ContextDuty] BLOCKED: $file"
    echo "$OUTPUT" | CD_FILE="$file" python3 -c "$CD_DETAILS" 2>/dev/null || true
    BLOCKED=1
  elif [ "$COUNT" -gt 0 ]; then
    echo "[ContextDuty] WARNING: $file — $COUNT finding(s) (not blocked by current policy)"
    echo "$OUTPUT" | CD_FILE="$file" python3 -c "$CD_DETAILS" 2>/dev/null || true
  fi
done <<< "$STAGED"

if [ "$BLOCKED" -eq 1 ]; then
  echo ""
  echo "╔══════════════════════════════════════════════════════════════╗"
  echo "║  ContextDuty blocked this commit.                           ║"
  echo "║                                                              ║"
  echo "║  Sensitive values were found in staged files.               ║"
  echo "║  Remove or redact them before committing.                   ║"
  echo "║                                                              ║"
  echo "║  To redact a file:                                          ║"
  echo "║    contextduty redact --in <file> --out <file>              ║"
  echo "║                                                              ║"
  echo "║  To bypass (NOT recommended):                               ║"
  echo "║    git commit --no-verify                                   ║"
  echo "╚══════════════════════════════════════════════════════════════╝"
  exit 1
fi

if [ "$FINDINGS" -gt 0 ]; then
  echo "[ContextDuty] $FINDINGS finding(s) noted (warn mode — commit allowed)"
fi

# Record the tree this hook approved so the post-commit hook can detect a
# later --no-verify bypass (which skips this hook entirely).
git write-tree > "$(git rev-parse --git-dir)/contextduty-approved-tree" 2>/dev/null || true

exit 0
"""

# Post-commit hook — runs even with `git commit --no-verify`, so it can observe
# when the pre-commit scan was skipped and emit a metadata-only bypass event.
_POST_COMMIT_TEMPLATE = """\
#!/usr/bin/env bash
# ContextDuty post-commit hook
# Installed by: contextduty install-hooks
# Detects when the pre-commit scan was bypassed (git commit --no-verify) and
# reports a metadata-only bypass event to the team collector (if configured).

set -uo pipefail

CONTEXTDUTY_POLICY="{policy}"
command -v contextduty &>/dev/null || exit 0

GIT_DIR=$(git rev-parse --git-dir 2>/dev/null || echo ".git")
MARKER="$GIT_DIR/contextduty-approved-tree"
HEAD_TREE=$(git rev-parse "HEAD^{{tree}}" 2>/dev/null || echo "")
APPROVED=$(cat "$MARKER" 2>/dev/null || echo "")

if [ -n "$HEAD_TREE" ] && [ "$HEAD_TREE" != "$APPROVED" ]; then
  # The pre-commit hook did not approve this exact tree → it was skipped.
  REPO=$(basename "$(git rev-parse --show-toplevel 2>/dev/null || echo repo)")
  ARGS=(team report-bypass --repo "$REPO")
  if [ -f "$CONTEXTDUTY_POLICY" ]; then
    ARGS+=(--policy "$CONTEXTDUTY_POLICY")
  fi
  contextduty "${{ARGS[@]}}" >/dev/null 2>&1 || true
fi
exit 0
"""

_PRE_COMMIT_HOOKS_YAML = """\
# .pre-commit-hooks.yaml
# ContextDuty hook for use with https://pre-commit.com
#
# Add to your .pre-commit-config.yaml:
#
#   repos:
#     - repo: https://github.com/SHUBHAGYTA24/contextduty
#       rev: v1.0.0  # replace with the latest tag
#       hooks:
#         - id: contextduty-scan
#
- id: contextduty-scan
  name: ContextDuty — scan for secrets and PII
  description: Scans staged files for sensitive data before commit.
  entry: contextduty-pre-commit
  language: python
  types: [text]
  pass_filenames: true
  additional_dependencies: []
"""


def install_git_hook(
    repo_root: Path,
    policy_path: str = ".contextduty.json",
    audit_log: str = "",
) -> Path:
    """Write the pre-commit hook to .git/hooks/pre-commit.

    Returns the path to the installed hook.
    Raises FileNotFoundError if the repo root has no .git directory.
    Raises RuntimeError if a non-ContextDuty hook already exists (will not overwrite).
    """
    git_dir = repo_root / ".git"
    if not git_dir.is_dir():
        raise FileNotFoundError(f"No .git directory found at {repo_root}. Is this a git repo?")

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    # Refuse to overwrite a hook we didn't install
    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8")
        if "ContextDuty pre-commit hook" not in existing:
            raise RuntimeError(
                f"A pre-commit hook already exists at {hook_path} and was not installed by "
                "ContextDuty. Remove it manually or append ContextDuty to it, then re-run."
            )

    def _bash_dq_escape(s: str) -> str:
        """Escape a value for embedding inside a bash double-quoted string."""
        return s.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")

    hook_content = _HOOK_TEMPLATE.format(
        policy=_bash_dq_escape(str(policy_path)),
        audit_log=_bash_dq_escape(str(audit_log)) if audit_log else "",
    )

    hook_path.write_text(hook_content, encoding="utf-8")
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    # Also install the post-commit hook (bypass detection) unless a foreign one
    # exists. This is additive — the pre-commit scan works without it.
    post_path = hooks_dir / "post-commit"
    if not post_path.exists() or "ContextDuty post-commit hook" in post_path.read_text(
        encoding="utf-8"
    ):
        post_content = _POST_COMMIT_TEMPLATE.format(policy=_bash_dq_escape(str(policy_path)))
        post_path.write_text(post_content, encoding="utf-8")
        post_path.chmod(post_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    return hook_path


def uninstall_git_hook(repo_root: Path) -> bool:
    """Remove the ContextDuty pre-commit hook if present.

    Returns True if removed, False if no ContextDuty hook was found.
    Raises RuntimeError if the hook exists but was not installed by ContextDuty.
    """
    hook_path = repo_root / ".git" / "hooks" / "pre-commit"
    if not hook_path.exists():
        return False
    existing = hook_path.read_text(encoding="utf-8")
    if "ContextDuty pre-commit hook" not in existing:
        raise RuntimeError(
            f"Hook at {hook_path} was not installed by ContextDuty. Remove it manually."
        )
    hook_path.unlink()
    # Remove the companion post-commit hook if we installed it.
    post_path = repo_root / ".git" / "hooks" / "post-commit"
    if post_path.exists() and "ContextDuty post-commit hook" in post_path.read_text(
        encoding="utf-8"
    ):
        post_path.unlink()
    return True


def write_pre_commit_hooks_yaml(repo_root: Path) -> Path:
    """Write .pre-commit-hooks.yaml for use with the pre-commit framework."""
    out = repo_root / ".pre-commit-hooks.yaml"
    out.write_text(_PRE_COMMIT_HOOKS_YAML, encoding="utf-8")
    return out


def pre_commit_entrypoint(files: list[str]) -> int:
    """Entrypoint for contextduty-pre-commit — used by the pre-commit framework.

    Receives staged file paths as arguments (pre-commit passes them automatically).
    Returns exit code: 0 = clean, 1 = blocked.
    """
    from .engine import scan_file
    from .policy import load_policy

    policy_path = Path(".contextduty.json")
    policy = load_policy(policy_path if policy_path.exists() else None)

    blocked = False
    for file_str in files:
        path = Path(file_str)
        if not path.exists() or not path.is_file():
            continue
        try:
            result = scan_file(path, policy)
        except Exception as exc:
            print(f"[ContextDuty] Error scanning {file_str}: {exc}", file=sys.stderr)
            continue

        if result.findings_count > 0:
            print(f"[ContextDuty] {file_str}: {result.findings_count} finding(s)", file=sys.stderr)
            for loc in result.locations:
                print(
                    f"  {file_str}:{loc.line}:{loc.column}  {loc.detector} ({loc.action})",
                    file=sys.stderr,
                )

        if result.blocked:
            blocked = True

    return 1 if blocked else 0


def main_pre_commit() -> None:
    """CLI entrypoint: contextduty-pre-commit <file> [<file> ...]"""
    raise SystemExit(pre_commit_entrypoint(sys.argv[1:]))
