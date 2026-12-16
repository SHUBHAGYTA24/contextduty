"""Coding-agent hooks — enforce the ContextDuty policy inside Claude Code.

The other surfaces protect files (IDE ignore lists), commits (git hook) and
wire traffic (proxy). None of them see what a developer *types* into an agent,
or what an agent reads and runs on its own. Claude Code's hook system exposes
exactly those moments, so this module plugs the policy into them:

============================  ==============================================
Claude Code event             What ContextDuty does
============================  ==============================================
``UserPromptSubmit``          Blocks a prompt that contains a secret, before
                              it is sent. The prompt is not echoed back.
``PreToolUse`` Read           Denies reading a file that contains secrets.
``PreToolUse`` Write/Edit/…   Denies writing a secret into a file.
``PreToolUse`` Bash           Denies a shell command that embeds a secret.
``PostToolUse`` Bash, MCP     Redacts secrets from command output and MCP
                              tool results before the model sees them.
============================  ==============================================

Policy semantics. A hook can allow or deny a prompt, but cannot rewrite it, so
a finding in ``redact`` mode is treated like ``block``: the value would
otherwise leave the machine in clear. ``warn`` findings are logged and allowed.
Tool *output* (PostToolUse) can be rewritten, so there ``redact`` really masks.

On tool calls, contact details (``email``, ``phone``) are treated as ``warn``
unless the policy sets a mode for them explicitly: they appear in package
metadata, docs, ``git log`` and commit trailers, and blocking or masking them
there makes the agent unusable without protecting anything. Prompts — what a
person pastes into the agent — get the policy exactly as written.

Nothing here ever prints, logs or reports a matched value — only detector
names and counts, consistent with the rest of ContextDuty.

Hook contract: https://code.claude.com/docs/en/hooks
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .config import BINARY_EXTENSIONS
from .engine import ScanResult, _effective_mode, scan_file, scan_text
from .policy import Policy, load_policy

__all__ = [
    "AGENTS",
    "HOOK_MARKER",
    "evaluate_text",
    "tool_policy",
    "handle_claude_code",
    "install_claude_code",
    "uninstall_claude_code",
    "claude_code_status",
    "claude_code_hooks_config",
    "run_hook",
    "path_version_mismatch",
]

AGENTS = ("claude-code",)

# Every command we register contains this marker, so install is idempotent and
# uninstall removes only our entries — never a hook the user wrote.
HOOK_MARKER = "agent-hooks run claude-code"

POLICY_FILENAME = ".contextduty.json"

# Detectors downgraded to ``warn`` on tool calls (see module docstring).
CONTACT_DETECTORS: frozenset[str] = frozenset({"email", "phone"})

# Files larger than this are not scanned on Read (allowed, and logged as skipped).
MAX_READ_BYTES = int(os.environ.get("CONTEXTDUTY_AGENT_MAX_READ_BYTES", str(5 * 1024 * 1024)))

# Tools whose arguments carry text that will be written or executed.
_WRITE_TOOLS: dict[str, tuple[str, ...]] = {
    "Write": ("content",),
    "Edit": ("new_string",),
    "NotebookEdit": ("new_source",),
}

PRE_TOOL_MATCHER = "Read|Write|Edit|MultiEdit|NotebookEdit|Bash"
POST_TOOL_MATCHER = "Bash|mcp__.*"
SCOPES = ("project", "local", "user")

_DENY_MODES = ("block", "redact")


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    """Outcome of checking one piece of text against the policy."""

    result: ScanResult
    redacted_text: str
    deny_counts: dict[str, int]  # detectors whose findings must not pass

    @property
    def denied(self) -> bool:
        return bool(self.deny_counts)


def _mode(policy: Policy, detector: str) -> str:
    return _effective_mode(policy, detector)


def _deny_counts(counts: dict[str, int], policy: Policy) -> dict[str, int]:
    return {det: n for det, n in sorted(counts.items()) if _mode(policy, det) in _DENY_MODES}


def tool_policy(policy: Policy) -> Policy:
    """The policy applied to tool calls: contact detectors default to ``warn``.

    An explicit ``detector_modes`` entry for a contact detector always wins.
    """
    modes = dict(policy.detector_modes)
    for det in CONTACT_DETECTORS:
        modes.setdefault(det, "warn")
    return replace(policy, detector_modes=modes)


def evaluate_text(text: str, policy: Policy) -> Verdict:
    """Scan *text*; return what was found, the masked text and what must be denied."""
    scanned = scan_text(text, policy)
    return Verdict(
        result=scanned.scan,
        redacted_text=scanned.redacted_text,
        deny_counts=_deny_counts(scanned.scan.detector_counts, policy),
    )


def _describe(counts: dict[str, int]) -> str:
    return ", ".join(f"{det} ×{n}" for det, n in counts.items())


_REMEDY = (
    f"If this is a false positive, add an allow_patterns entry or set that "
    f'detector to "warn" under detector_modes in {POLICY_FILENAME}.'
)


# ---------------------------------------------------------------------------
# Policy discovery, audit and team reporting
# ---------------------------------------------------------------------------


def find_policy(start: Path) -> Path | None:
    """Return the nearest ``.contextduty.json`` at or above *start*, if any."""
    try:
        current = start.resolve()
    except OSError:
        return None
    for directory in (current, *current.parents):
        candidate = directory / POLICY_FILENAME
        if candidate.is_file():
            return candidate
    return None


def _audit_log_path() -> Path | None:
    configured = os.environ.get("CONTEXTDUTY_AUDIT_LOG", "")
    if configured.lower() in {"off", "0", "false", "none"}:
        return None
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".contextduty" / "audit.jsonl"


def _record(
    operation: str, target: str, result: ScanResult, policy: Policy, policy_path: Path | None
) -> None:
    """Write a metadata-only audit entry and team event. Never raises."""
    if result.findings_count == 0:
        return
    try:
        from .audit import write_audit_entry

        log = _audit_log_path()
        if log is not None:
            os.environ.setdefault("CONTEXTDUTY_TOOL", "claude-code")
            write_audit_entry(
                operation=operation,
                result=result,
                policy_path=str(policy_path) if policy_path else None,
                target=target,
                audit_log_path=log,
            )
    except Exception:  # noqa: BLE001 — logging must never break the agent
        pass
    try:
        from .team.report import report_scan

        report_scan(policy, result, tool="agent")
    except Exception:  # noqa: BLE001
        pass


def _with_blocked(result: ScanResult, deny_counts: dict[str, int]) -> ScanResult:
    """Mark *result* blocked when the hook denied it (audit should say so)."""
    if not deny_counts:
        return result
    return ScanResult(
        findings_count=result.findings_count,
        detector_counts=result.detector_counts,
        blocked=True,
        blocked_by=sorted(deny_counts),
    )


# ---------------------------------------------------------------------------
# Claude Code handler
# ---------------------------------------------------------------------------


def _deny_tool(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _on_prompt(payload: dict[str, Any], policy: Policy, policy_path: Path | None) -> dict | None:
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or not prompt:
        return None
    verdict = evaluate_text(prompt, policy)
    _record(
        "agent:prompt",
        "<prompt>",
        _with_blocked(verdict.result, verdict.deny_counts),
        policy,
        policy_path,
    )
    if not verdict.denied:
        return None
    return {
        "decision": "block",
        "reason": (
            f"ContextDuty blocked this prompt before it was sent: it contains "
            f"{_describe(verdict.deny_counts)}. Remove the sensitive value and send it "
            f"again. {_REMEDY}"
        ),
        # Don't echo the prompt (and the secret in it) back into the session.
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "suppressOriginalPrompt": True,
        },
    }


def _on_read(
    tool_input: dict[str, Any], policy: Policy, policy_path: Path | None, cwd: Path
) -> dict | None:
    raw = tool_input.get("file_path")
    if not isinstance(raw, str) or not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        path = cwd / path
    try:
        if not path.is_file() or path.stat().st_size > MAX_READ_BYTES:
            return None
    except OSError:
        return None
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return None
    try:
        result = scan_file(path, policy)
    except (OSError, UnicodeDecodeError):
        return None
    deny = _deny_counts(result.detector_counts, policy)
    _record("agent:read", str(path), _with_blocked(result, deny), policy, policy_path)
    if not deny:
        return None
    return _deny_tool(
        f"ContextDuty denied reading {path.name}: it contains {_describe(deny)}. "
        "Do not try to read this file another way (cat, grep, etc.). Ask the user "
        "for the non-secret information you need, or work with a redacted copy "
        f"(`contextduty redact --in {path.name} --out <copy>`)."
    )


def _texts_for_tool(tool_name: str, tool_input: dict[str, Any]) -> list[str]:
    if tool_name == "Bash":
        cmd = tool_input.get("command")
        return [cmd] if isinstance(cmd, str) else []
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if not isinstance(edits, list):
            return []
        return [
            e["new_string"]
            for e in edits
            if isinstance(e, dict) and isinstance(e.get("new_string"), str)
        ]
    texts = []
    for key in _WRITE_TOOLS.get(tool_name, ()):
        value = tool_input.get(key)
        if isinstance(value, str):
            texts.append(value)
    return texts


def _on_pre_tool(
    payload: dict[str, Any], policy: Policy, policy_path: Path | None, cwd: Path
) -> dict | None:
    tool_name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_name, str) or not isinstance(tool_input, dict):
        return None
    if tool_name == "Read":
        return _on_read(tool_input, policy, policy_path, cwd)

    texts = _texts_for_tool(tool_name, tool_input)
    if not texts:
        return None
    verdict = evaluate_text("\n".join(texts), policy)
    target = tool_input.get("file_path") if tool_name != "Bash" else "<command>"
    _record(
        f"agent:{tool_name.lower()}",
        str(target or f"<{tool_name}>"),
        _with_blocked(verdict.result, verdict.deny_counts),
        policy,
        policy_path,
    )
    if not verdict.denied:
        return None
    if tool_name == "Bash":
        what = "this command: it embeds"
        advice = "Reference the secret through an environment variable instead of inlining it."
    else:
        what = "writing this content: it contains"
        advice = (
            "Never hardcode secrets — read them from an environment variable or a "
            "secrets manager instead."
        )
    return _deny_tool(f"ContextDuty denied {what} {_describe(verdict.deny_counts)}. {advice}")


def _redact_mcp_output(value: Any, policy: Policy) -> tuple[Any, ScanResult | None]:
    """Redact text in an MCP tool result (a string or a list of content blocks)."""
    if isinstance(value, str):
        scanned = scan_text(value, policy)
        return scanned.redacted_text, scanned.scan
    if not isinstance(value, list):
        return value, None
    counts: dict[str, int] = {}
    blocked: set[str] = set()
    out: list[Any] = []
    for block in value:
        if isinstance(block, dict) and block.get("type") == "text":
            text = block.get("text")
            if isinstance(text, str):
                scanned = scan_text(text, policy)
                for det, n in scanned.scan.detector_counts.items():
                    counts[det] = counts.get(det, 0) + n
                blocked.update(scanned.scan.blocked_by)
                block = {**block, "text": scanned.redacted_text}
        out.append(block)
    merged = ScanResult(
        findings_count=sum(counts.values()),
        detector_counts=counts,
        blocked=bool(blocked),
        blocked_by=sorted(blocked),
    )
    return out, merged


def _on_post_tool(payload: dict[str, Any], policy: Policy, policy_path: Path | None) -> dict | None:
    tool_name = payload.get("tool_name")
    response = payload.get("tool_response")
    if not isinstance(tool_name, str) or response is None:
        return None

    if tool_name == "Bash":
        if not isinstance(response, dict):
            return None
        updated = dict(response)
        counts: dict[str, int] = {}
        for key in ("stdout", "stderr"):
            text = response.get(key)
            if isinstance(text, str) and text:
                scanned = scan_text(text, policy)
                updated[key] = scanned.redacted_text
                for det, n in scanned.scan.detector_counts.items():
                    counts[det] = counts.get(det, 0) + n
        result = ScanResult(
            findings_count=sum(counts.values()), detector_counts=counts, blocked=False
        )
        target = "<command output>"
        operation = "agent:bash:output"
    elif tool_name.startswith("mcp__"):
        updated, maybe = _redact_mcp_output(response, policy)
        if maybe is None:
            return None
        result = maybe
        target = tool_name
        operation = "agent:mcp:output"
    else:
        return None

    _record(operation, target, result, policy, policy_path)
    if updated == response:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": updated,
            "additionalContext": (
                "ContextDuty masked sensitive values in this tool output "
                f"({_describe(dict(sorted(result.detector_counts.items())))}). "
                "The <DETECTOR_…> placeholders stand in for real values; do not try "
                "to recover them."
            ),
        }
    }


def handle_claude_code(
    payload: dict[str, Any], policy: Policy, policy_path: Path | None = None
) -> dict | None:
    """Return the JSON Claude Code should receive for *payload*, or None to allow."""
    event = payload.get("hook_event_name")
    cwd = Path(payload.get("cwd") or os.getcwd())
    if event == "UserPromptSubmit":
        return _on_prompt(payload, policy, policy_path)
    if event == "PreToolUse":
        return _on_pre_tool(payload, tool_policy(policy), policy_path, cwd)
    if event == "PostToolUse":
        return _on_post_tool(payload, tool_policy(policy), policy_path)
    return None


def run_hook(
    agent: str,
    *,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
    policy_override: str | None = None,
    fail_closed: bool = False,
) -> int:
    """Entry point for ``contextduty agent-hooks run <agent>``. Returns the exit code.

    Exit 0 with JSON on stdout is the normal path (allow, deny or redact). On an
    internal error the hook exits 1, which Claude Code treats as non-blocking —
    unless *fail_closed* is set, in which case it exits 2 and the action is blocked.
    """
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    if agent not in AGENTS:
        print(f"[ContextDuty] unsupported agent: {agent}", file=stderr)
        return 1
    try:
        payload = json.load(stdin)
        if not isinstance(payload, dict):
            raise ValueError("hook input is not a JSON object")
        if policy_override:
            policy_path: Path | None = Path(policy_override).expanduser()
        else:
            policy_path = find_policy(Path(payload.get("cwd") or os.getcwd()))
        policy = load_policy(policy_path)
        output = handle_claude_code(payload, policy, policy_path)
    except Exception as exc:  # noqa: BLE001 — report, then fail open or closed
        print(f"[ContextDuty] hook error: {type(exc).__name__}: {exc}", file=stderr)
        return 2 if fail_closed else 1
    if output is not None:
        stdout.write(json.dumps(output) + "\n")
        stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# Installer
# ---------------------------------------------------------------------------


def settings_path(scope: str, root: Path | None = None) -> Path:
    """Where Claude Code reads hooks for *scope* (project, local or user)."""
    if scope == "user":
        return Path.home() / ".claude" / "settings.json"
    base = (root or Path.cwd()) / ".claude"
    if scope == "local":
        return base / "settings.local.json"
    if scope == "project":
        return base / "settings.json"
    raise ValueError(f"unknown scope {scope!r}; expected one of {', '.join(SCOPES)}")


def _current_script() -> Path | None:
    """The ``contextduty`` console script of the installation running right now."""
    name = "contextduty.exe" if os.name == "nt" else "contextduty"
    candidate = Path(sys.executable).parent / name
    return candidate if candidate.is_file() else None


def _base_command(portable: bool) -> str:
    """The shell command that runs ContextDuty from a hook.

    *portable* (project scope, managed settings) uses the bare ``contextduty``
    name so the file works on every machine. Otherwise the absolute path of the
    current installation is used, so the hook can't resolve to a different —
    possibly older — ``contextduty`` on Claude Code's PATH.
    """
    if portable:
        return "contextduty"
    script = _current_script()
    if script is not None:
        return shlex.quote(str(script))
    return f"{shlex.quote(sys.executable)} -m contextduty.cli"


def hook_command(
    policy: str | None = None, fail_closed: bool = False, *, portable: bool = True
) -> str:
    cmd = f"{_base_command(portable)} {HOOK_MARKER}"
    if policy:
        cmd += f" --policy {shlex.quote(str(Path(policy).expanduser().resolve()))}"
    if fail_closed:
        cmd += " --fail-closed"
    else:
        # Claude Code treats exit 2 as "block". A stale or missing contextduty
        # (argparse usage error → 2, not found → 127) must not block every
        # prompt, so any failure becomes a non-blocking error unless the user
        # asked to fail closed. Our own decisions are JSON on exit 0.
        cmd += " || exit 1"
    return cmd


def path_version_mismatch() -> str | None:
    """Describe the problem if the ``contextduty`` on PATH isn't this version."""
    from . import __version__

    found = shutil.which("contextduty")
    if not found:
        return "no `contextduty` command is on PATH"
    try:
        out = subprocess.run(
            [found, "--version"], capture_output=True, text=True, timeout=15
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    if out.split()[-1:] == [__version__]:
        return None
    return f"`contextduty` on PATH is {found} ({out or 'unknown version'}), not {__version__}"


def claude_code_hooks_config(
    policy: str | None = None,
    fail_closed: bool = False,
    command: str | None = None,
    *,
    portable: bool = True,
) -> dict[str, Any]:
    """The ``hooks`` block ContextDuty adds to a Claude Code settings file."""
    handler = {
        "type": "command",
        "command": command or hook_command(policy, fail_closed, portable=portable),
    }
    timed = {**handler, "timeout": 30}
    return {
        "UserPromptSubmit": [{"hooks": [timed]}],
        "PreToolUse": [{"matcher": PRE_TOOL_MATCHER, "hooks": [timed]}],
        "PostToolUse": [{"matcher": POST_TOOL_MATCHER, "hooks": [timed]}],
    }


def _read_settings(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON ({exc}); fix it and retry") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _is_ours(group: Any) -> bool:
    if not isinstance(group, dict):
        return False
    hooks = group.get("hooks")
    return isinstance(hooks, list) and any(
        isinstance(h, dict) and HOOK_MARKER in str(h.get("command", "")) for h in hooks
    )


def _strip_ours(settings: dict[str, Any]) -> bool:
    """Remove ContextDuty hook groups from *settings* in place. Returns True if any."""
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return False
    removed = False
    for event in list(hooks):
        groups = hooks[event]
        if not isinstance(groups, list):
            continue
        kept = [g for g in groups if not _is_ours(g)]
        if len(kept) != len(groups):
            removed = True
            if kept:
                hooks[event] = kept
            else:
                del hooks[event]
    if not hooks:
        settings.pop("hooks", None)
    return removed


def _write_settings(path: Path, settings: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".contextduty.tmp")
    tmp.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def install_claude_code(
    scope: str = "project",
    root: Path | None = None,
    *,
    policy: str | None = None,
    fail_closed: bool = False,
    command: str | None = None,
) -> Path:
    """Add ContextDuty hooks to a Claude Code settings file. Idempotent.

    Existing settings and hooks are preserved; a previous ContextDuty entry is
    replaced rather than duplicated. Returns the settings path written.
    """
    path = settings_path(scope, root)
    settings = _read_settings(path)
    _strip_ours(settings)
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f'"hooks" in {path} must be an object')
    config = claude_code_hooks_config(policy, fail_closed, command, portable=scope == "project")
    for event, groups in config.items():
        existing = hooks.get(event)
        hooks[event] = (existing if isinstance(existing, list) else []) + groups
    _write_settings(path, settings)
    return path


def uninstall_claude_code(scope: str = "project", root: Path | None = None) -> Path | None:
    """Remove ContextDuty hooks from a settings file. Returns the path if changed."""
    path = settings_path(scope, root)
    if not path.exists():
        return None
    settings = _read_settings(path)
    if not _strip_ours(settings):
        return None
    _write_settings(path, settings)
    return path


def claude_code_status(root: Path | None = None) -> dict[str, bool]:
    """Which settings scopes currently have ContextDuty hooks installed."""
    status: dict[str, bool] = {}
    for scope in SCOPES:
        path = settings_path(scope, root)
        try:
            hooks = _read_settings(path).get("hooks", {})
        except (OSError, ValueError):
            status[scope] = False
            continue
        status[scope] = isinstance(hooks, dict) and any(
            isinstance(groups, list) and any(_is_ours(g) for g in groups)
            for groups in hooks.values()
        )
    return status
