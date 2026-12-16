"""CLI entrypoint for ContextDuty."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import generate_report, write_audit_entry
from .dashboard import DEFAULT_LOG, DEFAULT_PORT
from .engine import redact_file, report_to_json, scan_dir, scan_file
from .policy import load_policy, unknown_detector_names, write_default_policy

_AUDIT_LOG_HELP = (
    "Append a structured JSONL audit entry after every scan. "
    "Entries never include matched values — only finding counts and detector names."
)


def _parser() -> argparse.ArgumentParser:
    from . import __version__

    parser = argparse.ArgumentParser(
        prog="contextduty", description="Protect AI context with policy checks."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # ── init ──────────────────────────────────────────────────────────────────
    init_parser = subparsers.add_parser("init", help="Create default policy file.")
    init_parser.add_argument("--path", default=".contextduty.json", help="Policy output path.")

    # ── scan ──────────────────────────────────────────────────────────────────
    scan_parser = subparsers.add_parser(
        "scan", help="Scan a file or directory for risky data (exit 2 if blocked)."
    )
    scan_parser.add_argument("target", help="File or directory to scan.")
    scan_parser.add_argument("--policy", default=".contextduty.json", help="Policy path.")
    scan_parser.add_argument(
        "--format",
        choices=["json", "text", "sarif"],
        default="json",
        help="Output format: json (default; counts + findings with file/line), text "
        "(path:line:col per finding), or sarif (SARIF 2.1.0 for GitHub code scanning). "
        "No format ever includes matched values.",
    )
    scan_parser.add_argument("--report", help="Also write the report (in --format) to this path.")
    scan_parser.add_argument("--audit-log", dest="audit_log", help=_AUDIT_LOG_HELP)
    scan_parser.add_argument(
        "--nlp",
        action="store_true",
        help="Enable NLP-based PII detection (requires: pip install contextduty[nlp]).",
    )
    scan_parser.add_argument(
        "--nlp-confidence",
        type=float,
        default=0.5,
        help="Minimum confidence threshold for NLP findings (0.0-1.0, default: 0.5).",
    )
    scan_parser.add_argument(
        "--nlp-backend",
        choices=["presidio", "spacy", "auto"],
        default="auto",
        help="NLP backend: presidio (recommended), spacy, or auto-detect (default: auto).",
    )
    scan_parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Check whether found credentials are LIVE by querying each one's own "
            "provider (GitHub, OpenAI, Stripe, Slack). Opt-in — makes network calls; "
            "the credential is sent only to its issuing provider."
        ),
    )

    # ── redact ────────────────────────────────────────────────────────────────
    redact_parser = subparsers.add_parser("redact", help="Redact risky data from an input file.")
    redact_parser.add_argument("--in", dest="input_path", required=True, help="Input file path.")
    redact_parser.add_argument("--out", dest="output_path", required=True, help="Output file path.")
    redact_parser.add_argument("--policy", default=".contextduty.json", help="Policy path.")
    redact_parser.add_argument("--report", help="Optional report output JSON path.")
    redact_parser.add_argument("--audit-log", dest="audit_log", help=_AUDIT_LOG_HELP)

    # ── policy ────────────────────────────────────────────────────────────────
    policy_parser = subparsers.add_parser("policy", help="Policy operations.")
    policy_subparsers = policy_parser.add_subparsers(dest="policy_command", required=True)
    validate_parser = policy_subparsers.add_parser(
        "validate", help="Validate and resolve a policy file."
    )
    validate_parser.add_argument("--policy", default=".contextduty.json", help="Policy path.")
    validate_parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail validation when unknown detector names are present.",
    )

    # dashboard
    dash_parser = subparsers.add_parser(
        "dashboard",
        help="Open the local audit-log dashboard in your browser.",
    )
    dash_parser.add_argument(
        "--audit-log",
        dest="audit_log",
        default=str(DEFAULT_LOG),
        help=f"Path to the JSONL audit log (default: {DEFAULT_LOG}).",
    )
    dash_parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Local port to serve on (default: {DEFAULT_PORT}).",
    )
    dash_parser.add_argument(
        "--demo",
        action="store_true",
        help="Load synthetic demo data even if a real log file exists.",
    )
    dash_parser.add_argument(
        "--no-open",
        dest="no_open",
        action="store_true",
        help="Don't open the browser automatically.",
    )

    # ── install-hooks ─────────────────────────────────────────────────────────
    hooks_parser = subparsers.add_parser(
        "install-hooks",
        help="Install a git pre-commit hook that scans staged files before every commit.",
    )
    hooks_parser.add_argument(
        "--policy",
        default=".contextduty.json",
        help="Policy path written into the hook script.",
    )
    hooks_parser.add_argument(
        "--audit-log",
        dest="audit_log",
        default="",
        help="Audit log path the hook will append to (optional).",
    )
    hooks_parser.add_argument(
        "--repo",
        default=".",
        help="Path to the git repository root. Defaults to current directory.",
    )

    # ── uninstall-hooks ───────────────────────────────────────────────────────
    uninstall_parser = subparsers.add_parser(
        "uninstall-hooks",
        help="Remove the ContextDuty pre-commit hook.",
    )
    uninstall_parser.add_argument("--repo", default=".", help="Path to the git repository root.")

    # ── demo ──────────────────────────────────────────────────────────────────
    subparsers.add_parser(
        "demo",
        help="Run an interactive demo — catches a fake secret in under 20 seconds.",
    )

    # ── protect ───────────────────────────────────────────────────────────────
    protect_parser = subparsers.add_parser(
        "protect",
        help="Universal AI workspace protection — blocks sensitive files from ALL AI tools.",
    )
    protect_sub = protect_parser.add_subparsers(dest="protect_command")

    # protect (no subcommand = setup)
    protect_parser.add_argument("--workspace", default=".", help="Workspace root (default: cwd).")
    protect_parser.add_argument("--policy", default=None, help="Policy file path.")

    # protect watch
    pw = protect_sub.add_parser("watch", help="Watch and auto-update all AI ignore files.")
    pw.add_argument("--workspace", default=".", help="Workspace root.")
    pw.add_argument("--policy", default=None, help="Policy file path.")
    pw.add_argument("--interval", type=int, default=30, help="Scan interval seconds (default: 30).")

    # protect status
    ps_protect = protect_sub.add_parser("status", help="Show protection coverage status.")
    ps_protect.add_argument("--workspace", default=".", help="Workspace root.")

    # ── cursor ────────────────────────────────────────────────────────────────
    cursor_parser = subparsers.add_parser(
        "cursor",
        help="Protect Cursor IDE — block sensitive files from AI indexing.",
    )
    cursor_sub = cursor_parser.add_subparsers(dest="cursor_command", required=True)

    # cursor setup
    cs = cursor_sub.add_parser("setup", help="Scan workspace and generate .cursorignore.")
    cs.add_argument("--workspace", default=".", help="Workspace root (default: current dir).")
    cs.add_argument("--policy", default=None, help="Policy file path.")
    cs.add_argument(
        "--output", default=None, help="Output path (default: <workspace>/.cursorignore)."
    )

    # cursor watch
    cw = cursor_sub.add_parser("watch", help="Watch workspace and auto-update .cursorignore.")
    cw.add_argument("--workspace", default=".", help="Workspace root (default: current dir).")
    cw.add_argument("--policy", default=None, help="Policy file path.")
    cw.add_argument(
        "--interval", type=int, default=30, help="Scan interval in seconds (default: 30)."
    )

    # ── proxy ─────────────────────────────────────────────────────────────────
    proxy_parser = subparsers.add_parser(
        "proxy",
        help="Local HTTPS proxy — intercepts AI API traffic and redacts secrets.",
    )
    proxy_sub = proxy_parser.add_subparsers(dest="proxy_command", required=True)

    # proxy setup
    ps = proxy_sub.add_parser("setup", help="Install CA cert + configure system proxy (one-time).")
    ps.add_argument("--policy", default=".contextduty.json", help="Policy file path.")
    ps.add_argument("--audit-log", dest="audit_log", default="", help="Audit log path.")

    # proxy start
    pst = proxy_sub.add_parser("start", help="Start intercepting AI API traffic.")
    pst.add_argument(
        "--policy", default=None, help="Policy file (default: from setup or .contextduty.json)."
    )
    pst.add_argument("--audit-log", dest="audit_log", default="", help="Audit log path.")
    pst.add_argument("--port", type=int, default=8080, help="Proxy port (default: 8080).")
    pst.add_argument(
        "--set-system-proxy",
        dest="set_system_proxy",
        action="store_true",
        help="Automatically configure macOS system proxy settings.",
    )
    pst.add_argument("--daemon", action="store_true", help="Run in background.")
    pst.add_argument(
        "--fail-closed",
        dest="fail_closed",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Block AI requests the proxy cannot inspect (non-JSON bodies, malformed "
            "JSON, internal errors) instead of forwarding them. Remembered for later "
            "starts; --no-fail-closed switches back."
        ),
    )

    # proxy stop
    proxy_sub.add_parser("stop", help="Stop the proxy and restore system settings.")

    # proxy status
    proxy_sub.add_parser("status", help="Show proxy status.")

    # ── report ────────────────────────────────────────────────────────────────
    report_parser = subparsers.add_parser(
        "report",
        help="Summarise an audit log produced with --audit-log.",
    )
    report_parser.add_argument(
        "--audit-log",
        dest="audit_log",
        required=True,
        help="Path to the JSONL audit log file.",
    )
    report_parser.add_argument(
        "--out",
        dest="output_path",
        help="Optional path to write the JSON report. Defaults to stdout.",
    )

    # ── team (fleet visibility — metadata only) ────────────────────────────────
    team_parser = subparsers.add_parser(
        "team",
        help="Team fleet visibility — self-hosted collector + dashboard (metadata only).",
    )
    team_sub = team_parser.add_subparsers(dest="team_command", required=True)
    team_serve = team_sub.add_parser(
        "serve", help="Run the self-hosted fleet collector + dashboard."
    )
    team_serve.add_argument("--port", type=int, default=7043, help="Port (default: 7043).")
    team_serve.add_argument(
        "--token", default=None, help="Shared secret endpoints authenticate with."
    )
    team_serve.add_argument(
        "--store", default=None, help="Path to the fleet metadata store (JSONL)."
    )
    team_serve.add_argument("--demo", action="store_true", help="Serve a synthetic demo fleet.")
    team_serve.add_argument(
        "--no-open", dest="no_open", action="store_true", help="Do not open a browser."
    )

    team_enroll = team_sub.add_parser(
        "enroll", help="Point this repo's policy at a team collector (writes report_to)."
    )
    team_enroll.add_argument("--url", required=True, help="Collector base URL (https://…).")
    team_enroll.add_argument("--token", default="", help="Shared secret for the collector.")
    team_enroll.add_argument("--policy", default=".contextduty.json", help="Policy file to update.")

    team_bypass = team_sub.add_parser(
        "report-bypass", help="Emit a bypass event (called by the post-commit hook)."
    )
    team_bypass.add_argument("--policy", default=".contextduty.json", help="Policy file.")
    team_bypass.add_argument("--repo", default="", help="Repository identifier.")
    team_bypass.add_argument("--detail", default="git commit --no-verify", help="Bypass detail.")

    # ── agent-hooks (Claude Code) ─────────────────────────────────────────────
    agent_parser = subparsers.add_parser(
        "agent-hooks",
        help="Enforce the policy inside coding agents (Claude Code): block secrets in "
        "prompts, file reads, writes and commands; redact command and MCP output.",
    )
    agent_sub = agent_parser.add_subparsers(dest="agent_command", required=True)

    def _agent_common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--agent", choices=["claude-code"], default="claude-code", help="Coding agent."
        )

    ai = agent_sub.add_parser("install", help="Register ContextDuty hooks with the agent.")
    _agent_common(ai)
    ai.add_argument(
        "--scope",
        choices=["project", "local", "user"],
        default="project",
        help="project: .claude/settings.json (shared with the team) · local: "
        ".claude/settings.local.json (just you) · user: ~/.claude/settings.json (all projects).",
    )
    ai.add_argument(
        "--policy",
        default=None,
        help="Pin a policy file (absolute path is stored). Default: the nearest "
        ".contextduty.json above the agent's working directory, else the built-in default.",
    )
    ai.add_argument(
        "--fail-closed",
        dest="fail_closed",
        action="store_true",
        help="Block the action if the hook itself errors (default: fail open).",
    )
    ai.add_argument(
        "--print",
        dest="print_only",
        action="store_true",
        help="Print the hooks JSON instead of writing it — for managed-settings.json / MDM.",
    )

    au = agent_sub.add_parser("uninstall", help="Remove ContextDuty hooks from the agent.")
    _agent_common(au)
    au.add_argument("--scope", choices=["project", "local", "user"], default="project")

    ast = agent_sub.add_parser("status", help="Show where ContextDuty hooks are installed.")
    _agent_common(ast)

    ar = agent_sub.add_parser("run", help="Hook handler (invoked by the agent; reads stdin).")
    ar.add_argument("agent", choices=["claude-code"])
    ar.add_argument("--policy", default=None, help="Policy file to enforce.")
    ar.add_argument("--fail-closed", dest="fail_closed", action="store_true")

    # ── scrub ─────────────────────────────────────────────────────────────────
    sc = subparsers.add_parser(
        "scrub",
        help="Find and mask secrets that AI agents already wrote to disk (transcripts, "
        "memory, prompt history). Dry run unless --apply.",
    )
    sc.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Files or folders to scrub. Default: Claude Code's transcripts, memory, "
        "prompt history and snapshots under ~/.claude (or $CLAUDE_CONFIG_DIR).",
    )
    sc.add_argument("--apply", action="store_true", help="Rewrite files (default: dry run).")
    sc.add_argument(
        "--include-active",
        dest="include_active",
        action="store_true",
        help="Also rewrite files modified in the last 10 minutes, which an open "
        "session may still be writing (can lose that session's newest lines).",
    )
    sc.add_argument("--policy", default=None, help="Policy file (default: built-in policy).")
    sc.add_argument("--format", choices=["text", "json"], default="text", help="Output format.")

    return parser


def _agent_hooks_command(args: argparse.Namespace) -> int:
    from . import agent_hooks

    if args.agent_command == "run":
        return agent_hooks.run_hook(
            args.agent, policy_override=args.policy, fail_closed=args.fail_closed
        )

    if args.agent_command == "install":
        if args.print_only or args.scope == "project":
            problem = agent_hooks.path_version_mismatch()
            if problem:
                print(
                    f"⚠️  {problem}. The hook calls `contextduty` by name, so Claude Code "
                    "may run that one — upgrade it (pip install -U contextduty), or use "
                    "--scope local/user, which pin this installation's absolute path.",
                    file=sys.stderr,
                )
        if args.print_only:
            config = agent_hooks.claude_code_hooks_config(args.policy, args.fail_closed)
            print(json.dumps({"hooks": config}, indent=2))
            return 0
        try:
            path = agent_hooks.install_claude_code(
                args.scope, policy=args.policy, fail_closed=args.fail_closed
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"✅ ContextDuty hooks installed for Claude Code → {path}")
        print("   Prompts, file reads, writes and shell commands containing secrets are")
        print("   blocked; secrets in command and MCP output are redacted.")
        print("   Restart Claude Code (or run /hooks) to load them.")
        if args.scope == "project":
            print("   Commit .claude/settings.json so every teammate gets the same protection.")
        return 0

    if args.agent_command == "uninstall":
        try:
            path = agent_hooks.uninstall_claude_code(args.scope)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if path is None:
            print(f"No ContextDuty hooks found in {agent_hooks.settings_path(args.scope)}")
        else:
            print(f"Removed ContextDuty hooks from {path}")
        return 0

    status = agent_hooks.claude_code_status()
    for scope, installed in status.items():
        mark = "✅" if installed else "—"
        print(f"  {mark} {scope:<8} {agent_hooks.settings_path(scope)}")
    return 0 if any(status.values()) else 1


def _load_policy_with_fallback(policy_path: str) -> tuple[Path | None, object]:
    path = Path(policy_path)
    if path.exists():
        return path, load_policy(path)
    return None, load_policy(None)


def _scrub_command(args: argparse.Namespace) -> int:
    from . import scrub
    from .agent_hooks import _audit_log_path, tool_policy

    policy = tool_policy(load_policy(Path(args.policy) if args.policy else None))
    if args.paths:
        files = scrub.expand_paths(args.paths)
        source = ", ".join(scrub.display_path(p) for p in args.paths)
    else:
        home = scrub.claude_code_home()
        files = scrub.claude_code_files(home)
        source = f"Claude Code, {scrub.display_path(home)}"

    def audit(path: Path, masked: dict[str, int]) -> None:
        log = _audit_log_path()
        if log is None:
            return
        try:
            from .audit import write_audit_entry
            from .engine import ScanResult

            write_audit_entry(
                operation="scrub",
                result=ScanResult(
                    findings_count=sum(masked.values()),
                    detector_counts=masked,
                    blocked=False,
                ),
                policy_path=args.policy,
                target=str(path),
                audit_log_path=log,
            )
        except Exception:  # noqa: BLE001 — auditing must not stop a scrub
            pass

    reports = scrub.scrub(
        files,
        policy,
        apply=args.apply,
        include_active=args.include_active,
        on_scrubbed=audit,
    )
    if args.format == "json":
        print(
            json.dumps(
                {
                    "applied": args.apply,
                    "files_scanned": len(reports),
                    "files": [r.to_dict() for r in reports if r.status != "clean"],
                },
                indent=2,
            )
        )
    else:
        print(scrub.format_report(reports, apply=args.apply, source=source))
    return 1 if any(r.status == "error" for r in reports) else 0


def main() -> None:  # noqa: C901
    parser = _parser()
    args = parser.parse_args()

    if args.command == "init":
        out_path = Path(args.path)
        write_default_policy(out_path)
        print(f"Created policy at {out_path}")
        return

    if args.command == "scan":
        policy_ref, policy = _load_policy_with_fallback(args.policy)
        target = Path(args.target)
        result = scan_dir(target, policy) if target.is_dir() else scan_file(target, policy)
        fmt = getattr(args, "format", "json")
        if fmt == "sarif":
            from .formats import format_sarif

            report = format_sarif(result)
        elif fmt == "text":
            from .formats import format_text

            report = format_text(result)
        else:
            report = report_to_json(result)
        print(report)
        # Extra sections must not corrupt a machine-readable SARIF stream.
        extra = sys.stderr if fmt == "sarif" else sys.stdout
        # NLP scan (optional)
        if getattr(args, "nlp", False):
            try:
                from .nlp import get_backend, scan_file_nlp, set_backend

                nlp_backend_arg = getattr(args, "nlp_backend", "auto")
                if nlp_backend_arg != "auto":
                    set_backend(nlp_backend_arg)

                active_backend = get_backend()
                nlp_result = scan_file_nlp(
                    str(target), min_confidence=getattr(args, "nlp_confidence", 0.5)
                )
                if nlp_result.findings:
                    print(f"\n🧠 NLP-detected PII (backend: {active_backend}):", file=extra)
                    for f in nlp_result.findings:
                        print(
                            f"  • {f.detector_name}: {f.entity_text} "
                            f"[confidence: {f.confidence:.2f}]",
                            file=extra,
                        )
                    print(
                        f"\n  {len(nlp_result.findings)} NLP finding(s), "
                        f"{nlp_result.entities_suppressed} suppressed",
                        file=extra,
                    )
                else:
                    print(f"\n🧠 NLP ({active_backend}): no PII detected", file=extra)
            except ImportError:
                print(
                    "\n⚠️  NLP not available. Install with:\n"
                    "  pip install contextduty[presidio]   # recommended\n"
                    "  pip install contextduty[nlp]        # spaCy fallback\n"
                    "then download the model once:\n"
                    "  python -m spacy download en_core_web_sm",
                    file=sys.stderr,
                )
        # Live-key verification (optional, opt-in — makes network calls)
        if getattr(args, "verify", False) and target.is_file():
            from .verify import ACTIVE, INACTIVE, verify_findings

            text = target.read_text(encoding="utf-8", errors="replace")
            checks = verify_findings(text, policy)
            if checks:
                icons = {ACTIVE: "🔴 LIVE", INACTIVE: "⚪ inactive"}
                print("\n🔑 Live-key verification:", file=extra)
                for det, status in checks:
                    print(f"  • {det}: {icons.get(status, '❓ ' + status)}", file=extra)
            else:
                print("\n🔑 Live-key verification: no verifiable credentials found", file=extra)
        if args.report:
            Path(args.report).write_text(report + "\n", encoding="utf-8")
        if args.audit_log:
            write_audit_entry(
                operation="scan",
                result=result,
                policy_path=str(policy_ref) if policy_ref else None,
                target=args.target,
                audit_log_path=Path(args.audit_log),
            )
        # Team reporting (opt-in via policy.report_to; metadata only, non-blocking)
        if getattr(policy, "report_to", None):
            from .team.report import report_scan

            report_scan(policy, result, tool="cli")
        if result.blocked:
            print(f"BLOCKED by policy ({policy_ref or 'default'})", file=sys.stderr)
            raise SystemExit(2)
        return

    if args.command == "redact":
        policy_ref, policy = _load_policy_with_fallback(args.policy)
        result = redact_file(Path(args.input_path), Path(args.output_path), policy)
        report = report_to_json(result)
        print(report)
        if args.report:
            Path(args.report).write_text(report + "\n", encoding="utf-8")
        if args.audit_log:
            write_audit_entry(
                operation="redact",
                result=result,
                policy_path=str(policy_ref) if policy_ref else None,
                target=args.input_path,
                audit_log_path=Path(args.audit_log),
            )
        if result.blocked:
            print(f"BLOCKED by policy ({policy_ref or 'default'})", file=sys.stderr)
            raise SystemExit(2)
        return

    if args.command == "dashboard":
        from .dashboard import serve

        serve(
            audit_log=Path(args.audit_log),
            port=args.port,
            demo=args.demo,
            open_browser=not args.no_open,
        )
        return

    if args.command == "install-hooks":
        from .hooks import install_git_hook

        try:
            hook_path = install_git_hook(
                Path(args.repo),
                policy_path=args.policy,
                audit_log=args.audit_log,
            )
            print(f"✓ Pre-commit hook installed at {hook_path}")
            print(f"  Policy : {args.policy}")
            if args.audit_log:
                print(f"  Audit  : {args.audit_log}")
            print("")
            print("Staged files will be scanned before every commit.")
            print("To uninstall: contextduty uninstall-hooks")
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        return

    if args.command == "uninstall-hooks":
        from .hooks import uninstall_git_hook

        try:
            removed = uninstall_git_hook(Path(args.repo))
            if removed:
                print("✓ ContextDuty pre-commit hook removed.")
            else:
                print("No ContextDuty pre-commit hook found — nothing to remove.")
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        return

    if args.command == "report":
        summary = generate_report(Path(args.audit_log))
        output = json.dumps(summary, indent=2)
        if getattr(args, "output_path", None):
            Path(args.output_path).write_text(output + "\n", encoding="utf-8")
            print(f"Report written to {args.output_path}")
        else:
            print(output)
        return

    if args.command == "agent-hooks":
        sys.exit(_agent_hooks_command(args))

    if args.command == "scrub":
        sys.exit(_scrub_command(args))

    if args.command == "team":
        if args.team_command == "serve":
            from .team import serve as team_serve

            team_serve(
                port=args.port,
                store=Path(args.store) if args.store else None,  # type: ignore[arg-type]
                token=args.token,
                demo=args.demo,
                open_browser=not args.no_open,
            )
        elif args.team_command == "enroll":
            policy_file = Path(args.policy)
            cfg = json.loads(policy_file.read_text()) if policy_file.exists() else {}
            cfg["report_to"] = {"url": args.url, "token": args.token}
            policy_file.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
            print(f"Enrolled: {policy_file} now reports to {args.url}")
        elif args.team_command == "report-bypass":
            from .team.report import report_bypass

            _, policy = _load_policy_with_fallback(args.policy)
            report_bypass(policy, repo=args.repo, detail=args.detail)
        return

    if args.command == "policy":
        if args.policy_command == "validate":
            policy_path = Path(args.policy)
            if policy_path.exists():
                policy = load_policy(policy_path)
                source = str(policy_path)
            else:
                policy = load_policy(None)
                source = "default"
            payload = {
                "valid": True,
                "source": source,
                "mode": policy.mode,
                "detectors": sorted(policy.detectors),
                "custom_detectors": sorted(policy.custom_detectors.keys()),
                "detector_modes": policy.detector_modes,
                "allow_patterns": dict(policy.allow_patterns),
            }
            if args.strict:
                unknown = unknown_detector_names(policy)
                if unknown:
                    print(
                        f"Unknown detector names in strict mode: {', '.join(unknown)}",
                        file=sys.stderr,
                    )
                    raise SystemExit(2)
            print(json.dumps(payload, indent=2))
            return
        raise SystemExit(1)

    if args.command == "demo":
        from .demo import run_demo

        run_demo()
        return

    if args.command == "protect":
        from .protect import protect_status, protect_watch, protect_workspace

        workspace = Path(args.workspace).resolve()
        if args.protect_command == "watch":
            raise SystemExit(protect_watch(workspace, args.policy, args.interval))
        if args.protect_command == "status":
            raise SystemExit(protect_status(workspace))
        # No subcommand = run setup
        raise SystemExit(protect_workspace(workspace, args.policy))

    if args.command == "cursor":
        from .cursor import cursor_setup, cursor_watch

        workspace = Path(args.workspace).resolve()
        if args.cursor_command == "setup":
            output = Path(args.output) if args.output else None
            raise SystemExit(cursor_setup(workspace, args.policy, output))
        if args.cursor_command == "watch":
            raise SystemExit(cursor_watch(workspace, args.policy, args.interval))
        raise SystemExit(1)

    if args.command == "proxy":
        from .proxy import proxy_setup, proxy_start, proxy_status, proxy_stop

        if args.proxy_command == "setup":
            raise SystemExit(proxy_setup(args.policy, args.audit_log))
        if args.proxy_command == "start":
            raise SystemExit(
                proxy_start(
                    policy_path=args.policy,
                    audit_log=args.audit_log,
                    port=args.port,
                    set_system_proxy=args.set_system_proxy,
                    daemon=args.daemon,
                    fail_closed=args.fail_closed,
                )
            )
        if args.proxy_command == "stop":
            raise SystemExit(proxy_stop())
        if args.proxy_command == "status":
            raise SystemExit(proxy_status())
        raise SystemExit(1)

    raise SystemExit(1)


def main_dashboard() -> None:
    """Console entrypoint for ``contextduty-dashboard``.

    The primary CLI requires a subcommand, whereas this convenience command
    should launch the dashboard directly while retaining its dashboard flags.
    """
    sys.argv.insert(1, "dashboard")
    main()


if __name__ == "__main__":
    main()
