"""mitmproxy addon — intercepts AI API requests and redacts sensitive data.

This is loaded by mitmdump via: mitmdump -s addon.py

Supports all AI providers registered in scope.py. Uses the declarative
interceptor for request body parsing — handles Cursor, OpenAI, Anthropic,
Google Gemini, and any future provider with zero code changes (just add
field paths to interceptor.PROVIDER_FIELDS).
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

# mitmproxy loads this file as a script via `-s addon.py`, which means
# __package__ may be set incorrectly (or not at all), breaking relative
# imports. We always inject the parent of the contextduty package into
# sys.path and use absolute imports so this works in every load context:
# regular package import, editable install, or mitmproxy script load.
_src_root = Path(__file__).resolve().parent.parent.parent  # .../src/
if str(_src_root) not in sys.path:
    sys.path.insert(0, str(_src_root))

from contextduty.proxy.feed import record_interception  # noqa: E402
from contextduty.proxy.interceptor import redact_body  # noqa: E402
from contextduty.proxy.scope import is_prompt_request  # noqa: E402

log = logging.getLogger("contextduty.proxy")


class ContextDutyAddon:
    """mitmproxy addon — intercepts and redacts AI API requests."""

    # Class-level defaults so the failure path works even on instances built
    # without __init__ (tests, subclasses); it must never raise itself.
    fail_closed: bool = False
    _requests_uninspected: int = 0

    def __init__(self, policy_path: str | None = None, audit_log: str | None = None):
        from contextduty.engine import scan_text

        self._scan_text = scan_text
        self._findings_total = 0
        self._requests_intercepted = 0
        self._apply_config(policy_path, audit_log)

    def _apply_config(self, policy_path: str | None, audit_log: str | None) -> None:
        """(Re)load the policy and audit-log path from explicit values."""
        from contextduty.policy import load_policy

        policy_file = Path(policy_path) if policy_path else Path(".contextduty.json")
        self.policy = load_policy(policy_file if policy_file.exists() else None)
        self.audit_log = Path(audit_log) if audit_log else None

    def load(self, loader) -> None:
        """Declare the mitmproxy options so ``--set contextduty_policy=...`` is valid.

        Without this, mitmproxy rejects the unknown ``--set`` keys passed by
        ``proxy/server.py`` and the proxy fails to start.
        """
        loader.add_option(
            "contextduty_policy", str, "", "Path to the ContextDuty policy JSON file."
        )
        loader.add_option(
            "contextduty_audit_log", str, "", "Path to the ContextDuty audit log (JSONL)."
        )
        loader.add_option(
            "contextduty_fail_closed",
            bool,
            False,
            "Block in-scope AI requests that ContextDuty cannot inspect, instead of "
            "forwarding them unchecked.",
        )

    def configure(self, updated) -> None:
        """Read the configured options once mitmproxy sets them."""
        from mitmproxy import ctx

        if "contextduty_fail_closed" in updated:
            self.fail_closed = bool(ctx.options.contextduty_fail_closed)
        if "contextduty_policy" not in updated and "contextduty_audit_log" not in updated:
            return
        policy_path = ctx.options.contextduty_policy or None
        audit_log = ctx.options.contextduty_audit_log or None
        self._apply_config(policy_path, audit_log)

    def request(self, flow) -> None:  # mitmproxy.http.HTTPFlow
        """Called by mitmproxy for every intercepted request.

        Never raises: an error here would make mitmproxy forward the request
        unchecked, so failures are routed through :meth:`_uninspectable`, which
        blocks (fail-closed) or forwards with a warning and an audit entry.
        """
        host = flow.request.host
        if not is_prompt_request(host, flow.request.path):
            return
        try:
            self._inspect(flow, host)
        except Exception as exc:  # noqa: BLE001 — any failure must be contained
            log.error("[ContextDuty] inspection failed for %s: %r", host, exc)
            self._uninspectable(flow, host, f"inspection error ({type(exc).__name__})")

    def _uninspectable(self, flow, host: str, reason: str) -> None:
        """Handle an in-scope request whose content could not be checked."""
        self._requests_uninspected += 1
        action = "blocked" if self.fail_closed else "uninspected"
        record_interception(host, action, 0, {})
        self._write_audit(host, 0, {}, blocked=self.fail_closed, operation="proxy_uninspected")
        if self.fail_closed:
            log.warning("[ContextDuty] BLOCKED %s — could not inspect: %s", host, reason)
            flow.response = _block_response(
                code="inspection_failed",
                message=(
                    f"ContextDuty blocked this request because it could not inspect it "
                    f"({reason}) and the proxy is running fail-closed."
                ),
            )
        else:
            log.warning(
                "[ContextDuty] NOT INSPECTED %s — forwarded unchecked: %s "
                "(start the proxy with --fail-closed to block these)",
                host,
                reason,
            )

    def _inspect(self, flow, host: str) -> None:
        if not flow.request.raw_content:
            return  # no body, nothing that could carry a prompt

        content_type = flow.request.headers.get("content-type", "")
        if "json" not in content_type.lower():
            self._uninspectable(
                flow, host, f"unsupported content type {content_type or '(none)'!r}"
            )
            return

        try:
            raw = flow.request.get_text(strict=False)
            body = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            self._uninspectable(flow, host, "body is not valid JSON")
            return

        self._requests_intercepted += 1
        policy = self.policy

        def scan_fn(text: str):
            return self._scan_text(text, policy)

        # Declarative interceptor handles all providers
        total_findings, detector_counts, blocked = redact_body(body, host, scan_fn)
        self._findings_total += total_findings

        # Emit live feed event
        if blocked:
            action = "blocked"
        elif total_findings > 0:
            action = "redacted" if policy.mode != "warn" else "warn"
        else:
            action = "clean"
        record_interception(host, action, total_findings, detector_counts)

        if total_findings == 0:
            return  # clean — forward unchanged

        if blocked:
            log.warning(
                "[ContextDuty] BLOCKED %s — %d finding(s): %s",
                host,
                total_findings,
                ", ".join(f"{k}:{v}" for k, v in detector_counts.items()),
            )
            flow.response = _block_response()
            self._write_audit(host, total_findings, detector_counts, blocked=True)
            return

        # Warn mode — log only, don't modify body
        if policy.mode == "warn" and not any(
            policy.detector_modes.get(d) == "redact" for d in detector_counts
        ):
            log.info(
                "[ContextDuty] WARN %s — %d finding(s)",
                host,
                total_findings,
            )
            self._write_audit(host, total_findings, detector_counts, blocked=False)
            return

        # Redact mode — body was modified in-place by redact_body
        flow.request.set_text(json.dumps(body))
        log.info(
            "[ContextDuty] Redacted %s — %d finding(s): %s",
            host,
            total_findings,
            ", ".join(f"{k}:{v}" for k, v in detector_counts.items()),
        )
        self._write_audit(host, total_findings, detector_counts, blocked=False)

    def _write_audit(
        self,
        target: str,
        findings_count: int,
        detector_counts: dict[str, int],
        blocked: bool,
        operation: str = "proxy_intercept",
    ) -> None:
        if not self.audit_log:
            return
        try:
            from contextduty.audit import write_audit_entry
            from contextduty.engine import ScanResult

            result = ScanResult(
                findings_count=findings_count,
                detector_counts=detector_counts,
                blocked=blocked,
                blocked_by=sorted(k for k in detector_counts if blocked),
            )
            write_audit_entry(
                operation=operation,
                result=result,
                policy_path=None,
                target=target,
                audit_log_path=self.audit_log,
            )
        except Exception as exc:
            log.debug("Audit write failed: %s", exc)


_SENSITIVE_MESSAGE = (
    "ContextDuty blocked this request: sensitive data detected in prompt. "
    "Remove or redact the sensitive values before sending."
)


def _block_response(code: str = "sensitive_data_detected", message: str = _SENSITIVE_MESSAGE):
    """Return a 403 JSON response that looks like an API error."""
    body = json.dumps(
        {"error": {"type": "contextduty_block", "code": code, "message": message}}
    ).encode()

    try:
        from mitmproxy.http import Response

        return Response.make(
            403,
            body,
            {"Content-Type": "application/json", "X-Blocked-By": "ContextDuty"},
        )
    except ImportError:
        # Fallback for environments without mitmproxy (e.g. testing)
        from unittest.mock import MagicMock

        resp = MagicMock()
        resp.status_code = 403
        resp.content = body
        return resp


# Entry point for `mitmdump -s addon.py`
addons = [ContextDutyAddon()]
