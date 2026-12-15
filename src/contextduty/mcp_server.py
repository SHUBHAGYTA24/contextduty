"""Minimal MCP stdio server exposing ContextDuty as tools.

Implements:
- initialize
- ping
- tools/list
- tools/call

Spec: https://modelcontextprotocol.io/specification/2025-06-18/server/tools
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .engine import redact_file, report_to_json, scan_file, scan_text
from .policy import load_policy

PROTOCOL_VERSION = "2025-06-18"


def _send(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _err(_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": _id, "error": {"code": code, "message": message}}


def _ok(_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": _id, "result": result}


def _tool_result(
    text: str, is_error: bool = False, structured: dict[str, Any] | None = None
) -> dict[str, Any]:
    payload: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None:
        payload["structuredContent"] = structured
    return payload


_POLICY_PATH_PROP: dict[str, Any] = {
    "type": "string",
    "description": (
        "Optional path to a .contextduty.json policy that sets which detectors run and "
        "whether each one redacts, warns or blocks. Relative paths resolve against the "
        "server's working directory. If omitted, or if the file does not exist, the "
        "default policy is used: every built-in detector on, all in redact mode."
    ),
}

_COUNTS_PROPS: dict[str, Any] = {
    "findings_count": {
        "type": "integer",
        "description": "Total number of sensitive values found.",
    },
    "detector_counts": {
        "type": "object",
        "additionalProperties": {"type": "integer"},
        "description": 'Number of findings per detector, e.g. {"aws_key": 1, "email": 2}.',
    },
    "blocked": {
        "type": "boolean",
        "description": "True if a detector in block mode matched.",
    },
}

_DETECTS = (
    "Detects about 60 kinds of secrets and PII: cloud and SaaS API keys (AWS, GCP, Azure, "
    "GitHub, Stripe, Slack, OpenAI, Anthropic and more), private keys, JWTs and bearer "
    "tokens, database connection strings, credit cards, emails, phone numbers and "
    "national IDs."
)


def _tools_list() -> list[dict[str, Any]]:
    return [
        {
            "name": "contextduty_scan_text",
            "title": "Scan and redact text",
            "description": (
                "Check a text string for secrets and PII and get back a redacted copy. Use it "
                "on content you hold in memory before sending it to a model, writing it to a "
                "log, or sharing it: prompts, command output, log lines, config snippets. For "
                "files on disk, use contextduty_scan or contextduty_redact instead. "
                + _DETECTS
                + " Returns per-detector counts and redacted_text, where each match is "
                "replaced by a mask such as <AWS_KEY_1a5d44a2dc>; the same value always gets "
                "the same mask. The response never includes matched values, except for "
                "detectors the policy sets to warn, which are counted but left in the text. "
                "If a block-mode detector matches, blocked is true and the result is marked "
                "as an error, but the redacted text is still returned. Read-only and local: "
                "nothing is written or sent anywhere."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {
                        "type": "string",
                        "description": "The text to scan. Any length; multi-line is fine.",
                    },
                    "policyPath": _POLICY_PATH_PROP,
                },
                "required": ["text"],
                "additionalProperties": False,
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    **_COUNTS_PROPS,
                    "redacted_text": {
                        "type": "string",
                        "description": "The input with each match replaced by a mask.",
                    },
                },
                "required": ["findings_count", "detector_counts", "blocked", "redacted_text"],
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "contextduty_scan",
            "title": "Scan a file",
            "description": (
                "Find secrets and PII in a file on disk without changing it. Use it to check a "
                "file before reading it into context, committing it or sharing it, and to "
                "find exactly where the sensitive values are. To get a cleaned copy, use "
                "contextduty_redact; for text you already hold, use contextduty_scan_text. "
                + _DETECTS
                + " Returns counts per detector, blocked and blocked_by (detectors in block "
                "mode that matched), and a findings list giving path, line, column, "
                "end_column, detector and action for each match. Matched values are never "
                "included, so the result is safe to show or log. Reads the file only; "
                "Jupyter notebooks are supported. Fails if the file does not exist."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": (
                            "Path of the file to scan, absolute or relative to the server's "
                            "working directory."
                        ),
                    },
                    "policyPath": _POLICY_PATH_PROP,
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            "outputSchema": {
                "type": "object",
                "properties": dict(_COUNTS_PROPS),
                "required": ["findings_count", "detector_counts", "blocked"],
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "contextduty_redact",
            "title": "Write a redacted copy of a file",
            "description": (
                "Write a copy of a file with every secret and PII value replaced by a mask "
                "such as <AWS_KEY_1a5d44a2dc>; the same value always gets the same mask. Use "
                "it to produce a version of a file that is safe to read into context, attach "
                "or share. To only locate findings, use contextduty_scan. "
                + _DETECTS
                + " The input file is not modified unless outputPath is the same path. "
                "outputPath is overwritten if it exists. Private keys are masked as one "
                "block, and Jupyter notebooks stay valid JSON. Detectors the policy sets to "
                "warn are counted but not masked. Returns counts per detector, blocked, "
                "blocked_by and output_path; matched values are never included."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "inputPath": {
                        "type": "string",
                        "description": (
                            "Path of the file to read, absolute or relative to the server's "
                            "working directory."
                        ),
                    },
                    "outputPath": {
                        "type": "string",
                        "description": (
                            "Path to write the redacted copy to. Overwritten if it exists. "
                            "Pass the same path as inputPath to redact the file in place."
                        ),
                    },
                    "policyPath": _POLICY_PATH_PROP,
                },
                "required": ["inputPath", "outputPath"],
                "additionalProperties": False,
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    **_COUNTS_PROPS,
                    "output_path": {
                        "type": "string",
                        "description": "Where the redacted copy was written.",
                    },
                },
                "required": ["findings_count", "detector_counts", "blocked", "output_path"],
            },
            "annotations": {
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
    ]


def _load_policy(policy_path: str | None):
    if not policy_path:
        return load_policy(None)
    p = Path(policy_path)
    if not p.exists():
        return load_policy(None)
    return load_policy(p)


def _handle_tools_call(params: dict[str, Any]) -> dict[str, Any]:
    name = params.get("name")
    args = params.get("arguments") or {}

    if name == "contextduty_scan_text":
        text = args.get("text")
        if not isinstance(text, str):
            raise ValueError("Missing required argument: text")
        policy = _load_policy(args.get("policyPath"))
        result = scan_text(text, policy)
        structured = {
            "findings_count": result.scan.findings_count,
            "detector_counts": result.scan.detector_counts,
            "blocked": result.scan.blocked,
            "redacted_text": result.redacted_text,
        }
        report = json.dumps(structured, indent=2)
        return _tool_result(report, is_error=result.scan.blocked, structured=structured)

    if name == "contextduty_scan":
        path = args.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError("Missing required argument: path")
        policy = _load_policy(args.get("policyPath"))
        result = scan_file(Path(path), policy)
        report = report_to_json(result)
        structured = {
            "findings_count": result.findings_count,
            "detector_counts": result.detector_counts,
            "blocked": result.blocked,
        }
        return _tool_result(report, is_error=False, structured=structured)

    if name == "contextduty_redact":
        input_path = args.get("inputPath")
        output_path = args.get("outputPath")
        if not isinstance(input_path, str) or not input_path:
            raise ValueError("Missing required argument: inputPath")
        if not isinstance(output_path, str) or not output_path:
            raise ValueError("Missing required argument: outputPath")
        policy = _load_policy(args.get("policyPath"))
        result = redact_file(Path(input_path), Path(output_path), policy)
        report = report_to_json(result)
        structured = {
            "findings_count": result.findings_count,
            "detector_counts": result.detector_counts,
            "blocked": result.blocked,
            "output_path": output_path,
        }
        return _tool_result(report, is_error=False, structured=structured)

    raise KeyError(f"Unknown tool: {name}")


def run_stdio() -> None:
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue

        try:
            msg = json.loads(raw)
        except Exception:
            continue

        _id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if _id is None:
            continue

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "contextduty", "version": __version__},
                }
                _send(_ok(_id, result))
                continue

            if method == "ping":
                # Liveness check — must answer with an empty result.
                # https://modelcontextprotocol.io/specification/2025-06-18/basic/utilities/ping
                _send(_ok(_id, {}))
                continue

            if method == "tools/list":
                _send(_ok(_id, {"tools": _tools_list()}))
                continue

            if method == "tools/call":
                try:
                    payload = _handle_tools_call(params)
                    _send(_ok(_id, payload))
                except KeyError as e:
                    _send(_err(_id, -32602, str(e)))
                except Exception as e:
                    _send(_ok(_id, _tool_result(f"{type(e).__name__}: {e}", is_error=True)))
                continue

            _send(_err(_id, -32601, f"Method not found: {method}"))
        except Exception as e:
            _send(_err(_id, -32603, f"Server error: {type(e).__name__}: {e}"))


def main() -> None:
    run_stdio()


if __name__ == "__main__":
    main()
