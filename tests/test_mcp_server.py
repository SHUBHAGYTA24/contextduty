"""Tests for the MCP stdio server (contextduty-mcp)."""

from __future__ import annotations

import json
import subprocess
import sys


def _rpc(*messages: dict) -> list[dict]:
    """Send JSON-RPC messages to a fresh server; return its responses in order."""
    proc = subprocess.run(
        [sys.executable, "-c", "from contextduty.mcp_server import main; main()"],
        input="".join(json.dumps(m) + "\n" for m in messages),
        capture_output=True,
        text=True,
        timeout=30,
    )
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def test_ping_returns_empty_result():
    (resp,) = _rpc({"jsonrpc": "2.0", "id": 7, "method": "ping"})
    assert resp == {"jsonrpc": "2.0", "id": 7, "result": {}}


def test_ping_works_after_initialize():
    responses = _rpc(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": "p", "method": "ping"},
    )
    assert [r["id"] for r in responses] == [1, "p"]  # the notification gets no reply
    assert responses[0]["result"]["serverInfo"]["name"] == "contextduty"
    assert responses[1]["result"] == {}


def test_tools_list_and_unknown_method():
    tools, unknown = _rpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 2, "method": "nope"},
    )
    assert {t["name"] for t in tools["result"]["tools"]} == {
        "contextduty_scan_text",
        "contextduty_scan",
        "contextduty_redact",
    }
    assert unknown["error"]["code"] == -32601


def test_scan_text_tool_redacts():
    (resp,) = _rpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "contextduty_scan_text",
                "arguments": {"text": "key AKIAIOSFODNN7EXAMPLE"},
            },
        }
    )
    structured = resp["result"]["structuredContent"]
    assert structured["detector_counts"] == {"aws_key": 1}
    assert "AKIAIOSFODNN7EXAMPLE" not in structured["redacted_text"]
