"""Tool definitions: what agents read to pick and call a tool.

The outputSchema checks matter beyond docs: MCP clients may validate
structuredContent against the advertised schema and reject mismatches.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from contextduty import mcp_server

TOOLS = {t["name"]: t for t in mcp_server._tools_list()}
_TYPES = {"integer": int, "boolean": bool, "string": str, "object": dict}


def _conforms(value: dict, schema: dict) -> None:
    for key in schema.get("required", []):
        assert key in value, f"missing {key}"
    for key, prop in schema["properties"].items():
        if key not in value:
            continue
        expected = _TYPES[prop["type"]]
        assert isinstance(value[key], expected), f"{key} is not {prop['type']}"
        if expected is int:
            assert not isinstance(value[key], bool)
        if expected is dict and "additionalProperties" in prop:
            inner = _TYPES[prop["additionalProperties"]["type"]]
            assert all(isinstance(v, inner) for v in value[key].values())


@pytest.fixture
def leaky(tmp_path: Path) -> Path:
    f = tmp_path / "leaky.env"
    f.write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nowner=bob@example.com\n")
    return f


def test_every_tool_is_fully_described():
    for name, tool in TOOLS.items():
        assert tool["title"] and len(tool["description"]) > 200, name
        assert "  " not in tool["description"], name
        assert ".Use" not in tool["description"], name
        for pname, prop in tool["inputSchema"]["properties"].items():
            assert len(prop.get("description", "")) > 20, f"{name}.{pname}"
        assert tool["inputSchema"]["additionalProperties"] is False
        assert set(tool["annotations"]) == {
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        }
        assert tool["annotations"]["openWorldHint"] is False


def test_descriptions_point_to_the_right_sibling_tool():
    assert "contextduty_scan " in TOOLS["contextduty_scan_text"]["description"]
    assert "contextduty_redact" in TOOLS["contextduty_scan"]["description"]
    assert "contextduty_scan_text" in TOOLS["contextduty_scan"]["description"]
    assert "contextduty_scan." in TOOLS["contextduty_redact"]["description"]


def test_annotations_match_side_effects():
    assert TOOLS["contextduty_scan_text"]["annotations"]["readOnlyHint"] is True
    assert TOOLS["contextduty_scan"]["annotations"]["readOnlyHint"] is True
    redact = TOOLS["contextduty_redact"]["annotations"]
    assert redact["readOnlyHint"] is False and redact["destructiveHint"] is True


def test_scan_text_output_matches_schema_and_hides_values():
    r = mcp_server._handle_tools_call(
        {"name": "contextduty_scan_text", "arguments": {"text": "key AKIAIOSFODNN7EXAMPLE"}}
    )
    _conforms(r["structuredContent"], TOOLS["contextduty_scan_text"]["outputSchema"])
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(r)
    assert "<AWS_KEY_" in r["structuredContent"]["redacted_text"]


def test_scan_output_matches_schema_and_hides_values(leaky: Path):
    r = mcp_server._handle_tools_call(
        {"name": "contextduty_scan", "arguments": {"path": str(leaky)}}
    )
    _conforms(r["structuredContent"], TOOLS["contextduty_scan"]["outputSchema"])
    dumped = json.dumps(r)
    assert "AKIAIOSFODNN7EXAMPLE" not in dumped and "bob@example.com" not in dumped
    finding = json.loads(r["content"][0]["text"])["findings"][0]
    assert set(finding) == {"path", "line", "column", "end_column", "detector", "action"}


def test_redact_output_matches_schema_and_keeps_input(leaky: Path, tmp_path: Path):
    out = tmp_path / "clean.env"
    out.write_text("stale")
    r = mcp_server._handle_tools_call(
        {
            "name": "contextduty_redact",
            "arguments": {"inputPath": str(leaky), "outputPath": str(out)},
        }
    )
    _conforms(r["structuredContent"], TOOLS["contextduty_redact"]["outputSchema"])
    assert "AKIAIOSFODNN7EXAMPLE" in leaky.read_text()  # input untouched
    assert "AKIAIOSFODNN7EXAMPLE" not in out.read_text()  # output overwritten
    assert "stale" not in out.read_text()


def test_warn_mode_caveat_is_true(tmp_path: Path):
    """The descriptions promise warn-mode matches stay in the text; keep that honest."""
    policy = tmp_path / "p.json"
    policy.write_text(json.dumps({"mode": "redact", "detector_modes": {"email": "warn"}}))
    r = mcp_server._handle_tools_call(
        {
            "name": "contextduty_scan_text",
            "arguments": {"text": "bob@example.com", "policyPath": str(policy)},
        }
    )
    assert r["structuredContent"]["redacted_text"] == "bob@example.com"
    assert "warn" in TOOLS["contextduty_scan_text"]["description"]
    assert "warn" in TOOLS["contextduty_redact"]["description"]


def test_missing_policy_falls_back_to_default_as_documented():
    r = mcp_server._handle_tools_call(
        {
            "name": "contextduty_scan_text",
            "arguments": {"text": "AKIAIOSFODNN7EXAMPLE", "policyPath": "/no/such/policy.json"},
        }
    )
    assert r["structuredContent"]["findings_count"] == 1
    assert "does not exist" in mcp_server._POLICY_PATH_PROP["description"]
