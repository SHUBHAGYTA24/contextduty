"""Private keys are masked as whole blocks, not just their BEGIN line.

The key material below is made-up base64, not a real key.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from contextduty.agent_hooks import handle_claude_code, tool_policy
from contextduty.engine import redact_file, scan_file, scan_text
from contextduty.policy import load_policy

BODY = [
    "MIIEowIBAAKCAQEAq8Zf2kT9wQ3pL7nV1xR4bY6cJ0dH5sE2uM8tK3gA9fW1oN7i",
    "Xv4ZcPq2LmR8sT6yU0wE3dF9hJ1kB5nV7xC2aQ4zG8tY6uI0oP3lK9jH5fD1sA7",
    "Zx4cV6bN8mQ2wE0rT3yU5iO7pA9sD1fG3hJ5kL7zX9cV1bN3mQ5wE7rT9yU1i==",
]


def pem(kind: str = "RSA PRIVATE KEY", body: list[str] = BODY) -> str:
    return "\n".join([f"-----BEGIN {kind}-----", *body, f"-----END {kind}-----"])


@pytest.fixture
def policy():
    return load_policy(None)


def leaked(text: str) -> bool:
    return any(line[:24] in text for line in BODY)


# ── scan_text (agent hooks, MCP, proxy, notebook helpers, scrub) ────────────


@pytest.mark.parametrize(
    "kind",
    [
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    ],
)
def test_whole_block_is_masked(policy, kind):
    text = f"config:\n{pem(kind)}\nthanks for helping\n"
    out = scan_text(text, policy)
    assert not leaked(out.redacted_text)
    assert "-----END" not in out.redacted_text
    assert out.redacted_text.startswith("config:\n<PRIVATE_KEY_BLOCK_")
    assert out.redacted_text.endswith("\nthanks for helping\n")
    assert out.scan.detector_counts == {"private_key_block": 1}


def test_pgp_block_with_armor_headers(policy):
    block = "\n".join(
        [
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "Version: GnuPG v2",
            "Comment: made-up test data",
            "",
            *BODY,
            "=Ab3d",
            "-----END PGP PRIVATE KEY BLOCK-----",
        ]
    )
    out = scan_text(f"{block}\nafter", policy)
    assert not leaked(out.redacted_text) and "Version:" not in out.redacted_text
    assert out.redacted_text.endswith("\nafter")
    assert out.scan.detector_counts == {"pgp_private": 1}


def test_encrypted_legacy_pem_headers(policy):
    body = [
        "Proc-Type: 4,ENCRYPTED",
        "DEK-Info: AES-128-CBC,2F1E3D4C5B6A79880716253443526170",
        "",
        *BODY,
    ]
    out = scan_text(pem("RSA PRIVATE KEY", body), policy)
    assert not leaked(out.redacted_text) and "DEK-Info" not in out.redacted_text


def test_escaped_newlines_in_raw_json(policy):
    """A key inside raw JSON text has literal \\n escapes, all on one line."""
    raw = json.dumps({"key": pem(), "next": "value"})
    assert "\\n" in raw
    out = scan_text(raw, policy)
    assert not leaked(out.redacted_text)
    assert json.loads(out.redacted_text)["next"] == "value"  # JSON still valid


def test_single_line_key(policy):
    out = scan_text("KEY=" + pem().replace("\n", " ") + " # rotate", policy)
    assert not leaked(out.redacted_text)
    assert out.redacted_text.endswith(" # rotate")


def test_truncated_key_takes_only_base64_runs(policy):
    text = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(BODY[:2]) + "\nthanks, that helps"
    out = scan_text(text, policy)
    assert not leaked(out.redacted_text)
    assert out.redacted_text.endswith("\nthanks, that helps")


def test_two_keys_two_distinct_masks(policy):
    other = [line[::-1] for line in BODY]
    out = scan_text(f"{pem()}\n---\n{pem(body=other)}\n", policy)
    masks = [w for w in out.redacted_text.split() if w.startswith("<PRIVATE_KEY_BLOCK_")]
    assert len(masks) == 2 and masks[0] != masks[1]
    assert out.scan.detector_counts == {"private_key_block": 2}


def test_warn_mode_leaves_text_and_still_counts(policy):
    warn = replace(policy, detector_modes={"private_key_block": "warn"})
    text = pem()
    out = scan_text(text, warn)
    assert out.redacted_text == text
    assert out.scan.detector_counts == {"private_key_block": 1}


def test_block_mode_masks_and_blocks(policy):
    block = replace(policy, detector_modes={"private_key_block": "block"})
    out = scan_text(pem(), block)
    assert out.scan.blocked and not leaked(out.redacted_text)


def test_disabled_detector_is_left_alone(policy):
    off = replace(policy, detectors=policy.detectors - {"private_key_block"})
    assert scan_text(pem(), off).redacted_text == pem()


def test_unrelated_dashes_untouched(policy):
    text = "-----BEGIN CERTIFICATE-----\nMIIBpublicdata\n-----END CERTIFICATE-----\n"
    out = scan_text(text, policy)
    assert "MIIBpublicdata" in out.redacted_text  # certificates are public


# ── redact_file, notebooks, agent hooks ─────────────────────────────────────


def test_redact_file_matches_scan_counts(tmp_path, policy):
    src = tmp_path / "id_rsa.txt"
    src.write_text(f"before\n{pem()}\nafter\n")
    dst = tmp_path / "out.txt"
    result = redact_file(src, dst, policy)
    out = dst.read_text()
    assert not leaked(out) and out.startswith("before\n") and out.endswith("after\n")
    assert (
        result.detector_counts == scan_file(src, policy).detector_counts == {"private_key_block": 1}
    )


def test_notebook_cell_spanning_lines(tmp_path, policy):
    lines = [line + "\n" for line in pem().split("\n")]
    nb = {
        "cells": [{"cell_type": "code", "source": ["key = '''\n", *lines, "'''\n"], "outputs": []}],
        "metadata": {},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    src = tmp_path / "n.ipynb"
    src.write_text(json.dumps(nb))
    dst = tmp_path / "out.ipynb"
    redact_file(src, dst, policy)
    out = json.loads(dst.read_text())
    source = "".join(out["cells"][0]["source"])
    assert not leaked(source)
    assert source.startswith("key = '''\n<PRIVATE_KEY_BLOCK_") and source.endswith("'''\n")


def test_agent_hook_masks_key_in_shell_output(tmp_path, policy):
    payload = {
        "hook_event_name": "PostToolUse",
        "cwd": str(tmp_path),
        "tool_name": "Bash",
        "tool_input": {"command": "cat ~/.ssh/id_rsa"},
        "tool_response": {
            "stdout": pem() + "\n",
            "stderr": "",
            "interrupted": False,
            "isImage": False,
        },
    }
    decision = handle_claude_code(payload, tool_policy(policy))
    stdout = decision["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    assert not leaked(stdout) and stdout.startswith("<PRIVATE_KEY_BLOCK_")
