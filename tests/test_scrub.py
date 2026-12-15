"""contextduty scrub — masking secrets that agents already wrote to disk."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from contextduty import scrub
from contextduty.agent_hooks import tool_policy
from contextduty.policy import load_policy

AWS = "AKIAIOSFODNN7EXAMPLE"
OPENAI = "sk-proj-Q2xhdWRlRGVtb0tleUZvckNvbnRleHREdXR5MDAwMDAw"
OLD = time.time() - 3600  # well outside the active window


@pytest.fixture
def policy():
    return tool_policy(load_policy(None))


def age(path: Path, when: float = OLD) -> Path:
    os.utime(path, (when, when))
    return path


def transcript(tmp_path: Path, *records: dict, name: str = "session.jsonl") -> Path:
    p = tmp_path / name
    p.write_text("".join(json.dumps(r) + "\n" for r in records))
    return age(p)


def no_secrets_in(text: str) -> bool:
    return all(s not in text for s in (AWS, OPENAI))


# ── format preservation ─────────────────────────────────────────────────────


def test_jsonl_masks_nested_strings_and_stays_valid(tmp_path, policy):
    p = transcript(
        tmp_path,
        {"type": "user", "message": {"content": f"my key is {AWS}"}},
        {"type": "tool_result", "content": [{"type": "text", "text": f"OPENAI_API_KEY={OPENAI}"}]},
        {"type": "assistant", "message": {"content": "nothing to see"}},
    )
    report = scrub.scrub_file(p, policy, apply=True)
    assert report.status == "scrubbed"
    assert report.masked == {"aws_key": 1, "openai_key": 1} or report.masked_count >= 2
    out = p.read_text()
    assert no_secrets_in(out)
    lines = out.splitlines()
    assert len(lines) == 3
    for line in lines:
        json.loads(line)  # every line still parses
    assert "<AWS_KEY_" in lines[0]


def test_untouched_jsonl_lines_keep_their_exact_bytes(tmp_path, policy):
    clean = '{"type": "assistant",   "spacing": "kept exactly"}\n'
    p = tmp_path / "s.jsonl"
    p.write_text(clean + json.dumps({"content": AWS}) + "\n")
    age(p)
    scrub.scrub_file(p, policy, apply=True)
    assert p.read_text().startswith(clean)


def test_secret_split_by_json_escapes_is_found(tmp_path, policy):
    """In a transcript, text after a newline is stored as ``\\nAKIA…``; on the
    raw line the key has no word boundary before it, so a raw-text scan misses
    it. Scanning the decoded string finds it."""
    from contextduty.engine import scan_text

    p = transcript(tmp_path, {"content": f"output:\n{AWS}\ndone"})
    raw = p.read_text()
    assert "\\n" + AWS in raw
    assert scan_text(raw, policy).scan.findings_count == 0  # the raw line hides it
    report = scrub.scrub_file(p, policy, apply=True)
    assert report.status == "scrubbed" and report.masked == {"aws_key": 1}
    assert AWS not in p.read_text()
    json.loads(p.read_text())


def test_invalid_json_line_is_scrubbed_as_text(tmp_path, policy):
    p = tmp_path / "s.jsonl"
    p.write_text(f'{{"truncated": "{AWS}\n')
    age(p)
    scrub.scrub_file(p, policy, apply=True)
    assert AWS not in p.read_text()


def test_json_file_keeps_indentation(tmp_path, policy):
    p = tmp_path / "meta.json"
    p.write_text(json.dumps({"prompt": f"use {AWS}"}, indent=2) + "\n")
    age(p)
    scrub.scrub_file(p, policy, apply=True)
    out = p.read_text()
    assert AWS not in out and out.startswith('{\n  "prompt"') and out.endswith("}\n")


def test_markdown_memory_is_scrubbed_as_text(tmp_path, policy):
    p = tmp_path / "memory.md"
    p.write_text(f"# Notes\n\n- deploy key: {AWS}\n- other line\n")
    age(p)
    scrub.scrub_file(p, policy, apply=True)
    out = p.read_text()
    assert AWS not in out and "- other line\n" in out


def test_emails_are_reported_but_not_masked(tmp_path, policy):
    p = transcript(tmp_path, {"content": "Co-Authored-By: Dev <dev@company.com>"})
    report = scrub.scrub_file(p, policy, apply=True)
    assert report.status == "clean"
    assert report.warned == {"email": 1}
    assert "dev@company.com" in p.read_text()


# ── safety rules ────────────────────────────────────────────────────────────


def test_dry_run_changes_nothing(tmp_path, policy):
    p = transcript(tmp_path, {"content": AWS})
    before = p.read_bytes()
    report = scrub.scrub_file(p, policy, apply=False)
    assert report.status == "found" and report.masked == {"aws_key": 1}
    assert p.read_bytes() == before


def test_recently_modified_files_are_left_alone(tmp_path, policy):
    p = transcript(tmp_path, {"content": AWS})
    age(p, time.time())  # just written: a session may still be appending
    report = scrub.scrub_file(p, policy, apply=True)
    assert report.status == "active"
    assert AWS in p.read_text()
    assert scrub.scrub_file(p, policy, apply=True, include_active=True).status == "scrubbed"


def test_file_changed_during_scrub_is_left_alone(tmp_path, policy, monkeypatch):
    p = transcript(tmp_path, {"content": AWS})
    real = scrub.scrub_content

    def append_while_scanning(text, suffix, pol):
        with p.open("a") as fh:
            fh.write(json.dumps({"content": "new line from a live session"}) + "\n")
        return real(text, suffix, pol)

    monkeypatch.setattr(scrub, "scrub_content", append_while_scanning)
    report = scrub.scrub_file(p, policy, apply=True)
    assert report.status == "changed"
    assert "new line from a live session" in p.read_text()  # nothing lost


def test_file_mode_is_kept_and_no_temp_files_left(tmp_path, policy):
    p = transcript(tmp_path, {"content": AWS})
    p.chmod(0o600)
    age(p)
    scrub.scrub_file(p, policy, apply=True)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert [f.name for f in tmp_path.iterdir()] == ["session.jsonl"]


def test_binary_and_non_utf8_files_are_skipped(tmp_path, policy):
    b = tmp_path / "blob.bin"
    b.write_bytes(b"\x00\x01" + AWS.encode())
    n = tmp_path / "latin.txt"
    n.write_bytes(f"caf\xe9 {AWS}".encode("latin-1"))
    for f in (b, n):
        age(f)
        assert scrub.scrub_file(f, policy, apply=True).status == "skipped"


def test_reports_never_contain_values_or_masks(tmp_path, policy):
    p = transcript(tmp_path, {"content": f"{AWS} {OPENAI}"})
    reports = scrub.scrub([p], policy, apply=False)
    text = scrub.format_report(reports, apply=False, source="test")
    as_json = json.dumps([r.to_dict() for r in reports])
    for out in (text, as_json):
        assert no_secrets_in(out)
        assert "<AWS_KEY_" not in out and "<OPENAI_KEY_" not in out


# ── discovery ───────────────────────────────────────────────────────────────


def test_claude_code_discovery(tmp_path, monkeypatch):
    home = tmp_path / "claude"
    proj = home / "projects" / "-Users-me-app"
    (proj / "abc" / "subagents").mkdir(parents=True)
    (proj / "memory").mkdir()
    (home / "file-history" / "abc").mkdir(parents=True)
    (home / "shell-snapshots").mkdir()
    (home / "sessions").mkdir()
    wanted = [
        proj / "abc.jsonl",
        proj / "abc" / "subagents" / "agent-1.jsonl",
        proj / "abc" / "subagents" / "agent-1.meta.json",
        proj / "memory" / "notes.md",
        home / "history.jsonl",
        home / "file-history" / "abc" / "deadbeef@v2",
        home / "shell-snapshots" / "snapshot-zsh.sh",
    ]
    unwanted = [home / "settings.json", home / "sessions" / "x.key", proj / "cache.bin"]
    for f in wanted + unwanted:
        f.write_text("x")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home))
    assert scrub.claude_code_home() == home
    assert scrub.claude_code_files() == sorted(wanted)


def test_expand_paths_skips_vcs_dirs(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    (tmp_path / "a.jsonl").write_text("x")
    assert scrub.expand_paths([tmp_path]) == [tmp_path / "a.jsonl"]


# ── CLI ─────────────────────────────────────────────────────────────────────


def run_cli(*args: str, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = {**os.environ, "CONTEXTDUTY_AUDIT_LOG": "off", **(env_extra or {})}
    return subprocess.run(
        [sys.executable, "-m", "contextduty.cli", "scrub", *args],
        capture_output=True,
        text=True,
        env=env,
    )


def test_cli_dry_run_then_apply(tmp_path):
    p = transcript(tmp_path, {"content": AWS})
    dry = run_cli(str(tmp_path))
    assert dry.returncode == 0, dry.stderr
    assert "would mask: aws_key ×1" in dry.stdout
    assert "Run again with --apply" in dry.stdout
    assert AWS in p.read_text()

    applied = run_cli(str(tmp_path), "--apply")
    assert "masked: aws_key ×1" in applied.stdout
    assert AWS not in p.read_text()
    assert no_secrets_in(dry.stdout + applied.stdout)


def test_cli_json_and_default_claude_home(tmp_path):
    home = tmp_path / "claude"
    (home / "projects" / "p").mkdir(parents=True)
    transcript(home / "projects" / "p", {"content": AWS})
    out = run_cli("--format", "json", env_extra={"CLAUDE_CONFIG_DIR": str(home)})
    data = json.loads(out.stdout)
    assert data["applied"] is False and data["files_scanned"] == 1
    assert data["files"][0]["to_mask"] == {"aws_key": 1}


def test_cli_audits_scrubbed_files(tmp_path):
    transcript(tmp_path, {"content": AWS})
    log = tmp_path / "audit.jsonl"
    run_cli(
        str(tmp_path / "session.jsonl"), "--apply", env_extra={"CONTEXTDUTY_AUDIT_LOG": str(log)}
    )
    entry = json.loads(log.read_text().splitlines()[-1])
    assert entry["operation"] == "scrub"
    assert entry["detector_counts"] == {"aws_key": 1}
    assert AWS not in log.read_text()


def test_private_key_in_transcript_is_fully_masked(tmp_path, policy):
    body = "MIIEowIBAAKCAQEAq8Zf2kT9wQ3pL7nV1xR4bY6cJ0dH5sE2uM8tK3gA9fW1oN7i"
    key = f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----"
    p = transcript(tmp_path, {"type": "tool_result", "content": f"$ cat id_rsa\n{key}\n"})
    report = scrub.scrub_file(p, policy, apply=True)
    assert report.masked == {"private_key_block": 1}
    out = p.read_text()
    assert body[:24] not in out and "-----END" not in out
    json.loads(out)
