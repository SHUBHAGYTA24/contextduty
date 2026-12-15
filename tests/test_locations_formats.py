"""Tests for finding locations, text/SARIF output and the scan --format flag."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from contextduty.engine import Location, ScanResult, report_to_json, scan_dir, scan_file
from contextduty.formats import display_path, format_sarif, format_text
from contextduty.policy import load_policy

AWS = "AKIAIOSFODNN7EXAMPLE"
OPENAI = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD"
SECRETS = (AWS, OPENAI, "bob@acme.io")


def _policy(tmp_path, **cfg):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(cfg))
    return load_policy(path)


@pytest.fixture
def repo(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(f'x = 1\nAWS = "{AWS}"\nmail = "bob@acme.io"\n')
    (src / "b.py").write_text(f"clean = True\nkey = '{OPENAI}'\n")
    (src / "c.py").write_text("nothing = 'here'\n")
    return tmp_path


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


def test_scan_file_reports_line_and_columns(repo):
    result = scan_file(repo / "src" / "a.py", load_policy(None))
    by_det = {loc.detector: loc for loc in result.locations}
    aws = by_det["aws_key"]
    assert (aws.line, aws.column, aws.end_column) == (2, 8, 8 + len(AWS))
    assert aws.action == "redact"
    assert by_det["email"].line == 3
    assert len(result.locations) == result.findings_count


def test_locations_reflect_per_detector_mode(repo, tmp_path):
    policy = _policy(tmp_path, detector_modes={"aws_key": "block", "email": "warn"})
    actions = {
        loc.detector: loc.action for loc in scan_file(repo / "src" / "a.py", policy).locations
    }
    assert actions["aws_key"] == "block" and actions["email"] == "warn"


def test_allow_listed_values_have_no_location(repo, tmp_path):
    policy = _policy(tmp_path, allow_patterns={"email": [r"@acme\.io$"]})
    result = scan_file(repo / "src" / "a.py", policy)
    assert "email" not in {loc.detector for loc in result.locations}
    assert len(result.locations) == result.findings_count


def test_scan_dir_merges_locations_in_path_order(repo):
    result = scan_dir(repo / "src", load_policy(None), workers=1)
    paths = [Path(loc.path).name for loc in result.locations]
    assert paths == sorted(paths)
    assert {"a.py", "b.py"} <= set(paths) and "c.py" not in paths
    assert len(result.locations) == result.findings_count


def test_scan_dir_skips_vcs_metadata(repo):
    for vcs in (".git", ".hg", ".svn"):
        (repo / vcs).mkdir()
        (repo / vcs / "config").write_text(f"key = '{AWS}'\n")
    result = scan_dir(repo, load_policy(None), workers=1)
    assert not any(
        part in {".git", ".hg", ".svn"} for f in result.files_scanned for part in Path(f).parts
    )
    assert all(".git" not in loc.path for loc in result.locations)
    assert any(Path(f).name == "a.py" for f in result.files_scanned)


def test_parallel_scan_keeps_locations(repo):
    for i in range(6):
        (repo / "src" / f"k{i}.py").write_text(f"k = '{AWS}'\n")
    seq = scan_dir(repo / "src", load_policy(None), workers=1)
    par = scan_dir(repo / "src", load_policy(None), workers=2)
    assert sorted(seq.locations, key=repr) == sorted(par.locations, key=repr)


def test_notebook_locations_point_into_the_json(tmp_path):
    nb = {
        "cells": [{"cell_type": "code", "source": ["x = 1\n", f"key = '{AWS}'\n"], "outputs": []}],
        "metadata": {},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    path = tmp_path / "n.ipynb"
    path.write_text(json.dumps(nb, indent=1))
    (loc,) = [
        loc for loc in scan_file(path, load_policy(None)).locations if loc.detector == "aws_key"
    ]
    raw_line = path.read_text().splitlines()[loc.line - 1]
    assert raw_line[loc.column - 1 : loc.end_column - 1] == AWS


def test_location_never_carries_the_value(repo):
    result = scan_dir(repo / "src", load_policy(None), workers=1)
    blob = json.dumps([loc.to_dict() for loc in result.locations])
    for secret in SECRETS:
        assert secret not in blob


def test_report_json_includes_findings_only_when_present(repo):
    data = json.loads(report_to_json(scan_file(repo / "src" / "a.py", load_policy(None))))
    assert {f["detector"] for f in data["findings"]} >= {"aws_key", "email"}
    clean = json.loads(report_to_json(scan_file(repo / "src" / "c.py", load_policy(None))))
    assert "findings" not in clean


def test_scan_result_default_locations_is_empty():
    assert ScanResult(findings_count=0, detector_counts={}, blocked=False).locations == []


# ---------------------------------------------------------------------------
# Text and SARIF formats
# ---------------------------------------------------------------------------


def test_display_path_relative_inside_base(tmp_path):
    inside = tmp_path / "src" / "a.py"
    assert display_path(str(inside), tmp_path) == "src/a.py"
    assert display_path("/elsewhere/x.py", tmp_path) == "/elsewhere/x.py"


def test_format_text(repo, tmp_path):
    policy = _policy(tmp_path, detector_modes={"aws_key": "block"})
    out = format_text(scan_dir(repo / "src", policy, workers=1), base=repo)
    assert "src/a.py:2:8  aws_key" in out and "block" in out
    assert out.rstrip().endswith("Blocked by: aws_key.")
    assert "findings in 2 files" in out
    for secret in SECRETS:
        assert secret not in out


def test_format_text_clean():
    result = ScanResult(0, {}, False, [], files_scanned=["a", "b"])
    assert format_text(result) == "No findings in 2 files."


def test_format_sarif_structure(repo, tmp_path):
    policy = _policy(tmp_path, detector_modes={"aws_key": "block", "email": "warn"})
    log = json.loads(format_sarif(scan_dir(repo / "src", policy, workers=1), repo, "9.9.9"))
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "ContextDuty" and driver["version"] == "9.9.9"
    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == sorted(rule_ids)
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["aws_key"] == "error" and levels["email"] == "note"
    assert levels["openai_key"] == "warning"
    for r in run["results"]:
        assert driver["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
        art = r["locations"][0]["physicalLocation"]["artifactLocation"]
        assert art["uriBaseId"] == "%SRCROOT%" and art["uri"].startswith("src/")
    for secret in SECRETS:
        assert secret not in json.dumps(log)


def test_format_sarif_empty_and_outside_base(tmp_path):
    empty = json.loads(format_sarif(ScanResult(0, {}, False), tmp_path, "1"))
    assert empty["runs"][0]["results"] == [] and empty["runs"][0]["tool"]["driver"]["rules"] == []
    loc = Location("/outside/x.py", 1, 1, 5, "aws_key", "redact")
    res = ScanResult(1, {"aws_key": 1}, False, [], locations=[loc])
    art = json.loads(format_sarif(res, tmp_path, "1"))["runs"][0]["results"][0]["locations"][0][
        "physicalLocation"
    ]["artifactLocation"]
    assert art["uri"].startswith("file://") and "uriBaseId" not in art


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _scan(*args, cwd):
    return subprocess.run(
        [sys.executable, "-m", "contextduty.cli", "scan", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
    )


def test_cli_text_format(repo):
    proc = _scan("src", "--format", "text", cwd=repo)
    assert proc.returncode == 0
    assert "src/a.py:2:8" in proc.stdout


def test_cli_sarif_format_and_block_exit_code(repo):
    (repo / ".contextduty.json").write_text(json.dumps({"detector_modes": {"aws_key": "block"}}))
    proc = _scan("src", "--format", "sarif", "--report", "out.sarif", cwd=repo)
    assert proc.returncode == 2
    log = json.loads(proc.stdout)  # stdout stays pure SARIF
    assert json.loads((repo / "out.sarif").read_text()) == log
    assert any(r["level"] == "error" for r in log["runs"][0]["results"])


def test_cli_json_default_has_findings(repo):
    proc = _scan("src/a.py", cwd=repo)
    data = json.loads(proc.stdout)
    assert data["findings"][0]["path"].endswith("a.py")


# ---------------------------------------------------------------------------
# Git pre-commit hook shows file:line:col
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("git") is None or shutil.which("file") is None,
    reason="needs git, bash and file(1)",
)
def test_pre_commit_hook_prints_locations(tmp_path):
    from contextduty.hooks import install_git_hook

    bin_dir = Path(sys.executable).parent
    if not (bin_dir / "contextduty").exists():
        pytest.skip("contextduty console script not installed next to the interpreter")
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".contextduty.json").write_text(
        json.dumps({"detector_modes": {"aws_key": "block"}})
    )
    install_git_hook(tmp_path)
    (tmp_path / "cfg.py").write_text(f'ok = 1\nKEY = "{AWS}"\n')
    subprocess.run(["git", "add", "cfg.py"], cwd=tmp_path, check=True)
    proc = subprocess.run(
        [*git, "commit", "-q", "-m", "t"], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode != 0
    assert "cfg.py:2:8  aws_key (block)" in out
    assert AWS not in out
