"""Decode-then-scan: secrets hidden in base64, hex or URL encoding, and
partly masked copies next to a key name."""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import replace
from pathlib import Path

import pytest

from contextduty import decode
from contextduty.agent_hooks import evaluate_text
from contextduty.detectors import stable_mask
from contextduty.engine import redact_file, scan_file, scan_text
from contextduty.policy import PolicyValidationError, load_policy
from tests import encoded_corpus as corpus

POLICY = load_policy(None)
NO_DECODE = replace(POLICY, decode_encoded=False)
AWS = corpus.AWS


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


# ── The labelled corpus ─────────────────────────────────────────────────────


@pytest.mark.parametrize("case", corpus.planted(), ids=lambda c: c.name)
def test_planted_variant_is_found(case):
    assert case.expect in scan_text(case.text, POLICY).scan.detector_counts


@pytest.mark.parametrize("case", corpus.lookalikes(), ids=lambda c: c.name)
def test_lookalike_stays_clean(case):
    # 50 rounds: several lookalikes are random bytes, so one pass proves little.
    for _ in range(50):
        text = _regen(case) if case.category in {"hash", "binary"} else case.text
        assert scan_text(text, POLICY).scan.detector_counts == {}, case.name


def _regen(case):
    return next(c for c in corpus.lookalikes() if c.name == case.name).text


@pytest.mark.parametrize("case", corpus.lookalikes(), ids=lambda c: c.name)
def test_lookalikes_are_clean_without_decoding_too(case):
    """Keeps the corpus honest: lookalikes measure only what decoding adds."""
    base = replace(NO_DECODE, detectors=POLICY.detectors - {"partial_secret"})
    assert scan_text(case.text, base).scan.detector_counts == {}


def test_planted_encoded_variants_need_decoding():
    """Without decoding, none of the encoded variants is found."""
    for case in corpus.planted():
        if case.category in {"base64", "base64url", "hex", "url", "nested"}:
            counts = scan_text(case.text, NO_DECODE).scan.detector_counts
            assert case.expect not in counts, case.name


def test_mime_wrapped_base64_is_found_when_lines_align():
    """76-character MIME lines are a multiple of 4, so each line decodes on its
    own. A secret that straddles a line break is still missed (known limit)."""
    (case,) = corpus.split_across_lines()
    assert case.expect in scan_text(case.text, POLICY).scan.detector_counts


# ── Redaction, masks and locations ──────────────────────────────────────────


def test_encoded_secret_gets_the_same_mask_as_the_plain_secret():
    plain = scan_text(f"key {AWS}", POLICY).redacted_text
    encoded = scan_text(f"key {_b64(AWS)}", POLICY).redacted_text
    assert plain == encoded == f"key {stable_mask('aws_key', AWS)}"


def test_redacted_output_has_no_encoded_or_plain_secret():
    text = f"a={_b64(AWS)} b={AWS.encode().hex()} c={_b64(_b64(AWS))}"
    out = scan_text(text, POLICY).redacted_text
    assert AWS not in out and _b64(AWS) not in out and AWS.encode().hex() not in out
    assert out.count("<AWS_KEY_") == 3


def test_scan_file_points_at_the_encoded_token(tmp_path: Path):
    token = _b64(AWS)
    f = tmp_path / "config.yaml"
    f.write_text(f"name: app\ncreds: {token}\n")
    (loc,) = scan_file(f, POLICY).locations
    assert (loc.line, loc.column, loc.end_column) == (2, 8, 8 + len(token))
    assert loc.detector == "aws_key"


def test_redact_file_masks_encoded_secret(tmp_path: Path):
    src, out = tmp_path / "in.env", tmp_path / "out.env"
    src.write_text(f"BLOB={_b64('AWS_ACCESS_KEY_ID=' + AWS)}\n")
    result = redact_file(src, out, POLICY)
    assert result.detector_counts.get("aws_key") == 1
    assert _b64("AWS_ACCESS_KEY_ID=" + AWS) not in out.read_text()


def test_notebook_location_uses_the_encoded_token(tmp_path: Path):
    token = _b64(AWS)
    nb = {"cells": [{"cell_type": "code", "source": [f"x = '{token}'\n"], "outputs": []}]}
    f = tmp_path / "n.ipynb"
    f.write_text(json.dumps(nb, indent=1))
    (loc,) = scan_file(f, POLICY).locations
    raw_line = f.read_text().splitlines()[loc.line - 1]
    assert raw_line[loc.column - 1 : loc.end_column - 1] == token


def test_token_fully_covered_by_a_plain_match_is_not_decoded():
    # docker_auth matches the whole quoted token, so it isn't counted twice.
    token = _b64("user:" + corpus.STRIPE)
    counts = scan_text(f'"auth": "{token}"', POLICY).scan.detector_counts
    assert counts == {"docker_auth": 1}


def test_partly_overlapping_matches_leave_no_encoded_tail():
    # api_key= stops at the first "+" or "/" in the value, so it covers only part of
    # the token; the decoded match covers the rest and the masks merge.
    token = _b64("??" + corpus.GITHUB + "??>>")
    assert "+" in token or "/" in token
    text = f"apiKey: {token} end"
    result = scan_text(text, POLICY)
    assert "github_pat" in result.scan.detector_counts
    out = result.redacted_text
    assert out.endswith(" end") and token[-8:] not in out
    assert "+" not in out and "/" not in out


# ── Policy ──────────────────────────────────────────────────────────────────


def test_decode_can_be_turned_off(tmp_path: Path):
    p = tmp_path / ".contextduty.json"
    p.write_text(json.dumps({"decode_encoded": False}))
    policy = load_policy(p)
    assert policy.decode_encoded is False
    assert scan_text(f"x {_b64(AWS)}", policy).scan.detector_counts == {}


def test_decode_setting_inherits_through_extends(tmp_path: Path):
    (tmp_path / "base.json").write_text(json.dumps({"decode_encoded": False}))
    child = tmp_path / "child.json"
    child.write_text(json.dumps({"extends": "base.json"}))
    assert load_policy(child).decode_encoded is False
    child.write_text(json.dumps({"extends": "base.json", "decode_encoded": True}))
    assert load_policy(child).decode_encoded is True


def test_decode_setting_must_be_boolean(tmp_path: Path):
    p = tmp_path / ".contextduty.json"
    p.write_text(json.dumps({"decode_encoded": "yes"}))
    with pytest.raises(PolicyValidationError):
        load_policy(p)


def test_allow_patterns_apply_to_the_decoded_value():
    policy = replace(POLICY, allow_patterns={"aws_key": ["EXAMPLE$"]})
    assert scan_text(f"x {_b64(AWS)}", policy).scan.detector_counts == {}


def test_block_mode_applies_to_encoded_matches():
    policy = replace(POLICY, detector_modes={"aws_key": "block"})
    assert scan_text(f"x {_b64(AWS)}", policy).scan.blocked is True


# ── partial_secret: a weak signal, warn by default ──────────────────────────

MASKED = "api_key = sk_live_4eC3****7dc"


def test_partial_secret_warns_and_leaves_text_alone():
    result = scan_text(MASKED, POLICY)
    assert result.scan.detector_counts == {"partial_secret": 1}
    assert result.redacted_text == MASKED
    assert result.scan.blocked is False


def test_partial_secret_never_blocks_a_prompt_by_default():
    assert evaluate_text(MASKED, POLICY).denied is False


def test_partial_secret_follows_an_explicit_mode():
    policy = replace(POLICY, detector_modes={"partial_secret": "block"})
    assert scan_text(MASKED, policy).scan.blocked is True
    assert evaluate_text(MASKED, policy).denied is True


def test_partial_secret_needs_a_key_name():
    assert scan_text("sk_live_4eC3****7dc", POLICY).scan.detector_counts == {}


# ── Hooks see encoded secrets too ───────────────────────────────────────────


def test_prompt_with_encoded_key_is_denied():
    verdict = evaluate_text(f"here is the config: {_b64(AWS)}", POLICY)
    assert verdict.denied and "aws_key" in verdict.deny_counts


# ── Limits ──────────────────────────────────────────────────────────────────


def test_depth_is_limited_to_two_decodes():
    assert "aws_key" in scan_text(f"x {_b64(_b64(AWS))}", POLICY).scan.detector_counts
    assert scan_text(f"x {_b64(_b64(_b64(AWS)))}", POLICY).scan.detector_counts == {}


def test_tokens_longer_than_the_cap_are_not_decoded():
    big = _b64(f"AWS_ACCESS_KEY_ID={AWS}\n" + "# padding comment line\n" * 30)
    assert len(big) > decode.MAX_TOKEN
    assert scan_text(f"x {big}", POLICY).scan.detector_counts == {}


def test_spent_budget_stops_decoding():
    budget = decode.DecodeBudget(0)
    assert decode.iter_encoded(f"x {_b64(AWS)}", budget) == []
    budget = decode.DecodeBudget(10_000)
    assert decode.iter_encoded(f"x {_b64(AWS)}", budget)
    assert budget.remaining == 10_000 - len(_b64(AWS))


def test_budget_is_shared_across_the_whole_scan(monkeypatch):
    """Lines after the budget runs out are matched as plain text only."""
    monkeypatch.setattr(decode, "DEFAULT_BUDGET", 100)
    filler = "\n".join(_b64(f"harmless line number {i} of text") for i in range(10))
    text = f"{filler}\nkey {_b64(AWS)}"
    assert scan_text(text, POLICY).scan.detector_counts == {}


def test_low_entropy_runs_are_not_decoded():
    assert decode.iter_encoded("A" * 400) == []


def _timed(text, policy):
    start = time.perf_counter()
    scan_text(text, policy)
    return time.perf_counter() - start


def test_adversarial_nested_tokens_stay_fast():
    """50 nested tokens of 10 KB each, one per line (suggested on r/LLMDevs)."""

    def nested(n):
        inner = base64.b64encode(os.urandom(n)).decode()
        return base64.b64encode(base64.b64encode(inner.encode())).decode()[:n]

    text = "\n".join(nested(10_240) for _ in range(50))
    _timed(text, POLICY)  # warm up
    with_decode = min(_timed(text, POLICY) for _ in range(3))
    without = min(_timed(text, NO_DECODE) for _ in range(3))
    assert with_decode < without * 1.5 + 0.05


def test_many_decodable_tokens_are_bounded_by_the_budget():
    line = _b64("harmless text that decodes cleanly " * 4)[:200]
    text = "\n".join([line] * 3000)
    _timed(text, POLICY)
    with_decode = min(_timed(text, POLICY) for _ in range(3))
    without = min(_timed(text, NO_DECODE) for _ in range(3))
    assert with_decode < without * 1.5 + 0.05
