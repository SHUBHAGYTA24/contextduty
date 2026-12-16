"""Find text hidden in base64, hex or URL encoding.

A secret encoded once is invisible to the regex detectors, yet any model or
tool can decode it. This module finds encoded tokens in a line and returns
their decoded text, so the engine can run the same detectors on it.

Only decodings that produce readable text are kept: hashes, nonces, images
and other binary payloads decode to bytes that are not printable UTF-8 and
are dropped, which is what keeps false positives down.

Cost is bounded on hostile input at three levels:

* per token: only 16–512 characters (a plausible size for an encoded
  secret), with a cheap pre-filter before any decode is attempted: alphabet
  and length for every encoding, and minimum entropy for base64 (hex can't
  use it: hex-encoded ASCII is low-entropy by nature);
* per line: at most 64 decode attempts;
* per scan: a shared :class:`DecodeBudget` of characters to decode (64 KiB by
  default; ``CONTEXTDUTY_DECODE_BUDGET`` overrides it). Once it is spent, the
  rest of that scan is matched as plain text only.

Nesting is limited to two decodes (``MAX_DEPTH``), and decodings are cached by
token, because agent transcripts repeat the same blob many times.
"""

from __future__ import annotations

import base64
import binascii
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

__all__ = ["DecodeBudget", "EncodedToken", "MAX_DEPTH", "iter_encoded"]

MAX_DEPTH = 2  # decode at most twice (e.g. base64 of base64)
MIN_TOKEN = 16  # shorter tokens can't hide a useful secret once encoded
MAX_TOKEN = 512  # larger blobs are files, images or bundles, not one secret
MAX_TOKENS_PER_LINE = 64
MIN_DECODED = 8
PRINTABLE_RATIO = 0.97
MIN_ENTROPY = 3.0  # base64 only, bits per character; repetitive runs never reach it
DEFAULT_BUDGET = int(os.environ.get("CONTEXTDUTY_DECODE_BUDGET", str(64 * 1024)))

_B64 = re.compile(
    r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{%d,}={0,2}(?![A-Za-z0-9+/_\-=])" % MIN_TOKEN
)
_HEX = re.compile(
    r"(?<![0-9A-Za-z])(?:0x)?((?:[0-9A-Fa-f]{2}){%d,})(?![0-9A-Za-z])" % (MIN_TOKEN // 2)
)
_URL = re.compile(r"[^\s\"'<>]*%[0-9A-Fa-f]{2}[^\s\"'<>]*")
_HEX_ONLY = re.compile(r"[0-9A-Fa-f]+")


@dataclass(frozen=True)
class EncodedToken:
    start: int
    end: int
    raw: str
    decoded: str


class DecodeBudget:
    """Characters left to decode in one scan, shared by every line and depth."""

    __slots__ = ("remaining",)

    def __init__(self, chars: int | None = None) -> None:
        self.remaining = DEFAULT_BUDGET if chars is None else chars

    def spend(self, chars: int) -> bool:
        if chars > self.remaining:
            self.remaining = 0
            return False
        self.remaining -= chars
        return True


def _entropy(token: str) -> float:
    n = len(token)
    return -sum(c / n * math.log2(c / n) for c in Counter(token).values())


def _readable(raw: bytes) -> str | None:
    if len(raw) < MIN_DECODED:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\r\n")
    if printable < PRINTABLE_RATIO * len(text):
        return None
    return text


@lru_cache(maxsize=4096)
def _decode_b64(token: str) -> str | None:
    body = token.rstrip("=")
    urlsafe = "-" in body or "_" in body
    if urlsafe and ("+" in body or "/" in body):
        return None  # mixed alphabets: not base64
    if len(body) % 4 == 1:
        return None  # impossible length
    padded = body + "=" * (-len(body) % 4)
    try:
        if urlsafe:
            raw = base64.urlsafe_b64decode(padded)
        else:
            raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _readable(raw)


@lru_cache(maxsize=4096)
def _decode_hex(digits: str) -> str | None:
    try:
        return _readable(bytes.fromhex(digits))
    except ValueError:
        return None


@lru_cache(maxsize=4096)
def _decode_url(token: str) -> str | None:
    try:
        decoded = unquote(token, errors="strict")
    except UnicodeDecodeError:
        return None
    return decoded if decoded != token else None


def iter_encoded(line: str, budget: DecodeBudget | None = None) -> list[EncodedToken]:
    """Return the encoded tokens in *line* that decode to readable text.

    URL-encoded tokens are tried first, then hex, then base64; a span claimed
    by one is not decoded again by another. *budget* is spent by every decode
    attempt; when it runs out, nothing more is decoded.
    """
    if len(line) < MIN_TOKEN:
        return []
    budget = budget if budget is not None else DecodeBudget()
    found: list[EncodedToken] = []
    claimed: list[tuple[int, int]] = []
    tried = 0

    def free(start: int, end: int) -> bool:
        return not any(start < e and s < end for s, e in claimed)

    for pattern, kind in ((_URL, "url"), (_HEX, "hex"), (_B64, "b64")):
        if kind == "url" and "%" not in line:
            continue
        for match in pattern.finditer(line):
            start, end = match.span()
            raw = match.group(0)
            if len(raw) < MIN_TOKEN or len(raw) > MAX_TOKEN or not free(start, end):
                continue
            if kind == "b64" and _HEX_ONLY.fullmatch(raw):
                continue  # all-hex runs were already tried as hex
            if kind == "b64" and _entropy(raw) < MIN_ENTROPY:
                continue  # repetitive: not an encoding of anything useful
            tried += 1
            if tried > MAX_TOKENS_PER_LINE or not budget.spend(len(raw)):
                found.sort(key=lambda t: t.start)
                return found
            if kind == "url":
                decoded = _decode_url(raw)
            elif kind == "hex":
                decoded = _decode_hex(match.group(1))
            else:
                decoded = _decode_b64(raw)
            if decoded is not None:
                found.append(EncodedToken(start, end, raw, decoded))
                claimed.append((start, end))
    found.sort(key=lambda t: t.start)
    return found
