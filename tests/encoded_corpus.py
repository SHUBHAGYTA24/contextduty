"""Labelled corpus for encoded and partly masked secrets.

Planted variants must be found; lookalikes must stay clean. The false-positive
rate on lookalikes is the number that decides whether people leave hooks on,
so every change to decoding is measured against this set.

Every secret here is fake and assembled at runtime (no literal key in the
repository), following the convention in test_detectors.py.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from urllib.parse import quote


@dataclass(frozen=True)
class Case:
    name: str
    text: str
    expect: str | None  # detector that must fire, or None for "no findings at all"
    category: str


# ── Fake secrets ────────────────────────────────────────────────────────────
AWS = "AKIA" + "IOSFODNN7EXAMPLE"  # AWS's documented example key
GITHUB = "ghp_" + "R8xT2vKq9LmN4pWz7YbC1dF6hJ3sA5eG0uQi"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
SLACK = "xoxb-" + "1234567890-1234567890-" + "AbCdEfGhIjKlMnOpQrStUvWx"
DSN = "postgres://admin:" + "Tr0ub4dor-3" + "@db.internal:5432/payments"
JWT_CLAIMS = '{"sub":"svc-reporting","role":"reader","exp":1767225600}'


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _b64url(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def _hex(s: str) -> str:
    return s.encode().hex()


def planted() -> list[Case]:
    env_file = f"AWS_ACCESS_KEY_ID={AWS}\nGITHUB_TOKEN={GITHUB}\n"
    cases = [
        # base64
        Case("b64 aws key", f"creds: {_b64(AWS)}", "aws_key", "base64"),
        Case("b64 github pat", f"token={_b64(GITHUB)}", "github_pat", "base64"),
        Case("b64 stripe key", f'"secret": "{_b64(STRIPE)}"', "stripe_secret", "base64"),
        Case("b64 slack token", f"SLACK_B64={_b64(SLACK)}", "slack_bot_token", "base64"),
        Case("b64 dsn", f"db: {_b64(DSN)}", "postgres_dsn", "base64"),
        Case("b64 env file", f"data: {_b64(env_file)}", "aws_key", "base64"),
        Case(
            "b64 in json", '{"config": "' + _b64(f"key={STRIPE}") + '"}', "stripe_secret", "base64"
        ),
        Case("b64 in k8s-style yaml", f"  apiKey: {_b64(GITHUB)}", "github_pat", "base64"),
        Case(
            "b64 basic auth header",
            f"Authorization: Basic {_b64('admin:' + STRIPE)}",
            "stripe_secret",
            "base64",
        ),
        # base64url (no padding), as in JWT payloads and URL parameters
        Case("b64url aws key", f"?state={_b64url(AWS)}", "aws_key", "base64url"),
        Case("b64url github pat", f"cursor={_b64url(GITHUB)}", "github_pat", "base64url"),
        Case("b64url dsn", f"ref {_b64url(DSN)}", "postgres_dsn", "base64url"),
        # hex
        Case("hex aws key", f"blob={_hex(AWS)}", "aws_key", "hex"),
        Case("hex github pat", f"payload: {_hex(GITHUB)}", "github_pat", "hex"),
        Case("hex stripe key", f"0x{_hex(STRIPE)}", "stripe_secret", "hex"),
        Case("hex uppercase", f"DUMP {_hex(SLACK).upper()}", "slack_bot_token", "hex"),
        # URL encoding
        Case(
            "url-encoded dsn",
            f"https://app.example.com/connect?db={quote(DSN, safe='')}",
            "postgres_dsn",
            "url",
        ),
        Case(
            "url-encoded token param",
            f"callback?t={quote('token=' + GITHUB, safe='')}",
            "github_pat",
            "url",
        ),
        Case("url-encoded slack", f"next=%22{quote(SLACK, safe='')}%22", "slack_bot_token", "url"),
        # nested
        Case("double b64", f"x: {_b64(_b64(AWS))}", "aws_key", "nested"),
        Case("b64 of url-encoded", f"q={_b64(quote(DSN, safe=''))}", "postgres_dsn", "nested"),
        Case("b64 of hex", f"v={_b64(_hex(GITHUB))}", "github_pat", "nested"),
        # partly masked copies next to a key name (weak signal, warn)
        Case("masked stripe", "api_key = sk_live_4eC3****7dc", "partial_secret", "partial"),
        Case("masked github dots", 'GITHUB_TOKEN="ghp_R8x...uQi"', "partial_secret", "partial"),
        Case(
            "masked aws secret",
            "aws_secret_access_key: wJalr************EKEY",
            "partial_secret",
            "partial",
        ),
        Case("masked with ellipsis", "token: xoxb-1234…UvWx", "partial_secret", "partial"),
        Case("masked password", "password=Tr0u********r-3", "partial_secret", "partial"),
        Case("masked bullets", "client_secret: 8f3a••••••••c91e", "partial_secret", "partial"),
    ]
    return cases


def split_across_lines() -> list[Case]:
    """MIME-style wrapped base64 (76 chars a line). Not supported: scanning is
    line by line, and a wrapped secret's pieces decode independently. Measured
    and reported separately so the limitation stays visible."""
    blob = _b64(f"AWS_ACCESS_KEY_ID={AWS}\nSTRIPE_KEY={STRIPE}\n" * 2)
    wrapped = "\n".join(blob[i : i + 76] for i in range(0, len(blob), 76))
    return [Case("wrapped b64 env", wrapped, "aws_key", "split")]


def lookalikes() -> list[Case]:
    rnd = os.urandom  # random bytes: realistic hashes, nonces and binary blobs
    sha = rnd(32).hex()
    cases = [
        Case("sha256 digest", f"sha256:{sha}", None, "hash"),
        Case("git commit", f"commit {rnd(20).hex()}", None, "hash"),
        Case(
            "npm integrity",
            f'"integrity": "sha512-{base64.b64encode(rnd(64)).decode()}"',
            None,
            "hash",
        ),
        Case("uuid", "request_id=3f2b8c1e-9a4d-4f6b-8e2a-1c7d9b0e5f3a", None, "id"),
        Case(
            "png data uri",
            "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\n" + rnd(48)).decode(),
            None,
            "binary",
        ),
        Case("random nonce b64", f"nonce={base64.b64encode(rnd(24)).decode()}", None, "binary"),
        Case("random hex blob", f"iv: {rnd(16).hex()}", None, "binary"),
        Case(
            "b64 plain text",
            f"msg: {_b64('Deploy finished at 14:02, all checks green.')}",
            None,
            "text",
        ),
        Case(
            "b64 json",
            "jwtpayload " + _b64url(JWT_CLAIMS),
            None,
            "text",
        ),
        Case(
            "long identifier",
            "AbstractSingletonProxyFactoryBeanConfigurationManager()",
            None,
            "code",
        ),
        Case(
            "snake identifier",
            "def test_scan_text_tool_redacts_everything_properly():",
            None,
            "code",
        ),
        Case(
            "file path",
            "/usr/local/lib/python3.12/site-packages/contextduty/engine.py",
            None,
            "code",
        ),
        Case("url query", "https://example.com/search?q=hello%20world&lang=en", None, "url"),
        Case("url path", "https://docs.example.com/guides/getting%20started/install", None, "url"),
        Case(
            "contextduty mask",
            "key=<AWS_KEY_1a5d44a2dc> token=<GITHUB_PAT_9c0e1b2a3d>",
            None,
            "mask",
        ),
        Case("all stars password", "password: ********", None, "partial"),
        Case("placeholder x", "token: abcdxxxxxxxxxxxxxxxx", None, "partial"),
        Case("placeholder x tail", "client_secret = 8f3axxxxxxxxxxxx", None, "partial"),
        Case("redacted marker", "secret = <redacted>", None, "partial"),
        Case("prose ellipsis", "Loading the tokenizer... done in 3.2s", None, "partial"),
        Case("card ending", "Paid with card ending ****4242", None, "partial"),
        Case("hex color list", "colors: #1e1b2e #7c3aed #ede9fe #8b5cf6", None, "code"),
        Case(
            "base64 font",
            f"src: url(data:font/woff2;base64,{base64.b64encode(rnd(60)).decode()})",
            None,
            "binary",
        ),
    ]
    return cases
