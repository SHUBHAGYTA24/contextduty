"""Scrub secrets that AI agents have already written to disk.

Prompt and tool-output protection stops secrets *entering* an agent's context.
Anything that got in before (or without) those controls lives on in the agent's
own files: session transcripts, memory notes, prompt history, file snapshots.
``contextduty scrub`` finds and masks it there.

Safety rules:
    - Dry run by default; ``apply=True`` rewrites files.
    - Never prints or returns matched values or masks: reports carry paths,
      detector names and counts only.
    - Files modified in the last ``ACTIVE_WINDOW`` seconds belong to a session
      that may still be appending to them; they are reported but not rewritten.
    - A file that changes between reading and writing is left alone.
    - Writes are atomic (temp file + rename) and keep the file's mode.
    - No backups: a backup would be another copy of the secret.

JSON Lines and JSON files are parsed and only string values are redacted, so
they stay valid for the agent that reads them; a secret split across JSON
escapes (e.g. a PEM key's ``\\n``) is still found.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from .engine import ScanResult, _effective_mode, scan_text
from .policy import Policy

ACTIVE_WINDOW = 600  # seconds
MAX_FILE_BYTES = 200 * 1024 * 1024
_BINARY_SNIFF = 8192
_SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", "__pycache__"})


@dataclass
class FileReport:
    """What scrub found (and did) in one file. Never contains values."""

    path: Path
    status: str  # clean | found | scrubbed | active | changed | skipped | error
    masked: dict[str, int] = field(default_factory=dict)  # redact/block findings
    warned: dict[str, int] = field(default_factory=dict)  # warn-only findings
    detail: str = ""

    @property
    def masked_count(self) -> int:
        return sum(self.masked.values())

    def to_dict(self, base: Path | None = None) -> dict[str, Any]:
        return {
            "path": display_path(self.path),
            "status": self.status,
            "to_mask": dict(sorted(self.masked.items())),
            "warn_only": dict(sorted(self.warned.items())),
            **({"detail": self.detail} if self.detail else {}),
        }


# ── where agents keep things ────────────────────────────────────────────────


def claude_code_home() -> Path:
    configured = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(configured).expanduser() if configured else Path.home() / ".claude"


def claude_code_files(home: Path | None = None) -> list[Path]:
    """Files under Claude Code's config dir that hold conversation content.

    Transcripts (incl. subagents and workflows), memory notes, prompt history,
    file-edit snapshots and shell snapshots. Settings, credentials, plugins,
    caches and telemetry are deliberately not touched.
    """
    home = home or claude_code_home()
    found: set[Path] = set()
    projects = home / "projects"
    if projects.is_dir():
        found.update(p for p in _walk(projects) if p.suffix in {".jsonl", ".json", ".md"})
    if (home / "history.jsonl").is_file():
        found.add(home / "history.jsonl")
    for sub in ("file-history", "shell-snapshots"):
        if (home / sub).is_dir():
            found.update(_walk(home / sub))
    return sorted(found)


def expand_paths(paths: Iterable[Path]) -> list[Path]:
    out: set[Path] = set()
    for p in paths:
        p = p.expanduser()
        if p.is_file() and not p.is_symlink():
            out.add(p)
        elif p.is_dir():
            out.update(_walk(p))
    return sorted(out)


def _walk(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if not p.is_symlink() and p.is_file():
                yield p


# ── redaction that keeps formats valid ──────────────────────────────────────


class _Tally:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.masked: dict[str, int] = {}
        self.warned: dict[str, int] = {}

    def text(self, value: str) -> str:
        scanned = scan_text(value, self.policy)
        self._count(scanned.scan)
        return scanned.redacted_text

    def _count(self, result: ScanResult) -> None:
        for det, n in result.detector_counts.items():
            bucket = self.warned if _effective_mode(self.policy, det) == "warn" else self.masked
            bucket[det] = bucket.get(det, 0) + n


def _redact_strings(obj: Any, fn: Callable[[str], str]) -> Any:
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_redact_strings(v, fn) for v in obj]
    if isinstance(obj, dict):
        return {k: _redact_strings(v, fn) for k, v in obj.items()}
    return obj


def _scrub_jsonl(text: str, tally: _Tally) -> str:
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body) :]
        if not body.strip():
            out.append(line)
            continue
        try:
            obj = json.loads(body)
        except ValueError:
            out.append(tally.text(body) + ending)  # not JSON: treat as text
            continue
        new = _redact_strings(obj, tally.text)
        if new == obj:
            out.append(line)  # untouched lines keep their exact bytes
        else:
            out.append(json.dumps(new, ensure_ascii=False, separators=(",", ":")) + ending)
    return "".join(out)


def _scrub_json(text: str, tally: _Tally) -> str:
    try:
        obj = json.loads(text)
    except ValueError:
        return tally.text(text)
    new = _redact_strings(obj, tally.text)
    if new == obj:
        return text
    indent = 2 if "\n" in text.strip() else None
    trailing = "\n" if text.endswith("\n") else ""
    return json.dumps(new, ensure_ascii=False, indent=indent) + trailing


def scrub_content(text: str, suffix: str, policy: Policy) -> tuple[str, _Tally]:
    """Return *text* with secrets masked, and what was found."""
    tally = _Tally(policy)
    if suffix == ".jsonl":
        return _scrub_jsonl(text, tally), tally
    if suffix == ".json":
        return _scrub_json(text, tally), tally
    return tally.text(text), tally


# ── per-file driver ─────────────────────────────────────────────────────────


def scrub_file(
    path: Path,
    policy: Policy,
    *,
    apply: bool = False,
    include_active: bool = False,
    now: float | None = None,
    on_scrubbed: Callable[[Path, dict[str, int]], None] | None = None,
) -> FileReport:
    now = time.time() if now is None else now
    try:
        before = path.stat()
        if before.st_size > MAX_FILE_BYTES:
            return FileReport(path, "skipped", detail="larger than 200 MB")
        raw = path.read_bytes()
    except OSError as exc:
        return FileReport(path, "error", detail=exc.strerror or str(exc))

    if b"\0" in raw[:_BINARY_SNIFF]:
        return FileReport(path, "skipped", detail="binary")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return FileReport(path, "skipped", detail="not UTF-8 text")

    new_text, tally = scrub_content(text, path.suffix.lower(), policy)
    report = FileReport(path, "clean", masked=tally.masked, warned=tally.warned)
    if not tally.masked:
        return report
    report.status = "found"

    active = now - before.st_mtime < ACTIVE_WINDOW
    if active and not include_active:
        report.status = "active"
        report.detail = "modified in the last 10 minutes; a session may still be writing it"
        return report
    if not apply:
        return report

    try:
        current = path.stat()
        if (current.st_mtime_ns, current.st_size) != (before.st_mtime_ns, before.st_size):
            report.status = "changed"
            report.detail = "changed while being scrubbed; run again"
            return report
        _atomic_write(path, new_text.encode("utf-8"), before.st_mode)
    except OSError as exc:
        report.status = "error"
        report.detail = exc.strerror or str(exc)
        return report

    report.status = "scrubbed"
    if on_scrubbed is not None:
        on_scrubbed(path, tally.masked)
    return report


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".contextduty-scrub-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def scrub(
    files: Iterable[Path],
    policy: Policy,
    *,
    apply: bool = False,
    include_active: bool = False,
    on_scrubbed: Callable[[Path, dict[str, int]], None] | None = None,
) -> list[FileReport]:
    now = time.time()
    return [
        scrub_file(
            f,
            policy,
            apply=apply,
            include_active=include_active,
            now=now,
            on_scrubbed=on_scrubbed,
        )
        for f in files
    ]


# ── presentation ────────────────────────────────────────────────────────────


def display_path(path: Path) -> str:
    try:
        return "~/" + str(path.resolve().relative_to(Path.home().resolve()))
    except ValueError:
        return str(path)


def _counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{det} ×{n}" for det, n in sorted(counts.items()))


def format_report(reports: list[FileReport], *, apply: bool, source: str) -> str:
    lines = [f"Scanned {len(reports)} files ({source})."]
    shown = [r for r in reports if r.status not in {"clean", "skipped"}]
    for r in shown:
        tag = {
            "found": "would mask" if not apply else "to mask",
            "scrubbed": "masked",
            "active": "skipped, in use",
            "changed": "skipped, changed",
            "error": "error",
        }[r.status]
        what = _counts(r.masked) if r.masked else r.detail
        lines.append(f"  {display_path(r.path)}")
        lines.append(f"      {tag}: {what}")
        if r.status in {"active", "changed", "error"} and r.masked:
            lines.append(f"      ({r.detail})")

    by_status: dict[str, list[FileReport]] = {}
    for r in reports:
        by_status.setdefault(r.status, []).append(r)
    total = sum(r.masked_count for r in reports)
    warned = sum(sum(r.warned.values()) for r in reports)
    lines.append("")
    if apply:
        done = by_status.get("scrubbed", [])
        lines.append(f"Masked {sum(r.masked_count for r in done)} values in {len(done)} files.")
    else:
        pending = [r for r in reports if r.status in {"found", "active"}]
        lines.append(f"Found {total} values to mask in {len(pending)} files.")
    if by_status.get("active"):
        n = len(by_status["active"])
        lines.append(
            f"{n} file(s) skipped because a session may still be writing them: "
            "close those sessions and run again, or pass --include-active."
        )
    if warned:
        lines.append(f"{warned} warn-only findings (e.g. email addresses) were left unchanged.")
    skipped = by_status.get("skipped", [])
    if skipped:
        lines.append(f"{len(skipped)} file(s) skipped as binary, non-UTF-8 or too large.")
    if not apply and total:
        lines.append("Nothing was changed. Run again with --apply to mask them.")
    return "\n".join(lines)
