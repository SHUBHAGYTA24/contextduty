"""Scanning and redaction engine."""

from __future__ import annotations

import json
import os
import re
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .config import BINARY_EXTENSIONS
from .decode import MAX_DEPTH, DecodeBudget, iter_encoded
from .detectors import Detector, get_all_detectors, stable_mask
from .policy import DEFAULT_DETECTOR_MODES, Policy

__all__ = [
    "Finding",
    "Location",
    "ScanResult",
    "ScanTextResult",
    "scan_file",
    "scan_dir",
    "scan_text",
    "redact_file",
    "report_to_json",
]

# Backward-compat alias — old imports still work
_BINARY_EXTENSIONS = BINARY_EXTENSIONS

# ---------------------------------------------------------------------------
# ReDoS protection — skip lines that are too long for safe regex scanning.
# Lines over this limit are returned as-is (no scanning). This prevents
# catastrophic backtracking from untrusted or malformed input.
# Override with CONTEXTDUTY_MAX_LINE_LEN env var.
# ---------------------------------------------------------------------------
MAX_LINE_LEN: int = int(os.environ.get("CONTEXTDUTY_MAX_LINE_LEN", "50000"))

# Cache for compiled custom detector patterns — avoids re-compiling on every scan.
_custom_pattern_cache: dict[str, re.Pattern[str]] = {}


@dataclass(frozen=True)
class Finding:
    """A single regex match found during a scan.

    start/end are character offsets within the source line (not the file).
    """

    detector: str
    value: str
    start: int = 0
    end: int = 0
    # For a match found inside encoded text: *value* is the decoded secret
    # (so masks, allow-patterns and verification see the real value) and
    # *raw* is the encoded token that start/end point at.
    raw: str = ""


@dataclass(frozen=True)
class Location:
    """Where a counted finding is — never *what* it is.

    Carries no matched value and no value-derived hash (short hashes of
    low-entropy values such as SSNs are brute-forceable), so locations are safe
    to print, upload as SARIF, or ship to a CI log.

    *line* and *column* are 1-based; *end_column* is exclusive. *action* is the
    effective policy mode for the detector: ``block``, ``redact`` or ``warn``.
    """

    path: str
    line: int
    column: int
    end_column: int
    detector: str
    action: str

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "end_column": self.end_column,
            "detector": self.detector,
            "action": self.action,
        }


@dataclass(frozen=True)
class ScanResult:
    """Aggregated result of scanning one or more files.

    Attributes:
        findings_count: Total number of findings across all detectors.
        detector_counts: Map of detector name → number of findings.
        blocked: True if any detector fired in block mode.
        blocked_by: Names of detectors that triggered a block (subset of
            detector_counts keys).
        files_scanned: File paths scanned (populated by scan_dir; empty for
            single-file or in-memory scans).
        locations: One :class:`Location` per counted finding (file scans only),
            ordered by path, then line, then column.
    """

    findings_count: int
    detector_counts: dict[str, int]
    blocked: bool
    blocked_by: list[str] = None  # type: ignore[assignment]
    files_scanned: list[str] = field(default_factory=list)
    locations: list[Location] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.blocked_by is None:
            object.__setattr__(self, "blocked_by", [])


def _effective_mode(policy: Policy, detector_name: str) -> str:
    """Return the mode for a specific detector, falling back to the global policy mode."""
    mode = policy.detector_modes.get(detector_name)
    if mode is not None:
        return mode
    return DEFAULT_DETECTOR_MODES.get(detector_name, policy.mode)


def _is_allowed(value: str, detector_name: str, policy: Policy) -> bool:
    """Return True if the value matches any allow_pattern for this detector."""
    patterns = policy.allow_patterns.get(detector_name, [])
    return any(re.search(pattern, value) for pattern in patterns)


# ── Multi-line key blocks ────────────────────────────────────────────────────
# The line-based detectors only ever see a key's BEGIN header, so redacting
# line by line would leave the key material on the following lines in place.
# Redaction paths therefore mask whole blocks first: header, body and END line,
# as one finding. Body lines may be separated by real newlines or by escaped
# ``\n`` (keys inside raw JSON). A block with no END line (truncated) takes the
# base64 runs that follow the header, so ordinary text after it survives.

_KEY_BODY = r"(?:[A-Za-z0-9+/=:,.\s-]|\\[rn]){0,20000}?"
_KEY_TAIL = r"(?:(?:\s|\\[rn])+[A-Za-z0-9+/=]{16,})+"


def _key_block_patterns(kind: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
    full = re.compile(rf"-----BEGIN (?P<kind>{kind})-----{_KEY_BODY}-----END (?P=kind)-----")
    truncated = re.compile(rf"-----BEGIN (?:{kind})-----{_KEY_TAIL}")
    return full, truncated


_KEY_BLOCKS: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = {
    "private_key_block": _key_block_patterns(r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"),
    "pgp_private": _key_block_patterns(r"PGP PRIVATE KEY BLOCK"),
}


def _mask_key_blocks(
    text: str,
    policy: Policy,
    detector_counts: dict[str, int],
    blocked_detectors: set[str],
) -> str:
    """Mask whole private-key blocks in *text* (redaction paths only).

    Each block counts as one finding of its detector, exactly as the header
    alone would in a scan, so counts match between ``scan`` and ``redact``.
    """
    if "-----BEGIN " not in text:
        return text
    for name, patterns in _KEY_BLOCKS.items():
        if name not in policy.detectors:
            continue
        mode = _effective_mode(policy, name)
        if mode == "warn":
            continue  # warn never changes text; the line pass still counts it

        def mask(match: re.Match[str], name: str = name, mode: str = mode) -> str:
            value = match.group(0)
            if _is_allowed(value, name, policy):
                return value
            detector_counts[name] = detector_counts.get(name, 0) + 1
            if mode == "block":
                blocked_detectors.add(name)
            return stable_mask(name, value)

        for pattern in patterns:
            text = pattern.sub(mask, text)
    return text


def _redact_text(
    text: str,
    detectors: list[Detector],
    policy: Policy,
    detector_counts: dict[str, int],
    blocked_detectors: set[str],
) -> str:
    """Redact *text*: whole key blocks first, then line by line."""
    text = _mask_key_blocks(text, policy, detector_counts, blocked_detectors)
    budget = DecodeBudget() if policy.decode_encoded else False
    return "".join(
        _apply_findings(
            line,
            _scan_line(line, detectors, decode=budget),
            policy,
            detector_counts,
            blocked_detectors,
            redact_blocked=True,
        )
        for line in text.splitlines(keepends=True)
    )


def _redact_lines(lines: list[str], *args) -> list[str]:
    """Redact a list of lines (notebook sources/outputs) as one text."""
    return _redact_text("".join(lines), *args).splitlines(keepends=True)


def _active_detectors(policy: Policy) -> list[Detector]:
    active = [detector for detector in get_all_detectors() if detector.name in policy.detectors]
    for name, pattern_str in policy.custom_detectors.items():
        if name in policy.detectors:
            # Cache compiled patterns — same pattern string reuses the compiled object.
            if pattern_str not in _custom_pattern_cache:
                _custom_pattern_cache[pattern_str] = re.compile(pattern_str)
            active.append(Detector(name=name, pattern=_custom_pattern_cache[pattern_str]))
    return active


def _scan_line(
    line: str, detectors: Iterable[Detector], decode: bool | DecodeBudget = False
) -> list[Finding]:
    """Run *detectors* on *line*; with *decode*, also on its encoded tokens.

    A match inside a base64, hex or URL-encoded token is reported with the
    token's span and the decoded value. A token already covered by a plain
    match is left alone, so nothing is counted twice. Pass a
    :class:`DecodeBudget` to share one decoding budget across a whole scan;
    ``True`` gives this line a fresh one.
    """
    # ReDoS guard: skip lines that are unreasonably long.
    if len(line) > MAX_LINE_LEN:
        return []
    detectors = list(detectors)
    findings = _match_plain(line, detectors)
    if not decode:
        return findings
    budget = decode if isinstance(decode, DecodeBudget) else DecodeBudget()
    plain = list(findings)
    inner_detectors = [d for d in detectors if d.name not in _NOT_IN_DECODED]
    for token in iter_encoded(line, budget):
        if any(f.start <= token.start and token.end <= f.end for f in plain):
            continue  # a plain match already covers the whole token
        for inner in _match_decoded(token.decoded, inner_detectors, 1, budget):
            findings.append(
                Finding(inner.detector, inner.value, token.start, token.end, raw=token.raw)
            )
    return findings


# Too ambiguous inside decoded data: decoded payloads are full of timestamps
# and IDs that look like phone numbers, and partial_secret is about text a
# person reads, not encoded blobs.
_NOT_IN_DECODED = frozenset({"phone", "partial_secret"})


def _match_decoded(
    text: str, detectors: list[Detector], depth: int, budget: DecodeBudget
) -> list[Finding]:
    """Matches anywhere in decoded *text*, including text it encodes in turn."""
    if len(text) > MAX_LINE_LEN:
        return []
    found = _match_plain(text, detectors)
    if depth < MAX_DEPTH:
        for token in iter_encoded(text, budget):
            found.extend(_match_decoded(token.decoded, detectors, depth + 1, budget))
    return found


def _match_plain(line: str, detectors: list[Detector]) -> list[Finding]:
    findings: list[Finding] = []
    for detector in detectors:
        for match in detector.pattern.finditer(line):
            value = match.group(0)
            # Checksum validators (Luhn, DEA, …) suppress shape-only matches.
            if detector.validator is not None and not detector.validator(value):
                continue
            findings.append(
                Finding(
                    detector=detector.name,
                    value=value,
                    start=match.start(),
                    end=match.end(),
                )
            )
    return findings


def _apply_findings(
    text: str,
    findings: list[Finding],
    policy: Policy,
    detector_counts: dict[str, int],
    blocked_detectors: set[str],
    redact_blocked: bool = False,
    hits: list[tuple[Finding, str]] | None = None,
) -> str:
    """Apply per-detector mode logic to a text segment. Returns the (possibly redacted) text.

    Uses offset-based single-pass replacement: sort findings by start position,
    skip overlapping ranges already claimed by a longer match, and build the
    output string in one pass.  This avoids O(n²) ``str.replace()`` chains on
    lines with many findings.

    Args:
        redact_blocked: When True (used by redact_file), block-mode detectors also have their
            values masked in the output. When False (used by scan), block-mode values are left
            in place and only flagged.
        hits: If given, every counted finding is appended as ``(finding, mode)`` — the
            same set that ``detector_counts`` counts.
    """
    if not findings:
        return text

    # First pass: decide what to mask (longest match wins for overlaps).
    # Sort longest-first so a long match takes priority over shorter overlapping ones.
    replacements: list[tuple[int, int, str]] = []  # (start, end, mask)
    claimed_ranges: set[tuple[int, int]] = set()  # deduplicate by offset range, not by value

    for finding in sorted(findings, key=lambda f: len(f.value), reverse=True):
        if _is_allowed(finding.value, finding.detector, policy):
            continue

        detector_counts[finding.detector] = detector_counts.get(finding.detector, 0) + 1
        mode = _effective_mode(policy, finding.detector)
        if hits is not None:
            hits.append((finding, mode))

        span = (finding.start, finding.end)
        if mode == "block":
            blocked_detectors.add(finding.detector)
            if redact_blocked and span not in claimed_ranges:
                mask = stable_mask(finding.detector, finding.value)
                replacements.append((finding.start, finding.end, mask))
                claimed_ranges.add(span)
        elif mode == "redact":
            if span not in claimed_ranges:
                mask = stable_mask(finding.detector, finding.value)
                replacements.append((finding.start, finding.end, mask))
                claimed_ranges.add(span)
        # mode == "warn": count it, don't mask, don't block

    if not replacements:
        return text

    # Second pass: build output in one sweep (sort by start offset).
    replacements.sort(key=lambda r: r[0])
    parts: list[str] = []
    cursor = 0
    for start, end, mask in replacements:
        if start < cursor:
            # Overlaps the previous mask: extend it rather than leave the
            # overlapping match's tail in the output.
            cursor = max(cursor, end)
            continue
        parts.append(text[cursor:start])
        parts.append(mask)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def _extract_notebook_sources(path: Path) -> list[str]:
    """Extract source lines from Jupyter notebook code and markdown cells."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            nb = json.load(f)
        lines: list[str] = []
        for cell in nb.get("cells", []):
            source = cell.get("source", [])
            if isinstance(source, list):
                lines.extend(source)
            elif isinstance(source, str):
                lines.extend(source.splitlines(keepends=True))
            # Also scan cell outputs for leaked secrets
            for output in cell.get("outputs", []):
                text = output.get("text", [])
                if isinstance(text, list):
                    lines.extend(text)
                elif isinstance(text, str):
                    lines.extend(text.splitlines(keepends=True))
                data = output.get("data", {})
                for mime_lines in data.values():
                    if isinstance(mime_lines, list):
                        lines.extend(mime_lines)
                    elif isinstance(mime_lines, str):
                        lines.extend(mime_lines.splitlines(keepends=True))
        return lines
    except (json.JSONDecodeError, KeyError, TypeError):
        return []


def _notebook_line_finder(path: Path):
    """Map a matched value back to its line in a notebook's raw JSON (best effort)."""
    try:
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        raw_lines = []

    def find(value: str) -> tuple[int, int]:
        needle = json.dumps(value)[1:-1]  # as it appears inside a JSON string
        for idx, raw in enumerate(raw_lines, start=1):
            col = raw.find(needle)
            if col >= 0:
                return idx, col + 1
        return 1, 1

    return find


def scan_file(path: Path, policy: Policy) -> ScanResult:
    """Scan a single file and return a ScanResult (with per-finding locations).

    Jupyter notebooks (.ipynb) have their cell sources extracted first; their
    locations point at the line of the notebook's JSON that holds the value.
    Other files are read line-by-line.  Binary files should be excluded
    before calling this — binary content may produce misleading findings.
    """
    detectors = _active_detectors(policy)
    detector_counts: dict[str, int] = {}
    blocked_detectors: set[str] = set()
    locations: list[Location] = []
    path_str = str(path)
    budget = DecodeBudget() if policy.decode_encoded else False

    def collect(line: str, line_no: int | None, finder=None) -> None:
        hits: list[tuple[Finding, str]] = []
        findings = _scan_line(line, detectors, decode=budget)
        _apply_findings(line, findings, policy, detector_counts, blocked_detectors, hits=hits)
        for finding, mode in hits:
            if line_no is None:
                needle = finding.raw or finding.value
                at_line, at_col = finder(needle)
                end_col = at_col + len(json.dumps(needle)) - 2
            else:
                at_line, at_col, end_col = line_no, finding.start + 1, finding.end + 1
            locations.append(Location(path_str, at_line, at_col, end_col, finding.detector, mode))

    if path.suffix.lower() == ".ipynb":
        lines = _extract_notebook_sources(path)
        if lines:
            finder = _notebook_line_finder(path)
            for line in lines:
                collect(line, None, finder)
        else:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_no, line in enumerate(handle, start=1):
                    collect(line, line_no)
    else:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, line in enumerate(handle, start=1):
                collect(line, line_no)

    locations.sort(key=lambda loc: (loc.line, loc.column, loc.detector))
    findings_count = sum(detector_counts.values())
    blocked = len(blocked_detectors) > 0
    return ScanResult(
        findings_count=findings_count,
        detector_counts=detector_counts,
        blocked=blocked,
        blocked_by=sorted(blocked_detectors),
        locations=locations,
    )


def _scan_file_worker(args: tuple[str, Policy]) -> tuple[str, ScanResult] | None:
    """Worker function for parallel scanning — must be top-level for pickling."""
    path_str, policy = args
    try:
        result = scan_file(Path(path_str), policy)
        return (path_str, result)
    except (OSError, UnicodeDecodeError):
        return None


def _merge_results(
    results: Iterable[tuple[str, ScanResult]],
    fail_fast: bool = False,
) -> ScanResult:
    """Merge per-file ScanResults into a single combined result."""
    combined_counts: dict[str, int] = {}
    combined_blocked: set[str] = set()
    files_scanned: list[str] = []
    locations: list[Location] = []

    for path_str, result in results:
        files_scanned.append(path_str)
        locations.extend(result.locations)
        for det, count in result.detector_counts.items():
            combined_counts[det] = combined_counts.get(det, 0) + count
        combined_blocked.update(result.blocked_by)

        if fail_fast and combined_blocked:
            break

    return ScanResult(
        findings_count=sum(combined_counts.values()),
        detector_counts=combined_counts,
        blocked=bool(combined_blocked),
        blocked_by=sorted(combined_blocked),
        files_scanned=files_scanned,
        locations=locations,
    )


# Version-control metadata directories that scan_dir never walks into.
_VCS_DIRS: frozenset[str] = frozenset({".git", ".hg", ".svn"})

# Default parallelism: use half the CPU cores (I/O-bound work, not CPU-bound).
# Override with CONTEXTDUTY_WORKERS env var. Set to 1 to disable parallelism.
_DEFAULT_WORKERS = max(1, (os.cpu_count() or 2) // 2)


def scan_dir(
    root: Path,
    policy: Policy,
    recursive: bool = True,
    *,
    fail_fast: bool = False,
    workers: int | None = None,
) -> ScanResult:
    """Scan every text file under *root* and return a combined ScanResult.

    Skips binary files (by extension) and files that cannot be decoded as UTF-8.
    If *root* is a file, delegates to scan_file().

    Args:
        fail_fast: When True, stop scanning after the first file that triggers
            a block.  Useful for large repos in CI where you only care whether
            the build should fail.
        workers: Number of parallel worker processes.  Defaults to half the CPU
            cores.  Set to ``1`` to disable parallelism (useful for debugging).
            Override globally with ``CONTEXTDUTY_WORKERS`` env var.
    """
    if root.is_file():
        return scan_file(root, policy)

    if not root.is_dir():
        raise ValueError(f"{root} is not a file or directory")

    glob = root.rglob("*") if recursive else root.glob("*")
    _seen_real: set[int] = set()
    _candidate_paths: list[Path] = []
    for p in sorted(glob):
        # Never descend into version-control metadata (.git objects are
        # compressed binaries; .git/config etc. are not the user's source).
        if _VCS_DIRS.intersection(p.relative_to(root).parts):
            continue
        if not p.is_file():
            continue
        try:
            ino = p.stat().st_ino
        except OSError:
            continue
        if ino in _seen_real:
            continue
        _seen_real.add(ino)
        if p.suffix.lower() not in _BINARY_EXTENSIONS:
            _candidate_paths.append(p)
    paths = _candidate_paths

    if not paths:
        return ScanResult(findings_count=0, detector_counts={}, blocked=False, blocked_by=[])

    n_workers = workers or int(os.environ.get("CONTEXTDUTY_WORKERS", str(_DEFAULT_WORKERS)))

    # For small file counts or single worker, skip multiprocessing overhead.
    if n_workers <= 1 or len(paths) < 4:
        results = []
        for path in paths:
            pair = _scan_file_worker((str(path), policy))
            if pair is not None:
                results.append(pair)
        return _merge_results(results, fail_fast=fail_fast)

    # Parallel scanning with ProcessPoolExecutor.
    results: list[tuple[str, ScanResult]] = []
    work_items = [(str(p), policy) for p in paths]

    with ProcessPoolExecutor(max_workers=n_workers) as pool:
        futures = {pool.submit(_scan_file_worker, item): item for item in work_items}
        for future in as_completed(futures):
            pair = future.result()
            if pair is not None:
                results.append(pair)
                if fail_fast and pair[1].blocked_by:
                    # Cancel remaining futures.
                    for f in futures:
                        f.cancel()
                    break

    # Sort by path for deterministic output.
    results.sort(key=lambda r: r[0])
    return _merge_results(results, fail_fast=fail_fast)


def _redact_notebook(input_path: Path, output_path: Path, policy: Policy) -> ScanResult:
    """Redact secrets in a Jupyter notebook, preserving the .ipynb JSON structure."""
    detectors = _active_detectors(policy)
    detector_counts: dict[str, int] = {}
    blocked_detectors: set[str] = set()

    with input_path.open("r", encoding="utf-8", errors="replace") as f:
        nb = json.load(f)

    args = (detectors, policy, detector_counts, blocked_detectors)
    for cell in nb.get("cells", []):
        source = cell.get("source", [])
        if isinstance(source, list):
            cell["source"] = _redact_lines(source, *args)
        elif isinstance(source, str):
            cell["source"] = _redact_text(source, *args)
        for output in cell.get("outputs", []):
            text = output.get("text", [])
            if isinstance(text, list):
                output["text"] = _redact_lines(text, *args)
            data = output.get("data", {})
            for mime_type, mime_lines in data.items():
                if isinstance(mime_lines, list):
                    data[mime_type] = _redact_lines(mime_lines, *args)

    with output_path.open("w", encoding="utf-8") as f:
        json.dump(nb, f, indent=1, ensure_ascii=False)
        f.write("\n")

    findings_count = sum(detector_counts.values())
    blocked = len(blocked_detectors) > 0
    return ScanResult(
        findings_count=findings_count,
        detector_counts=detector_counts,
        blocked=blocked,
        blocked_by=sorted(blocked_detectors),
    )


def redact_file(input_path: Path, output_path: Path, policy: Policy) -> ScanResult:
    """Redact secrets in *input_path* and write the sanitized content to *output_path*.

    Block-mode detectors are also redacted in the output (unlike scan_file, which
    only flags them).  Jupyter notebooks preserve their JSON structure.

    Returns:
        ScanResult describing what was found and masked.
    """
    if input_path.suffix.lower() == ".ipynb":
        try:
            return _redact_notebook(input_path, output_path, policy)
        except (json.JSONDecodeError, KeyError, TypeError):
            pass  # Fallback to plain text redaction

    detectors = _active_detectors(policy)
    detector_counts: dict[str, int] = {}
    blocked_detectors: set[str] = set()

    # Read whole: key blocks span lines and must be masked as a unit.
    content = input_path.read_text(encoding="utf-8", errors="replace")
    redacted = _redact_text(content, detectors, policy, detector_counts, blocked_detectors)
    output_path.write_text(redacted, encoding="utf-8")

    findings_count = sum(detector_counts.values())
    blocked = len(blocked_detectors) > 0
    return ScanResult(
        findings_count=findings_count,
        detector_counts=detector_counts,
        blocked=blocked,
        blocked_by=sorted(blocked_detectors),
    )


@dataclass(frozen=True)
class ScanTextResult:
    """Result of scanning and redacting an in-memory text string."""

    scan: ScanResult
    redacted_text: str


def scan_text(text: str, policy: Policy) -> ScanTextResult:
    """Scan and redact an in-memory string without touching the filesystem.

    This is the primary entry point for MCP tool use — the LLM passes raw
    text and receives back a findings report plus the redacted version.
    """
    detectors = _active_detectors(policy)
    detector_counts: dict[str, int] = {}
    blocked_detectors: set[str] = set()
    redacted = _redact_text(text, detectors, policy, detector_counts, blocked_detectors)

    findings_count = sum(detector_counts.values())
    blocked = len(blocked_detectors) > 0
    scan_result = ScanResult(
        findings_count=findings_count,
        detector_counts=detector_counts,
        blocked=blocked,
        blocked_by=sorted(blocked_detectors),
    )
    return ScanTextResult(
        scan=scan_result,
        redacted_text=redacted,
    )


def report_to_json(result: ScanResult) -> str:
    """Serialize *result* to a JSON string suitable for CLI output or machine consumption."""
    payload = {
        "findings_count": result.findings_count,
        "detector_counts": result.detector_counts,
        "blocked": result.blocked,
        "blocked_by": result.blocked_by,
    }
    if result.files_scanned:
        payload["files_scanned"] = len(result.files_scanned)
    if result.locations:
        payload["findings"] = [loc.to_dict() for loc in result.locations]
    return json.dumps(payload, indent=2)
