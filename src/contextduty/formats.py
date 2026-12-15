"""Output formats for scan results: human-readable text and SARIF 2.1.0.

Both formats are built only from :class:`~contextduty.engine.Location` data —
path, line, column, detector, action — so no matched value, and nothing derived
from one, ever reaches a terminal, a CI log or GitHub code scanning.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath

from .engine import Location, ScanResult

__all__ = ["FORMATS", "display_path", "format_text", "format_sarif"]

FORMATS = ("json", "text", "sarif")

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/SHUBHAGYTA24/contextduty"
HELP_URI = f"{INFO_URI}#detection"

# Policy action → SARIF result level.
_LEVELS = {"block": "error", "redact": "warning", "warn": "note"}


def display_path(path: str, base: Path | None = None) -> str:
    """*path* relative to *base* (default: cwd) when it lies inside it, else as given."""
    base = (base or Path.cwd()).resolve()
    try:
        return Path(path).resolve().relative_to(base).as_posix()
    except (ValueError, OSError):
        return path


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def format_text(result: ScanResult, base: Path | None = None) -> str:
    """One ``path:line:col  detector  action`` line per finding, then a summary."""
    lines = []
    wheres = [f"{display_path(loc.path, base)}:{loc.line}:{loc.column}" for loc in result.locations]
    w_where = max(map(len, wheres), default=0)
    w_det = max((len(loc.detector) for loc in result.locations), default=0)
    for where, loc in zip(wheres, result.locations):
        lines.append(f"{where:<{w_where}}  {loc.detector:<{w_det}}  {loc.action}")

    files = len({loc.path for loc in result.locations})
    if result.findings_count == 0:
        scanned = len(result.files_scanned)
        summary = "No findings" + (f" in {_plural(scanned, 'file')}." if scanned else ".")
    else:
        summary = f"{_plural(result.findings_count, 'finding')}"
        if files:
            summary += f" in {_plural(files, 'file')}"
        summary += "."
        if result.blocked:
            summary += f" Blocked by: {', '.join(result.blocked_by)}."
    if lines:
        lines.append("")
    lines.append(summary)
    return "\n".join(lines)


def _rule(detector: str) -> dict:
    readable = detector.replace("_", " ")
    return {
        "id": detector,
        "name": "".join(part.capitalize() for part in detector.split("_")),
        "shortDescription": {"text": f"Sensitive value detected: {readable}"},
        "fullDescription": {
            "text": (
                f"ContextDuty's '{detector}' detector matched a value that its policy "
                "treats as sensitive. Remove it from the file (use an environment "
                "variable or a secrets manager), rotate it if it is a live credential, "
                "or allow-list it in .contextduty.json if it is a false positive."
            )
        },
        "helpUri": HELP_URI,
        "properties": {"tags": ["security", "secrets", "privacy"]},
    }


def _sarif_uri(path: str, base: Path | None) -> tuple[str, bool]:
    """Return (uri, is_relative). Relative URIs are resolved against %SRCROOT%."""
    shown = display_path(path, base)
    if Path(shown).is_absolute():
        return Path(shown).as_uri(), False
    return str(PurePosixPath(shown)), True


def _sarif_result(loc: Location, rule_index: int, base: Path | None) -> dict:
    uri, relative = _sarif_uri(loc.path, base)
    artifact: dict = {"uri": uri}
    if relative:
        artifact["uriBaseId"] = "%SRCROOT%"
    return {
        "ruleId": loc.detector,
        "ruleIndex": rule_index,
        "level": _LEVELS.get(loc.action, "warning"),
        "message": {
            "text": (
                f"Possible {loc.detector.replace('_', ' ')} "
                f"(policy action: {loc.action}). The value is not included in this report."
            )
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": artifact,
                    "region": {
                        "startLine": loc.line,
                        "startColumn": loc.column,
                        "endColumn": max(loc.end_column, loc.column + 1),
                    },
                }
            }
        ],
    }


def format_sarif(result: ScanResult, base: Path | None = None, version: str | None = None) -> str:
    """A SARIF 2.1.0 log for GitHub code scanning and other SARIF consumers."""
    if version is None:
        from . import __version__ as version
    detectors = sorted({loc.detector for loc in result.locations})
    index = {det: i for i, det in enumerate(detectors)}
    log = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ContextDuty",
                        "version": version,
                        "informationUri": INFO_URI,
                        "rules": [_rule(det) for det in detectors],
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": (base or Path.cwd()).resolve().as_uri() + "/"}
                },
                "results": [
                    _sarif_result(loc, index[loc.detector], base) for loc in result.locations
                ],
            }
        ],
    }
    return json.dumps(log, indent=2)
