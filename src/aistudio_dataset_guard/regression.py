"""Incremental audit baseline regression gate for CI quality checks.

The module compares a baseline ``audit --json`` report against the current one by
score delta, headline metric deltas, and a multiset diff of fingerprinted findings.
It is dependency-free and JSON-serializable so it can run inside a composite
GitHub Action without extra installs.
"""

from __future__ import annotations

import json
import re
import stat
from collections import Counter
from pathlib import Path
from typing import Any

from .exceptions import UsageError, die

#: Upper bound on a baseline/current audit report before it is rejected (16 MiB).
MAX_AUDIT_REPORT_BYTES = 16 * 1024 * 1024

_LINE_PREFIX_RE = re.compile(r"^line \d+:\s*")
_SECRET_CODE_PREFIX = "secret_"
_SECRET_CODES = frozenset({"pii_cn_id_card"})


def _unwrap(payload: dict[str, Any]) -> dict[str, Any]:
    """Return the inner ``data`` object of a CLI envelope, or the raw dict."""

    data = payload.get("data")
    if isinstance(data, dict):
        return data
    return payload


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return []


def load_audit_report(path: Path) -> dict[str, Any]:
    """Load and validate an ``audit --json`` report from disk.

    Symlinks, non-regular files, and reports above :data:`MAX_AUDIT_REPORT_BYTES`
    are rejected to avoid clobbering/DoS via a hostile baseline path.
    """

    target = Path(path)
    try:
        info = target.lstat()
    except OSError as exc:
        die(f"Unable to read audit report {target}: {exc}", error=UsageError)
    if stat.S_ISLNK(info.st_mode):
        die(f"Refusing to read audit report through a symbolic link: {target}", error=UsageError)
    if not stat.S_ISREG(info.st_mode):
        die(f"Audit report is not a regular file: {target}", error=UsageError)
    if info.st_size > MAX_AUDIT_REPORT_BYTES:
        die(
            f"Audit report exceeds {MAX_AUDIT_REPORT_BYTES} bytes: {target}",
            error=UsageError,
        )
    try:
        text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        die(f"Unable to read audit report {target}: {exc}", error=UsageError)
    try:
        parsed: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        die(f"Invalid audit report JSON in {target}: {exc}", error=UsageError)
    if not isinstance(parsed, dict):
        die(f"Audit report must be a JSON object: {target}", error=UsageError)
    payload: dict[str, Any] = _unwrap(parsed)
    if "score" not in payload or "counts" not in payload:
        die("Audit report is missing required 'score' and 'counts' fields.", error=UsageError)
    return payload


def finding_fingerprint(finding: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return a stable ``(path, severity, code, message)`` key for a finding.

    A leading ``line N:`` marker is stripped so that inserting lines above a
    finding does not register as a brand-new issue across PR edits.
    """

    message = _as_str(finding.get("message"))
    normalized_message = _LINE_PREFIX_RE.sub("", message)
    return (
        _as_str(finding.get("path")),
        _as_str(finding.get("severity")),
        _as_str(finding.get("code")),
        normalized_message,
    )


def _select_findings(
    findings: list[Any], remaining: Counter[tuple[str, str, str, str]]
) -> list[dict[str, Any]]:
    pool = Counter(remaining)
    selected: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        key = finding_fingerprint(finding)
        if pool.get(key, 0) > 0:
            selected.append(finding)
            pool[key] -= 1
    return selected


def _is_secret_finding(finding: dict[str, Any]) -> bool:
    code = _as_str(finding.get("code"))
    return code.startswith(_SECRET_CODE_PREFIX) or code in _SECRET_CODES


def compare_audit_reports(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    max_score_drop: int = 0,
    fail_on_new_errors: bool = True,
    fail_on_new_secrets: bool = True,
) -> dict[str, Any]:
    """Compare a baseline audit report against the current one and evaluate a gate."""

    baseline_data = _unwrap(baseline)
    current_data = _unwrap(current)

    baseline_score = _as_int(baseline_data.get("score"))
    current_score = _as_int(current_data.get("score"))

    baseline_counts = _as_dict(baseline_data.get("counts"))
    current_counts = _as_dict(current_data.get("counts"))
    baseline_profile = _as_dict(baseline_data.get("profile"))
    current_profile = _as_dict(current_data.get("profile"))

    deltas: dict[str, int] = {
        "scoreDelta": current_score - baseline_score,
        "healthErrorsDelta": _as_int(current_counts.get("healthErrors"))
        - _as_int(baseline_counts.get("healthErrors")),
        "healthWarningsDelta": _as_int(current_counts.get("healthWarnings"))
        - _as_int(baseline_counts.get("healthWarnings")),
        "secretErrorsDelta": _as_int(current_counts.get("secretErrors"))
        - _as_int(baseline_counts.get("secretErrors")),
        "piiWarningsDelta": _as_int(current_counts.get("piiWarnings"))
        - _as_int(baseline_counts.get("piiWarnings")),
        "totalFindingsDelta": _as_int(current_counts.get("totalFindings"))
        - _as_int(baseline_counts.get("totalFindings")),
        "fileCountDelta": _as_int(current_profile.get("fileCount"))
        - _as_int(baseline_profile.get("fileCount")),
        "jsonlRecordsDelta": _as_int(current_profile.get("jsonlRecords"))
        - _as_int(baseline_profile.get("jsonlRecords")),
        "parquetRowsDelta": _as_int(current_profile.get("parquetRows"))
        - _as_int(baseline_profile.get("parquetRows")),
        "estimatedTokensDelta": _as_int(current_profile.get("estimatedTokens"))
        - _as_int(baseline_profile.get("estimatedTokens")),
    }

    baseline_findings = _as_list(baseline_data.get("findings"))
    current_findings = _as_list(current_data.get("findings"))
    baseline_counter: Counter[tuple[str, str, str, str]] = Counter(
        finding_fingerprint(finding)
        for finding in baseline_findings
        if isinstance(finding, dict)
    )
    current_counter: Counter[tuple[str, str, str, str]] = Counter(
        finding_fingerprint(finding)
        for finding in current_findings
        if isinstance(finding, dict)
    )

    new_findings = _select_findings(current_findings, current_counter - baseline_counter)
    resolved_findings = _select_findings(baseline_findings, baseline_counter - current_counter)

    new_error_count = sum(
        1 for finding in new_findings if _as_str(finding.get("severity")) == "error"
    )
    new_secret_count = sum(1 for finding in new_findings if _is_secret_finding(finding))

    reasons: list[str] = []
    score_drop = baseline_score - current_score
    if score_drop > max_score_drop:
        reasons.append(
            f"Score dropped by {score_drop} point(s) (max allowed {max_score_drop})"
        )
    if fail_on_new_errors and new_error_count > 0:
        reasons.append(f"{new_error_count} new error-level finding(s) introduced")
    if fail_on_new_secrets and new_secret_count > 0:
        reasons.append(f"{new_secret_count} new secret/PII finding(s) introduced")

    return {
        "passed": not reasons,
        "reasons": reasons,
        "baselineScore": baseline_score,
        "currentScore": current_score,
        "deltas": deltas,
        "newFindingCount": len(new_findings),
        "resolvedFindingCount": len(resolved_findings),
        "newErrorCount": new_error_count,
        "newSecretCount": new_secret_count,
        "newFindings": new_findings,
        "resolvedFindings": resolved_findings,
    }
