"""Render AI Studio Dataset Guard audit and diff results as GitHub PR comments.

The renderer is intentionally dependency-free: it only needs the parsed JSON that
``aistudio-guard audit --json`` and ``aistudio-guard diff --json`` already emit, so
it can run inside a composite GitHub Action without extra installs.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any

from . import regression as regression_mod

#: Sticky marker used to find and update the previous PR comment in place.
COMMENT_MARKER = "<!-- aistudio-dataset-guard-report -->"

_STATUS_READY = "READY"
_STATUS_ACTION_REQUIRED = "ACTION REQUIRED"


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


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return []


def _escape_cell(value: Any) -> str:
    """Escape untrusted text so file names cannot break tables or inject HTML."""

    text = "" if value is None else str(value)
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;")
    text = text.replace(">", "&gt;")
    text = text.replace("|", "\\|")
    text = text.replace("`", "\\`")
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return text.strip()


def _human_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(value) < 1024.0:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TB"


def _status_badge(ready: bool) -> str:
    return _STATUS_READY if ready else _STATUS_ACTION_REQUIRED


def _render_findings(findings: list[Any], max_findings: int) -> list[str]:
    lines = ["### Findings", ""]
    if not findings:
        lines.append("No issues detected.")
        return lines

    ordered = sorted(
        findings,
        key=lambda item: 0
        if _as_str(item.get("severity") if isinstance(item, dict) else "").lower() != "warning"
        else 1,
    )
    limit = max(0, max_findings)
    shown = ordered[:limit]
    lines.append("| Severity | Rule | Path | Detail |")
    lines.append("| --- | --- | --- | --- |")
    for item in shown:
        if not isinstance(item, dict):
            continue
        severity = _escape_cell(_as_str(item.get("severity"), "error").upper())
        rule = _escape_cell(_as_str(item.get("code"), "-"))
        path = _escape_cell(_as_str(item.get("path"), "-"))
        detail = _escape_cell(_as_str(item.get("message"), ""))
        lines.append(f"| {severity} | {rule} | {path} | {detail} |")
    remaining = len(ordered) - len(shown)
    if remaining > 0:
        lines.append("")
        lines.append(f"...and {remaining} more finding(s)")
    return lines


def _render_diff(diff: dict[str, Any], max_diff_items: int) -> list[str]:
    summary = _as_dict(diff.get("summary"))
    items = _as_list(diff.get("items"))
    added = _as_int(summary.get("added"))
    modified = _as_int(summary.get("modified"))
    removed = _as_int(summary.get("removed"))
    unchanged = _as_int(summary.get("unchanged"))
    delta = _as_int(diff.get("bytesDelta"))

    lines = ["### Dataset Diff", ""]
    lines.append(
        f"Added {added} · Modified {modified} · Removed {removed} · "
        f"Unchanged {unchanged} · Net {delta:+d} B"
    )
    lines.append("")

    changed: list[Any] = [
        item
        for item in items
        if isinstance(item, dict) and _as_str(item.get("action")).lower() != "unchanged"
    ]
    if not changed:
        lines.append("No changed files between baseline and current dataset.")
        return lines

    changed.sort(key=lambda item: _as_str(item.get("path")))
    limit = max(0, max_diff_items)
    shown = changed[:limit]
    lines.append("| Action | Path | Before | After | Delta |")
    lines.append("| --- | --- | --- | --- | --- |")
    for item in shown:
        if not isinstance(item, dict):
            continue
        action = _escape_cell(_as_str(item.get("action"), "changed").upper())
        path = _escape_cell(_as_str(item.get("path"), "-"))
        before = _human_bytes(_as_int(item.get("sizeBefore")))
        after = _human_bytes(_as_int(item.get("sizeAfter")))
        item_delta = _as_int(item.get("bytesDelta"))
        lines.append(f"| {action} | {path} | {before} | {after} | {item_delta:+d} B |")
    remaining = len(changed) - len(shown)
    if remaining > 0:
        lines.append("")
        lines.append(f"...and {remaining} more changed file(s)")
    return lines


def _render_regression(regression_result: dict[str, Any]) -> list[str]:
    passed = bool(regression_result.get("passed"))
    deltas = _as_dict(regression_result.get("deltas"))
    baseline_score = _as_int(regression_result.get("baselineScore"))
    current_score = _as_int(regression_result.get("currentScore"))
    score_delta = _as_int(deltas.get("scoreDelta"))
    records_delta = _as_int(deltas.get("jsonlRecordsDelta"))
    tokens_delta = _as_int(deltas.get("estimatedTokensDelta"))

    status = "PASS" if passed else "REGRESSION DETECTED"
    lines = ["### Quality Regression Gate", ""]
    lines.append(f"**Status:** {status}")
    lines.append("")
    lines.append(f"**Score:** {baseline_score} -> {current_score} ({score_delta:+d})")
    lines.append("")
    lines.append(f"**Records delta:** {records_delta:+d} · **Tokens delta:** {tokens_delta:+d}")
    lines.append("")
    lines.append(
        f"**New findings:** {_as_int(regression_result.get('newFindingCount'))} · "
        f"**Resolved findings:** {_as_int(regression_result.get('resolvedFindingCount'))}"
    )

    reasons = _as_list(regression_result.get("reasons"))
    if reasons:
        lines.append("")
        lines.append("**Reasons:**")
        for reason in reasons:
            lines.append(f"- {_escape_cell(reason)}")
    return lines


def render_pr_comment(
    audit_payload: dict[str, Any],
    diff_payload: dict[str, Any] | None = None,
    *,
    dataset_path: str = ".",
    max_findings: int = 15,
    max_diff_items: int = 20,
    regression: dict[str, Any] | None = None,
) -> str:
    """Render a sticky, XSS-safe GitHub-Flavored Markdown PR comment.

    ``audit_payload`` may be either the full CLI envelope (``{"data": {...}}``)
    or a raw ``audit`` dict. ``diff_payload`` follows the same convention.
    When ``regression`` is provided, a quality regression gate section is appended.
    """

    audit = _unwrap(audit_payload)
    score = _as_int(audit.get("score"))
    grade = _as_str(audit.get("grade"), "?")
    ready = bool(audit.get("ready"))
    effective_regression = regression if regression is not None else _as_dict(audit.get("regression"))
    if effective_regression and not bool(effective_regression.get("passed", True)):
        ready = False
    counts = _as_dict(audit.get("counts"))
    profile = _as_dict(audit.get("profile"))
    findings = _as_list(audit.get("findings"))

    total_bytes = _as_int(profile.get("totalBytes"))
    total_human = _as_str(profile.get("totalHuman"), _human_bytes(total_bytes))

    lines = [
        COMMENT_MARKER,
        "",
        f"## AI Studio Dataset Guard — {_status_badge(ready)}",
        "",
        f"**Score:** {score}/100 · **Grade:** {_escape_cell(grade)} · "
        f"**Dataset:** {_escape_cell(dataset_path)}",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Files | {_as_int(profile.get('fileCount')):,} |",
        f"| Total Size | {_escape_cell(total_human)} |",
        f"| JSONL Records | {_as_int(profile.get('jsonlRecords')):,} |",
        f"| Est. Tokens | {_as_int(profile.get('estimatedTokens')):,} |",
        f"| Health Errors/Warnings | {_as_int(counts.get('healthErrors'))} / "
        f"{_as_int(counts.get('healthWarnings'))} |",
        f"| Secret Errors / PII Warnings | {_as_int(counts.get('secretErrors'))} / "
        f"{_as_int(counts.get('piiWarnings'))} |",
    ]
    leakage_info = _as_dict(audit.get("leakage"))
    if leakage_info:
        bench_info = _as_dict(leakage_info.get("benchmark"))
        leak_total = _as_int(leakage_info.get("totalLeakedRecords"))
        if bench_info:
            lines.append(
                f"| Cross-Split / Benchmark Leaks | {leak_total} / {_as_int(bench_info.get('total'))} |"
            )
        else:
            lines.append(f"| Cross-Split Leaks | {leak_total} |")
    quality_info = _as_dict(audit.get("quality"))
    if quality_info:
        lines.append(
            f"| Quality Probes (Extreme / Empty / Refusals) | "
            f"{_as_int(quality_info.get('extremeLengthCount'))} / "
            f"{_as_int(quality_info.get('emptyResponseCount'))} / "
            f"{_as_int(quality_info.get('refusalCount'))} |"
        )
    lines.append("")
    lines.extend(_render_findings(findings, max_findings))

    if diff_payload is not None:
        lines.append("")
        lines.extend(_render_diff(_unwrap(diff_payload), max_diff_items))

    if regression is not None:
        lines.append("")
        lines.extend(_render_regression(regression))

    return "\n".join(lines) + "\n"


def extract_audit_outputs(audit_payload: dict[str, Any]) -> dict[str, str]:
    """Extract GitHub Action outputs from a CLI envelope or raw audit dict."""

    audit = _unwrap(audit_payload)
    counts = _as_dict(audit.get("counts"))
    errors = _as_int(counts.get("healthErrors")) + _as_int(counts.get("secretErrors"))
    warnings = _as_int(counts.get("healthWarnings")) + _as_int(counts.get("piiWarnings"))
    ready = bool(audit.get("ready"))
    embedded_regression = _as_dict(audit.get("regression"))
    if embedded_regression and not bool(embedded_regression.get("passed", True)):
        ready = False
    return {
        "score": str(_as_int(audit.get("score"))),
        "grade": _as_str(audit.get("grade"), "?"),
        "ready": "true" if ready else "false",
        "errors": str(errors),
        "warnings": str(warnings),
    }


def write_github_outputs(output_path: Path, values: dict[str, str]) -> None:
    """Append ``values`` to a ``$GITHUB_OUTPUT`` file using the official format."""

    target = Path(output_path)
    if not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8", newline="\n") as handle:
        for key, value in values.items():
            if not key or "\n" in key or "\r" in key:
                raise ValueError(f"Invalid GitHub output key: {key!r}")
            text = "" if value is None else str(value)
            if "\n" in text or "\r" in text:
                delimiter = f"ghadelimiter_{secrets.token_hex(16)}"
                while delimiter in text:
                    delimiter = f"ghadelimiter_{secrets.token_hex(16)}"
                handle.write(f"{key}<<{delimiter}\n{text}\n{delimiter}\n")
            else:
                handle.write(f"{key}={text}\n")


def _load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return payload


def _atomic_write_text(target: Path, text: str) -> Path:
    resolved = Path(target)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    descriptor, tmp_name = tempfile.mkstemp(
        prefix=f".{resolved.name}.", suffix=".tmp", dir=str(resolved.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_path, resolved)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return resolved


def _append_text(target: Path, text: str) -> Path:
    resolved = Path(target)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    with resolved.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        if not text.endswith("\n"):
            handle.write("\n")
    return resolved


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: render a PR comment / step summary from audit JSON files."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard-ci-comment",
        description="Render AI Studio Dataset Guard audit JSON as a GitHub PR comment.",
    )
    parser.add_argument("--audit-json", required=True, help="Path to `audit --json` output")
    parser.add_argument("--diff-json", help="Optional path to `diff --json` output")
    parser.add_argument(
        "--baseline-audit-json",
        help="Optional baseline `audit --json` output for the regression gate",
    )
    parser.add_argument(
        "--max-score-drop",
        type=int,
        default=0,
        help="Maximum allowed score drop before the regression gate fails (default: 0)",
    )
    parser.add_argument("--dataset-path", default=".", help="Dataset path shown in the header")
    parser.add_argument("--output-markdown", help="Atomically write rendered Markdown here")
    parser.add_argument("--github-output", help="Append score/grade/ready/errors/warnings here")
    parser.add_argument("--github-step-summary", help="Append rendered Markdown to this summary file")
    args = parser.parse_args(argv)

    audit_payload = _load_json(Path(args.audit_json))
    diff_payload = _load_json(Path(args.diff_json)) if args.diff_json else None

    regression_result: dict[str, Any] | None = None
    if args.baseline_audit_json:
        baseline_payload = regression_mod.load_audit_report(Path(args.baseline_audit_json))
        regression_result = regression_mod.compare_audit_reports(
            baseline_payload, audit_payload, max_score_drop=args.max_score_drop
        )

    markdown = render_pr_comment(
        audit_payload,
        diff_payload,
        dataset_path=args.dataset_path,
        regression=regression_result,
    )

    if args.output_markdown:
        _atomic_write_text(Path(args.output_markdown), markdown)
    if args.github_output:
        outputs = extract_audit_outputs(audit_payload)
        if regression_result is not None:
            outputs["regression_passed"] = "true" if regression_result["passed"] else "false"
            outputs["score_delta"] = str(regression_result["deltas"]["scoreDelta"])
        write_github_outputs(Path(args.github_output), outputs)
    if args.github_step_summary:
        _append_text(Path(args.github_step_summary), markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
