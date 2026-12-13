"""Dataset Readiness Audit (0-100 score + self-contained HTML report) and Declarative Pipeline Runner."""

from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Any

from . import (
    __version__,
    formatting,
    ignore,
    inspector,
    models,
    paths,
    profiler,
    receipt,
    sanitizer,
    sarif,
    security,
    snapshot,
)
from .exceptions import PreflightError, UsageError, die


def compute_readiness_audit(
    files: list[tuple[Path, str]],
    *,
    health_findings: list[models.HealthFinding] | None = None,
    scan_result: dict[str, Any] | None = None,
    profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run deep health check, secret/PII scan, and ML profiler to produce a 0-100 readiness score."""

    resolved_health = (
        health_findings
        if health_findings is not None
        else inspector.inspect_local_files(files, deep=True)
    )
    resolved_scan = (
        scan_result
        if scan_result is not None
        else security.scan_dataset_files(files, redact=False, apply=False)
    )
    scan_findings: list[models.HealthFinding] = resolved_scan["findings"]
    resolved_profile = profile if profile is not None else profiler.profile_dataset(files)

    all_findings = resolved_health + scan_findings
    health_errors = sum(1 for f in resolved_health if f.severity != "warning")
    health_warnings = sum(1 for f in resolved_health if f.severity == "warning")
    secret_errors = sum(1 for f in scan_findings if f.severity != "warning")
    pii_warnings = sum(1 for f in scan_findings if f.severity == "warning")

    score = 100
    score -= min(50, health_errors * 20)
    score -= min(15, health_warnings * 3)
    score -= min(50, secret_errors * 25)
    score -= min(15, pii_warnings * 4)
    if resolved_profile["jsonlDuplicateRatio"] > 0.05:
        score -= 10
    elif resolved_profile["jsonlDuplicateRatio"] > 0.01:
        score -= 5
    score = max(0, min(100, score))

    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "ready": score >= 80 and health_errors == 0 and secret_errors == 0,
        "counts": {
            "healthErrors": health_errors,
            "healthWarnings": health_warnings,
            "secretErrors": secret_errors,
            "piiWarnings": pii_warnings,
            "totalFindings": len(all_findings),
        },
        "profile": resolved_profile,
        "findings": [f.as_dict() for f in all_findings],
        "_finding_objects": all_findings,
    }


def render_audit_html(audit: dict[str, Any], *, title: str = "AI Studio Dataset Readiness Report") -> str:
    """Render a zero-dependency, CSP-hardened self-contained HTML audit report."""

    score = int(audit["score"])
    grade = str(audit["grade"])
    ready = bool(audit["ready"])
    profile = audit["profile"]
    counts = audit["counts"]
    badge_color = "#15803d" if score >= 85 else ("#b45309" if score >= 60 else "#b91c1c")
    ready_label = "READY FOR UPLOAD" if ready else "ACTION REQUIRED"

    ext_rows = "".join(
        f"<tr><td><code>{html.escape(str(e['extension']))}</code></td>"
        f"<td>{e['files']}</td>"
        f"<td>{html.escape(formatting.human_bytes(int(e['bytes'])))}</td>"
        f"<td>{e['share'] * 100:.1f}%</td></tr>"
        for e in profile["extensions"]
    )
    finding_rows = "".join(
        f"<tr><td><span class='sev sev-{html.escape(str(f['severity']))}'>"
        f"{html.escape(str(f['severity']).upper())}</span></td>"
        f"<td><code>{html.escape(str(f['code']))}</code></td>"
        f"<td><code>{html.escape(str(f['path']))}</code></td>"
        f"<td>{html.escape(str(f['message']))}</td></tr>"
        for f in audit["findings"]
    ) or "<tr><td colspan='4' style='text-align:center;color:#15803d'>No issues detected.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }}
  .wrap {{ max-width: 980px; margin: 32px auto; padding: 0 20px; }}
  .hero {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 24px; display: flex; justify-content: space-between; align-items: center; gap: 16px; }}
  .score-box {{ text-align: center; background: {badge_color}; color: #fff; padding: 16px 24px; border-radius: 10px; min-width: 120px; }}
  .score-num {{ font-size: 36px; font-weight: 800; line-height: 1; }}
  .score-grade {{ font-size: 14px; opacity: .95; margin-top: 4px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 20px 0; }}
  .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi-val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin: 16px 0; }}
  h2 {{ margin: 0 0 12px 0; font-size: 18px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
  th {{ color: #475569; font-weight: 600; background: #f8fafc; }}
  .sev {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .sev-error {{ background: #fee2e2; color: #991b1b; }}
  .sev-warning {{ background: #fef3c7; color: #92400e; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12.5px; }}
  .footer {{ text-align: center; color: #64748b; font-size: 12px; margin-top: 24px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1 style="margin:0 0 6px 0;font-size:24px">{html.escape(title)}</h1>
      <div style="color:#475569;font-size:14px">Status: <strong>{ready_label}</strong> &middot; aistudio-dataset-guard v{html.escape(__version__)}</div>
    </div>
    <div class="score-box">
      <div class="score-num">{score}</div>
      <div class="score-grade">Grade {html.escape(grade)} / 100</div>
    </div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Files</div><div class="kpi-val">{profile['fileCount']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Total Size</div><div class="kpi-val">{html.escape(str(profile['totalHuman']))}</div></div>
    <div class="kpi"><div class="kpi-label">JSONL Records</div><div class="kpi-val">{profile['jsonlRecords']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Est. Tokens</div><div class="kpi-val">~{profile['estimatedTokens']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Errors / Warnings</div><div class="kpi-val">{counts['healthErrors'] + counts['secretErrors']} / {counts['healthWarnings'] + counts['piiWarnings']}</div></div>
  </div>
  <div class="card">
    <h2>Extension Breakdown</h2>
    <table><thead><tr><th>Extension</th><th>Files</th><th>Size</th><th>Share</th></tr></thead><tbody>{ext_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>Health &amp; Security Findings ({counts['totalFindings']})</h2>
    <table><thead><tr><th>Severity</th><th>Rule</th><th>Path</th><th>Detail</th></tr></thead><tbody>{finding_rows}</tbody></table>
  </div>
  <div class="footer">Generated by aistudio-dataset-guard v{html.escape(__version__)}</div>
</div>
</body>
</html>
"""


SUPPORTED_PIPELINE_STEPS = frozenset({"fix", "scan", "check", "stats", "audit", "lock", "card"})


def run_local_pipeline(
    dataset_dir: Path,
    files: list[tuple[Path, str]],
    *,
    steps: list[str],
    apply: bool = False,
    repo_id: str | None = None,
    branch: str = "master",
    lock_output: Path | None = None,
    card_output: Path | None = None,
    html_output: Path | None = None,
    sarif_output: Path | None = None,
    excludes: list[str] | None = None,
) -> dict[str, Any]:
    """Execute a fail-fast declarative local dataset preparation pipeline."""

    if not steps:
        die("Pipeline requires at least one step.", error=UsageError)
    for step in steps:
        if step not in SUPPORTED_PIPELINE_STEPS:
            die(
                f"Unsupported pipeline step {step!r}. Supported: {', '.join(sorted(SUPPORTED_PIPELINE_STEPS))}.",
                error=UsageError,
            )

    step_results: list[dict[str, Any]] = []
    started_all = time.monotonic()
    active_files = list(files)
    root_resolved = dataset_dir.resolve() if dataset_dir.is_dir() else None
    cached_health: list[models.HealthFinding] | None = None
    cached_scan: dict[str, Any] | None = None
    cached_profile: dict[str, Any] | None = None

    def _invalidate_caches() -> None:
        nonlocal cached_health, cached_scan, cached_profile
        cached_health = None
        cached_scan = None
        cached_profile = None

    def _rebind() -> None:
        nonlocal active_files
        active_files = [
            (snapshot.validate_local_upload_file(lp, root=root_resolved), rp)
            for lp, rp in active_files
        ]
        _invalidate_caches()

    def _refresh_from_dir() -> None:
        nonlocal active_files
        if root_resolved is None:
            _rebind()
            return
        refreshed = snapshot.iter_files(root_resolved)
        patterns = list(excludes or []) + ignore.load_guardignore(root_resolved)
        if patterns:
            refreshed, _ignored = ignore.filter_files(refreshed, patterns)
        active_files = refreshed
        _invalidate_caches()

    for step in steps:
        t0 = time.monotonic()
        detail = ""
        if step == "fix":
            fixed = sanitizer.fix_dataset_files(active_files, dedupe_jsonl=False, apply=apply)
            if apply and fixed:
                _rebind()
            detail = f"{len(fixed)} file(s) {'fixed' if apply else 'would be fixed'}"
        elif step == "scan":
            scan_res = security.scan_dataset_files(active_files, redact=apply, apply=apply)
            n = int(scan_res["totalFindings"])
            if apply and scan_res["redactedFiles"]:
                _rebind()
            else:
                cached_scan = scan_res
            detail = f"{n} finding(s)"
            if n and not apply:
                die(f"Pipeline blocked at step 'scan': {n} secret/PII finding(s).", error=PreflightError)
        elif step == "check":
            findings = inspector.inspect_local_files(active_files, deep=True)
            cached_health = findings
            errs = [f for f in findings if f.severity != "warning"]
            detail = f"{len(errs)} error(s), {len(findings) - len(errs)} warning(s)"
            if errs:
                die(f"Pipeline blocked at step 'check': {len(errs)} preflight error(s).", error=PreflightError)
        elif step == "stats":
            prof = profiler.profile_dataset(active_files)
            cached_profile = prof
            detail = f"{prof['fileCount']} files, {prof['totalHuman']}, {prof['jsonlRecords']} jsonl records"
        elif step == "audit":
            audit = compute_readiness_audit(
                active_files,
                health_findings=cached_health,
                scan_result=cached_scan,
                profile=cached_profile,
            )
            detail = f"score={audit['score']}/100 grade={audit['grade']}"
            if html_output is not None:
                html_output.parent.mkdir(parents=True, exist_ok=True)
                paths.atomic_write_bytes(html_output, render_audit_html(audit).encode("utf-8"))
            if sarif_output is not None:
                doc = sarif.build_sarif_report(audit["_finding_objects"], tool_version=__version__)
                sarif.write_sarif_report(sarif_output, doc)
            if not audit["ready"]:
                die(
                    f"Pipeline blocked at step 'audit': readiness score {audit['score']}/100 ({audit['grade']}).",
                    error=PreflightError,
                )
        elif step == "lock":
            target = lock_output or (dataset_dir / "dataset.lock.json")
            payload = receipt.build_receipt(
                active_files,
                repo_id=repo_id,
                branch=branch,
                tool_version=__version__,
                exclude_path=target,
            )
            if apply:
                resolved, digest = receipt.write_receipt(target, payload, force=True)
                detail = f"wrote {resolved.name} ({digest[:12]})"
            else:
                detail = f"dry-run would write {target.name} ({payload['fileCount']} files)"
        elif step == "card":
            target = card_output or (dataset_dir / "README.md")
            card_md = inspector.generate_dataset_card(dataset_dir, repo_id=repo_id)
            if apply:
                card_bytes = card_md.encode("utf-8")
                paths.atomic_write_bytes(target, card_bytes)
                _refresh_from_dir()
                detail = f"wrote {target.name} ({len(card_bytes)} bytes)"
            else:
                detail = f"dry-run would write {target.name}"

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        step_results.append(
            {"step": step, "status": "ok", "elapsedMs": elapsed_ms, "detail": detail}
        )

    return {
        "steps": step_results,
        "totalElapsedMs": int((time.monotonic() - started_all) * 1000),
        "applied": apply,
    }
