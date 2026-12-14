"""Dataset auditing and inspection CLI subcommands: check, audit, pipeline, scan, stats, diff."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import (
    __version__,
    client,
    config,
    formatting,
    ignore,
    inspector,
    lfs,
    lifecycle,
    models,
    paths,
    pipeline,
    profiler,
    reporters,
    sarif,
    security,
    snapshot,
    validators,
)
from ._cli_common import _collect_files
from .exceptions import PreflightError, UsageError, die


def _cmd_check(rest: list[str]) -> None:
    """Read-only preflight: local pointers, optional deep health, remote LFS rules and conflicts."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard check",
        description="Read-only preflight; never writes to the remote repository.",
    )
    parser.add_argument("path", help="Local directory or file to inspect")
    parser.add_argument(
        "--repo-id", help="Optional repository for remote conflict and LFS-rule checks"
    )
    parser.add_argument("--path-in-repo")
    parser.add_argument("--extensions")
    parser.add_argument("--branch")
    parser.add_argument("--workers", type=int)
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Run deep dataset health checks (empty files, UTF-8, JSON/JSONL/Parquet/archive integrity, large files)",
    )
    parser.add_argument(
        "--schema",
        choices=tuple(sorted(validators.SUPPORTED_SCHEMAS)),
        default=None,
        help="Validate SFT/chat/DPO record schema (openai-chat, openai-tools, sharegpt, alpaca, dpo, auto)",
    )
    parser.add_argument(
        "--check-media",
        action="store_true",
        help="Verify local multimodal media references exist, are not LFS pointers, and match file headers",
    )
    parser.add_argument(
        "--check-leakage",
        action="store_true",
        help="Detect exact and normalized train/val/test cross-split data leakage",
    )
    parser.add_argument(
        "--near-leakage",
        action="store_true",
        help="Also detect near-duplicate cross-split leakage using 64-bit SimHash + LSH",
    )
    parser.add_argument(
        "--near-threshold",
        type=int,
        default=3,
        help="Maximum SimHash Hamming distance (0-8) for --near-leakage (default: 3)",
    )
    parser.add_argument(
        "--benchmark",
        help="Local benchmark file or directory to check for training set contamination",
    )
    parser.add_argument(
        "--check-quality",
        action="store_true",
        help="Run streaming quality degradation probes (extreme length, empty/refusal drift, DPO bias, prompt collapse)",
    )
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 report to this path for GitHub Code Scanning")
    parser.add_argument("--fail-on-warning", action="store_true", help="Treat warnings as preflight failures (exit 10)")
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    if args.repo_id:
        paths.normalize_repo_id(args.repo_id)
    if args.path_in_repo is not None:
        paths.normalize_repo_path(args.path_in_repo)

    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, args.path_in_repo, excludes=excludes)
    inspect_kwargs: dict[str, Any] = {"deep": args.deep}
    if args.schema is not None:
        inspect_kwargs["schema"] = args.schema
    if args.check_media:
        inspect_kwargs["check_media"] = True
    if args.check_leakage:
        inspect_kwargs["check_leakage"] = True
    if args.near_leakage:
        inspect_kwargs["near_leakage"] = True
        inspect_kwargs["near_threshold"] = args.near_threshold
    if args.benchmark:
        inspect_kwargs["benchmark"] = Path(args.benchmark)
    if args.check_quality:
        inspect_kwargs["check_quality"] = True
    local_findings = inspector.inspect_local_files(files, **inspect_kwargs)
    findings: list[tuple[str, str]] = []
    warnings: list[tuple[str, str]] = []
    for item in local_findings:
        if item.severity == "warning":
            warnings.append((item.path, item.message))
        else:
            findings.append((item.path, item.message))
    reporters.line(f"CHECK_LOCAL\t{len(files)} file(s)")

    if args.repo_id:
        token = config.token_from_env()
        branch = args.branch or proj.branch or config.default_branch()
        workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
        extensions = snapshot.upload_extensions(files, args.extensions or proj.extensions)

        info = (
            client.get_contents(args.repo_id, ".gitattributes", token)
            if branch == config.DEFAULT_BRANCH
            else client.get_contents(args.repo_id, ".gitattributes", token, branch=branch)
        )
        text = client.decode_inline_content(info if isinstance(info, dict) else None)
        for line in text.splitlines():
            if lfs.line_matches_lfs_extensions(line, extensions):
                findings.append(
                    (".gitattributes", f"remote .gitattributes keeps an LFS rule: {line.strip()}")
                )

        def _check_one(repo_path: str) -> object:
            if branch == config.DEFAULT_BRANCH:
                return client.get_contents(args.repo_id, repo_path, token)
            return client.get_contents(args.repo_id, repo_path, token, branch=branch)

        repo_paths = [repo_path for _lp, repo_path in files]
        if workers > 1 and len(repo_paths) > 1:
            with ThreadPoolExecutor(max_workers=min(workers, len(repo_paths))) as pool:
                remotes = list(pool.map(_check_one, repo_paths))
        else:
            remotes = [_check_one(rp) for rp in repo_paths]

        for repo_path, current in zip(repo_paths, remotes):
            if current is not None:
                sha = current.get("sha") if isinstance(current, dict) else None
                findings.append(
                    (repo_path, f"remote target already exists: {repo_path} (sha={sha})")
                )

    if args.format == "table" and not reporters.json_mode() and (findings or warnings):
        rows = [("WARN", p, msg) for p, msg in warnings] + [("ERROR", p, msg) for p, msg in findings]
        print(formatting.render_table(("SEVERITY", "PATH", "MESSAGE"), rows))
    else:
        for _p, warning in warnings:
            reporters.line(f"CHECK_WARNING\t{warning}")
        for _p, finding in findings:
            reporters.line(f"CHECK_FINDING\t{finding}")

    if args.sarif:
        all_sarif_findings = list(local_findings)
        for p_item, msg in findings:
            if not any(f.path == p_item and f.message == msg for f in all_sarif_findings):
                all_sarif_findings.append(
                    models.HealthFinding(path=p_item, severity="error", code="remote_preflight", message=msg)
                )
        sarif_doc = sarif.build_sarif_report(all_sarif_findings, tool_version=__version__)
        written_sarif = sarif.write_sarif_report(Path(args.sarif), sarif_doc)
        reporters.line(f"SARIF_WRITTEN\t{written_sarif}\tresults={len(all_sarif_findings)}")
    fail_on_warning = bool(args.fail_on_warning or proj.fail_on_warning)
    reporters.set_data(
        {
            "files": len(files),
            "failOnWarning": fail_on_warning,
            "errors": [{"path": p, "message": m} for p, m in findings],
            "warnings": [{"path": p, "message": m} for p, m in warnings],
        }
    )
    if findings or (fail_on_warning and warnings):
        count = len(findings) + (len(warnings) if fail_on_warning else 0)
        die(f"Preflight found {count} issue(s).", error=PreflightError)
    reporters.line("CHECK_OK\tno findings")


def _cmd_audit(rest: list[str]) -> None:
    """Run all-in-one readiness audit (0-100 score) with optional HTML and SARIF export."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard audit",
        description="Compute a 0-100 dataset readiness score (deep health + secret/PII scan + stats).",
    )
    parser.add_argument("path", help="Local dataset directory or file to audit")
    parser.add_argument("--html", help="Write a self-contained HTML readiness report to this path")
    parser.add_argument("--sarif", help="Write a SARIF 2.1.0 report to this path")
    parser.add_argument("--min-score", type=int, default=None, help="Minimum passing score (default: 80 or .aistudio-guard.toml)")
    parser.add_argument(
        "--schema",
        choices=tuple(sorted(validators.SUPPORTED_SCHEMAS)),
        default=None,
        help="Validate SFT/chat/DPO record schema (openai-chat, openai-tools, sharegpt, alpaca, dpo, auto)",
    )
    parser.add_argument(
        "--check-media",
        action="store_true",
        help="Verify local multimodal media references exist, are not LFS pointers, and match file headers",
    )
    parser.add_argument(
        "--check-leakage",
        action="store_true",
        help="Detect exact and normalized train/val/test cross-split data leakage",
    )
    parser.add_argument(
        "--near-leakage",
        action="store_true",
        help="Also detect near-duplicate cross-split leakage using 64-bit SimHash + LSH",
    )
    parser.add_argument(
        "--near-threshold",
        type=int,
        default=3,
        help="Maximum SimHash Hamming distance (0-8) for --near-leakage (default: 3)",
    )
    parser.add_argument(
        "--benchmark",
        help="Local benchmark file or directory to check for training set contamination",
    )
    parser.add_argument(
        "--check-quality",
        action="store_true",
        help="Run streaming quality degradation probes (extreme length, empty/refusal drift, DPO bias, prompt collapse)",
    )
    parser.add_argument(
        "--baseline-report",
        help="Compare against a baseline `audit --json` report as an incremental regression gate",
    )
    parser.add_argument(
        "--max-score-drop",
        type=int,
        default=0,
        help="Maximum allowed readiness score drop when --baseline-report is supplied (default: 0)",
    )
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, None, excludes=excludes)
    min_score = (
        args.min_score
        if args.min_score is not None
        else (proj.min_audit_score if proj.min_audit_score is not None else 80)
    )
    audit_kwargs: dict[str, Any] = {
        "min_score": min_score,
        "max_score_drop": args.max_score_drop,
    }
    if args.schema is not None:
        audit_kwargs["schema"] = args.schema
    if args.check_media:
        audit_kwargs["check_media"] = True
    if args.check_leakage:
        audit_kwargs["check_leakage"] = True
    if args.near_leakage:
        audit_kwargs["near_leakage"] = True
        audit_kwargs["near_threshold"] = args.near_threshold
    if args.benchmark:
        audit_kwargs["benchmark"] = Path(args.benchmark)
    if args.check_quality:
        audit_kwargs["check_quality"] = True
    if args.baseline_report:
        audit_kwargs["baseline_report"] = Path(args.baseline_report)
    audit = pipeline.compute_readiness_audit(files, **audit_kwargs)
    reg_result: dict[str, Any] | None = audit.get("regression")
    reporters.set_data({k: v for k, v in audit.items() if k != "_finding_objects"})
    counts = audit["counts"]
    reporters.line(
        f"AUDIT_SCORE\tscore={audit['score']}/100\tgrade={audit['grade']}\t"
        f"ready={audit['ready']}\terrors={counts['healthErrors'] + counts['secretErrors']}\t"
        f"warnings={counts['healthWarnings'] + counts['piiWarnings']}"
    )
    if reg_result is not None:
        reporters.line(
            f"AUDIT_REGRESSION\tpassed={reg_result['passed']}\t"
            f"score_delta={reg_result['deltas']['scoreDelta']}\t"
            f"new_errors={reg_result['newErrorCount']}\tnew_secrets={reg_result['newSecretCount']}"
        )
    if args.html:
        html_path = Path(args.html).resolve()
        html_path.parent.mkdir(parents=True, exist_ok=True)
        paths.atomic_write_bytes(html_path, pipeline.render_audit_html(audit).encode("utf-8"))
        reporters.line(f"AUDIT_HTML\t{html_path}")
    if args.sarif:
        doc = sarif.build_sarif_report(audit["_finding_objects"], tool_version=__version__)
        out_s = sarif.write_sarif_report(Path(args.sarif), doc)
        reporters.line(f"SARIF_WRITTEN\t{out_s}\tresults={len(audit['_finding_objects'])}")

    if not audit["ready"]:
        reasons: list[str] = audit.get("blockingReasons") or []
        detail = f": {'; '.join(reasons)}" if reasons else ""
        die(
            f"Dataset readiness audit failed: score={audit['score']}/100 "
            f"(grade={audit['grade']}, min={min_score}){detail}",
            error=PreflightError,
        )
    reporters.line("AUDIT_OK\tdataset is ready for release")


def _cmd_pipeline(rest: list[str]) -> None:
    """Run a declarative multi-step local dataset preparation pipeline."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard pipeline",
        description="Execute fail-fast local dataset preparation stages in one command.",
    )
    parser.add_argument("path", help="Local dataset directory")
    parser.add_argument(
        "--steps",
        default="fix,scan,check,stats,audit,card,lock",
        help="Comma-separated steps (fix,scan,check,stats,audit,card,lock)",
    )
    parser.add_argument("--apply", action="store_true", help="Apply fixes/redactions and write lock/card files")
    parser.add_argument("--repo-id")
    parser.add_argument("--branch")
    parser.add_argument("--html", help="Optional HTML report output path for the audit step")
    parser.add_argument("--sarif", help="Optional SARIF output path for the audit step")
    parser.add_argument(
        "--schema",
        choices=tuple(sorted(validators.SUPPORTED_SCHEMAS)),
        default=None,
        help="Validate SFT/chat record schema during check/audit steps",
    )
    parser.add_argument(
        "--check-media",
        action="store_true",
        help="Verify local multimodal media references during check/audit steps",
    )
    parser.add_argument(
        "--check-leakage",
        action="store_true",
        help="Detect exact and normalized train/val/test cross-split data leakage during check/audit steps",
    )
    parser.add_argument(
        "--near-leakage",
        action="store_true",
        help="Also detect near-duplicate cross-split leakage using 64-bit SimHash + LSH during check/audit steps",
    )
    parser.add_argument(
        "--near-threshold",
        type=int,
        default=3,
        help="Maximum SimHash Hamming distance (0-8) for --near-leakage (default: 3)",
    )
    parser.add_argument(
        "--benchmark",
        help="Local benchmark file or directory to check for training set contamination during check/audit steps",
    )
    parser.add_argument(
        "--check-quality",
        action="store_true",
        help="Run streaming quality degradation probes during check/audit steps",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Minimum passing score for the audit step (default: 80 or .aistudio-guard.toml)",
    )
    parser.add_argument(
        "--baseline-report",
        help="Compare the audit step against a baseline `audit --json` report as a regression gate",
    )
    parser.add_argument(
        "--max-score-drop",
        type=int,
        default=0,
        help="Maximum allowed readiness score drop when --baseline-report is supplied (default: 0)",
    )
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, None, excludes=excludes)
    steps = [s.strip() for s in args.steps.split(",") if s.strip()]
    min_score = (
        args.min_score
        if args.min_score is not None
        else (proj.min_audit_score if proj.min_audit_score is not None else 80)
    )
    pipeline_kwargs: dict[str, Any] = {
        "min_score": min_score,
        "max_score_drop": args.max_score_drop,
    }
    if args.baseline_report:
        pipeline_kwargs["baseline_report"] = Path(args.baseline_report)
    if args.schema is not None:
        pipeline_kwargs["schema"] = args.schema
    if args.check_media:
        pipeline_kwargs["check_media"] = True
    if args.check_leakage:
        pipeline_kwargs["check_leakage"] = True
    if args.near_leakage:
        pipeline_kwargs["near_leakage"] = True
        pipeline_kwargs["near_threshold"] = args.near_threshold
    if args.benchmark:
        pipeline_kwargs["benchmark"] = Path(args.benchmark)
    if args.check_quality:
        pipeline_kwargs["check_quality"] = True
    res = pipeline.run_local_pipeline(
        Path(args.path),
        files,
        steps=steps,
        apply=args.apply,
        repo_id=args.repo_id or proj.repo_id,
        branch=args.branch or proj.branch or config.default_branch(),
        html_output=Path(args.html) if args.html else None,
        sarif_output=Path(args.sarif) if args.sarif else None,
        excludes=excludes,
        **pipeline_kwargs,
    )
    reporters.set_data(res)
    if args.format == "table" and not reporters.json_mode():
        rows = [(s["step"], s["status"].upper(), f"{s['elapsedMs']} ms", s["detail"]) for s in res["steps"]]
        print(formatting.render_table(("STEP", "STATUS", "TIME", "DETAIL"), rows))
    else:
        for s in res["steps"]:
            reporters.line(f"PIPELINE_STEP\t{s['step']}\t{s['status']}\t{s['elapsedMs']}ms\t{s['detail']}")
    reporters.line(f"PIPELINE_OK\tsteps={len(res['steps'])}\telapsed_ms={res['totalElapsedMs']}")


def _cmd_scan(rest: list[str]) -> None:
    """Scan dataset files for leaked API keys, tokens, and PII, with optional redaction."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard scan",
        description="Detect leaked secrets and PII (keys, emails, phones, CN ID cards) before upload.",
    )
    parser.add_argument("path", help="Local dataset directory or file to scan")
    parser.add_argument("--redact", action="store_true", help="Preview or apply redaction of detected secrets/PII")
    parser.add_argument("--apply", action="store_true", help="Write redacted files in-place (requires --redact)")
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 report to this path")
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)
    if args.apply and not args.redact:
        die("--apply on scan requires --redact.", error=UsageError)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, None, excludes=excludes)
    result = security.scan_dataset_files(files, redact=args.redact, apply=args.apply)
    findings: list[models.HealthFinding] = result["findings"]
    reporters.set_data(
        {
            "totalFindings": result["totalFindings"],
            "countsByRule": result["countsByRule"],
            "findings": [f.as_dict() for f in findings],
            "redactedFiles": result["redactedFiles"],
            "applied": result["applied"],
        }
    )

    if args.sarif:
        doc = sarif.build_sarif_report(findings, tool_version=__version__)
        out_p = sarif.write_sarif_report(Path(args.sarif), doc)
        reporters.line(f"SARIF_WRITTEN\t{out_p}\tresults={len(findings)}")

    if args.format == "table" and not reporters.json_mode() and findings:
        rows = [(f.severity.upper(), f.code, f.path, f.message) for f in findings]
        print(formatting.render_table(("SEVERITY", "RULE", "PATH", "DETAIL"), rows))
    else:
        for f in findings:
            reporters.line(f"SCAN_FINDING\t{f.severity}\t{f.code}\t{f.path}\t{f.message}")

    for item in result["redactedFiles"]:
        tag = "SCAN_REDACTED" if item["applied"] else "SCAN_WOULD_REDACT"
        reporters.line(f"{tag}\t{item['path']}\tcount={item['redactions']}")

    if findings and not (args.redact and args.apply):
        die(f"Secret/PII scan found {len(findings)} potential exposure(s).", error=PreflightError)
    reporters.line("SCAN_OK\tclean")


def _cmd_stats(rest: list[str]) -> None:
    """Deep ML dataset profile: records, duplicates, token estimates, and CSV null rates."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard stats",
        description="Compute zero-dependency ML dataset statistics (JSONL, CSV/TSV, extensions).",
    )
    parser.add_argument("path", help="Local dataset directory or file to profile")
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--format", choices=("tab", "table", "markdown"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, None, excludes=excludes)
    workers = max(1, proj.workers or config.DEFAULT_WORKERS)
    prof = profiler.profile_dataset(files, workers=workers)
    reporters.set_data(prof)

    reporters.line(
        f"STATS_SUMMARY\tfiles={prof['fileCount']}\tbytes={prof['totalBytes']}\t"
        f"jsonl_records={prof['jsonlRecords']}\tjsonl_dupes={prof['jsonlDuplicates']}\t"
        f"est_tokens={prof['estimatedTokens']}\ttabular_rows={prof['tabularRows']}"
    )
    if reporters.json_mode():
        for ext in prof["extensions"]:
            reporters.line(
                f"STATS_EXT\t{ext['extension']}\tfiles={ext['files']}\tbytes={ext['bytes']}"
            )
        return
    if args.format == "markdown":
        print(profiler.render_stats_markdown(prof), end="")
    elif args.format == "table":
        rows = [
            (
                ext["extension"],
                str(ext["files"]),
                formatting.human_bytes(ext["bytes"]),
                f"{ext['share'] * 100:.1f}%",
            )
            for ext in prof["extensions"]
        ]
        print(formatting.render_table(("EXTENSION", "FILES", "SIZE", "SHARE"), rows))
    else:
        for ext in prof["extensions"]:
            reporters.line(
                f"STATS_EXT\t{ext['extension']}\tfiles={ext['files']}\tbytes={ext['bytes']}"
            )


def _cmd_diff(rest: list[str]) -> None:
    """Compare two dataset directories or dataset.lock.json snapshots."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard diff",
        description="Compare two dataset directories or dataset.lock.json files.",
    )
    parser.add_argument("source_a", help="Baseline directory or dataset.lock.json")
    parser.add_argument("source_b", help="Target directory or dataset.lock.json")
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument(
        "--cache-file",
        help="Optional SQLite (.sqlite3/.db) verifiable digest cache to accelerate repeated diffs",
    )
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config()
    excludes = list(proj.ignore) + list(args.exclude or [])
    workers = max(1, proj.workers or config.DEFAULT_WORKERS)
    diff_kwargs: dict[str, Any] = {}
    if args.cache_file:
        diff_kwargs["cache_file"] = Path(args.cache_file)
    result = lifecycle.diff_snapshots(
        Path(args.source_a), Path(args.source_b), excludes=excludes, workers=workers, **diff_kwargs
    )
    reporters.set_data(result)
    s = result["summary"]
    reporters.line(
        f"DIFF_SUMMARY\tadded={s['added']}\tremoved={s['removed']}\t"
        f"modified={s['modified']}\tunchanged={s['unchanged']}\tbytes_delta={result['bytesDelta']}"
    )
    changed = [item for item in result["items"] if item["action"] != "unchanged"]
    if args.format == "table" and not reporters.json_mode() and changed:
        rows = [
            (
                item["action"].upper(),
                item["path"],
                formatting.human_bytes(item["sizeBefore"]),
                formatting.human_bytes(item["sizeAfter"]),
                f"{item['bytesDelta']:+d} B",
            )
            for item in changed
        ]
        print(formatting.render_table(("ACTION", "PATH", "BEFORE", "AFTER", "DELTA"), rows))
    else:
        for item in changed:
            reporters.line(
                f"DIFF_{item['action'].upper()}\t{item['path']}\tdelta={item['bytesDelta']:+d}"
            )
