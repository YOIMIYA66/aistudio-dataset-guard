"""Command-line interface: legacy flag mode plus guarded subcommands."""

from __future__ import annotations

import argparse
import difflib
import importlib.metadata
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import (
    __version__,
    cleanup,
    client,
    config,
    engine,
    formatting,
    ignore,
    inspector,
    lfs,
    lifecycle,
    models,
    paths,
    pipeline,
    profiler,
    receipt,
    reporters,
    sanitizer,
    sarif,
    security,
    snapshot,
    transform,
    validators,
)
from .exceptions import (
    GuardError,
    PreflightError,
    RemoteError,
    UsageError,
    VerificationError,
    die,
)

local_sources = snapshot

SUBCOMMANDS = (
    "init",
    "audit",
    "pipeline",
    "check",
    "scan",
    "stats",
    "fix",
    "filter",
    "split",
    "convert",
    "sample",
    "upload",
    "verify",
    "sync",
    "pull",
    "diff",
    "ls",
    "clean",
    "lock",
    "init-card",
    "doctor",
    "completion",
)

TOP_LEVEL_HELP = """\
usage: aistudio-guard [--json] [--version] <command> [options]
       aistudio-guard --repo-id OWNER/REPO [--local-dir DIR | --local-file FILE] [legacy options]

Safety-first dataset upload guard for Baidu AI Studio dataset repositories.

commands:
  init        Scaffold .aistudio-guard.toml and .guardignore in a dataset directory
  audit       All-in-one 0-100 readiness score + self-contained --html & --sarif report
  pipeline    Run a declarative fail-fast preparation pipeline (--steps fix,scan,check,lock)
  check       Read-only preflight (LFS pointers, --deep health check, --sarif, remote conflicts)
  scan        Scan and optionally --redact leaked API keys, tokens, emails, phones and IDs
  stats       Deep ML dataset profile (records, duplicates, token estimate, CSV null rates)
  fix         Auto-fix UTF-8 BOM, CRLF endings, blank lines and JSONL duplicates (--apply)
  filter      Stream-filter JSONL corpus by length, required keys and normalized near-dedupe
  split       Stream-split large JSONL/CSV/TSV files into upload-friendly shards
  convert     Convert between JSONL, CSV, TSV, OpenAI chat JSONL and ShareGPT JSONL
  sample      Deterministically sample or train/val split JSONL, CSV or TSV files
  upload      Preflight, snapshot, upload (--skip-unchanged / --workers / --receipt) and verify
  verify      Post-hoc concurrent audit of remote file sizes, is_lfs flags and .gitattributes
  sync        Terraform-style diff plan (ADD / UPDATE / SKIP / REMOTE_ONLY) with --apply
  pull        Incrementally pull remote dataset with LFS-pointer blocking and SHA check
  diff        Compare two dataset directories or dataset.lock.json snapshots
  ls          List remote dataset files and Git blob SHAs without downloading
  clean       Manifest-authorized remote cleanup (--prefix or --backslash; requires --apply)
  lock        Generate or verify a cryptographic dataset.lock.json for reproducible releases
  init-card   Generate a Dataset Card README.md with real file inventory and schema sample
  doctor      Environment, token, endpoint and optional --repo-id health check
  completion  Output shell completion script (bash, zsh, powershell)

global options:
  --json      Emit exactly one machine-readable JSON report on stdout (diagnostics go to stderr)
  -V, --version
              Show package version and exit
  -h, --help  Show this help message and exit

Project defaults can be stored in .aistudio-guard.toml or [tool.aistudio-guard] in pyproject.toml.
Run `aistudio-guard <command> --help` for subcommand options.
Legacy single-script flags (`--repo-id ... --local-dir ...`) remain fully supported.
"""


def _build_legacy_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Upload real files to AI Studio dataset Git repositories."
    )
    parser.add_argument(
        "--repo-id", required=True, help="AI Studio dataset repo_id, for example Owner/repo_name"
    )
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--local-dir", help="Local directory to upload recursively")
    group.add_argument("--local-file", help="Single local file to upload")
    parser.add_argument("--path-in-repo", help="Target repo file path for --local-file")
    parser.add_argument(
        "--overwrite-existing",
        action="store_true",
        help="Explicitly allow replacing upload targets that already exist",
    )
    parser.add_argument(
        "--skip-unchanged",
        action="store_true",
        help="Skip uploading targets whose remote Git blob SHA already matches the local file",
    )
    parser.add_argument(
        "--expected-remote-sha",
        help="For --local-file overwrite, require the target to have this exact SHA",
    )
    parser.add_argument(
        "--branch",
        default=config.default_branch(),
        help="Target Git branch (default: master or $AISTUDIO_DEFAULT_BRANCH)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Concurrent workers for read-only preflight and verification (default: 1 in legacy mode)",
    )
    parser.add_argument(
        "--upload-workers",
        type=int,
        default=1,
        help="Controlled concurrent upload workers (default: 1; use >1 carefully with rate limits)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern to exclude when uploading a directory (repeatable)",
    )
    parser.add_argument(
        "--receipt",
        help="Write a cryptographic JSON upload receipt to this file path after upload",
    )
    parser.add_argument(
        "--state-file",
        help="Persist per-file upload progress/failures to this JSON state file",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume an interrupted upload by skipping files recorded as completed in --state-file",
    )
    parser.add_argument(
        "--delete-prefix",
        help="Delete files under this repository prefix using an authorization manifest",
    )
    parser.add_argument(
        "--confirm-delete",
        action="store_true",
        help="Confirm deletion from --delete-prefix-manifest",
    )
    parser.add_argument(
        "--delete-prefix-manifest",
        help="Manifest written during prefix preview and consumed during confirmation",
    )
    parser.add_argument(
        "--delete-prefix-manifest-sha256",
        help="SHA-256 digest explicitly approved from prefix preview output",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate targets and confirmations without writing to the remote repository",
    )
    parser.add_argument(
        "--remove-lfs-rules",
        action="store_true",
        help="Detect LFS rules for uploaded training-data extensions; changing .gitattributes requires explicit confirmation",
    )
    parser.add_argument(
        "--confirm-lfs-rule-change",
        action="store_true",
        help="Authorize the displayed .gitattributes LFS-rule removal",
    )
    parser.add_argument(
        "--expected-gitattributes-sha",
        help="Bind --confirm-lfs-rule-change to the approved .gitattributes SHA",
    )
    parser.add_argument(
        "--lfs-rule-manifest",
        help="Unique manifest written during LFS-rule preview and consumed during confirmation",
    )
    parser.add_argument(
        "--lfs-rule-manifest-sha256",
        help="SHA-256 digest explicitly approved from LFS-rule preview output",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify remote sizes, is_lfs and pointer content after upload",
    )
    parser.add_argument(
        "--delete-backslash-paths",
        action="store_true",
        help="Preview exact mistaken repo paths containing backslashes",
    )
    parser.add_argument(
        "--confirm-delete-backslash-paths",
        action="store_true",
        help="Delete only path/SHA pairs in --backslash-manifest; requires --delete-backslash-paths",
    )
    parser.add_argument(
        "--backslash-manifest",
        help="Manifest written during preview and consumed unchanged during confirmation",
    )
    parser.add_argument(
        "--backslash-manifest-sha256",
        help="SHA-256 digest explicitly approved from the preview output",
    )
    parser.add_argument(
        "--extensions",
        default=None,
        help="Explicit comma-separated LFS extensions; default derives only from files in this upload",
    )
    parser.add_argument(
        "--cache-file",
        help="Optional SQLite (.sqlite3/.db) verifiable digest cache to accelerate repeated uploads",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit a single machine-readable JSON document on stdout",
    )
    return parser


def _write_remote_file(
    repo_id: str,
    repo_path: str,
    data: bytes,
    token: str,
    message: str,
    *,
    authorized_remote_sha: str | None,
    branch: str,
) -> None:
    if branch == config.DEFAULT_BRANCH:
        client.write_file(
            repo_id,
            repo_path,
            data,
            token,
            message,
            authorized_remote_sha=authorized_remote_sha,
        )
    else:
        client.write_file(
            repo_id,
            repo_path,
            data,
            token,
            message,
            authorized_remote_sha=authorized_remote_sha,
            branch=branch,
        )


def _run_legacy(args: argparse.Namespace) -> None:
    branch = getattr(args, "branch", config.DEFAULT_BRANCH) or config.DEFAULT_BRANCH
    workers = max(1, getattr(args, "workers", 1) or 1)
    upload_workers = max(1, getattr(args, "upload_workers", 1) or 1)
    skip_unchanged = bool(getattr(args, "skip_unchanged", False))
    excludes = list(getattr(args, "exclude", []) or [])
    receipt_path = getattr(args, "receipt", None)
    state_file_arg = getattr(args, "state_file", None)
    cache_file_arg = getattr(args, "cache_file", None)
    resume = bool(getattr(args, "resume", False))
    resolved_state_path = Path(state_file_arg or receipt.DEFAULT_STATE_FILENAME) if (resume or state_file_arg) else None
    resolved_cache_path = (
        receipt.validate_digest_cache_path(Path(cache_file_arg)) if cache_file_arg else None
    )

    paths.normalize_repo_id(args.repo_id)
    if args.path_in_repo is not None:
        paths.normalize_repo_path(args.path_in_repo)
    if args.delete_prefix is not None:
        paths.normalize_repo_prefix(args.delete_prefix)

    if args.expected_remote_sha and not args.overwrite_existing:
        die("--expected-remote-sha requires --overwrite-existing.", error=UsageError)
    if args.expected_remote_sha and not args.local_file:
        die("--expected-remote-sha is supported only with --local-file.", error=UsageError)
    if args.confirm_lfs_rule_change and not args.remove_lfs_rules:
        die("--confirm-lfs-rule-change requires --remove-lfs-rules.", error=UsageError)
    if args.expected_gitattributes_sha and not args.confirm_lfs_rule_change:
        die("--expected-gitattributes-sha requires --confirm-lfs-rule-change.", error=UsageError)
    if args.confirm_lfs_rule_change and not args.expected_gitattributes_sha:
        die("--confirm-lfs-rule-change requires --expected-gitattributes-sha.", error=UsageError)
    if args.remove_lfs_rules and not args.lfs_rule_manifest:
        die("--remove-lfs-rules requires --lfs-rule-manifest.", error=UsageError)
    if args.confirm_lfs_rule_change and not args.lfs_rule_manifest_sha256:
        die("--confirm-lfs-rule-change requires --lfs-rule-manifest-sha256.", error=UsageError)
    if args.lfs_rule_manifest_sha256 and not args.confirm_lfs_rule_change:
        die(
            "--lfs-rule-manifest-sha256 is valid only with --confirm-lfs-rule-change.",
            error=UsageError,
        )
    if (args.lfs_rule_manifest or args.lfs_rule_manifest_sha256) and not args.remove_lfs_rules:
        die("LFS-rule manifest options require --remove-lfs-rules.", error=UsageError)

    if args.confirm_delete and not args.delete_prefix:
        die("--confirm-delete requires --delete-prefix.", error=UsageError)
    if args.delete_prefix:
        if not args.delete_prefix_manifest:
            die("--delete-prefix requires --delete-prefix-manifest.", error=UsageError)
        if args.confirm_delete and not args.delete_prefix_manifest_sha256:
            die("--confirm-delete requires --delete-prefix-manifest-sha256.", error=UsageError)
        if args.delete_prefix_manifest_sha256 and not args.confirm_delete:
            die(
                "--delete-prefix-manifest-sha256 is valid only with --confirm-delete.",
                error=UsageError,
            )
        if (
            args.local_dir
            or args.local_file
            or args.path_in_repo
            or args.remove_lfs_rules
            or args.confirm_lfs_rule_change
            or args.expected_gitattributes_sha
            or args.lfs_rule_manifest
            or args.lfs_rule_manifest_sha256
            or args.verify
            or args.overwrite_existing
            or args.expected_remote_sha
        ):
            die(
                "Prefix deletion is a separate mode; do not combine it with upload options.",
                error=UsageError,
            )
    elif args.delete_prefix_manifest or args.delete_prefix_manifest_sha256:
        die("Prefix manifest options require --delete-prefix.", error=UsageError)

    if args.confirm_delete_backslash_paths and not args.delete_backslash_paths:
        die("--confirm-delete-backslash-paths requires --delete-backslash-paths.", error=UsageError)
    if args.delete_backslash_paths and not args.backslash_manifest:
        die("--delete-backslash-paths requires --backslash-manifest.", error=UsageError)
    if args.confirm_delete_backslash_paths and not args.backslash_manifest_sha256:
        die(
            "--confirm-delete-backslash-paths requires --backslash-manifest-sha256.",
            error=UsageError,
        )
    if args.backslash_manifest_sha256 and not args.confirm_delete_backslash_paths:
        die(
            "--backslash-manifest-sha256 is valid only with --confirm-delete-backslash-paths.",
            error=UsageError,
        )
    if (
        args.delete_backslash_paths
        and not args.confirm_delete_backslash_paths
        and not args.local_dir
    ):
        die("Backslash-path preview requires --local-dir.", error=UsageError)
    if args.confirm_delete_backslash_paths and (
        args.local_dir or args.local_file or args.path_in_repo
    ):
        die(
            "Backslash-path confirmation consumes only --backslash-manifest; do not provide local upload inputs.",
            error=UsageError,
        )
    if args.delete_backslash_paths and args.delete_prefix:
        die("Backslash-path cleanup cannot be combined with --delete-prefix.", error=UsageError)
    if args.delete_backslash_paths and (
        args.remove_lfs_rules
        or args.confirm_lfs_rule_change
        or args.expected_gitattributes_sha
        or args.lfs_rule_manifest
        or args.lfs_rule_manifest_sha256
        or args.verify
        or args.overwrite_existing
        or args.expected_remote_sha
    ):
        die(
            "Backslash-path cleanup is a separate mode; do not combine it with upload options.",
            error=UsageError,
        )

    # Validate all local source identity before credential access or any request.
    root: Path | None = None
    files: list[tuple[Path, str]] | None = None
    local_inputs_required = not args.delete_prefix and not (
        args.delete_backslash_paths and args.confirm_delete_backslash_paths
    )
    if local_inputs_required:
        if args.local_dir:
            root = local_sources.validate_local_upload_root(Path(args.local_dir))
            files = local_sources.iter_files(root)
            all_patterns = excludes + ignore.load_guardignore(root)
            if all_patterns:
                files, ignored_paths = ignore.filter_files(files, all_patterns)
                for ignored_path in ignored_paths:
                    reporters.line(f"IGNORED\t{ignored_path}")
        elif args.local_file:
            local = local_sources.validate_local_upload_file(Path(args.local_file))
            target = paths.normalize_repo_path(args.path_in_repo or local.name)
            if not target:
                die("Upload target path cannot be empty.", error=UsageError)
            files = [(local, target)]
        else:
            die("Provide --local-dir, --local-file, or --delete-prefix.", error=UsageError)

    token = config.token_from_env()

    if args.delete_prefix:
        manifest_path = Path(args.delete_prefix_manifest)
        if args.confirm_delete:
            cleanup.confirm_delete_prefix_manifest(
                args.repo_id,
                token,
                args.delete_prefix,
                manifest_path,
                args.delete_prefix_manifest_sha256,
                args.dry_run,
            )
        else:
            cleanup.preview_delete_prefix(args.repo_id, token, args.delete_prefix, manifest_path)
        return

    if args.delete_backslash_paths and args.confirm_delete_backslash_paths:
        cleanup.confirm_backslash_manifest(
            args.repo_id,
            token,
            Path(args.backslash_manifest),
            args.backslash_manifest_sha256,
            args.dry_run,
        )
        return

    if files is None:
        die("Internal error: local upload inputs were not prepared.")

    if args.delete_backslash_paths:
        if root is None:
            die("Backslash-path preview requires a validated local directory.", error=UsageError)
        cleanup.preview_backslash_paths(
            args.repo_id, token, root, files, Path(args.backslash_manifest)
        )
        return

    _remove_rules = None
    if args.remove_lfs_rules:

        def _remove_rules(exts: set[str]) -> list[str]:
            if branch == config.DEFAULT_BRANCH:
                return lfs.remove_lfs_rules(
                    args.repo_id,
                    token,
                    exts,
                    manifest_path=Path(args.lfs_rule_manifest),
                    manifest_sha256=args.lfs_rule_manifest_sha256,
                    confirm=args.confirm_lfs_rule_change,
                    expected_gitattributes_sha=args.expected_gitattributes_sha,
                    dry_run=args.dry_run,
                )
            return lfs.remove_lfs_rules(
                args.repo_id,
                token,
                exts,
                manifest_path=Path(args.lfs_rule_manifest),
                manifest_sha256=args.lfs_rule_manifest_sha256,
                confirm=args.confirm_lfs_rule_change,
                expected_gitattributes_sha=args.expected_gitattributes_sha,
                dry_run=args.dry_run,
                branch=branch,
            )

    result = engine.execute_upload_batch(
        files=files,
        repo_id=args.repo_id,
        token=token,
        branch=branch,
        workers=workers,
        upload_workers=upload_workers,
        overwrite_existing=args.overwrite_existing,
        expected_remote_sha=args.expected_remote_sha,
        skip_unchanged=skip_unchanged,
        state_file=resolved_state_path,
        cache_file=resolved_cache_path,
        resume=resume,
        verify_after=args.verify,
        receipt_path=Path(receipt_path) if receipt_path else None,
        dry_run=args.dry_run,
        remove_lfs_rules=_remove_rules,
        extensions=args.extensions,
        dataset_root=root,
        write_fn=_write_remote_file,
        legacy_preflight=True,
        cli_output=True,
    )
    if result.telemetry is not None:
        reporters.set_data({"telemetry": result.telemetry})
    if result.receipt_info is not None:
        resolved_receipt, receipt_digest = result.receipt_info
        reporters.line(f"RECEIPT\t{resolved_receipt}")
        reporters.line(f"RECEIPT_SHA256\t{receipt_digest}")


def _emit_report(code: int, category: str | None = None, message: str | None = None) -> None:
    """Print the machine-readable report when ``--json`` is active."""

    if not reporters.json_mode():
        return
    safe_errors = [reporters.redact(message)] if message else []
    report = models.Report(
        tool="aistudio-dataset-guard",
        version=__version__,
        status="ok" if code == 0 else "error",
        code=code,
        category=category,
        errors=safe_errors,
        artifacts=reporters.artifacts(),
        digests=reporters.digests(),
        events=reporters.events(),
        data=reporters.data(),
    )
    print(json.dumps(report.as_dict(), ensure_ascii=False, sort_keys=True))


def _collect_files(
    path: str,
    path_in_repo: str | None,
    *,
    excludes: list[str] | None = None,
) -> list[tuple[Path, str]]:
    """Bind local sources, apply .guardignore/exclude filters, and pair with repo paths."""

    candidate = Path(path)
    if candidate.exists() and not candidate.is_symlink() and candidate.is_dir():
        root = snapshot.validate_local_upload_root(candidate)
        files = snapshot.iter_files(root)
        patterns = list(excludes or []) + ignore.load_guardignore(root)
        if patterns:
            files, ignored_paths = ignore.filter_files(files, patterns)
            for ignored_path in ignored_paths:
                reporters.line(f"IGNORED\t{ignored_path}")
        return files
    local = snapshot.validate_local_upload_file(candidate)
    target = paths.normalize_repo_path(path_in_repo or local.name)
    if not target:
        die("Upload target path cannot be empty.", error=UsageError)
    return [(local, target)]


def _resolve_repo_id(cli_repo_id: str | None, proj: ignore.ProjectConfig) -> str:
    resolved = cli_repo_id or proj.repo_id
    if not resolved:
        die(
            "--repo-id is required (pass --repo-id or configure repo_id in .aistudio-guard.toml).",
            error=UsageError,
        )
    return resolved


def _cmd_upload(rest: list[str]) -> None:
    """Guarded upload of one local directory or file."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard upload",
        description="Preflight, snapshot, upload and verify real dataset files.",
    )
    parser.add_argument("path", help="Local directory or file to upload")
    parser.add_argument(
        "--repo-id",
        help="AI Studio dataset repo_id (falls back to .aistudio-guard.toml repo_id)",
    )
    parser.add_argument("--path-in-repo", help="Target repo file path for a single file")
    parser.add_argument("--overwrite-existing", action="store_true")
    parser.add_argument(
        "--skip-unchanged",
        action="store_true",
        default=None,
        help="Skip files whose remote Git blob SHA already matches local bytes",
    )
    parser.add_argument("--expected-remote-sha")
    parser.add_argument("--branch")
    parser.add_argument("--workers", type=int)
    parser.add_argument(
        "--upload-workers",
        type=int,
        help="Controlled concurrent upload workers (default: 1 or .aistudio-guard.toml)",
    )
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--receipt", help="Write a cryptographic JSON receipt after upload")
    parser.add_argument("--state-file", help="Persist per-file upload progress/failures to this JSON or SQLite state file")
    parser.add_argument(
        "--cache-file",
        help="Optional SQLite (.sqlite3/.db) verifiable digest cache to accelerate repeated uploads",
    )
    parser.add_argument("--resume", action="store_true", help="Resume an interrupted upload using --state-file")
    parser.add_argument("--verify", action="store_true", default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--remove-lfs-rules", action="store_true")
    parser.add_argument("--confirm-lfs-rule-change", action="store_true")
    parser.add_argument("--expected-gitattributes-sha")
    parser.add_argument("--lfs-rule-manifest")
    parser.add_argument("--lfs-rule-manifest-sha256")
    parser.add_argument("--extensions")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    repo_id = _resolve_repo_id(args.repo_id, proj)
    branch = args.branch or proj.branch or config.default_branch()
    workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
    upload_workers = max(1, args.upload_workers or proj.upload_workers or 1)
    skip_unchanged = args.skip_unchanged if args.skip_unchanged is not None else bool(proj.skip_unchanged)
    verify_flag = args.verify if args.verify is not None else bool(proj.verify)
    extensions = args.extensions or proj.extensions
    excludes = list(proj.ignore) + list(args.exclude or [])

    candidate = Path(args.path)
    legacy = ["--repo-id", repo_id]
    if candidate.exists() and not candidate.is_symlink() and candidate.is_dir():
        legacy += ["--local-dir", args.path]
    else:
        legacy += ["--local-file", args.path]
    for flag, value in (
        ("--path-in-repo", args.path_in_repo),
        ("--expected-remote-sha", args.expected_remote_sha),
        ("--expected-gitattributes-sha", args.expected_gitattributes_sha),
        ("--lfs-rule-manifest", args.lfs_rule_manifest),
        ("--lfs-rule-manifest-sha256", args.lfs_rule_manifest_sha256),
        ("--extensions", extensions),
        ("--branch", branch),
        ("--workers", str(workers)),
        ("--upload-workers", str(upload_workers) if upload_workers > 1 else None),
        ("--receipt", args.receipt),
        ("--state-file", args.state_file),
        ("--cache-file", args.cache_file),
    ):
        if value:
            legacy += [flag, value]
    for pattern in excludes:
        legacy += ["--exclude", pattern]
    for flag, enabled in (
        ("--overwrite-existing", args.overwrite_existing),
        ("--skip-unchanged", skip_unchanged),
        ("--verify", verify_flag),
        ("--dry-run", args.dry_run),
        ("--remove-lfs-rules", args.remove_lfs_rules),
        ("--confirm-lfs-rule-change", args.confirm_lfs_rule_change),
        ("--resume", args.resume),
    ):
        if enabled:
            legacy.append(flag)
    _run_legacy(_build_legacy_parser().parse_args(legacy))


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


def _cmd_verify(rest: list[str]) -> None:
    """Post-hoc audit of remote files against local sources."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard verify",
        description="Verify remote sizes, is_lfs flags and pointer content without uploading.",
    )
    parser.add_argument("path", help="Local directory or file that was uploaded")
    parser.add_argument("--repo-id")
    parser.add_argument("--path-in-repo")
    parser.add_argument("--extensions")
    parser.add_argument("--branch")
    parser.add_argument("--workers", type=int)
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    repo_id = _resolve_repo_id(args.repo_id, proj)
    paths.normalize_repo_id(repo_id)
    if args.path_in_repo is not None:
        paths.normalize_repo_path(args.path_in_repo)

    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, args.path_in_repo, excludes=excludes)
    token = config.token_from_env()
    branch = args.branch or proj.branch or config.default_branch()
    workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
    extensions = snapshot.upload_extensions(files, args.extensions or proj.extensions)

    failures = inspector.verify_files(repo_id, files, token, branch=branch, workers=workers)
    lfs_ok = (
        lfs.verify_lfs_rules(repo_id, token, extensions)
        if branch == config.DEFAULT_BRANCH
        else lfs.verify_lfs_rules(repo_id, token, extensions, branch=branch)
    )
    if not lfs_ok:
        failures += 1
    if failures:
        die(f"Verification failed for {failures} check(s).", error=VerificationError)


def _cmd_sync(rest: list[str]) -> None:
    """Terraform-style diff plan comparing local directory against remote repo."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard sync",
        description="Compare a local directory against a remote repo and optionally apply uploads.",
    )
    parser.add_argument("path", help="Local dataset directory to synchronize")
    parser.add_argument("--repo-id")
    parser.add_argument("--branch")
    parser.add_argument("--workers", type=int)
    parser.add_argument(
        "--upload-workers",
        type=int,
        help="Controlled concurrent upload workers for --apply (default: 1 or .aistudio-guard.toml)",
    )
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--receipt", help="Write a cryptographic JSON receipt after --apply")
    parser.add_argument(
        "--cache-file",
        help="Optional SQLite (.sqlite3/.db) verifiable digest cache to accelerate repeated sync plans",
    )
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Upload ADD and UPDATE files (never deletes REMOTE_ONLY files)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify uploaded files and .gitattributes after --apply",
    )
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    repo_id = _resolve_repo_id(args.repo_id, proj)
    paths.normalize_repo_id(repo_id)

    excludes = list(proj.ignore) + list(args.exclude or [])
    root = snapshot.validate_local_upload_root(Path(args.path))
    files = snapshot.iter_files(root)
    patterns = excludes + ignore.load_guardignore(root)
    if patterns:
        files, ignored_paths = ignore.filter_files(files, patterns)
        for ignored_path in ignored_paths:
            reporters.line(f"IGNORED\t{ignored_path}")

    for _lp, repo_path in files:
        if repo_path.rsplit("/", 1)[-1] == ".gitattributes":
            die(
                f"Repository configuration is not an ordinary sync target: {repo_path}.",
                error=PreflightError,
            )

    token = config.token_from_env()
    branch = args.branch or proj.branch or config.default_branch()
    workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
    upload_workers = max(1, args.upload_workers or proj.upload_workers or 1)

    cache_path = receipt.validate_digest_cache_path(Path(args.cache_file)) if args.cache_file else None
    if cache_path is not None:
        with receipt.open_digest_cache(cache_path, dataset_root=root) as digest_cache:
            plan = inspector.build_sync_plan(
                repo_id, token, files, branch=branch, workers=workers, digest_cache=digest_cache
            )
    else:
        plan = inspector.build_sync_plan(repo_id, token, files, branch=branch, workers=workers)
    summary = plan.summary()
    sync_data: dict[str, Any] = {
        "repoId": repo_id,
        "branch": branch,
        "applied": bool(args.apply),
        "summary": summary,
        "items": [
            {
                "path": item.path,
                "action": item.action,
                "size": item.size,
                "localSha": item.local_sha,
                "remoteSha": item.remote_sha,
            }
            for item in plan.items
        ],
    }
    reporters.set_data(sync_data)
    reporters.line(
        f"SYNC_PLAN\tadd={summary['add']}\tupdate={summary['update']}\t"
        f"skip={summary['skip']}\tremote_only={summary['remote_only']}"
    )
    if args.format == "table" and not reporters.json_mode():
        rows = [
            (
                item.action.upper(),
                item.path,
                formatting.human_bytes(item.size),
                (item.local_sha or "-")[:12],
                (item.remote_sha or "-")[:12],
            )
            for item in plan.items
        ]
        print(formatting.render_table(("ACTION", "PATH", "SIZE", "LOCAL_SHA", "REMOTE_SHA"), rows))
    else:
        for item in plan.items:
            reporters.line(
                f"SYNC_{item.action.upper()}\t{item.path}\t"
                f"local_sha={item.local_sha or '-'}\tremote_sha={item.remote_sha or '-'}"
            )

    if not args.apply:
        reporters.line("SYNC_DRY_RUN\tRe-run with --apply to upload planned additions and updates.")
        return

    result = engine.execute_sync_apply(
        plan=plan,
        files=files,
        repo_id=repo_id,
        token=token,
        branch=branch,
        workers=workers,
        upload_workers=upload_workers,
        verify_after=args.verify,
        receipt_path=Path(args.receipt) if args.receipt else None,
        extensions=None,
        write_fn=_write_remote_file,
        cli_output=True,
        cache_file=cache_path,
        dataset_root=root,
    )
    if result.telemetry is not None:
        sync_data["telemetry"] = result.telemetry
        reporters.set_data(sync_data)
    if result.receipt_info is not None:
        resolved_receipt, receipt_digest = result.receipt_info
        reporters.line(f"RECEIPT\t{resolved_receipt}")
        reporters.line(f"RECEIPT_SHA256\t{receipt_digest}")


def _cmd_ls(rest: list[str]) -> None:
    """List remote repository files and Git blob SHAs."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard ls",
        description="List remote dataset files and Git blob SHAs without downloading.",
    )
    parser.add_argument("--repo-id")
    parser.add_argument("--prefix", default="", help="Optional repository directory prefix")
    parser.add_argument("--branch")
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config()
    repo_id = _resolve_repo_id(args.repo_id, proj)
    paths.normalize_repo_id(repo_id)
    normalized_prefix = paths.normalize_repo_prefix(args.prefix) if args.prefix else ""
    branch = args.branch or proj.branch or config.default_branch()
    token = config.token_from_env()

    entries = (
        client.list_repo_file_entries(repo_id, token, normalized_prefix)
        if branch == config.DEFAULT_BRANCH
        else client.list_repo_file_entries(repo_id, token, normalized_prefix, branch=branch)
    )
    reporters.line(f"LS_SUMMARY\trepo={repo_id}\tbranch={branch}\tfiles={len(entries)}")
    if args.format == "table" and not reporters.json_mode():
        rows = [(entry["path"], entry["sha"]) for entry in entries]
        print(formatting.render_table(("PATH", "GIT_BLOB_SHA"), rows))
    else:
        for entry in entries:
            reporters.line(f"LS_FILE\t{entry['path']}\tsha={entry['sha']}")


def _cmd_init(rest: list[str]) -> None:
    """Scaffold .aistudio-guard.toml and .guardignore in a dataset directory."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard init",
        description="Create starter .aistudio-guard.toml and .guardignore files.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Target directory (default: current directory)")
    parser.add_argument("--repo-id", required=True, help="AI Studio dataset repo_id (Owner/repo)")
    parser.add_argument("--branch", default=config.default_branch())
    parser.add_argument("--workers", type=int, default=config.DEFAULT_WORKERS)
    parser.add_argument("--force", action="store_true", help="Overwrite existing config files")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    cfg_path, ignore_path = ignore.scaffold_project_files(
        Path(args.path),
        repo_id=args.repo_id,
        branch=args.branch,
        workers=args.workers,
        force=args.force,
    )
    reporters.line(f"INIT_CONFIG\t{cfg_path}")
    reporters.line(f"INIT_IGNORE\t{ignore_path}")


def _cmd_lock(rest: list[str]) -> None:
    """Generate or verify a cryptographic dataset.lock.json (locally or against remote repo)."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard lock",
        description="Create or verify a cryptographic dataset.lock.json file.",
    )
    parser.add_argument("path", nargs="?", help="Local dataset directory (optional when using --verify --remote)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", help="Write a new dataset.lock.json to this path")
    mode.add_argument("--verify", help="Verify local directory (or remote repo with --remote) against this lockfile")
    parser.add_argument(
        "--remote",
        action="store_true",
        help="Verify remote AI Studio repository Git blob SHAs against --verify lockfile without downloading",
    )
    parser.add_argument("--repo-id")
    parser.add_argument("--branch")
    parser.add_argument("--workers", type=int, help="Concurrent hashing workers for lockfile creation")
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--force", action="store_true", help="Allow overwriting --output")
    parser.add_argument(
        "--cache-file",
        help="Optional SQLite (.sqlite3/.db) verifiable digest cache to accelerate repeated lock/verify runs",
    )
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    if args.remote and not args.verify:
        die("--remote is only valid with --verify.", error=UsageError)
    if args.remote and args.cache_file:
        die("--cache-file is not used by remote lockfile verification.", error=UsageError)

    cache_path = receipt.validate_digest_cache_path(Path(args.cache_file)) if args.cache_file else None

    start_dir = Path(args.path) if args.path and Path(args.path).exists() else None
    proj = ignore.load_project_config(start_dir)

    if args.remote:
        lock_payload = receipt.load_receipt(Path(args.verify))
        repo_id = args.repo_id or lock_payload.get("repoId") or proj.repo_id
        if not repo_id:
            die("--repo-id is required when lockfile does not record repoId.", error=UsageError)
        paths.normalize_repo_id(repo_id)
        branch = args.branch or lock_payload.get("branch") or proj.branch or config.default_branch()
        token = config.token_from_env()
        drifts = receipt.verify_remote_against_lock(repo_id, token, lock_payload, branch=branch)
        for drift in drifts:
            reporters.line(f"LOCK_DRIFT\t{drift['kind']}\t{drift['path']}\t{drift['detail']}")
        if drifts:
            die(f"Remote lockfile verification detected {len(drifts)} drift(s).", error=VerificationError)
        reporters.line(f"LOCK_REMOTE_OK\t{len(lock_payload['files'])} remote file(s) match lockfile")
        return

    if not args.path:
        die("Provide a local dataset directory path.", error=UsageError)

    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, None, excludes=excludes)

    if args.output:
        repo_id = args.repo_id or proj.repo_id
        branch = args.branch or proj.branch or config.default_branch()
        workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
        dataset_root = Path(args.path) if Path(args.path).is_dir() else None

        def _build_payload(digest_cache: receipt.LocalDigestCache | None) -> dict[str, Any]:
            return receipt.build_receipt(
                files,
                repo_id=repo_id,
                branch=branch,
                tool_version=__version__,
                workers=workers,
                exclude_path=Path(args.output),
                digest_cache=digest_cache,
            )

        if cache_path is not None:
            with receipt.open_digest_cache(cache_path, dataset_root=dataset_root) as digest_cache:
                payload = _build_payload(digest_cache)
        else:
            payload = _build_payload(None)
        resolved, digest = receipt.write_receipt(Path(args.output), payload, force=args.force)
        reporters.line(f"LOCK_WRITTEN\t{resolved}\tfiles={payload['fileCount']}")
        reporters.line(f"LOCK_SHA256\t{digest}")
        return

    lock_payload = receipt.load_receipt(Path(args.verify))
    workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
    dataset_root = Path(args.path) if Path(args.path).is_dir() else None
    if cache_path is not None:
        with receipt.open_digest_cache(cache_path, dataset_root=dataset_root) as digest_cache:
            drifts = receipt.verify_against_lock(
                files,
                lock_payload,
                lock_file_path=Path(args.verify),
                workers=workers,
                digest_cache=digest_cache,
            )
    else:
        drifts = receipt.verify_against_lock(
            files,
            lock_payload,
            lock_file_path=Path(args.verify),
            workers=workers,
        )
    for drift in drifts:
        reporters.line(f"LOCK_DRIFT\t{drift['kind']}\t{drift['path']}\t{drift['detail']}")
    if drifts:
        die(f"Lockfile verification detected {len(drifts)} drift(s).", error=VerificationError)
    reporters.line(f"LOCK_OK\t{len(files)} file(s) match lockfile")


def _cmd_clean(rest: list[str]) -> None:
    """Manifest-authorized remote cleanup; deletion requires --apply."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard clean",
        description="Preview, validate or apply a manifest-authorized remote cleanup.",
    )
    parser.add_argument("--repo-id")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prefix", help="Delete files under this repository prefix")
    mode.add_argument("--backslash", action="store_true", help="Clean mistaken backslash paths")
    parser.add_argument("--manifest", required=True, help="Manifest written during preview")
    parser.add_argument("--manifest-sha256", help="Approved manifest digest")
    parser.add_argument(
        "--apply", action="store_true", help="Execute deletions; default only validates"
    )
    parser.add_argument("--local-dir", help="Required to preview --backslash candidates")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config()
    repo_id = _resolve_repo_id(args.repo_id, proj)
    paths.normalize_repo_id(repo_id)
    if args.prefix is not None:
        paths.normalize_repo_prefix(args.prefix)

    manifest = Path(args.manifest)
    if args.apply and not args.manifest_sha256:
        die("--apply requires --manifest-sha256.", error=UsageError)
    if not args.apply and manifest.exists() and not args.manifest_sha256:
        die("Validating an existing manifest requires --manifest-sha256.", error=UsageError)

    token = config.token_from_env()

    if args.prefix:
        if args.apply:
            cleanup.confirm_delete_prefix_manifest(
                repo_id, token, args.prefix, manifest, args.manifest_sha256, dry_run=False
            )
        elif manifest.exists():
            cleanup.confirm_delete_prefix_manifest(
                repo_id, token, args.prefix, manifest, args.manifest_sha256, dry_run=True
            )
        else:
            cleanup.preview_delete_prefix(repo_id, token, args.prefix, manifest)
        return

    if args.apply:
        cleanup.confirm_backslash_manifest(
            repo_id, token, manifest, args.manifest_sha256, dry_run=False
        )
    elif manifest.exists():
        cleanup.confirm_backslash_manifest(
            repo_id, token, manifest, args.manifest_sha256, dry_run=True
        )
    else:
        if not args.local_dir:
            die("Backslash preview requires --local-dir.", error=UsageError)
        root = snapshot.validate_local_upload_root(Path(args.local_dir))
        files = snapshot.iter_files(root)
        cleanup.preview_backslash_paths(repo_id, token, root, files, manifest)


def _cmd_init_card(rest: list[str]) -> None:
    """Generate a Dataset Card README.md from a local dataset directory."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard init-card",
        description="Scan a local dataset directory and generate a structured Dataset Card README.md.",
    )
    parser.add_argument("path", help="Local dataset directory to scan")
    parser.add_argument("--repo-id", help="Optional AI Studio repo_id to embed in the card")
    parser.add_argument("--name", help="Dataset display name (defaults to repo or folder name)")
    parser.add_argument(
        "--output",
        help="Write the generated README to this file path (prints to stdout if omitted)",
    )
    parser.add_argument(
        "--force", action="store_true", help="Allow overwriting an existing --output file"
    )
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    repo_id = args.repo_id or proj.repo_id
    card = inspector.generate_dataset_card(Path(args.path), repo_id=repo_id, name=args.name)
    if args.output:
        out_path = Path(args.output).resolve()
        if out_path.exists() and not args.force:
            die(
                f"Refusing to overwrite existing file: {out_path}. Pass --force to replace it.",
                error=PreflightError,
            )
        paths.atomic_write_bytes(out_path, card.encode("utf-8"))
        reporters.line(f"CARD_WRITTEN\t{out_path}\t{len(card.encode('utf-8'))} bytes")
    else:
        if reporters.json_mode():
            reporters.line(f"CARD_GENERATED\tbytes={len(card.encode('utf-8'))}")
        else:
            print(card, end="")


def _cmd_doctor(rest: list[str]) -> None:
    """Environment self-check: interpreter, dependency, token, endpoint, and optional repo probe."""

    parser = argparse.ArgumentParser(prog="aistudio-guard doctor")
    parser.add_argument("--repo-id", help="Optional repo_id to probe read access and .gitattributes")
    parser.add_argument("--branch")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config()
    reporters.line(f"DOCTOR\tpython\t{sys.version.split()[0]}")
    try:
        requests_version = importlib.metadata.version("requests")
    except importlib.metadata.PackageNotFoundError:
        requests_version = getattr(client.requests, "__version__", "unknown")
    reporters.line(f"DOCTOR\trequests\t{requests_version}")
    reporters.line(f"DOCTOR\tconfig\t{proj.source if proj.source else 'none'}")
    token = os.environ.get(config.TOKEN_ENV, "").strip()
    if token:
        reporters.register_secret(token)
    reporters.line(f"DOCTOR\ttoken\t{'present' if token else 'missing'}")
    try:
        response = client.requests.get(client.GIT_BASE_URL, timeout=10)
    except Exception as exc:  # noqa: BLE001 - doctor reports any transport failure
        die(f"Cannot reach {client.GIT_BASE_URL}: {exc}", error=RemoteError)
    reporters.line(f"DOCTOR\tendpoint\treachable (HTTP {response.status_code})")
    if response.status_code >= 500:
        die(
            f"Endpoint {client.GIT_BASE_URL} returned server error HTTP {response.status_code}.",
            error=RemoteError,
        )

    if args.repo_id:
        paths.normalize_repo_id(args.repo_id)
        if not token:
            die(f"Set {config.TOKEN_ENV} to probe --repo-id {args.repo_id}.", error=UsageError)
        branch = args.branch or proj.branch or config.default_branch()
        info = (
            client.get_contents(args.repo_id, ".gitattributes", token)
            if branch == config.DEFAULT_BRANCH
            else client.get_contents(args.repo_id, ".gitattributes", token, branch=branch)
        )
        status = "present" if isinstance(info, dict) else "absent"
        reporters.line(f"DOCTOR\trepo\t{args.repo_id}\tbranch={branch}\tgitattributes={status}")

    reporters.line("DOCTOR_OK\tall checks passed")



def _cmd_fix(rest: list[str]) -> None:
    """Auto-fix common dataset hygiene issues (BOM, CRLF, JSONL blank lines/duplicates)."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard fix",
        description="Inspect and optionally repair UTF-8 BOM, CRLF endings, and JSONL duplicates.",
    )
    parser.add_argument("path", help="Local dataset directory or file to inspect/repair")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write fixes in-place (default is dry-run preview without modifying files)",
    )
    parser.add_argument(
        "--no-strip-bom",
        action="store_true",
        help="Do not strip UTF-8 BOM headers",
    )
    parser.add_argument(
        "--no-normalize-lf",
        action="store_true",
        help="Do not convert CRLF/CR line endings to LF",
    )
    parser.add_argument(
        "--keep-blank-jsonl",
        action="store_true",
        help="Keep empty/whitespace-only lines in .jsonl files",
    )
    parser.add_argument(
        "--dedupe-jsonl",
        action="store_true",
        help="Remove exact duplicate lines in .jsonl files (preserving first occurrence)",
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
    items = sanitizer.fix_dataset_files(
        files,
        strip_bom=not args.no_strip_bom,
        normalize_lf=not args.no_normalize_lf,
        strip_blank_jsonl=not args.keep_blank_jsonl,
        dedupe_jsonl=args.dedupe_jsonl,
        apply=args.apply,
    )
    mode_tag = "FIX_APPLIED" if args.apply else "FIX_WOULD_APPLY"
    if args.format == "table" and not reporters.json_mode() and items:
        rows = [
            (
                "APPLIED" if item.applied else "DRY_RUN",
                item.path,
                ", ".join(item.changes),
                f"{item.bytes_before} -> {item.bytes_after}",
            )
            for item in items
        ]
        print(formatting.render_table(("STATUS", "PATH", "CHANGES", "BYTES"), rows))
    else:
        for item in items:
            reporters.line(
                f"{mode_tag}\t{item.path}\t{','.join(item.changes)}\t"
                f"{item.bytes_before}->{item.bytes_after}"
            )
    if not items:
        reporters.line("FIX_OK\tno changes needed")
    elif not args.apply:
        reporters.line(f"FIX_DRY_RUN\t{len(items)} file(s) would be updated. Re-run with --apply.")


def _cmd_split(rest: list[str]) -> None:
    """Stream-split a large JSONL, CSV, or TSV file into upload-friendly shards."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard split",
        description="Split a large .jsonl, .csv, or .tsv file into smaller shards (preserving CSV/TSV headers).",
    )
    parser.add_argument("path", help="Local .jsonl, .csv, or .tsv file to split")
    parser.add_argument("--output-dir", help="Directory to write shards into")
    parser.add_argument("--max-lines", type=int, help="Maximum data records per shard")
    parser.add_argument("--max-mb", type=float, help="Approximate maximum shard size in MiB")
    parser.add_argument("--prefix", help="Filename prefix for shards (defaults to input stem)")
    parser.add_argument("--dry-run", action="store_true", help="Compute shard plan without writing files")
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    max_bytes: int | None = None
    if args.max_mb is not None:
        if args.max_mb <= 0:
            die("--max-mb must be positive.", error=UsageError)
        max_bytes = max(1, int(args.max_mb * 1024 * 1024))

    result = sanitizer.split_dataset_file(
        Path(args.path),
        output_dir=Path(args.output_dir) if args.output_dir else None,
        max_lines=args.max_lines,
        max_bytes=max_bytes,
        prefix=args.prefix,
        dry_run=args.dry_run,
    )
    reporters.set_data(result)
    reporters.line(
        f"SPLIT_SUMMARY\tformat={result['format']}\trecords={result['totalRecords']}\t"
        f"shards={result['shardCount']}\toutput_dir={result['outputDir']}"
    )
    shards = result["shards"]
    if args.format == "table" and not reporters.json_mode() and shards:
        rows = [
            (s["name"], str(s["records"]), formatting.human_bytes(s["bytes"]))
            for s in shards
        ]
        print(formatting.render_table(("SHARD", "RECORDS", "SIZE"), rows))
    else:
        tag = "SPLIT_WOULD_WRITE" if args.dry_run else "SPLIT_SHARD"
        for shard in shards:
            reporters.line(
                f"{tag}\t{shard['path']}\trecords={shard['records']}\tbytes={shard['bytes']}"
            )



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


def _cmd_pull(rest: list[str]) -> None:
    """Incrementally pull remote dataset files with LFS-pointer blocking and SHA verification."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard pull",
        description="Pull remote dataset files locally with incremental SHA skip and LFS-pointer blocking.",
    )
    parser.add_argument("dest_dir", help="Local destination directory")
    parser.add_argument("--repo-id")
    parser.add_argument("--prefix", default="", help="Optional remote directory prefix")
    parser.add_argument("--branch")
    parser.add_argument("--workers", type=int)
    parser.add_argument("--overwrite", action="store_true", help="Overwrite differing local files")
    parser.add_argument("--dry-run", action="store_true", help="Show pull plan without downloading")
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config()
    repo_id = _resolve_repo_id(args.repo_id, proj)
    branch = args.branch or proj.branch or config.default_branch()
    workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
    token = config.token_from_env()

    result = lifecycle.pull_dataset(
        repo_id,
        token,
        Path(args.dest_dir),
        prefix=args.prefix,
        branch=branch,
        workers=workers,
        overwrite=args.overwrite,
        dry_run=args.dry_run,
    )
    reporters.set_data(result)
    reporters.line(
        f"PULL_SUMMARY\trepo={result['repoId']}\tbranch={result['branch']}\t"
        f"downloaded={len(result['downloaded'])}\tskipped={len(result['skipped'])}\t"
        f"bytes={result['totalBytes']}"
    )
    if args.format == "table" and not reporters.json_mode():
        rows = [("DOWNLOAD" if not args.dry_run else "WOULD_PULL", p) for p in result["downloaded"]]
        rows += [("SKIP_UNCHANGED", p) for p in result["skipped"]]
        if rows:
            print(formatting.render_table(("ACTION", "PATH"), rows))
    else:
        tag = "PULL_WOULD_FETCH" if args.dry_run else "PULLED"
        for p_item in result["downloaded"]:
            reporters.line(f"{tag}\t{p_item}")
        for p_item in result["skipped"]:
            reporters.line(f"PULL_SKIPPED\t{p_item}")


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


def _cmd_convert(rest: list[str]) -> None:
    """Convert dataset files between JSONL, CSV, TSV, OpenAI chat, and ShareGPT formats."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard convert",
        description="Convert between JSONL, JSON, CSV, TSV, OpenAI chat JSONL, and ShareGPT JSONL.",
    )
    parser.add_argument("path", help="Input dataset file (.jsonl, .json, .csv, .tsv, .parquet)")
    parser.add_argument("--output", required=True, help="Output file path")
    parser.add_argument(
        "--to",
        required=True,
        choices=("jsonl", "csv", "tsv", "openai", "sharegpt", "parquet"),
        help="Target dataset format",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing output file")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    res = transform.convert_dataset_file(
        Path(args.path), Path(args.output), target_format=args.to, force=args.force
    )
    reporters.set_data(res)
    reporters.line(
        f"CONVERT_OK\t{res['output']}\tformat={res['targetFormat']}\t"
        f"records={res['records']}\tbytes={res['bytes']}"
    )


def _cmd_sample(rest: list[str]) -> None:
    """Deterministically sample or train/val split a JSONL, CSV, or TSV file."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard sample",
        description="Deterministically sample or split a .jsonl, .csv, or .tsv file into train/val.",
    )
    parser.add_argument("path", help="Input .jsonl, .csv, or .tsv file")
    parser.add_argument("--output", required=True, help="Output path for sampled/train file")
    parser.add_argument("--n", type=int, help="Exact number of records to sample")
    parser.add_argument("--ratio", type=float, help="Fraction of records to sample in (0, 1]")
    parser.add_argument("--val-ratio", type=float, help="Split out this fraction into --val-output")
    parser.add_argument("--val-output", help="Optional output path for validation split")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing output files")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    res = transform.sample_dataset_file(
        Path(args.path),
        Path(args.output),
        n=args.n,
        ratio=args.ratio,
        seed=args.seed,
        val_output=Path(args.val_output) if args.val_output else None,
        val_ratio=args.val_ratio,
        force=args.force,
    )
    reporters.set_data(res)
    reporters.line(
        f"SAMPLE_OK\t{res['output']}\twritten={res['writtenRecords']}\t"
        f"total={res['totalRecords']}\tseed={res['seed']}"
    )
    if res["valOutput"]:
        reporters.line(f"SAMPLE_VAL\t{res['valOutput']}\trecords={res['valRecords']}")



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
    audit_kwargs: dict[str, Any] = {}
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
    audit = pipeline.compute_readiness_audit(files, **audit_kwargs)
    reg_result: dict[str, Any] | None = None
    if args.baseline_report:
        from . import regression

        baseline_payload = regression.load_audit_report(Path(args.baseline_report))
        reg_result = regression.compare_audit_reports(
            baseline_payload,
            audit,
            max_score_drop=args.max_score_drop,
        )
        audit["regression"] = reg_result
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

    if reg_result is not None and not reg_result["passed"]:
        die(
            "Dataset regression gate failed: " + "; ".join(reg_result["reasons"]),
            error=PreflightError,
        )
    if audit["score"] < min_score or not audit["ready"]:
        die(
            f"Dataset readiness audit failed: score={audit['score']}/100 (grade={audit['grade']}, min={min_score}).",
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
    pipeline_kwargs: dict[str, Any] = {}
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


def _cmd_filter(rest: list[str]) -> None:
    """Stream-filter a JSONL corpus by validity, schema keys, text length, and normalized near-dedupe."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard filter",
        description="Clean and filter a JSONL LLM corpus without external dependencies.",
    )
    parser.add_argument("path", help="Input .jsonl file")
    parser.add_argument("--output", required=True, help="Output filtered .jsonl file")
    parser.add_argument("--min-chars", type=int, help="Minimum extracted text length in characters")
    parser.add_argument("--max-chars", type=int, help="Maximum extracted text length in characters")
    parser.add_argument("--require-keys", help="Comma-separated required non-empty JSON keys")
    parser.add_argument(
        "--dedupe-normalized",
        action="store_true",
        help="Remove near-duplicate rows ignoring case, whitespace, and punctuation differences",
    )
    parser.add_argument("--strict-json", action="store_true", help="Fail instead of dropping invalid JSONL lines")
    parser.add_argument("--force", action="store_true", help="Overwrite existing output file")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    req_keys = [k.strip() for k in (args.require_keys or "").split(",") if k.strip()] or None
    res = transform.filter_jsonl_file(
        Path(args.path),
        Path(args.output),
        min_chars=args.min_chars,
        max_chars=args.max_chars,
        require_keys=req_keys,
        dedupe_normalized=args.dedupe_normalized,
        drop_invalid=not args.strict_json,
        force=args.force,
    )
    reporters.set_data(res)
    reporters.line(
        f"FILTER_OK\t{res['output']}\tkept={res['kept']}/{res['total']}\t"
        f"retention={res['retentionRatio'] * 100:.1f}%\tdropped_invalid={res['droppedInvalid']}\t"
        f"dropped_schema={res['droppedSchema']}\tdropped_length={res['droppedLength']}\t"
        f"dropped_dupe={res['droppedDuplicate']}"
    )


def _cmd_completion(rest: list[str]) -> None:
    """Output shell completion script for bash, zsh, or powershell."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard completion",
        description="Generate shell completion script for bash, zsh, or powershell.",
    )
    parser.add_argument("shell", choices=("bash", "zsh", "powershell"))
    args = parser.parse_args(rest)
    print(formatting.generate_completion(args.shell), end="")


def _dispatch(name: str, rest: list[str]) -> None:
    handlers = {
        "init": _cmd_init,
        "audit": _cmd_audit,
        "pipeline": _cmd_pipeline,
        "check": _cmd_check,
        "scan": _cmd_scan,
        "stats": _cmd_stats,
        "fix": _cmd_fix,
        "filter": _cmd_filter,
        "split": _cmd_split,
        "convert": _cmd_convert,
        "sample": _cmd_sample,
        "upload": _cmd_upload,
        "verify": _cmd_verify,
        "sync": _cmd_sync,
        "pull": _cmd_pull,
        "diff": _cmd_diff,
        "ls": _cmd_ls,
        "clean": _cmd_clean,
        "lock": _cmd_lock,
        "init-card": _cmd_init_card,
        "doctor": _cmd_doctor,
        "completion": _cmd_completion,
    }
    handlers[name](rest)


def main(argv: list[str] | None = None) -> None:
    """Entry point: dispatch a subcommand or the legacy flag interface."""

    raw = list(sys.argv[1:] if argv is None else argv)
    json_mode = False
    while raw and raw[0] == "--json":
        json_mode = True
        raw.pop(0)
    reporters.set_json_mode(json_mode)

    if raw and raw[0] in ("--version", "-V"):
        reporters.line(f"aistudio-dataset-guard {__version__}")
        _emit_report(0)
        return

    if raw and raw[0] in ("-h", "--help"):
        print(TOP_LEVEL_HELP, end="")
        return

    code = 0
    category: str | None = None
    message: str | None = None
    try:
        if raw and raw[0] in SUBCOMMANDS:
            _dispatch(raw[0], raw[1:])
        elif not raw:
            print(TOP_LEVEL_HELP, file=sys.stderr, end="")
            message = "no arguments provided"
            reporters.error(message)
            code = UsageError.exit_code
            category = UsageError.category
        elif not raw[0].startswith("-"):
            suggestions = difflib.get_close_matches(raw[0], SUBCOMMANDS, n=3, cutoff=0.6)
            hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
            die(
                f"Unknown command '{raw[0]}'.{hint} Run `aistudio-guard --help` to list commands.",
                error=UsageError,
            )
        else:
            parsed = _build_legacy_parser().parse_args(raw)
            if parsed.json:
                reporters.set_json_mode(True)
            _run_legacy(parsed)
    except GuardError as exc:
        code = exc.exit_code
        category = exc.category
        message = str(exc)
    except SystemExit as exc:
        exit_code = exc.code if isinstance(exc.code, int) else UsageError.exit_code
        if exit_code != 0:
            _emit_report(exit_code, UsageError.category, "invalid arguments")
        raise
    _emit_report(code, category, message)
    if code:
        raise SystemExit(code)
