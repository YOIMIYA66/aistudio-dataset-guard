"""Legacy single-script CLI flag interface."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import (
    cleanup,
    config,
    engine,
    ignore,
    lfs,
    paths,
    receipt,
    reporters,
    snapshot,
)
from ._cli_common import _write_remote_file
from .exceptions import UsageError, die

local_sources = snapshot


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
