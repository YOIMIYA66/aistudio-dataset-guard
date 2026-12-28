"""Remote repository CLI subcommands: upload, verify, sync, pull, ls, clean, doctor."""

from __future__ import annotations

import argparse
import importlib.metadata
import os
import sys
from pathlib import Path
from typing import Any

from . import (
    cleanup,
    client,
    config,
    engine,
    formatting,
    ignore,
    inspector,
    lfs,
    lifecycle,
    paths,
    receipt,
    reporters,
    snapshot,
)
from ._cli_common import _collect_files, _resolve_repo_id, _write_remote_file
from ._cli_legacy import _build_legacy_parser, _run_legacy
from .exceptions import (
    PreflightError,
    RemoteError,
    UsageError,
    VerificationError,
    die,
)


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
    parser.add_argument(
        "--verify",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Verify uploaded files and .gitattributes after upload (use --no-verify to override config)",
    )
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
    parser.add_argument(
        "--cache-file",
        help="Optional SQLite (.sqlite3/.db) verifiable digest cache to accelerate repeated verifications",
    )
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

    cache_path = receipt.validate_digest_cache_path(Path(args.cache_file)) if args.cache_file else None
    dataset_root = Path(args.path) if Path(args.path).is_dir() else None
    expected_sizes, expected_shas = inspector.compute_expected_file_digests(
        files, cache_file=cache_path, dataset_root=dataset_root, workers=workers
    )
    failures = inspector.verify_files(
        repo_id,
        files,
        token,
        expected_sizes=expected_sizes,
        expected_shas=expected_shas,
        branch=branch,
        workers=workers,
    )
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
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Verify uploaded files and .gitattributes after --apply (use --no-verify to override config)",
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
    verify_flag = args.verify if args.verify is not None else bool(proj.verify)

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
        verify_after=verify_flag,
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
