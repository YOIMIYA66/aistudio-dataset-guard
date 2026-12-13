"""Bidirectional dataset lifecycle: guarded incremental pull and snapshot diffing."""

from __future__ import annotations

import os
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from . import client, config, formatting, ignore, lfs, paths, receipt, reporters, snapshot
from .exceptions import GuardError, RemoteError, UsageError, VerificationError, die


def _snapshot_entries_from_source(
    source: Path,
    *,
    excludes: list[str] | None = None,
    workers: int = config.DEFAULT_WORKERS,
    digest_cache: receipt.LocalDigestCache | None = None,
) -> dict[str, dict[str, Any]]:
    """Load a normalized ``{repo_path: {size, gitBlobSha, sha256}}`` map from a dir or lockfile."""

    if not source.exists():
        die(f"Diff source not found: {source}", error=UsageError)
    if source.is_file():
        payload = receipt.load_receipt(source)
        return {
            entry["path"]: {
                "size": int(entry.get("size", 0)),
                "gitBlobSha": str(entry.get("gitBlobSha") or ""),
                "sha256": str(entry.get("sha256") or ""),
            }
            for entry in payload["files"]
            if isinstance(entry, dict) and "path" in entry
        }
    root = snapshot.validate_local_upload_root(source)
    files = snapshot.iter_files(root)
    patterns = list(excludes or []) + ignore.load_guardignore(root)
    if patterns:
        files, _ignored = ignore.filter_files(files, patterns)

    def _hash_one(item: tuple[Path, str]) -> tuple[str, dict[str, Any]]:
        local_path, repo_path = item
        size, sha256_hex, git_sha = (
            digest_cache.get_or_compute(local_path)
            if digest_cache is not None
            else receipt.dual_hash_file(local_path)
        )
        return (
            repo_path,
            {
                "size": size,
                "gitBlobSha": git_sha,
                "sha256": sha256_hex,
            },
        )

    max_workers = max(1, workers)
    if max_workers > 1 and len(files) > 1:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(files))) as pool:
            return dict(pool.map(_hash_one, files))
    return dict(_hash_one(item) for item in files)


def diff_snapshots(
    source_a: Path,
    source_b: Path,
    *,
    excludes: list[str] | None = None,
    workers: int = config.DEFAULT_WORKERS,
    cache_file: Path | None = None,
) -> dict[str, Any]:
    """Compare two dataset snapshots (directories or dataset.lock.json files)."""

    cache_path = receipt.validate_digest_cache_path(cache_file) if cache_file is not None else None
    if cache_path is not None:
        dir_roots = [
            p.resolve()
            for p in (source_a, source_b)
            if p.exists() and not p.is_symlink() and p.is_dir()
        ]
        with receipt.open_digest_cache(cache_path, dataset_roots=dir_roots) as digest_cache:
            left = _snapshot_entries_from_source(
                source_a, excludes=excludes, workers=workers, digest_cache=digest_cache
            )
            right = _snapshot_entries_from_source(
                source_b, excludes=excludes, workers=workers, digest_cache=digest_cache
            )
    else:
        left = _snapshot_entries_from_source(source_a, excludes=excludes, workers=workers)
        right = _snapshot_entries_from_source(source_b, excludes=excludes, workers=workers)

    all_paths = sorted(set(left) | set(right))
    items: list[dict[str, Any]] = []
    counts = {"added": 0, "removed": 0, "modified": 0, "unchanged": 0}
    bytes_delta = 0

    for repo_path in all_paths:
        in_left = repo_path in left
        in_right = repo_path in right
        if not in_left and in_right:
            size_b = right[repo_path]["size"]
            counts["added"] += 1
            bytes_delta += size_b
            items.append(
                {
                    "action": "added",
                    "path": repo_path,
                    "sizeBefore": 0,
                    "sizeAfter": size_b,
                    "bytesDelta": size_b,
                }
            )
        elif in_left and not in_right:
            size_a = left[repo_path]["size"]
            counts["removed"] += 1
            bytes_delta -= size_a
            items.append(
                {
                    "action": "removed",
                    "path": repo_path,
                    "sizeBefore": size_a,
                    "sizeAfter": 0,
                    "bytesDelta": -size_a,
                }
            )
        else:
            a = left[repo_path]
            b = right[repo_path]
            same = (
                (a["sha256"] and b["sha256"] and a["sha256"] == b["sha256"])
                or (a["gitBlobSha"] and b["gitBlobSha"] and a["gitBlobSha"] == b["gitBlobSha"])
            )
            delta = b["size"] - a["size"]
            if same:
                counts["unchanged"] += 1
                action = "unchanged"
            else:
                counts["modified"] += 1
                bytes_delta += delta
                action = "modified"
            items.append(
                {
                    "action": action,
                    "path": repo_path,
                    "sizeBefore": a["size"],
                    "sizeAfter": b["size"],
                    "bytesDelta": delta,
                }
            )

    return {
        "left": str(source_a),
        "right": str(source_b),
        "summary": counts,
        "bytesDelta": bytes_delta,
        "items": items,
    }


def _safe_dest_path(dest_root: Path, repo_path: str) -> Path:
    normalized = paths.normalize_repo_path(repo_path)
    resolved_root = dest_root.resolve()
    candidate = resolved_root
    for part in normalized.split("/"):
        candidate = candidate / part
        if candidate.is_symlink():
            die(
                f"Refusing to traverse or overwrite symbolic link inside destination: {candidate}",
                error=UsageError,
            )
    target = candidate.resolve()
    try:
        target.relative_to(resolved_root)
    except ValueError:
        die(f"Refusing to write outside destination directory: {repo_path}", error=UsageError)
    return target


def _format_eta(started_at: float, done: int, total: int) -> str:
    if done <= 0 or done >= total:
        return ""
    elapsed = max(0.001, time.monotonic() - started_at)
    remaining = max(0, int(round((elapsed / done) * (total - done))))
    mins, secs = divmod(remaining, 60)
    return f" ETA {mins:02d}:{secs:02d}"


def pull_dataset(
    repo_id: str,
    token: str,
    dest_dir: Path,
    *,
    prefix: str = "",
    branch: str = config.DEFAULT_BRANCH,
    workers: int = config.DEFAULT_WORKERS,
    overwrite: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Incrementally pull remote dataset files with LFS-pointer blocking and Git blob SHA verification."""

    normalized_repo = paths.normalize_repo_id(repo_id)
    normalized_prefix = paths.normalize_repo_prefix(prefix) if prefix else ""
    if dest_dir.is_symlink():
        die(f"Destination directory cannot be a symbolic link: {dest_dir}", error=UsageError)
    dest_root = dest_dir.resolve()
    if not dry_run:
        dest_root.mkdir(parents=True, exist_ok=True)

    entries = (
        client.list_repo_file_entries(normalized_repo, token, normalized_prefix)
        if branch == config.DEFAULT_BRANCH
        else client.list_repo_file_entries(normalized_repo, token, normalized_prefix, branch=branch)
    )
    entries = [e for e in entries if e["path"] != ".gitattributes"]

    downloaded: list[dict[str, Any]] = []
    skipped: list[str] = []
    to_fetch: list[dict[str, str]] = []

    for entry in entries:
        repo_path = entry["path"]
        remote_sha = entry["sha"]
        target = _safe_dest_path(dest_root, repo_path)
        if target.exists() and target.is_file():
            local_sha = client.git_blob_sha_file(target)
            if local_sha == remote_sha:
                skipped.append(repo_path)
                continue
            if not overwrite:
                die(
                    f"Local file differs from remote and --overwrite was not passed: {target}",
                    error=UsageError,
                )
        to_fetch.append(entry)

    if dry_run:
        return {
            "repoId": normalized_repo,
            "branch": branch,
            "destDir": str(dest_root),
            "downloaded": [e["path"] for e in to_fetch],
            "skipped": skipped,
            "totalBytes": 0,
            "dryRun": True,
        }

    class _StagedPullError(Exception):
        def __init__(self, message: str, error_cls: type[GuardError]) -> None:
            super().__init__(message)
            self.message = message
            self.error_cls = error_cls

    staged_tmps: list[Path] = []
    staged_lock = threading.Lock()

    def _fetch_one(entry: dict[str, str]) -> dict[str, Any]:
        repo_path = entry["path"]
        expected_sha = entry["sha"]
        info = (
            client.get_contents(normalized_repo, repo_path, token)
            if branch == config.DEFAULT_BRANCH
            else client.get_contents(normalized_repo, repo_path, token, branch=branch)
        )
        if not isinstance(info, dict):
            raise _StagedPullError(f"Remote file vanished during pull: {repo_path}", RemoteError)
        if info.get("is_lfs") is True:
            raise _StagedPullError(
                f"Refusing to pull Git LFS pointer instead of real data: {repo_path}",
                VerificationError,
            )
        raw_content = (info.get("content") or "").strip()
        if raw_content:
            data = client.decode_inline_bytes(info)
        elif info.get("download_url"):
            data = client.download_bytes(str(info["download_url"]), token)
        else:
            data = b""

        if lfs.is_lfs_pointer(data[:1024].decode("utf-8", errors="ignore")):
            raise _StagedPullError(
                f"Refusing to save Git LFS pointer content for {repo_path}",
                VerificationError,
            )
        actual_sha = client.git_blob_sha(data)
        if expected_sha and actual_sha != expected_sha:
            raise _StagedPullError(
                f"Downloaded blob SHA mismatch for {repo_path}: expected={expected_sha} actual={actual_sha}",
                VerificationError,
            )

        target = _safe_dest_path(dest_root, repo_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=target.parent,
                prefix=f".{target.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(data)
            with staged_lock:
                staged_tmps.append(tmp_path)
        except BaseException:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            raise
        return {
            "path": repo_path,
            "bytes": len(data),
            "sha": actual_sha,
            "_tmp": tmp_path,
            "_target": target,
        }

    started_at = time.monotonic()
    max_workers = max(1, workers)
    staged_items: list[dict[str, Any]] = []
    try:
        if max_workers > 1 and len(to_fetch) > 1:
            with ThreadPoolExecutor(max_workers=min(max_workers, len(to_fetch))) as pool:
                futures = [pool.submit(_fetch_one, entry) for entry in to_fetch]
                try:
                    for idx, future in enumerate(as_completed(futures), start=1):
                        item = future.result()
                        eta = _format_eta(started_at, idx, len(to_fetch))
                        reporters.progress(
                            idx,
                            len(to_fetch),
                            f"Pulled {item['path']} ({formatting.human_bytes(item['bytes'])}){eta}",
                        )
                        staged_items.append(item)
                except BaseException:
                    for fut in futures:
                        fut.cancel()
                    raise
            staged_items.sort(key=lambda item: str(item["path"]))
        else:
            for idx, entry in enumerate(to_fetch, start=1):
                item = _fetch_one(entry)
                eta = _format_eta(started_at, idx, len(to_fetch))
                reporters.progress(
                    idx,
                    len(to_fetch),
                    f"Pulled {item['path']} ({formatting.human_bytes(item['bytes'])}){eta}",
                )
                staged_items.append(item)

        for item in staged_items:
            tmp_file: Path = item.pop("_tmp")
            target_file: Path = item.pop("_target")
            os.replace(tmp_file, target_file)
            downloaded.append(item)
    except _StagedPullError as exc:
        die(exc.message, error=exc.error_cls)
    finally:
        with staged_lock:
            for leftover in staged_tmps:
                leftover.unlink(missing_ok=True)

    total_bytes = sum(int(item["bytes"]) for item in downloaded)
    return {
        "repoId": normalized_repo,
        "branch": branch,
        "destDir": str(dest_root),
        "downloaded": [item["path"] for item in downloaded],
        "skipped": skipped,
        "totalBytes": total_bytes,
        "dryRun": False,
    }
