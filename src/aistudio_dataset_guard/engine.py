"""Shared snapshot-bound upload and sync execution engine."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from . import (
    __version__,
    client,
    config,
    formatting,
    inspector,
    lfs,
    models,
    receipt,
    reporters,
    snapshot,
    verifier,
)
from .exceptions import VerificationError, die

WriteFn = Callable[..., None]
RemoveLfsRulesFn = Callable[[set[str]], list[str]]
STAGE_MEMORY_BUDGET_BYTES = 16 * 1024 * 1024


@dataclass
class UploadBatchResult:
    uploaded: list[str]
    statuses: dict[str, str]
    receipt_info: tuple[Path, str] | None = None
    telemetry: dict[str, Any] | None = None


@dataclass
class SyncApplyResult:
    uploaded_pairs: list[tuple[Path, str]]
    receipt_info: tuple[Path, str] | None = None
    telemetry: dict[str, Any] | None = None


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


def _verify_and_receipt(
    *,
    repo_id: str,
    token: str,
    branch: str,
    workers: int,
    files: list[tuple[Path, str]],
    uploaded_pairs: list[tuple[Path, str]],
    upload_sizes: dict[str, int],
    upload_shas: dict[str, str],
    precomputed: dict[str, tuple[int, str, str]],
    statuses: dict[str, str],
    verify_after: bool,
    receipt_path: Path | None,
    extensions: str | None,
    state_writer: Any,
) -> tuple[Path, str] | None:
    if verify_after:
        failures = 0
        if uploaded_pairs:
            failed_paths: list[str] = []
            failures += inspector.verify_files(
                repo_id,
                uploaded_pairs,
                token,
                expected_sizes=upload_sizes,
                expected_shas=upload_shas,
                branch=branch,
                workers=workers,
                failed_paths=failed_paths,
                use_tree_index=True,
            )
            for bad_path in failed_paths:
                state_writer.record(bad_path, error="post-upload verification failed")
        exts = snapshot.upload_extensions(uploaded_pairs, extensions)
        lfs_ok = (
            lfs.verify_lfs_rules(repo_id, token, exts)
            if branch == config.DEFAULT_BRANCH
            else lfs.verify_lfs_rules(repo_id, token, exts, branch=branch)
        )
        if not lfs_ok:
            failures += 1
        if failures:
            die(f"Verification failed for {failures} check(s).", error=VerificationError)

    if receipt_path is None:
        return None
    payload = receipt.build_receipt(
        files,
        repo_id=repo_id,
        branch=branch,
        tool_version=__version__,
        statuses=statuses,
        workers=workers,
        precomputed=precomputed,
    )
    return receipt.write_receipt(receipt_path, payload, force=True)


def _upload_staged(
    *,
    files: list[tuple[Path, str]],
    repo_id: str,
    token: str,
    branch: str,
    upload_workers: int,
    authorized: dict[str, str | None],
    message_prefix: str,
    precomputed: dict[str, tuple[int, str, str]],
    upload_sizes: dict[str, int],
    upload_shas: dict[str, str],
    staged_memory: dict[str, bytes],
    expected_sizes: dict[str, int],
    digest_cache: receipt.LocalDigestCache,
    state_writer: Any,
    write_fn: WriteFn,
    cli_output: bool,
    on_uploaded: Callable[[str], None] | None = None,
    on_progress: Callable[[int, int, str], None] | None = None,
) -> tuple[list[tuple[Path, str]], dict[str, int]]:
    uploaded_pairs: list[tuple[Path, str]] = []
    local_map = {repo_path: local_path for local_path, repo_path in files}
    total = len(files)
    total_bytes = sum(expected_sizes[repo_path] for _local_path, repo_path in files)
    started = time.monotonic()
    bytes_done = 0
    done_count = 0
    lock = threading.Lock()
    verb = "Sync" if message_prefix == "sync" else "Upload"

    def _record_success(repo_path: str, data: bytes) -> None:
        nonlocal bytes_done, done_count
        size, digest, _blob_sha = precomputed[repo_path]
        state_writer.record(repo_path, sha256=digest, size=size)
        uploaded_pairs.append((local_map[repo_path], repo_path))
        if on_uploaded is not None:
            on_uploaded(repo_path)
        bytes_done += len(data)
        done_count += 1
        if upload_workers > 1 and total > 1 and (cli_output or on_progress is not None):
            elapsed = time.monotonic() - started
            rate = formatting.format_throughput(bytes_done, elapsed)
            eta = formatting.format_eta(bytes_done, total_bytes, elapsed)
            message = (
                f"{verb}ed {repo_path} "
                f"({formatting.human_bytes(len(data))}, {rate}, {eta})"
            )
            if on_progress is not None:
                on_progress(done_count, total, message)
            if cli_output:
                reporters.progress(done_count, total, message)
        if cli_output:
            reporters.line(f"UPLOADED\t{repo_path}\t{len(data)} bytes")

    def _send(repo_path: str, data: bytes) -> None:
        try:
            write_fn(
                repo_id,
                repo_path,
                data,
                token,
                f"{message_prefix} real file {repo_path}",
                authorized_remote_sha=authorized[repo_path],
                branch=branch,
            )
        except Exception as exc:
            saved = state_writer.record(repo_path, error=str(exc))
            if cli_output and saved is not None:
                reporters.line(f"STATE_SAVED\t{saved}")
            raise

    def _read_deferred(local_path: Path, repo_path: str) -> bytes:
        stat_before = local_path.lstat()
        identity_before = (
            stat_before.st_dev,
            stat_before.st_ino,
            stat_before.st_size,
            stat_before.st_mtime_ns,
            stat_before.st_ctime_ns,
        )
        raw = local_path.read_bytes()
        lfs.assert_not_local_lfs_pointer(repo_path, raw)
        digest = receipt.sha256_bytes(raw)
        blob_sha = client.git_blob_sha(raw)
        with lock:
            upload_sizes[repo_path] = len(raw)
            upload_shas[repo_path] = blob_sha
            precomputed[repo_path] = (len(raw), digest, blob_sha)
        digest_cache.put(
            local_path,
            len(raw),
            digest,
            blob_sha,
            expected_identity=identity_before,
        )
        return raw

    def _take_data(local_path: Path, repo_path: str) -> bytes:
        with lock:
            raw = staged_memory.pop(repo_path, None)
        if raw is None:
            return _read_deferred(local_path, repo_path)
        return raw

    def _parallel_one(
        item: tuple[Path, str], *, controller: client.AdaptiveConcurrencyController
    ) -> None:
        local_path, repo_path = item
        with controller.acquire(expected_sizes[repo_path]):
            data = _take_data(local_path, repo_path)
            _send(repo_path, data)
        controller.on_success()
        with lock:
            _record_success(repo_path, data)
        del data

    controller_stats = {"maxWorkers": 1, "throttleEvents": 0}
    if upload_workers > 1 and total > 1:
        controller = client.AdaptiveConcurrencyController(max_workers=min(upload_workers, total))
        gate = client._RATE_LIMIT_GATE
        gate.register_throttle_listener(controller.on_throttle)
        try:
            with ThreadPoolExecutor(max_workers=min(upload_workers, total)) as pool:
                list(pool.map(partial(_parallel_one, controller=controller), files))
        finally:
            gate.unregister_throttle_listener(controller.on_throttle)
        controller_stats = controller.stats()
        if len(uploaded_pairs) > 1:
            order = {repo_path: idx for idx, (_lp, repo_path) in enumerate(files)}
            uploaded_pairs.sort(key=lambda item: order.get(item[1], len(order)))
    else:
        for index, (local_path, repo_path) in enumerate(files, start=1):
            data = _take_data(local_path, repo_path)
            if cli_output or on_progress is not None:
                elapsed = time.monotonic() - started
                rate = formatting.format_throughput(bytes_done, elapsed) if bytes_done else "-"
                eta = (
                    formatting.format_eta(bytes_done, total_bytes, elapsed)
                    if bytes_done
                    else "ETA --:--"
                )
                message = (
                    f"{verb}ing {repo_path} "
                    f"({formatting.human_bytes(len(data))}, {rate}, {eta})"
                )
                if on_progress is not None:
                    on_progress(index, total, message)
                if cli_output:
                    reporters.progress(index, total, message)
            _send(repo_path, data)
            _record_success(repo_path, data)
            del data
    return uploaded_pairs, controller_stats


def _precompute_with_digest_cache(
    files: list[tuple[Path, str]],
    *,
    workers: int,
    digest_cache: receipt.LocalDigestCache,
) -> dict[str, tuple[int, str, str]]:
    def _hash_one(item: tuple[Path, str]) -> tuple[str, tuple[int, str, str]]:
        local_path, repo_path = item
        return repo_path, digest_cache.get_or_compute(local_path)

    if workers > 1 and len(files) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(files))) as pool:
            hashed = list(pool.map(_hash_one, files))
    else:
        hashed = [_hash_one(item) for item in files]
    return dict(hashed)


def _stage_active_files(
    files: list[tuple[Path, str]],
    *,
    stage_memory_budget_bytes: int,
    precomputed: dict[str, tuple[int, str, str]],
    upload_sizes: dict[str, int],
    upload_shas: dict[str, str],
    digest_cache: receipt.LocalDigestCache,
    cli_output: bool,
) -> tuple[dict[str, bytes], dict[str, int]]:
    staged_memory: dict[str, bytes] = {}
    expected_sizes: dict[str, int] = {}
    staged_bytes = 0
    for local_path, repo_path in files:
        bound_size = snapshot.bound_file_size(local_path)
        file_size = bound_size if bound_size is not None else local_path.lstat().st_size
        if staged_bytes + file_size <= stage_memory_budget_bytes:
            stat_before = local_path.lstat()
            identity_before = (
                stat_before.st_dev,
                stat_before.st_ino,
                stat_before.st_size,
                stat_before.st_mtime_ns,
                stat_before.st_ctime_ns,
            )
            raw = local_path.read_bytes()
            lfs.assert_not_local_lfs_pointer(repo_path, raw)
            if cli_output and len(raw) > config.LARGE_FILE_WARN_BYTES:
                reporters.note(
                    f"WARNING: {repo_path} is {len(raw)} bytes and may approach contents API limits."
                )
            digest = receipt.sha256_bytes(raw)
            blob_sha = client.git_blob_sha(raw)
            upload_sizes[repo_path] = len(raw)
            upload_shas[repo_path] = blob_sha
            precomputed[repo_path] = (len(raw), digest, blob_sha)
            digest_cache.put(
                local_path,
                len(raw),
                digest,
                blob_sha,
                expected_identity=identity_before,
            )
            staged_memory[repo_path] = raw
            expected_sizes[repo_path] = len(raw)
            staged_bytes += len(raw)
        else:
            head = snapshot.read_bound_prefix(local_path, 1024)
            lfs.assert_not_local_lfs_pointer(repo_path, head)
            if cli_output and file_size > config.LARGE_FILE_WARN_BYTES:
                reporters.note(
                    f"WARNING: {repo_path} is {file_size} bytes and may approach contents API limits."
                )
            expected_sizes[repo_path] = file_size
    return staged_memory, expected_sizes


def _telemetry(
    *,
    started: float,
    uploaded_pairs: list[tuple[Path, str]],
    upload_sizes: dict[str, int],
    staged_in_memory_files: int,
    streamed_on_demand_files: int,
    tree_index_used: bool,
    remote_preflight_requests_saved: int,
    digest_cache_hits: int,
    digest_cache_misses: int,
    throttle_events: int,
    upload_workers: int,
) -> dict[str, Any]:
    elapsed = time.monotonic() - started
    uploaded_bytes = sum(upload_sizes[repo_path] for _local_path, repo_path in uploaded_pairs)
    return {
        "elapsedSeconds": round(elapsed, 4),
        "uploadedFiles": len(uploaded_pairs),
        "uploadedBytes": uploaded_bytes,
        "throughputBytesPerSec": round(uploaded_bytes / elapsed, 1) if elapsed > 0 else 0.0,
        "stagedInMemoryFiles": staged_in_memory_files,
        "streamedOnDemandFiles": streamed_on_demand_files,
        "treeIndexUsed": tree_index_used,
        "remotePreflightRequestsSaved": remote_preflight_requests_saved,
        "digestCacheHits": digest_cache_hits,
        "digestCacheMisses": digest_cache_misses,
        "throttleEvents": throttle_events,
        "uploadWorkers": upload_workers,
    }


def execute_upload_batch(
    *,
    files: list[tuple[Path, str]],
    repo_id: str,
    token: str,
    branch: str = config.DEFAULT_BRANCH,
    workers: int = 1,
    upload_workers: int = 1,
    overwrite_existing: bool = False,
    expected_remote_sha: str | None = None,
    skip_unchanged: bool = False,
    state_file: Path | None = None,
    resume: bool = False,
    verify_after: bool = False,
    receipt_path: Path | None = None,
    dry_run: bool = False,
    remove_lfs_rules: RemoveLfsRulesFn | None = None,
    extensions: str | None = None,
    message_prefix: str = "upload",
    dataset_root: Path | None = None,
    write_fn: WriteFn | None = None,
    on_uploaded: Callable[[str], None] | None = None,
    on_progress: Callable[[int, int, str], None] | None = None,
    legacy_preflight: bool = False,
    cli_output: bool = False,
    stage_memory_budget_bytes: int = STAGE_MEMORY_BUDGET_BYTES,
    cache_file: Path | None = None,
) -> UploadBatchResult:
    """Execute one guarded upload batch for both CLI and SDK callers."""

    started = time.monotonic()
    digest_cache_hits = 0
    digest_cache_misses = 0
    sender = write_fn or _write_remote_file
    upload_state = (
        receipt.load_upload_state(
            state_file, repo_id=repo_id, branch=branch, dataset_root=dataset_root
        )
        if state_file is not None
        else None
    )
    precomputed: dict[str, tuple[int, str, str]] = {}
    digest_cache_path = (
        cache_file
        if cache_file is not None
        else (
            state_file
            if state_file is not None
            and state_file.suffix.lower() in receipt.SQLITE_STATE_SUFFIXES
            else None
        )
    )
    need_precompute = skip_unchanged or (
        resume and upload_state is not None and bool(upload_state.get("completed"))
    )
    if need_precompute:
        if digest_cache_path is not None:
            with receipt.open_digest_cache(
                digest_cache_path, read_only=dry_run, dataset_root=dataset_root
            ) as digest_cache:
                precomputed = _precompute_with_digest_cache(
                    files, workers=workers, digest_cache=digest_cache
                )
                digest_cache_hits += digest_cache.hits
                digest_cache_misses += digest_cache.misses
        else:
            precomputed = inspector.precompute_local_digests(files, workers=workers)
    local_digests = {repo_path: value[1] for repo_path, value in precomputed.items()}
    statuses: dict[str, str] = {}
    pending: list[tuple[Path, str]] = []
    resume_candidates: list[tuple[Path, str, str]] = []
    for local_path, repo_path in files:
        digest = local_digests.get(repo_path)
        if (
            resume
            and upload_state is not None
            and digest is not None
            and receipt.is_completed_in_state(upload_state, repo_path, digest)
        ):
            resume_candidates.append((local_path, repo_path, precomputed[repo_path][2]))
        else:
            pending.append((local_path, repo_path))

    use_extended = not legacy_preflight or (
        (branch != config.DEFAULT_BRANCH or workers > 1 or skip_unchanged)
        and getattr(verifier.preflight_upload_targets, "__module__", "")
        == "aistudio_dataset_guard.verifier"
    )
    tree_index: dict[str, dict[str, Any]] | None = None
    tree_probed = len(files) >= inspector.BATCH_TREE_INDEX_THRESHOLD and bool(
        use_extended or resume_candidates
    )
    if tree_probed:
        tree_index = client.list_repo_tree_index(repo_id, token, branch=branch)

    resumed_skipped: set[str] = set()
    if resume_candidates:
        resumed_skipped = inspector.resolve_resumed_skips(
            repo_id,
            token,
            resume_candidates,
            branch=branch,
            workers=workers,
            remote_tree_index=tree_index,
            probe_tree_index=not tree_probed,
        )
        for local_path, repo_path, _blob_sha in resume_candidates:
            if repo_path in resumed_skipped:
                statuses[repo_path] = "skipped" if legacy_preflight else "resumed_skip"
                if cli_output:
                    reporters.line(f"SKIPPED_RESUMED\t{repo_path}")
            else:
                if upload_state is not None:
                    upload_state["completed"].pop(repo_path, None)
                pending.append((local_path, repo_path))

    if not pending:
        authorized: dict[str, str | None] = {}
    elif use_extended:
        authorized = inspector.preflight_upload_targets(
            repo_id,
            token,
            pending,
            overwrite_existing=overwrite_existing,
            expected_remote_sha=expected_remote_sha,
            branch=branch,
            workers=workers,
            skip_unchanged=skip_unchanged,
            precomputed_blob_shas={
                repo_path: value[2] for repo_path, value in precomputed.items()
            },
            remote_tree_index=tree_index,
            probe_tree_index=not tree_probed,
        )
    else:
        authorized = verifier.preflight_upload_targets(
            repo_id,
            token,
            pending,
            overwrite_existing=overwrite_existing,
            expected_remote_sha=expected_remote_sha,
        )
    for repo_path in resumed_skipped:
        authorized[repo_path] = inspector.SKIP_UNCHANGED_MARKER
    active = [
        (local_path, repo_path)
        for local_path, repo_path in files
        if authorized.get(repo_path) != inspector.SKIP_UNCHANGED_MARKER
    ]
    for _local_path, repo_path in pending:
        if authorized[repo_path] == inspector.SKIP_UNCHANGED_MARKER:
            statuses[repo_path] = "skipped"

    tree_index_used = tree_index is not None
    remote_preflight_requests_saved = (
        (len(pending) if use_extended else 0) + len(resume_candidates)
        if tree_index_used
        else 0
    )
    if dry_run:
        for local_path, repo_path in active:
            lfs.assert_not_local_lfs_pointer(
                repo_path, snapshot.read_bound_prefix(local_path, 1024)
            )
        exts = snapshot.upload_extensions(active, extensions)
        if remove_lfs_rules is not None:
            removed = remove_lfs_rules(exts)
            if cli_output:
                for line in removed:
                    reporters.line(f"WOULD_REMOVE_LFS_RULE\t{line}")
        if cli_output:
            for _local_path, repo_path in active:
                reporters.line(f"WOULD_UPLOAD\t{repo_path}")
        return UploadBatchResult([repo_path for _lp, repo_path in active], statuses)

    if not active:
        exts = snapshot.upload_extensions(active, extensions)
        if remove_lfs_rules is not None:
            removed = remove_lfs_rules(exts)
            if cli_output:
                for line in removed:
                    reporters.line(f"REMOVED_LFS_RULE\t{line}")
        with receipt.open_upload_state_writer(
            state_file, upload_state, dataset_root=dataset_root
        ) as state_writer:
            receipt_info = _verify_and_receipt(
                repo_id=repo_id,
                token=token,
                branch=branch,
                workers=workers,
                files=files,
                uploaded_pairs=[],
                upload_sizes={},
                upload_shas={},
                precomputed=precomputed,
                statuses=statuses,
                verify_after=verify_after,
                receipt_path=receipt_path,
                extensions=extensions,
                state_writer=state_writer,
            )
        telemetry = _telemetry(
            started=started,
            uploaded_pairs=[],
            upload_sizes={},
            staged_in_memory_files=0,
            streamed_on_demand_files=0,
            tree_index_used=tree_index_used,
            remote_preflight_requests_saved=remote_preflight_requests_saved,
            digest_cache_hits=digest_cache_hits,
            digest_cache_misses=digest_cache_misses,
            throttle_events=0,
            upload_workers=max(1, upload_workers),
        )
        return UploadBatchResult([], statuses, receipt_info, telemetry)

    upload_sizes: dict[str, int] = {}
    upload_shas: dict[str, str] = {}
    with receipt.open_digest_cache(
        digest_cache_path, read_only=dry_run, dataset_root=dataset_root
    ) as digest_cache:
        staged_memory, expected_sizes = _stage_active_files(
            active,
            stage_memory_budget_bytes=stage_memory_budget_bytes,
            precomputed=precomputed,
            upload_sizes=upload_sizes,
            upload_shas=upload_shas,
            digest_cache=digest_cache,
            cli_output=cli_output,
        )
        staged_in_memory_files = len(staged_memory)
        streamed_on_demand_files = len(active) - staged_in_memory_files

        exts = snapshot.upload_extensions(active, extensions)
        if remove_lfs_rules is not None:
            removed = remove_lfs_rules(exts)
            if cli_output:
                for line in removed:
                    reporters.line(f"REMOVED_LFS_RULE\t{line}")

        with receipt.open_upload_state_writer(
            state_file, upload_state, dataset_root=dataset_root
        ) as state_writer:
            uploaded_pairs, controller_stats = _upload_staged(
                files=active,
                repo_id=repo_id,
                token=token,
                branch=branch,
                upload_workers=upload_workers,
                authorized=authorized,
                message_prefix=message_prefix,
                precomputed=precomputed,
                upload_sizes=upload_sizes,
                upload_shas=upload_shas,
                staged_memory=staged_memory,
                expected_sizes=expected_sizes,
                digest_cache=digest_cache,
                state_writer=state_writer,
                write_fn=sender,
                cli_output=cli_output,
                on_uploaded=on_uploaded,
                on_progress=on_progress,
            )
            uploaded = [repo_path for _lp, repo_path in uploaded_pairs]
            for repo_path in uploaded:
                statuses[repo_path] = "uploaded"
            receipt_info = _verify_and_receipt(
                repo_id=repo_id,
                token=token,
                branch=branch,
                workers=workers,
                files=files,
                uploaded_pairs=active,
                upload_sizes=upload_sizes,
                upload_shas=upload_shas,
                precomputed=precomputed,
                statuses=statuses,
                verify_after=verify_after,
                receipt_path=receipt_path,
                extensions=extensions,
                state_writer=state_writer,
            )
        digest_cache_hits += digest_cache.hits
        digest_cache_misses += digest_cache.misses
    telemetry = _telemetry(
        started=started,
        uploaded_pairs=uploaded_pairs,
        upload_sizes=upload_sizes,
        staged_in_memory_files=staged_in_memory_files,
        streamed_on_demand_files=streamed_on_demand_files,
        tree_index_used=tree_index_used,
        remote_preflight_requests_saved=remote_preflight_requests_saved,
        digest_cache_hits=digest_cache_hits,
        digest_cache_misses=digest_cache_misses,
        throttle_events=controller_stats["throttleEvents"],
        upload_workers=controller_stats["maxWorkers"],
    )
    return UploadBatchResult(uploaded, statuses, receipt_info, telemetry)


def execute_sync_apply(
    *,
    plan: models.SyncPlan,
    files: list[tuple[Path, str]],
    repo_id: str,
    token: str,
    branch: str = config.DEFAULT_BRANCH,
    workers: int = 1,
    upload_workers: int = 1,
    verify_after: bool = False,
    receipt_path: Path | None = None,
    extensions: str | None = None,
    write_fn: WriteFn | None = None,
    cli_output: bool = False,
    stage_memory_budget_bytes: int = STAGE_MEMORY_BUDGET_BYTES,
    cache_file: Path | None = None,
    dataset_root: Path | None = None,
) -> SyncApplyResult:
    """Apply the add/update portion of a sync plan with the shared upload core."""

    started = time.monotonic()
    sender = write_fn or _write_remote_file
    local_map = {repo_path: local_path for local_path, repo_path in files}
    actionable = [item for item in plan.items if item.action in ("add", "update")]
    active = [(local_map[item.path], item.path) for item in actionable]
    if actionable and any(item.path == ".gitattributes" for item in plan.items):
        exts = snapshot.upload_extensions(active, extensions)
        lfs.assert_no_blocking_lfs_rules(repo_id, token, exts, branch=branch)
    authorized = {
        item.path: item.remote_sha if item.action == "update" else None for item in actionable
    }
    statuses = {
        item.path: ("uploaded" if item.action in ("add", "update") else item.action)
        for item in plan.items
        if item.action != "remote_only"
    }
    precomputed: dict[str, tuple[int, str, str]] = {}
    upload_sizes: dict[str, int] = {}
    upload_shas: dict[str, str] = {}
    with receipt.open_digest_cache(cache_file, dataset_root=dataset_root) as digest_cache:
        staged_memory, expected_sizes = _stage_active_files(
            active,
            stage_memory_budget_bytes=stage_memory_budget_bytes,
            precomputed=precomputed,
            upload_sizes=upload_sizes,
            upload_shas=upload_shas,
            digest_cache=digest_cache,
            cli_output=cli_output,
        )
        staged_in_memory_files = len(staged_memory)
        streamed_on_demand_files = len(active) - staged_in_memory_files
        with receipt.open_upload_state_writer(None, None) as state_writer:
            uploaded_pairs, controller_stats = _upload_staged(
                files=active,
                repo_id=repo_id,
                token=token,
                branch=branch,
                upload_workers=upload_workers,
                authorized=authorized,
                message_prefix="sync",
                precomputed=precomputed,
                upload_sizes=upload_sizes,
                upload_shas=upload_shas,
                staged_memory=staged_memory,
                expected_sizes=expected_sizes,
                digest_cache=digest_cache,
                state_writer=state_writer,
                write_fn=sender,
                cli_output=cli_output,
            )
            receipt_info = _verify_and_receipt(
                repo_id=repo_id,
                token=token,
                branch=branch,
                workers=workers,
                files=files,
                uploaded_pairs=uploaded_pairs,
                upload_sizes=upload_sizes,
                upload_shas=upload_shas,
                precomputed=precomputed,
                statuses=statuses,
                verify_after=verify_after and bool(uploaded_pairs),
                receipt_path=receipt_path,
                extensions=extensions,
                state_writer=state_writer,
            )
        digest_cache_hits = digest_cache.hits
        digest_cache_misses = digest_cache.misses
    telemetry = _telemetry(
        started=started,
        uploaded_pairs=uploaded_pairs,
        upload_sizes=upload_sizes,
        staged_in_memory_files=staged_in_memory_files,
        streamed_on_demand_files=streamed_on_demand_files,
        tree_index_used=False,
        remote_preflight_requests_saved=0,
        digest_cache_hits=digest_cache_hits,
        digest_cache_misses=digest_cache_misses,
        throttle_events=controller_stats["throttleEvents"],
        upload_workers=controller_stats["maxWorkers"],
    )
    return SyncApplyResult(uploaded_pairs, receipt_info, telemetry)
