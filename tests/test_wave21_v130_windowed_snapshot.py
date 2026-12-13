"""Wave 21: bounded staging, snapshot syscall reuse, and upload telemetry."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from aistudio_dataset_guard import client, engine, inspector, lfs, models, receipt, snapshot
from aistudio_dataset_guard.exceptions import PreflightError, SnapshotDriftError

REPO = "Owner/repo"
POINTER = (
    b"version https://git-lfs.github.com/spec/v1\n"
    b"oid sha256:" + b"a" * 64 + b"\nsize 123456\n"
)


def _bound_dataset(root: Path, contents: dict[str, bytes]) -> list[tuple[Path, str]]:
    root.mkdir()
    for name, raw in contents.items():
        (root / name).write_bytes(raw)
    return snapshot.iter_files(root)


def _allow_all_preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        inspector,
        "preflight_upload_targets",
        lambda _repo, _token, pending, **_kwargs: {
            repo_path: None for _local_path, repo_path in pending
        },
    )


def _capture_verified_writes(
    monkeypatch: pytest.MonkeyPatch,
    uploaded: dict[str, bytes],
) -> None:
    def get_contents(_repo: str, path: str, _token: str, **_kwargs: Any) -> dict[str, Any]:
        raw = uploaded[path]
        return {
            "sha": client.git_blob_sha(raw),
            "size": len(raw),
            "is_lfs": False,
            "content": "",
        }

    monkeypatch.setattr(client, "get_contents", get_contents)
    monkeypatch.setattr(lfs, "verify_lfs_rules", lambda *_args, **_kwargs: True)


def _assert_receipt(receipt_path: Path, contents: dict[str, bytes]) -> None:
    payload = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert [
        (entry["path"], entry["size"], entry["sha256"], entry["gitBlobSha"])
        for entry in payload["files"]
    ] == [
        (name, len(raw), receipt.sha256_bytes(raw), client.git_blob_sha(raw))
        for name, raw in sorted(contents.items())
    ]


@pytest.mark.parametrize("upload_workers", [1, 4])
def test_windowed_upload_streams_overflow_without_tempfile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    upload_workers: int,
) -> None:
    contents = {"a.bin": b"a" * 600, "b.bin": b"b" * 900, "c.bin": b"c" * 100}
    files = _bound_dataset(tmp_path / "dataset", contents)
    _allow_all_preflight(monkeypatch)
    uploaded: dict[str, bytes] = {}
    _capture_verified_writes(monkeypatch, uploaded)

    def no_spool(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("whole-batch temporary spooling is forbidden")

    monkeypatch.setattr(tempfile, "SpooledTemporaryFile", no_spool)
    receipt_path = tmp_path / "receipt.json"
    result = engine.execute_upload_batch(
        files=files,
        repo_id=REPO,
        token="token",
        upload_workers=upload_workers,
        verify_after=True,
        receipt_path=receipt_path,
        write_fn=lambda *args, **kwargs: _write_via_capture(uploaded, *args, **kwargs),
        stage_memory_budget_bytes=1024,
    )

    assert uploaded == contents
    assert set(result.uploaded) == set(contents)
    assert result.telemetry is not None
    assert result.telemetry["stagedInMemoryFiles"] == 2
    assert result.telemetry["streamedOnDemandFiles"] == 1
    assert result.telemetry["uploadedBytes"] == sum(map(len, contents.values()))
    _assert_receipt(receipt_path, contents)


def _write_via_capture(
    uploaded: dict[str, bytes],
    _repo: str,
    repo_path: str,
    data: bytes,
    _token: str,
    _message: str,
    **_kwargs: Any,
) -> None:
    uploaded[repo_path] = data


@pytest.mark.parametrize("upload_workers", [1, 4])
def test_windowed_sync_streams_identical_bytes_and_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    upload_workers: int,
) -> None:
    contents = {"a.bin": b"a" * 600, "b.bin": b"b" * 900, "c.bin": b"c" * 100}
    files = _bound_dataset(tmp_path / "dataset", contents)
    uploaded: dict[str, bytes] = {}
    _capture_verified_writes(monkeypatch, uploaded)
    plan = models.SyncPlan(
        repo_id=REPO,
        branch="master",
        items=[
            models.SyncItem(
                path=name,
                action="add",
                local_sha=client.git_blob_sha(raw),
                remote_sha=None,
                size=len(raw),
            )
            for name, raw in contents.items()
        ],
    )
    receipt_path = tmp_path / "sync-receipt.json"

    result = engine.execute_sync_apply(
        plan=plan,
        files=files,
        repo_id=REPO,
        token="token",
        upload_workers=upload_workers,
        verify_after=True,
        receipt_path=receipt_path,
        write_fn=lambda *args, **kwargs: _write_via_capture(uploaded, *args, **kwargs),
        stage_memory_budget_bytes=1024,
        cache_file=tmp_path / "sync-cache.db",
    )

    assert uploaded == contents
    assert {repo_path for _local_path, repo_path in result.uploaded_pairs} == set(contents)
    assert result.telemetry is not None
    assert result.telemetry["stagedInMemoryFiles"] == 2
    assert result.telemetry["streamedOnDemandFiles"] == 1
    _assert_receipt(receipt_path, contents)


def test_deferred_drift_is_blocked_before_lfs_removal_or_first_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _bound_dataset(tmp_path / "dataset", {"a.bin": b"a" * 100, "z.bin": b"z" * 1000})
    _allow_all_preflight(monkeypatch)
    deferred = files[-1][0]
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"tampered")
    os.replace(replacement, deferred)
    writes: list[str] = []
    removals: list[set[str]] = []

    with pytest.raises(SnapshotDriftError):
        engine.execute_upload_batch(
            files=files,
            repo_id=REPO,
            token="token",
            write_fn=lambda *_args, **_kwargs: writes.append("called"),
            remove_lfs_rules=lambda exts: removals.append(exts) or [],
            stage_memory_budget_bytes=1024,
        )

    assert writes == []
    assert removals == []


def test_deferred_lfs_pointer_is_blocked_before_first_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _bound_dataset(tmp_path / "dataset", {"a.bin": b"safe", "z.bin": POINTER})
    _allow_all_preflight(monkeypatch)
    writes: list[str] = []

    with pytest.raises(PreflightError):
        engine.execute_upload_batch(
            files=files,
            repo_id=REPO,
            token="token",
            write_fn=lambda *_args, **_kwargs: writes.append("called"),
            stage_memory_budget_bytes=32,
        )

    assert writes == []


def test_mid_upload_deferred_drift_never_sends_tampered_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _bound_dataset(tmp_path / "dataset", {"a.bin": b"a" * 100, "z.bin": b"z" * 1000})
    _allow_all_preflight(monkeypatch)
    writes: dict[str, bytes] = {}

    def write(
        _repo: str,
        repo_path: str,
        data: bytes,
        _token: str,
        _message: str,
        **_kwargs: Any,
    ) -> None:
        writes[repo_path] = data
        if repo_path == "a.bin":
            replacement = tmp_path / "replacement"
            replacement.write_bytes(b"tampered")
            os.replace(replacement, files[-1][0])

    with pytest.raises(SnapshotDriftError):
        engine.execute_upload_batch(
            files=files,
            repo_id=REPO,
            token="token",
            write_fn=write,
            stage_memory_budget_bytes=1024,
        )

    assert writes == {"a.bin": b"a" * 100}


def test_snapshot_stat_reuse_blocks_links_and_reduces_lstat_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024, raising=False)
    assert snapshot._is_link_or_reparse_stat(SimpleNamespace(st_mode=stat.S_IFLNK))
    assert snapshot._is_link_or_reparse_stat(
        SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=1024)
    )
    assert not snapshot._is_link_or_reparse_stat(
        SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0)
    )

    source = tmp_path / "source.bin"
    source.write_bytes(b"payload")
    real_lstat = Path.lstat
    calls: list[Path] = []

    def counted_lstat(path: Path) -> os.stat_result:
        if path == source:
            calls.append(path)
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", counted_lstat)
    files = snapshot.iter_files(tmp_path)
    assert len(calls) <= 2
    bound = files[0][0]
    before_read = len(calls)
    assert bound.read_bytes() == b"payload"
    assert len(calls) - before_read == 3
    assert snapshot.bound_file_size(bound) == 7
    assert len(calls) - before_read == 3


def test_aimd_stats_and_batch_telemetry() -> None:
    controller = client.AdaptiveConcurrencyController(max_workers=4, max_in_flight_bytes=123)
    controller.on_throttle()
    controller.on_throttle()
    controller.on_success()
    assert controller.stats() == {
        "maxWorkers": 4,
        "currentLimit": 1,
        "minLimitObserved": 1,
        "throttleEvents": 2,
        "maxInFlightBytes": 123,
    }


def test_batch_telemetry_reports_tree_cache_throttle_and_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contents = {f"file-{index}.bin": bytes([index]) * 20 for index in range(8)}
    files = _bound_dataset(tmp_path / "dataset", contents)
    cache_file = tmp_path / "cache.db"
    with receipt.open_digest_cache(cache_file) as cache:
        for local_path, _repo_path in files:
            cache.get_or_compute(local_path)

    _allow_all_preflight(monkeypatch)
    monkeypatch.setattr(client, "list_repo_tree_index", lambda *_args, **_kwargs: {})
    controllers: list[client.AdaptiveConcurrencyController] = []

    class TrackingController(client.AdaptiveConcurrencyController):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            controllers.append(self)

    monkeypatch.setattr(client, "AdaptiveConcurrencyController", TrackingController)
    uploaded: dict[str, bytes] = {}
    throttle_lock = threading.Lock()
    throttled = False

    def write(
        _repo: str,
        repo_path: str,
        data: bytes,
        _token: str,
        _message: str,
        **_kwargs: Any,
    ) -> None:
        nonlocal throttled
        with throttle_lock:
            if not throttled:
                controllers[0].on_throttle()
                throttled = True
            uploaded[repo_path] = data

    result = engine.execute_upload_batch(
        files=files,
        repo_id=REPO,
        token="token",
        skip_unchanged=True,
        cache_file=cache_file,
        dataset_root=tmp_path / "dataset",
        upload_workers=4,
        write_fn=write,
    )

    assert uploaded == contents
    assert result.telemetry is not None
    assert result.telemetry["treeIndexUsed"] is True
    assert result.telemetry["remotePreflightRequestsSaved"] == 8
    assert result.telemetry["digestCacheHits"] == 8
    assert result.telemetry["digestCacheMisses"] == 0
    assert result.telemetry["throttleEvents"] == 1
    assert result.telemetry["uploadWorkers"] == 4
    assert result.telemetry["uploadedBytes"] == sum(map(len, contents.values()))
