"""Wave 20: verifiable digest caching and adaptive upload concurrency."""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import client, engine, inspector, receipt


def _count_dual_hash(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    calls: list[Path] = []
    real_dual_hash = receipt.dual_hash_file

    def counted(path: Path, **kwargs: int) -> tuple[int, str, str]:
        calls.append(path)
        return real_dual_hash(path, **kwargs)

    monkeypatch.setattr(receipt, "dual_hash_file", counted)
    return calls


def test_digest_cache_hits_and_stat_invalidations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    first.write_bytes(b"first")
    second.write_bytes(b"second")
    db_path = tmp_path / "state.sqlite3"
    dual_calls = _count_dual_hash(monkeypatch)

    with receipt.open_digest_cache(db_path) as cache:
        expected = {path: cache.get_or_compute(path) for path in (first, second)}
        assert cache.misses == 2 and cache.hits == 0
    assert len(dual_calls) == 2

    with receipt.open_digest_cache(db_path) as cache:
        assert {path: cache.get_or_compute(path) for path in (first, second)} == expected
        assert cache.hits == 2 and cache.misses == 0
    assert len(dual_calls) == 2

    first.write_bytes(b"changed content and size")
    second_stat = second.stat()
    os.utime(
        second,
        ns=(second_stat.st_atime_ns, second_stat.st_mtime_ns + 1_000_000_000),
    )
    with receipt.open_digest_cache(db_path) as cache:
        changed_first = cache.get_or_compute(first)
        changed_second = cache.get_or_compute(second)
        assert cache.hits == 0 and cache.misses == 2
    assert len(dual_calls) == 4
    assert changed_first[1] == receipt.sha256_bytes(first.read_bytes())
    assert changed_second[1] == receipt.sha256_bytes(second.read_bytes())


def test_digest_cache_never_trusts_or_stores_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target.bin"
    target.write_bytes(b"payload")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("file symlinks are unavailable on this platform")
    dual_calls = _count_dual_hash(monkeypatch)
    db_path = tmp_path / "state.db"

    with receipt.open_digest_cache(db_path) as cache:
        cache.get_or_compute(target)
        assert cache.get_or_compute(link) == receipt.dual_hash_file(target)
        assert cache.get_or_compute(link) == receipt.dual_hash_file(target)
        assert cache.hits == 0 and cache.misses == 3
        cache.put(link, 7, "untrusted", "untrusted")

    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT path, sha256 FROM digest_cache").fetchall()
    assert len(rows) == 1
    assert rows[0][1] != "untrusted"
    assert len(dual_calls) == 5


def test_digest_cache_read_only_creates_no_files_or_sidecars(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"payload")
    missing = tmp_path / "missing.sqlite3"

    with receipt.open_digest_cache(missing, read_only=True) as cache:
        assert cache.get_or_compute(source)[1] == receipt.sha256_bytes(b"payload")
        assert cache.misses == 1
    assert not missing.exists()
    assert sorted(path.name for path in tmp_path.iterdir()) == ["source.bin"]

    db_path = tmp_path / "state.sqlite3"
    with receipt.open_digest_cache(db_path) as cache:
        cache.get_or_compute(source)
    before = db_path.read_bytes()
    with receipt.open_digest_cache(db_path, read_only=True) as cache:
        cache.get_or_compute(source)
        assert cache.hits == 1 and cache.misses == 0
    assert db_path.read_bytes() == before
    assert sorted(path.name for path in tmp_path.iterdir()) == ["source.bin", "state.sqlite3"]


def test_digest_cache_coexists_with_upload_state_writer(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"payload")
    db_path = tmp_path / "state.db"
    state = receipt.load_upload_state(db_path, repo_id="Owner/repo", branch="master")

    with receipt.open_upload_state_writer(db_path, state) as writer:
        writer.record("old.bin", sha256="old", size=3)
    with receipt.open_digest_cache(db_path) as cache:
        cache.get_or_compute(source)
    with receipt.open_upload_state_writer(db_path, state) as writer:
        writer.record("new.bin", sha256="new", size=3)

    loaded = receipt.load_upload_state(db_path, repo_id="Owner/repo", branch="master")
    assert set(loaded["completed"]) == {"old.bin", "new.bin"}
    with receipt.open_digest_cache(db_path, read_only=True) as cache:
        cache.get_or_compute(source)
        assert cache.hits == 1 and cache.misses == 0


def test_adaptive_concurrency_throttles_and_ramps_back_up() -> None:
    controller = client.AdaptiveConcurrencyController(max_workers=4, increase_after=2)

    assert controller.on_throttle() == 2
    assert controller.on_throttle() == 1
    assert controller.on_throttle() == 1
    assert controller.on_success() == 1
    assert controller.on_success() == 2
    assert controller.on_success() == 2
    assert controller.on_success() == 3
    assert controller.on_success() == 3
    assert controller.on_success() == 4
    assert controller.on_success() == 4
    assert controller.current_limit == controller.max_workers


def test_in_flight_byte_budget_and_oversized_single_transfer() -> None:
    controller = client.AdaptiveConcurrencyController(max_workers=2, max_in_flight_bytes=10)
    first = controller.acquire(6)
    first.__enter__()
    started = threading.Event()
    entered = threading.Event()
    release = threading.Event()

    def second_transfer() -> None:
        started.set()
        with controller.acquire(6):
            entered.set()
            release.wait(1)

    thread = threading.Thread(target=second_transfer)
    thread.start()
    assert started.wait(1)
    assert not entered.wait(0.05)
    first.__exit__(None, None, None)
    assert entered.wait(1)
    assert controller.active_slots == 1 and controller.in_flight_bytes == 6
    release.set()
    thread.join(1)
    assert not thread.is_alive()
    assert controller.active_slots == 0 and controller.in_flight_bytes == 0

    with controller.acquire(100):
        assert controller.active_slots == 1 and controller.in_flight_bytes == 100
    assert controller.active_slots == 0 and controller.in_flight_bytes == 0


def test_acquire_exception_releases_slot_and_bytes() -> None:
    controller = client.AdaptiveConcurrencyController(max_workers=2, max_in_flight_bytes=10)

    with pytest.raises(RuntimeError, match="boom"):
        with controller.acquire(7):
            raise RuntimeError("boom")
    assert controller.active_slots == 0
    assert controller.in_flight_bytes == 0


def test_rate_limit_gate_notifies_and_unregisters_throttle_listeners() -> None:
    gate = client._RateLimitGate()
    controller = client.AdaptiveConcurrencyController(max_workers=4)
    gate.register_throttle_listener(controller.on_throttle)

    gate.defer(0.01)
    assert controller.current_limit == 2
    gate.defer(0)
    assert controller.current_limit == 2
    gate.unregister_throttle_listener(controller.on_throttle)
    gate.defer(0.01)
    assert controller.current_limit == 2


def test_second_engine_run_uses_only_cached_digests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    files = []
    for index in range(3):
        path = dataset / f"file-{index}.bin"
        path.write_bytes(f"payload-{index}".encode())
        files.append((path, path.name))
    state_path = tmp_path / "state.sqlite3"
    remote: dict[str, bytes] = {}

    def get_contents(_repo: str, path: str, _token: str, **_kwargs: Any) -> Any:
        if path == "":
            return [
                {
                    "path": repo_path,
                    "type": "blob",
                    "sha": client.git_blob_sha(raw),
                    "size": len(raw),
                    "is_lfs": False,
                }
                for repo_path, raw in remote.items()
            ]
        raw = remote.get(path)
        if raw is None:
            return None
        return {"sha": client.git_blob_sha(raw), "size": len(raw), "is_lfs": False}

    def write_file(
        _repo: str,
        repo_path: str,
        data: bytes,
        _token: str,
        _message: str,
        **_kwargs: Any,
    ) -> None:
        remote[repo_path] = data

    monkeypatch.setattr(client, "get_contents", get_contents)
    monkeypatch.setattr(client, "write_file", write_file)
    dual_calls = _count_dual_hash(monkeypatch)

    first = engine.execute_upload_batch(
        files=files,
        repo_id="Owner/repo",
        token="token",
        state_file=state_path,
        dataset_root=dataset,
    )
    assert set(first.uploaded) == {repo_path for _path, repo_path in files}
    assert dual_calls == []

    second = engine.execute_upload_batch(
        files=files,
        repo_id="Owner/repo",
        token="token",
        skip_unchanged=True,
        state_file=state_path,
        dataset_root=dataset,
    )
    assert second.uploaded == []
    assert set(second.statuses.values()) == {"skipped"}
    assert dual_calls == []

    with receipt.open_digest_cache(state_path, read_only=True) as cache:
        for local_path, _repo_path in files:
            cache.get_or_compute(local_path)
        assert cache.hits == len(files) and cache.misses == 0


def test_staging_does_not_cache_pre_read_bytes_under_post_write_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"old")
    state_path = tmp_path / "state.sqlite3"
    remote_blob = client.git_blob_sha(b"old")
    writes: list[bytes] = []
    real_read_bytes = Path.read_bytes
    mutated = False

    def read_then_modify(path: Path) -> bytes:
        nonlocal mutated
        raw = real_read_bytes(path)
        if path == source and not mutated:
            mutated = True
            source.write_bytes(b"new")
            stat = source.stat()
            os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
        return raw

    def preflight(
        _repo: str,
        _token: str,
        pending: list[tuple[Path, str]],
        **kwargs: Any,
    ) -> dict[str, str | None]:
        blob_shas = kwargs["precomputed_blob_shas"]
        return {
            repo_path: (
                inspector.SKIP_UNCHANGED_MARKER
                if blob_shas.get(repo_path) == remote_blob
                else None
            )
            for _local_path, repo_path in pending
        }

    def write_file(
        _repo: str,
        _repo_path: str,
        data: bytes,
        _token: str,
        _message: str,
        **_kwargs: Any,
    ) -> None:
        writes.append(data)

    monkeypatch.setattr(Path, "read_bytes", read_then_modify)
    monkeypatch.setattr(inspector, "preflight_upload_targets", preflight)
    dual_calls = _count_dual_hash(monkeypatch)
    files = [(source, source.name)]

    engine.execute_upload_batch(
        files=files,
        repo_id="Owner/repo",
        token="token",
        state_file=state_path,
        write_fn=write_file,
    )
    assert writes == [b"old"]
    with sqlite3.connect(state_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM digest_cache").fetchone()[0] == 0

    second = engine.execute_upload_batch(
        files=files,
        repo_id="Owner/repo",
        token="token",
        skip_unchanged=True,
        state_file=state_path,
        write_fn=write_file,
    )
    assert second.uploaded == [source.name]
    assert writes == [b"old", b"new"]
    assert dual_calls == [source]


@pytest.mark.parametrize("fail_upload", [False, True])
def test_parallel_engine_uses_controller_and_always_unregisters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_upload: bool
) -> None:
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    files = []
    for name in ("a.bin", "b.bin"):
        path = dataset / name
        path.write_bytes(name.encode())
        files.append((path, name))

    def preflight(
        _repo: str,
        _token: str,
        pending: list[tuple[Path, str]],
        **_kwargs: Any,
    ) -> dict[str, str | None]:
        return {repo_path: None for _local_path, repo_path in pending}

    monkeypatch.setattr(inspector, "preflight_upload_targets", preflight)
    controllers: list[client.AdaptiveConcurrencyController] = []

    class TrackingController(client.AdaptiveConcurrencyController):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            controllers.append(self)

    monkeypatch.setattr(client, "AdaptiveConcurrencyController", TrackingController)

    def write_file(
        _repo: str,
        repo_path: str,
        data: bytes,
        _token: str,
        _message: str,
        **_kwargs: Any,
    ) -> None:
        assert controllers[0].active_slots > 0
        assert controllers[0].in_flight_bytes >= len(data)
        if fail_upload and repo_path == "a.bin":
            raise RuntimeError("simulated upload failure")

    gate = client._RATE_LIMIT_GATE
    listeners_before = set(gate._throttle_listeners)

    def run_upload() -> engine.UploadBatchResult:
        return engine.execute_upload_batch(
            files=files,
            repo_id="Owner/repo",
            token="token",
            upload_workers=4,
            write_fn=write_file,
        )

    if fail_upload:
        with pytest.raises(RuntimeError, match="simulated upload failure"):
            run_upload()
    else:
        assert set(run_upload().uploaded) == {"a.bin", "b.bin"}

    assert len(controllers) == 1
    assert controllers[0].active_slots == 0 and controllers[0].in_flight_bytes == 0
    if not fail_upload:
        assert controllers[0].success_streak == 2
    assert set(gate._throttle_listeners) == listeners_before


def test_digest_cache_handles_unsigned_64bit_inode_and_dev(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "big_ino.bin"
    target.write_bytes(b"ntfs high-bit inode payload")
    db_path = tmp_path / "cache.sqlite3"
    real_lstat = Path.lstat
    high_ino = (1 << 63) + 123456789
    high_dev = (1 << 63) + 99

    class _FakeStat:
        def __init__(self, st: Any) -> None:
            self.st_dev = high_dev
            self.st_ino = high_ino
            self.st_size = st.st_size
            self.st_mtime_ns = st.st_mtime_ns
            self.st_ctime_ns = st.st_ctime_ns
            self.st_mode = st.st_mode

    def fake_lstat(self: Path) -> Any:
        st = real_lstat(self)
        return _FakeStat(st) if self == target else st

    monkeypatch.setattr(Path, "lstat", fake_lstat)

    with receipt.open_digest_cache(db_path) as cache:
        first = cache.get_or_compute(target)
        assert cache.misses == 1 and cache.hits == 0

    with receipt.open_digest_cache(db_path) as cache:
        second = cache.get_or_compute(target)
        assert second == first
        assert cache.hits == 1 and cache.misses == 0
