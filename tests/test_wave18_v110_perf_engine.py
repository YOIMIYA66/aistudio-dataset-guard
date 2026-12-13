"""Wave 18 (v1.1.0): persistent SQLite state writer, remote tree index, and unified engine."""

from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import cli, client, inspector, receipt, snapshot
from aistudio_dataset_guard.exceptions import (
    ManifestAuthError,
    PreflightError,
    RemoteError,
    UsageError,
    VerificationError,
)
from aistudio_dataset_guard.sdk import GuardClient

REPO = "Owner/repo"
BRANCH = "master"
POINTER = (
    b"version https://git-lfs.github.com/spec/v1\n"
    b"oid sha256:" + b"a" * 64 + b"\nsize 123456\n"
)


def _make_dataset(root: Path, names: list[str], *, content: bytes = b'{"k": 1}\n') -> list[Path]:
    root.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    for index, name in enumerate(names):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content * (index + 1))
        created.append(target)
    return created


def _bound(root: Path) -> list[tuple[Path, str]]:
    return snapshot.iter_files(root)


class Remote:
    """In-memory remote whose directory listing mimics the contents API."""

    def __init__(self, files: dict[str, bytes] | None = None) -> None:
        self.files: dict[str, bytes] = dict(files or {})
        self.dirs: set[str] = set()
        self.get_calls: list[str] = []
        self.write_calls: list[str] = []
        self.fail_once: dict[str, bool] = {}

    def get_contents(self, _repo: str, path: str, _token: str, **_kw: object) -> object:
        self.get_calls.append(path)
        if path == "":
            entries: list[dict[str, Any]] = [
                {"path": p, "type": "dir", "sha": "d" * 40} for p in sorted(self.dirs)
            ]
            entries.extend(
                {
                    "path": p,
                    "type": "blob",
                    "sha": client.git_blob_sha(raw),
                    "size": len(raw),
                    "is_lfs": False,
                }
                for p, raw in sorted(self.files.items())
            )
            return entries
        raw = self.files.get(path)
        if raw is None:
            return None
        return {"sha": client.git_blob_sha(raw), "size": len(raw), "is_lfs": False, "content": ""}

    def write_file(self, _repo: str, path: str, data: bytes, _token: str, _msg: str, **_kw: object) -> None:
        if self.fail_once.get(path):
            self.fail_once[path] = False
            raise RemoteError("simulated network drop")
        self.files[path] = data
        self.write_calls.append(path)


# ---------------------------------------------------------------------------
# 1. Persistent single-connection SQLite WAL state writer
# ---------------------------------------------------------------------------


def test_sqlite_writer_persists_500_entries_over_one_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "progress.sqlite3"
    connect_calls: list[Path] = []
    real_connect = receipt._connect_state_db

    def counting_connect(resolved: Path, **kwargs: bool) -> sqlite3.Connection:
        connect_calls.append(resolved)
        return real_connect(resolved, **kwargs)

    monkeypatch.setattr(receipt, "_connect_state_db", counting_connect)
    state = receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH)
    assert not state_path.exists()

    with receipt.open_upload_state_writer(state_path, state) as writer:

        def _record(index: int) -> None:
            writer.record(f"f{index:04d}.bin", sha256=receipt.sha256_bytes(str(index).encode()), size=index)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_record, range(500)))
        writer.record("f0000.bin", error="first attempt failed")
        writer.record("f0000.bin", sha256="retry-digest", size=7)
        writer.record("broken.bin", error="boom")

    assert connect_calls == [state_path.resolve()]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["progress.sqlite3"]

    loaded = receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH)
    assert len(loaded["completed"]) == 500
    assert loaded["completed"]["f0000.bin"] == {"sha256": "retry-digest", "size": 7}
    assert loaded["failed"] == {"broken.bin": "boom"}
    assert loaded["repoId"] == REPO and loaded["branch"] == BRANCH
    assert loaded["updatedAt"] == state["updatedAt"]

    with sqlite3.connect(state_path) as conn:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        assert set(meta) == {"schemaVersion", "repoId", "branch", "updatedAt"}
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_load_upload_state_opens_sqlite_read_only_without_sidecars(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    state_path = tmp_path / "progress.db"
    state = receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH)
    with receipt.open_upload_state_writer(state_path, state) as writer:
        writer.record("a.jsonl", sha256="digest-a", size=10)
        writer.record("b.jsonl", error="failed-b")
    before = state_path.read_bytes()

    # Dry-run style read: no WAL/SHM sidecars, no database mutation, no file creation.
    loaded = receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH, dataset_root=ds)
    assert loaded["completed"] == {"a.jsonl": {"sha256": "digest-a", "size": 10}}
    assert loaded["failed"] == {"b.jsonl": "failed-b"}
    assert state_path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ds", "progress.db"]

    missing = tmp_path / "missing.sqlite3"
    fresh = receipt.load_upload_state(missing, repo_id=REPO, branch=BRANCH)
    assert fresh["completed"] == {} and fresh["failed"] == {}
    assert not missing.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ds", "progress.db"]

    # A writer that crashed before checkpointing leaves a WAL; reads must still see its frames.
    holder = sqlite3.connect(state_path)
    holder.execute("PRAGMA journal_mode=WAL").fetchone()
    with receipt.open_upload_state_writer(state_path, state) as writer:
        writer.record("c.jsonl", sha256="digest-c", size=3)
    assert receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH)["completed"]["c.jsonl"] == {
        "sha256": "digest-c",
        "size": 3,
    }
    holder.close()


@pytest.mark.parametrize("suffix", [".sqlite3", ".db"])
def test_sqlite_state_inside_dataset_root_is_rejected(tmp_path: Path, suffix: str) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "nested").mkdir()
    inside = ds / "nested" / f"progress{suffix}"
    state = {
        "schemaVersion": receipt.STATE_SCHEMA,
        "repoId": REPO,
        "branch": BRANCH,
        "updatedAt": "",
        "completed": {},
        "failed": {},
    }
    with pytest.raises(UsageError):
        receipt.load_upload_state(inside, repo_id=REPO, branch=BRANCH, dataset_root=ds)
    with pytest.raises(UsageError):
        with receipt.open_upload_state_writer(inside, state, dataset_root=ds):
            pass
    assert not inside.exists()

    outside = tmp_path / f"progress{suffix}"
    with receipt.open_upload_state_writer(outside, state, dataset_root=ds) as writer:
        writer.record("a.jsonl", sha256="digest-a", size=1)
    assert outside.exists()

    json_inside = ds / "state.json"
    with receipt.open_upload_state_writer(json_inside, state, dataset_root=ds) as writer:
        writer.record("a.jsonl", sha256="digest-a", size=1)
    assert json_inside.exists()


def test_sqlite_writer_validates_repo_scope_and_dry_run_writes_nothing(tmp_path: Path) -> None:
    state_path = tmp_path / "progress.sqlite3"
    state = receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH)
    with receipt.open_upload_state_writer(state_path, state) as writer:
        writer.record("a.jsonl", sha256="digest-a", size=1)

    with pytest.raises(ManifestAuthError):
        with receipt.open_upload_state_writer(state_path, dict(state, repoId="Other/repo")):
            pass
    with pytest.raises(ManifestAuthError):
        with receipt.open_upload_state_writer(state_path, dict(state, branch="dev")):
            pass

    dry_path = tmp_path / "dry.sqlite3"
    dry_state = receipt.load_upload_state(dry_path, repo_id=REPO, branch=BRANCH)
    with receipt.open_upload_state_writer(dry_path, dry_state, dry_run=True) as writer:
        assert writer.record("a.jsonl", sha256="digest-a", size=1) == dry_path.resolve()
    assert dry_state["completed"] == {"a.jsonl": {"sha256": "digest-a", "size": 1}}
    assert not dry_path.exists()


def test_record_upload_state_entry_remains_compatible_with_sqlite_writer(tmp_path: Path) -> None:
    state_path = tmp_path / "legacy.sqlite3"
    state = receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH)
    receipt.record_upload_state_entry(state_path, state, "a.jsonl", sha256="digest-a", size=1)
    with receipt.open_upload_state_writer(state_path, state) as writer:
        writer.record("b.jsonl", sha256="digest-b", size=2)
    receipt.record_upload_state_entry(state_path, state, "c.jsonl", error="late failure")
    loaded = receipt.load_upload_state(state_path, repo_id=REPO, branch=BRANCH)
    assert set(loaded["completed"]) == {"a.jsonl", "b.jsonl"}
    assert loaded["failed"] == {"c.jsonl": "late failure"}


# ---------------------------------------------------------------------------
# 2. client.list_repo_tree_index
# ---------------------------------------------------------------------------


def test_list_repo_tree_index_builds_nested_index_with_cycle_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    listings = {
        "": [{"path": "README.md", "type": "blob", "sha": "r1", "size": 3, "is_lfs": False},
             {"path": "data", "type": "dir", "sha": "d1"}],
        "data": [{"path": "data/train.bin", "type": "blob", "sha": "t1", "size": 9, "is_lfs": True},
                 {"path": "data/nested", "type": "dir", "sha": "d2"},
                 {"path": "data", "type": "dir", "sha": "d1"}],
        "data/nested": [{"path": "data/nested", "type": "dir", "sha": "d2"},
                        {"path": "data/nested/deep.csv", "type": "blob", "sha": "n1"}],
    }
    calls: list[str] = []

    def fake_get(_repo: str, path: str, _token: str, **_kw: object) -> object:
        calls.append(path)
        return listings[path]

    monkeypatch.setattr(client, "get_contents", fake_get)
    index = client.list_repo_tree_index(REPO, "tok")
    assert index == {
        "README.md": {"path": "README.md", "sha": "r1", "size": 3, "is_lfs": False, "type": "blob"},
        "data": {"path": "data", "sha": "d1", "size": None, "is_lfs": None, "type": "dir"},
        "data/train.bin": {"path": "data/train.bin", "sha": "t1", "size": 9, "is_lfs": True, "type": "blob"},
        "data/nested": {"path": "data/nested", "sha": "d2", "size": None, "is_lfs": None, "type": "dir"},
        "data/nested/deep.csv": {
            "path": "data/nested/deep.csv",
            "sha": "n1",
            "size": None,
            "is_lfs": None,
            "type": "blob",
        },
    }
    assert sorted(calls) == ["", "data", "data/nested"]

    # list_repo_file_entries keeps its list[dict[str, str]] contract.
    entries = client.list_repo_file_entries(REPO, "tok")
    assert entries == [
        {"path": "README.md", "sha": "r1"},
        {"path": "data/train.bin", "sha": "t1"},
        {"path": "data/nested/deep.csv", "sha": "n1"},
    ]


@pytest.mark.parametrize("root_response", [None, {"path": "a.bin", "sha": "s1"}])
def test_list_repo_tree_index_returns_none_for_non_directory_root(
    monkeypatch: pytest.MonkeyPatch, root_response: object
) -> None:
    monkeypatch.setattr(client, "get_contents", lambda *_a, **_k: root_response)
    assert client.list_repo_tree_index(REPO, "tok") is None


# ---------------------------------------------------------------------------
# 3. Directory-index fast path: preflight, resumed skips, verification
# ---------------------------------------------------------------------------


def _flat_batch(root: Path, count: int) -> list[tuple[Path, str]]:
    return [(path, path.name) for path in _make_dataset(root, [f"f{i:02d}.bin" for i in range(count)])]


def test_preflight_uses_tree_index_for_large_flat_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    files = _flat_batch(ds, 20)
    precomputed = inspector.precompute_local_digests(files, workers=3)
    assert set(precomputed) == {repo_path for _lp, repo_path in files}
    remote = Remote()
    monkeypatch.setattr(client, "get_contents", remote.get_contents)
    blob_calls: list[Path] = []
    monkeypatch.setattr(client, "git_blob_sha_file", lambda p, **_k: blob_calls.append(p) or "")

    authorized = inspector.preflight_upload_targets(
        REPO, "tok", files, False, skip_unchanged=True,
        precomputed_blob_shas={rp: v[2] for rp, v in precomputed.items()},
    )
    assert remote.get_calls == [""]
    assert authorized == {repo_path: None for _lp, repo_path in files}
    assert blob_calls == []

    # Every file now exists remotely with identical content -> all skipped from the index.
    remote.files = {repo_path: local_path.read_bytes() for local_path, repo_path in files}
    remote.get_calls.clear()
    capsys_out: list[str] = []

    def _capture(message: str) -> None:
        capsys_out.append(message)

    monkeypatch.setattr("aistudio_dataset_guard.reporters.line", _capture)
    authorized = inspector.preflight_upload_targets(
        REPO, "tok", files, False, skip_unchanged=True,
        precomputed_blob_shas={rp: v[2] for rp, v in precomputed.items()},
    )
    assert remote.get_calls == [""]
    assert blob_calls == []
    assert set(authorized.values()) == {inspector.SKIP_UNCHANGED_MARKER}
    assert sum(line.startswith("SKIPPED_UNCHANGED\t") for line in capsys_out) == 20

    # Below the threshold the index is only used when the caller supplies it.
    remote.get_calls.clear()
    small = files[:2]
    remote.files = {"f00.bin": b"stale"}
    authorized = inspector.preflight_upload_targets(
        REPO, "tok", small, True, remote_tree_index=client.list_repo_tree_index(REPO, "tok")
    )
    assert remote.get_calls == [""]
    assert authorized == {"f00.bin": client.git_blob_sha(b"stale"), "f01.bin": None}


def test_preflight_tree_index_still_blocks_collisions_and_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    files = _flat_batch(ds, 20)
    remote = Remote()
    remote.dirs.add("f03.bin")
    remote.files["f04.bin"] = b"remote bytes"
    monkeypatch.setattr(client, "get_contents", remote.get_contents)

    with pytest.raises(PreflightError, match="directory"):
        inspector.preflight_upload_targets(REPO, "tok", files, False)
    remote.dirs.clear()
    with pytest.raises(PreflightError, match="already exists"):
        inspector.preflight_upload_targets(REPO, "tok", files, False)
    remote.files = {repo_path: local_path.read_bytes() for local_path, repo_path in files}
    remote.files["f04.bin"] = b"remote bytes"
    with pytest.raises(PreflightError, match="changed"):
        inspector.preflight_upload_targets(REPO, "tok", files, True, expected_remote_sha="deadbeef")
    assert remote.get_calls.count("") == 3
    assert [path for path in remote.get_calls if path] == ["f03.bin"]

    remote_sha = client.git_blob_sha(b"remote bytes")
    authorized = inspector.preflight_upload_targets(
        REPO, "tok", files[4:5], True, expected_remote_sha=remote_sha,
        remote_tree_index=client.list_repo_tree_index(REPO, "tok"),
    )
    assert authorized == {"f04.bin": remote_sha}


def test_resolve_resumed_skips_uses_tree_index_and_rejects_pointers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    _make_dataset(ds, [f"f{i:02d}.bin" for i in range(20)])
    (ds / "pointer.bin").write_bytes(POINTER)
    files = _bound(ds)
    remote = Remote({repo_path: local_path.read_bytes() for local_path, repo_path in files})
    monkeypatch.setattr(client, "get_contents", remote.get_contents)
    digests = inspector.precompute_local_digests(files)
    candidates = [(local_path, repo_path, digests[repo_path][2]) for local_path, repo_path in files]

    skipped = inspector.resolve_resumed_skips(REPO, "tok", candidates)
    assert remote.get_calls == [""]
    assert skipped == {repo_path for _lp, repo_path in files if repo_path != "pointer.bin"}

    remote.get_calls.clear()
    remote.files["f07.bin"] = b"tampered"
    skipped = inspector.resolve_resumed_skips(REPO, "tok", candidates)
    assert remote.get_calls == [""]
    assert len(skipped) == 19 and "f07.bin" not in skipped

    # The remote copy of the pointer matches its blob SHA exactly; it must still never skip.
    assert "pointer.bin" not in skipped


def test_resolve_resumed_skips_falls_back_per_file_without_tree_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    _flat_batch(ds, 10)
    files = _bound(ds)
    remote = Remote({repo_path: local_path.read_bytes() for local_path, repo_path in files})
    monkeypatch.setattr(
        client, "get_contents", lambda _r, p, _t, **_k: None if p == "" else remote.get_contents("r", p, "t")
    )
    digests = inspector.precompute_local_digests(files)
    candidates = [(local_path, repo_path, digests[repo_path][2]) for local_path, repo_path in files]

    skipped = inspector.resolve_resumed_skips(REPO, "tok", candidates)
    assert len(skipped) == 10
    assert len(remote.get_calls) == 10 and "" not in remote.get_calls


def test_verify_files_uses_tree_index_and_falls_back_for_mismatches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    files = _flat_batch(ds, 20)
    remote = Remote({repo_path: local_path.read_bytes() for local_path, repo_path in files})
    remote.files["f11.bin"] = b"tampered"
    del remote.files["f12.bin"]
    monkeypatch.setattr(client, "get_contents", remote.get_contents)
    expected_sizes = {repo_path: local_path.stat().st_size for local_path, repo_path in files}
    expected_shas = {repo_path: client.git_blob_sha(local_path.read_bytes()) for local_path, repo_path in files}
    failed: list[str] = []
    capsys.readouterr()

    failures = inspector.verify_files(
        REPO, files, "tok", expected_sizes=expected_sizes, expected_shas=expected_shas,
        failed_paths=failed, use_tree_index=True,
    )
    out = capsys.readouterr().out
    assert failures == 2
    assert failed == ["f11.bin", "f12.bin"]
    # One directory listing plus per-file fallback only for the two mismatched files.
    assert remote.get_calls.count("") == 1
    assert [path for path in remote.get_calls if path] == ["f11.bin", "f12.bin"]
    assert sum(line.startswith("OK\t") for line in out.splitlines()) == 18
    assert "OK\tf00.bin\tlocal=9\tremote=9\tis_lfs=False\tpointer=False\tsha_match=True" in out
    assert "BAD\tf11.bin" in out and "BAD\tf12.bin\tmissing" in out


# ---------------------------------------------------------------------------
# 4. Single-pass digest reuse through the unified engine
# ---------------------------------------------------------------------------


def _count_hashing(monkeypatch: pytest.MonkeyPatch) -> tuple[list[Path], list[Path]]:
    dual_calls: list[Path] = []
    blob_calls: list[Path] = []
    real_dual = receipt.dual_hash_file
    real_blob = client.git_blob_sha_file

    def dual(path: Path, **kwargs: int) -> tuple[int, str, str]:
        dual_calls.append(path)
        return real_dual(path, **kwargs)

    def blob(path: Path, **kwargs: int) -> str:
        blob_calls.append(path)
        return real_blob(path, **kwargs)

    monkeypatch.setattr(receipt, "dual_hash_file", dual)
    monkeypatch.setattr(client, "git_blob_sha_file", blob)
    return dual_calls, blob_calls


def test_engine_hashes_each_file_once_for_state_skip_and_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    _make_dataset(ds, [f"f{i:02d}.bin" for i in range(10)])
    state_file = tmp_path / "state.json"
    receipt_path = tmp_path / "receipt.json"
    remote = Remote()
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok")
    monkeypatch.setattr(client, "get_contents", remote.get_contents)
    monkeypatch.setattr(client, "write_file", remote.write_file)
    dual_calls, blob_calls = _count_hashing(monkeypatch)

    cli.main([
        "upload", str(ds), "--repo-id", REPO, "--state-file", str(state_file),
        "--receipt", str(receipt_path), "--skip-unchanged",
    ])
    assert len(dual_calls) == 10 and blob_calls == []
    assert remote.get_calls == [""] and len(remote.write_calls) == 10
    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert len(state["completed"]) == 10 and state["failed"] == {}

    capsys.readouterr()
    second = GuardClient(REPO, token="tok")
    second.upload(ds, state_file=state_file, skip_unchanged=True, receipt_path=receipt_path, resume=True)
    assert len(dual_calls) == 20 and blob_calls == []
    assert len(remote.write_calls) == 10
    assert len(json.loads(state_file.read_text(encoding="utf-8"))["completed"]) == 10


# ---------------------------------------------------------------------------
# 5. CLI / SDK parity on the shared engine
# ---------------------------------------------------------------------------


def _run_cli_upload(args: list[str]) -> None:
    cli.main(["upload", *args, "--repo-id", REPO])


def test_cli_and_sdk_share_state_eviction_and_lfs_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    _make_dataset(ds, ["a.jsonl", "b.jsonl", "c.jsonl"])
    pointer = tmp_path / "pointer.bin"
    pointer.write_bytes(POINTER)
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok")
    remote_seed = {repo_path: local_path.read_bytes() for local_path, repo_path in _bound(ds)}

    def _fresh_remote() -> Remote:
        remote = Remote(dict(remote_seed))
        remote.fail_once["b.jsonl"] = True
        monkeypatch.setattr(client, "get_contents", remote.get_contents)
        monkeypatch.setattr(client, "write_file", remote.write_file)
        return remote

    states: dict[str, dict[str, Any]] = {}
    uploads: dict[str, list[str]] = {}

    cli_state_file = tmp_path / "state-cli.json"
    cli_remote = _fresh_remote()
    with pytest.raises(SystemExit) as exc_info:
        _run_cli_upload([str(ds), "--state-file", str(cli_state_file), "--overwrite-existing"])
    assert exc_info.value.code == RemoteError.exit_code
    states["cli"] = json.loads(cli_state_file.read_text(encoding="utf-8"))
    uploads["cli"] = list(cli_remote.write_calls)

    sdk_state_file = tmp_path / "state-sdk.json"
    sdk_remote = _fresh_remote()
    with pytest.raises(RemoteError):
        GuardClient(REPO, token="tok").upload(ds, state_file=sdk_state_file, overwrite_existing=True)
    states["sdk"] = json.loads(sdk_state_file.read_text(encoding="utf-8"))
    uploads["sdk"] = list(sdk_remote.write_calls)

    for state in states.values():
        assert set(state["completed"]) == {"a.jsonl"}
        assert state["failed"]["b.jsonl"] == "simulated network drop"
    assert {k: v for k, v in states["cli"].items() if k != "updatedAt"} == {
        k: v for k, v in states["sdk"].items() if k != "updatedAt"
    }
    assert uploads["cli"] == uploads["sdk"] == ["a.jsonl"]

    # Parallel uploads may finish in-flight siblings after one fails; state must track exactly them.
    parallel_state_file = tmp_path / "state-parallel.json"
    parallel_remote = _fresh_remote()
    with pytest.raises(RemoteError):
        GuardClient(REPO, token="tok").upload(
            ds, state_file=parallel_state_file, overwrite_existing=True, upload_workers=3
        )
    parallel_state = json.loads(parallel_state_file.read_text(encoding="utf-8"))
    assert "b.jsonl" in parallel_state["failed"]
    assert sorted(parallel_state["completed"]) == sorted(parallel_remote.write_calls)
    assert set(parallel_state["completed"]) <= {"a.jsonl", "c.jsonl"}

    # Local LFS pointers are blocked before any remote write in both front-ends.
    clean_remote = Remote()
    monkeypatch.setattr(client, "get_contents", clean_remote.get_contents)
    monkeypatch.setattr(client, "write_file", clean_remote.write_file)
    with pytest.raises(SystemExit) as cli_exc:
        _run_cli_upload([str(pointer), "--path-in-repo", "pointer.bin"])
    assert cli_exc.value.code == PreflightError.exit_code
    with pytest.raises(PreflightError):
        GuardClient(REPO, token="tok").upload(pointer, path_in_repo="pointer.bin")
    assert clean_remote.write_calls == []


def test_cli_and_sdk_verify_through_tree_index_and_emit_same_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    _make_dataset(ds, [f"f{i:02d}.bin" for i in range(10)])
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok")

    receipts: dict[str, list[dict[str, Any]]] = {}
    for mode in ("cli", "sdk"):
        receipt_path = tmp_path / f"receipt-{mode}.json"
        remote = Remote()
        monkeypatch.setattr(client, "get_contents", remote.get_contents)
        monkeypatch.setattr(client, "write_file", remote.write_file)
        capsys.readouterr()
        if mode == "cli":
            _run_cli_upload([str(ds), "--verify", "--receipt", str(receipt_path)])
        else:
            uploaded = GuardClient(REPO, token="tok").upload(
                ds, verify_after=True, receipt_path=receipt_path, upload_workers=2
            )
            assert uploaded == [f"f{i:02d}.bin" for i in range(10)]
        out = capsys.readouterr().out
        assert sum(line.startswith("OK\tf") for line in out.splitlines()) == 10
        assert "BAD\t" not in out
        # One preflight listing and one verification listing; never a per-file GET.
        assert remote.get_calls.count("") == 2 and len(remote.get_calls) == 2
        receipts[mode] = json.loads(receipt_path.read_text(encoding="utf-8"))["files"]
    assert receipts["cli"] == receipts["sdk"]
    assert all(entry["status"] == "uploaded" for entry in receipts["cli"])

    # A tampered remote blob still fails verification loudly through the shared engine.
    tampered = Remote()

    def write_then_corrupt(_repo: str, path: str, data: bytes, _token: str, _msg: str, **_kw: object) -> None:
        tampered.files[path] = b"tampered" if path == "f05.bin" else data

    monkeypatch.setattr(client, "get_contents", tampered.get_contents)
    monkeypatch.setattr(client, "write_file", write_then_corrupt)
    with pytest.raises(SystemExit) as exc_info:
        _run_cli_upload([str(ds), "--verify"])
    assert exc_info.value.code == VerificationError.exit_code
    tampered.files.clear()
    with pytest.raises(VerificationError):
        GuardClient(REPO, token="tok").upload(ds, verify_after=True)


def test_cli_verify_evicts_failed_paths_from_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    _make_dataset(ds, ["a.jsonl", "b.jsonl"])
    state_file = tmp_path / "state.json"
    remote = Remote()
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok")

    def write_then_corrupt(_repo: str, path: str, data: bytes, _token: str, _msg: str, **_kw: object) -> None:
        remote.files[path] = b"corrupted" if path == "b.jsonl" else data

    monkeypatch.setattr(client, "get_contents", remote.get_contents)
    monkeypatch.setattr(client, "write_file", write_then_corrupt)
    with pytest.raises(SystemExit) as exc_info:
        _run_cli_upload([str(ds), "--verify", "--state-file", str(state_file)])
    assert exc_info.value.code == VerificationError.exit_code
    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert set(state["completed"]) == {"a.jsonl"}
    assert state["failed"] == {"b.jsonl": "post-upload verification failed"}
    assert "BAD\tb.jsonl" in capsys.readouterr().out


def test_cli_dry_run_never_touches_state_or_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    _flat_batch(ds, 10)
    state_file = tmp_path / "state.sqlite3"
    remote = Remote()
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok")
    monkeypatch.setattr(client, "get_contents", remote.get_contents)
    monkeypatch.setattr(client, "write_file", remote.write_file)

    cli.main(["upload", str(ds), "--repo-id", REPO, "--dry-run", "--state-file", str(state_file), "--resume"])
    out = capsys.readouterr().out
    assert out.count("WOULD_UPLOAD\t") == 10
    assert not state_file.exists() and remote.write_calls == []
    assert GuardClient(REPO, token="tok").upload(ds, dry_run=True, state_file=state_file, resume=True) == [
        f"f{i:02d}.bin" for i in range(10)
    ]
    assert not state_file.exists()
