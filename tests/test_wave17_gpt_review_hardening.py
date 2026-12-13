"""Wave 17 tests: GPT-review pre-v1.0.0 release correctness and performance hardening."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from aistudio_dataset_guard import (
    GuardClient,
    cli,
    client,
    config,
    inspector,
    pipeline,
    profiler,
    receipt,
    security,
)
from aistudio_dataset_guard.exceptions import (
    ManifestAuthError,
    PreflightError,
    VerificationError,
)

LFS_POINTER = (
    b"version https://git-lfs.github.com/spec/v1\n"
    b"oid sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    b"size 12345\n"
)


def test_all_four_upload_paths_block_local_lfs_pointer_with_zero_writes(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a_good.jsonl").write_bytes(b'{"ok": true}\n')
    (ds / "b_ptr.jsonl").write_bytes(LFS_POINTER)

    # 1. CLI upload
    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "get_contents", return_value=None),
        patch.object(client, "write_file") as write_file,
        pytest.raises(SystemExit) as exc_info,
    ):
        cli.main(["upload", str(ds), "--repo-id", "Owner/repo"])
    assert exc_info.value.code == PreflightError.exit_code
    write_file.assert_not_called()

    # 2. CLI sync --apply
    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "list_repo_file_entries", return_value=[]),
        patch.object(client, "write_file") as write_file,
        pytest.raises(SystemExit) as exc_info,
    ):
        cli.main(["sync", str(ds), "--repo-id", "Owner/repo", "--apply"])
    assert exc_info.value.code == PreflightError.exit_code
    write_file.assert_not_called()

    # 3. SDK upload
    guard = GuardClient("Owner/repo", token="tok")
    with (
        patch.object(client, "get_contents", return_value=None),
        patch.object(client, "write_file") as write_file,
        pytest.raises(PreflightError, match="Git LFS pointer"),
    ):
        guard.upload(ds, verify_after=False)
    write_file.assert_not_called()

    # 4. SDK sync(apply=True)
    with (
        patch.object(client, "list_repo_file_entries", return_value=[]),
        patch.object(client, "write_file") as write_file,
        pytest.raises(PreflightError, match="Git LFS pointer"),
    ):
        guard.sync(ds, apply=True, verify_after=False)
    write_file.assert_not_called()


def test_resume_verifies_remote_blob_and_reuploads_missing_or_blocks_drift(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    target = ds / "a.jsonl"
    raw = b'{"a": 1}\n'
    target.write_bytes(raw)
    state_file = tmp_path / "state.json"

    # Seed local state claiming a.jsonl is completed
    state = receipt.load_upload_state(state_file, repo_id="Owner/repo", branch="master")
    receipt.record_upload_state_entry(
        state_file, state, "a.jsonl", sha256=receipt.sha256_bytes(raw), size=len(raw)
    )

    # Case A: remote is empty -> SDK resume=True must NOT skip; it uploads a.jsonl
    remote_store: dict[str, bytes] = {}

    def fake_get(_repo: str, path: str, _tok: str, **_kw: object) -> object:
        if path == ".gitattributes":
            return None
        b = remote_store.get(path)
        if b is None:
            return None
        return {"sha": client.git_blob_sha(b), "size": len(b), "is_lfs": False, "content": ""}

    def fake_write(_repo: str, path: str, data: bytes, _tok: str, _msg: str, **_kw: object) -> None:
        remote_store[path] = data

    guard = GuardClient("Owner/repo", token="tok")
    with (
        patch.object(client, "get_contents", side_effect=fake_get),
        patch.object(client, "write_file", side_effect=fake_write),
    ):
        uploaded = guard.upload(ds, resume=True, verify_after=True, state_file=state_file)
    assert uploaded == ["a.jsonl"]
    assert remote_store["a.jsonl"] == raw

    # Case B: remote content drifted (different SHA) -> resume=True enters conflict preflight
    remote_store["a.jsonl"] = b'{"a": 9}\n'
    with (
        patch.object(client, "get_contents", side_effect=fake_get),
        patch.object(client, "write_file") as write_file,
        pytest.raises(PreflightError, match="already exists"),
    ):
        guard.upload(ds, resume=True, verify_after=True, state_file=state_file)
    write_file.assert_not_called()


def test_verify_rejects_same_size_different_sha_and_receipt_uses_sent_snapshot(
    tmp_path: Path,
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    f = ds / "a.jsonl"
    sent_bytes = b'{"v": 1}\n'
    mutated_bytes = b'{"v": 9}\n'
    f.write_bytes(sent_bytes)

    # 1. verify_files (workers=1 and workers=2) must fail on same-size different-SHA remote blob
    wrong_remote = {
        "sha": client.git_blob_sha(mutated_bytes),
        "size": len(sent_bytes),
        "is_lfs": False,
        "content": "",
    }
    expected_sizes = {"a.jsonl": len(sent_bytes)}
    expected_shas = {"a.jsonl": client.git_blob_sha(sent_bytes)}
    with patch.object(client, "get_contents", return_value=wrong_remote):
        assert (
            inspector.verify_files(
                "Owner/repo",
                [(f, "a.jsonl")],
                "tok",
                expected_sizes=expected_sizes,
                expected_shas=expected_shas,
                workers=1,
            )
            == 1
        )
        assert (
            inspector.verify_files(
                "Owner/repo",
                [(f, "a.jsonl"), (f, "a.jsonl")],
                "tok",
                expected_sizes=expected_sizes,
                expected_shas=expected_shas,
                workers=2,
            )
            == 2
        )

    # 2. Receipt records sent snapshot digest even if local file changes right after write_file
    receipt_path = tmp_path / "receipt.json"

    def mutate_after_write(_repo: str, _path: str, _data: bytes, _tok: str, _msg: str, **_kw: object) -> None:
        f.write_bytes(mutated_bytes)

    def good_remote(_repo: str, path: str, _tok: str, **_kw: object) -> object:
        if path == ".gitattributes":
            return None
        if write_mock.called:
            return {
                "sha": client.git_blob_sha(sent_bytes),
                "size": len(sent_bytes),
                "is_lfs": False,
                "content": "",
            }
        return None

    guard = GuardClient("Owner/repo", token="tok")
    with (
        patch.object(client, "get_contents", side_effect=good_remote),
        patch.object(client, "write_file", side_effect=mutate_after_write) as write_mock,
    ):
        guard.upload(ds, verify_after=True, receipt_path=receipt_path)

    payload = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert payload["files"][0]["sha256"] == receipt.sha256_bytes(sent_bytes)
    assert payload["files"][0]["gitBlobSha"] == client.git_blob_sha(sent_bytes)
    assert payload["files"][0]["sha256"] != receipt.sha256_bytes(mutated_bytes)


def test_default_pipeline_twice_verifies_lock_cleanly_and_reuses_audit_cache(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"prompt":"hi","response":"hello"}\n')

    # Run default pipeline TWICE in a row; lock --verify must exit 0 after EVERY run
    for _ in range(2):
        cli.main(["pipeline", str(ds), "--apply"])
        assert "PIPELINE_OK" in capsys.readouterr().out
        lock_file = ds / "dataset.lock.json"
        assert lock_file.is_file()
        assert (ds / "README.md").is_file()
        lock_data = json.loads(lock_file.read_text(encoding="utf-8"))
        locked_paths = [e["path"] for e in lock_data["files"]]
        assert "dataset.lock.json" not in locked_paths
        assert "README.md" in locked_paths
        cli.main(["lock", str(ds), "--verify", str(lock_file)])
        assert "LOCK_OK" in capsys.readouterr().out

    # Audit inside pipeline reuses precomputed check/scan/stats results (each called once, not twice)
    files = [(ds / "train.jsonl", "train.jsonl")]
    with (
        patch.object(inspector, "inspect_local_files", wraps=inspector.inspect_local_files) as m_check,
        patch.object(security, "scan_dataset_files", wraps=security.scan_dataset_files) as m_scan,
        patch.object(profiler, "profile_dataset", wraps=profiler.profile_dataset) as m_stats,
    ):
        pipeline.run_local_pipeline(
            ds, files, steps=["scan", "check", "stats", "audit"], apply=False
        )
    assert m_check.call_count == 1
    assert m_scan.call_count == 1
    assert m_stats.call_count == 1


def test_sqlite_wal_upload_state_backend_roundtrip_and_resume(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    a = ds / "a.jsonl"
    b = ds / "b.jsonl"
    a.write_bytes(b'{"a": 1}\n')
    b.write_bytes(b'{"b": 2}\n')
    db_state = tmp_path / "progress.sqlite3"

    remote_store: dict[str, bytes] = {}

    def fake_get(_repo: str, path: str, _tok: str, **_kw: object) -> object:
        if path == ".gitattributes":
            return None
        raw = remote_store.get(path)
        if raw is None:
            return None
        return {"sha": client.git_blob_sha(raw), "size": len(raw), "is_lfs": False, "content": ""}

    def fake_write(_repo: str, path: str, data: bytes, _tok: str, _msg: str, **_kw: object) -> None:
        remote_store[path] = data

    guard = GuardClient("Owner/repo", token="tok")
    with (
        patch.object(client, "get_contents", side_effect=fake_get),
        patch.object(client, "write_file", side_effect=fake_write),
    ):
        first = guard.upload(ds, verify_after=True, state_file=db_state)
        assert first == ["a.jsonl", "b.jsonl"]
        loaded = receipt.load_upload_state(db_state, repo_id="Owner/repo", branch="master")
        assert set(loaded["completed"]) == {"a.jsonl", "b.jsonl"}
        assert loaded["failed"] == {}

        # Resume skips both verified files (0 writes)
        with patch.object(client, "write_file") as write_second:
            second = guard.upload(ds, verify_after=True, state_file=db_state, resume=True)
        assert second == []
        write_second.assert_not_called()

    # Repo mismatch rejected
    with pytest.raises(ManifestAuthError):
        receipt.load_upload_state(db_state, repo_id="Other/repo", branch="master")
    assert VerificationError.exit_code == 20
