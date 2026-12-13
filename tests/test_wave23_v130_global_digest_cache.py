"""Wave 23 (v1.3.0): global verifiable digest cache reused across lock, diff, and sync."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import cli, client, inspector, lifecycle, receipt, sdk
from aistudio_dataset_guard.exceptions import UsageError


def _make_dataset(root: Path, files: dict[str, bytes]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, raw in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    return root


def _count_dual_hash(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    calls: list[Path] = []
    real_dual_hash = receipt.dual_hash_file

    def counted(path: Path, **kwargs: int) -> tuple[int, str, str]:
        calls.append(path)
        return real_dual_hash(path, **kwargs)

    monkeypatch.setattr(receipt, "dual_hash_file", counted)
    return calls


def _count_git_blob_sha(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    calls: list[Path] = []
    real_git_blob_sha = client.git_blob_sha_file

    def counted(path: Path, **kwargs: int) -> str:
        calls.append(path)
        return real_git_blob_sha(path, **kwargs)

    monkeypatch.setattr(client, "git_blob_sha_file", counted)
    return calls


def _forbid_sha256_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> str:
        raise AssertionError("sha256_file must not be called when the digest cache is warm")

    monkeypatch.setattr(receipt, "sha256_file", boom)


def _lock_files_payload(lock_path: Path) -> list[dict[str, Any]]:
    return receipt.load_receipt(lock_path)["files"]


# ---------------------------------------------------------------------------
# validate_digest_cache_path
# ---------------------------------------------------------------------------


def test_validate_digest_cache_path_accepts_sqlite_suffixes_and_rejects_others(
    tmp_path: Path,
) -> None:
    assert receipt.validate_digest_cache_path(None) is None
    sqlite_path = tmp_path / "cache.sqlite3"
    db_path = tmp_path / "cache.db"
    assert receipt.validate_digest_cache_path(sqlite_path) == sqlite_path
    assert receipt.validate_digest_cache_path(db_path) == db_path
    with pytest.raises(UsageError):
        receipt.validate_digest_cache_path(tmp_path / "cache.json")


# ---------------------------------------------------------------------------
# 1. lock --output --cache-file
# ---------------------------------------------------------------------------


def test_lock_output_cache_file_cold_warm_and_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(
        tmp_path / "ds",
        {"a.jsonl": b'{"id":1}\n', "nested/b.jsonl": b'{"id":2}\n', "c.bin": b"payload-c"},
    )
    lock_path = tmp_path / "dataset.lock.json"
    cache_path = tmp_path / "cache.sqlite3"
    dual_calls = _count_dual_hash(monkeypatch)

    cli.main(["lock", str(ds), "--output", str(lock_path), "--cache-file", str(cache_path)])
    assert len(dual_calls) == 3
    cold_files = _lock_files_payload(lock_path)

    dual_calls.clear()
    cli.main(
        [
            "lock",
            str(ds),
            "--output",
            str(lock_path),
            "--cache-file",
            str(cache_path),
            "--force",
        ]
    )
    assert dual_calls == []  # 100% cache hit on the warm run
    assert _lock_files_payload(lock_path) == cold_files

    (ds / "c.bin").write_bytes(b"payload-c-changed-and-longer")
    dual_calls.clear()
    cli.main(
        [
            "lock",
            str(ds),
            "--output",
            str(lock_path),
            "--cache-file",
            str(cache_path),
            "--force",
        ]
    )
    assert dual_calls == [ds / "c.bin"]  # only the changed file is re-hashed
    warm_files = _lock_files_payload(lock_path)
    assert [entry["path"] for entry in warm_files] == [entry["path"] for entry in cold_files]
    changed = next(entry for entry in warm_files if entry["path"] == "c.bin")
    original = next(entry for entry in cold_files if entry["path"] == "c.bin")
    assert changed["sha256"] != original["sha256"]
    assert changed["size"] != original["size"]


def test_lock_output_without_cache_file_still_hashes_from_scratch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n'})
    dual_calls = _count_dual_hash(monkeypatch)

    cli.main(["lock", str(ds), "--output", str(tmp_path / "dataset.lock.json")])
    assert len(dual_calls) == 1


def test_lock_rejects_cache_file_inside_dataset_root_and_with_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n'})
    lock_path = tmp_path / "dataset.lock.json"
    cli.main(["lock", str(ds), "--output", str(lock_path)])

    with pytest.raises(SystemExit) as exc:
        cli.main(
            [
                "lock",
                str(ds),
                "--output",
                str(tmp_path / "other.lock.json"),
                "--cache-file",
                str(ds / "cache.sqlite3"),
            ]
        )
    assert exc.value.code == UsageError.exit_code

    with pytest.raises(SystemExit) as exc:
        cli.main(
            [
                "lock",
                str(ds),
                "--verify",
                str(lock_path),
                "--remote",
                "--repo-id",
                "Owner/repo",
                "--cache-file",
                str(tmp_path / "cache.sqlite3"),
            ]
        )
    assert exc.value.code == UsageError.exit_code


# ---------------------------------------------------------------------------
# 2. lock --verify --cache-file (CLI + SDK)
# ---------------------------------------------------------------------------


def test_lock_verify_cache_file_cli_warm_hits_and_detects_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'})
    lock_path = tmp_path / "dataset.lock.json"
    cache_path = tmp_path / "cache.sqlite3"
    cli.main(["lock", str(ds), "--output", str(lock_path)])
    dual_calls = _count_dual_hash(monkeypatch)

    cli.main(["lock", str(ds), "--verify", str(lock_path), "--cache-file", str(cache_path)])
    assert len(dual_calls) == 2  # cold verify fills the cache

    dual_calls.clear()
    _forbid_sha256_file(monkeypatch)
    cli.main(["lock", str(ds), "--verify", str(lock_path), "--cache-file", str(cache_path)])
    assert dual_calls == []  # warm verify: no sha256_file, no dual_hash_file
    assert "LOCK_OK" in capsys.readouterr().out

    (ds / "a.jsonl").write_bytes(b'{"id":111}\n')
    (ds / "b.jsonl").unlink()
    (ds / "extra.jsonl").write_bytes(b'{"extra":true}\n')
    with pytest.raises(SystemExit) as exc:
        cli.main(["lock", str(ds), "--verify", str(lock_path), "--cache-file", str(cache_path)])
    assert exc.value.code == 20
    out = capsys.readouterr().out
    assert "LOCK_DRIFT\tmodified\ta.jsonl" in out
    assert "LOCK_DRIFT\tmissing\tb.jsonl" in out
    assert "LOCK_DRIFT\textra\textra.jsonl" in out


def test_sdk_verify_lock_cache_file_warm_hits_and_detects_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'})
    lock_path = tmp_path / "dataset.lock.json"
    cache_path = tmp_path / "cache.sqlite3"
    guard = sdk.GuardClient(repo_id="Owner/repo", token="wave23-token")
    guard.write_lock(ds, lock_path)
    assert guard.verify_lock(ds, lock_path) == []  # uncached baseline still works
    dual_calls = _count_dual_hash(monkeypatch)

    assert guard.verify_lock(ds, lock_path, cache_file=cache_path) == []
    assert len(dual_calls) == 2

    dual_calls.clear()
    _forbid_sha256_file(monkeypatch)
    assert guard.verify_lock(ds, lock_path, cache_file=cache_path) == []
    assert dual_calls == []

    (ds / "b.jsonl").write_bytes(b'{"id":3}\n')
    drifts = guard.verify_lock(ds, lock_path, cache_file=cache_path)
    assert drifts == [
        {
            "path": "b.jsonl",
            "kind": "modified",
            "detail": drifts[0]["detail"],
        }
    ]
    assert drifts[0]["detail"].startswith("sha256 expected=")


def test_sdk_write_lock_cache_file_reuses_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n'})
    cache_path = tmp_path / "cache.db"
    guard = sdk.GuardClient(repo_id="Owner/repo", token="wave23-token")
    first_lock = tmp_path / "first.lock.json"
    second_lock = tmp_path / "second.lock.json"
    dual_calls = _count_dual_hash(monkeypatch)

    guard.write_lock(ds, first_lock, cache_file=cache_path)
    assert len(dual_calls) == 1
    guard.write_lock(ds, second_lock, cache_file=cache_path)
    assert len(dual_calls) == 1
    assert _lock_files_payload(first_lock) == _lock_files_payload(second_lock)

    with pytest.raises(UsageError):
        guard.write_lock(ds, tmp_path / "third.lock.json", cache_file=ds / "cache.sqlite3")


# ---------------------------------------------------------------------------
# 3. diff --cache-file (CLI + SDK)
# ---------------------------------------------------------------------------


def test_diff_cache_file_dir_vs_dir_warm_hits_and_identical_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'}
    dir_a = _make_dataset(tmp_path / "a", files)
    dir_b = _make_dataset(tmp_path / "b", {**files, "b.jsonl": b'{"id":22}\n'})
    cache_path = tmp_path / "cache.sqlite3"
    dual_calls = _count_dual_hash(monkeypatch)

    cold = lifecycle.diff_snapshots(dir_a, dir_b, cache_file=cache_path)
    assert len(dual_calls) == 4
    dual_calls.clear()
    warm = lifecycle.diff_snapshots(dir_a, dir_b, cache_file=cache_path)
    assert dual_calls == []  # 100% cache hit on the warm run
    assert warm == cold
    assert cold["summary"] == {"added": 0, "removed": 0, "modified": 1, "unchanged": 1}

    (dir_b / "b.jsonl").write_bytes(b'{"id":333}\n')
    dual_calls.clear()
    changed = lifecycle.diff_snapshots(dir_a, dir_b, cache_file=cache_path)
    assert dual_calls == [dir_b / "b.jsonl"]
    assert changed["summary"]["modified"] == 1


def test_diff_cache_file_cli_and_sdk_dir_vs_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'})
    lock_path = tmp_path / "dataset.lock.json"
    cli.main(["lock", str(ds), "--output", str(lock_path)])
    cache_path = tmp_path / "cache.sqlite3"
    dual_calls = _count_dual_hash(monkeypatch)

    cli.main(["diff", str(ds), str(lock_path), "--cache-file", str(cache_path)])
    assert len(dual_calls) == 2
    cold_out = capsys.readouterr().out
    dual_calls.clear()
    cli.main(["diff", str(ds), str(lock_path), "--cache-file", str(cache_path)])
    assert dual_calls == []
    assert "DIFF_SUMMARY\tadded=0\tremoved=0\tmodified=0\tunchanged=2" in capsys.readouterr().out
    assert "DIFF_SUMMARY\tadded=0\tremoved=0\tmodified=0\tunchanged=2" in cold_out

    guard = sdk.GuardClient(repo_id="Owner/repo", token="wave23-token")
    assert guard.diff(ds, lock_path, cache_file=cache_path)["summary"]["unchanged"] == 2
    assert dual_calls == []


def test_diff_rejects_cache_file_inside_either_compared_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dir_a = _make_dataset(tmp_path / "a", {"a.jsonl": b'{"id":1}\n'})
    dir_b = _make_dataset(tmp_path / "b", {"a.jsonl": b'{"id":1}\n'})

    with pytest.raises(SystemExit) as exc:
        cli.main(["diff", str(dir_a), str(dir_b), "--cache-file", str(dir_a / "c.sqlite3")])
    assert exc.value.code == UsageError.exit_code
    with pytest.raises(SystemExit) as exc:
        cli.main(["diff", str(dir_a), str(dir_b), "--cache-file", str(dir_b / "c.db")])
    assert exc.value.code == UsageError.exit_code

    guard = sdk.GuardClient(repo_id="Owner/repo", token="wave23-token")
    with pytest.raises(UsageError):
        guard.diff(dir_a, dir_b, cache_file=dir_b / "c.sqlite3")


def test_diff_without_cache_file_keeps_legacy_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dir_a = _make_dataset(tmp_path / "a", {"a.jsonl": b'{"id":1}\n'})
    dir_b = _make_dataset(tmp_path / "b", {"a.jsonl": b'{"id":1}\n'})
    captured: dict[str, Any] = {}

    def legacy_diff(
        source_a: Path,
        source_b: Path,
        *,
        excludes: list[str] | None = None,
        workers: int = 1,
    ) -> dict[str, Any]:
        captured["called"] = True
        return {
            "left": str(source_a),
            "right": str(source_b),
            "summary": {"added": 0, "removed": 0, "modified": 0, "unchanged": 0},
            "bytesDelta": 0,
            "items": [],
        }

    monkeypatch.setattr(lifecycle, "diff_snapshots", legacy_diff)
    cli.main(["diff", str(dir_a), str(dir_b)])
    assert captured["called"] is True


# ---------------------------------------------------------------------------
# 4. sync --cache-file (CLI + SDK)
# ---------------------------------------------------------------------------


def _patch_remote(monkeypatch: pytest.MonkeyPatch, entries: list[dict[str, str]]) -> None:
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "wave23-token")
    monkeypatch.setattr(client, "list_repo_file_entries", lambda *a, **kw: entries)


def test_sync_cache_file_cli_warm_hits_and_skips_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'})
    remote = [
        {"path": name, "sha": receipt.dual_hash_file(ds / name)[2]} for name in ("a.jsonl", "b.jsonl")
    ]
    _patch_remote(monkeypatch, remote)
    cache_path = tmp_path / "cache.sqlite3"
    dual_calls = _count_dual_hash(monkeypatch)
    git_blob_calls = _count_git_blob_sha(monkeypatch)

    cli.main(["sync", str(ds), "--repo-id", "Owner/repo", "--cache-file", str(cache_path)])
    assert len(dual_calls) == 2 and git_blob_calls == []

    dual_calls.clear()
    cli.main(["sync", str(ds), "--repo-id", "Owner/repo", "--cache-file", str(cache_path)])
    assert dual_calls == [] and git_blob_calls == []  # warm plan: 100% cache hit

    (ds / "a.jsonl").write_bytes(b'{"id":111}\n')
    dual_calls.clear()
    cli.main(["sync", str(ds), "--repo-id", "Owner/repo", "--cache-file", str(cache_path)])
    assert dual_calls == [ds / "a.jsonl"]


def test_sdk_plan_and_sync_cache_file_warm_hits_and_detects_updates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'})
    remote = [
        {"path": name, "sha": receipt.dual_hash_file(ds / name)[2]} for name in ("a.jsonl", "b.jsonl")
    ]
    _patch_remote(monkeypatch, remote)
    cache_path = tmp_path / "cache.sqlite3"
    guard = sdk.GuardClient(repo_id="Owner/repo", token="wave23-token")
    dual_calls = _count_dual_hash(monkeypatch)
    git_blob_calls = _count_git_blob_sha(monkeypatch)

    cold = guard.plan_sync(ds, cache_file=cache_path)
    assert {item.path: item.action for item in cold.items} == {
        "a.jsonl": "skip",
        "b.jsonl": "skip",
    }
    assert len(dual_calls) == 2 and git_blob_calls == []

    dual_calls.clear()
    warm = guard.plan_sync(ds, cache_file=cache_path)
    assert dual_calls == [] and git_blob_calls == []
    assert [item.as_dict() for item in warm.items] == [item.as_dict() for item in cold.items]

    (ds / "b.jsonl").write_bytes(b'{"id":222}\n')
    updated = guard.sync(ds, cache_file=cache_path)
    assert {item.path: item.action for item in updated.items} == {
        "a.jsonl": "skip",
        "b.jsonl": "update",
    }

    with pytest.raises(UsageError):
        guard.plan_sync(ds, cache_file=ds / "cache.sqlite3")
    with pytest.raises(UsageError):
        guard.sync(ds, cache_file=ds / "cache.sqlite3")


def test_sync_rejects_cache_file_inside_dataset_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n'})
    _patch_remote(monkeypatch, [])

    with pytest.raises(SystemExit) as exc:
        cli.main(["sync", str(ds), "--repo-id", "Owner/repo", "--cache-file", str(ds / "c.db")])
    assert exc.value.code == UsageError.exit_code


def test_sync_without_cache_file_keeps_legacy_build_sync_plan_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n'})
    _patch_remote(monkeypatch, [])
    orig_build = inspector.build_sync_plan
    captured: dict[str, Any] = {}

    def legacy_build(
        repo_id: str,
        token: str,
        files: list[tuple[Path, str]],
        *,
        branch: str = "master",
        workers: int = 1,
    ) -> Any:
        captured["called"] = True
        return orig_build(repo_id, token, files, branch=branch, workers=workers)

    monkeypatch.setattr(inspector, "build_sync_plan", legacy_build)
    cli.main(["sync", str(ds), "--repo-id", "Owner/repo"])
    assert captured["called"] is True


# ---------------------------------------------------------------------------
# 5. Non-SQLite suffix fails loudly
# ---------------------------------------------------------------------------


def test_non_sqlite_cache_file_suffix_fails_with_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n'})
    lock_path = tmp_path / "dataset.lock.json"
    cli.main(["lock", str(ds), "--output", str(lock_path)])
    bad_cache = tmp_path / "cache.json"
    _patch_remote(monkeypatch, [])

    for argv in (
        ["lock", str(ds), "--output", str(tmp_path / "other.lock.json"), "--cache-file", str(bad_cache)],
        ["lock", str(ds), "--verify", str(lock_path), "--cache-file", str(bad_cache)],
        ["diff", str(ds), str(lock_path), "--cache-file", str(bad_cache)],
        ["sync", str(ds), "--repo-id", "Owner/repo", "--cache-file", str(bad_cache)],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(argv)
        assert exc.value.code == UsageError.exit_code

    guard = sdk.GuardClient(repo_id="Owner/repo", token="wave23-token")
    with pytest.raises(UsageError):
        guard.write_lock(ds, tmp_path / "sdk.lock.json", cache_file=bad_cache)
    with pytest.raises(UsageError):
        guard.verify_lock(ds, lock_path, cache_file=bad_cache)
    with pytest.raises(UsageError):
        guard.diff(ds, lock_path, cache_file=bad_cache)
    with pytest.raises(UsageError):
        guard.plan_sync(ds, cache_file=bad_cache)
    with pytest.raises(UsageError):
        guard.sync(ds, cache_file=bad_cache)


# ---------------------------------------------------------------------------
# 6. One shared cache reused across lock -> diff -> sync
# ---------------------------------------------------------------------------


def test_single_shared_cache_reused_across_lock_diff_and_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'})
    lock_path = tmp_path / "dataset.lock.json"
    cache_path = tmp_path / "cache.sqlite3"
    remote = [
        {"path": name, "sha": receipt.dual_hash_file(ds / name)[2]} for name in ("a.jsonl", "b.jsonl")
    ]
    dual_calls = _count_dual_hash(monkeypatch)
    git_blob_calls = _count_git_blob_sha(monkeypatch)

    cli.main(["lock", str(ds), "--output", str(lock_path), "--cache-file", str(cache_path)])
    assert len(dual_calls) == 2

    dual_calls.clear()
    cli.main(["diff", str(ds), str(lock_path), "--cache-file", str(cache_path)])
    assert dual_calls == []

    _patch_remote(monkeypatch, remote)
    cli.main(["sync", str(ds), "--repo-id", "Owner/repo", "--cache-file", str(cache_path)])
    assert dual_calls == [] and git_blob_calls == []


def test_upload_and_sync_apply_cache_file_and_json_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ds = _make_dataset(tmp_path / "ds", {"a.jsonl": b'{"id":1}\n', "b.jsonl": b'{"id":2}\n'})
    cache_path = tmp_path / "shared.sqlite3"
    remote_blobs: dict[str, bytes] = {}

    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "wave23-token")
    monkeypatch.setattr(
        client,
        "get_contents",
        lambda _r, rp, _t, **_kw: (
            {"sha": client.git_blob_sha(remote_blobs[rp]), "size": len(remote_blobs[rp]), "is_lfs": False}
            if rp in remote_blobs
            else None
        ),
    )
    monkeypatch.setattr(
        client,
        "list_repo_file_entries",
        lambda *_a, **_kw: [
            {"path": rp, "sha": client.git_blob_sha(raw)} for rp, raw in sorted(remote_blobs.items())
        ],
    )
    monkeypatch.setattr(
        client,
        "write_file",
        lambda _r, rp, data, *_a, **_kw: remote_blobs.__setitem__(rp, data),
    )

    cli.main(
        [
            "upload",
            str(ds),
            "--repo-id",
            "Owner/repo",
            "--cache-file",
            str(cache_path),
            "--json",
        ]
    )
    upload_report = json.loads(capsys.readouterr().out)
    assert upload_report["status"] == "ok"
    telemetry = upload_report["data"]["telemetry"]
    assert telemetry["uploadedFiles"] == 2
    assert telemetry["stagedInMemoryFiles"] == 2
    assert telemetry["streamedOnDemandFiles"] == 0

    dual_calls = _count_dual_hash(monkeypatch)
    guard = sdk.GuardClient(repo_id="Owner/repo", token="wave23-token")
    uploaded_again = guard.upload(
        ds, skip_unchanged=True, verify_after=False, cache_file=cache_path
    )
    assert uploaded_again == []
    assert dual_calls == []

    (ds / "c.jsonl").write_bytes(b'{"id":3}\n')
    cli.main(
        [
            "sync",
            str(ds),
            "--repo-id",
            "Owner/repo",
            "--apply",
            "--cache-file",
            str(cache_path),
            "--json",
        ]
    )
    sync_report = json.loads(capsys.readouterr().out)
    assert sync_report["status"] == "ok"
    assert sync_report["data"]["telemetry"]["uploadedFiles"] == 1
    assert "c.jsonl" in remote_blobs

