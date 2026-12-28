"""Wave 42 (v1.6.4): sync verify inheritance, lockfile integrity, and default guardignore config exclusion."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from aistudio_dataset_guard import cli, client, config, ignore, inspector, lfs, receipt
from aistudio_dataset_guard.exceptions import ManifestAuthError, VerificationError


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with redirect_stdout(out), redirect_stderr(err):
        try:
            cli.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _run_sync_apply(
    ds: Path, extra_args: list[str] | None = None
) -> tuple[int, MagicMock, MagicMock]:
    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "list_repo_file_entries", return_value=[]),
        patch.object(client, "write_file") as write_file,
        patch.object(inspector, "verify_files", return_value=1) as verify_files,
        patch.object(lfs, "verify_lfs_rules", return_value=True),
    ):
        code, _out, _err = _run_cli(
            [
                "sync",
                str(ds),
                "--repo-id",
                "Owner/repo",
                "--apply",
                *(extra_args or []),
            ]
        )
    return code, write_file, verify_files


def test_sync_apply_inherits_verify_true_from_config(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"id": 1}\n')
    (tmp_path / ".aistudio-guard.toml").write_text("verify = true\n", encoding="utf-8")

    code, write_file, verify_files = _run_sync_apply(ds)

    assert code == VerificationError.exit_code == 20
    assert write_file.call_count == 1
    verify_files.assert_called_once()


def test_sync_apply_without_config_skips_verification(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"id": 1}\n')

    code, write_file, verify_files = _run_sync_apply(ds)

    assert code == 0
    assert write_file.call_count == 1
    verify_files.assert_not_called()


def test_sync_apply_config_verify_false_respects_explicit_flag(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"id": 1}\n')
    (tmp_path / ".aistudio-guard.toml").write_text("verify = false\n", encoding="utf-8")

    code_default, _wf_default, verify_default = _run_sync_apply(ds)
    assert code_default == 0
    verify_default.assert_not_called()

    code_flag, _wf_flag, verify_flag = _run_sync_apply(ds, ["--verify"])
    assert code_flag == VerificationError.exit_code == 20
    verify_flag.assert_called_once()


def test_sync_apply_no_verify_overrides_config_verify_true(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"id": 1}\n')
    (tmp_path / ".aistudio-guard.toml").write_text("verify = true\n", encoding="utf-8")

    code, write_file, verify_files = _run_sync_apply(ds, ["--no-verify"])

    assert code == 0
    assert write_file.call_count == 1
    verify_files.assert_not_called()


def test_upload_no_verify_and_verify_override_config(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"id": 1}\n')
    cfg = tmp_path / ".aistudio-guard.toml"
    cfg.write_text("verify = true\n", encoding="utf-8")

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "list_repo_file_entries", return_value=[]),
        patch.object(client, "get_contents", return_value=None),
        patch.object(client, "write_file") as write_file,
        patch.object(inspector, "verify_files", return_value=1) as verify_files,
        patch.object(lfs, "verify_lfs_rules", return_value=True),
    ):
        code_no_verify, _out, _err = _run_cli(
            ["upload", str(ds), "--repo-id", "Owner/repo", "--no-verify"]
        )
    assert code_no_verify == 0
    assert write_file.call_count == 1
    verify_files.assert_not_called()

    cfg.write_text("verify = false\n", encoding="utf-8")
    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "list_repo_file_entries", return_value=[]),
        patch.object(client, "get_contents", return_value=None),
        patch.object(client, "write_file") as write_file_2,
        patch.object(inspector, "verify_files", return_value=1) as verify_files_2,
        patch.object(lfs, "verify_lfs_rules", return_value=True),
    ):
        code_verify, _out2, _err2 = _run_cli(
            ["upload", str(ds), "--repo-id", "Owner/repo", "--verify"]
        )
    assert code_verify == VerificationError.exit_code == 20
    assert write_file_2.call_count == 1
    verify_files_2.assert_called_once()


def _valid_lock_for_dataset(
    tmp_path: Path, *, data: bytes = b'{"id": 1}\n'
) -> tuple[Path, Path, dict[str, Any], dict[str, Any]]:
    ds = tmp_path / "ds"
    ds.mkdir()
    train = ds / "train.jsonl"
    train.write_bytes(data)
    payload = receipt.build_receipt([(train, "train.jsonl")], repo_id="Owner/ds")
    return ds, train, payload, payload["files"][0]


def test_valid_lock_passes_local_and_remote_verification(tmp_path: Path) -> None:
    ds, train, payload, entry = _valid_lock_for_dataset(tmp_path)
    lock_path = tmp_path / "dataset.lock.json"
    receipt.write_receipt(lock_path, payload)

    files = [(train, "train.jsonl")]
    assert receipt.verify_against_lock(files, payload) == []

    remote_entries = [
        {"path": "train.jsonl", "sha": entry["gitBlobSha"]},
        {"path": ".gitattributes", "sha": "attrs-sha"},
    ]
    with patch.object(client, "list_repo_file_entries", return_value=remote_entries):
        assert receipt.verify_remote_against_lock("Owner/ds", "tok", payload) == []

    code, out, _err = _run_cli(["lock", str(ds), "--verify", str(lock_path)])
    assert code == 0
    assert "LOCK_OK" in out

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "list_repo_file_entries", return_value=remote_entries),
    ):
        code_remote, out_remote, _err_remote = _run_cli(
            ["lock", "--verify", str(lock_path), "--remote"]
        )
    assert code_remote == 0
    assert "LOCK_REMOTE_OK" in out_remote


def _malformed_lock_payloads(
    payload: dict[str, Any], entry: dict[str, Any]
) -> list[tuple[str, dict[str, Any]]]:
    return [
        (
            "duplicate_exact_path",
            {
                **payload,
                "fileCount": 2,
                "files": [dict(entry), {**entry, "sha256": "0" * 64}],
            },
        ),
        (
            "duplicate_normalized_slash",
            {
                **payload,
                "fileCount": 2,
                "files": [
                    {**entry, "path": "train.jsonl"},
                    {**entry, "path": "./train.jsonl"},
                ],
            },
        ),
        (
            "duplicate_normalized_backslash",
            {
                **payload,
                "fileCount": 2,
                "files": [
                    {**entry, "path": "sub\\train.jsonl"},
                    {**entry, "path": "sub/train.jsonl"},
                ],
            },
        ),
        ("schema_version_bool", {**payload, "schemaVersion": True}),
        ("filecount_mismatch", {**payload, "fileCount": 2}),
        ("filecount_bool", {**payload, "fileCount": True}),
        ("filecount_string", {**payload, "fileCount": "1"}),
        ("filecount_null", {**payload, "fileCount": None}),
        ("size_string", {**payload, "files": [{**entry, "size": "unknown"}]}),
        ("size_float", {**payload, "files": [{**entry, "size": 5.9}]}),
        ("size_bool", {**payload, "files": [{**entry, "size": True}]}),
        ("size_negative", {**payload, "files": [{**entry, "size": -1}]}),
        ("size_null", {**payload, "files": [{**entry, "size": None}]}),
        ("non_dict_entry", {**payload, "files": ["train.jsonl"]}),
        ("missing_path_entry", {**payload, "files": [{"size": 1}]}),
        ("empty_path_entry", {**payload, "files": [{**entry, "path": ""}]}),
    ]


def test_malformed_lockfiles_rejected_everywhere(tmp_path: Path) -> None:
    ds, train, payload, entry = _valid_lock_for_dataset(tmp_path)
    files = [(train, "train.jsonl")]

    for name, bad_payload in _malformed_lock_payloads(payload, entry):
        lock_path = tmp_path / f"{name}.lock.json"
        lock_path.write_text(json.dumps(bad_payload), encoding="utf-8")

        with pytest.raises(ManifestAuthError):
            receipt.load_receipt(lock_path)

        with pytest.raises(ManifestAuthError):
            receipt.verify_against_lock(files, bad_payload)

        with pytest.raises(ManifestAuthError):
            receipt.verify_remote_against_lock("Owner/ds", "tok", bad_payload)

        code, _out, _err = _run_cli(["lock", str(ds), "--verify", str(lock_path)])
        assert code == ManifestAuthError.exit_code == 40, name


def test_lock_verify_rejects_malformed_size_with_json_error(tmp_path: Path) -> None:
    ds, _train, payload, entry = _valid_lock_for_dataset(tmp_path, data=b"12345")

    for name, bad_size in (("size_string", "unknown"), ("size_float", 5.9)):
        lock_path = tmp_path / f"{name}.lock.json"
        receipt.write_receipt(
            lock_path, {**payload, "files": [{**entry, "size": bad_size}]}
        )

        code, out, _err = _run_cli(
            ["lock", str(ds), "--verify", str(lock_path), "--json"]
        )
        assert code == ManifestAuthError.exit_code == 40, name
        parsed = json.loads(out)
        assert parsed["status"] == "error", name
        assert parsed["code"] == ManifestAuthError.exit_code, name


def test_zero_size_and_integer_size_validate(tmp_path: Path) -> None:
    ds, train, payload, entry = _valid_lock_for_dataset(tmp_path, data=b"12345")

    int_payload = {**payload, "files": [{**entry, "size": 5}]}
    assert receipt.verify_against_lock([(train, "train.jsonl")], int_payload) == []

    empty = ds / "empty.bin"
    empty.write_bytes(b"")
    empty_payload = receipt.build_receipt([(empty, "empty.bin")], repo_id="Owner/ds")
    assert empty_payload["files"][0]["size"] == 0
    assert receipt.verify_against_lock([(empty, "empty.bin")], empty_payload) == []


def test_init_guardignore_excludes_config_for_upload_and_sync(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"id": 1}\n')

    code, _out, _err = _run_cli(["init", str(ds), "--repo-id", "Owner/ds"])
    assert code == 0
    guardignore_lines = (ds / ".guardignore").read_text(encoding="utf-8").splitlines()
    assert ".aistudio-guard.toml" in guardignore_lines
    assert ".aistudio-guard.toml" in ignore.DEFAULT_GUARDIGNORE_CONTENT.splitlines()

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "get_contents", return_value=None),
        patch.object(client, "write_file") as write_file,
    ):
        code_upload, out_upload, _err_upload = _run_cli(
            ["upload", str(ds), "--dry-run"]
        )
    assert code_upload == 0
    assert "IGNORED\t.aistudio-guard.toml" in out_upload
    assert "WOULD_UPLOAD\ttrain.jsonl" in out_upload
    assert "WOULD_UPLOAD\t.aistudio-guard.toml" not in out_upload
    write_file.assert_not_called()

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "list_repo_file_entries", return_value=[]),
    ):
        code_sync, out_sync, _err_sync = _run_cli(["sync", str(ds)])
    assert code_sync == 0
    assert "IGNORED\t.aistudio-guard.toml" in out_sync
    assert "SYNC_ADD\ttrain.jsonl\t" in out_sync
    assert "SYNC_ADD\t.aistudio-guard.toml\t" not in out_sync
