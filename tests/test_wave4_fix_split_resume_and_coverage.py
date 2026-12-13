"""Wave 4 tests: fix, split, upload --resume, __main__, and high-coverage edge cases."""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from aistudio_dataset_guard import (
    GuardClient,
    cleanup,
    cli,
    client,
    config,
    ignore,
    inspector,
    lfs,
    manifest,
    receipt,
    sanitizer,
    snapshot,
)
from aistudio_dataset_guard.exceptions import (
    ManifestAuthError,
    PreflightError,
    RemoteError,
    UsageError,
)


def _fake_resp(status_code: int = 200, payload: object = None, text: str = "") -> SimpleNamespace:
    def _json() -> object:
        if isinstance(payload, Exception):
            raise payload
        return payload

    return SimpleNamespace(status_code=status_code, json=_json, text=text, headers={})


# ---------------------------------------------------------------------------
# fix subcommand & sanitizer.fix_dataset_files
# ---------------------------------------------------------------------------


def test_fix_dry_run_and_apply_bom_crlf_blanks_and_dedupe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_dir = tmp_path / "ds"
    data_dir.mkdir()
    jsonl = data_dir / "train.jsonl"
    raw = b'\xef\xbb\xbf{"id": 1}\r\n\r\n{"id": 1}\r\n{"id": 2}\r\n'
    jsonl.write_bytes(raw)
    bin_file = data_dir / "weights.bin"
    bin_file.write_bytes(b"\x00\x01\x02\r\n")
    clean = data_dir / "clean.txt"
    clean.write_bytes(b"already clean\n")

    # Dry-run table output should not modify files
    cli.main(["fix", str(data_dir), "--dedupe-jsonl", "--format", "table"])
    out = capsys.readouterr().out
    assert "DRY_RUN" in out
    assert "strip_utf8_bom" in out
    assert "dedupe_jsonl(1)" in out
    assert jsonl.read_bytes() == raw

    # Apply with --json
    cli.main(["--json", "fix", str(data_dir), "--dedupe-jsonl", "--apply"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert jsonl.read_bytes() == b'{"id": 1}\n{"id": 2}\n'
    # Binary file untouched
    assert bin_file.read_bytes() == b"\x00\x01\x02\r\n"

    # Re-running fix reports no changes needed
    cli.main(["fix", str(data_dir), "--dedupe-jsonl"])
    assert "FIX_OK\tno changes needed" in capsys.readouterr().out


def test_sdk_fix_method(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    f = ds / "sample.csv"
    f.write_bytes(b"\xef\xbb\xbfa,b\r\n1,2\r\n")
    guard = GuardClient("Owner/repo", token="tok")
    preview = guard.fix(ds, apply=False)
    assert len(preview) == 1
    assert preview[0].applied is False
    assert preview[0].as_dict()["path"] == "sample.csv"

    applied = guard.fix(ds, apply=True)
    assert applied[0].applied is True
    assert f.read_bytes() == b"a,b\n1,2\n"


# ---------------------------------------------------------------------------
# split subcommand & sanitizer.split_dataset_file
# ---------------------------------------------------------------------------


def test_split_jsonl_by_max_lines_and_dry_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "big.jsonl"
    src.write_bytes(b'{"i": 1}\n{"i": 2}\n\n{"i": 3}\n{"i": 4}\n{"i": 5}\n')
    out_dir = tmp_path / "shards"

    # Dry run does not create files
    cli.main(["split", str(src), "--output-dir", str(out_dir), "--max-lines", "2", "--dry-run"])
    out = capsys.readouterr().out
    assert "SPLIT_SUMMARY\tformat=jsonl\trecords=5\tshards=3" in out
    assert "SPLIT_WOULD_WRITE" in out
    assert not out_dir.exists()

    # Real split with table format
    cli.main(
        [
            "split",
            str(src),
            "--output-dir",
            str(out_dir),
            "--max-lines",
            "2",
            "--prefix",
            "train",
            "--format",
            "table",
        ]
    )
    table_out = capsys.readouterr().out
    assert "train-part-0001.jsonl" in table_out
    parts = sorted(out_dir.glob("*.jsonl"))
    assert [p.name for p in parts] == [
        "train-part-0001.jsonl",
        "train-part-0002.jsonl",
        "train-part-0003.jsonl",
    ]
    assert parts[0].read_bytes() == b'{"i": 1}\n{"i": 2}\n'
    assert parts[2].read_bytes() == b'{"i": 5}\n'


def test_split_csv_preserves_header_and_max_bytes(tmp_path: Path) -> None:
    src = tmp_path / "rows.csv"
    src.write_bytes(b"id,text\r\n1,alpha\r\n2,beta\r\n3,gamma\r\n")
    res = GuardClient.split(src, max_bytes=20)
    assert res["format"] == "csv"
    assert res["totalRecords"] == 3
    assert res["shardCount"] == 3
    for shard in res["shards"]:
        lines = Path(shard["path"]).read_bytes().splitlines()
        assert lines[0] == b"id,text"
        assert len(lines) == 2


def test_split_validation_errors(tmp_path: Path) -> None:
    bad = tmp_path / "bad.parquet"
    bad.write_bytes(b"PAR1")
    with pytest.raises(UsageError):
        sanitizer.split_dataset_file(bad)

    ok = tmp_path / "ok.jsonl"
    ok.write_bytes(b'{"a":1}\n')
    with pytest.raises(UsageError):
        sanitizer.split_dataset_file(ok, max_lines=0)
    with pytest.raises(UsageError):
        sanitizer.split_dataset_file(ok, max_bytes=0)
    with pytest.raises(UsageError):
        sanitizer.split_dataset_file(ok, prefix="bad/name")

    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_bytes(b"")
    with pytest.raises(UsageError):
        sanitizer.split_dataset_file(empty_csv)


# ---------------------------------------------------------------------------
# Upload --resume & --state-file (CLI + SDK)
# ---------------------------------------------------------------------------


def test_cli_upload_resume_after_mid_batch_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a.jsonl").write_bytes(b'{"a": 1}\n')
    (ds / "b.jsonl").write_bytes(b'{"b": 2}\n')
    state_file = tmp_path / "state.json"

    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok-resume")
    remote_store: dict[str, bytes] = {}

    def fake_get_contents(repo_id: str, repo_path: str, token: str, **kw: object) -> object:
        raw = remote_store.get(repo_path)
        if raw is None:
            return None
        return {"sha": client.git_blob_sha(raw), "size": len(raw), "is_lfs": False, "content": ""}

    monkeypatch.setattr(client, "get_contents", fake_get_contents)

    uploaded_calls: list[str] = []
    fail_once = {"b.jsonl": True}

    def fake_write(
        repo_id: str, repo_path: str, data: bytes, token: str, msg: str, **kw: object
    ) -> None:
        if fail_once.get(repo_path):
            fail_once[repo_path] = False
            raise RemoteError("simulated network drop")
        remote_store[repo_path] = data
        uploaded_calls.append(repo_path)

    monkeypatch.setattr(client, "write_file", fake_write)

    # First run fails on b.jsonl after succeeding on a.jsonl
    with pytest.raises(SystemExit) as exc:
        cli.main(["upload", str(ds), "--repo-id", "Owner/repo", "--state-file", str(state_file)])
    assert exc.value.code == RemoteError.exit_code
    assert uploaded_calls == ["a.jsonl"]
    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert "a.jsonl" in state["completed"]
    assert "b.jsonl" in state["failed"]

    # Second run with --resume skips a.jsonl and uploads only b.jsonl
    capsys.readouterr()
    cli.main(
        ["upload", str(ds), "--repo-id", "Owner/repo", "--state-file", str(state_file), "--resume"]
    )
    out = capsys.readouterr().out
    assert "SKIPPED_RESUMED\ta.jsonl" in out
    assert uploaded_calls == ["a.jsonl", "b.jsonl"]
    final_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert set(final_state["completed"]) == {"a.jsonl", "b.jsonl"}
    assert final_state["failed"] == {}


def test_sdk_upload_resume_and_modified_file_reupload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    a = ds / "a.jsonl"
    b = ds / "b.jsonl"
    a.write_bytes(b'{"a": 1}\n')
    b.write_bytes(b'{"b": 2}\n')
    state_file = tmp_path / "sdk_state.json"

    remote_store: dict[str, bytes] = {}

    def fake_get_contents(repo_id: str, repo_path: str, token: str, **kw: object) -> object:
        raw = remote_store.get(repo_path)
        if raw is None:
            return None
        return {"sha": client.git_blob_sha(raw), "size": len(raw), "is_lfs": False, "content": ""}

    monkeypatch.setattr(client, "get_contents", fake_get_contents)
    calls: list[str] = []

    def fake_write(
        repo_id: str, repo_path: str, data: bytes, token: str, msg: str, **kw: object
    ) -> None:
        remote_store[repo_path] = data
        calls.append(repo_path)

    monkeypatch.setattr(client, "write_file", fake_write)

    guard = GuardClient("Owner/repo", token="tok-sdk")
    first = guard.upload(ds, verify_after=False, state_file=state_file)
    assert first == ["a.jsonl", "b.jsonl"]

    # Modify b.jsonl; --resume should skip a.jsonl (verified on remote) and re-upload b.jsonl
    b.write_bytes(b'{"b": 999}\n')
    calls.clear()
    second = guard.upload(
        ds, overwrite_existing=True, verify_after=False, state_file=state_file, resume=True
    )
    assert second == ["b.jsonl"]
    assert calls == ["b.jsonl"]

    # Mismatched repo in state file is rejected
    with pytest.raises(ManifestAuthError):
        receipt.load_upload_state(state_file, repo_id="Other/repo", branch="master")


# ---------------------------------------------------------------------------
# __main__.py + config.py + client.py + ignore.py + receipt.py + cleanup.py
# ---------------------------------------------------------------------------


def test_python_module_entrypoint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["aistudio_dataset_guard", "--version"])
    runpy.run_module("aistudio_dataset_guard", run_name="__main__")
    assert "aistudio-dataset-guard" in capsys.readouterr().out


def test_config_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISTUDIO_GIT_BASE_URL", "https://custom.example.com/git/")
    monkeypatch.setenv("AISTUDIO_DEFAULT_BRANCH", "dev")
    assert config.default_base_url() == "https://custom.example.com/git"
    assert config.default_branch() == "dev"

    monkeypatch.delenv("AISTUDIO_ACCESS_TOKEN", raising=False)
    with pytest.raises(UsageError):
        config.token_from_env()


def test_client_recursive_listing_and_exact_contents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_get(
        url: str,
        headers: dict[str, str],
        params: dict[str, str] | None = None,
        timeout: int = 60,
    ) -> SimpleNamespace:
        if url.endswith("/contents/") or url.endswith("/contents"):
            return _fake_resp(
                200,
                [
                    {"type": "file", "path": "a.txt", "sha": "sha-a"},
                    {"type": "dir", "path": "sub"},
                ],
            )
        if url.endswith("/contents/sub"):
            return _fake_resp(200, [{"type": "file", "path": "sub/b.txt", "sha": "sha-b"}])
        if "exact-ok" in url:
            return _fake_resp(200, {"path": "exact-ok", "sha": "sha-exact"})
        if "exact-404" in url:
            return _fake_resp(404, {})
        if "exact-500" in url:
            return _fake_resp(500, {}, text="boom")
        if "exact-badjson" in url:
            return _fake_resp(200, ValueError("bad json"))
        return _fake_resp(404, {})

    monkeypatch.setattr(client, "_http_get", fake_get)
    monkeypatch.setattr(client.time, "sleep", lambda _s: None)

    files = client.list_repo_files("Owner/repo", "tok")
    assert files == ["a.txt", "sub/b.txt"]

    assert client.get_exact_contents("Owner/repo", "exact-ok", "tok") == {
        "path": "exact-ok",
        "sha": "sha-exact",
    }
    assert client.get_exact_contents("Owner/repo", "exact-404", "tok") is None
    with pytest.raises(RemoteError):
        client.get_exact_contents("Owner/repo", "exact-500", "tok")
    with pytest.raises(RemoteError):
        client.get_exact_contents("Owner/repo", "exact-badjson", "tok")

    # decode_inline_bytes error path & empty path
    assert client.decode_inline_bytes(None) == b""
    assert client.decode_inline_content(None) == ""
    with pytest.raises(RemoteError):
        client.decode_inline_bytes({"content": "!!!not-base64!!!"})

    # git_blob_sha_file matches git_blob_sha
    f = tmp_path / "blob.txt"
    f.write_bytes(b"hello world\n")
    assert client.git_blob_sha_file(f) == client.git_blob_sha(b"hello world\n")


def test_ignore_toml_minimal_parser_edge_cases() -> None:
    sample = """
# top comment
[tool.aistudio-guard]
repo_id = "Owner/ds" # inline comment
branch = 'main'
workers = 8
verify = true
skip_unchanged = false
ignore = ["*.tmp", ".DS_Store"]
empty_list = []
unquoted = custom_val
not_a_kv_line
[other]
repo_id = "Ignored/repo"
"""
    parsed = ignore._parse_toml_minimal(sample)
    section = parsed["tool"]["aistudio-guard"]
    assert section["repo_id"] == "Owner/ds"
    assert section["branch"] == "main"
    assert section["workers"] == 8
    assert section["verify"] is True
    assert section["skip_unchanged"] is False
    assert section["ignore"] == ["*.tmp", ".DS_Store"]
    assert section["empty_list"] == []
    assert section["unquoted"] == "custom_val"

    # _extract_guard_section with [guard] table
    extracted = ignore._extract_guard_section({"guard": {"repo_id": "A/B"}}, is_pyproject=False)
    assert extracted["repo_id"] == "A/B"


def test_receipt_and_cleanup_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(UsageError):
        receipt.load_receipt(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ManifestAuthError):
        receipt.load_receipt(bad_json)

    wrong_schema = tmp_path / "wrong.json"
    wrong_schema.write_text(json.dumps({"schemaVersion": 99, "files": []}), encoding="utf-8")
    with pytest.raises(ManifestAuthError):
        receipt.load_receipt(wrong_schema)

    with pytest.raises(UsageError):
        receipt.write_receipt(
            tmp_path / "no_such_dir" / "out.json", {"schemaVersion": 1, "files": []}
        )

    existing = tmp_path / "exists.json"
    existing.write_text("{}", encoding="utf-8")
    with pytest.raises(UsageError):
        receipt.write_receipt(existing, {"schemaVersion": 1, "files": []}, force=False)

    # cleanup preview with no files under prefix
    monkeypatch.setattr(client, "list_repo_file_entries", lambda *a, **kw: [])
    cleanup.preview_delete_prefix("Owner/repo", "tok", "empty_prefix", tmp_path / "m.json")


def test_lfs_helper_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    assert lfs.line_matches_lfs_extensions("data/*.JSONL filter=lfs diff=lfs", {".jsonl"})
    assert not lfs.line_matches_lfs_extensions("# *.jsonl filter=lfs", {".jsonl"})
    assert not lfs.line_matches_lfs_extensions("*.jsonl text", {".jsonl"})

    # verify_lfs_rules when .gitattributes is absent
    monkeypatch.setattr(client, "get_contents", lambda *a, **kw: None)
    assert lfs.verify_lfs_rules("Owner/repo", "tok", {".jsonl"}) is True


def test_cli_verify_clean_ls_init_card_and_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    f = ds / "train.jsonl"
    f.write_bytes(b'{"prompt": "hi", "answer": "yo"}\n')
    out_md = tmp_path / "README.md"

    cli.main(["init-card", str(ds), "--repo-id", "Owner/ds", "--output", str(out_md)])
    assert out_md.is_file()
    with pytest.raises(SystemExit) as exc:
        cli.main(["init-card", str(ds), "--output", str(out_md)])
    assert exc.value.code == PreflightError.exit_code

    # init-card --json without --output
    capsys.readouterr()
    cli.main(["--json", "init-card", str(ds), "--repo-id", "Owner/ds"])
    assert json.loads(capsys.readouterr().out)["status"] == "ok"

    # ls --format table
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok-ls")
    monkeypatch.setattr(
        client,
        "list_repo_file_entries",
        lambda *a, **kw: [{"path": "train.jsonl", "sha": "abc123"}],
    )
    cli.main(["ls", "--repo-id", "Owner/ds", "--format", "table"])
    assert "train.jsonl" in capsys.readouterr().out

    # verify subcommand happy path
    monkeypatch.setattr(
        client,
        "get_contents",
        lambda repo, path, token, **kw: (
            None
            if path == ".gitattributes"
            else {
                "sha": client.git_blob_sha(f.read_bytes()),
                "size": len(f.read_bytes()),
                "is_lfs": False,
                "content": "",
            }
        ),
    )
    cli.main(["verify", str(ds), "--repo-id", "Owner/ds"])
    assert "OK\ttrain.jsonl" in capsys.readouterr().out

    # clean subcommand prefix preview
    monkeypatch.setattr(
        client,
        "list_repo_file_entries",
        lambda *a, **kw: [{"path": "old/a.txt", "sha": "sha1"}],
    )
    manifest_file = tmp_path / "clean_manifest.json"
    cli.main(
        ["clean", "--repo-id", "Owner/ds", "--prefix", "old", "--manifest", str(manifest_file)]
    )
    assert manifest_file.is_file()

    # Completion includes fix and split for bash, zsh, powershell
    for sh in ("bash", "zsh", "powershell"):
        capsys.readouterr()
        cli.main(["completion", sh])
        comp = capsys.readouterr().out
        assert "fix" in comp and "split" in comp


def test_inspector_and_manifest_edge_cases(tmp_path: Path) -> None:
    # Manifest missing & malformed
    with pytest.raises(UsageError):
        manifest.load_prefix_manifest(tmp_path / "nope.json", "Owner/ds", "old", "a" * 64)

    bad_m = tmp_path / "bad_m.json"
    bad_m.write_text("not json", encoding="utf-8")
    with pytest.raises(ManifestAuthError):
        manifest.load_prefix_manifest(bad_m, "Owner/ds", "old", "a" * 64)

    # Deep inspector checks: bad JSON, bad JSONL, empty file
    ds = tmp_path / "deep"
    ds.mkdir()
    (ds / "empty.txt").write_bytes(b"")
    (ds / "bad.json").write_bytes(b"{broken")
    (ds / "bad.jsonl").write_bytes(b'{"ok": 1}\n{broken\n')
    files = snapshot.iter_files(snapshot.validate_local_upload_root(ds))
    findings = inspector.inspect_local_files(files, deep=True)
    codes = {item.code for item in findings}
    assert "empty_file" in codes
    assert "invalid_json" in codes
    assert "invalid_jsonl" in codes


def test_cli_sync_table_and_clean_validate_and_doctor_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a.jsonl").write_bytes(b'{"k": 1}\n')
    (ds / "b.jsonl").write_bytes(b'{"k": 2}\n')

    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok-sync")
    monkeypatch.setattr(
        client,
        "list_repo_file_entries",
        lambda *a, **kw: [
            {"path": "a.jsonl", "sha": client.git_blob_sha(b'{"k": 1}\n')},
            {"path": "old.jsonl", "sha": "remote-only-sha"},
        ],
    )
    cli.main(["sync", str(ds), "--repo-id", "Owner/ds", "--format", "table"])
    out = capsys.readouterr().out
    assert "ADD" in out and "SKIP" in out and "REMOTE_ONLY" in out

    # clean --apply without --manifest-sha256 -> UsageError
    with pytest.raises(SystemExit) as exc:
        cli.main(["clean", "--repo-id", "Owner/ds", "--prefix", "old", "--manifest", str(tmp_path / "m.json"), "--apply"])
    assert exc.value.code == UsageError.exit_code

    # doctor --repo-id without token -> UsageError
    monkeypatch.delenv("AISTUDIO_ACCESS_TOKEN", raising=False)
    monkeypatch.setattr(client.requests, "get", lambda *a, **kw: _fake_resp(200))
    with pytest.raises(SystemExit) as exc2:
        cli.main(["doctor", "--repo-id", "Owner/ds"])
    assert exc2.value.code == UsageError.exit_code

    # doctor transport failure -> RemoteError
    def _boom(*a: object, **kw: object) -> None:
        raise OSError("dns failed")

    monkeypatch.setattr(client.requests, "get", _boom)
    with pytest.raises(SystemExit) as exc3:
        cli.main(["doctor"])
    assert exc3.value.code == RemoteError.exit_code


def test_inspector_concurrent_verify_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    f1 = ds / "a.jsonl"
    f2 = ds / "b.jsonl"
    f1.write_bytes(b'{"a": 1}\n')
    f2.write_bytes(b'{"b": 2}\n')
    files = [(f1, "a.jsonl"), (f2, "b.jsonl")]

    def fake_get(repo: str, path: str, token: str, **kw: object) -> dict[str, object] | None:
        if path == "a.jsonl":
            return None  # missing remote
        return {"size": 999, "is_lfs": True, "content": ""}

    monkeypatch.setattr(client, "get_contents", fake_get)
    failures = inspector.verify_files("Owner/ds", files, "tok", workers=2)
    assert failures == 2

    # preflight_upload_targets concurrent overwrite + conflict
    monkeypatch.setattr(
        client,
        "get_contents",
        lambda repo, path, token, **kw: {"sha": "existing-sha"} if path == "a.jsonl" else None,
    )
    with pytest.raises(PreflightError):
        inspector.preflight_upload_targets("Owner/ds", "tok", files, overwrite_existing=False, workers=2)

    auth = inspector.preflight_upload_targets("Owner/ds", "tok", files, overwrite_existing=True, workers=2)
    assert auth == {"a.jsonl": "existing-sha", "b.jsonl": None}


def test_cleanup_confirm_prefix_and_backslash_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    m_path = tmp_path / "prefix_m.json"
    entries = [{"path": "old/x.txt", "sha": "sha-x"}]
    resolved, digest = manifest.write_prefix_manifest(m_path, "Owner/ds", "old", entries)

    monkeypatch.setattr(
        client,
        "get_contents",
        lambda repo, path, token, **kw: {"sha": "sha-x", "type": "file"},
    )
    deleted: list[str] = []
    monkeypatch.setattr(client, "request_json", lambda method, url, *a, **kw: deleted.append(url) or {})

    # dry-run validates without deleting
    cleanup.confirm_delete_prefix_manifest("Owner/ds", "tok", "old", resolved, digest, dry_run=True)
    assert deleted == []

    # real apply deletes
    cleanup.confirm_delete_prefix_manifest("Owner/ds", "tok", "old", resolved, digest, dry_run=False)
    assert len(deleted) == 1 and "old/x.txt" in deleted[0]

    # SHA drift rejected
    monkeypatch.setattr(
        client,
        "get_contents",
        lambda repo, path, token, **kw: {"sha": "different-sha", "type": "file"},
    )
    with pytest.raises(ManifestAuthError):
        cleanup.confirm_delete_prefix_manifest("Owner/ds", "tok", "old", resolved, digest, dry_run=False)


def test_cli_sync_apply_and_receipt_and_legacy_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    f = ds / "a.jsonl"
    f.write_bytes(b'{"k": 1}\n')
    receipt_file = tmp_path / "sync_receipt.json"

    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok-sync-apply")
    monkeypatch.setattr(client, "list_repo_file_entries", lambda *a, **kw: [])
    written: list[str] = []
    monkeypatch.setattr(client, "write_file", lambda repo, path, *a, **kw: written.append(path))
    monkeypatch.setattr(
        client,
        "get_contents",
        lambda repo, path, token, **kw: (
            None
            if path == ".gitattributes"
            else {
                "sha": client.git_blob_sha(f.read_bytes()),
                "size": len(f.read_bytes()),
                "is_lfs": False,
                "content": "",
            }
        ),
    )

    cli.main(
        [
            "sync",
            str(ds),
            "--repo-id",
            "Owner/ds",
            "--apply",
            "--verify",
            "--receipt",
            str(receipt_file),
        ]
    )
    out = capsys.readouterr().out
    assert written == ["a.jsonl"]
    assert "RECEIPT_SHA256" in out
    assert receipt_file.is_file()

    # Legacy CLI validation error paths
    for bad_argv in (
        ["--repo-id", "Owner/ds"],  # neither local-dir nor local-file
        ["--repo-id", "Owner/ds", "--local-dir", str(ds), "--expected-remote-sha", "abc"],
        ["--repo-id", "Owner/ds", "--delete-prefix", "old"],  # missing --delete-prefix-manifest
        ["--repo-id", "Owner/ds", "--confirm-delete", "--delete-prefix", "old", "--delete-prefix-manifest", str(tmp_path / "m.json")],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(bad_argv)
        assert exc.value.code == UsageError.exit_code


def test_inspector_verify_pointer_and_lfs_decode_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64

    ds = tmp_path / "ds"
    ds.mkdir()
    f = ds / "a.jsonl"
    f.write_bytes(b'{"a": 1}\n')
    pointer_b64 = base64.b64encode(
        b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"0" * 64 + b"\nsize 9\n"
    ).decode("ascii")

    monkeypatch.setattr(
        client,
        "get_contents",
        lambda *a, **kw: {"size": len(f.read_bytes()), "is_lfs": False, "content": pointer_b64},
    )
    assert inspector.verify_files("Owner/ds", [(f, "a.jsonl")], "tok", workers=1) == 1

    # SDK verify_lock + verify_remote_lock + generate_card + ls non-default branch
    guard = GuardClient("Owner/ds", token="tok", branch="dev")
    lock_file = tmp_path / "dataset.lock.json"
    guard.write_lock(ds, lock_file, force=True)
    assert guard.verify_lock(ds, lock_file) == []
    monkeypatch.setattr(
        client,
        "list_repo_file_entries",
        lambda *a, **kw: [{"path": "a.jsonl", "sha": client.git_blob_sha(f.read_bytes())}],
    )
    assert guard.verify_remote_lock(lock_file) == []
    assert guard.ls() == [{"path": "a.jsonl", "sha": client.git_blob_sha(f.read_bytes())}]
    assert "a.jsonl" in guard.generate_card(ds)


def test_cli_legacy_flag_guards_and_lfs_preview_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a.jsonl").write_bytes(b'{"a": 1}\n')
    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok-guard")

    # Legacy mutual-exclusion / missing-flag guards
    for bad_argv in (
        ["--repo-id", "Owner/ds", "--local-dir", str(ds), "--confirm-delete"],
        ["--repo-id", "Owner/ds", "--local-dir", str(ds), "--confirm-lfs-rule-change"],
        ["--repo-id", "Owner/ds", "--local-dir", str(ds), "--remove-lfs-rules"],
        ["--repo-id", "Owner/ds", "--local-dir", str(ds), "--delete-backslash-paths"],
        ["--repo-id", "Owner/ds", "--local-dir", str(ds), "--confirm-delete-backslash-paths"],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(bad_argv)
        assert exc.value.code == UsageError.exit_code

    # lfs.remove_lfs_rules preview writes manifest & raises PreflightError
    import base64

    ga_b64 = base64.b64encode(b"*.jsonl filter=lfs diff=lfs merge=lfs -text\n").decode("ascii")
    monkeypatch.setattr(
        client,
        "get_contents",
        lambda repo, path, token, **kw: {"sha": "ga-sha", "content": ga_b64}
        if path == ".gitattributes"
        else None,
    )
    m_path = tmp_path / "lfs_m.json"
    with pytest.raises(PreflightError):
        lfs.remove_lfs_rules("Owner/ds", "tok", {".jsonl"}, manifest_path=m_path)
    assert m_path.is_file()

    # lfs.verify_lfs_rules returns False when matching LFS rule remains
    assert lfs.verify_lfs_rules("Owner/ds", "tok", {".jsonl"}) is False


def test_check_remote_conflicts_table_and_inspector_preflight_skip_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    f1 = ds / "a.jsonl"
    f2 = ds / "b.jsonl"
    f1.write_bytes(b'{"a": 1}\n')
    f2.write_bytes(b'{"b": 2}\n')

    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok-check")
    import base64

    ga_b64 = base64.b64encode(b"*.jsonl filter=lfs diff=lfs\n").decode("ascii")

    def fake_get(repo: str, path: str, token: str, **kw: object) -> dict[str, object] | None:
        if path == ".gitattributes":
            return {"sha": "ga-sha", "content": ga_b64}
        if path == "a.jsonl":
            return {"sha": client.git_blob_sha(f1.read_bytes())}
        return None

    monkeypatch.setattr(client, "get_contents", fake_get)

    # check --repo-id --format table finds remote LFS rule + remote_exists conflict
    with pytest.raises(SystemExit) as exc:
        cli.main(["check", str(ds), "--repo-id", "Owner/ds", "--workers", "2", "--format", "table"])
    assert exc.value.code == PreflightError.exit_code
    out = capsys.readouterr().out
    assert "remote .gitattributes keeps an LFS rule" in out
    assert "remote target already exists" in out

    # inspector.preflight_upload_targets with skip_unchanged + expected_remote_sha
    bound = snapshot.iter_files(snapshot.validate_local_upload_root(ds))
    auth = inspector.preflight_upload_targets(
        "Owner/ds", "tok", bound, overwrite_existing=False, skip_unchanged=True, workers=2
    )
    assert auth["a.jsonl"] == inspector.SKIP_UNCHANGED_MARKER
    assert auth["b.jsonl"] is None

    # expected_remote_sha mismatch raises PreflightError
    with pytest.raises(PreflightError):
        inspector.preflight_upload_targets(
            "Owner/ds",
            "tok",
            [bound[0]],
            overwrite_existing=True,
            expected_remote_sha="wrong-sha",
            workers=1,
        )


def test_clean_backslash_preview_and_client_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a.jsonl").write_bytes(b'{"a": 1}\n')

    monkeypatch.setenv("AISTUDIO_ACCESS_TOKEN", "tok-bs")
    monkeypatch.setattr(client, "get_exact_contents", lambda *a, **kw: None)

    m_path = tmp_path / "bs_manifest.json"
    cli.main(
        [
            "clean",
            "--repo-id",
            "Owner/ds",
            "--backslash",
            "--local-dir",
            str(ds),
            "--manifest",
            str(m_path),
        ]
    )

    # Verify _get_session returns a Session when requests.Session is available
    sess = client._get_session()
    assert sess is not None
