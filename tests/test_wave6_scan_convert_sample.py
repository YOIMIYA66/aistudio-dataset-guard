"""Wave 6 tests: secret/PII scan & redaction, format conversion, and deterministic sampling."""

from __future__ import annotations

import base64
import csv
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
    lifecycle,
    profiler,
    receipt,
    sanitizer,
    security,
    snapshot,
    transform,
)
from aistudio_dataset_guard.exceptions import PreflightError, UsageError, VerificationError


def test_scan_detects_secrets_and_pii_and_redacts_in_place(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    # Construct synthetic test values dynamically so scanners don't treat test source as live creds
    fake_openai = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2"
    fake_email = "alice@example.com"
    fake_phone = "13812345678"
    # Valid checksum synthetic CN ID: 11010519491231002X
    fake_cn_id = "11010519491231002X"
    invalid_18digit = "110105194912310021"  # bad checksum -> must NOT trigger pii_cn_id_card

    f = ds / "corpus.jsonl"
    f.write_bytes(
        (
            f'{{"text": "key={fake_openai} mail={fake_email} tel={fake_phone} '
            f'id={fake_cn_id} order={invalid_18digit}"}}\n'
        ).encode()
    )
    sarif_file = tmp_path / "scan.sarif"

    # Scan fails with PreflightError (10) and writes SARIF 2.1.0 without leaking raw secret
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(ds), "--sarif", str(sarif_file), "--format", "table"])
    assert exc.value.code == PreflightError.exit_code
    out = capsys.readouterr().out
    assert "secret_openai_or_api_key" in out
    assert "pii_email" in out
    assert "pii_cn_phone" in out
    assert "pii_cn_id_card" in out
    assert fake_openai not in out
    sarif_doc = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == 4

    # Redact with --apply cleans file and exits 0
    cli.main(["scan", str(ds), "--redact", "--apply"])
    cleaned = f.read_text(encoding="utf-8")
    assert "[REDACTED_API_KEY]" in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_PHONE]" in cleaned
    assert "[REDACTED_ID_CARD]" in cleaned
    assert invalid_18digit in cleaned  # invalid checksum ID left untouched

    # Re-scanning cleaned directory passes cleanly
    capsys.readouterr()
    cli.main(["scan", str(ds)])
    assert "SCAN_OK\tclean" in capsys.readouterr().out

    # --apply without --redact is rejected
    with pytest.raises(SystemExit) as exc2:
        cli.main(["scan", str(ds), "--apply"])
    assert exc2.value.code == UsageError.exit_code


def test_convert_csv_alpaca_openai_sharegpt_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    alpaca_csv = tmp_path / "alpaca.csv"
    alpaca_csv.write_bytes(b"instruction,output\nSay hi,Hello!\n2+2?,4\n")

    openai_out = tmp_path / "openai.jsonl"
    cli.main(["convert", str(alpaca_csv), "--output", str(openai_out), "--to", "openai"])
    assert "CONVERT_OK" in capsys.readouterr().out
    rows = [json.loads(line) for line in openai_out.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["messages"] == [
        {"role": "user", "content": "Say hi"},
        {"role": "assistant", "content": "Hello!"},
    ]

    sharegpt_out = tmp_path / "sharegpt.jsonl"
    res = GuardClient.convert(openai_out, sharegpt_out, target_format="sharegpt")
    assert res["records"] == 2
    sg_rows = [json.loads(line) for line in sharegpt_out.read_text(encoding="utf-8").splitlines()]
    assert sg_rows[1]["conversations"] == [
        {"from": "human", "value": "2+2?"},
        {"from": "gpt", "value": "4"},
    ]

    # ShareGPT -> OpenAI -> TSV
    back_openai = tmp_path / "back_openai.jsonl"
    GuardClient.convert(sharegpt_out, back_openai, target_format="openai")
    tsv_out = tmp_path / "out.tsv"
    GuardClient.convert(alpaca_csv, tsv_out, target_format="tsv")
    assert "instruction\toutput" in tsv_out.read_text(encoding="utf-8")

    # Refuses overwrite without --force
    with pytest.raises(UsageError):
        transform.convert_dataset_file(alpaca_csv, tsv_out, target_format="tsv", force=False)


def test_sample_deterministic_and_train_val_split(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "full.csv"
    lines = ["id,text"] + [f"{i},row_{i}" for i in range(1, 21)]
    src.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))

    out1 = tmp_path / "s1.csv"
    out2 = tmp_path / "s2.csv"
    cli.main(["sample", str(src), "--output", str(out1), "--n", "5", "--seed", "123"])
    cli.main(["sample", str(src), "--output", str(out2), "--n", "5", "--seed", "123"])
    assert out1.read_bytes() == out2.read_bytes()
    assert len(out1.read_text(encoding="utf-8").splitlines()) == 6  # header + 5 rows

    # Train/val split via CLI + SDK
    train_out = tmp_path / "train.csv"
    val_out = tmp_path / "val.csv"
    res = GuardClient.sample(src, train_out, val_ratio=0.2, val_output=val_out, seed=7)
    assert res["writtenRecords"] == 16
    assert res["valRecords"] == 4
    assert train_out.read_text(encoding="utf-8").splitlines()[0] == "id,text"
    assert val_out.read_text(encoding="utf-8").splitlines()[0] == "id,text"

    # Validation errors
    with pytest.raises(UsageError):
        transform.sample_dataset_file(src, tmp_path / "bad.csv")
    with pytest.raises(UsageError):
        transform.sample_dataset_file(src, tmp_path / "bad.csv", n=0)
    with pytest.raises(UsageError):
        transform.sample_dataset_file(src, tmp_path / "bad.csv", ratio=1.5)


def _read_csv_rows(path: Path) -> list[list[str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.reader(handle))


def test_sample_csv_preserves_quoted_multiline_records(tmp_path: Path) -> None:
    src = tmp_path / "multiline.csv"
    src.write_bytes(
        b'id,text\n1,"first line\nsecond line"\n2,plain\n3,"third line\nfourth line"\n4,end\n'
    )
    train = tmp_path / "train.csv"
    val = tmp_path / "val.csv"

    result = transform.sample_dataset_file(
        src, train, val_ratio=0.25, val_output=val, seed=7
    )

    assert result["totalRecords"] == 4
    assert result["writtenRecords"] == 3
    assert result["valRecords"] == 1
    train_rows = _read_csv_rows(train)
    val_rows = _read_csv_rows(val)
    assert train_rows[0] == val_rows[0] == ["id", "text"]
    assert len(train_rows) == 4
    assert len(val_rows) == 2
    sampled = {row[0]: row[1] for row in train_rows[1:] + val_rows[1:]}
    assert sampled == {
        "1": "first line\nsecond line",
        "2": "plain",
        "3": "third line\nfourth line",
        "4": "end",
    }


def test_split_csv_preserves_quoted_multiline_records(tmp_path: Path) -> None:
    src = tmp_path / "multiline.csv"
    src.write_bytes(b'id,text\n1,"first line\nsecond line"\n2,plain\n3,"third\nfourth"\n')
    output_dir = tmp_path / "shards"

    result = sanitizer.split_dataset_file(src, output_dir=output_dir, max_lines=1)

    assert result["totalRecords"] == 3
    assert result["shardCount"] == 3
    split_rows: list[list[str]] = []
    for shard in result["shards"]:
        rows = _read_csv_rows(Path(shard["path"]))
        assert rows[0] == ["id", "text"]
        assert len(rows) == 2
        split_rows.extend(rows[1:])
    assert split_rows == [
        ["1", "first line\nsecond line"],
        ["2", "plain"],
        ["3", "third\nfourth"],
    ]


def test_large_csv_cell_deep_check_and_profile_do_not_truncate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    large_value = "x" * 131_073
    src = tmp_path / "large.csv"
    src.write_text(f'id,text\n1,"{large_value}"\n', encoding="utf-8")

    cli.main(["check", str(src), "--deep"])
    assert "CHECK_OK" in capsys.readouterr().out
    result = profiler.profile_dataset([(src, "large.csv")])
    detail = result["files"][0]["profile"]
    assert detail["rows"] == 1
    assert detail["truncated"] is False
    assert detail["warnings"] == []
    assert len(_read_csv_rows(src)[1][1]) == len(large_value)


def test_redaction_preserves_crlf_and_rejects_invalid_utf8(tmp_path: Path) -> None:
    token = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2"
    src = tmp_path / "crlf.txt"
    original = f"before\r\nkey={token}\r\nafter\r\n".encode()
    src.write_bytes(original)

    preview = security.scan_dataset_files([(src, "crlf.txt")], redact=True, apply=False)
    assert preview["redactedFiles"] == [
        {"path": "crlf.txt", "redactions": 1, "applied": False}
    ]
    assert src.read_bytes() == original

    security.scan_dataset_files([(src, "crlf.txt")], redact=True, apply=True)
    assert src.read_bytes() == b"before\r\nkey=[REDACTED_API_KEY]\r\nafter\r\n"

    invalid = tmp_path / "invalid.txt"
    invalid_bytes = f"key={token}\ninvalid=".encode() + b"\xff\n"
    invalid.write_bytes(invalid_bytes)
    # Read-only scan still detects the secret without crashing on non-UTF-8 bytes
    scan_only = security.scan_dataset_files([(invalid, "invalid.txt")], redact=False, apply=False)
    assert scan_only["totalFindings"] == 1
    # In-place redaction refuses to rewrite invalid UTF-8 and leaves the file untouched
    with pytest.raises(UsageError, match="not valid UTF-8"):
        security.scan_dataset_files([(invalid, "invalid.txt")], redact=True, apply=True)
    assert invalid.read_bytes() == invalid_bytes


def test_init_card_redacts_sample_and_marks_verification_pending(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    token = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2"
    long_value = "sensitive-" + "x" * 1000
    (ds / "train.jsonl").write_text(
        json.dumps({"text": f"key={token}", "email": "alice@example.com", "long": long_value})
        + "\n",
        encoding="utf-8",
    )

    card = inspector.generate_dataset_card(ds, repo_id="Owner/ds")

    assert token not in card
    assert "alice@example.com" not in card
    assert "[REDACTED_API_KEY]" in card
    assert "[REDACTED_EMAIL]" in card
    assert long_value not in card
    assert "...[truncated]" in card
    assert "## Pre-upload Verification Checklist" in card
    assert "| pass |" not in card
    assert "| Remote file size equals local size | pending |" in card


def test_pipeline_html_creates_missing_parent_directories(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(b'{"prompt":"hello","response":"world"}\n')
    report = tmp_path / "missing" / "nested" / "report.html"

    cli.main(["pipeline", str(ds), "--steps", "audit", "--html", str(report)])

    assert "PIPELINE_OK" in capsys.readouterr().out
    assert report.is_file()
    assert "READY FOR UPLOAD" in report.read_text(encoding="utf-8")


def test_default_lfs_extensions_include_txt_and_tsv() -> None:
    files = [
        (Path("notes.txt"), "data/notes.txt"),
        (Path("table.tsv"), "data/table.tsv"),
        (Path("README.md"), "README.md"),
    ]
    assert snapshot.upload_extensions(files, None) == {".txt", ".tsv"}


def test_sync_apply_blocks_on_matching_gitattributes_lfs_rules(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "notes.txt").write_bytes(b"hello\n")

    remote_entries = [{"path": ".gitattributes", "sha": "ga-sha"}]
    ga_b64 = base64.b64encode(b"*.txt filter=lfs diff=lfs merge=lfs -text\n").decode("ascii")

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "list_repo_file_entries", return_value=remote_entries),
        patch.object(client, "get_contents", return_value={"sha": "ga-sha", "content": ga_b64}),
        patch.object(client, "write_file") as write_file,
        pytest.raises(SystemExit) as exc_info,
    ):
        cli.main(["sync", str(ds), "--repo-id", "Owner/repo", "--apply"])
    assert exc_info.value.code == PreflightError.exit_code
    write_file.assert_not_called()


def test_upload_verify_failure_evicts_bad_file_from_resume_state(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    target = ds / "notes.txt"
    target.write_bytes(b"real content\n")
    state_file = tmp_path / "state.json"

    ga_empty = {"sha": "ga-sha", "content": base64.b64encode(b"").decode("ascii")}
    pointer_body = b"version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 13\n"
    bad_remote = {
        "sha": "ptr-sha",
        "size": 13,
        "is_lfs": True,
        "content": base64.b64encode(pointer_body).decode("ascii"),
    }

    def fake_get_contents(_repo: str, path: str, _tok: str, **_kw: object) -> object:
        if path == ".gitattributes":
            return ga_empty
        if write_file.called:
            return bad_remote
        return None

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "get_contents", side_effect=fake_get_contents),
        patch.object(client, "write_file") as write_file,
        pytest.raises(SystemExit) as exc_info,
    ):
        cli.main(
            [
                "upload",
                str(ds),
                "--repo-id",
                "Owner/repo",
                "--state-file",
                str(state_file),
                "--verify",
            ]
        )
    assert exc_info.value.code == VerificationError.exit_code
    state = receipt.load_upload_state(state_file, repo_id="Owner/repo", branch="master")
    assert "notes.txt" not in state["completed"]
    assert "notes.txt" in state["failed"]


def test_pull_leaves_no_partial_files_when_sibling_is_lfs_pointer(tmp_path: Path) -> None:
    dest = tmp_path / "pulled"
    good_bytes = b'{"ok":true}\n'
    good_sha = client.git_blob_sha(good_bytes)
    remote_entries = [
        {"path": "good.jsonl", "sha": good_sha},
        {"path": "bad.txt", "sha": "bad-sha"},
    ]

    def fake_get_contents(_repo: str, path: str, _tok: str, **_kw: object) -> object:
        if path == "good.jsonl":
            return {
                "sha": good_sha,
                "is_lfs": False,
                "content": base64.b64encode(good_bytes).decode("ascii"),
            }
        return {"sha": "bad-sha", "is_lfs": True, "content": ""}

    with (
        patch.object(client, "list_repo_file_entries", return_value=remote_entries),
        patch.object(client, "get_contents", side_effect=fake_get_contents),
        pytest.raises(VerificationError, match="Git LFS pointer"),
    ):
        lifecycle.pull_dataset("Owner/repo", "tok", dest, workers=2)

    assert not (dest / "good.jsonl").exists()
    assert not list(dest.rglob("*.tmp"))
