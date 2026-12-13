"""Wave 19 tests: streaming deep inspection and O(1)-memory atomic dataset conversion."""

from __future__ import annotations

import json
import os
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import client, inspector, snapshot, transform
from aistudio_dataset_guard.exceptions import SnapshotDriftError, UsageError

MIB = 1024 * 1024
PEAK_BUDGET_BYTES = 4 * MIB
FILLER = "x" * 2000
LINE_COUNT = 4500


def _inspect(path: Path) -> list[dict[str, Any]]:
    bound = {
        repo_path: local_path
        for local_path, repo_path in snapshot.iter_files(
            snapshot.validate_local_upload_root(path.parent)
        )
    }
    findings = inspector.inspect_local_files([(bound[path.name], path.name)], deep=True)
    return [{"code": f.code, "severity": f.severity, "message": f.message} for f in findings]


def _write_big_jsonl(path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for idx in range(LINE_COUNT):
            handle.write(json.dumps({"id": idx, "instruction": FILLER}) + "\n")
    assert path.stat().st_size > 8 * MIB


def _traced_peak(call: Any) -> tuple[Any, int]:
    tracemalloc.start()
    try:
        result = call()
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, peak


def test_inspect_streams_large_jsonl_and_csv_with_bounded_memory(tmp_path: Path) -> None:
    big_jsonl = tmp_path / "big.jsonl"
    _write_big_jsonl(big_jsonl)
    findings, peak = _traced_peak(lambda: _inspect(big_jsonl))
    assert findings == []
    assert peak < PEAK_BUDGET_BYTES

    big_csv = tmp_path / "big.csv"
    with big_csv.open("w", encoding="utf-8", newline="") as handle:
        handle.write("id,text\n")
        for idx in range(LINE_COUNT):
            handle.write(f'{idx},"{FILLER}"\n')
    assert big_csv.stat().st_size > 8 * MIB
    findings, peak = _traced_peak(lambda: _inspect(big_csv))
    assert findings == []
    assert peak < PEAK_BUDGET_BYTES


def test_inspect_jsonl_findings_preserve_codes_messages_and_order(tmp_path: Path) -> None:
    dup = tmp_path / "dup.jsonl"
    dup.write_bytes(client.UTF8_BOM + b'{"a": 1}\r\n{"a": 1}\r\n')
    assert _inspect(dup) == [
        {
            "code": "utf8_bom",
            "severity": "warning",
            "message": "JSONL file starts with UTF-8 BOM which may break some trainers: dup.jsonl",
        },
        {
            "code": "crlf_line_endings",
            "severity": "warning",
            "message": "JSONL file uses CRLF line endings; prefer LF for Linux training jobs: dup.jsonl",
        },
        {
            "code": "duplicate_jsonl_records",
            "severity": "warning",
            "message": "JSONL file contains 1 exact duplicate record(s): dup.jsonl",
        },
    ]

    invalid = tmp_path / "invalid.jsonl"
    invalid.write_bytes(b'{"ok": 1}\n\n{bad json}\n{"ok": 2}\n')
    findings = _inspect(invalid)
    assert [f["code"] for f in findings] == ["invalid_jsonl"]
    assert findings[0]["message"].startswith("invalid JSONL in invalid.jsonl at line 3: ")

    empty = tmp_path / "empty.jsonl"
    empty.write_bytes(b"\n   \n")
    assert [f["code"] for f in _inspect(empty)] == ["empty_jsonl"]

    # A BOM/CRLF file whose tail is invalid UTF-8 reports only invalid_utf8 (never empty_jsonl).
    bad_utf8 = tmp_path / "bad_utf8.jsonl"
    bad_utf8.write_bytes(client.UTF8_BOM + b'{"ok": 1}\r\n{"a": "\xff"}\r\n')
    findings = _inspect(bad_utf8)
    assert [f["code"] for f in findings] == ["invalid_utf8"]
    assert findings[0]["message"].startswith("invalid UTF-8 encoding in bad_utf8.jsonl: ")


def test_inspect_json_csv_and_plain_text_findings(tmp_path: Path) -> None:
    mismatch = tmp_path / "cols.csv"
    mismatch.write_bytes(b"a,b\n1,2\n3\n")
    assert _inspect(mismatch) == [
        {
            "code": "csv_column_mismatch",
            "severity": "error",
            "message": "CSV column mismatch in cols.csv at line 3: expected 2 column(s), found 1",
        }
    ]

    # RFC-4180 multi-line quoted field is one record, so the embedded newline is not a mismatch.
    quoted = tmp_path / "quoted.csv"
    quoted.write_bytes(b'a,b\n1,"first\nsecond"\n3,4\n')
    assert _inspect(quoted) == []

    bad_json = tmp_path / "bad.json"
    bad_json.write_bytes(b"{broken")
    assert _inspect(bad_json) == [
        {
            "code": "invalid_json",
            "severity": "error",
            "message": "invalid JSON in bad.json: Expecting property name enclosed in double quotes (line 1)",
        }
    ]

    bad_utf8_json = tmp_path / "bad_utf8.json"
    bad_utf8_json.write_bytes(b'{"a": "\xff"}')
    assert [f["code"] for f in _inspect(bad_utf8_json)] == ["invalid_utf8"]

    bad_txt = tmp_path / "notes.txt"
    bad_txt.write_bytes(b"fine\xff")
    assert [f["code"] for f in _inspect(bad_txt)] == ["invalid_utf8"]
    good_tsv = tmp_path / "data.tsv"
    good_tsv.write_text("a\tb\n1\t2\n", encoding="utf-8")
    assert _inspect(good_tsv) == []


def test_inspect_plain_text_streams_large_file_with_bounded_memory(tmp_path: Path) -> None:
    big_txt = tmp_path / "big.txt"
    chunk = ("y" * (64 * 1024 - 3) + "中文\n").encode("utf-8")
    with big_txt.open("wb") as handle:
        for _ in range(140):
            handle.write(chunk)
    assert big_txt.stat().st_size > 8 * MIB
    findings, peak = _traced_peak(lambda: _inspect(big_txt))
    assert findings == []
    assert peak < PEAK_BUDGET_BYTES


def test_convert_jsonl_to_openai_and_sharegpt_streams_with_bounded_memory(tmp_path: Path) -> None:
    big_jsonl = tmp_path / "big.jsonl"
    _write_big_jsonl(big_jsonl)
    openai_out = tmp_path / "big_openai.jsonl"
    result, peak = _traced_peak(
        lambda: transform.convert_dataset_file(big_jsonl, openai_out, target_format="openai")
    )
    assert peak < PEAK_BUDGET_BYTES
    assert result["records"] == LINE_COUNT
    assert result["bytes"] == openai_out.stat().st_size
    with openai_out.open("r", encoding="utf-8") as handle:
        first = json.loads(next(handle))
        assert first == {"messages": [{"role": "user", "content": FILLER}]}
        assert sum(1 for _ in handle) == LINE_COUNT - 1

    src = tmp_path / "chat.jsonl"
    src.write_bytes(
        client.UTF8_BOM
        + b'{"instruction": "Say hi", "output": "Hello!"}\r\n'
        + b'{"conversations": [{"from": "human", "value": "2+2?"}, {"from": "gpt", "value": "4"}]}\n'
    )
    sharegpt_out = tmp_path / "chat_sharegpt.jsonl"
    sharegpt = transform.convert_dataset_file(src, sharegpt_out, target_format="sharegpt")
    assert sharegpt["records"] == 2
    rows = [json.loads(line) for line in sharegpt_out.read_text(encoding="utf-8").splitlines()]
    assert rows[0] == {
        "conversations": [{"from": "human", "value": "Say hi"}, {"from": "gpt", "value": "Hello!"}]
    }
    assert rows[1]["conversations"][0] == {"from": "human", "value": "2+2?"}

    plain_out = tmp_path / "chat.jsonl.out"
    plain = transform.convert_dataset_file(src, plain_out, target_format="jsonl")
    assert plain["targetFormat"] == "jsonl"
    assert plain_out.read_bytes() == (
        b'{"instruction": "Say hi", "output": "Hello!"}\n'
        b'{"conversations": [{"from": "human", "value": "2+2?"}, {"from": "gpt", "value": "4"}]}\n'
    )


def test_convert_csv_to_jsonl_and_jsonl_to_csv_tsv(tmp_path: Path) -> None:
    csv_in = tmp_path / "in.csv"
    csv_in.write_bytes(b'instruction,output\nSay hi,"Hello,\nworld!"\n')
    jsonl_out = tmp_path / "from_csv.jsonl"
    result = transform.convert_dataset_file(csv_in, jsonl_out, target_format="jsonl")
    assert result["records"] == 1
    rows = [json.loads(line) for line in jsonl_out.read_text(encoding="utf-8").splitlines()]
    assert rows == [{"instruction": "Say hi", "output": "Hello,\nworld!"}]

    nested = tmp_path / "nested.jsonl"
    nested.write_text(
        json.dumps({"c": "plain", "a": {"x": 1}, "b": [1, "two"]}) + "\n"
        '{"c": "later", "b": [3], "a": [true], "d": "tail"}\n',
        encoding="utf-8",
    )
    csv_out = tmp_path / "nested.csv"
    result = transform.convert_dataset_file(nested, csv_out, target_format="csv")
    assert result["records"] == 2
    assert result["bytes"] == csv_out.stat().st_size
    assert csv_out.read_text(encoding="utf-8") == (
        'c,a,b,d\nplain,"{""x"": 1}","[1, ""two""]",\nlater,[true],[3],tail\n'
    )

    tsv_out = tmp_path / "nested.tsv"
    result = transform.convert_dataset_file(nested, tsv_out, target_format="tsv")
    assert result["records"] == 2
    assert tsv_out.read_text(encoding="utf-8").splitlines()[0] == "c\ta\tb\td"

    tab_in = tmp_path / "in.tsv"
    tab_in.write_bytes(b"instruction\toutput\nSay hi\tHello!\n")
    back_jsonl = tmp_path / "from_tsv.jsonl"
    transform.convert_dataset_file(tab_in, back_jsonl, target_format="jsonl")
    assert json.loads(back_jsonl.read_text(encoding="utf-8")) == {
        "instruction": "Say hi",
        "output": "Hello!",
    }


def test_convert_mid_stream_failure_leaves_no_partial_output_or_temp_file(tmp_path: Path) -> None:
    src = tmp_path / "broken.jsonl"
    src.write_text('{"instruction": "ok", "output": "fine"}\n{not json}\n', encoding="utf-8")

    for target_format in ("openai", "csv"):
        out = tmp_path / f"fresh_{target_format}.jsonl"
        with pytest.raises(UsageError, match="Invalid JSONL at line 2 of broken.jsonl"):
            transform.convert_dataset_file(src, out, target_format=target_format)
        assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["broken.jsonl"]

    existing = tmp_path / "existing_openai.jsonl"
    existing.write_bytes(b"ORIGINAL\n")
    with pytest.raises(UsageError, match="Invalid JSONL at line 2"):
        transform.convert_dataset_file(src, existing, target_format="openai", force=True)
    assert existing.read_bytes() == b"ORIGINAL\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["broken.jsonl", "existing_openai.jsonl"]


def test_inspect_jsonl_keeps_legacy_findings_around_malformed_line(tmp_path: Path) -> None:
    path = tmp_path / "mixed.jsonl"
    path.write_bytes(b'{"a": 1}\n{"a": 1}\n{bad json}\r\n{"a": 1}\n')
    assert _inspect(path) == [
        {
            "code": "crlf_line_endings",
            "severity": "warning",
            "message": "JSONL file uses CRLF line endings; prefer LF for Linux training jobs: mixed.jsonl",
        },
        {
            "code": "invalid_jsonl",
            "severity": "error",
            "message": "invalid JSONL in mixed.jsonl at line 3: Expecting property name enclosed in double quotes",
        },
        {
            "code": "duplicate_jsonl_records",
            "severity": "warning",
            "message": "JSONL file contains 1 exact duplicate record(s): mixed.jsonl",
        },
    ]


def test_streaming_reads_reject_source_replaced_after_validation(tmp_path: Path) -> None:
    src = tmp_path / "bound.jsonl"
    src.write_bytes(b'{"a": 1}\n')
    bound = {
        repo_path: local_path
        for local_path, repo_path in snapshot.iter_files(snapshot.validate_local_upload_root(tmp_path))
    }["bound.jsonl"]
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b'{"a": 1}\n{"a": 2}\n')
    os.replace(replacement, src)

    with pytest.raises(SnapshotDriftError):
        inspector._inspect_jsonl(bound, "bound.jsonl")
    with pytest.raises(SnapshotDriftError):
        list(transform._iter_records(bound))


def test_inspect_csv_keeps_invalid_utf8_precedence_after_column_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "bad_after_mismatch.csv"
    path.write_bytes(b"a,b\n1\n2,\xff\n")
    findings = _inspect(path)
    assert len(findings) == 1
    assert findings[0]["code"] == "invalid_utf8"


def test_inspect_jsonl_preserves_file_level_utf8_byte_offset(tmp_path: Path) -> None:
    path = tmp_path / "offset.jsonl"
    line1 = b'{"ok": 1}\n'
    path.write_bytes(line1 + b'{"bad": "\xff"}\n')
    findings = _inspect(path)
    assert len(findings) == 1
    assert findings[0]["code"] == "invalid_utf8"
    expected_pos = len(line1) + len(b'{"bad": "')
    assert f"position {expected_pos}" in findings[0]["message"]
