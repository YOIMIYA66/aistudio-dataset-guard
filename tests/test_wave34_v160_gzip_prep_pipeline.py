"""Wave 34 tests: full ``.jsonl.gz`` read/write support across transform and sanitizer."""

from __future__ import annotations

import csv
import gzip
import json
import os
from pathlib import Path

import pytest

from aistudio_dataset_guard import sanitizer, transform
from aistudio_dataset_guard.exceptions import PreflightError, UsageError


def _gz_blob(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


def _write_gz(path: Path, data: bytes) -> None:
    path.write_bytes(_gz_blob(data))


def _read_gz(path: Path) -> bytes:
    return gzip.decompress(path.read_bytes())


def _jsonl(records: list[dict[str, object]]) -> bytes:
    return b"".join(json.dumps(rec, ensure_ascii=False).encode("utf-8") + b"\n" for rec in records)


def _symlink_or_skip(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are not available on this platform")


# ---------------------------------------------------------------------------
# convert_dataset_file
# ---------------------------------------------------------------------------


def test_convert_gz_input_to_plain_jsonl(tmp_path: Path) -> None:
    records = [{"id": 1, "text": "hello"}, {"id": 2, "text": "world"}]
    src = tmp_path / "in.jsonl.gz"
    _write_gz(src, _jsonl(records))
    out = tmp_path / "out.jsonl"

    result = transform.convert_dataset_file(src, out, target_format="jsonl")

    assert result["records"] == 2
    assert result["bytes"] == out.stat().st_size
    assert [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] == records


def test_convert_gz_detection_is_case_insensitive(tmp_path: Path) -> None:
    src = tmp_path / "UPPER.JSONL.GZ"
    _write_gz(src, _jsonl([{"id": 1}]))
    out = tmp_path / "out.jsonl"

    result = transform.convert_dataset_file(src, out, target_format="jsonl")

    assert result["records"] == 1
    assert json.loads(out.read_text(encoding="utf-8")) == {"id": 1}


def test_convert_plain_jsonl_to_gz_is_deterministic(tmp_path: Path) -> None:
    records = [{"id": i, "text": f"row {i}"} for i in range(5)]
    src = tmp_path / "in.jsonl"
    src.write_bytes(_jsonl(records))
    out1 = tmp_path / "out1.jsonl.gz"
    out2 = tmp_path / "out2.jsonl.gz"

    r1 = transform.convert_dataset_file(src, out1, target_format="jsonl")
    transform.convert_dataset_file(src, out2, target_format="jsonl")

    assert r1["records"] == 5
    assert r1["bytes"] == out1.stat().st_size
    blob = out1.read_bytes()
    assert blob[:4] == b"\x1f\x8b\x08\x00"
    assert blob[4:8] == b"\x00\x00\x00\x00"  # mtime=0 keeps headers reproducible
    assert out1.read_bytes() == out2.read_bytes()
    assert _read_gz(out1) == _jsonl(records)


def test_convert_gz_to_openai_gz(tmp_path: Path) -> None:
    src = tmp_path / "alpaca.jsonl.gz"
    _write_gz(src, _jsonl([{"instruction": "Say hi", "output": "Hello!"}]))
    out = tmp_path / "openai.jsonl.gz"

    result = transform.convert_dataset_file(src, out, target_format="openai")

    assert result["records"] == 1
    rows = [json.loads(line) for line in _read_gz(out).decode("utf-8").splitlines()]
    assert rows[0]["messages"] == [
        {"role": "user", "content": "Say hi"},
        {"role": "assistant", "content": "Hello!"},
    ]


def test_convert_gz_to_csv_keeps_normal_format(tmp_path: Path) -> None:
    src = tmp_path / "in.jsonl.gz"
    _write_gz(src, _jsonl([{"a": "x", "b": 1}, {"a": "y", "b": 2}]))
    out = tmp_path / "out.csv"

    result = transform.convert_dataset_file(src, out, target_format="csv")

    assert result["records"] == 2
    with out.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows == [["a", "b"], ["x", "1"], ["y", "2"]]


def test_convert_csv_to_sharegpt_gz(tmp_path: Path) -> None:
    src = tmp_path / "alpaca.csv"
    src.write_bytes(b"instruction,output\nSay hi,Hello!\n")
    out = tmp_path / "sharegpt.jsonl.gz"

    result = transform.convert_dataset_file(src, out, target_format="sharegpt")

    assert result["records"] == 1
    rows = [json.loads(line) for line in _read_gz(out).decode("utf-8").splitlines()]
    assert rows[0]["conversations"] == [
        {"from": "human", "value": "Say hi"},
        {"from": "gpt", "value": "Hello!"},
    ]


def test_convert_corrupt_gzip_raises_usage_error_without_partial_output(tmp_path: Path) -> None:
    src = tmp_path / "corrupt.jsonl.gz"
    src.write_bytes(b"this is definitely not gzip\n")
    out = tmp_path / "out.jsonl"

    with pytest.raises(UsageError):
        transform.convert_dataset_file(src, out, target_format="jsonl")

    assert not out.exists()
    assert not any(p.suffix == ".tmp" for p in tmp_path.iterdir())


def test_convert_rejects_jsonl_gz_suffix_for_tabular_formats(tmp_path: Path) -> None:
    src = tmp_path / "in.jsonl"
    src.write_bytes(_jsonl([{"a": 1}]))
    out = tmp_path / "out.jsonl.gz"

    with pytest.raises(UsageError):
        transform.convert_dataset_file(src, out, target_format="csv")
    assert not out.exists()


def test_convert_rejects_symlink_input(tmp_path: Path) -> None:
    real = tmp_path / "real.jsonl.gz"
    _write_gz(real, _jsonl([{"a": 1}]))
    link = tmp_path / "link.jsonl.gz"
    _symlink_or_skip(link, real)

    with pytest.raises(PreflightError):
        transform.convert_dataset_file(link, tmp_path / "out.jsonl", target_format="jsonl")


def test_convert_rejects_symlink_output(tmp_path: Path) -> None:
    src = tmp_path / "in.jsonl"
    src.write_bytes(_jsonl([{"a": 1}]))
    target = tmp_path / "existing.jsonl.gz"
    _write_gz(target, b"")
    link = tmp_path / "out_link.jsonl.gz"
    _symlink_or_skip(link, target)

    with pytest.raises(UsageError):
        transform.convert_dataset_file(src, link, target_format="jsonl", force=True)


# ---------------------------------------------------------------------------
# sample_dataset_file
# ---------------------------------------------------------------------------


def test_sample_gz_matches_plain_determinism(tmp_path: Path) -> None:
    data = b"".join(
        json.dumps({"id": i, "text": f"row {i}"}).encode() + b"\n" for i in range(9)
    )
    plain = tmp_path / "input.jsonl"
    plain.write_bytes(data)
    gz = tmp_path / "input.jsonl.gz"
    _write_gz(gz, data)

    plain_out = tmp_path / "plain.jsonl"
    gz_out = tmp_path / "gz.jsonl.gz"
    plain_res = transform.sample_dataset_file(plain, plain_out, n=4, seed=19)
    gz_res = transform.sample_dataset_file(gz, gz_out, n=4, seed=19)

    assert gz_res["totalRecords"] == plain_res["totalRecords"] == 9
    assert gz_res["writtenRecords"] == plain_res["writtenRecords"] == 4
    assert _read_gz(gz_out) == plain_out.read_bytes()


def test_sample_gz_val_split_matches_plain(tmp_path: Path) -> None:
    data = b"".join(
        json.dumps({"id": i, "text": f"row {i}"}).encode() + b"\n" for i in range(9)
    )
    plain = tmp_path / "input.jsonl"
    plain.write_bytes(data)
    gz = tmp_path / "input.jsonl.gz"
    _write_gz(gz, data)

    plain_train = tmp_path / "ptrain.jsonl"
    plain_val = tmp_path / "pval.jsonl"
    plain_res = transform.sample_dataset_file(
        plain, plain_train, val_ratio=0.25, val_output=plain_val, seed=19
    )

    gz_train = tmp_path / "gtrain.jsonl.gz"
    gz_val = tmp_path / "gval.jsonl.gz"
    gz_res = transform.sample_dataset_file(
        gz, gz_train, val_ratio=0.25, val_output=gz_val, seed=19
    )

    assert gz_res["valRecords"] == plain_res["valRecords"] == 2
    assert gz_res["writtenRecords"] == plain_res["writtenRecords"] == 7
    assert _read_gz(gz_train) == plain_train.read_bytes()
    assert _read_gz(gz_val) == plain_val.read_bytes()


def test_sample_empty_gz_produces_empty_output(tmp_path: Path) -> None:
    src = tmp_path / "empty.jsonl.gz"
    _write_gz(src, b"")
    out = tmp_path / "out.jsonl.gz"

    result = transform.sample_dataset_file(src, out, n=3)

    assert result["totalRecords"] == 0
    assert result["writtenRecords"] == 0
    assert _read_gz(out) == b""


def test_sample_corrupt_gzip_raises_usage_error(tmp_path: Path) -> None:
    src = tmp_path / "bad.jsonl.gz"
    src.write_bytes(b"not a gzip stream")

    with pytest.raises(UsageError):
        transform.sample_dataset_file(src, tmp_path / "out.jsonl", n=1)


# ---------------------------------------------------------------------------
# filter_jsonl_file
# ---------------------------------------------------------------------------


def test_filter_gz_roundtrip_with_rejected_output(tmp_path: Path) -> None:
    lines = [
        b'{"text": "hello world"}\n',
        b'{"text": "hello world"}\n',  # exact duplicate
        b'{"text": "HELLO, WORLD!"}\n',  # normalized duplicate
        b'{"text": "x"}\n',  # too short
        b'{"other": 1}\n',  # missing required key
        b"not json\n",  # invalid
    ]
    src = tmp_path / "raw.jsonl.gz"
    _write_gz(src, b"".join(lines))
    out = tmp_path / "clean.jsonl.gz"
    rejected = tmp_path / "rejected.jsonl.gz"

    result = transform.filter_jsonl_file(
        src,
        out,
        require_keys=["text"],
        min_chars=5,
        dedupe_exact=True,
        dedupe_normalized=True,
        rejected_output_path=rejected,
    )

    assert result["total"] == 6
    assert result["kept"] == 1
    assert result["droppedInvalid"] == 1
    assert result["droppedSchema"] == 1
    assert result["droppedLength"] == 1
    assert result["droppedDuplicate"] == 2
    assert result["rejectedOutput"] == str(rejected.resolve())
    assert [json.loads(x) for x in _read_gz(out).decode("utf-8").splitlines()] == [
        {"text": "hello world"}
    ]
    assert len(_read_gz(rejected).decode("utf-8").splitlines()) == 5


def test_filter_gz_drop_invalid_false_raises(tmp_path: Path) -> None:
    src = tmp_path / "raw.jsonl.gz"
    _write_gz(src, b'{"a": 1}\nnot json\n')
    out = tmp_path / "clean.jsonl.gz"

    with pytest.raises(UsageError):
        transform.filter_jsonl_file(src, out, drop_invalid=False)
    assert not out.exists()


def test_filter_gz_min_and_max_chars(tmp_path: Path) -> None:
    src = tmp_path / "raw.jsonl.gz"
    _write_gz(
        src,
        b'{"text": "tiny"}\n{"text": "a suitably long record"}\n',
    )
    out = tmp_path / "clean.jsonl"

    result = transform.filter_jsonl_file(src, out, min_chars=10, max_chars=40)

    assert result["kept"] == 1
    assert result["droppedLength"] == 1
    assert out.read_text(encoding="utf-8").strip() == '{"text": "a suitably long record"}'


# ---------------------------------------------------------------------------
# split_dataset_file
# ---------------------------------------------------------------------------


def test_split_gz_naming_roundtrip_and_counts(tmp_path: Path) -> None:
    records = [{"i": i} for i in range(7)]
    raw = _jsonl(records)
    src = tmp_path / "big.jsonl.gz"
    _write_gz(src, raw)
    out_dir = tmp_path / "shards"

    result = sanitizer.split_dataset_file(src, output_dir=out_dir, max_lines=3)

    assert result["format"] == "jsonl.gz"
    assert result["totalRecords"] == 7
    assert result["shardCount"] == 3
    assert [Path(s["path"]).name for s in result["shards"]] == [
        "big_part0001.jsonl.gz",
        "big_part0002.jsonl.gz",
        "big_part0003.jsonl.gz",
    ]
    rebuilt = b"".join(_read_gz(Path(s["path"])) for s in result["shards"])
    assert rebuilt == raw
    assert [s["records"] for s in result["shards"]] == [3, 3, 1]


def test_split_gz_dry_run_creates_no_files(tmp_path: Path) -> None:
    src = tmp_path / "big.jsonl.gz"
    _write_gz(src, _jsonl([{"i": i} for i in range(5)]))
    out_dir = tmp_path / "shards"

    result = sanitizer.split_dataset_file(src, output_dir=out_dir, max_lines=2, dry_run=True)

    assert result["shardCount"] == 3
    assert result["dryRun"] is True
    assert not out_dir.exists()


def test_split_gz_cleans_up_on_corrupt_mid_stream(tmp_path: Path) -> None:
    # >64 KiB decompressed so shards are committed before the truncated trailer errors out.
    records = [{"i": i, "pad": "x" * 1024} for i in range(120)]
    blob = _gz_blob(_jsonl(records))
    truncated = blob[:-8]  # drop the gzip trailer -> EOFError at end of stream
    src = tmp_path / "big.jsonl.gz"
    src.write_bytes(truncated)
    out_dir = tmp_path / "shards"

    with pytest.raises(UsageError):
        sanitizer.split_dataset_file(src, output_dir=out_dir, max_lines=1)

    assert out_dir.exists()
    assert not list(out_dir.iterdir())


# ---------------------------------------------------------------------------
# fix_dataset_files
# ---------------------------------------------------------------------------


def test_fix_gz_dry_run_apply_and_idempotent(tmp_path: Path) -> None:
    raw = b'\xef\xbb\xbf{"id": 1}\r\n\r\n{"id": 1}\r\n{"id": 2}\r\n'
    src = tmp_path / "dirty.jsonl.gz"
    _write_gz(src, raw)
    original_blob = src.read_bytes()

    preview = sanitizer.fix_dataset_files([(src, "dirty.jsonl.gz")], dedupe_jsonl=True)
    assert len(preview) == 1
    item = preview[0]
    assert item.bytes_before == len(raw)
    assert item.bytes_after == len(b'{"id": 1}\n{"id": 2}\n')
    assert item.changes == [
        "strip_utf8_bom",
        "normalize_lf(4)",
        "strip_blank_lines(1)",
        "dedupe_jsonl(1)",
    ]
    assert item.applied is False
    assert src.read_bytes() == original_blob

    applied = sanitizer.fix_dataset_files(
        [(src, "dirty.jsonl.gz")], dedupe_jsonl=True, apply=True
    )
    assert applied[0].applied is True
    assert applied[0].bytes_after == len(b'{"id": 1}\n{"id": 2}\n')
    assert _read_gz(src) == b'{"id": 1}\n{"id": 2}\n'
    assert not any(p.suffix == ".tmp" for p in tmp_path.iterdir())

    again = sanitizer.fix_dataset_files([(src, "dirty.jsonl.gz")], dedupe_jsonl=True)
    assert again == []


def test_fix_gz_corrupt_raises_usage_error(tmp_path: Path) -> None:
    src = tmp_path / "bad.jsonl.gz"
    src.write_bytes(b"\x1f\x8b\x08\x00garbage")

    with pytest.raises(UsageError):
        sanitizer.fix_dataset_files([(src, "bad.jsonl.gz")], dedupe_jsonl=True)


def test_fix_gz_apply_rejects_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real.jsonl.gz"
    _write_gz(real, b'\xef\xbb\xbf{"a": 1}\r\n')
    link = tmp_path / "link.jsonl.gz"
    _symlink_or_skip(link, real)

    with pytest.raises(UsageError):
        sanitizer.fix_dataset_files([(link, "link.jsonl.gz")], apply=True)


# ---------------------------------------------------------------------------
# Decompression bomb caps
# ---------------------------------------------------------------------------


def test_transform_gzip_bomb_cap_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transform, "MAX_GZIP_DECOMPRESSED_BYTES", 256)
    payload = json.dumps({"text": "x" * 5000}).encode() + b"\n"
    src = tmp_path / "bomb.jsonl.gz"
    _write_gz(src, payload)
    out = tmp_path / "out.jsonl"

    with pytest.raises(UsageError):
        transform.sample_dataset_file(src, out, n=1)
    assert not out.exists()


def test_sanitizer_gzip_bomb_cap_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sanitizer, "MAX_GZIP_DECOMPRESSED_BYTES", 256)
    payload = b"".join(json.dumps({"i": i, "pad": "y" * 500}).encode() + b"\n" for i in range(4))
    src = tmp_path / "bomb.jsonl.gz"
    _write_gz(src, payload)
    out_dir = tmp_path / "shards"

    with pytest.raises(UsageError):
        sanitizer.split_dataset_file(src, output_dir=out_dir, max_lines=1)
    if out_dir.exists():
        assert not list(out_dir.iterdir())
