from __future__ import annotations

import csv
import hashlib
import json
import random
import tracemalloc
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any

import pytest

from aistudio_dataset_guard import (
    inspector,
    pipeline,
    profiler,
    sanitizer,
    security,
    snapshot,
    transform,
)
from aistudio_dataset_guard.exceptions import PreflightError


def _bound_files(root: Path) -> list[tuple[Path, str]]:
    return snapshot.iter_files(root)


def test_single_pass_audit_exact_mixed_dataset_parity(tmp_path: Path) -> None:
    token = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2"
    first = json.dumps({"text": "alice@example.com", "key": token}).encode()
    payloads = {
        "train.jsonl": b"\xef\xbb\xbf" + first + b"\r\n\r\n" + first + b"\r\n"
        b'{"text":"second"}\r{"text":"third"}\n',
        "invalid.jsonl": b'{"ok":1}\n{"bad":"\xff"}\n' + token.encode() + b"\n",
        "table.csv": b'\xef\xbb\xbfid,text,empty\r\n1,alpha,\r\n2,"two\nlines",x\r\n3,only\r\n',
        "invalid.csv": b"a,b\n1\n2,\xff\n3," + token.encode() + b"\n",
        "compound.csv": b"a,b\n\x00\n" + b"1,2\n" * 3000 + b"\xff",
        "invalid.tsv": b"a" * 65534 + b"\xff\n",
        "compound.tsv": b"a\tb\n\x00\n" + b"1\t2\n" * 3000 + b"\xff",
        "data.json": b'[{"text":"alice@example.com"}]',
        "notes.txt": b"hello\r" + token.encode() + b"\r\n",
        "invalid.txt": b"fine\xff\nalice@example.com\n",
        "invalid-large.txt": b"a" * 65534 + b"\xff\n",
        "empty.jsonl": b"",
        "empty.csv": b"",
        "binary.bin": b"\x00\xff\x01",
        ".gitattributes": b"*.jsonl filter=lfs\n",
    }
    for name, raw in payloads.items():
        (tmp_path / name).write_bytes(raw)
    files = _bound_files(tmp_path)

    health = inspector.inspect_local_files(files, deep=True)
    scan = security.scan_dataset_files(files, redact=False, apply=False)
    profile = profiler.profile_dataset(files)
    expected = pipeline.compute_readiness_audit(
        files, health_findings=health, scan_result=scan, profile=profile
    )
    actual = pipeline.compute_readiness_audit(files)

    assert actual == expected
    assert pipeline._single_pass_audit_inputs(files) == (health, scan, profile)


def test_single_pass_audit_opens_each_jsonl_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for index in range(3):
        (tmp_path / f"part{index}.jsonl").write_bytes(
            f'{{"text":"record {index}"}}\n'.encode()
        )
    files = _bound_files(tmp_path)
    original = inspector.open_bound_file
    opens: Counter[str] = Counter()

    @contextmanager
    def counting_open(local_path: Path, opener: Callable[[], IO[Any]]) -> Iterator[IO[Any]]:
        if local_path.suffix == ".jsonl":
            opens[local_path.name] += 1
        with original(local_path, opener) as handle:
            yield handle

    monkeypatch.setattr(inspector, "open_bound_file", counting_open)
    pipeline.compute_readiness_audit(files)

    assert opens == Counter({path.name: 1 for path, _repo_path in files})


def test_pipeline_single_pass_cache_and_fail_fast_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "train.jsonl").write_bytes(b'{"text":"hello"}\n')
    clean_files = _bound_files(clean)
    original = pipeline._single_pass_audit_inputs
    calls = 0

    def counting_pass(files: list[tuple[Path, str]]) -> Any:
        nonlocal calls
        calls += 1
        return original(files)

    monkeypatch.setattr(pipeline, "_single_pass_audit_inputs", counting_pass)
    fast = pipeline.run_local_pipeline(
        clean, clean_files, steps=["check", "scan", "stats", "audit"]
    )
    assert calls == 1
    assert [item["step"] for item in fast["steps"]] == ["check", "scan", "stats", "audit"]
    assert fast["steps"][-1]["detail"] == "score=100/100 grade=A+"

    monkeypatch.setattr(pipeline, "_single_pass_audit_inputs", original)
    monkeypatch.setattr(pipeline, "_audit_fast_path_available", lambda: False)
    reference = pipeline.run_local_pipeline(
        clean, clean_files, steps=["check", "scan", "stats", "audit"]
    )
    assert [item["detail"] for item in fast["steps"]] == [
        item["detail"] for item in reference["steps"]
    ]

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "bad.jsonl").write_bytes(
        b'{"text":"sk-a1b2c3d4e5f6g7h8i9j0k1l2"}\nnot-json\n'
    )
    dirty_files = _bound_files(dirty)
    monkeypatch.setattr(pipeline, "_audit_fast_path_available", lambda: True)
    with pytest.raises(PreflightError) as fast_error:
        pipeline.run_local_pipeline(
            dirty, dirty_files, steps=["check", "scan", "stats", "audit"]
        )
    monkeypatch.setattr(pipeline, "_audit_fast_path_available", lambda: False)
    with pytest.raises(PreflightError) as reference_error:
        pipeline.run_local_pipeline(
            dirty, dirty_files, steps=["check", "scan", "stats", "audit"]
        )
    assert str(fast_error.value) == str(reference_error.value)
    assert "step 'check'" in str(fast_error.value)


def _shuffled_indices(total: int, seed: int) -> list[int]:
    indices = list(range(total))
    random.Random(seed).shuffle(indices)
    return indices


def test_sample_jsonl_streaming_matches_legacy_seed_selection(tmp_path: Path) -> None:
    lines = [f'{{"id":{index},"text":"row {index}"}}'.encode() for index in range(9)]
    src = tmp_path / "input.jsonl"
    src.write_bytes(b"\r\n".join(lines[:3]) + b"\r" + b"\r\n".join(lines[3:]) + b"\r\n")
    normalized = src.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n").splitlines()
    data = [line for line in normalized if line.strip()]
    indices = _shuffled_indices(len(data), 19)

    out_n = tmp_path / "n.jsonl"
    result_n = transform.sample_dataset_file(src, out_n, n=4, seed=19)
    chosen = sorted(indices[:4])
    assert out_n.read_bytes() == b"\n".join(data[index] for index in chosen) + b"\n"
    assert result_n["writtenRecords"] == 4

    out_ratio = tmp_path / "ratio.jsonl"
    result_ratio = transform.sample_dataset_file(src, out_ratio, ratio=0.6, seed=19)
    chosen = sorted(indices[:5])
    assert out_ratio.read_bytes() == b"\n".join(data[index] for index in chosen) + b"\n"
    assert result_ratio["writtenRecords"] == 5

    train = tmp_path / "train.jsonl"
    val = tmp_path / "val.jsonl"
    split = transform.sample_dataset_file(
        src, train, val_ratio=0.25, val_output=val, seed=19
    )
    val_indices = set(indices[:2])
    expected_train = [line for index, line in enumerate(data) if index not in val_indices]
    expected_val = [line for index, line in enumerate(data) if index in val_indices]
    assert train.read_bytes() == b"\n".join(expected_train) + b"\n"
    assert val.read_bytes() == b"\n".join(expected_val) + b"\n"
    assert split["writtenRecords"] == 7
    assert split["valRecords"] == 2


def test_sample_csv_matches_legacy_bytes(tmp_path: Path) -> None:
    src = tmp_path / "input.csv"
    src.write_bytes(
        b'\xef\xbb\xbfid,text\r\n0,plain\r\n1,"two\r\nlines"\r\n'
        b'2,"quote ""x"""\r\n3,\r\n4,last\r\n'
    )
    with src.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.reader(handle))
    legacy_rows = [transform._csv_row_bytes(row, ",") for row in rows if row]
    indices = _shuffled_indices(len(legacy_rows) - 1, 23)
    chosen = sorted(indices[:3])
    expected = legacy_rows[0] + b"".join(legacy_rows[index + 1] for index in chosen)

    out = tmp_path / "sample.csv"
    result = transform.sample_dataset_file(src, out, n=3, seed=23)

    assert out.read_bytes() == expected
    assert result["totalRecords"] == 5
    assert result["writtenRecords"] == 3


def test_sample_large_jsonl_and_csv_have_bounded_peak_memory(tmp_path: Path) -> None:
    text = "x" * 8192
    jsonl = tmp_path / "large.jsonl"
    jsonl_raw = b"".join(
        json.dumps({"id": index, "text": text}).encode() + b"\n" for index in range(384)
    )
    jsonl.write_bytes(jsonl_raw)
    tracemalloc.start()
    jsonl_result = transform.sample_dataset_file(
        jsonl, tmp_path / "jsonl-sample.jsonl", n=17, seed=5
    )
    _current, jsonl_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert jsonl_result["totalRecords"] == 384
    assert jsonl_peak < len(jsonl_raw) // 3

    csv_path = tmp_path / "large.csv"
    csv_raw = b"id,text\n" + b"".join(
        f'{index},"{text}"\n'.encode() for index in range(384)
    )
    csv_path.write_bytes(csv_raw)
    tracemalloc.start()
    csv_result = transform.sample_dataset_file(
        csv_path, tmp_path / "csv-sample.csv", ratio=0.1, seed=5
    )
    _current, csv_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert csv_result["totalRecords"] == 384
    assert csv_result["writtenRecords"] == 38
    assert csv_peak < len(csv_raw) // 3
    assert not list(tmp_path.glob("*.tmp"))


def test_fix_large_jsonl_bounded_memory_and_exact_apply(tmp_path: Path) -> None:
    text = "x" * 8192
    unique = [json.dumps({"id": index, "text": text}).encode() for index in range(192)]
    records = [unique[index % len(unique)] for index in range(384)]
    source_lines: list[bytes] = []
    for index, record in enumerate(records):
        source_lines.append(record)
        if index % 32 == 0:
            source_lines.append(b"   ")
    raw = b"\xef\xbb\xbf" + b"\r\n".join(source_lines) + b"\r\n"
    path = tmp_path / "large.jsonl"
    path.write_bytes(raw)

    seen: set[bytes] = set()
    expected_lines: list[bytes] = []
    for line in source_lines:
        stripped = line.strip()
        if not stripped:
            continue
        digest = hashlib.sha256(stripped).digest()
        if digest not in seen:
            seen.add(digest)
            expected_lines.append(line)
    expected = b"\n".join(expected_lines) + b"\n"

    tracemalloc.start()
    preview = sanitizer.fix_dataset_files([(path, "large.jsonl")], dedupe_jsonl=True)
    _current, dry_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert dry_peak < len(raw) // 3
    assert len(preview) == 1
    assert preview[0].bytes_before == len(raw)
    assert preview[0].bytes_after == len(expected)
    assert preview[0].changes == [
        "strip_utf8_bom",
        f"normalize_lf({raw[3:].count(bytes([13, 10]))})",
        "strip_blank_lines(12)",
        "dedupe_jsonl(192)",
    ]
    assert not preview[0].applied
    assert path.read_bytes() == raw

    tracemalloc.start()
    applied = sanitizer.fix_dataset_files(
        [(path, "large.jsonl")], dedupe_jsonl=True, apply=True
    )
    _current, apply_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert apply_peak < len(raw) // 3
    assert applied[0].applied
    assert applied[0].bytes_after == len(expected)
    assert path.read_bytes() == expected
    assert not list(tmp_path.glob("*.tmp"))


def test_fix_invalid_utf8_jsonl_only_applies_bom_and_newlines(tmp_path: Path) -> None:
    raw = b'\xef\xbb\xbf{"id":1}\r\n\r\n{"id":1}\r\n{"bad":"\xff"}\r\n'
    path = tmp_path / "invalid.jsonl"
    path.write_bytes(raw)
    expected = raw[3:].replace(b"\r\n", b"\n").replace(b"\r", b"\n")

    preview = sanitizer.fix_dataset_files([(path, "invalid.jsonl")], dedupe_jsonl=True)
    assert preview[0].changes == ["strip_utf8_bom", "normalize_lf(4)"]
    assert preview[0].bytes_after == len(expected)
    applied = sanitizer.fix_dataset_files(
        [(path, "invalid.jsonl")], dedupe_jsonl=True, apply=True
    )
    assert applied[0].bytes_before == len(raw)
    assert applied[0].bytes_after == len(expected)
    assert applied[0].applied
    assert path.read_bytes() == expected
