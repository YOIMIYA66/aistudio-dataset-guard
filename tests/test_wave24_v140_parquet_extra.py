"""v1.4.0 optional ``[parquet]`` extra: pyarrow streaming inspect, profile, scan, and convert."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import parquet_io, profiler, security, transform
from aistudio_dataset_guard.exceptions import UsageError

LEAKED_KEY = "sk-" + "a" * 30
LEAKED_EMAIL = "someone@example.com"
INSTALL_HINT = 'pip install "aistudio-dataset-guard[parquet]"'


def _pyarrow() -> tuple[Any, Any]:
    pa = pytest.importorskip("pyarrow")
    pq = pytest.importorskip("pyarrow.parquet")
    return pa, pq


def _write_parquet(path: Path, records: list[dict[str, Any]], **kwargs: Any) -> Path:
    pa, pq = _pyarrow()
    pq.write_table(pa.Table.from_pylist(records), path, **kwargs)
    return path


def _read_parquet(path: Path) -> list[dict[str, Any]]:
    _, pq = _pyarrow()
    return pq.read_table(path).to_pylist()


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_text("".join(json.dumps(rec) + "\n" for rec in records), encoding="utf-8")
    return path


@pytest.fixture
def pyarrow_extra() -> None:
    pytest.importorskip("pyarrow")


@pytest.fixture
def no_pyarrow(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(parquet_io, "has_pyarrow", lambda: False)
    yield


# --------------------------------------------------------------------------- real pyarrow: inspect


def test_inspect_parquet_file_valid_file_has_no_findings(tmp_path: Path) -> None:
    src = _write_parquet(
        tmp_path / "ok.parquet", [{"text": "hello", "n": 1}, {"text": "world", "n": 2}]
    )
    assert parquet_io.inspect_parquet_file(src, "ok.parquet") == []


def test_inspect_parquet_file_empty_file_reports_empty_parquet(tmp_path: Path) -> None:
    src = _write_parquet(tmp_path / "empty.parquet", [])
    findings = parquet_io.inspect_parquet_file(src, "empty.parquet")
    assert [f.code for f in findings] == ["empty_parquet"]
    assert findings[0].severity == "error"
    assert findings[0].path == "empty.parquet"


def test_inspect_parquet_file_corrupt_footer_reports_invalid_parquet(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    src = tmp_path / "corrupt.parquet"
    src.write_bytes(b"PAR1 this is not a parquet file PAR1")
    findings = parquet_io.inspect_parquet_file(src, "corrupt.parquet")
    assert [f.code for f in findings] == ["invalid_parquet"]
    assert findings[0].severity == "error"
    assert "malformed Parquet file corrupt.parquet" in findings[0].message


def test_inspect_parquet_file_unreadable_path_reports_invalid_parquet(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    findings = parquet_io.inspect_parquet_file(tmp_path / "missing.parquet", "missing.parquet")
    assert [f.code for f in findings] == ["invalid_parquet"]


def test_inspect_parquet_file_streams_every_row_group(tmp_path: Path) -> None:
    records = [{"text": f"row {i}"} for i in range(5)]
    src = _write_parquet(tmp_path / "rg.parquet", records, row_group_size=1)
    _, pq = _pyarrow()
    assert pq.ParquetFile(src).num_row_groups == 5
    assert parquet_io.inspect_parquet_file(src, "rg.parquet") == []


# --------------------------------------------------------------------------- real pyarrow: profile


def test_profile_dataset_parquet_rows_groups_columns_and_tokens(tmp_path: Path) -> None:
    src = _write_parquet(
        tmp_path / "data.parquet",
        [
            {"text": "hello world", "count": 1, "flag": True},
            {"text": None, "count": 2, "flag": False},
            {"text": "再见", "count": 3, "flag": True},
        ],
        row_group_size=2,
    )
    profile = profiler.profile_dataset([(src, "data.parquet")])

    assert profile["parquetRows"] == 3
    assert profile["tabularRows"] == 0
    assert profile["jsonlRecords"] == 0
    detail = profile["files"][0]["profile"]
    assert detail["format"] == "parquet"
    assert detail["rows"] == 3
    assert detail["rowGroups"] == 2
    assert detail["columnCount"] == 3
    assert detail["warnings"] == []
    columns = {col["name"]: col for col in detail["columns"]}
    assert columns["text"]["nullCount"] == 1
    assert columns["text"]["nullRatio"] == round(1 / 3, 4)
    assert columns["count"]["nullCount"] == 0
    assert columns["count"]["nullRatio"] == 0.0
    assert columns["flag"]["type"] == "bool"
    assert profile["estimatedTokens"] == detail["estimatedTokens"]
    assert profile["extensions"][0]["extension"] == ".parquet"


def test_profile_dataset_parquet_parallel_workers_matches_serial(tmp_path: Path) -> None:
    src = _write_parquet(tmp_path / "p.parquet", [{"text": "abc"}, {"text": "def"}])
    serial = profiler.profile_dataset([(src, "p.parquet")], workers=1)
    parallel = profiler.profile_dataset([(src, "p.parquet")] * 2, workers=2)
    assert parallel["parquetRows"] == serial["parquetRows"] * 2


def test_profile_dataset_corrupt_parquet_degrades_to_warning(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    src = tmp_path / "bad.parquet"
    src.write_bytes(b"not a parquet file at all")
    profile = profiler.profile_dataset([(src, "bad.parquet")])
    detail = profile["files"][0]["profile"]
    assert detail["rows"] == 0
    assert detail["warnings"]
    assert profile["parquetRows"] == 0


def test_render_stats_markdown_includes_parquet_rows(tmp_path: Path) -> None:
    src = _write_parquet(tmp_path / "d.parquet", [{"text": "hello"}] * 1234)
    report = profiler.render_stats_markdown(profiler.profile_dataset([(src, "d.parquet")]))
    assert "- **Parquet Rows**: 1,234" in report
    assert "1,234 rows x 1 cols (1 row groups)" in report


# --------------------------------------------------------------------------- real pyarrow: scan


def test_scan_dataset_files_detects_secrets_in_parquet_columns(tmp_path: Path) -> None:
    src = _write_parquet(
        tmp_path / "leaks.parquet",
        [
            {"text": f"key {LEAKED_KEY}", "n": 1},
            {"text": f"mail {LEAKED_EMAIL}", "n": 2},
            {"text": "clean", "n": 3},
        ],
    )
    result = security.scan_dataset_files([(src, "leaks.parquet")])

    assert result["totalFindings"] == 2
    assert result["countsByRule"] == {"secret_openai_or_api_key": 1, "pii_email": 1}
    codes = [f.code for f in result["findings"]]
    assert codes == ["secret_openai_or_api_key", "pii_email"]
    assert result["findings"][0].message.startswith(
        "row 1 (text): detected secret_openai_or_api_key"
    )
    assert result["findings"][1].message.startswith("row 2 (text): detected pii_email")
    assert result["findings"][0].path == "leaks.parquet"
    assert result["applied"] is False


def test_scan_dataset_files_redact_preview_marks_parquet_unapplied(tmp_path: Path) -> None:
    src = _write_parquet(tmp_path / "leaks.parquet", [{"text": LEAKED_KEY}])
    result = security.scan_dataset_files([(src, "leaks.parquet")], redact=True, apply=False)
    assert result["totalFindings"] == 1
    assert result["redactedFiles"] == [{"path": "leaks.parquet", "redactions": 1, "applied": False}]
    assert _read_parquet(src) == [{"text": LEAKED_KEY}]


def test_scan_dataset_files_redact_apply_rejects_parquet(tmp_path: Path) -> None:
    src = _write_parquet(tmp_path / "leaks.parquet", [{"text": LEAKED_KEY}])
    with pytest.raises(UsageError, match="In-place redaction is not supported for Parquet file"):
        security.scan_dataset_files([(src, "leaks.parquet")], redact=True, apply=True)


def test_scan_dataset_files_clean_parquet_has_no_findings(tmp_path: Path) -> None:
    src = _write_parquet(tmp_path / "clean.parquet", [{"text": "hello", "n": 3}])
    assert security.scan_dataset_files([(src, "clean.parquet")])["totalFindings"] == 0


def test_iter_parquet_text_values_numbers_rows_across_batches(tmp_path: Path) -> None:
    src = _write_parquet(
        tmp_path / "vals.parquet",
        [{"a": "x", "b": 1}, {"a": None, "b": 2}, {"a": "y", "b": 3}],
    )
    values = list(parquet_io.iter_parquet_text_values(src, batch_size=1))
    assert values == [(1, "a", "x"), (3, "a", "y")]


# --------------------------------------------------------------------------- real pyarrow: convert


def test_convert_jsonl_to_parquet_round_trip(tmp_path: Path, pyarrow_extra: None) -> None:
    records = [{"text": "hello", "n": 1}, {"text": "你好", "n": 2}]
    src = _write_jsonl(tmp_path / "in.jsonl", records)
    out = tmp_path / "out.parquet"

    result = transform.convert_dataset_file(src, out, target_format="parquet")

    assert result["records"] == 2
    assert result["targetFormat"] == "parquet"
    assert result["bytes"] == out.stat().st_size
    assert _read_parquet(out) == records

    back = tmp_path / "back.jsonl"
    round_trip = transform.convert_dataset_file(out, back, target_format="jsonl")
    assert round_trip["records"] == 2
    assert [line for line in back.read_text(encoding="utf-8").splitlines() if line] == [
        '{"text": "hello", "n": 1}',
        '{"text": "你好", "n": 2}',
    ]


def test_convert_csv_to_parquet_to_openai_round_trip(tmp_path: Path, pyarrow_extra: None) -> None:
    src = tmp_path / "in.csv"
    with src.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["instruction", "output"])
        writer.writerow(["hi", "hello"])
    parquet_out = tmp_path / "mid.parquet"
    assert transform.convert_dataset_file(src, parquet_out, target_format="parquet")["records"] == 1

    openai_out = tmp_path / "out.jsonl"
    openai_result = transform.convert_dataset_file(parquet_out, openai_out, target_format="openai")
    assert openai_result["records"] == 1
    assert '"messages"' in openai_out.read_text(encoding="utf-8")


def test_convert_empty_jsonl_to_parquet_writes_valid_zero_row_file(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    src = _write_jsonl(tmp_path / "empty.jsonl", [])
    out = tmp_path / "empty.parquet"
    result = transform.convert_dataset_file(src, out, target_format="parquet")

    assert result["records"] == 0
    assert result["bytes"] > 0
    _, pq = _pyarrow()
    assert pq.ParquetFile(out).metadata.num_rows == 0
    assert parquet_io.inspect_parquet_file(out, "empty.parquet")[0].code == "empty_parquet"


def test_write_parquet_records_batches_with_consistent_schema(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    def records() -> Iterator[dict[str, Any]]:
        for i in range(5):
            yield {"a": i, "b": str(i)}

    out = tmp_path / "batched.parquet"
    assert parquet_io.write_parquet_records(out, records(), batch_size=2) == 5
    assert _read_parquet(out) == [{"a": i, "b": str(i)} for i in range(5)]


def test_convert_parquet_overwrite_protection_and_force(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    src = _write_jsonl(tmp_path / "in.jsonl", [{"text": "a"}])
    out = tmp_path / "out.parquet"
    out.write_bytes(b"existing")
    with pytest.raises(UsageError, match="Refusing to overwrite existing file"):
        transform.convert_dataset_file(src, out, target_format="parquet")
    assert out.read_bytes() == b"existing"

    result = transform.convert_dataset_file(src, out, target_format="parquet", force=True)
    assert result["records"] == 1
    assert _read_parquet(out) == [{"text": "a"}]


def test_convert_corrupt_parquet_input_fails_with_usage_error(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    src = tmp_path / "bad.parquet"
    src.write_bytes(b"garbage")
    with pytest.raises(UsageError, match="Malformed Parquet file bad.parquet"):
        transform.convert_dataset_file(src, tmp_path / "out.jsonl", target_format="jsonl")
    assert not list(tmp_path.glob("*.tmp"))


def test_convert_records_with_late_extra_key_keep_first_schema(
    tmp_path: Path, pyarrow_extra: None
) -> None:
    def records() -> Iterator[dict[str, Any]]:
        yield {"a": 1}
        yield {"a": 2, "b": "late"}

    out = tmp_path / "late.parquet"
    assert parquet_io.write_parquet_records(out, records()) == 2
    assert _read_parquet(out) == [{"a": 1}, {"a": 2}]


# --------------------------------------------------------------------------- missing pyarrow fallback


def test_has_pyarrow_false_when_import_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(name: str) -> Any:
        raise ImportError(name)

    monkeypatch.setattr(parquet_io, "import_module", _fail)
    assert parquet_io.has_pyarrow() is False
    with pytest.raises(UsageError) as exc_info:
        parquet_io.require_pyarrow()
    assert INSTALL_HINT in str(exc_info.value)


def test_require_pyarrow_returns_modules() -> None:
    pytest.importorskip("pyarrow")
    pa, pq = parquet_io.require_pyarrow()
    assert hasattr(pa, "Table") and hasattr(pq, "ParquetFile")


def test_fallback_inspect_parquet_file_emits_optional_dependency_warning(
    tmp_path: Path, no_pyarrow: None
) -> None:
    src = tmp_path / "data.parquet"
    src.write_bytes(b"PAR1 fake PAR1")
    findings = parquet_io.inspect_parquet_file(src, "data.parquet")
    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert findings[0].code == "parquet_optional_dependency"
    assert findings[0].path == "data.parquet"
    assert "skipping deep Parquet validation for data.parquet" in findings[0].message


def test_fallback_profile_dataset_counts_bytes_without_parquet_rows(
    tmp_path: Path, no_pyarrow: None
) -> None:
    src = tmp_path / "data.parquet"
    src.write_bytes(b"x" * 1234)
    profile = profiler.profile_dataset([(src, "data.parquet")])

    assert profile["parquetRows"] == 0
    assert profile["totalBytes"] == 1234
    assert profile["estimatedTokens"] == 0
    entry = profile["files"][0]
    assert entry["bytes"] == 1234
    assert entry["extension"] == ".parquet"
    assert "profile" not in entry
    assert profile["extensions"] == [
        {"extension": ".parquet", "files": 1, "bytes": 1234, "share": 1.0}
    ]
    assert "Parquet Rows" not in profiler.render_stats_markdown(profile)
    assert parquet_io.profile_parquet_file(src) is None


def test_fallback_scan_dataset_files_skips_parquet(tmp_path: Path, no_pyarrow: None) -> None:
    src = tmp_path / "leaks.parquet"
    src.write_bytes(f"key {LEAKED_KEY}".encode())
    result = security.scan_dataset_files([(src, "leaks.parquet")], redact=True, apply=True)
    assert result["totalFindings"] == 0
    assert result["findings"] == []
    assert result["redactedFiles"] == []
    assert list(parquet_io.iter_parquet_text_values(src)) == []


def test_fallback_convert_to_parquet_requires_extra(tmp_path: Path, no_pyarrow: None) -> None:
    src = _write_jsonl(tmp_path / "in.jsonl", [{"text": "a"}])
    out = tmp_path / "out.parquet"
    with pytest.raises(UsageError) as exc_info:
        transform.convert_dataset_file(src, out, target_format="parquet")
    assert INSTALL_HINT in str(exc_info.value)
    assert not out.exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_fallback_convert_from_parquet_requires_extra(tmp_path: Path, no_pyarrow: None) -> None:
    src = tmp_path / "in.parquet"
    src.write_bytes(b"PAR1 fake PAR1")
    out = tmp_path / "out.jsonl"
    with pytest.raises(UsageError) as exc_info:
        transform.convert_dataset_file(src, out, target_format="jsonl")
    assert INSTALL_HINT in str(exc_info.value)
    assert not out.exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_fallback_direct_parquet_helpers_fail_cleanly(tmp_path: Path, no_pyarrow: None) -> None:
    src = tmp_path / "in.parquet"
    src.write_bytes(b"PAR1 fake PAR1")
    with pytest.raises(UsageError):
        list(parquet_io.iter_parquet_records(src))
    with pytest.raises(UsageError):
        parquet_io.write_parquet_records(tmp_path / "out.parquet", iter([]))
