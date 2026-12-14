"""v1.6.2 explicit benchmark validity (``benchmark.status``) and occurrence-based eval leakage ratio."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import leakage, snapshot

EXACT_SHARED = "This exact record appears in both splits verbatim"
UNIQUE_TRAIN = "Quarterly revenue exceeded forecasts driven by strong demand in overseas markets"
UNIQUE_TEST = "The librarian catalogued every manuscript that arrived last winter before the holidays"
NEAR_TRAIN = (
    "The sun was setting behind the mountains as the hikers reached the summit and looked out "
    "over the valley below where a river wound slowly through the fields and small villages and farmhouses"
)
NEAR_TEST = (
    "The sun was setting behind the mountains as the hikers reached the summit and looked out "
    "over the valley below where a river wound slowly through the fields and small villages and cottages"
)


def _write_jsonl(path: Path, records: list[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
    return path


def _texts(records: list[str]) -> list[dict[str, str]]:
    return [{"text": text} for text in records]


def _bound(root: Path) -> list[tuple[Path, str]]:
    return snapshot.iter_files(root)


def _dataset(tmp_path: Path, train: list[str], *other: tuple[str, list[str]]) -> list[tuple[Path, str]]:
    root = tmp_path / "data"
    _write_jsonl(root / "train.jsonl", _texts(train))
    for name, records in other:
        _write_jsonl(root / f"{name}.jsonl", _texts(records))
    return _bound(root)


@pytest.fixture
def scratch_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    return scratch


def _codes(report: dict[str, Any]) -> list[tuple[str, str]]:
    return [(finding.code, finding.severity) for finding in leakage.leakage_to_findings(report)]


# --------------------------------------------------------------------------- benchmark validity


def test_empty_benchmark_file_is_incomplete_error(tmp_path: Path) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED])
    bench = tmp_path / "bench" / "mmlu.jsonl"
    bench.parent.mkdir()
    bench.write_bytes(b"")

    report = leakage.detect_split_leakage(files, benchmark_files=[(bench, "mmlu.jsonl")])

    assert leakage.BENCHMARK_INCOMPLETE_CODE == "benchmark_incomplete"
    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "incomplete"
    assert benchmark["reason"] == "no_parseable_benchmark_records"
    assert benchmark["files"] == ["mmlu.jsonl"]
    assert benchmark["filesFound"] == 1
    assert benchmark["filesParsed"] == 0
    assert benchmark["filesSkipped"] == 1
    assert benchmark["records"] == 0
    assert benchmark["comparedDatasetRecords"] == 1
    assert {key: benchmark[key] for key in ("exact", "normalized", "total")} == {"exact": 0, "normalized": 0, "total": 0}
    assert benchmark["examples"] == []
    assert benchmark["skippedFiles"] == [{"path": "mmlu.jsonl", "reason": "skipped benchmark file with no parseable records"}]
    assert report["hasLeakage"] is False
    assert report["skippedFiles"] == benchmark["skippedFiles"]
    assert _codes(report) == [("benchmark_incomplete", "error")]

    finding = leakage.leakage_to_findings(report)[0]
    assert finding.path == "mmlu.jsonl"
    assert "no_parseable_benchmark_records" in finding.message
    assert "could not be verified" in finding.message
    json.dumps(report)


def test_unparseable_benchmark_jsonl_is_incomplete_error(tmp_path: Path) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED])
    bench = tmp_path / "bench" / "mmlu.jsonl"
    bench.parent.mkdir()
    bench.write_text('{"text": broken\nnot json at all\n', encoding="utf-8")

    report = leakage.detect_split_leakage(files, near_duplicate=True, benchmark_files=[(bench, "mmlu.jsonl")])

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "incomplete"
    assert benchmark["reason"] == "no_parseable_benchmark_records"
    assert benchmark["filesParsed"] == 0
    assert benchmark["filesSkipped"] == 1
    assert benchmark["total"] == 0
    assert benchmark["near"] == 0
    assert [entry["reason"] for entry in benchmark["skippedFiles"]] == ["skipped 2 unparseable JSON line(s)"]
    assert _codes(report) == [("benchmark_incomplete", "error")]


def test_empty_benchmark_directory_is_incomplete_error(tmp_path: Path) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED])
    empty_dir = tmp_path / "bench"
    empty_dir.mkdir()
    (empty_dir / "notes.md").write_text("unsupported", encoding="utf-8")

    collected = leakage.collect_benchmark_files(empty_dir)
    assert collected == []

    report = leakage.detect_split_leakage(files, benchmark_files=collected)

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "incomplete"
    assert benchmark["reason"] == "no_benchmark_files"
    assert benchmark["files"] == []
    assert benchmark["filesFound"] == 0
    assert benchmark["filesParsed"] == 0
    assert benchmark["filesSkipped"] == 0
    assert benchmark["comparedDatasetRecords"] == 1
    assert benchmark["total"] == 0
    assert report["hasLeakage"] is False
    findings = leakage.leakage_to_findings(report)
    assert [(f.code, f.severity, f.path) for f in findings] == [("benchmark_incomplete", "error", "benchmark")]
    assert "no supported benchmark files" in findings[0].message


@pytest.mark.parametrize("with_empty_train_file", [True, False])
def test_benchmark_without_dataset_records_is_incomplete_error(
    tmp_path: Path, with_empty_train_file: bool
) -> None:
    bench = _write_jsonl(tmp_path / "bench" / "mmlu.jsonl", _texts([UNIQUE_TEST, UNIQUE_TRAIN]))
    if with_empty_train_file:
        files = _dataset(tmp_path, [])
    else:
        files = []

    report = leakage.detect_split_leakage(files, benchmark_files=[(bench, "mmlu.jsonl")])

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "incomplete"
    assert benchmark["reason"] == "no_dataset_records"
    assert benchmark["records"] == 2
    assert benchmark["filesParsed"] == 1
    assert benchmark["filesSkipped"] == 0
    assert benchmark["comparedDatasetRecords"] == 0
    assert benchmark["total"] == 0
    assert report["hasLeakage"] is False
    assert _codes(report) == [("benchmark_incomplete", "error")]
    assert "no records to compare against" in leakage.leakage_to_findings(report)[0].message


def test_unsupported_benchmark_file_counts_as_skipped(tmp_path: Path) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED])
    notes = tmp_path / "bench" / "notes.md"
    notes.parent.mkdir()
    notes.write_text("ignore me", encoding="utf-8")

    report = leakage.detect_split_leakage(files, benchmark_files=[(notes, "notes.md")])

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "incomplete"
    assert benchmark["filesFound"] == 1
    assert benchmark["filesSkipped"] == 1
    assert benchmark["filesParsed"] == 0
    assert benchmark["skippedFiles"] == [
        {"path": "notes.md", "reason": "skipped unsupported benchmark file type"}
    ]


@pytest.mark.parametrize("contaminated", [False, True])
def test_partial_benchmark_skip_emits_warning(tmp_path: Path, contaminated: bool) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED])
    bench_root = tmp_path / "bench"
    _write_jsonl(bench_root / "good.jsonl", _texts([EXACT_SHARED] if contaminated else [UNIQUE_TEST]))
    broken = bench_root / "corrupt.jsonl.gz"
    broken.write_bytes(b"\x1f\x8bnot gzip")

    report = leakage.detect_split_leakage(files, benchmark_files=leakage.collect_benchmark_files(bench_root))

    assert leakage.BENCHMARK_PARTIAL_SKIP_CODE == "benchmark_partial_skip"
    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["files"] == ["corrupt.jsonl.gz", "good.jsonl"]
    assert benchmark["status"] == ("contaminated" if contaminated else "clean")
    assert benchmark["reason"] is None
    assert benchmark["filesFound"] == 2
    assert benchmark["filesParsed"] == 1
    assert benchmark["filesSkipped"] == 1
    assert benchmark["records"] == 1
    assert benchmark["total"] == (1 if contaminated else 0)
    assert [entry["path"] for entry in benchmark["skippedFiles"]] == ["corrupt.jsonl.gz"]
    assert "unreadable" in benchmark["skippedFiles"][0]["reason"]
    assert report["hasLeakage"] is contaminated

    findings = leakage.leakage_to_findings(report)
    expected = [("benchmark_partial_skip", "warning")]
    if contaminated:
        expected.append(("benchmark_contamination", "error"))
    assert [(f.code, f.severity) for f in findings] == expected
    warning = findings[0]
    assert warning.path == "corrupt.jsonl.gz"
    assert "skipped 1 of 2 benchmark file(s) (1 parsed)" in warning.message
    assert "corrupt.jsonl.gz: skipped unreadable file" in warning.message


def test_partially_invalid_benchmark_lines_are_reported_without_partial_skip(tmp_path: Path) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED])
    bench = tmp_path / "bench" / "mmlu.jsonl"
    bench.parent.mkdir()
    bench.write_text(f"{json.dumps({'text': UNIQUE_TEST})}\nbroken line\n", encoding="utf-8")

    report = leakage.detect_split_leakage(files, benchmark_files=[(bench, "mmlu.jsonl")])

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "clean"
    assert benchmark["filesParsed"] == 1
    assert benchmark["filesSkipped"] == 0
    assert benchmark["records"] == 1
    assert benchmark["skippedFiles"] == [{"path": "mmlu.jsonl", "reason": "skipped 1 unparseable JSON line(s)"}]
    assert leakage.leakage_to_findings(report) == []


@pytest.mark.parametrize("near_duplicate", [False, True])
def test_clean_benchmark_has_clean_status_and_no_findings(tmp_path: Path, near_duplicate: bool) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED, UNIQUE_TRAIN])
    bench = _write_jsonl(tmp_path / "bench" / "mmlu.jsonl", _texts([UNIQUE_TEST]))

    report = leakage.detect_split_leakage(
        files, near_duplicate=near_duplicate, benchmark_files=[(bench, "mmlu.jsonl")]
    )

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "clean"
    assert benchmark["reason"] is None
    assert benchmark["filesFound"] == 1
    assert benchmark["filesParsed"] == 1
    assert benchmark["filesSkipped"] == 0
    assert benchmark["records"] == 1
    assert benchmark["comparedDatasetRecords"] == 2
    assert benchmark["exact"] == 0
    assert benchmark["normalized"] == 0
    assert benchmark["total"] == 0
    assert (benchmark.get("near") == 0) is near_duplicate
    assert ("near" in benchmark) is near_duplicate
    assert report["hasLeakage"] is False
    assert leakage.leakage_to_findings(report) == []


def test_contaminated_benchmark_status_and_finding(tmp_path: Path) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED, UNIQUE_TRAIN])
    bench = _write_jsonl(tmp_path / "bench" / "mmlu.jsonl", _texts([EXACT_SHARED, UNIQUE_TEST]))

    report = leakage.detect_split_leakage(files, benchmark_files=[(bench, "mmlu.jsonl")])

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "contaminated"
    assert benchmark["reason"] is None
    assert benchmark["exact"] == 1
    assert benchmark["total"] == 1
    assert report["hasLeakage"] is True
    assert [(f.code, f.severity, f.path) for f in leakage.leakage_to_findings(report)] == [
        ("benchmark_contamination", "error", "train.jsonl")
    ]


@pytest.mark.parametrize("benchmark_kind", ["empty_file", "empty_dir"])
def test_audit_with_unusable_benchmark_fails_loudly(
    tmp_path: Path, benchmark_kind: str
) -> None:
    _dataset(tmp_path, [UNIQUE_TRAIN])
    bench = tmp_path / "bench" / "mmlu.jsonl"
    if benchmark_kind == "empty_file":
        bench.parent.mkdir()
        bench.write_bytes(b"")
    else:
        bench.parent.mkdir()

    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(leakage.__file__).resolve().parents[1]) + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            "-m",
            "aistudio_dataset_guard",
            "audit",
            str(tmp_path / "data"),
            "--benchmark",
            str(bench if benchmark_kind == "empty_file" else bench.parent),
            "--json",
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )

    assert completed.returncode == 10, completed.stdout + completed.stderr
    data = json.loads(completed.stdout)["data"]
    assert data["ready"] is False
    assert data["leakage"]["benchmark"]["status"] == "incomplete"
    assert data["leakage"]["hasLeakage"] is False
    assert "benchmark_incomplete" in {finding["code"] for finding in data["findings"]}


# --------------------------------------------------------------------------- eval leakage ratio


def test_leakage_ratio_counts_every_duplicate_eval_occurrence(tmp_path: Path) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED], ("test", [EXACT_SHARED] * 10))

    report = leakage.detect_split_leakage(files)

    assert report["pairCounts"]["train_test"] == {"exact": 1, "normalized": 0, "total": 1}
    assert report["totalLeakedRecords"] == 1
    assert report["splits"]["test"] == {"files": ["test.jsonl"], "records": 10, "uniqueExact": 1}
    assert report["affectedEvalRecords"] == 10
    assert report["totalEvalRecords"] == 10
    assert report["uniqueLeakedEvalRecords"] == 1
    assert report["uniqueEvalRecords"] == 1
    assert report["leakageRatio"] == 1.0
    assert report["uniqueEvalLeakageRatio"] == 1.0
    json.dumps(report)


def test_leakage_ratio_uses_val_and_test_denominators(tmp_path: Path) -> None:
    files = _dataset(
        tmp_path,
        [EXACT_SHARED, NEAR_TRAIN],
        ("test", [EXACT_SHARED] * 10),
        ("val", [UNIQUE_TEST, UNIQUE_TRAIN]),
    )

    report = leakage.detect_split_leakage(files)

    assert report["affectedEvalRecords"] == 10
    assert report["totalEvalRecords"] == 12
    assert report["leakageRatio"] == 0.8333
    assert report["uniqueLeakedEvalRecords"] == 1
    assert report["uniqueEvalRecords"] == 3
    assert report["uniqueEvalLeakageRatio"] == 0.3333


def test_eval_rows_overlapping_multiple_pairs_are_counted_once(tmp_path: Path) -> None:
    files = _dataset(
        tmp_path,
        [EXACT_SHARED],
        ("val", [EXACT_SHARED]),
        ("test", [EXACT_SHARED] * 10),
    )

    report = leakage.detect_split_leakage(files)

    assert report["pairCounts"]["train_test"]["exact"] == 1
    assert report["pairCounts"]["train_val"]["exact"] == 1
    assert report["pairCounts"]["val_test"]["exact"] == 1
    assert report["totalLeakedRecords"] == 3
    assert report["affectedEvalRecords"] == 11
    assert report["totalEvalRecords"] == 11
    assert report["leakageRatio"] == 1.0
    assert report["uniqueLeakedEvalRecords"] == 2
    assert report["uniqueEvalRecords"] == 2
    assert report["uniqueEvalLeakageRatio"] == 1.0


def test_exact_and_normalized_matches_do_not_double_count_eval_rows(tmp_path: Path) -> None:
    files = _dataset(
        tmp_path,
        ["Same text", "Hello, World!", UNIQUE_TRAIN],
        ("test", ["Same text", "hello world!", "hello world!", UNIQUE_TEST]),
    )

    report = leakage.detect_split_leakage(files)

    assert report["pairCounts"]["train_test"] == {"exact": 1, "normalized": 1, "total": 2}
    assert report["affectedEvalRecords"] == 3
    assert report["totalEvalRecords"] == 4
    assert report["leakageRatio"] == 0.75
    assert report["uniqueLeakedEvalRecords"] == 2
    assert report["uniqueEvalRecords"] == 3
    assert report["uniqueEvalLeakageRatio"] == 0.6667


def test_near_duplicate_matches_count_toward_leakage_ratio(tmp_path: Path) -> None:
    assert leakage.hamming_distance64(leakage.simhash64(NEAR_TRAIN), leakage.simhash64(NEAR_TEST)) <= 3
    files = _dataset(tmp_path, [NEAR_TRAIN], ("test", [NEAR_TEST] * 3 + [UNIQUE_TEST]))

    without_near = leakage.detect_split_leakage(files)
    assert without_near["pairCounts"]["train_test"]["total"] == 0
    assert without_near["affectedEvalRecords"] == 0
    assert without_near["leakageRatio"] == 0.0

    with_near = leakage.detect_split_leakage(files, near_duplicate=True)
    assert with_near["pairCounts"]["train_test"] == {"exact": 0, "normalized": 0, "near": 1, "total": 1}
    assert with_near["affectedEvalRecords"] == 3
    assert with_near["totalEvalRecords"] == 4
    assert with_near["leakageRatio"] == 0.75
    assert with_near["uniqueLeakedEvalRecords"] == 1
    assert with_near["uniqueEvalRecords"] == 2
    assert with_near["uniqueEvalLeakageRatio"] == 0.5


def test_empty_dataset_reports_zero_leakage_ratio_fields() -> None:
    report = leakage.detect_split_leakage([])

    assert report["affectedEvalRecords"] == 0
    assert report["totalEvalRecords"] == 0
    assert report["uniqueLeakedEvalRecords"] == 0
    assert report["uniqueEvalRecords"] == 0
    assert report["leakageRatio"] == 0.0
    assert report["uniqueEvalLeakageRatio"] == 0.0
    assert report["benchmark"] is None


# --------------------------------------------------------------------------- SQLite spill-to-disk


def _spill_eval_dataset(tmp_path: Path) -> list[tuple[Path, str]]:
    return _dataset(
        tmp_path,
        [f"shared record {n}" for n in range(6)] + [NEAR_TRAIN],
        ("val", [f"shared record {n}" for n in range(6)] + [UNIQUE_TRAIN]),
        ("test", [f"shared record {n}" for n in range(6) for _ in range(4)] + [NEAR_TEST, UNIQUE_TEST]),
    )


@pytest.mark.parametrize("max_memory_records", [3, 5, 10000])
def test_spill_to_disk_preserves_occurrence_based_leakage_ratio(
    tmp_path: Path, scratch_tmp: Path, max_memory_records: int
) -> None:
    files = _spill_eval_dataset(tmp_path)

    report = leakage.detect_split_leakage(
        files, near_duplicate=True, max_memory_records=max_memory_records
    )

    assert report["spilledToDisk"] is (max_memory_records < 10000)
    # test: 24 exact copies + 1 near copy; val: 6 exact copies (idempotent across train_val/val_test).
    assert report["affectedEvalRecords"] == 31
    assert report["totalEvalRecords"] == 7 + 26
    assert report["leakageRatio"] == round(31 / 33, 4)
    # test: 6 shared + near (7 unique); val: 6 shared. Denominators: 8 and 7 unique records.
    assert report["uniqueLeakedEvalRecords"] == 13
    assert report["uniqueEvalRecords"] == 15
    assert report["uniqueEvalLeakageRatio"] == round(13 / 15, 4)
    assert list(scratch_tmp.iterdir()) == []


def test_spill_to_disk_multi_pair_overlap_is_not_double_counted(
    tmp_path: Path, scratch_tmp: Path
) -> None:
    files = _dataset(tmp_path, [EXACT_SHARED], ("val", [EXACT_SHARED]), ("test", [EXACT_SHARED] * 10))

    spilled = leakage.detect_split_leakage(files, max_memory_records=3)
    in_memory = leakage.detect_split_leakage(files, max_memory_records=10000)

    assert spilled["spilledToDisk"] is True
    assert in_memory["spilledToDisk"] is False
    assert spilled["affectedEvalRecords"] == in_memory["affectedEvalRecords"] == 11
    assert spilled["totalEvalRecords"] == in_memory["totalEvalRecords"] == 11
    assert spilled["leakageRatio"] == in_memory["leakageRatio"] == 1.0
    assert spilled["uniqueEvalLeakageRatio"] == in_memory["uniqueEvalLeakageRatio"] == 1.0
    assert spilled["pairCounts"] == in_memory["pairCounts"]
    assert list(scratch_tmp.iterdir()) == []


def test_split_index_affected_counts_in_memory_and_after_spill(scratch_tmp: Path) -> None:
    texts = ["alpha record", "alpha record", "beta record", "gamma record", "alpha record", "gamma record"]
    digests = [leakage._digest(text) for text in texts]

    with leakage._SplitIndex(max_memory_records=2) as index:
        for lineno, text in enumerate(texts, start=1):
            index.add(text, "train.jsonl", lineno, normalized=True)
        assert index.spilled is True
        assert index.affected_counts() == (0, 0)
        index.mark_affected(digests[0])
        index.mark_affected(digests[4])
        index.mark_affected(digests[3])
        index.mark_affected(leakage._digest("missing record"))
        assert index.affected_counts() == (5, 2)

        index.add("alpha record", "train.jsonl", 7, normalized=True)
        index.add("delta record", "train.jsonl", 8, normalized=True)
        assert index.affected_counts() == (6, 2)
        index.mark_affected(leakage._digest("delta record"))
        assert index.affected_counts() == (7, 3)
        assert index.records == 8
        assert index.count_exact() == 4

    with leakage._SplitIndex(max_memory_records=100) as index:
        for lineno, text in enumerate(texts, start=1):
            index.add(text, "train.jsonl", lineno, normalized=True)
        assert index.spilled is False
        index.mark_affected(digests[0])
        index.mark_affected(digests[3])
        index.mark_affected(digests[0])
        assert index.affected_counts() == (5, 2)

    assert list(scratch_tmp.iterdir()) == []
