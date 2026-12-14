"""v1.6.0 near-duplicate leakage (SimHash + LSH), benchmark contamination, and SQLite spill-to-disk."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import leakage, snapshot
from aistudio_dataset_guard.exceptions import GuardError, UsageError

LEAKED_KEY = "sk-" + "b" * 30
LEAKED_EMAIL = "someone@example.com"

EN_BASE = (
    "The sun was setting behind the mountains as the hikers reached the summit and looked out "
    "over the valley below where a river wound slowly through the fields and small villages"
)
EN_NEAR_PAIRS: tuple[tuple[str, str], ...] = (
    (EN_BASE + " and farmhouses", EN_BASE + " and cottages"),
    (
        "The research team spent three years collecting samples from remote islands and analyzing "
        "how isolated populations of birds adapted to the availability of food and the absence of "
        "predators over time",
        "The research team spent three years collecting samples from remote islands and analyzing "
        "how isolated populations of birds adapted to the availability of food and the absence of "
        "predators over decades",
    ),
    (
        "In the early morning the fishing boats returned to the harbor carrying crates full of "
        "fresh fish while seals waited near the pier hoping for leftovers thrown back into the "
        "water at dawn",
        "In the early morning the fishing boats returned to the harbor carrying crates full of "
        "fresh fish while seals waited near the pier hoping for leftovers thrown back into the "
        "water at dusk",
    ),
)
ZH_BASE = (
    "近年来人工智能技术在自然语言处理领域取得了突破性进展大规模预训练模型的出现使得机器能够理解"
    "并生成接近人类水平的文本这些模型通过在海量语料上学习语言的统计规律掌握了丰富的世界知识"
)
ZH_NEAR_TRAIN = ZH_BASE + "成果"
ZH_NEAR_TEST = ZH_BASE + "结果"
UNIQUE_TRAIN = "Quarterly revenue exceeded forecasts driven by strong demand in overseas markets"
UNIQUE_TEST = "The librarian catalogued every manuscript that arrived last winter before the holidays"
EXACT_SHARED = "This exact record appears in both splits verbatim"


def _write_jsonl(path: Path, records: list[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
    return path


def _write_gzip_jsonl(path: Path, records: list[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records)
    path.write_bytes(gzip.compress(payload.encode("utf-8")))
    return path


def _bound(root: Path) -> list[tuple[Path, str]]:
    return snapshot.iter_files(root)


def _texts(records: list[Any]) -> list[dict[str, str]]:
    return [{"text": text} for text in records]


def _shared_band(left: int, right: int, bands: int, width: int) -> bool:
    mask = (1 << width) - 1
    return any(
        (left >> (width * band)) & mask == (right >> (width * band)) & mask for band in range(bands)
    )


# --------------------------------------------------------------------------- SimHash primitives


def test_simhash64_is_deterministic_64_bit_and_content_sensitive() -> None:
    fingerprint = leakage.simhash64(EN_BASE)

    assert fingerprint == leakage.simhash64(EN_BASE)
    assert 0 <= fingerprint < (1 << 64)
    assert fingerprint != leakage.simhash64(EN_BASE + " x")
    assert leakage.simhash64("") == 0


def test_simhash64_is_stable_across_python_hash_seeds() -> None:
    source_root = str(Path(leakage.__file__).resolve().parents[1])
    code = f"from aistudio_dataset_guard import leakage; print(leakage.simhash64({EN_BASE!r}))"
    results = set()
    for seed in ("0", "1", "31337"):
        env = dict(os.environ, PYTHONHASHSEED=seed)
        env["PYTHONPATH"] = source_root + os.pathsep + env.get("PYTHONPATH", "")
        completed = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", code],
            env=env,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        results.add(int(completed.stdout.strip()))

    assert results == {leakage.simhash64(EN_BASE)}


def test_hamming_distance64_counts_differing_bits() -> None:
    assert leakage.hamming_distance64(0, 0) == 0
    assert leakage.hamming_distance64(0, 1) == 1
    assert leakage.hamming_distance64(0, 1 << 63) == 1
    assert leakage.hamming_distance64(0, (1 << 64) - 1) == 64
    assert leakage.hamming_distance64(0b1010, 0b0110) == 2
    assert leakage.hamming_distance64(0xFF00, 0x00FF) == 16
    assert leakage.hamming_distance64(0x123456789ABCDEF0, 0x123456789ABCDEF0) == 0


def test_simhash64_matches_independent_reference_implementation() -> None:
    def reference(text: str) -> int:
        fingerprint = 0
        for bit in range(64):
            votes = 0
            for token in leakage._near_tokens(text):
                digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
                votes += 1 if digest[7 - bit // 8] >> (bit % 8) & 1 else -1
            if votes > 0:
                fingerprint |= 1 << bit
        return fingerprint

    for text in (EN_BASE, ZH_BASE, "Mixed 中英 text with several tokens 你好世界", "tiny", "yes"):
        assert leakage.simhash64(text) == reference(text)


def test_near_tokenization_uses_words_for_latin_and_3grams_for_cjk() -> None:
    assert leakage._near_tokens("one two three four") == ["one", "two", "three", "four"]
    assert leakage._near_tokens("你好世界") == ["你好世", "好世界"]
    assert leakage._near_tokens("hello world") == [
        "hel",
        "ell",
        "llo",
        "low",
        "owo",
        "wor",
        "orl",
        "rld",
    ]
    assert leakage._near_tokens("yes") == ["yes"]
    assert leakage._near_tokens("ab") == ["a", "b"]


def test_band_layout_guarantees_shared_band_within_threshold() -> None:
    rng = random.Random(20251214)
    for threshold in range(leakage.NEAR_THRESHOLD_MAX + 1):
        bands, width = leakage._band_layout(threshold)
        assert bands * width == 64
        assert bands > threshold
        for _ in range(200):
            base_fingerprint = rng.getrandbits(64)
            for flip_count in range(threshold + 1):
                other = base_fingerprint
                for bit in rng.sample(range(64), flip_count):
                    other ^= 1 << bit
                assert leakage.hamming_distance64(base_fingerprint, other) == flip_count
                assert _shared_band(base_fingerprint, other, bands, width)


# --------------------------------------------------------------------------- near-duplicate detection


@pytest.fixture
def near_dataset(tmp_path: Path) -> list[tuple[Path, str]]:
    _write_jsonl(
        tmp_path / "train.jsonl",
        _texts([EN_NEAR_PAIRS[0][0], EN_NEAR_PAIRS[1][0], UNIQUE_TRAIN]),
    )
    _write_jsonl(tmp_path / "test.jsonl", _texts([EN_NEAR_PAIRS[0][1], UNIQUE_TEST]))
    _write_jsonl(tmp_path / "val.jsonl", _texts([EN_NEAR_PAIRS[1][1]]))
    return _bound(tmp_path)


def test_near_duplicate_english_is_train_test_error_and_train_val_warning(
    near_dataset: list[tuple[Path, str]],
) -> None:
    for train_text, eval_text in EN_NEAR_PAIRS:
        assert leakage.hamming_distance64(leakage.simhash64(train_text), leakage.simhash64(eval_text)) <= 3
    report = leakage.detect_split_leakage(near_dataset, near_duplicate=True)

    assert report["nearDuplicate"] is True
    assert report["nearThreshold"] == 3
    assert report["pairCounts"]["train_test"] == {"exact": 0, "normalized": 0, "near": 1, "total": 1}
    assert report["pairCounts"]["train_val"] == {"exact": 0, "normalized": 0, "near": 1, "total": 1}
    assert report["pairCounts"]["val_test"] == {"exact": 0, "normalized": 0, "near": 0, "total": 0}
    assert report["totalLeakedRecords"] == 2
    assert report["examples"] == [
        {
            "pair": "train_test",
            "matchType": "near",
            "sourcePath": "train.jsonl",
            "sourceLine": 1,
            "targetPath": "test.jsonl",
            "targetLine": 1,
            "preview": EN_NEAR_PAIRS[0][0][:120],
            "hammingDistance": 2,
        },
        {
            "pair": "train_val",
            "matchType": "near",
            "sourcePath": "train.jsonl",
            "sourceLine": 2,
            "targetPath": "val.jsonl",
            "targetLine": 1,
            "preview": EN_NEAR_PAIRS[1][0][:120],
            "hammingDistance": 3,
        },
    ]
    json.dumps(report)

    findings = leakage.leakage_to_findings(report)
    assert [(finding.code, finding.severity) for finding in findings] == [
        ("split_leakage", "error"),
        ("split_leakage", "warning"),
    ]
    assert "train/test: 0 exact, 0 normalized, 1 near (1 total)" in findings[0].message
    assert "train/val: 0 exact, 0 normalized, 1 near (1 total)" in findings[1].message
    assert "train.jsonl:2 -> val.jsonl:1" in findings[1].message


def test_near_duplicate_disabled_keeps_v150_pair_counts(
    near_dataset: list[tuple[Path, str]],
) -> None:
    report = leakage.detect_split_leakage(near_dataset)

    assert report["nearDuplicate"] is False
    assert report["nearThreshold"] == 3
    assert report["pairCounts"]["train_test"] == {"exact": 0, "normalized": 0, "total": 0}
    assert report["hasLeakage"] is False
    assert report["examples"] == []
    assert report["benchmark"] is None
    assert report["spilledToDisk"] is False
    assert leakage.leakage_to_findings(report) == []


def test_near_duplicate_cjk_text(tmp_path: Path) -> None:
    assert leakage.normalize_text(ZH_NEAR_TRAIN) != leakage.normalize_text(ZH_NEAR_TEST)
    _write_jsonl(tmp_path / "train.jsonl", _texts([ZH_NEAR_TRAIN]))
    _write_jsonl(tmp_path / "test.jsonl", _texts([ZH_NEAR_TEST]))

    report = leakage.detect_split_leakage(_bound(tmp_path), near_duplicate=True)

    assert report["pairCounts"]["train_test"] == {"exact": 0, "normalized": 0, "near": 1, "total": 1}
    assert report["examples"][0]["hammingDistance"] == 1
    assert report["examples"][0]["matchType"] == "near"


def test_short_texts_are_never_near_matched(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", _texts(["yes", "no", "ok", "n/a"]))
    _write_jsonl(tmp_path / "test.jsonl", _texts(["no", "yes", "OK"]))

    report = leakage.detect_split_leakage(_bound(tmp_path), near_duplicate=True)

    assert report["pairCounts"]["train_test"] == {"exact": 2, "normalized": 1, "near": 0, "total": 3}
    assert all(example["matchType"] != "near" for example in report["examples"])


def test_near_matches_never_double_count_exact_or_normalized(tmp_path: Path) -> None:
    train_text, test_text = EN_NEAR_PAIRS[0]
    _write_jsonl(
        tmp_path / "train.jsonl",
        _texts([EXACT_SHARED, "Hello, World!", train_text, test_text]),
    )
    _write_jsonl(tmp_path / "test.jsonl", _texts([EXACT_SHARED, "hello world!", test_text]))

    report = leakage.detect_split_leakage(_bound(tmp_path), near_duplicate=True)

    # ``test_text`` is a near match for ``train_text`` even though it is also an exact copy of
    # another train record; exact always wins and the normalized copy is never re-counted as near.
    assert report["pairCounts"]["train_test"] == {"exact": 2, "normalized": 1, "near": 0, "total": 3}
    assert sorted(example["matchType"] for example in report["examples"]) == ["exact", "exact", "normalized"]


def test_near_matches_only_count_records_missed_by_exact_and_normalized(tmp_path: Path) -> None:
    train_text, test_text = EN_NEAR_PAIRS[0]
    _write_jsonl(tmp_path / "train.jsonl", _texts([EXACT_SHARED, "Hello, World!", train_text]))
    _write_jsonl(tmp_path / "test.jsonl", _texts([EXACT_SHARED, "hello world!", test_text]))

    report = leakage.detect_split_leakage(_bound(tmp_path), near_duplicate=True)

    assert report["pairCounts"]["train_test"] == {"exact": 1, "normalized": 1, "near": 1, "total": 3}
    assert sorted(example["matchType"] for example in report["examples"]) == ["exact", "near", "normalized"]


def test_near_threshold_zero_and_eight_are_honoured(tmp_path: Path) -> None:
    near_train, near_test = EN_NEAR_PAIRS[0]
    _write_jsonl(tmp_path / "train.jsonl", _texts([near_train]))
    _write_jsonl(tmp_path / "test.jsonl", _texts([near_test]))
    files = _bound(tmp_path)

    def near_count(**kwargs: Any) -> int:
        report = leakage.detect_split_leakage(files, near_duplicate=True, **kwargs)
        assert report["nearThreshold"] == kwargs.get("near_threshold", 3)
        return int(report["pairCounts"]["train_test"]["near"])

    assert near_count(near_threshold=0) == 0
    assert near_count(near_threshold=2) == 1
    assert near_count(near_threshold=8) == 1


@pytest.mark.parametrize("threshold", [-1, 9, 100])
def test_out_of_range_near_threshold_raises_usage_error(threshold: int) -> None:
    with pytest.raises(UsageError):
        leakage.detect_split_leakage([], near_duplicate=True, near_threshold=threshold)


def test_non_integer_near_threshold_raises_usage_error() -> None:
    with pytest.raises(UsageError):
        leakage.detect_split_leakage([], near_duplicate=True, near_threshold=2.5)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- benchmark contamination


def test_benchmark_contamination_detects_exact_normalized_and_near(tmp_path: Path) -> None:
    near_train, near_test = EN_NEAR_PAIRS[0]
    dataset = tmp_path / "data"
    _write_jsonl(
        dataset / "train.jsonl",
        _texts([EXACT_SHARED, "Hello, World!", near_train, UNIQUE_TRAIN]),
    )
    benchmark = _write_jsonl(
        tmp_path / "bench" / "mmlu.jsonl",
        _texts([EXACT_SHARED, "hello world!", near_test, UNIQUE_TEST]),
    )

    report = leakage.detect_split_leakage(
        _bound(dataset), near_duplicate=True, benchmark_files=[(benchmark, "mmlu.jsonl")]
    )

    assert report["benchmark"] is not None
    summary = report["benchmark"]
    assert summary["files"] == ["mmlu.jsonl"]
    assert summary["records"] == 4
    assert {key: summary[key] for key in ("exact", "normalized", "near", "total")} == {
        "exact": 1,
        "normalized": 1,
        "near": 1,
        "total": 3,
    }
    assert [(example["matchType"], example["hammingDistance"] if "hammingDistance" in example else None) for example in summary["examples"]] == [
        ("exact", None),
        ("normalized", None),
        ("near", 2),
    ]
    near_example = summary["examples"][2]
    assert (near_example["sourcePath"], near_example["sourceLine"]) == ("train.jsonl", 3)
    assert (near_example["targetPath"], near_example["targetLine"]) == ("mmlu.jsonl", 3)
    assert report["hasLeakage"] is True
    assert report["totalLeakedRecords"] == 0
    assert report["pairCounts"]["train_test"]["total"] == 0

    findings = leakage.leakage_to_findings(report)
    assert len(findings) == 1
    assert findings[0].code == leakage.BENCHMARK_FINDING_CODE == "benchmark_contamination"
    assert findings[0].severity == "error"
    assert findings[0].path == "train.jsonl"
    assert "1 exact, 1 normalized, 1 near (3 total)" in findings[0].message
    assert "train.jsonl:1 -> mmlu.jsonl:1" in findings[0].message


def test_benchmark_without_near_duplicate_omits_near_count(tmp_path: Path) -> None:
    dataset = tmp_path / "data"
    _write_jsonl(dataset / "train.jsonl", _texts([EXACT_SHARED, EN_NEAR_PAIRS[0][0]]))
    benchmark = _write_jsonl(
        tmp_path / "bench" / "mmlu.jsonl", _texts([EXACT_SHARED, EN_NEAR_PAIRS[0][1]])
    )

    report = leakage.detect_split_leakage(_bound(dataset), benchmark_files=[(benchmark, "mmlu.jsonl")])

    assert report["benchmark"] is not None
    assert report["benchmark"]["exact"] == 1
    assert report["benchmark"]["total"] == 1
    assert "near" not in report["benchmark"]
    assert leakage.leakage_to_findings(report)[0].message == (
        "benchmark contamination: 1 exact, 0 normalized (1 total). Examples: train.jsonl:1 -> mmlu.jsonl:1"
    )


def test_benchmark_contamination_without_train_split_compares_every_record(tmp_path: Path) -> None:
    dataset = tmp_path / "data"
    _write_jsonl(dataset / "sft_data.jsonl", _texts([EXACT_SHARED, UNIQUE_TRAIN]))
    _write_jsonl(dataset / "val.jsonl", _texts([UNIQUE_TEST]))
    benchmark = _write_jsonl(
        tmp_path / "bench" / "mmlu.jsonl", _texts([EXACT_SHARED, UNIQUE_TEST])
    )

    report = leakage.detect_split_leakage(
        _bound(dataset), near_duplicate=True, benchmark_files=[(benchmark, "mmlu.jsonl")]
    )

    assert report["benchmark"] is not None
    assert report["benchmark"]["exact"] == 2
    assert report["benchmark"]["total"] == 2
    assert report["splits"]["train"]["files"] == []
    assert {example["sourcePath"] for example in report["benchmark"]["examples"]} == {
        "sft_data.jsonl",
        "val.jsonl",
    }
    assert report["hasLeakage"] is True


def test_benchmark_gzip_jsonl_is_streamed(tmp_path: Path) -> None:
    dataset = tmp_path / "data"
    _write_jsonl(dataset / "train.jsonl", _texts([EXACT_SHARED]))
    benchmark = _write_gzip_jsonl(tmp_path / "bench" / "part.jsonl.gz", _texts([EXACT_SHARED]))

    report = leakage.detect_split_leakage(
        _bound(dataset), benchmark_files=[(benchmark, "part.jsonl.gz")]
    )

    assert report["benchmark"] is not None
    assert report["benchmark"]["files"] == ["part.jsonl.gz"]
    assert report["benchmark"]["exact"] == 1
    assert report["benchmark"]["examples"][0]["targetPath"] == "part.jsonl.gz"


def test_benchmark_examples_redact_secrets(tmp_path: Path) -> None:
    secret = f"email {LEAKED_EMAIL} key {LEAKED_KEY} " + "x" * 300
    dataset = tmp_path / "data"
    _write_jsonl(dataset / "train.jsonl", _texts([secret]))
    benchmark = _write_jsonl(tmp_path / "bench" / "mmlu.jsonl", _texts([secret]))

    report = leakage.detect_split_leakage(
        _bound(dataset), benchmark_files=[(benchmark, "mmlu.jsonl")]
    )

    assert report["benchmark"] is not None
    preview = report["benchmark"]["examples"][0]["preview"]
    assert len(preview) <= 120
    assert "[REDACTED_EMAIL]" in preview
    assert "[REDACTED_API_KEY]" in preview
    assert LEAKED_EMAIL not in json.dumps(report)
    assert LEAKED_KEY not in json.dumps(report)


def test_unreadable_benchmark_file_is_reported_not_fatal(tmp_path: Path) -> None:
    dataset = tmp_path / "data"
    _write_jsonl(dataset / "train.jsonl", _texts([EXACT_SHARED]))
    broken = tmp_path / "bench" / "broken.jsonl.gz"
    broken.parent.mkdir(parents=True)
    broken.write_bytes(b"\x1f\x8bnot gzip")

    report = leakage.detect_split_leakage(_bound(dataset), benchmark_files=[(broken, "broken.jsonl.gz")])

    assert report["benchmark"] is not None
    assert report["benchmark"]["total"] == 0
    assert report["hasLeakage"] is False
    assert [entry["path"] for entry in report["skippedFiles"]] == ["broken.jsonl.gz"]
    assert "unreadable" in report["skippedFiles"][0]["reason"]


def test_collect_benchmark_files_filters_suffixes_and_rejects_symlinks(tmp_path: Path) -> None:
    root = tmp_path / "bench"
    _write_jsonl(root / "mmlu.jsonl", _texts(["a"]))
    _write_jsonl(root / "nested" / "part.jsonl.gz", _texts(["b"]))
    (root / "notes.md").write_text("ignore me", encoding="utf-8")

    collected = leakage.collect_benchmark_files(root)
    assert [repo_path for _, repo_path in collected] == ["mmlu.jsonl", "nested/part.jsonl.gz"]

    single = leakage.collect_benchmark_files(root / "mmlu.jsonl")
    assert [repo_path for _, repo_path in single] == ["mmlu.jsonl"]

    with pytest.raises(UsageError):
        leakage.collect_benchmark_files(root / "notes.md")

    link = root / "linked.jsonl"
    try:
        link.symlink_to(root / "mmlu.jsonl")
    except OSError:
        pytest.skip("file symlinks are unavailable on this platform")
    with pytest.raises(GuardError):
        leakage.collect_benchmark_files(root)
    with pytest.raises(GuardError):
        leakage.collect_benchmark_files(link)


# --------------------------------------------------------------------------- SQLite spill-to-disk


def _spill_dataset(root: Path) -> list[tuple[Path, str]]:
    train: list[str] = [f"exact shared record {n}" for n in range(10)]
    train += [f"Punctuation, record {n}!" for n in range(5)]
    train += [train_text for train_text, _ in EN_NEAR_PAIRS]
    train += [f"unique train only record {n}" for n in range(12)]
    test = [f"exact shared record {n}" for n in range(10)]
    test += [f"punctuation record {n}" for n in range(5)]
    test += [eval_text for _, eval_text in EN_NEAR_PAIRS]
    test += [f"unique test only record {n}" for n in range(2)]
    assert len(train) == 30
    _write_jsonl(root / "train.jsonl", _texts(train))
    _write_jsonl(root / "test.jsonl", _texts(test))
    return _bound(root)


@pytest.fixture
def scratch_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    return scratch


def test_spill_to_disk_matches_in_memory_and_leaves_no_temp_files(
    tmp_path: Path, scratch_tmp: Path
) -> None:
    files = _spill_dataset(tmp_path / "data")

    spilled = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=5)
    in_memory = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=10000)

    assert in_memory["spilledToDisk"] is False
    assert spilled["spilledToDisk"] is True
    expected = {"exact": 10, "normalized": 5, "near": 3, "total": 18}
    assert spilled["pairCounts"] == in_memory["pairCounts"]
    assert spilled["pairCounts"]["train_test"] == expected
    assert spilled["pairCounts"]["train_val"] == {"exact": 0, "normalized": 0, "near": 0, "total": 0}
    assert spilled["examples"] == in_memory["examples"]
    assert len(spilled["examples"]) == 18
    assert sorted(example["matchType"] for example in spilled["examples"]) == (
        ["exact"] * 10 + ["near"] * 3 + ["normalized"] * 5
    )
    assert spilled["splits"] == in_memory["splits"]
    assert spilled["splits"]["train"] == {"files": ["train.jsonl"], "records": 30, "uniqueExact": 30}
    assert spilled["splits"]["test"]["uniqueExact"] == 20
    assert spilled["totalLeakedRecords"] == in_memory["totalLeakedRecords"] == 18
    assert [f.as_dict() for f in leakage.leakage_to_findings(spilled)] == [
        f.as_dict() for f in leakage.leakage_to_findings(in_memory)
    ]
    assert list(scratch_tmp.iterdir()) == []


def test_spill_with_only_one_side_spilled_matches_in_memory(
    tmp_path: Path, scratch_tmp: Path
) -> None:
    files = _spill_dataset(tmp_path / "data")

    half_spilled = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=25)
    in_memory = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=10000)

    assert half_spilled["spilledToDisk"] is True
    assert half_spilled["pairCounts"] == in_memory["pairCounts"]
    assert half_spilled["examples"] == in_memory["examples"]
    assert half_spilled["splits"] == in_memory["splits"]
    assert list(scratch_tmp.iterdir()) == []


def test_spill_during_exact_mode_and_normalized_mode(
    tmp_path: Path, scratch_tmp: Path
) -> None:
    files = _spill_dataset(tmp_path / "data")

    for mode in ("exact", "normalized"):
        spilled = leakage.detect_split_leakage(
            files, mode=mode, near_duplicate=True, max_memory_records=5
        )
        in_memory = leakage.detect_split_leakage(
            files, mode=mode, near_duplicate=True, max_memory_records=10000
        )
        assert spilled["spilledToDisk"] is True
        assert spilled["pairCounts"] == in_memory["pairCounts"]
        assert spilled["examples"] == in_memory["examples"]

    # In exact mode the punctuation-only variants are still near-duplicates (distance 0), while
    # normalized mode folds the exact copies into the normalized count instead.
    exact = leakage.detect_split_leakage(files, mode="exact", near_duplicate=True, max_memory_records=5)
    assert exact["pairCounts"]["train_test"] == {"exact": 10, "normalized": 0, "near": 8, "total": 18}
    normalized = leakage.detect_split_leakage(
        files, mode="normalized", near_duplicate=True, max_memory_records=5
    )
    assert normalized["pairCounts"]["train_test"] == {"exact": 0, "normalized": 15, "near": 3, "total": 18}
    assert list(scratch_tmp.iterdir()) == []


def test_benchmark_index_spill_matches_in_memory(tmp_path: Path, scratch_tmp: Path) -> None:
    dataset = tmp_path / "data"
    _write_jsonl(
        dataset / "train.jsonl", _texts([f"shared benchmark item {n}" for n in range(30)])
    )
    benchmark = _write_jsonl(
        tmp_path / "bench" / "mmlu.jsonl",
        _texts([f"shared benchmark item {n}" for n in range(30)] + [UNIQUE_TEST]),
    )
    benchmark_files = [(benchmark, "mmlu.jsonl")]

    spilled = leakage.detect_split_leakage(
        _bound(dataset), benchmark_files=benchmark_files, max_memory_records=5
    )
    in_memory = leakage.detect_split_leakage(
        _bound(dataset), benchmark_files=benchmark_files, max_memory_records=10000
    )

    assert spilled["spilledToDisk"] is True
    assert in_memory["spilledToDisk"] is False
    assert spilled["benchmark"] == in_memory["benchmark"]
    assert spilled["benchmark"] is not None
    assert spilled["benchmark"]["exact"] == 30
    assert len(spilled["benchmark"]["examples"]) == 20
    assert list(scratch_tmp.iterdir()) == []


def test_split_index_spills_after_limit_and_cleans_up(scratch_tmp: Path) -> None:
    texts = [f"record number {n} with some padding text" for n in range(5)]
    with leakage._SplitIndex(max_memory_records=2, near_threshold=3) as index:
        assert index.spilled is False
        for lineno, text in enumerate(texts[:3], start=1):
            index.add(text, "train.jsonl", lineno, normalized=True)
        assert index.spilled is True
        for lineno, text in enumerate(texts[3:], start=4):
            index.add(text, "train.jsonl", lineno, normalized=True)
        index.add(texts[0], "train.jsonl", 9, normalized=True)
        index.add("  ", "train.jsonl", 10, normalized=True)
        assert index.records == 6
        assert index.count_exact() == 5
        assert index.count_norm() == 5
        assert [hit[1] for _, hit in index._iter_hits("exact")] == [1, 2, 3, 4, 5]
        assert [hit[1] for _, hit in index._iter_hits("norm")] == [1, 2, 3, 4, 5]
        assert index.get_exact(leakage._digest(texts[2])) == ("train.jsonl", 3, texts[2])
        assert index.get_exact(leakage._digest("missing")) is None
        assert index.fingerprint(leakage._digest(texts[4])) == leakage.simhash64(texts[4])
        assert index.fingerprint(leakage._digest("missing")) is None
        near_rows = list(index.iter_near())
        assert len(near_rows) == 5
        bands, width = leakage._band_layout(3)
        assert any(index.band_candidates(band, (near_rows[0][1] >> (width * band)) & ((1 << width) - 1)) for band in range(bands))
        fingerprint = near_rows[0][1]
        candidates: list[bytes] = []
        for band in range(bands):
            candidates += index.band_candidates(band, (fingerprint >> (width * band)) & ((1 << width) - 1))
        assert leakage._digest(texts[0]) in candidates
        assert index.variants_of(leakage._digest(leakage.normalize_text(texts[1]))) == {
            leakage._digest(texts[1])
        }
        tmpdir = index._tmpdir
        assert tmpdir is not None
        assert Path(tmpdir.name).exists()
        assert list(Path(tmpdir.name).iterdir())
    assert tmpdir is not None and not Path(tmpdir.name).exists()
    assert list(scratch_tmp.iterdir()) == []


def test_split_index_in_memory_variants_follow_v150_representation() -> None:
    with leakage._SplitIndex() as index:
        index.add("Hello, World!", "train.jsonl", 1, normalized=True)
        index.add("hello world", "train.jsonl", 2, normalized=True)
        index.add("other text", "train.jsonl", 3, normalized=True)
        norm = leakage._digest("hello world")
        assert index.variants_of(norm) == {
            leakage._digest("Hello, World!"),
            leakage._digest("hello world"),
        }
        assert index.get_norm(norm) == ("train.jsonl", 1, "Hello, World!")
        assert index.near == {}
        assert index.spilled is False


@pytest.mark.parametrize("limit", [0, -1])
def test_invalid_max_memory_records_raises_usage_error(limit: int) -> None:
    with pytest.raises(UsageError):
        leakage.detect_split_leakage([], max_memory_records=limit)


def test_spill_flushes_multiple_pending_batches(tmp_path: Path, scratch_tmp: Path) -> None:
    texts = [f"unique batched record number {n} with enough padding to be fingerprinted" for n in range(2500)]
    _write_jsonl(tmp_path / "train.jsonl", _texts(texts + [texts[0], texts[2499]]))
    _write_jsonl(tmp_path / "test.jsonl", _texts(texts[:2000] + [texts[2300], texts[2499]]))
    files = _bound(tmp_path)

    spilled = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=10)
    in_memory = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=100000)

    assert spilled["spilledToDisk"] is True
    assert spilled["pairCounts"] == in_memory["pairCounts"]
    assert spilled["pairCounts"]["train_test"]["exact"] == 2002
    assert spilled["pairCounts"]["train_test"]["total"] >= 2002
    assert spilled["examples"] == in_memory["examples"]
    assert spilled["splits"] == in_memory["splits"]
    assert spilled["splits"]["train"]["uniqueExact"] == 2500
    assert list(scratch_tmp.iterdir()) == []


def test_spill_parity_with_hash_seed_independent_ordering(
    tmp_path: Path, scratch_tmp: Path
) -> None:
    """Two spills of the same input yield byte-identical reports (deterministic tie-breaking)."""

    files = _spill_dataset(tmp_path / "data")
    first = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=5)
    second = leakage.detect_split_leakage(files, near_duplicate=True, max_memory_records=5)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert list(scratch_tmp.iterdir()) == []
