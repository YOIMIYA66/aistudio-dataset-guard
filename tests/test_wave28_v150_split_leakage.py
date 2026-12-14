"""v1.5.0 zero-dependency cross-split (train / val / test) data leakage detection."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import leakage, parquet_io, snapshot
from aistudio_dataset_guard.exceptions import GuardError, SnapshotDriftError, UsageError

LEAKED_KEY = "sk-" + "a" * 30
LEAKED_EMAIL = "someone@example.com"


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _write_jsonl(path: Path, records: list[Any]) -> Path:
    return _write(path, "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records))


def _write_gzip_jsonl(path: Path, records: list[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records)
    path.write_bytes(gzip.compress(payload.encode("utf-8")))
    return path


def _write_parquet(path: Path, records: list[dict[str, Any]]) -> Path:
    pa = pytest.importorskip("pyarrow")
    pq = pytest.importorskip("pyarrow.parquet")
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(records), path)
    return path


def _bound(root: Path) -> list[tuple[Path, str]]:
    return snapshot.iter_files(root)


def _pair(report: dict[str, Any], name: str) -> dict[str, int]:
    return report["pairCounts"][name]


# --------------------------------------------------------------------------- split inference


@pytest.mark.parametrize(
    ("repo_path", "expected"),
    [
        ("data/train.jsonl", "train"),
        ("train/part-0001.jsonl.gz", "train"),
        ("TRN-2024.jsonl", "train"),
        ("training_data.csv", "train"),
        ("my_training_set.parquet", "train"),
        ("val.jsonl", "val"),
        ("valid/0001.jsonl", "val"),
        ("validation.json", "val"),
        ("dev.jsonl", "val"),
        ("eval_dev.jsonl", "val"),
        ("test.tsv", "test"),
        ("testing.jsonl", "test"),
        ("eval.jsonl", "test"),
        ("evaluation/part-2.jsonl", "test"),
        ("benchmark.parquet", "test"),
        ("holdout.jsonl", "test"),
    ],
)
def test_infer_split_name_matches_split_tokens(repo_path: str, expected: str) -> None:
    assert leakage.infer_split_name(repo_path) == expected


@pytest.mark.parametrize(
    "repo_path",
    ["README.md", "dataset.lock.json", "metadata.json", "images/cat.png", "contest.jsonl", "data.jsonl"],
)
def test_infer_split_name_returns_none_for_non_split_files(repo_path: str) -> None:
    assert leakage.infer_split_name(repo_path) is None


def test_infer_split_name_honors_explicit_overrides() -> None:
    overrides = {"data/part-1.jsonl": "train", "data/part-2.jsonl": "test"}
    assert leakage.infer_split_name("data/part-1.jsonl", overrides) == "train"
    assert leakage.infer_split_name("data/part-2.jsonl", overrides) == "test"
    assert leakage.infer_split_name("data/part-3.jsonl", overrides) is None


def test_infer_split_name_override_wins_over_path_tokens() -> None:
    assert leakage.infer_split_name("train.jsonl", {"train.jsonl": "val"}) == "val"


def test_infer_split_name_rejects_invalid_override() -> None:
    with pytest.raises(UsageError):
        leakage.infer_split_name("train.jsonl", {"train.jsonl": "validate"})


# --------------------------------------------------------------------------- text canonicalization


def test_canonical_text_supports_common_record_schemas() -> None:
    chat = {
        "messages": [
            {"role": "user", "content": "Hi"},
            {"role": "assistant", "content": [{"type": "text", "text": "Yo"}]},
        ]
    }
    assert leakage.canonical_text(chat) == "Hi\nYo"
    sharegpt = {"conversations": [{"from": "human", "value": "Q"}, {"from": "gpt", "value": "A"}]}
    assert leakage.canonical_text(sharegpt) == "human\nQ\ngpt\nA"
    preference = {"prompt": "P", "chosen": "C", "rejected": "R"}
    assert leakage.canonical_text(preference) == "P\nC\nR"
    alpaca = {"instruction": "I", "input": "In", "output": "Out"}
    assert leakage.canonical_text(alpaca) == "I\nIn\nOut"
    assert leakage.canonical_text({"text": "T"}) == "T"
    assert leakage.canonical_text({"content": "C"}) == "C"


def test_canonical_text_falls_back_to_sorted_json() -> None:
    record = {"b": 1, "a": [1, 2], "nested": {"z": "ü", "y": None}}
    assert leakage.canonical_text(record) == json.dumps(record, sort_keys=True, ensure_ascii=False)
    assert leakage.canonical_text("plain string") == "plain string"


def test_normalize_text_behavior() -> None:
    assert leakage.normalize_text("Hello, World!") == "hello world"
    assert leakage.normalize_text("你好，世界！") == "你好世界"
    assert leakage.normalize_text("「引用」：“引号”、（括号）") == "引用引号括号"
    assert leakage.normalize_text("  a \t\n  b   ") == "a b"
    assert leakage.normalize_text("ＡＢＣ１２３") == "abc123"
    assert leakage.normalize_text("!!!") == ""
    assert leakage.normalize_text("") == ""


# --------------------------------------------------------------------------- leakage detection


def test_exact_leakage_between_jsonl_splits(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "alpha"}, {"text": "beta"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "beta"}, {"text": "gamma"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["mode"] == "both"
    assert _pair(report, "train_test") == {"exact": 1, "normalized": 0, "total": 1}
    assert _pair(report, "train_val")["total"] == 0
    assert _pair(report, "val_test")["total"] == 0
    assert report["totalLeakedRecords"] == 1
    assert report["leakageRatio"] == 0.5
    assert report["hasLeakage"] is True
    assert report["splits"]["train"] == {"files": ["train.jsonl"], "records": 2, "uniqueExact": 2}
    assert report["splits"]["test"] == {"files": ["test.jsonl"], "records": 2, "uniqueExact": 2}
    assert report["splits"]["val"] == {"files": [], "records": 0, "uniqueExact": 0}
    assert report["skippedFiles"] == []
    assert report["examples"] == [
        {
            "pair": "train_test",
            "matchType": "exact",
            "sourcePath": "train.jsonl",
            "sourceLine": 2,
            "targetPath": "test.jsonl",
            "targetLine": 1,
            "preview": "beta",
        }
    ]
    json.dumps(report)


def test_exact_overlap_is_not_double_counted_as_normalized(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "Same text"}, {"text": "Hello, World!"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "Same text"}, {"text": "hello world"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert _pair(report, "train_test") == {"exact": 1, "normalized": 1, "total": 2}
    assert report["totalLeakedRecords"] == 2
    assert sorted(example["matchType"] for example in report["examples"]) == ["exact", "normalized"]
    normalized = next(e for e in report["examples"] if e["matchType"] == "normalized")
    assert (normalized["sourceLine"], normalized["targetLine"]) == (2, 2)


def test_normalized_only_leakage_ignores_case_punctuation_and_whitespace(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "你好，世界！  This   is a TEST."}])
    _write_jsonl(tmp_path / "val.jsonl", [{"text": "你好世界 this is a test"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert _pair(report, "train_val") == {"exact": 0, "normalized": 1, "total": 1}
    assert report["examples"][0]["matchType"] == "normalized"


def test_mode_exact_skips_normalized_matches_and_mode_normalized_counts_them(
    tmp_path: Path,
) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "Hello, World!"}, {"text": "Same text"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "hello world"}, {"text": "Same text"}])
    files = _bound(tmp_path)

    exact = leakage.detect_split_leakage(files, mode="exact")
    assert exact["mode"] == "exact"
    assert _pair(exact, "train_test") == {"exact": 1, "normalized": 0, "total": 1}

    normalized = leakage.detect_split_leakage(files, mode="normalized")
    assert normalized["mode"] == "normalized"
    assert _pair(normalized, "train_test") == {"exact": 0, "normalized": 2, "total": 2}


def test_within_split_duplicates_are_not_cross_split_leakage(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "dup"}, {"text": "dup"}, {"text": "dup"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "other"}, {"text": "other"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["hasLeakage"] is False
    assert report["totalLeakedRecords"] == 0
    assert report["leakageRatio"] == 0.0
    assert report["examples"] == []
    assert report["splits"]["train"] == {"files": ["train.jsonl"], "records": 3, "uniqueExact": 1}
    assert report["splits"]["test"] == {"files": ["test.jsonl"], "records": 2, "uniqueExact": 1}


def test_val_test_leakage_and_missing_splits(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "val.jsonl", [{"text": "shared"}, {"text": "v"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "shared"}, {"text": "t"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert _pair(report, "val_test") == {"exact": 1, "normalized": 0, "total": 1}
    assert _pair(report, "train_test")["total"] == 0
    assert report["leakageRatio"] == 0.25

    empty = leakage.detect_split_leakage([])
    assert empty["totalLeakedRecords"] == 0
    assert empty["leakageRatio"] == 0.0
    assert empty["hasLeakage"] is False


def test_empty_and_whitespace_records_are_ignored(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "   "}, {"text": ""}, {"messages": []}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": ""}, "  "])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["splits"]["train"]["records"] == 1
    assert report["splits"]["test"]["records"] == 0
    assert report["hasLeakage"] is False


def test_gzip_jsonl_leakage(tmp_path: Path) -> None:
    _write_gzip_jsonl(tmp_path / "train" / "part.jsonl.gz", [{"text": "alpha"}, {"text": "beta"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "beta"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["splits"]["train"]["files"] == ["train/part.jsonl.gz"]
    assert _pair(report, "train_test")["exact"] == 1
    assert report["examples"][0]["sourceLine"] == 2


def test_csv_and_tsv_leakage(tmp_path: Path) -> None:
    _write(tmp_path / "train.csv", "instruction,input,output\nQ1,,A1\nQ2,ctx,A2\n")
    _write(tmp_path / "test.csv", "instruction,input,output\nQ2,ctx,A2\nQ3,,A3\n")
    _write(tmp_path / "train.tsv", "prompt\tresponse\nP1\tR1\nP2\tR2\n")
    _write(tmp_path / "test.tsv", "prompt\tresponse\nP2\tR2\n")

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["splits"]["train"]["files"] == ["train.csv", "train.tsv"]
    assert report["splits"]["train"]["records"] == 4
    assert _pair(report, "train_test") == {"exact": 2, "normalized": 0, "total": 2}
    assert {(e["sourcePath"], e["sourceLine"], e["targetPath"], e["targetLine"]) for e in report["examples"]} == {
        ("train.csv", 3, "test.csv", 2),
        ("train.tsv", 3, "test.tsv", 2),
    }
    assert report["examples"][0]["preview"] == "Q2\tctx\tA2"


def test_json_list_and_single_record_leakage(tmp_path: Path) -> None:
    (tmp_path / "train.json").write_text(
        json.dumps([{"text": "alpha"}, {"text": "beta"}]), encoding="utf-8"
    )
    (tmp_path / "test.json").write_text(json.dumps({"text": "beta"}), encoding="utf-8")

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["splits"]["train"]["records"] == 2
    assert _pair(report, "train_test")["exact"] == 1
    assert (report["examples"][0]["sourceLine"], report["examples"][0]["targetLine"]) == (2, 1)


def test_chat_and_preference_records_compare_by_message_text(tmp_path: Path) -> None:
    _write_jsonl(
        tmp_path / "train.jsonl",
        [{"messages": [{"role": "user", "content": "Q"}, {"role": "assistant", "content": "A"}]}],
    )
    _write_jsonl(
        tmp_path / "test.jsonl",
        [
            {
                "messages": [
                    {"role": "user", "content": "Q"},
                    {"role": "assistant", "content": [{"type": "text", "text": "A"}]},
                ]
            }
        ],
    )
    _write_jsonl(tmp_path / "val.jsonl", [{"prompt": "P", "chosen": "C", "rejected": "R"}])
    _write_jsonl(tmp_path / "dev.jsonl", [{"conversations": [{"from": "a", "value": "P\nC\nR"}]}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert _pair(report, "train_test")["exact"] == 1
    assert _pair(report, "val_test")["total"] == 0
    assert _pair(report, "train_val")["total"] == 0


def test_parquet_leakage_with_pyarrow(tmp_path: Path) -> None:
    pytest.importorskip("pyarrow")
    _write_parquet(tmp_path / "train.parquet", [{"text": "alpha", "n": 1}, {"text": "beta", "n": 2}])
    _write_parquet(tmp_path / "test.parquet", [{"text": "beta", "n": 3}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert _pair(report, "train_test") == {"exact": 1, "normalized": 0, "total": 1}
    assert report["examples"][0]["sourceLine"] == 2


def test_parquet_without_pyarrow_is_skipped_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(parquet_io, "has_pyarrow", lambda: False)
    _write(tmp_path / "train.parquet", "not a parquet file")
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "beta"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["hasLeakage"] is False
    assert report["splits"]["train"] == {"files": ["train.parquet"], "records": 0, "uniqueExact": 0}
    assert [entry["path"] for entry in report["skippedFiles"]] == ["train.parquet"]
    assert "pyarrow" in report["skippedFiles"][0]["reason"]


def test_unreadable_and_partially_invalid_files_are_reported(tmp_path: Path) -> None:
    (tmp_path / "train.jsonl.gz").write_bytes(b"\x1f\x8bnot really gzip")
    _write(tmp_path / "test.jsonl", "not json\n\n")
    (tmp_path / "val.json").write_bytes(b"\xff\xfe{bad")
    (tmp_path / "holdout.csv").write_bytes(b"a,b\n\x00\x01\xff")

    report = leakage.detect_split_leakage(_bound(tmp_path))

    reasons = {entry["path"]: entry["reason"] for entry in report["skippedFiles"]}
    assert "train.jsonl.gz" in reasons and "unreadable" in reasons["train.jsonl.gz"]
    assert "test.jsonl" in reasons and "unparseable" in reasons["test.jsonl"]
    assert "val.json" in reasons
    assert "holdout.csv" in reasons
    assert report["hasLeakage"] is False
    assert report["splits"]["test"]["files"] == ["holdout.csv", "test.jsonl"]


def test_unparseable_lines_do_not_abort_other_records(tmp_path: Path) -> None:
    _write(tmp_path / "train.jsonl", '{"text": "alpha"}\n{broken\n{"text": "beta"}\n')
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "beta"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["splits"]["train"]["records"] == 2
    assert _pair(report, "train_test")["exact"] == 1
    assert report["skippedFiles"] == [{"path": "train.jsonl", "reason": "skipped 1 unparseable JSON line(s)"}]


def test_non_split_and_unsupported_files_are_ignored(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "beta\n")
    _write(tmp_path / "metadata.json", json.dumps({"text": "beta"}))
    _write(tmp_path / "train" / "images" / "cat.png", "beta")
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "beta"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "beta"}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert _pair(report, "train_test")["exact"] == 1
    assert report["skippedFiles"] == []
    assert report["splits"]["train"]["files"] == ["train.jsonl"]


def test_split_overrides_drive_detection(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "data" / "part-1.jsonl", [{"text": "alpha"}])
    _write_jsonl(tmp_path / "data" / "part-2.jsonl", [{"text": "alpha"}])
    overrides = {"data/part-1.jsonl": "train", "data/part-2.jsonl": "test"}

    report = leakage.detect_split_leakage(_bound(tmp_path), split_overrides=overrides)

    assert _pair(report, "train_test")["exact"] == 1
    assert report["splits"]["train"]["files"] == ["data/part-1.jsonl"]


def test_max_examples_caps_example_list(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": f"record {n}"} for n in range(5)])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": f"record {n}"} for n in range(5)])

    report = leakage.detect_split_leakage(_bound(tmp_path), max_examples=2)

    assert _pair(report, "train_test")["exact"] == 5
    assert len(report["examples"]) == 2
    assert report["totalLeakedRecords"] == 5


def test_invalid_mode_raises_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError):
        leakage.detect_split_leakage([], mode="fuzzy")


# --------------------------------------------------------------------------- safety


def test_preview_is_truncated_and_redacted(tmp_path: Path) -> None:
    secret = f"email {LEAKED_EMAIL} key {LEAKED_KEY} " + "x" * 300
    _write_jsonl(tmp_path / "train.jsonl", [{"text": secret}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": secret}])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    preview = report["examples"][0]["preview"]
    assert len(preview) <= 120
    assert "[REDACTED_EMAIL]" in preview
    assert "[REDACTED_API_KEY]" in preview
    assert LEAKED_EMAIL not in preview and LEAKED_KEY not in preview
    assert LEAKED_EMAIL not in json.dumps(report)


def test_symlink_source_is_rejected(tmp_path: Path) -> None:
    target = _write_jsonl(tmp_path / "real.jsonl", [{"text": "alpha"}])
    link = tmp_path / "train.jsonl"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("file symlinks are unavailable on this platform")

    with pytest.raises(GuardError):
        leakage.detect_split_leakage([(link, "train.jsonl")])


def test_symlink_inside_dataset_root_is_rejected_before_reading(tmp_path: Path) -> None:
    target = _write_jsonl(tmp_path / "real.jsonl", [{"text": "alpha"}])
    try:
        (tmp_path / "test.jsonl").symlink_to(target)
    except OSError:
        pytest.skip("file symlinks are unavailable on this platform")

    with pytest.raises(GuardError):
        leakage.detect_split_leakage(snapshot.iter_files(tmp_path))


def test_bound_source_modified_after_binding_is_rejected(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "alpha"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "alpha"}])
    files = _bound(tmp_path)
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "alpha"}, {"text": "changed"}])

    with pytest.raises(SnapshotDriftError):
        leakage.detect_split_leakage(files)


def test_unbound_plain_paths_are_bound_on_first_use(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "alpha"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "alpha"}])

    report = leakage.detect_split_leakage(
        [(tmp_path / "train.jsonl", "train.jsonl"), (tmp_path / "test.jsonl", "test.jsonl")]
    )

    assert _pair(report, "train_test")["exact"] == 1


# --------------------------------------------------------------------------- findings adapter


def test_train_test_leakage_is_an_error_finding(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "alpha"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "alpha"}])

    findings = leakage.leakage_to_findings(leakage.detect_split_leakage(_bound(tmp_path)))

    assert len(findings) == 1
    assert findings[0].code == "split_leakage"
    assert findings[0].severity == "error"
    assert findings[0].path == "train.jsonl"
    assert "train/test" in findings[0].message
    assert "1 exact, 0 normalized (1 total)" in findings[0].message
    assert "train.jsonl:1 -> test.jsonl:1" in findings[0].message


def test_val_leakage_pairs_are_warning_findings(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "shared"}])
    _write_jsonl(tmp_path / "val.jsonl", [{"text": "shared"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "shared"}])

    findings = leakage.leakage_to_findings(leakage.detect_split_leakage(_bound(tmp_path)))

    assert [(finding.code, finding.severity) for finding in findings] == [
        ("split_leakage", "error"),
        ("split_leakage", "warning"),
        ("split_leakage", "warning"),
    ]
    assert "train/val" in findings[1].message
    assert "val/test" in findings[2].message


def test_no_leakage_produces_no_findings(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "train.jsonl", [{"text": "alpha"}])
    _write_jsonl(tmp_path / "test.jsonl", [{"text": "beta"}])

    assert leakage.leakage_to_findings(leakage.detect_split_leakage(_bound(tmp_path))) == []
