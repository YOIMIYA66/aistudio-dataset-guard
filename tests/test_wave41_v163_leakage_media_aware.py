"""Wave 41 (v1.6.3) tests: media-aware split leakage fix & multimodal audit/pipeline integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import GuardClient, cli, leakage, snapshot

QA = "这是什么花？"
LABEL = "月季"

# Two distinct 1x1 GIF payloads (red vs blue); only their bytes matter to leakage detection.
GIF_RED = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\x00\x00\x00\x00\x00!\xf9\x04\x01\x00\x00\x00"
    b"\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)
GIF_BLUE = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00"
    b"\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)
PURE_SHARED = "pure text record shared across splits"


def _write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _write_jsonl(path: Path, records: list[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
        encoding="utf-8",
    )
    return path


def _vqa(image: str | list[str]) -> dict[str, Any]:
    record: dict[str, Any] = {
        "messages": [
            {"role": "user", "content": QA},
            {"role": "assistant", "content": LABEL},
        ]
    }
    if isinstance(image, list):
        record["images"] = image
    else:
        record["image"] = image
    return record


def _bound(root: Path) -> list[tuple[Path, str]]:
    return snapshot.iter_files(root)


def _codes(report: dict[str, Any]) -> list[tuple[str, str]]:
    return [(finding.code, finding.severity) for finding in leakage.leakage_to_findings(report)]


# --------------------------------------------------------------------------- distinct media


def test_distinct_media_same_qa_is_template_overlap_not_leakage(tmp_path: Path) -> None:
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_BLUE)
    _write_jsonl(tmp_path / "train.jsonl", [_vqa("train.gif")])
    _write_jsonl(tmp_path / "test.jsonl", [_vqa("test.gif")])

    report = leakage.detect_split_leakage(_bound(tmp_path), multimodal_aware=True)

    assert report["multimodalAware"] is True
    assert report["pairCounts"]["train_test"]["total"] == 0
    assert report["pairCounts"]["train_test"]["exact"] == 0
    assert report["pairCounts"]["train_test"]["normalized"] == 0
    assert report["hasLeakage"] is False

    overlap = report["textTemplateOverlap"]
    assert overlap["total"] == 1
    assert overlap["pairCounts"] == {"train_val": 0, "train_test": 1, "val_test": 0}
    assert overlap["examples"][0]["sourcePath"] == "train.jsonl"
    assert overlap["examples"][0]["targetPath"] == "test.jsonl"
    assert overlap["examples"][0]["preview"] == f"{QA}\n{LABEL}"

    findings = leakage.leakage_to_findings(report)
    assert [(finding.code, finding.severity) for finding in findings] == [
        ("text_template_overlap", "warning")
    ]
    assert not any(finding.severity == "error" for finding in findings)


def test_distinct_media_same_qa_with_near_duplicate_has_no_simhash_false_positive(
    tmp_path: Path,
) -> None:
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_BLUE)
    _write_jsonl(tmp_path / "train.jsonl", [_vqa("train.gif")])
    _write_jsonl(tmp_path / "test.jsonl", [_vqa("test.gif")])

    report = leakage.detect_split_leakage(
        _bound(tmp_path), multimodal_aware=True, near_duplicate=True
    )

    assert report["pairCounts"]["train_test"]["exact"] == 0
    assert report["pairCounts"]["train_test"]["normalized"] == 0
    assert report["pairCounts"]["train_test"]["near"] == 0
    assert report["pairCounts"]["train_test"]["total"] == 0
    assert report["hasLeakage"] is False


# --------------------------------------------------------------------------- identical media


def test_identical_media_under_different_filenames_is_blocking_leakage(tmp_path: Path) -> None:
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_RED)
    _write_jsonl(tmp_path / "train.jsonl", [_vqa("train.gif")])
    _write_jsonl(tmp_path / "test.jsonl", [_vqa("test.gif")])

    report = leakage.detect_split_leakage(_bound(tmp_path), multimodal_aware=True)

    assert report["pairCounts"]["train_test"]["exact"] == 1
    assert report["pairCounts"]["train_test"]["total"] == 1
    assert report["hasLeakage"] is True
    assert report["textTemplateOverlap"]["total"] == 0

    findings = leakage.leakage_to_findings(report)
    assert [(finding.code, finding.severity) for finding in findings] == [
        ("split_leakage", "error")
    ]


# --------------------------------------------------------------------------- mixed datasets


def test_pure_text_duplicate_still_blocks_in_multimodal_mode(tmp_path: Path) -> None:
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_BLUE)
    _write_jsonl(
        tmp_path / "train.jsonl",
        [{"text": PURE_SHARED}, _vqa("train.gif")],
    )
    _write_jsonl(
        tmp_path / "test.jsonl",
        [{"text": PURE_SHARED}, _vqa("test.gif")],
    )

    report = leakage.detect_split_leakage(_bound(tmp_path), multimodal_aware=True)

    assert report["pairCounts"]["train_test"]["exact"] == 1
    assert report["hasLeakage"] is True
    assert report["textTemplateOverlap"]["total"] == 1
    assert ("split_leakage", "error") in _codes(report)


# --------------------------------------------------------------------------- backwards compatibility


def test_default_text_only_behavior_ignores_media(tmp_path: Path) -> None:
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_BLUE)
    _write_jsonl(tmp_path / "train.jsonl", [_vqa("train.gif")])
    _write_jsonl(tmp_path / "test.jsonl", [_vqa("test.gif")])

    report = leakage.detect_split_leakage(_bound(tmp_path))

    assert report["multimodalAware"] is False
    assert "textTemplateOverlap" not in report
    assert report["pairCounts"]["train_test"]["exact"] == 1
    assert report["hasLeakage"] is True
    assert ("split_leakage", "error") in _codes(report)


# --------------------------------------------------------------------------- benchmark contamination


def test_benchmark_with_identical_media_is_contamination(tmp_path: Path) -> None:
    dataset = tmp_path / "data"
    _write_bytes(dataset / "train.gif", GIF_RED)
    _write_jsonl(dataset / "train.jsonl", [_vqa("train.gif")])
    bench = tmp_path / "bench"
    _write_bytes(bench / "bench.gif", GIF_RED)
    _write_jsonl(bench / "mmlu.jsonl", [_vqa("bench.gif")])

    report = leakage.detect_split_leakage(
        _bound(dataset),
        benchmark_files=[(bench / "mmlu.jsonl", "mmlu.jsonl")],
        multimodal_aware=True,
    )

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "contaminated"
    assert benchmark["exact"] == 1
    assert report["hasLeakage"] is True
    assert ("benchmark_contamination", "error") in _codes(report)


def test_benchmark_with_distinct_media_same_qa_is_clean(tmp_path: Path) -> None:
    dataset = tmp_path / "data"
    _write_bytes(dataset / "train.gif", GIF_RED)
    _write_jsonl(dataset / "train.jsonl", [_vqa("train.gif")])
    bench = tmp_path / "bench"
    _write_bytes(bench / "bench.gif", GIF_BLUE)
    _write_jsonl(bench / "mmlu.jsonl", [_vqa("bench.gif")])

    report = leakage.detect_split_leakage(
        _bound(dataset),
        benchmark_files=[(bench / "mmlu.jsonl", "mmlu.jsonl")],
        multimodal_aware=True,
    )

    benchmark = report["benchmark"]
    assert benchmark is not None
    assert benchmark["status"] == "clean"
    assert benchmark["total"] == 0
    assert report["hasLeakage"] is False
    assert ("benchmark_contamination", "error") not in _codes(report)


# --------------------------------------------------------------------------- unsafe references


def test_missing_symlink_and_traversal_media_refs_are_handled_safely(tmp_path: Path) -> None:
    dataset = tmp_path / "data"
    _write_bytes(dataset / "real.gif", GIF_RED)
    _write_bytes(tmp_path / "escape.gif", GIF_BLUE)
    link = dataset / "link.gif"
    try:
        link.symlink_to(dataset / "real.gif")
    except OSError:
        pass  # treated as a missing reference on platforms without symlink support
    _write_bytes(dataset / "test.gif", GIF_BLUE)
    _write_jsonl(
        dataset / "train.jsonl",
        [_vqa(["missing.gif", "link.gif", "../escape.gif"])],
    )
    _write_jsonl(dataset / "test.jsonl", [_vqa("test.gif")])

    files: list[tuple[Path, str]] = [
        (dataset / "train.jsonl", "train.jsonl"),
        (dataset / "test.jsonl", "test.jsonl"),
    ]

    report = leakage.detect_split_leakage(files, multimodal_aware=True)

    assert report["splits"]["train"]["records"] == 1
    assert report["splits"]["test"]["records"] == 1
    assert report["skippedFiles"] == []
    # The escaping ../escape.gif must not be hashed, so train has no media identity and cannot
    # collide with the distinct-media test record.
    assert report["pairCounts"]["train_test"]["total"] == 0
    assert report["hasLeakage"] is False
    assert report["textTemplateOverlap"]["total"] == 0


def test_multimodal_findings_never_raise_error_for_template_overlap() -> None:
    report: dict[str, Any] = {
        "pairCounts": {
            "train_test": {"exact": 0, "normalized": 0, "total": 0},
            "train_val": {"exact": 0, "normalized": 0, "total": 0},
            "val_test": {"exact": 0, "normalized": 0, "total": 0},
        },
        "examples": [],
        "textTemplateOverlap": {
            "pairCounts": {"train_val": 0, "train_test": 2, "val_test": 0},
            "total": 2,
            "examples": [
                {
                    "pair": "train_test",
                    "sourcePath": "train.jsonl",
                    "sourceLine": 1,
                    "targetPath": "test.jsonl",
                    "targetLine": 1,
                    "preview": QA,
                }
            ],
        },
    }

    findings = leakage.leakage_to_findings(report)

    assert leakage.TEXT_TEMPLATE_OVERLAP_CODE == "text_template_overlap"
    assert [(finding.code, finding.severity) for finding in findings] == [
        ("text_template_overlap", "warning")
    ]
    assert "2 record pair(s)" in findings[0].message
    assert "train.jsonl:1 -> test.jsonl:1" in findings[0].message


# --------------------------------------------------------------------------- long-text SimHash & E2E


def test_long_identical_text_with_distinct_images_has_no_near_false_positive(
    tmp_path: Path,
) -> None:
    long_prompt = (
        "Please examine the attached botanical photograph carefully and classify the cultivar, "
        "petal morphology, leaf venation, and bloom stage in a single structured response. "
    ) * 6
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_BLUE)
    _write_jsonl(
        tmp_path / "train.jsonl",
        [{"image": "train.gif", "prompt": long_prompt, "response": LABEL}],
    )
    _write_jsonl(
        tmp_path / "test.jsonl",
        [{"image": "test.gif", "prompt": long_prompt, "response": LABEL}],
    )

    report = leakage.detect_split_leakage(
        _bound(tmp_path), multimodal_aware=True, near_duplicate=True, near_threshold=3
    )

    assert report["pairCounts"]["train_test"]["total"] == 0
    assert report["hasLeakage"] is False
    assert report["textTemplateOverlap"]["total"] == 1


def test_long_near_duplicate_text_with_identical_image_still_blocks(tmp_path: Path) -> None:
    base_prompt = (
        "Please examine the attached botanical photograph carefully and classify the cultivar, "
        "petal morphology, leaf venation, and bloom stage in a single structured response "
        "with high confidence for agricultural cataloging."
    ) * 3
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_RED)
    _write_jsonl(
        tmp_path / "train.jsonl",
        [{"image": "train.gif", "prompt": base_prompt, "response": LABEL}],
    )
    _write_jsonl(
        tmp_path / "test.jsonl",
        [{"image": "test.gif", "prompt": base_prompt + " Confirmed.", "response": LABEL}],
    )

    report = leakage.detect_split_leakage(
        _bound(tmp_path), multimodal_aware=True, near_duplicate=True, near_threshold=3
    )

    assert report["pairCounts"]["train_test"]["near"] == 1
    assert report["hasLeakage"] is True
    assert ("split_leakage", "error") in _codes(report)


@pytest.mark.parametrize("same_media", [False, True])
def test_multimodal_same_label_different_images_audit_sdk(
    tmp_path: Path, same_media: bool
) -> None:
    """Acceptance test: audit(check_media=True, check_leakage=True) respects image content."""
    for split, color in [
        ("train", "ff0000"),
        ("test", "ff0000" if same_media else "0000ff"),
    ]:
        name = f"{split}.gif"
        (tmp_path / name).write_bytes(
            bytes.fromhex(
                "47494638396101000100800000"
                + color
                + "ffffff2c00000000010001000002024401003b"
            )
        )
        rec = {
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "image_url", "image_url": {"url": name}},
                        {"type": "text", "text": QA},
                    ],
                },
                {"role": "assistant", "content": LABEL},
            ]
        }
        (tmp_path / f"{split}.jsonl").write_text(
            json.dumps(rec, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    sdk = GuardClient("Example/data")
    assert sdk.audit(tmp_path, check_media=True)["ready"] is True
    report = sdk.audit(tmp_path, check_media=True, check_leakage=True)
    assert report["ready"] is (not same_media)
    assert report["leakage"]["multimodalAware"] is True
    if same_media:
        assert report["leakage"]["pairCounts"]["train_test"]["exact"] == 1
    else:
        assert report["leakage"]["pairCounts"]["train_test"]["total"] == 0
        assert report["leakage"]["textTemplateOverlap"]["total"] == 1


def test_cli_check_audit_pipeline_media_aware_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_bytes(tmp_path / "train.gif", GIF_RED)
    _write_bytes(tmp_path / "test.gif", GIF_BLUE)
    _write_jsonl(tmp_path / "train.jsonl", [_vqa("train.gif")])
    _write_jsonl(tmp_path / "test.jsonl", [_vqa("test.gif")])

    cli.main(["check", str(tmp_path), "--check-media", "--check-leakage", "--json"])
    check_payload = json.loads(capsys.readouterr().out)
    assert check_payload["status"] == "ok"
    assert check_payload["data"]["errors"] == []
    assert any("text template overlap" in w["message"] for w in check_payload["data"]["warnings"])

    cli.main(["audit", str(tmp_path), "--check-media", "--check-leakage", "--json"])
    audit_payload = json.loads(capsys.readouterr().out)
    assert audit_payload["status"] == "ok"
    assert audit_payload["data"]["ready"] is True
    assert audit_payload["data"]["leakage"]["pairCounts"]["train_test"]["total"] == 0

    cli.main(
        [
            "pipeline",
            str(tmp_path),
            "--steps",
            "check,audit",
            "--check-media",
            "--check-leakage",
            "--json",
        ]
    )
    pipe_payload = json.loads(capsys.readouterr().out)
    assert pipe_payload["status"] == "ok"
    assert [step["step"] for step in pipe_payload["data"]["steps"]] == ["check", "audit"]
    assert all(step["status"] == "ok" for step in pipe_payload["data"]["steps"])

    sdk_report = GuardClient("Example/data").detect_leakage(tmp_path, multimodal_aware=True)
    assert sdk_report["hasLeakage"] is False
    assert sdk_report["textTemplateOverlap"]["total"] == 1


@pytest.mark.parametrize("same_bytes", [True, False])
def test_benchmark_resolves_same_relative_media_path_in_its_own_root(
    tmp_path: Path, same_bytes: bool
) -> None:
    dataset = tmp_path / "data"
    bench = tmp_path / "bench"
    ref = "images/x.gif"
    _write_bytes(dataset / ref, GIF_RED)
    _write_bytes(bench / ref, GIF_RED if same_bytes else GIF_BLUE)
    _write_jsonl(dataset / "train.jsonl", [_vqa(ref)])
    _write_jsonl(bench / "eval.jsonl", [_vqa(ref)])

    report = GuardClient("Example/data").audit(dataset, check_media=True, benchmark=bench)
    expected = "contaminated" if same_bytes else "clean"
    assert report["leakage"]["benchmark"]["status"] == expected
    assert report["ready"] is not same_bytes


@pytest.mark.parametrize("bench_ref", ["images/x.gif", "../images/x.gif"])
@pytest.mark.parametrize("same_bytes", [True, False])
def test_nested_benchmark_annotation_resolves_root_and_parent_media(
    tmp_path: Path, bench_ref: str, same_bytes: bool
) -> None:
    dataset = tmp_path / "data"
    bench = tmp_path / "bench"
    _write_bytes(dataset / "images/x.gif", GIF_RED)
    _write_bytes(bench / "images/x.gif", GIF_RED if same_bytes else GIF_BLUE)
    _write_jsonl(dataset / "train.jsonl", [_vqa("images/x.gif")])
    _write_jsonl(bench / "annotations/eval.jsonl", [_vqa(bench_ref)])

    report = GuardClient("Example/data").audit(dataset, check_media=True, benchmark=bench)
    expected = "contaminated" if same_bytes else "clean"
    assert report["leakage"]["benchmark"]["status"] == expected
    assert report["ready"] is not same_bytes
