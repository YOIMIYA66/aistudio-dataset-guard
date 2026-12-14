from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import quality, security
from aistudio_dataset_guard.exceptions import GuardError, UsageError

EMOJI_FAMILY = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
BIDI_CHARS = tuple(chr(code) for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x061C, 0x200E, 0x200F))
INVISIBLE_CHARS = (*BIDI_CHARS, "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")


def _codes(findings: list[Any], code: str) -> list[Any]:
    return [finding for finding in findings if getattr(finding, "code", None) == code]


def test_scan_detects_bidi_overrides_with_safe_hex_preview(tmp_path: Path) -> None:
    src = tmp_path / "trojan.jsonl"
    src.write_text(
        '{"text": "Access denied\u202e is actually granted"}\n'
        '{"text": "hidden\u2066isolated\u2069"}\n'
        '{"text": "mark\u200f"}\n'
        '{"text": "run\u202a\u202b\u202c of controls"}\n',
        encoding="utf-8",
    )

    result = security.scan_dataset_files([(src, "trojan.jsonl")])
    hits = _codes(result["findings"], "poison_bidi_override")

    assert result["countsByRule"]["poison_bidi_override"] == 5
    assert len(hits) == 5
    assert all(finding.severity == "error" for finding in hits)
    messages = [finding.message for finding in hits]
    by_line: dict[str, str] = {}
    for message in messages:
        by_line.setdefault(message.split(":")[0], "")
        by_line[message.split(":")[0]] += message
    assert "U+202E" in by_line["line 1"]
    assert "U+2066" in by_line["line 2"] and "U+2069" in by_line["line 2"]
    assert "U+200F" in by_line["line 3"]
    assert "3 invisible chars (U+202A, U+202B, U+202C)" in by_line["line 4"]
    assert not any(char in message for message in messages for char in INVISIBLE_CHARS)
    assert result["applied"] is False


def test_zero_width_rule_flags_injections_but_not_emoji_zwj_or_leading_bom(tmp_path: Path) -> None:
    leading_bom = tmp_path / "bom.jsonl"
    leading_bom.write_bytes(b'\xef\xbb\xbf{"text": "legit"}\n')
    clean = security.scan_dataset_files([(leading_bom, "bom.jsonl")])
    assert "poison_zero_width" not in clean["countsByRule"]
    assert clean["totalFindings"] == 0

    injected = tmp_path / "injected.jsonl"
    injected.write_text(
        '{"text": "em\u200bbedded zwsp"}\n'
        '{"text": "bom\ufeffinside"}\n'
        '{"text": "join\u2060er"}\n'
        '{"text": "double\u200d\u200dzwj"}\n'
        '{"text": "zwj\u200dbetween letters"}\n',
        encoding="utf-8",
    )
    result = security.scan_dataset_files([(injected, "injected.jsonl")])
    hits = _codes(result["findings"], "poison_zero_width")
    assert result["countsByRule"]["poison_zero_width"] == 5
    assert all(finding.severity == "warning" for finding in hits)
    messages = [finding.message for finding in hits]
    assert any("U+200B" in message for message in messages)
    assert any("U+FEFF" in message for message in messages)
    assert any("2 invisible chars (U+200D)" in message for message in messages)
    for message in messages:
        assert not any(char in message for char in INVISIBLE_CHARS)

    emoji = tmp_path / "emoji.jsonl"
    emoji.write_text(json.dumps({"text": f"family {EMOJI_FAMILY} ok"}, ensure_ascii=False) + "\n", encoding="utf-8")
    assert "poison_zero_width" not in security.scan_dataset_files([(emoji, "emoji.jsonl")])["countsByRule"]


def test_redact_apply_strips_invisible_chars_and_preserves_line_endings(tmp_path: Path) -> None:
    src = tmp_path / "mixed.jsonl"
    secret = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2"
    poisoned = (
        '{"text": "safe\u202eoverride\u200bzwsp ' + secret + '"}\r\n'
        '{"text": "' + EMOJI_FAMILY + ' \u2060joiner"}\r\n'
    )
    src.write_bytes(poisoned.encode("utf-8"))

    result = security.scan_dataset_files([(src, "mixed.jsonl")], redact=True, apply=True)

    assert result["applied"] is True
    assert result["redactedFiles"][0]["redactions"] == 4
    cleaned = src.read_bytes().decode("utf-8")
    assert cleaned == (
        '{"text": "safeoverridezwsp [REDACTED_API_KEY]"}\r\n'
        '{"text": "' + EMOJI_FAMILY + ' joiner"}\r\n'
    )
    assert src.read_bytes().count(b"\r\n") == 2
    assert security.scan_dataset_files([(src, "mixed.jsonl")])["totalFindings"] == 0


def test_redact_text_keeps_leading_bom_and_emoji_sequences() -> None:
    text = "\ufeffa\u200bb\u202ec " + EMOJI_FAMILY + " d\u200de"
    assert security.redact_text(text) == "\ufeffabc " + EMOJI_FAMILY + " de"
    assert security.redact_text("") == ""


def _write_jsonl(path: Path, records: list[Any]) -> Path:
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records), encoding="utf-8"
    )
    return path


def _chat(prompt: str, assistant: str) -> dict[str, object]:
    return {"messages": [{"role": "user", "content": prompt}, {"role": "assistant", "content": assistant}]}


def test_quality_extreme_length_outlier_is_capped_per_file(tmp_path: Path) -> None:
    records = [{"text": "short " * 10}]
    records += [{"text": "x" * 500} for _ in range(4)]
    src = _write_jsonl(tmp_path / "train.jsonl", records)

    report = quality.analyze_dataset_quality([(src, "train.jsonl")], max_record_chars=200, max_findings_per_file=2)

    assert report["filesAnalyzed"] == 1
    assert report["recordsAnalyzed"] == 5
    assert report["extremeLengthCount"] == 4
    assert report["maxRecordCharsObserved"] == 500
    hits = _codes(report["findings"], "quality_extreme_length")
    assert len(hits) == 3
    assert "record 2" in hits[0].message
    assert "4 extreme-length records in total; only the first 2 listed" in hits[2].message
    assert report["hasWarnings"] is True


def test_quality_empty_response_across_chat_sharegpt_alpaca_dpo(tmp_path: Path) -> None:
    records = [
        _chat("q1", ""),
        {"conversations": [{"from": "human", "value": "q2"}, {"from": "gpt", "value": "   "}]},
        {"instruction": "q3", "input": "", "output": "x"},
        {"prompt": "q4", "chosen": "", "rejected": "fine answer"},
        _chat("q5", "This is a healthy answer."),
        {"instruction": "q6", "input": "", "output": "Also healthy."},
    ]
    src = _write_jsonl(tmp_path / "mixed.jsonl", records)

    report = quality.analyze_dataset_quality([(src, "mixed.jsonl")])

    hits = _codes(report["findings"], "quality_empty_response")
    assert report["emptyResponseCount"] == 4
    assert report["responsesAnalyzed"] == 7
    assert [finding.message.split(":")[0] for finding in hits] == [
        "record 1",
        "record 2",
        "record 3",
        "record 4",
    ]
    assert all(finding.severity == "warning" for finding in hits)


def test_quality_refusal_drift_english_and_chinese_thresholds(tmp_path: Path) -> None:
    refusals = [
        "As an AI language model, I cannot help with that.",
        "I'm sorry, but I cannot assist.",
        "很抱歉，我不能提供这些内容。",
    ]
    healthy = [f"Answer number {index} with real content." for index in range(7)]
    drift = [_chat(f"q{index}", text) for index, text in enumerate(refusals + healthy)]
    src = _write_jsonl(tmp_path / "refusal.jsonl", drift)

    report = quality.analyze_dataset_quality([(src, "refusal.jsonl")])
    assert report["refusalCount"] == 3
    assert report["refusalRatio"] == 0.3
    hits = _codes(report["findings"], "quality_refusal_drift")
    assert len(hits) == 1
    assert "3 of 10 responses (30.0%)" in hits[0].message
    assert "max_refusal_ratio=0.15" in hits[0].message

    relaxed = quality.analyze_dataset_quality([(src, "refusal.jsonl")], max_refusal_ratio=0.5)
    assert _codes(relaxed["findings"], "quality_refusal_drift") == []

    two_only = [_chat(f"q{index}", text) for index, text in enumerate(refusals[:2] + healthy)]
    src2 = _write_jsonl(tmp_path / "two.jsonl", two_only)
    below_floor = quality.analyze_dataset_quality([(src2, "two.jsonl")])
    assert below_floor["refusalCount"] == 2
    assert _codes(below_floor["findings"], "quality_refusal_drift") == []


def test_quality_dpo_length_bias_verbosity_and_ratio(tmp_path: Path) -> None:
    def pairs(chosen_len: int, rejected_len: int, count: int) -> list[dict[str, object]]:
        return [
            {
                "prompt": f"question {index}",
                "chosen": "c" * chosen_len,
                "rejected": "r" * rejected_len,
            }
            for index in range(count)
        ]

    skewed = _write_jsonl(tmp_path / "skewed.jsonl", pairs(1000, 100, 6))
    report = quality.analyze_dataset_quality([(skewed, "skewed.jsonl")])
    hits = _codes(report["findings"], "quality_dpo_length_bias")
    assert report["dpoPairs"] == 6
    assert report["dpoAvgChosenChars"] == 1000.0
    assert report["dpoAvgRejectedChars"] == 100.0
    assert report["dpoLengthRatio"] == 10.0
    assert len(hits) == 1
    assert "avg chosen 1000 chars vs avg rejected 100 chars" in hits[0].message

    reverse = _write_jsonl(tmp_path / "reverse.jsonl", pairs(50, 400, 6))
    reverse_report = quality.analyze_dataset_quality([(reverse, "reverse.jsonl")])
    assert len(_codes(reverse_report["findings"], "quality_dpo_length_bias")) == 1

    moderate = _write_jsonl(tmp_path / "moderate.jsonl", pairs(180, 100, 6))
    moderate_report = quality.analyze_dataset_quality([(moderate, "moderate.jsonl")])
    assert _codes(moderate_report["findings"], "quality_dpo_length_bias") == []

    verbose = _write_jsonl(tmp_path / "verbose.jsonl", pairs(250, 100, 10))
    verbose_report = quality.analyze_dataset_quality([(verbose, "verbose.jsonl")])
    verbose_hits = _codes(verbose_report["findings"], "quality_dpo_length_bias")
    assert len(verbose_hits) == 1
    assert "100% of pairs have chosen more than 2x longer than rejected" in verbose_hits[0].message

    few = _write_jsonl(tmp_path / "few.jsonl", pairs(1000, 10, 3))
    few_report = quality.analyze_dataset_quality([(few, "few.jsonl")])
    assert _codes(few_report["findings"], "quality_dpo_length_bias") == []


def test_quality_prompt_collapse_detection(tmp_path: Path) -> None:
    collapsed = _write_jsonl(
        tmp_path / "collapsed.jsonl", [_chat("  Summarize   this! ", f"answer {index}") for index in range(20)]
    )
    report = quality.analyze_dataset_quality([(collapsed, "collapsed.jsonl")])
    hits = _codes(report["findings"], "quality_prompt_collapse")
    assert len(hits) == 1
    assert "most frequent prompt accounts for 100.0% of 20 prompts" in hits[0].message

    low = _write_jsonl(
        tmp_path / "low.jsonl",
        [_chat(f"prompt {index % 3}", "answer") for index in range(20)],
    )
    low_report = quality.analyze_dataset_quality([(low, "low.jsonl")])
    assert len(_codes(low_report["findings"], "quality_prompt_collapse")) == 1

    diverse = _write_jsonl(
        tmp_path / "diverse.jsonl", [_chat(f"unique prompt {index}", "answer") for index in range(20)]
    )
    diverse_report = quality.analyze_dataset_quality([(diverse, "diverse.jsonl")])
    assert _codes(diverse_report["findings"], "quality_prompt_collapse") == []

    too_few = _write_jsonl(
        tmp_path / "few.jsonl", [_chat("same prompt", "answer") for _ in range(9)]
    )
    few_report = quality.analyze_dataset_quality([(too_few, "few.jsonl")])
    assert _codes(few_report["findings"], "quality_prompt_collapse") == []


def test_quality_gzip_streaming_and_corrupt_gzip_handling(tmp_path: Path) -> None:
    records = [{"text": "healthy"}, {"text": "y" * 400}, _chat("q", "")]
    plain = _write_jsonl(tmp_path / "train.jsonl", records)
    compressed = tmp_path / "train.jsonl.gz"
    compressed.write_bytes(gzip.compress(plain.read_bytes()))

    plain_report = quality.analyze_dataset_quality([(plain, "train.jsonl")], max_record_chars=200)
    gzip_report = quality.analyze_dataset_quality([(compressed, "train.jsonl.gz")], max_record_chars=200)
    assert gzip_report["recordsAnalyzed"] == plain_report["recordsAnalyzed"] == 3
    assert gzip_report["extremeLengthCount"] == plain_report["extremeLengthCount"] == 1
    assert gzip_report["emptyResponseCount"] == 1
    assert [f.message for f in gzip_report["findings"]] == [f.message for f in plain_report["findings"]]
    assert {f.path for f in gzip_report["findings"]} == {"train.jsonl.gz"}

    corrupt = tmp_path / "corrupt.jsonl.gz"
    corrupt.write_bytes(b"\x1f\x8b\x08\x00" + b"this is not a valid deflate stream" * 10)
    corrupt_report = quality.analyze_dataset_quality([(corrupt, "corrupt.jsonl.gz")])
    hits = _codes(corrupt_report["findings"], "quality_corrupt_gzip")
    assert len(hits) == 1
    assert hits[0].severity == "error"
    assert "corrupt or truncated gzip stream" in hits[0].message
    assert corrupt_report["recordsAnalyzed"] == 0

    truncated = tmp_path / "truncated.jsonl.gz"
    truncated.write_bytes(gzip.compress(plain.read_bytes())[:-12])
    truncated_report = quality.analyze_dataset_quality([(truncated, "truncated.jsonl.gz")])
    assert len(_codes(truncated_report["findings"], "quality_corrupt_gzip")) == 1


def test_quality_parameter_validation(tmp_path: Path) -> None:
    src = _write_jsonl(tmp_path / "ok.jsonl", [_chat("q", "a")])
    for kwargs in (
        {"max_record_chars": 0},
        {"min_response_chars": -1},
        {"max_refusal_ratio": 0.0},
        {"max_refusal_ratio": 1.5},
        {"max_dpo_length_ratio": 1.0},
        {"max_dpo_length_ratio": 0.5},
    ):
        with pytest.raises(UsageError):
            quality.analyze_dataset_quality([(src, "ok.jsonl")], **kwargs)  # type: ignore[arg-type]

    valid = quality.analyze_dataset_quality(
        [(src, "ok.jsonl")], max_refusal_ratio=1.0, min_response_chars=0, max_dpo_length_ratio=1.0001
    )
    assert valid["hasWarnings"] is False


def test_quality_rejects_symlinked_sources(tmp_path: Path) -> None:
    target = _write_jsonl(tmp_path / "target.jsonl", [_chat("q", "a")])
    link = tmp_path / "link.jsonl"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("file symlinks are unavailable on this platform")

    with pytest.raises(GuardError):
        quality.analyze_dataset_quality([(link, "link.jsonl")])


def test_quality_healthy_datasets_across_formats_produce_no_findings(tmp_path: Path) -> None:
    jsonl = _write_jsonl(tmp_path / "train.jsonl", [_chat(f"q{index}", "A real answer.") for index in range(3)])
    array = tmp_path / "val.json"
    array.write_text(json.dumps([{"instruction": "q", "output": "answer"}, {"text": "plain"}]), encoding="utf-8")
    csv_file = tmp_path / "test.csv"
    csv_file.write_text("instruction,input,output\nq1,,answer one\nq2,ctx,answer two\n", encoding="utf-8")
    tsv_file = tmp_path / "test.tsv"
    tsv_file.write_text("prompt\tresponse\nq1\tanswer one\nq2\tanswer two\n", encoding="utf-8")

    report = quality.analyze_dataset_quality(
        [
            (jsonl, "train.jsonl"),
            (array, "val.json"),
            (csv_file, "test.csv"),
            (tsv_file, "test.tsv"),
            (tmp_path / "notes.txt", "notes.txt"),
        ]
    )

    assert report["filesAnalyzed"] == 4
    assert report["recordsAnalyzed"] == 9
    assert report["responsesAnalyzed"] == 8
    assert report["extremeLengthCount"] == 0
    assert report["emptyResponseCount"] == 0
    assert report["refusalCount"] == 0
    assert report["dpoPairs"] == 0
    assert report["dpoLengthRatio"] == 0.0
    assert report["hasWarnings"] is False
    assert quality.quality_to_findings(report) == []
    assert quality.quality_to_findings({}) == []


def test_quality_reports_unreadable_json_file(tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("[{not json", encoding="utf-8")

    report = quality.analyze_dataset_quality([(broken, "broken.json")])

    hits = _codes(report["findings"], "quality_unreadable_file")
    assert len(hits) == 1
    assert hits[0].severity == "warning"
    assert report["filesAnalyzed"] == 1
