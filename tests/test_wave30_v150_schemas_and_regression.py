"""Wave 30 (v1.5.0): DPO / OpenAI tool-calling schemas and audit regression gate."""

from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import ci_comment, regression, snapshot, validators
from aistudio_dataset_guard.exceptions import UsageError

# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #


def _bound(root: Path) -> list[tuple[Path, str]]:
    return snapshot.iter_files(root)


def _write(path: Path, content: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def _jsonl(records: list[Any]) -> bytes:
    return ("\n".join(json.dumps(record) for record in records) + "\n").encode("utf-8")


def _codes(findings: list[Any]) -> list[str]:
    return [finding.code for finding in findings]


def _valid_tools_record() -> dict[str, Any]:
    return {
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "lookup",
                    "parameters": {"type": "object", "properties": {}},
                },
            }
        ],
        "messages": [
            {"role": "user", "content": "find it"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "lookup", "arguments": '{"q": 1}'},
                    }
                ],
            },
            {"role": "tool", "content": '{"result": 42}', "tool_call_id": "call_1"},
        ],
    }


# --------------------------------------------------------------------------- #
# Schema preset registration
# --------------------------------------------------------------------------- #


def test_supported_schemas_include_new_presets() -> None:
    assert validators.SUPPORTED_SCHEMAS == frozenset(
        {"openai-chat", "openai-tools", "sharegpt", "alpaca", "dpo", "auto"}
    )
    assert validators.validate_schema_name("DPO") == "dpo"
    assert validators.validate_schema_name(" OpenAI-Tools ") == "openai-tools"


# --------------------------------------------------------------------------- #
# DPO schema
# --------------------------------------------------------------------------- #


def test_dpo_valid_string_pairs_have_no_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl(
            [
                {"prompt": "Q", "chosen": "good", "rejected": "bad"},
                {"prompt": "Q2", "chosen": "a", "rejected": "b"},
            ]
        ),
    )
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="dpo") == []


def test_dpo_valid_message_lists_have_no_findings(tmp_path: Path) -> None:
    record = {
        "prompt": [{"role": "user", "content": "question"}],
        "chosen": [{"role": "assistant", "content": "good answer"}],
        "rejected": [{"role": "assistant", "content": "bad answer"}],
    }
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="dpo") == []


def test_dpo_missing_keys_is_schema_violation(tmp_path: Path) -> None:
    _write(tmp_path / "train.jsonl", _jsonl([{"prompt": "Q", "chosen": "a"}]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="dpo")
    assert _codes(findings) == ["schema_violation"]
    assert findings[0].severity == "error"


def test_dpo_invalid_payload_types_are_reported(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl([{"prompt": "", "chosen": [], "rejected": 123}]),
    )
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="dpo")
    assert _codes(findings) == ["schema_violation"] * 3


def test_dpo_identical_string_pair_emits_warning(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl([{"prompt": "Q", "chosen": " same ", "rejected": "same"}]),
    )
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="dpo")
    assert _codes(findings) == ["dpo_identical_pair"]
    assert findings[0].severity == "warning"


def test_dpo_identical_message_list_emits_warning(tmp_path: Path) -> None:
    message = [{"role": "assistant", "content": "answer"}]
    _write(
        tmp_path / "train.jsonl",
        _jsonl([{"prompt": "Q", "chosen": message, "rejected": list(message)}]),
    )
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="dpo")
    assert _codes(findings) == ["dpo_identical_pair"]


# --------------------------------------------------------------------------- #
# OpenAI tool-calling schema
# --------------------------------------------------------------------------- #


def test_openai_tools_valid_record_has_no_findings(tmp_path: Path) -> None:
    _write(tmp_path / "train.jsonl", _jsonl([_valid_tools_record()]))
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="openai-tools") == []


def test_openai_tools_accepts_dict_arguments(tmp_path: Path) -> None:
    record = _valid_tools_record()
    record["messages"][1]["tool_calls"][0]["function"]["arguments"] = {"q": 1}
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="openai-tools") == []


def test_openai_tools_undeclared_function_name_rejected(tmp_path: Path) -> None:
    record = _valid_tools_record()
    record["messages"][1]["tool_calls"][0]["function"]["name"] = "delete_all"
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-tools")
    assert _codes(findings) == ["schema_violation"]
    assert "undeclared" in findings[0].message


def test_openai_tools_invalid_arguments_rejected(tmp_path: Path) -> None:
    record = _valid_tools_record()
    record["messages"][1]["tool_calls"][0]["function"]["arguments"] = "{not json"
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-tools")
    assert _codes(findings) == ["schema_violation"]
    assert "arguments" in findings[0].message


def test_openai_tools_unknown_tool_call_id_rejected(tmp_path: Path) -> None:
    record = _valid_tools_record()
    record["messages"][2]["tool_call_id"] = "call_999"
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-tools")
    assert _codes(findings) == ["schema_violation"]
    assert "unknown" in findings[0].message


def test_openai_tools_missing_tool_call_id_rejected(tmp_path: Path) -> None:
    record = _valid_tools_record()
    del record["messages"][2]["tool_call_id"]
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-tools")
    assert _codes(findings) == ["schema_violation"]
    assert "tool_call_id" in findings[0].message


@pytest.mark.parametrize(
    "tools",
    [
        "not-a-list",
        [],
        [{"type": "retrieval", "function": {"name": "x"}}],
        [{"type": "function", "function": {}}],
        [{"type": "function", "function": {"name": "x", "parameters": []}}],
    ],
)
def test_openai_tools_invalid_tools_field_rejected(tmp_path: Path, tools: Any) -> None:
    record = {"tools": tools, "messages": [{"role": "user", "content": "hi"}]}
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-tools")
    assert _codes(findings) == ["schema_violation"]


# --------------------------------------------------------------------------- #
# Auto schema detection
# --------------------------------------------------------------------------- #


def test_auto_detects_dpo_and_openai_tools(tmp_path: Path) -> None:
    records = [
        {"chosen": "a", "rejected": "a"},  # dpo (missing prompt)
        {"messages": [{"role": "user", "content": "hi"}], "tools": [{"type": "bad"}]},
        {"messages": []},  # openai-chat
        {"conversations": [{"from": "bogus", "value": "x"}]},  # sharegpt
        {"text": "ignored record"},
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="auto")
    assert _codes(findings) == ["schema_violation"] * 4


def test_detect_schema_from_record_precedence() -> None:
    detect = validators._detect_schema_from_record
    assert detect({"chosen": "a", "rejected": "b"}) == "dpo"
    assert detect({"messages": [{"role": "tool", "content": "x"}], "tools": []}) == "openai-tools"
    assert detect(
        {
            "messages": [
                {"role": "assistant", "content": None, "tool_calls": [{"id": "1"}]}
            ]
        }
    ) == "openai-tools"
    assert detect({"messages": [{"role": "user", "content": "hi"}]}) == "openai-chat"
    assert detect({"conversations": []}) == "sharegpt"
    assert detect({"instruction": "x", "output": "y"}) == "alpaca"
    assert detect({"text": "nothing"}) is None
    assert detect("scalar") is None


# --------------------------------------------------------------------------- #
# Transparent .jsonl.gz streaming
# --------------------------------------------------------------------------- #


def test_jsonl_gz_schema_streaming(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl.gz",
        gzip.compress(_jsonl([{"messages": []}])),
    )
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-chat")
    assert _codes(findings) == ["schema_violation"]
    assert findings[0].path == "train.jsonl.gz"


def test_jsonl_gz_valid_records_have_no_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl.gz",
        gzip.compress(_jsonl([{"messages": [{"role": "user", "content": "hi"}]}])),
    )
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="openai-chat") == []


def test_jsonl_gz_multimodal_streaming(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl.gz",
        gzip.compress(_jsonl([{"image": "missing.png"}])),
    )
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert _codes(findings) == ["missing_media_reference"]


# --------------------------------------------------------------------------- #
# regression.load_audit_report
# --------------------------------------------------------------------------- #


def _report(
    *,
    score: int = 80,
    findings: list[dict[str, Any]] | None = None,
    counts: dict[str, int] | None = None,
    profile: dict[str, int] | None = None,
) -> dict[str, Any]:
    return {
        "score": score,
        "grade": "B",
        "ready": True,
        "counts": counts
        or {
            "healthErrors": 0,
            "healthWarnings": 0,
            "secretErrors": 0,
            "piiWarnings": 0,
            "totalFindings": len(findings or []),
        },
        "profile": profile
        or {
            "fileCount": 1,
            "jsonlRecords": 1,
            "parquetRows": 0,
            "estimatedTokens": 10,
        },
        "findings": findings or [],
    }


def test_load_audit_report_raw_and_envelope(tmp_path: Path) -> None:
    raw = tmp_path / "raw.json"
    raw.write_text(json.dumps(_report(score=80)), encoding="utf-8")
    assert regression.load_audit_report(raw)["score"] == 80

    envelope = tmp_path / "envelope.json"
    envelope.write_text(json.dumps({"data": _report(score=90)}), encoding="utf-8")
    assert regression.load_audit_report(envelope)["score"] == 90


def test_load_audit_report_rejects_missing_fields_and_bad_json(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    missing.write_text(json.dumps({"score": 80}), encoding="utf-8")
    with pytest.raises(UsageError):
        regression.load_audit_report(missing)

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(UsageError):
        regression.load_audit_report(bad)

    scalar = tmp_path / "scalar.json"
    scalar.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(UsageError):
        regression.load_audit_report(scalar)


def test_load_audit_report_rejects_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(regression, "MAX_AUDIT_REPORT_BYTES", 8)
    path = tmp_path / "big.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    with pytest.raises(UsageError):
        regression.load_audit_report(path)


def test_load_audit_report_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(UsageError):
        regression.load_audit_report(tmp_path)


def test_load_audit_report_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text(json.dumps(_report()), encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not supported on this platform")
    with pytest.raises(UsageError):
        regression.load_audit_report(link)


# --------------------------------------------------------------------------- #
# regression.finding_fingerprint / compare_audit_reports
# --------------------------------------------------------------------------- #


def test_finding_fingerprint_strips_line_prefix() -> None:
    first = regression.finding_fingerprint(
        {"path": "a.jsonl", "severity": "error", "code": "x", "message": "line 3: boom"}
    )
    second = regression.finding_fingerprint(
        {"path": "a.jsonl", "severity": "error", "code": "x", "message": "line 99: boom"}
    )
    assert first == second == ("a.jsonl", "error", "x", "boom")


def test_compare_audit_reports_deltas_and_failing_gate() -> None:
    baseline = _report(
        score=90,
        findings=[
            {"path": "a.jsonl", "severity": "error", "code": "invalid_jsonl", "message": "line 1: bad"},
            {"path": "b.jsonl", "severity": "warning", "code": "pii_email", "message": "email"},
        ],
        counts={
            "healthErrors": 0,
            "healthWarnings": 0,
            "secretErrors": 0,
            "piiWarnings": 0,
            "totalFindings": 2,
        },
        profile={"fileCount": 2, "jsonlRecords": 10, "parquetRows": 0, "estimatedTokens": 100},
    )
    current = _report(
        score=70,
        findings=[
            {"path": "a.jsonl", "severity": "error", "code": "invalid_jsonl", "message": "line 5: bad"},
            {"path": "c.jsonl", "severity": "error", "code": "schema_violation", "message": "new error"},
            {"path": "d.jsonl", "severity": "error", "code": "secret_aws", "message": "leaked"},
        ],
        counts={
            "healthErrors": 2,
            "healthWarnings": 0,
            "secretErrors": 1,
            "piiWarnings": 0,
            "totalFindings": 3,
        },
        profile={"fileCount": 3, "jsonlRecords": 15, "parquetRows": 0, "estimatedTokens": 150},
    )

    result = regression.compare_audit_reports(baseline, current)

    assert result["passed"] is False
    assert result["baselineScore"] == 90
    assert result["currentScore"] == 70
    assert result["deltas"]["scoreDelta"] == -20
    assert result["deltas"]["healthErrorsDelta"] == 2
    assert result["deltas"]["secretErrorsDelta"] == 1
    assert result["deltas"]["totalFindingsDelta"] == 1
    assert result["deltas"]["fileCountDelta"] == 1
    assert result["deltas"]["jsonlRecordsDelta"] == 5
    assert result["deltas"]["estimatedTokensDelta"] == 50
    assert result["newFindingCount"] == 2
    assert result["resolvedFindingCount"] == 1
    assert result["newErrorCount"] == 2
    assert result["newSecretCount"] == 1
    assert len(result["reasons"]) == 3


def test_compare_audit_reports_flags_disable_gate() -> None:
    baseline = _report(score=90, findings=[])
    current = _report(
        score=70,
        findings=[{"path": "d.jsonl", "severity": "error", "code": "secret_aws", "message": "x"}],
    )
    result = regression.compare_audit_reports(
        baseline,
        current,
        max_score_drop=100,
        fail_on_new_errors=False,
        fail_on_new_secrets=False,
    )
    assert result["passed"] is True
    assert result["reasons"] == []
    assert result["newErrorCount"] == 1
    assert result["newSecretCount"] == 1


def test_compare_audit_reports_score_improvement_passes() -> None:
    result = regression.compare_audit_reports(_report(score=80), _report(score=92))
    assert result["passed"] is True
    assert result["deltas"]["scoreDelta"] == 12


def test_compare_audit_reports_unwraps_envelopes() -> None:
    baseline = _report(score=80)
    current = _report(score=80)
    assert regression.compare_audit_reports(
        {"data": baseline}, {"data": current}
    ) == regression.compare_audit_reports(baseline, current)


def test_compare_audit_reports_multiset_duplicates() -> None:
    duplicate = {"path": "a.jsonl", "severity": "warning", "code": "dup", "message": "same"}
    baseline = _report(findings=[dict(duplicate), dict(duplicate)])
    current = _report(findings=[dict(duplicate), dict(duplicate), dict(duplicate)])

    result = regression.compare_audit_reports(baseline, current)
    assert result["newFindingCount"] == 1
    assert result["resolvedFindingCount"] == 0
    assert len(result["newFindings"]) == 1

    resolved = regression.compare_audit_reports(current, baseline)
    assert resolved["newFindingCount"] == 0
    assert resolved["resolvedFindingCount"] == 1


# --------------------------------------------------------------------------- #
# ci_comment regression gate rendering
# --------------------------------------------------------------------------- #


def _sample_audit() -> dict[str, Any]:
    return {
        "score": 90,
        "grade": "A",
        "ready": True,
        "counts": {
            "healthErrors": 0,
            "healthWarnings": 0,
            "secretErrors": 0,
            "piiWarnings": 0,
            "totalFindings": 0,
        },
        "profile": {
            "fileCount": 5,
            "totalBytes": 2048,
            "totalHuman": "2.0 KB",
            "jsonlRecords": 15,
            "estimatedTokens": 220,
        },
        "findings": [],
    }


def _regression_result() -> dict[str, Any]:
    return {
        "passed": True,
        "reasons": [],
        "baselineScore": 82,
        "currentScore": 90,
        "deltas": {
            "scoreDelta": 8,
            "jsonlRecordsDelta": 5,
            "estimatedTokensDelta": 120,
        },
        "newFindingCount": 0,
        "resolvedFindingCount": 1,
        "newErrorCount": 0,
        "newSecretCount": 0,
        "newFindings": [],
        "resolvedFindings": [],
    }


def test_render_pr_comment_includes_passing_gate() -> None:
    markdown = ci_comment.render_pr_comment(_sample_audit(), regression=_regression_result())
    assert "### Quality Regression Gate" in markdown
    assert "**Status:** PASS" in markdown
    assert "82 -> 90 (+8)" in markdown
    assert "**Records delta:** +5" in markdown
    assert "**Tokens delta:** +120" in markdown
    assert "**Resolved findings:** 1" in markdown
    assert "REGRESSION DETECTED" not in markdown


def test_render_pr_comment_marks_regression_and_escapes_reasons() -> None:
    result = _regression_result()
    result["passed"] = False
    result["reasons"] = ["Score dropped by 8 point(s) <b>x</b>"]
    markdown = ci_comment.render_pr_comment(_sample_audit(), regression=result)
    assert "REGRESSION DETECTED" in markdown
    assert "&lt;b&gt;x&lt;/b&gt;" in markdown
    assert "<b>x</b>" not in markdown


def test_render_pr_comment_without_regression_has_no_gate() -> None:
    markdown = ci_comment.render_pr_comment(_sample_audit())
    assert "Quality Regression Gate" not in markdown


def test_main_writes_regression_outputs(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(_report(score=82)), encoding="utf-8")
    current = tmp_path / "current.json"
    current.write_text(json.dumps(_report(score=74)), encoding="utf-8")

    output = tmp_path / "github_output.txt"
    markdown_out = tmp_path / "comment.md"

    rc = ci_comment.main(
        [
            "--audit-json",
            str(current),
            "--baseline-audit-json",
            str(baseline),
            "--max-score-drop",
            "5",
            "--output-markdown",
            str(markdown_out),
            "--github-output",
            str(output),
        ]
    )
    assert rc == 0

    outputs = output.read_text(encoding="utf-8")
    assert "regression_passed=false\n" in outputs
    assert "score_delta=-8\n" in outputs

    markdown = markdown_out.read_text(encoding="utf-8")
    assert "### Quality Regression Gate" in markdown
    assert "REGRESSION DETECTED" in markdown


def test_main_regression_gate_passes_within_threshold(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(_report(score=82)), encoding="utf-8")
    current = tmp_path / "current.json"
    current.write_text(json.dumps(_report(score=80)), encoding="utf-8")

    output = tmp_path / "github_output.txt"
    rc = ci_comment.main(
        [
            "--audit-json",
            str(current),
            "--baseline-audit-json",
            str(baseline),
            "--max-score-drop",
            "5",
            "--github-output",
            str(output),
        ]
    )
    assert rc == 0
    outputs = output.read_text(encoding="utf-8")
    assert "regression_passed=true\n" in outputs
    assert "score_delta=-2\n" in outputs
