"""Wave 25 (v1.4.0): multimodal reference integrity and SFT schema validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import (
    inspector,
    pipeline,
    sarif,
    snapshot,
    validators,
)
from aistudio_dataset_guard.exceptions import PreflightError, UsageError

# --------------------------------------------------------------------------- #
# Media fixtures (only headers matter for magic-byte verification)
# --------------------------------------------------------------------------- #

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 16
GIF_BYTES = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;"
BMP_BYTES = b"BM" + b"\x00" * 26
WEBP_BYTES = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x00" * 12
WAV_BYTES = b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 12
MP3_BYTES = b"ID3\x04\x00\x00\x00\x00\x00\x00" + b"\x00" * 8
MP4_BYTES = b"\x00\x00\x00\x20ftypisom" + b"\x00" * 8

LFS_POINTER = (
    "version https://git-lfs.github.com/spec/v1\n"
    "oid sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef\n"
    "size 12345\n"
)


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


# --------------------------------------------------------------------------- #
# Schema presets
# --------------------------------------------------------------------------- #


def test_validate_schema_name_normalization_and_none() -> None:
    assert validators.validate_schema_name(None) is None
    assert validators.validate_schema_name("  OpenAI-Chat ") == "openai-chat"
    assert validators.validate_schema_name("AUTO") == "auto"


def test_unknown_schema_preset_raises_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError):
        validators.validate_schema_name("bogus")
    _write(tmp_path / "train.jsonl", _jsonl([{"messages": []}]))
    files = _bound(tmp_path)
    with pytest.raises(UsageError):
        validators.validate_dataset_schema(files, schema="bogus")
    with pytest.raises(UsageError):
        inspector.inspect_local_files(files, deep=True, schema="nope")
    with pytest.raises(UsageError):
        pipeline.compute_readiness_audit(files, schema="nope")


def test_openai_chat_valid_records_have_no_findings(tmp_path: Path) -> None:
    records = [
        {
            "messages": [
                {"role": "system", "content": "you are helpful"},
                {"role": "user", "content": "hi"},
                {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "hello"}],
                },
            ]
        },
        {
            "messages": [
                {"role": "user", "content": "call the tool"},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "lookup", "arguments": "{}"},
                        }
                    ],
                },
            ]
        },
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="openai-chat") == []


def test_openai_chat_invalid_role_and_missing_messages(tmp_path: Path) -> None:
    records = [
        {"messages": [{"role": "robot", "content": "beep"}]},
        {"text": "not a chat record"},
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-chat")
    assert set(_codes(findings)) == {"schema_violation"}
    assert all(finding.severity == "error" for finding in findings)
    assert len(findings) >= 2


def test_openai_chat_empty_content_and_forbidden_tool_calls(tmp_path: Path) -> None:
    records = [
        {"messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": ""}]},
        {"messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": None}]},
        {"messages": [{"role": "tool", "content": "ok"}]},
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-chat")
    codes = _codes(findings)
    # Two empty-assistant-content errors, plus "tool" turn alone lacks a user/assistant message.
    assert codes.count("schema_violation") == 3


def test_openai_chat_json_single_object_and_list(tmp_path: Path) -> None:
    _write(tmp_path / "single.json", json.dumps({"messages": []}))
    _write(tmp_path / "many.json", json.dumps([{"messages": []}, {"messages": []}]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-chat")
    assert _codes(findings) == ["schema_violation"] * 3


def test_sharegpt_valid_and_empty_turn_warning(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl(
            [
                {
                    "conversations": [
                        {"from": "human", "value": "hi"},
                        {"from": "gpt", "value": "hello"},
                    ]
                }
            ]
        ),
    )
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="sharegpt") == []

    _write(
        tmp_path / "warn.jsonl",
        _jsonl(
            [
                {
                    "conversations": [
                        {"from": "human", "value": "   "},
                        {"from": "gpt", "value": "hello"},
                    ]
                }
            ]
        ),
    )
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="sharegpt")
    warning = [f for f in findings if f.path == "warn.jsonl"]
    assert [f.code for f in warning] == ["schema_empty_turn"]
    assert warning[0].severity == "warning"


def test_sharegpt_missing_conversations_and_invalid_turn(tmp_path: Path) -> None:
    records = [
        {"messages": [{"role": "user", "content": "hi"}]},
        {"conversations": [{"from": "bogus", "value": "x"}]},
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="sharegpt")
    assert _codes(findings) == ["schema_violation", "schema_violation"]


def test_alpaca_valid_aliases_and_empty_output(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl(
            [
                {"instruction": "do x", "output": "result"},
                {"prompt": "do y", "response": "result"},
            ]
        ),
    )
    files = _bound(tmp_path)
    assert validators.validate_dataset_schema(files, schema="alpaca") == []

    _write(tmp_path / "empty.jsonl", _jsonl([{"instruction": "do x", "output": ""}]))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="alpaca")
    empty = [f for f in findings if f.path == "empty.jsonl"]
    assert [f.code for f in empty] == ["schema_empty_turn"]
    assert empty[0].severity == "warning"


def test_alpaca_missing_instruction_or_output(tmp_path: Path) -> None:
    records = [{"output": "result"}, {"instruction": "do x"}]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="alpaca")
    assert _codes(findings) == ["schema_violation", "schema_violation"]


def test_auto_preset_only_validates_recognized_records(tmp_path: Path) -> None:
    records = [
        {"text": "plain record is ignored by auto"},
        {"messages": [{"role": "user", "content": ""}]},
        {"conversations": [{"from": "bogus", "value": "x"}]},
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="auto")
    assert _codes(findings) == ["schema_violation", "schema_violation"]


def test_schema_findings_truncation_cap(tmp_path: Path) -> None:
    records = [{"messages": []} for _ in range(validators.MAX_SCHEMA_FINDINGS_PER_FILE + 5)]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-chat")
    assert len(findings) == validators.MAX_SCHEMA_FINDINGS_PER_FILE + 1
    assert all(f.code == "schema_violation" for f in findings[:-1])
    truncated = findings[-1]
    assert truncated.code == "schema_findings_truncated"
    assert truncated.severity == "warning"


# --------------------------------------------------------------------------- #
# Multimodal reference integrity
# --------------------------------------------------------------------------- #


def test_multimodal_valid_references_have_no_findings(tmp_path: Path) -> None:
    _write(tmp_path / "images" / "cat.png", PNG_BYTES)
    _write(tmp_path / "images" / "dog.jpg", JPEG_BYTES)
    _write(tmp_path / "images" / "pic.webp", WEBP_BYTES)
    _write(tmp_path / "images" / "cat.gif", GIF_BYTES)
    _write(tmp_path / "images" / "cat.bmp", BMP_BYTES)
    _write(tmp_path / "audio" / "sound.wav", WAV_BYTES)
    _write(tmp_path / "audio" / "song.mp3", MP3_BYTES)
    _write(tmp_path / "video" / "clip.mp4", MP4_BYTES)
    record = {
        "image": "images/cat.png",
        "images": ["images/dog.jpg", "images/pic.webp", "images/cat.gif", "images/cat.bmp"],
        "audio": "audio/sound.wav",
        "audio_path": "audio/song.mp3",
        "video": "video/clip.mp4",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": "images/cat.png"}},
                    {"type": "image_url", "image_url": {"url": "https://remote.example/x.png"}},
                    {"type": "image_url", "image_url": "data:image/png;base64,AAAA"},
                    {"type": "image_url", "image_url": {"url": "s3://bucket/x.png"}},
                    {"type": "image", "image": "images/dog.jpg"},
                    {"type": "video", "path": "video/clip.mp4"},
                ],
            }
        ],
    }
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    assert validators.validate_multimodal_references(files) == []


def test_multimodal_json_list_references(tmp_path: Path) -> None:
    _write(tmp_path / "images" / "cat.png", PNG_BYTES)
    _write(
        tmp_path / "data.json",
        json.dumps([{"image": "images/cat.png"}, {"images": ["images/cat.png"]}]),
    )
    files = _bound(tmp_path)
    assert validators.validate_multimodal_references(files) == []


def test_multimodal_subdirectory_relative_resolution(tmp_path: Path) -> None:
    _write(tmp_path / "images" / "cat.png", PNG_BYTES)
    _write(tmp_path / "metadata" / "cat.png", PNG_BYTES)
    _write(
        tmp_path / "metadata" / "train.jsonl",
        _jsonl(
            [
                {"image": "../images/cat.png"},
                {"image": "cat.png"},
            ]
        ),
    )
    files = _bound(tmp_path)
    assert validators.validate_multimodal_references(files) == []


def test_multimodal_missing_reference(tmp_path: Path) -> None:
    _write(tmp_path / "train.jsonl", _jsonl([{"image": "images/missing.png"}]))
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert _codes(findings) == ["missing_media_reference"]
    assert findings[0].severity == "error"
    assert findings[0].path == "train.jsonl"
    assert "line 1" in findings[0].message


def test_multimodal_path_traversal_and_absolute_rejected(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl(
            [
                {"image": "../secret.png"},
                {"image": "/etc/passwd"},
                {"image": "C:\\Windows\\secret.png"},
            ]
        ),
    )
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert _codes(findings) == ["invalid_media_path", "invalid_media_path", "invalid_media_path"]
    assert all(f.severity == "error" for f in findings)


def test_multimodal_subdirectory_traversal_above_root_rejected(tmp_path: Path) -> None:
    _write(
        tmp_path / "deep" / "train.jsonl",
        _jsonl([{"image": "../../secret.png"}]),
    )
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert _codes(findings) == ["invalid_media_path"]
    assert findings[0].path == "deep/train.jsonl"


def test_multimodal_lfs_pointer_asset(tmp_path: Path) -> None:
    _write(tmp_path / "images" / "lfs.png", LFS_POINTER)
    _write(tmp_path / "train.jsonl", _jsonl([{"image": "images/lfs.png"}]))
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert _codes(findings) == ["media_lfs_pointer"]
    assert findings[0].path == "images/lfs.png"


def test_multimodal_corrupt_header_asset(tmp_path: Path) -> None:
    _write(tmp_path / "images" / "bad.png", b"this is definitely not a png")
    _write(tmp_path / "train.jsonl", _jsonl([{"image": "images/bad.png"}]))
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert _codes(findings) == ["corrupt_media_header"]
    assert findings[0].path == "images/bad.png"


def test_multimodal_empty_asset(tmp_path: Path) -> None:
    _write(tmp_path / "images" / "empty.png", b"")
    _write(tmp_path / "train.jsonl", _jsonl([{"image": "images/empty.png"}]))
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert _codes(findings) == ["empty_media_file"]
    assert findings[0].path == "images/empty.png"


def test_multimodal_corrupt_asset_deduplicated_and_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / "images" / "bad.jpg", b"plain text, not a jpeg")
    _write(tmp_path / "train.jsonl", _jsonl([{"image": "images/bad.jpg"}] * 50))
    files = _bound(tmp_path)

    original = snapshot.read_bound_prefix
    asset_reads: list[str] = []

    def _counting_read(path: Path, max_bytes: int = 512) -> bytes:
        if Path(path).name == "bad.jpg":
            asset_reads.append(str(path))
        return original(path, max_bytes)

    monkeypatch.setattr(snapshot, "read_bound_prefix", _counting_read)
    findings = validators.validate_multimodal_references(files)

    assert _codes(findings) == ["corrupt_media_header"]
    assert len(asset_reads) == 1


def test_multimodal_findings_truncation_cap(tmp_path: Path) -> None:
    records = [
        {"image": f"images/missing-{index}.png"}
        for index in range(validators.MAX_MEDIA_FINDINGS_PER_FILE + 5)
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_multimodal_references(files)
    assert len(findings) == validators.MAX_MEDIA_FINDINGS_PER_FILE + 1
    assert all(f.code == "missing_media_reference" for f in findings[:-1])
    assert findings[-1].code == "media_findings_truncated"
    assert findings[-1].severity == "warning"


def test_non_string_roles_do_not_crash_schema_validation(tmp_path: Path) -> None:
    records = [
        {"messages": [{"role": ["user"], "content": "hi"}]},
        {"messages": [{"role": {"name": "user"}, "content": "hi"}]},
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="openai-chat")
    # Each record: invalid role error plus the "needs a user/assistant" error.
    assert [f.code for f in findings] == ["schema_violation"] * 4


def test_non_string_roles_do_not_crash_inspect_or_pipeline(tmp_path: Path) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl([{"messages": [{"role": ["user"], "content": "hi"}]}]),
    )
    files = _bound(tmp_path)
    findings = inspector.inspect_local_files(files, deep=True, schema="openai-chat")
    assert any(f.code == "schema_violation" for f in findings)
    audit = pipeline.compute_readiness_audit(files, schema="openai-chat")
    assert audit["ready"] is False


def test_non_string_sharegpt_from_does_not_crash(tmp_path: Path) -> None:
    records = [
        {"conversations": [{"from": [], "value": "x"}]},
        {"conversations": [{"from": {"a": 1}, "value": "x"}]},
    ]
    _write(tmp_path / "train.jsonl", _jsonl(records))
    files = _bound(tmp_path)
    findings = validators.validate_dataset_schema(files, schema="sharegpt")
    assert [f.code for f in findings] == ["schema_violation", "schema_violation"]


def test_non_string_content_part_type_does_not_crash(tmp_path: Path) -> None:
    _write(tmp_path / "images" / "cat.png", PNG_BYTES)
    record = {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": ["image_url"], "image_url": "images/cat.png"},
                    {"type": {"kind": "image"}, "url": "images/cat.png"},
                    {"type": "image_url", "image_url": {"url": "images/cat.png"}},
                ],
            }
        ]
    }
    _write(tmp_path / "train.jsonl", _jsonl([record]))
    files = _bound(tmp_path)
    assert validators.validate_multimodal_references(files) == []
    combined = inspector.inspect_local_files(files, deep=True, check_media=True)
    assert [f for f in combined if "media" in f.code or "media" in f.message] == []


def test_asset_finding_survives_truncation_dedup_interaction(tmp_path: Path) -> None:
    _write(tmp_path / "assets" / "bad.jpg", b"plain text, not a jpeg")
    saturated = [{"image": f"images/missing-{index}.png"} for index in range(50)]
    saturated.append({"image": "assets/bad.jpg"})
    _write(tmp_path / "a.jsonl", _jsonl(saturated))
    _write(tmp_path / "b.jsonl", _jsonl([{"image": "assets/bad.jpg"}]))
    files = _bound(tmp_path)

    findings = validators.validate_multimodal_references(files)
    corrupt = [f for f in findings if f.code == "corrupt_media_header"]
    assert len(corrupt) == 1
    assert corrupt[0].path == "assets/bad.jpg"
    assert any(f.code == "media_findings_truncated" for f in findings)


def test_backslash_repo_path_uses_normalized_parent_resolution(tmp_path: Path) -> None:
    _write(tmp_path / "sub" / "cat.png", PNG_BYTES)
    _write(tmp_path / "sub" / "train.jsonl", _jsonl([{"image": "cat.png"}]))
    files = snapshot.iter_files(tmp_path)
    adjusted = [
        (local, "sub\\train.jsonl") if repo == "sub/train.jsonl" else (local, repo)
        for local, repo in files
    ]
    assert validators.validate_multimodal_references(adjusted) == []


# --------------------------------------------------------------------------- #
# End-to-end integration
# --------------------------------------------------------------------------- #


def _broken_multimodal_dataset(tmp_path: Path) -> list[tuple[Path, str]]:
    _write(
        tmp_path / "train.jsonl",
        _jsonl(
            [
                {
                    "messages": [
                        {"role": "user", "content": "hi"},
                        {"role": "assistant", "content": ""},
                    ],
                    "image": "images/missing.png",
                }
            ]
        ),
    )
    return _bound(tmp_path)


def test_inspect_local_files_with_schema_and_media(tmp_path: Path) -> None:
    files = _broken_multimodal_dataset(tmp_path)
    findings = inspector.inspect_local_files(
        files, deep=True, schema="openai-chat", check_media=True
    )
    codes = set(_codes(findings))
    assert "schema_violation" in codes
    assert "missing_media_reference" in codes


def test_compute_readiness_audit_deducts_for_schema_and_media(tmp_path: Path) -> None:
    files = _broken_multimodal_dataset(tmp_path)
    audit = pipeline.compute_readiness_audit(files, schema="openai-chat", check_media=True)
    codes = set(_codes(audit["_finding_objects"]))
    assert "schema_violation" in codes
    assert "missing_media_reference" in codes
    assert audit["score"] < 100
    assert audit["ready"] is False


def test_run_local_pipeline_emits_html_and_sarif(tmp_path: Path) -> None:
    files = _broken_multimodal_dataset(tmp_path)
    html_output = tmp_path / "report.html"
    sarif_output = tmp_path / "report.sarif"

    with pytest.raises(PreflightError):
        pipeline.run_local_pipeline(
            tmp_path,
            files,
            steps=["audit"],
            schema="openai-chat",
            check_media=True,
            html_output=html_output,
            sarif_output=sarif_output,
        )

    html_text = html_output.read_text(encoding="utf-8")
    assert "schema_violation" in html_text
    assert "missing_media_reference" in html_text

    sarif_doc = json.loads(sarif_output.read_text(encoding="utf-8"))
    rule_ids = {result["ruleId"] for result in sarif_doc["runs"][0]["results"]}
    assert {"schema_violation", "missing_media_reference"} <= rule_ids


def test_run_local_pipeline_check_then_audit_no_double_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(
        tmp_path / "train.jsonl",
        _jsonl(
            [
                {
                    "conversations": [
                        {"from": "human", "value": "   "},
                        {"from": "gpt", "value": "hello"},
                    ]
                }
            ]
        ),
    )
    files = _bound(tmp_path)
    captured: dict[str, Any] = {}
    original = pipeline.compute_readiness_audit

    def _capture(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = original(*args, **kwargs)
        captured["audit"] = result
        return result

    monkeypatch.setattr(pipeline, "compute_readiness_audit", _capture)
    result = pipeline.run_local_pipeline(
        tmp_path,
        files,
        steps=["check", "audit"],
        schema="sharegpt",
    )
    assert result["steps"][-1]["status"] == "ok"

    warnings = [f for f in captured["audit"]["_finding_objects"] if f.code == "schema_empty_turn"]
    assert len(warnings) == 1


def test_sarif_includes_schema_and_media_rules(tmp_path: Path) -> None:
    files = _broken_multimodal_dataset(tmp_path)
    findings = inspector.inspect_local_files(
        files, deep=True, schema="openai-chat", check_media=True
    )
    document = sarif.build_sarif_report(findings)
    rule_ids = {result["ruleId"] for result in document["runs"][0]["results"]}
    assert "schema_violation" in rule_ids
    assert "missing_media_reference" in rule_ids
