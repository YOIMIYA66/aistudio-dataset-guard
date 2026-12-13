"""Wave 27 (v1.4.0): end-to-end CLI and SDK integration for Parquet, SFT schema, and multimodal checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aistudio_dataset_guard import cli, parquet_io, sdk
from aistudio_dataset_guard.exceptions import PreflightError, UsageError

_PNG_HEADER = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16


def _write_multimodal_dataset(root: Path, *, corrupt_image: bool = False) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    img_dir = root / "images"
    img_dir.mkdir(exist_ok=True)
    (img_dir / "cat.png").write_bytes(b"not-a-png" if corrupt_image else _PNG_HEADER)
    record = {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Describe this image."},
                    {"type": "image_url", "image_url": {"url": "images/cat.png"}},
                ],
            },
            {"role": "assistant", "content": "It is a cat."},
        ]
    }
    (root / "train.jsonl").write_bytes((json.dumps(record) + "\n").encode("utf-8"))
    return root


def test_cli_check_audit_pipeline_schema_and_media_pass_and_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good_ds = _write_multimodal_dataset(tmp_path / "good")
    cli.main(["check", str(good_ds), "--deep", "--schema", "openai-chat", "--check-media", "--json"])
    check_report = json.loads(capsys.readouterr().out)
    assert check_report["status"] == "ok"
    assert check_report["data"]["errors"] == []

    cli.main(["audit", str(good_ds), "--schema", "openai-chat", "--check-media", "--json"])
    audit_report = json.loads(capsys.readouterr().out)
    assert audit_report["status"] == "ok"
    assert audit_report["data"]["score"] == 100
    assert audit_report["data"]["ready"] is True

    cli.main(
        [
            "pipeline",
            str(good_ds),
            "--steps",
            "check,audit",
            "--schema",
            "openai-chat",
            "--check-media",
            "--json",
        ]
    )
    pipe_report = json.loads(capsys.readouterr().out)
    assert pipe_report["status"] == "ok"

    bad_ds = _write_multimodal_dataset(tmp_path / "bad", corrupt_image=True)
    with pytest.raises(SystemExit) as exc:
        cli.main(["audit", str(bad_ds), "--schema", "openai-chat", "--check-media", "--json"])
    assert exc.value.code == PreflightError.exit_code
    bad_report = json.loads(capsys.readouterr().out)
    codes = {f["code"] for f in bad_report["data"]["findings"]}
    assert "corrupt_media_header" in codes


def test_sdk_check_audit_pipeline_schema_and_media(tmp_path: Path) -> None:
    ds = _write_multimodal_dataset(tmp_path / "sdk_ds")
    guard = sdk.GuardClient(repo_id="Owner/multimodal", token="wave27-token")

    findings = guard.check(ds, deep=True, remote=False, schema="openai-chat", check_media=True)
    assert findings == []

    audit = guard.audit(ds, schema="openai-chat", check_media=True)
    assert audit["ready"] is True
    assert audit["score"] == 100

    res = guard.run_pipeline(
        ds, steps=["check", "audit"], schema="openai-chat", check_media=True
    )
    assert len(res["steps"]) == 2

    (ds / "images" / "cat.png").unlink()
    missing = guard.check(ds, deep=True, remote=False, schema="openai-chat", check_media=True)
    assert any(f.code == "missing_media_reference" for f in missing)


def test_cli_convert_parquet_and_audit_parquet_dataset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("pyarrow")
    src = tmp_path / "raw.jsonl"
    src.write_text(
        '{"prompt":"hello","response":"world"}\n{"prompt":"foo","response":"bar"}\n',
        encoding="utf-8",
    )
    pq_dir = tmp_path / "pq_ds"
    pq_dir.mkdir()
    pq_file = pq_dir / "train.parquet"

    cli.main(["convert", str(src), "--output", str(pq_file), "--to", "parquet", "--json"])
    conv = json.loads(capsys.readouterr().out)
    assert conv["status"] == "ok"
    assert conv["data"]["targetFormat"] == "parquet"
    assert conv["data"]["records"] == 2
    assert pq_file.is_file()

    cli.main(["audit", str(pq_dir), "--json"])
    audit = json.loads(capsys.readouterr().out)
    assert audit["status"] == "ok"
    assert audit["data"]["ready"] is True
    assert audit["data"]["profile"]["parquetRows"] == 2


def test_cli_parquet_missing_dependency_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(parquet_io, "has_pyarrow", lambda: False)
    src = tmp_path / "raw.jsonl"
    src.write_text('{"a":1}\n', encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        cli.main(["convert", str(src), "--output", str(tmp_path / "out.parquet"), "--to", "parquet"])
    assert exc.value.code == UsageError.exit_code
    assert "aistudio-dataset-guard[parquet]" in capsys.readouterr().err

    pq_dir = tmp_path / "pq_only"
    pq_dir.mkdir()
    (pq_dir / "data.parquet").write_bytes(b"PAR1fake")
    cli.main(["check", str(pq_dir), "--deep", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ok"
    assert any("aistudio-dataset-guard[parquet]" in w["message"] for w in report["data"]["warnings"])
