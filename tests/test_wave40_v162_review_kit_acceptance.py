"""Wave 40 (v1.6.2): end-to-end acceptance tests adapted from the v1.6.1 external review kit."""

from __future__ import annotations

import contextlib
import csv
import io
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from aistudio_dataset_guard import (
    GuardClient,
    ci_comment,
    cli,
    client,
    config,
    leakage,
    quality,
    sanitizer,
    transform,
)
from aistudio_dataset_guard.exceptions import VerificationError


def _invoke(*args: object) -> tuple[int, dict[str, Any], str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            cli.main([str(s) for s in args] + ["--json"])
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    parsed = json.loads(stdout.getvalue()) if stdout.getvalue().strip() else {}
    return code, parsed, stderr.getvalue()


def _sample(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    data = folder / "train.jsonl"
    data.write_bytes(b'{"text":"red rose"}\n')
    return data


@pytest.mark.parametrize("api", ["cli", "sdk"])
@pytest.mark.parametrize("workers", [1, 4])
def test_verify_same_size_changed_blob(tmp_path: Path, api: str, workers: int) -> None:
    _sample(tmp_path)
    (tmp_path / "other.jsonl").write_bytes(b'{"text":"red rose"}\n')
    other = b'{"text":"red iris"}\n'

    def remote(repo: str, path: str, token: str, **kw: Any) -> dict[str, Any] | None:
        if path == ".gitattributes":
            return None
        return {
            "size": len(other),
            "is_lfs": False,
            "content": "",
            "sha": client.git_blob_sha(other),
        }

    with (
        patch.object(config, "token_from_env", return_value="offline"),
        patch.object(client, "get_contents", side_effect=remote),
    ):
        if api == "cli":
            code, _report, _ = _invoke(
                "verify", tmp_path, "--repo-id", "Example/data", "--workers", workers
            )
            assert code == 20
        else:
            with pytest.raises(VerificationError):
                GuardClient("Example/data", token="offline", workers=workers).verify(tmp_path)


@pytest.mark.parametrize("case", ["min_score", "regression"])
def test_gate_and_summary_agree(tmp_path: Path, case: str) -> None:
    f = _sample(tmp_path / "dataset")
    base = tmp_path / "baseline.json"
    report = tmp_path / "audit.html"
    baseline = _invoke("audit", f.parent)[1]
    base.write_text(json.dumps(baseline), encoding="utf-8")
    f.write_bytes(b'{"text":"red rose"}\r\n')
    options: list[object] = ["--min-score", 100] if case == "min_score" else ["--baseline-report", base]
    code, r, _ = _invoke("audit", f.parent, "--html", report, *options)
    flags = (
        r["data"]["ready"],
        ci_comment.extract_audit_outputs(r)["ready"],
        "— READY" in ci_comment.render_pr_comment(r),
        "READY FOR UPLOAD" in report.read_text(encoding="utf-8"),
    )
    assert code == 10
    assert flags == (False, "false", False, False)


@pytest.mark.parametrize("case", ["empty", "unreadable_rows", "empty_dir"])
def test_requested_benchmark_should_have_records(tmp_path: Path, case: str) -> None:
    data = _sample(tmp_path / "ds")
    bench = tmp_path / "bench.jsonl"
    if case == "empty_dir":
        bench.mkdir()
    else:
        bench.write_bytes(b"non-json\n" if case == "unreadable_rows" else b"")
    code, r, _ = _invoke("audit", data.parent, "--benchmark", bench)
    assert code == 10
    assert r["data"]["ready"] is False
    assert r["data"]["leakage"]["benchmark"]["status"] == "incomplete"


def test_valid_benchmark_positive_control(tmp_path: Path) -> None:
    data = _sample(tmp_path / "ds")
    bench = tmp_path / "bench.jsonl"
    bench.write_bytes(data.read_bytes())
    code, r, _ = _invoke("audit", data.parent, "--benchmark", bench)
    assert code == 10 and r["data"]["leakage"]["benchmark"]["total"] == 1


def test_sdk_card_lock_respects_exclusions(tmp_path: Path) -> None:
    _sample(tmp_path)
    (tmp_path / "a_ignore.jsonl").write_bytes(b'{"text":"excluded sample"}\n')
    sdk = GuardClient("Example/data", exclude=["a_ignore.jsonl"])
    sdk.run_pipeline(tmp_path, steps=["card", "lock"], apply=True)
    card = (tmp_path / "README.md").read_text(encoding="utf-8")
    drifts = sdk.verify_lock(tmp_path, tmp_path / "dataset.lock.json")
    assert not drifts
    assert "a_ignore.jsonl" not in card
    assert "excluded sample" not in card


def test_cli_card_respects_exclusions(tmp_path: Path) -> None:
    _sample(tmp_path)
    (tmp_path / "a_ignore.jsonl").write_bytes(b'{"text":"excluded sample"}\n')
    code, _, _ = _invoke(
        "pipeline", tmp_path, "--steps", "card,lock", "--exclude", "a_ignore.jsonl", "--apply"
    )
    assert code == 0
    card = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "a_ignore.jsonl" not in card
    assert "excluded sample" not in card


def test_leakage_eval_ratio_counts_occurrences(tmp_path: Path) -> None:
    f = _sample(tmp_path)
    (tmp_path / "test.jsonl").write_bytes(f.read_bytes() * 10)
    result = GuardClient("Example/data").detect_leakage(tmp_path)
    assert result["leakageRatio"] == 1.0
    assert result["uniqueEvalLeakageRatio"] == 1.0
    assert result["affectedEvalRecords"] == 10


def test_pipeline_reuses_heavy_analyses(tmp_path: Path) -> None:
    _sample(tmp_path)
    with (
        patch.object(leakage, "detect_split_leakage", wraps=leakage.detect_split_leakage) as detect,
        patch.object(quality, "analyze_dataset_quality", wraps=quality.analyze_dataset_quality) as profile,
    ):
        GuardClient("Example/data").run_pipeline(
            tmp_path, steps=["check", "audit"], near_leakage=True, check_quality=True
        )
        assert (detect.call_count, profile.call_count) == (1, 1)


def test_csv_and_card_control(tmp_path: Path) -> None:
    f = tmp_path / "flowers.csv"
    f.write_bytes(b'id,description\n1,"red\nrose"\n2,iris\n')
    result = sanitizer.split_dataset_file(f, max_lines=1)

    def rows(p: str | Path) -> list[list[str]]:
        with Path(p).open(encoding="utf-8", newline="") as handle:
            return list(csv.reader(handle))

    assert result["totalRecords"] == 2
    assert [rows(shard["path"])[1] for shard in result["shards"]] == rows(f)[1:]
    out = tmp_path / "selected.csv"
    transform.sample_dataset_file(f, out, n=2)
    assert rows(out) == rows(f)
    card = GuardClient("Example/data").generate_card(tmp_path)
    assert "| pass |" not in card and card.count("| pending |") == 5


def test_pipeline_accepts_documented_baseline(tmp_path: Path) -> None:
    _sample(tmp_path / "ds")
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps(_invoke("audit", tmp_path / "ds")[1]), encoding="utf-8")
    code, _, _ = _invoke(
        "pipeline",
        tmp_path / "ds",
        "--steps",
        "audit",
        "--baseline-report",
        base,
        "--max-score-drop",
        0,
    )
    assert code == 0
