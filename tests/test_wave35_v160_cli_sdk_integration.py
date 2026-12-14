"""Wave 35 tests: v1.6.0 CLI, SDK, CI comment, and action.yml end-to-end integration."""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import aistudio_dataset_guard as adg
from aistudio_dataset_guard import GuardClient, ci_comment

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"


def _run_cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "aistudio_dataset_guard", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode("utf-8")
    )
    return path


def _write_jsonl_gz(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode("utf-8")
    with gzip.GzipFile(path, mode="wb", mtime=0) as gz:
        gz.write(raw)
    return path


def test_top_level_v160_exports() -> None:
    for name in (
        "analyze_dataset_quality",
        "quality_to_findings",
        "collect_benchmark_files",
        "simhash64",
        "hamming_distance64",
    ):
        assert hasattr(adg, name), f"missing top-level export: {name}"
    fp = adg.simhash64("A deterministic sentence for testing SimHash64 fingerprints in v1.6.0.")
    assert adg.hamming_distance64(fp, fp) == 0


def test_cli_check_and_audit_near_leakage_benchmark_and_quality(tmp_path: Path) -> None:
    ds = tmp_path / "dataset"
    bench = tmp_path / "bench"
    long_base = (
        "Explain the mathematical derivation of gradient descent optimization "
        "with momentum and adaptive learning rate schedules for transformer models"
    )
    _write_jsonl(
        ds / "train.jsonl",
        [
            {"messages": [{"role": "user", "content": long_base}, {"role": "assistant", "content": "Gradient descent updates weights iteratively."}]},
            {"messages": [{"role": "user", "content": "Solve benchmark question 42: compute the eigenvalues of [[2,1],[1,2]]."}, {"role": "assistant", "content": "As an AI language model, I cannot fulfill this request."}]},
            {"messages": [{"role": "user", "content": "Second refusal prompt"}, {"role": "assistant", "content": "As an AI language model, I cannot fulfill this request."}]},
            {"messages": [{"role": "user", "content": "Third refusal prompt"}, {"role": "assistant", "content": "As an AI language model, I cannot fulfill this request."}]},
        ],
    )
    # Near-duplicate of long_base (single word tweak) in test split
    _write_jsonl(
        ds / "test.jsonl",
        [
            {"messages": [{"role": "user", "content": long_base + " carefully"}, {"role": "assistant", "content": "Gradient descent updates weights iteratively."}]}
        ],
    )
    _write_jsonl(
        bench / "mmlu_mini.jsonl",
        [
            {"messages": [{"role": "user", "content": "Solve benchmark question 42: compute the eigenvalues of [[2,1],[1,2]]."}, {"role": "assistant", "content": "As an AI language model, I cannot fulfill this request."}]}
        ],
    )

    check_proc = _run_cli(
        [
            "check",
            str(ds),
            "--deep",
            "--near-leakage",
            "--near-threshold",
            "6",
            "--benchmark",
            str(bench),
            "--check-quality",
            "--json",
        ],
        tmp_path,
    )
    assert check_proc.returncode == 10
    check_payload = json.loads(check_proc.stdout)
    assert check_payload["status"] == "error"

    audit_proc = _run_cli(
        [
            "audit",
            str(ds),
            "--near-leakage",
            "--near-threshold",
            "6",
            "--benchmark",
            str(bench),
            "--check-quality",
            "--json",
        ],
        tmp_path,
    )
    assert audit_proc.returncode == 10
    audit_payload = json.loads(audit_proc.stdout)
    data = audit_payload["data"]
    assert data["leakage"]["hasLeakage"] is True
    assert data["leakage"]["benchmark"]["total"] >= 1
    assert data["quality"]["refusalCount"] >= 3
    finding_codes = {f["code"] for f in data["findings"]}
    assert "benchmark_contamination" in finding_codes
    assert "quality_refusal_drift" in finding_codes

    comment = ci_comment.render_pr_comment(audit_payload, dataset_path="dataset")
    assert "Cross-Split / Benchmark Leaks" in comment
    assert "Quality Probes (Extreme / Empty / Refusals)" in comment


def test_cli_scan_redact_bidi_and_zero_width_poisoning(tmp_path: Path) -> None:
    ds = tmp_path / "poisoned"
    ds.mkdir()
    target = ds / "train.jsonl"
    target.write_text('{"text": "clean\u202ehidden\u200bpayload"}\n', encoding="utf-8")

    scan_before = _run_cli(["scan", str(ds), "--json"], tmp_path)
    assert scan_before.returncode == 10
    before_data = json.loads(scan_before.stdout)["data"]
    assert before_data["countsByRule"]["poison_bidi_override"] == 1
    assert before_data["countsByRule"]["poison_zero_width"] == 1

    redact_proc = _run_cli(["scan", str(ds), "--redact", "--apply", "--json"], tmp_path)
    assert redact_proc.returncode == 0
    assert target.read_text(encoding="utf-8") == '{"text": "cleanhiddenpayload"}\n'

    scan_after = _run_cli(["scan", str(ds), "--json"], tmp_path)
    assert scan_after.returncode == 0


def test_cli_gzip_end_to_end_prep_commands(tmp_path: Path) -> None:
    raw_gz = _write_jsonl_gz(
        tmp_path / "raw.jsonl.gz",
        [
            {"instruction": "Say hi", "output": "Hello world from gzip!"},
            {"instruction": "Say hi", "output": "Hello world from gzip!"},
            {"instruction": "Explain Rust", "output": "Rust guarantees memory safety without GC."},
            {"instruction": "Short", "output": "x"},
        ],
    )

    # 1. filter .jsonl.gz -> .jsonl.gz
    filtered_gz = tmp_path / "filtered.jsonl.gz"
    res_filter = _run_cli(
        [
            "filter",
            str(raw_gz),
            "--output",
            str(filtered_gz),
            "--min-chars",
            "15",
            "--dedupe-normalized",
            "--json",
        ],
        tmp_path,
    )
    assert res_filter.returncode == 0, res_filter.stderr
    assert filtered_gz.is_file()
    with gzip.open(filtered_gz, "rt", encoding="utf-8") as fh:
        kept = [json.loads(line) for line in fh if line.strip()]
    assert len(kept) == 2

    # 2. convert .jsonl.gz -> openai .jsonl.gz
    openai_gz = tmp_path / "openai.jsonl.gz"
    res_convert = _run_cli(
        ["convert", str(filtered_gz), "--output", str(openai_gz), "--to", "openai", "--json"],
        tmp_path,
    )
    assert res_convert.returncode == 0, res_convert.stderr
    with gzip.open(openai_gz, "rt", encoding="utf-8") as fh:
        converted = [json.loads(line) for line in fh if line.strip()]
    assert all("messages" in rec for rec in converted)

    # 3. sample .jsonl.gz -> .jsonl.gz
    sampled_gz = tmp_path / "sampled.jsonl.gz"
    res_sample = _run_cli(
        ["sample", str(openai_gz), "--output", str(sampled_gz), "--n", "1", "--seed", "7", "--json"],
        tmp_path,
    )
    assert res_sample.returncode == 0, res_sample.stderr
    with gzip.open(sampled_gz, "rt", encoding="utf-8") as fh:
        sampled = [json.loads(line) for line in fh if line.strip()]
    assert len(sampled) == 1

    # 4. split .jsonl.gz -> shards
    shards_dir = tmp_path / "shards"
    res_split = _run_cli(
        ["split", str(openai_gz), "--output-dir", str(shards_dir), "--max-mb", "0.0001", "--json"],
        tmp_path,
    )
    assert res_split.returncode == 0, res_split.stderr
    shard_files = sorted(shards_dir.glob("openai_part*.jsonl.gz"))
    assert len(shard_files) >= 2

    # 5. fix --dedupe-jsonl --apply on .jsonl.gz
    fix_dir = tmp_path / "fix_dir"
    fix_dir.mkdir()
    dirty_gz = fix_dir / "dirty.jsonl.gz"
    with gzip.GzipFile(dirty_gz, mode="wb", mtime=0) as gz:
        gz.write(b'\xef\xbb\xbf{"a": 1}\r\n\r\n{"a": 1}\r\n{"a": 2}\r\n')
    res_fix = _run_cli(["fix", str(fix_dir), "--dedupe-jsonl", "--apply", "--json"], tmp_path)
    assert res_fix.returncode == 0, res_fix.stderr
    with gzip.open(dirty_gz, "rb") as fh:
        assert fh.read() == b'{"a": 1}\n{"a": 2}\n'


def test_sdk_guard_client_v160_methods_and_pipeline(tmp_path: Path) -> None:
    ds = tmp_path / "sdk_ds"
    bench = tmp_path / "sdk_bench.jsonl"
    _write_jsonl(
        ds / "train.jsonl",
        [
            {"messages": [{"role": "user", "content": "What is the capital of France?"}, {"role": "assistant", "content": "The capital of France is Paris."}]}
        ],
    )
    _write_jsonl(
        bench,
        [
            {"messages": [{"role": "user", "content": "What is the capital of Japan?"}, {"role": "assistant", "content": "The capital of Japan is Tokyo."}]}
        ],
    )

    guard = GuardClient("Owner/demo", token="dummy")
    leak_report = guard.detect_leakage(ds, near_duplicate=True, benchmark=bench)
    assert leak_report["hasLeakage"] is False
    assert leak_report["benchmark"]["total"] == 0

    qual_report = guard.analyze_quality(ds)
    assert qual_report["recordsAnalyzed"] == 1
    assert qual_report["hasWarnings"] is False

    findings = guard.check(ds, deep=True, remote=False, near_leakage=True, benchmark=bench, check_quality=True)
    assert findings == []

    audit = guard.audit(ds, near_leakage=True, benchmark=bench, check_quality=True)
    assert audit["ready"] is True
    assert "leakage" in audit and "quality" in audit

    pipe = guard.run_pipeline(ds, steps=["check", "audit"], near_leakage=True, benchmark=bench, check_quality=True)
    assert len(pipe["steps"]) == 2
    assert all(step["status"] == "ok" for step in pipe["steps"])


def test_action_yml_exposes_v160_inputs_safely() -> None:
    text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    for key in ("near-leakage:", "benchmark:", "check-quality:"):
        assert key in text
    for env_var in ("GUARD_NEAR_LEAKAGE", "GUARD_BENCHMARK", "GUARD_CHECK_QUALITY"):
        assert env_var in text
    assert "--near-leakage" in text
    assert "--benchmark" in text
    assert "--check-quality" in text
