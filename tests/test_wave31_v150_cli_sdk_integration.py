"""Wave 31 (v1.5.0): end-to-end CLI, SDK, single-pass audit, archive, and regression integration tests."""

from __future__ import annotations

import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from aistudio_dataset_guard import (
    GuardClient,
    compare_audit_reports,
    detect_split_leakage,
    load_audit_report,
)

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


def _write_webdataset(path: Path) -> None:
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
    with tarfile.open(path, "w") as archive:
        for name, payload in (
            ("00001.png", png_bytes),
            ("00001.txt", b"a clean multimodal caption\n"),
            ("00002.png", png_bytes),
            ("00002.txt", b"another verified caption\n"),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


def test_cli_and_sdk_check_leakage_and_dpo_schema(tmp_path: Path) -> None:
    ds = tmp_path / "dpo_ds"
    ds.mkdir()
    (ds / "train.jsonl").write_bytes(
        b'{"prompt":"What is 2+2?","chosen":"4","rejected":"5"}\n'
        b'{"prompt":"Unique train question","chosen":"Yes","rejected":"No"}\n'
    )
    (ds / "test.jsonl").write_bytes(
        b'{"prompt":"what is 2+2","chosen":"4","rejected":"5"}\n'
    )

    client = GuardClient("Owner/repo", token="tok")
    leak = client.detect_leakage(ds)
    assert leak["hasLeakage"] is True
    assert leak["pairCounts"]["train_test"]["total"] == 1
    assert 0.0 < leak["leakageRatio"] <= 1.0

    findings = client.check(ds, deep=True, remote=False, schema="dpo", check_leakage=True)
    assert any(f.code == "split_leakage" and f.severity == "error" for f in findings)

    proc = _run_cli(
        ["audit", str(ds), "--schema", "dpo", "--check-leakage", "--json"],
        tmp_path,
    )
    assert proc.returncode == 10
    payload = json.loads(proc.stdout)["data"]
    assert payload["ready"] is False
    assert payload["leakage"]["hasLeakage"] is True
    assert any(f["code"] == "split_leakage" for f in payload["findings"])


def test_cli_and_sdk_compressed_jsonl_and_webdataset_audit_and_stats(tmp_path: Path) -> None:
    ds = tmp_path / "arch_ds"
    ds.mkdir()
    with gzip.open(ds / "train.jsonl.gz", "wb") as gz:
        gz.write(
            b'{"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"hello"}]}\n'
            b'{"messages":[{"role":"user","content":"bye"},{"role":"assistant","content":"see you"}]}\n'
        )
    _write_webdataset(ds / "shard-000.tar")

    client = GuardClient("Owner/repo", token="tok")
    stats = client.stats(ds)
    assert stats["jsonlRecords"] == 2
    assert stats["webdatasetSamples"] == 2
    assert stats["estimatedTokens"] > 0

    audit = client.audit(ds, schema="openai-chat")
    assert audit["score"] == 100
    assert audit["ready"] is True
    assert audit["profile"]["jsonlRecords"] == 2
    assert audit["profile"]["webdatasetSamples"] == 2

    proc = _run_cli(["audit", str(ds), "--schema", "openai-chat", "--json"], tmp_path)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)["data"]
    assert data["score"] == 100
    assert data["profile"]["webdatasetSamples"] == 2


def test_cli_and_sdk_audit_baseline_regression_gate(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    curr_dir = tmp_path / "curr"
    base_dir.mkdir()
    curr_dir.mkdir()
    (base_dir / "train.jsonl").write_bytes(
        b'{"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"world"}]}\n'
    )
    (curr_dir / "train.jsonl").write_bytes(
        b'{"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"world"}]}\n'
        b'{"messages":[{"role":"user","content":"my key is ghp_1234567890abcdefghijklmno"},{"role":"assistant","content":"ok"}]}\n'
    )

    base_proc = _run_cli(["audit", str(base_dir), "--json"], tmp_path)
    assert base_proc.returncode == 0, base_proc.stderr
    baseline_file = tmp_path / "baseline_audit.json"
    baseline_file.write_text(base_proc.stdout, encoding="utf-8")

    # Clean dataset passes regression gate
    ok_proc = _run_cli(
        ["audit", str(base_dir), "--baseline-report", str(baseline_file), "--json"],
        tmp_path,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    ok_data = json.loads(ok_proc.stdout)["data"]
    assert ok_data["regression"]["passed"] is True
    assert ok_data["regression"]["deltas"]["scoreDelta"] == 0

    # Newly introduced secret blocks regression gate even if min-score is lowered
    fail_proc = _run_cli(
        [
            "audit",
            str(curr_dir),
            "--min-score",
            "0",
            "--baseline-report",
            str(baseline_file),
            "--json",
        ],
        tmp_path,
    )
    assert fail_proc.returncode == 10
    fail_data = json.loads(fail_proc.stdout)["data"]
    assert fail_data["regression"]["passed"] is False
    assert fail_data["regression"]["newSecretCount"] >= 1

    # Public top-level helpers & GuardClient parity
    loaded = load_audit_report(baseline_file)
    sdk_audit = GuardClient("Owner/repo", token="tok").audit(
        curr_dir, baseline_report=baseline_file
    )
    direct = compare_audit_reports(loaded, sdk_audit)
    assert direct["passed"] is False
    assert sdk_audit["regression"]["passed"] is False
    assert detect_split_leakage([(base_dir / "train.jsonl", "train.jsonl")])["hasLeakage"] is False
