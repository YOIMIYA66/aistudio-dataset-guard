"""Wave 39 (v1.6.2): unified readiness gate, pipeline reuse/baseline, action install fix."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from aistudio_dataset_guard import ci_comment, cli, leakage, pipeline, quality, snapshot
from aistudio_dataset_guard.exceptions import PreflightError, UsageError

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML = REPO_ROOT / "action.yml"


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        "".join(json.dumps(row) + "\n" for row in rows).encode("utf-8")
    )


def _invoke(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    """Run the CLI in-process, returning ``(exit_code, stdout)``."""

    code = 0
    try:
        cli.main(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    return code, capsys.readouterr().out


def _baseline_report(score: int = 100) -> dict[str, Any]:
    return {
        "score": score,
        "grade": "A+",
        "ready": True,
        "counts": {
            "healthErrors": 0,
            "healthWarnings": 0,
            "secretErrors": 0,
            "piiWarnings": 0,
            "totalFindings": 0,
        },
        "profile": {
            "fileCount": 1,
            "jsonlRecords": 2,
            "parquetRows": 0,
            "estimatedTokens": 10,
        },
        "findings": [],
    }


def _make_crlf_dataset(dataset_dir: Path) -> None:
    """One CRLF warning -> readiness score 97 with zero errors."""

    dataset_dir.mkdir(parents=True, exist_ok=True)
    (dataset_dir / "train.jsonl").write_bytes(
        b'{"prompt": "hello", "response": "world"}\r\n'
        b'{"prompt": "second", "response": "answer"}\r\n'
    )


def _make_score_75_dataset(dataset_dir: Path) -> None:
    """Five warnings (-15) + >5% duplicate ratio (-10) -> score 75 with zero errors."""

    dataset_dir.mkdir(parents=True, exist_ok=True)
    (dataset_dir / "train.jsonl").write_bytes(b'{"a": 1}\r\n{"a": 1}\r\n')
    for name in ("b", "c", "d"):
        (dataset_dir / f"{name}.jsonl").write_bytes(b'{"k": "v"}\r\n')


# --------------------------------------------------------------------------- #
# 1. Unified readiness decision
# --------------------------------------------------------------------------- #


def test_audit_min_score_100_blocks_97_dataset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dataset = tmp_path / "ds"
    _make_crlf_dataset(dataset)
    html_path = tmp_path / "report.html"

    code, out = _invoke(
        [
            "audit",
            str(dataset),
            "--min-score",
            "100",
            "--html",
            str(html_path),
            "--json",
        ],
        capsys,
    )

    assert code == PreflightError.exit_code
    payload = json.loads(out)
    data = payload["data"]
    assert data["score"] == 97
    assert data["baseReady"] is True
    assert data["scoreThresholdPassed"] is False
    assert data["ready"] is False
    assert any("min-score 100" in reason for reason in data["blockingReasons"])

    outputs = ci_comment.extract_audit_outputs(payload)
    assert outputs["ready"] == "false"

    markdown = ci_comment.render_pr_comment(payload)
    assert "— READY" not in markdown
    assert "ACTION REQUIRED" in markdown

    html_text = html_path.read_text(encoding="utf-8")
    assert "READY FOR UPLOAD" not in html_text
    assert "ACTION REQUIRED" in html_text
    # Not-ready must never render the bright-green badge.
    assert "#15803d" not in html_text
    assert "#b91c1c" in html_text


def test_audit_baseline_regression_blocks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dataset = tmp_path / "ds"
    _make_crlf_dataset(dataset)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(_baseline_report(score=100)), encoding="utf-8")
    html_path = tmp_path / "report.html"

    code, out = _invoke(
        [
            "audit",
            str(dataset),
            "--baseline-report",
            str(baseline),
            "--max-score-drop",
            "0",
            "--html",
            str(html_path),
            "--json",
        ],
        capsys,
    )

    assert code == PreflightError.exit_code
    payload = json.loads(out)
    data = payload["data"]
    assert data["ready"] is False
    assert data["regressionPassed"] is False
    assert data["regression"]["passed"] is False

    assert ci_comment.extract_audit_outputs(payload)["ready"] == "false"
    markdown = ci_comment.render_pr_comment(payload)
    assert "ACTION REQUIRED" in markdown
    assert "— READY" not in markdown

    html_text = html_path.read_text(encoding="utf-8")
    assert "ACTION REQUIRED" in html_text
    assert "READY FOR UPLOAD" not in html_text


def test_audit_min_score_70_accepts_75_dataset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dataset = tmp_path / "ds"
    _make_score_75_dataset(dataset)

    code, out = _invoke(
        ["audit", str(dataset), "--min-score", "70", "--json"], capsys
    )

    assert code == 0
    data = json.loads(out)["data"]
    assert data["score"] == 75
    assert data["counts"]["healthErrors"] == 0
    assert data["counts"]["secretErrors"] == 0
    assert data["baseReady"] is False
    assert data["scoreThresholdPassed"] is True
    assert data["ready"] is True


def test_compute_readiness_audit_rejects_invalid_min_score() -> None:
    for bad in (True, False, -1, 101, "80"):
        with pytest.raises(UsageError):
            pipeline.compute_readiness_audit([], min_score=bad)  # type: ignore[arg-type]


def test_ci_comment_forces_not_ready_on_failed_regression() -> None:
    audit = _baseline_report()
    audit["grade"] = "B"
    audit["regression"] = {"passed": False, "reasons": ["Score dropped"]}

    assert ci_comment.extract_audit_outputs(audit)["ready"] == "false"
    assert "ACTION REQUIRED" in ci_comment.render_pr_comment(audit)
    assert "— READY" not in ci_comment.render_pr_comment(audit)

    ready_audit = _baseline_report()
    markdown = ci_comment.render_pr_comment(
        ready_audit, regression={"passed": False, "reasons": ["dropped"]}
    )
    assert "ACTION REQUIRED" in markdown
    assert "— READY" not in markdown


# --------------------------------------------------------------------------- #
# 2. Pipeline caching & baseline regression
# --------------------------------------------------------------------------- #


def test_pipeline_check_audit_runs_leakage_and_quality_once(tmp_path: Path) -> None:
    dataset = tmp_path / "ds"
    for split in ("train", "val", "test"):
        _write_jsonl(
            dataset / f"{split}.jsonl",
            [
                {
                    "messages": [
                        {"role": "user", "content": f"{split} unique prompt"},
                        {"role": "assistant", "content": f"{split} unique answer"},
                    ]
                }
            ],
        )
    files = snapshot.iter_files(dataset)

    with (
        patch.object(
            leakage, "detect_split_leakage", wraps=leakage.detect_split_leakage
        ) as leak_spy,
        patch.object(
            quality, "analyze_dataset_quality", wraps=quality.analyze_dataset_quality
        ) as quality_spy,
    ):
        result = pipeline.run_local_pipeline(
            dataset,
            files,
            steps=["check", "audit"],
            near_leakage=True,
            check_quality=True,
        )

    assert leak_spy.call_count == 1
    assert quality_spy.call_count == 1
    assert [step["status"] for step in result["steps"]] == ["ok", "ok"]


def test_pipeline_baseline_gate_passes_clean_then_blocks_regression(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dataset = tmp_path / "ds"
    _write_jsonl(dataset / "train.jsonl", [{"prompt": "hi", "response": "yo"}])

    code, out = _invoke(["audit", str(dataset), "--json"], capsys)
    assert code == 0
    baseline = tmp_path / "baseline.json"
    baseline.write_text(out, encoding="utf-8")

    code, _ = _invoke(
        [
            "pipeline",
            str(dataset),
            "--steps",
            "audit",
            "--baseline-report",
            str(baseline),
            "--max-score-drop",
            "0",
            "--json",
        ],
        capsys,
    )
    assert code == 0

    # Regress the score by introducing a CRLF warning (100 -> 97).
    (dataset / "train.jsonl").write_bytes(b'{"prompt": "hi", "response": "yo"}\r\n')

    code, _ = _invoke(
        [
            "pipeline",
            str(dataset),
            "--steps",
            "audit",
            "--baseline-report",
            str(baseline),
            "--max-score-drop",
            "0",
            "--json",
        ],
        capsys,
    )
    assert code == PreflightError.exit_code


# --------------------------------------------------------------------------- #
# 3. action.yml pip specifier
# --------------------------------------------------------------------------- #


def _iter_run_blocks(text: str) -> Iterator[str]:
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)run:\s*\|$", lines[index])
        if not match:
            index += 1
            continue
        indent = len(match.group(1))
        index += 1
        block: list[str] = []
        while index < len(lines):
            line = lines[index]
            if line.strip() == "":
                block.append("")
                index += 1
                continue
            current_indent = len(line) - len(line.lstrip())
            if current_indent <= indent:
                break
            block.append(line)
            index += 1
        yield "\n".join(block)


def _install_run_block() -> str:
    for block in _iter_run_blocks(ACTION_YML.read_text(encoding="utf-8")):
        if "GUARD_PACKAGE_VERSION" in block:
            return block
    raise AssertionError("install run block not found in action.yml")


def _find_native_bash() -> str | None:
    """Return a real POSIX bash executable, avoiding the Windows WSL system32 wrapper."""

    candidates: list[str] = []
    if os.name == "nt":
        for env_key in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
            base = os.environ.get(env_key)
            if base:
                candidates.append(str(Path(base) / "Git" / "bin" / "bash.exe"))
                candidates.append(str(Path(base) / "Git" / "usr" / "bin" / "bash.exe"))
    found = shutil.which("bash") or shutil.which("bash.exe")
    if found:
        candidates.append(found)
    for cand in candidates:
        p = Path(cand)
        if not p.is_file():
            continue
        if os.name == "nt" and p.resolve().as_posix().lower().endswith("/windows/system32/bash.exe"):
            continue
        return str(p)
    return None


def _action_install_target(version: str, parquet: str) -> str:
    block = _install_run_block()
    if "target=" not in block:
        raise AssertionError("install run block does not build a pip target")

    bash = _find_native_bash()
    if bash is None:
        pytest.skip("POSIX bash is not available to execute the action install logic")

    # Neutralize ``pip install`` lines (keep their indentation) so the block only
    # computes ``target``; the real install never runs during the test.
    lines: list[str] = []
    for line in block.splitlines():
        stripped = line.lstrip()
        if "pip install" in stripped:
            lines.append(line[: len(line) - len(stripped)] + ":")
        else:
            lines.append(line)

    prefix = (
        f"export GUARD_PACKAGE_VERSION={shlex.quote(version)}\n"
        f"export GUARD_PARQUET={shlex.quote(parquet)}\n"
    )
    script = (
        prefix
        + "\n".join(lines)
        + "\nprintf '%s' \"${target:?install target was not set}\"\n"
    )

    env = dict(os.environ)
    for name in ("BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS"):
        env.pop(name, None)
    proc = subprocess.run(
        [bash, "--noprofile", "--norc", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


@pytest.mark.parametrize(
    ("version", "parquet", "expected"),
    [
        (".", "false", "."),
        (".", "true", ".[parquet]"),
        ("", "false", "aistudio-dataset-guard"),
        ("", "true", "aistudio-dataset-guard[parquet]"),
        ("1.6.2", "false", "aistudio-dataset-guard==1.6.2"),
        ("1.6.2", "true", "aistudio-dataset-guard[parquet]==1.6.2"),
    ],
)
def test_action_install_targets_are_valid_requirements(
    version: str, parquet: str, expected: str
) -> None:
    target = _action_install_target(version, parquet)
    assert target == expected

    if target.startswith("."):
        assert target in {".", ".[parquet]"}
        return

    try:
        from packaging.requirements import Requirement
    except ImportError:  # pragma: no cover - packaging ships with pip in practice
        return
    requirement = Requirement(target)
    assert requirement.name == "aistudio-dataset-guard"


def test_action_package_version_description_and_no_buggy_concat() -> None:
    from aistudio_dataset_guard import __version__

    text = ACTION_YML.read_text(encoding="utf-8")
    assert f"e.g. {__version__}" in text
    # The old concatenation produced ``aistudio-dataset-guard==1.6.1[parquet]``.
    assert "aistudio-dataset-guard==${GUARD_PACKAGE_VERSION}" not in text
