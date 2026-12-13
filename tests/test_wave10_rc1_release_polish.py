"""Wave 10 tests: v1.0.0rc1 single-source version consistency and quoted .gitattributes LFS matching."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from aistudio_dataset_guard import __version__, cli, lfs, models, receipt, sarif


def test_single_source_version_consistency(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert __version__ == "1.0.0rc2"
    pyproj = Path(__file__).resolve().parents[1] / "pyproject.toml"
    match = re.search(r'^version\s*=\s*"([^"]+)"', pyproj.read_text(encoding="utf-8"), re.MULTILINE)
    assert match is not None
    assert match.group(1) == __version__

    # CLI --version --json
    cli.main(["--json", "--version"])
    report = json.loads(capsys.readouterr().out.strip())
    assert report["version"] == __version__

    # receipt and SARIF default to __version__
    sample = tmp_path / "train.jsonl"
    sample.write_bytes(b'{"text":"ok"}\n')
    rec = receipt.build_receipt([(sample, "train.jsonl")], repo_id="Owner/repo")
    assert rec["toolVersion"] == __version__

    sarif_doc = sarif.build_sarif_report(
        [models.HealthFinding(path="train.jsonl", severity="warning", code="test", message="hi")]
    )
    assert sarif_doc["runs"][0]["tool"]["driver"]["version"] == __version__
    assert (
        sarif_doc["runs"][0]["tool"]["driver"]["informationUri"]
        == "https://github.com/YOIMIYA66/aistudio-dataset-guard"
    )


def test_lfs_rule_matching_handles_quoted_and_space_patterns() -> None:
    assert lfs.line_matches_lfs_extensions('"*.jsonl" filter=lfs diff=lfs merge=lfs -text', {".jsonl"})
    assert lfs.line_matches_lfs_extensions('"my data/*.jsonl" filter=lfs', {".jsonl"})
    assert lfs.line_matches_lfs_extensions("*.JSONL filter=lfs", {".jsonl"})
    # Malformed unclosed quote degrades gracefully without crashing
    assert not lfs.line_matches_lfs_extensions('"unclosed filter=lfs', {".jsonl"})
    assert not lfs.line_matches_lfs_extensions('"*.csv" filter=lfs', {".jsonl"})
