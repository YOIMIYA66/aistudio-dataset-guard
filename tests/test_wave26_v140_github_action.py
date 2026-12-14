"""Wave 26 (v1.4.0) tests: composite GitHub Action, PR comment renderer, and docs."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from aistudio_dataset_guard import ci_comment

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
ACTION_YML = REPO_ROOT / "action.yml"

EXPECTED_INPUTS = [
    "path",
    "min-score",
    "schema",
    "check-media",
    "parquet",
    "baseline",
    "sarif-file",
    "html-file",
    "upload-sarif",
    "comment-pr",
    "github-token",
    "package-version",
    "python-version",
    "exclude",
]

EXPECTED_OUTPUTS = ["score", "grade", "ready", "sarif-file", "html-file", "summary-file"]


def _sample_audit() -> dict[str, Any]:
    return {
        "score": 82,
        "grade": "B",
        "ready": True,
        "counts": {
            "healthErrors": 1,
            "healthWarnings": 1,
            "secretErrors": 0,
            "piiWarnings": 2,
            "totalFindings": 3,
        },
        "profile": {
            "fileCount": 4,
            "totalBytes": 2048,
            "totalHuman": "2.0 KB",
            "jsonlRecords": 120,
            "estimatedTokens": 5000,
        },
        "findings": [
            {"path": "b.jsonl", "severity": "warning", "code": "pii_email", "message": "warn"},
            {"path": "a.jsonl", "severity": "error", "code": "invalid_jsonl", "message": "err"},
        ],
    }


def _envelope() -> dict[str, Any]:
    return {"status": "ok", "code": 0, "tool": "aistudio-dataset-guard", "data": _sample_audit()}


# ---------------------------------------------------------------------------
# render_pr_comment
# ---------------------------------------------------------------------------


def test_render_envelope_and_raw_match_and_include_kpis() -> None:
    from_envelope = ci_comment.render_pr_comment(_envelope())
    from_raw = ci_comment.render_pr_comment(_sample_audit())
    assert from_envelope == from_raw
    assert from_envelope.startswith(ci_comment.COMMENT_MARKER)

    assert "READY" in from_envelope
    assert "82/100" in from_envelope
    assert "B" in from_envelope
    assert "| Files | 4 |" in from_envelope
    assert "| Total Size | 2.0 KB |" in from_envelope
    assert "| JSONL Records | 120 |" in from_envelope
    assert "| Est. Tokens | 5,000 |" in from_envelope
    assert "| Health Errors/Warnings | 1 / 1 |" in from_envelope
    assert "| Secret Errors / PII Warnings | 0 / 2 |" in from_envelope


def test_render_findings_sorted_errors_first() -> None:
    markdown = ci_comment.render_pr_comment(_sample_audit())
    assert markdown.index("ERROR") < markdown.index("WARNING")
    assert "invalid_jsonl" in markdown
    assert "pii_email" in markdown


def test_render_no_findings_message() -> None:
    audit = _sample_audit()
    audit["findings"] = []
    markdown = ci_comment.render_pr_comment(audit)
    assert "No issues detected." in markdown


def test_render_findings_truncation() -> None:
    audit = _sample_audit()
    audit["findings"] = [
        {"path": f"f{i}.jsonl", "severity": "error", "code": "x", "message": f"m{i}"}
        for i in range(20)
    ]
    markdown = ci_comment.render_pr_comment(audit, max_findings=5)
    assert "...and 15 more finding(s)" in markdown
    assert "f4.jsonl" in markdown
    assert "f5.jsonl" not in markdown


def test_render_action_required_when_not_ready() -> None:
    audit = _sample_audit()
    audit["ready"] = False
    markdown = ci_comment.render_pr_comment(audit)
    assert "ACTION REQUIRED" in markdown


def test_render_diff_section_and_excludes_unchanged() -> None:
    diff = {
        "summary": {"added": 1, "modified": 2, "removed": 0, "unchanged": 3},
        "bytesDelta": 1234,
        "items": [
            {"action": "added", "path": "new.bin", "sizeBefore": 0, "sizeAfter": 1234, "bytesDelta": 1234},
            {"action": "modified", "path": "a.bin", "sizeBefore": 100, "sizeAfter": 200, "bytesDelta": 100},
            {"action": "unchanged", "path": "same.bin", "sizeBefore": 10, "sizeAfter": 10, "bytesDelta": 0},
        ],
    }
    markdown = ci_comment.render_pr_comment(_envelope(), diff)
    assert "### Dataset Diff" in markdown
    assert "Added 1" in markdown
    assert "Net +1234 B" in markdown
    assert "new.bin" in markdown
    assert "a.bin" in markdown
    assert "same.bin" not in markdown


def test_render_diff_truncation() -> None:
    items = [
        {"action": "modified", "path": f"x{i}.bin", "sizeBefore": 1, "sizeAfter": 2, "bytesDelta": 1}
        for i in range(10)
    ]
    diff = {"summary": {"added": 0, "modified": 10, "removed": 0, "unchanged": 0}, "bytesDelta": 10, "items": items}
    markdown = ci_comment.render_pr_comment(_envelope(), diff, max_diff_items=3)
    assert "...and 7 more changed file(s)" in markdown


def test_render_escapes_untrusted_paths_and_messages() -> None:
    audit = _sample_audit()
    audit["findings"] = [
        {
            "path": "evil|name<script>.jsonl",
            "severity": "error",
            "code": "x",
            "message": "has `code` and <b>tag</b>",
        }
    ]
    markdown = ci_comment.render_pr_comment(audit, dataset_path="data|set<script>")
    assert "<script>" not in markdown
    assert "&lt;script&gt;" in markdown
    assert "evil\\|name" in markdown
    assert "\\`code\\`" in markdown
    assert "&lt;b&gt;tag&lt;/b&gt;" in markdown


# ---------------------------------------------------------------------------
# extract_audit_outputs / write_github_outputs
# ---------------------------------------------------------------------------


def test_extract_audit_outputs_from_envelope_and_raw() -> None:
    expected = {
        "score": "82",
        "grade": "B",
        "ready": "true",
        "errors": "1",
        "warnings": "3",
    }
    assert ci_comment.extract_audit_outputs(_envelope()) == expected
    assert ci_comment.extract_audit_outputs(_sample_audit()) == expected


def test_write_github_outputs_simple_and_multiline(tmp_path: Path) -> None:
    out = tmp_path / "github_output.txt"
    ci_comment.write_github_outputs(out, {"score": "100", "note": "line1\nline2"})
    text = out.read_text(encoding="utf-8")
    assert "score=100\n" in text
    match = re.search(r"note<<(ghadelimiter_[0-9a-f]+)\nline1\nline2\n\1\n", text)
    assert match is not None


def test_write_github_outputs_rejects_newline_key(tmp_path: Path) -> None:
    out = tmp_path / "github_output.txt"
    try:
        ci_comment.write_github_outputs(out, {"bad\nkey": "v"})
    except ValueError:
        return
    raise AssertionError("expected ValueError for newline in key")


# ---------------------------------------------------------------------------
# main() end-to-end with real audit / diff JSON
# ---------------------------------------------------------------------------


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


def test_main_end_to_end_from_real_audit_and_diff(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline"
    current = tmp_path / "current"
    baseline.mkdir()
    current.mkdir()
    (baseline / "train.jsonl").write_bytes(
        b'{"messages": [{"role": "user", "content": "hi"}]}\n'
        b'{"messages": [{"role": "user", "content": "hello"}]}\n'
    )
    (current / "train.jsonl").write_bytes(
        b'{"messages": [{"role": "user", "content": "hi"}]}\n'
        b'{"messages": [{"role": "user", "content": "hello there"}]}\n'
        b'{"messages": [{"role": "user", "content": "third"}]}\n'
    )
    (current / "extra.jsonl").write_bytes(
        b'{"messages": [{"role": "user", "content": "new record"}]}\n'
    )

    audit_proc = _run_cli(["audit", str(current), "--json"], tmp_path)
    assert audit_proc.returncode == 0, audit_proc.stderr
    diff_proc = _run_cli(["diff", str(baseline), str(current), "--json"], tmp_path)
    assert diff_proc.returncode == 0, diff_proc.stderr
    assert json.loads(audit_proc.stdout)["data"]["ready"] is True

    audit_file = tmp_path / "audit.json"
    diff_file = tmp_path / "diff.json"
    audit_file.write_text(audit_proc.stdout, encoding="utf-8")
    diff_file.write_text(diff_proc.stdout, encoding="utf-8")

    markdown_out = tmp_path / "comment.md"
    github_out = tmp_path / "github_output.txt"
    summary_out = tmp_path / "step_summary.md"

    rc = ci_comment.main(
        [
            "--audit-json",
            str(audit_file),
            "--diff-json",
            str(diff_file),
            "--dataset-path",
            str(current),
            "--output-markdown",
            str(markdown_out),
            "--github-output",
            str(github_out),
            "--github-step-summary",
            str(summary_out),
        ]
    )
    assert rc == 0

    markdown = markdown_out.read_text(encoding="utf-8")
    assert markdown.startswith(ci_comment.COMMENT_MARKER)
    assert "100/100" in markdown
    assert "READY" in markdown
    assert "### Dataset Diff" in markdown
    assert "extra.jsonl" in markdown

    output_text = github_out.read_text(encoding="utf-8")
    assert "score=100\n" in output_text
    assert "grade=A+\n" in output_text
    assert "ready=true\n" in output_text
    assert "errors=0\n" in output_text
    assert "warnings=0\n" in output_text

    summary = summary_out.read_text(encoding="utf-8")
    assert ci_comment.COMMENT_MARKER in summary


# ---------------------------------------------------------------------------
# action.yml structural & security hygiene (stdlib only, no PyYAML)
# ---------------------------------------------------------------------------


def _top_level_block(text: str, key: str) -> list[str]:
    lines = text.splitlines()
    collected: list[str] = []
    inside = False
    for line in lines:
        if not inside:
            if line.rstrip() == f"{key}:":
                inside = True
            continue
        if line and not line[0].isspace():
            break
        collected.append(line)
    return collected


def _block_keys(block: list[str]) -> list[str]:
    keys: list[str] = []
    for line in block:
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            keys.append(match.group(1))
    return keys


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


def test_action_yml_exists_and_is_composite() -> None:
    assert ACTION_YML.is_file()
    text = ACTION_YML.read_text(encoding="utf-8")
    assert "using: composite" in text
    assert "name: AI Studio Dataset Guard" in text


def test_action_yml_declares_inputs_and_outputs() -> None:
    text = ACTION_YML.read_text(encoding="utf-8")
    inputs = _block_keys(_top_level_block(text, "inputs"))
    outputs = _block_keys(_top_level_block(text, "outputs"))
    for name in EXPECTED_INPUTS:
        assert name in inputs, f"missing input: {name}"
    for name in EXPECTED_OUTPUTS:
        assert name in outputs, f"missing output: {name}"


def test_action_yml_pins_setup_and_upload_actions() -> None:
    text = ACTION_YML.read_text(encoding="utf-8")
    assert "actions/setup-python@v7" in text
    assert "github/codeql-action/upload-sarif@v4" in text


def test_action_yml_no_input_interpolation_inside_run_blocks() -> None:
    text = ACTION_YML.read_text(encoding="utf-8")
    blocks = list(_iter_run_blocks(text))
    assert blocks, "expected at least one run block"
    for block in blocks:
        assert "${{ inputs." not in block


def test_action_yml_comment_marker_matches_module() -> None:
    text = ACTION_YML.read_text(encoding="utf-8")
    assert ci_comment.COMMENT_MARKER in text


def test_action_yml_declares_marketplace_branding() -> None:
    text = ACTION_YML.read_text(encoding="utf-8")
    branding = "\n".join(_top_level_block(text, "branding"))
    assert "icon: shield" in branding
    assert "color: blue" in branding


def test_action_yml_description_within_marketplace_limit() -> None:
    text = ACTION_YML.read_text(encoding="utf-8")
    match = re.search(r"^description:\s*>-\s*\n((?:  .+\n)+)", text, re.MULTILINE)
    if match:
        desc = " ".join(line.strip() for line in match.group(1).splitlines())
    else:
        single = re.search(r"^description:\s*(.+)$", text, re.MULTILINE)
        assert single is not None
        desc = single.group(1).strip().strip("'\"")
    assert 0 < len(desc) < 125, f"action.yml description must be < 125 chars, got {len(desc)}: {desc!r}"


def test_readme_logo_svg_exists() -> None:
    icon_svg = REPO_ROOT / "docs" / "assets" / "icon.svg"
    assert icon_svg.is_file()
    svg_text = icon_svg.read_text(encoding="utf-8")
    assert 'viewBox="0 0 128 128"' in svg_text
    assert 'width="128" height="128"' in svg_text
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert 'docs/assets/icon.svg" alt="AI Studio Dataset Guard" width="80" height="80"' in readme_text


def test_ci_workflow_covers_py313_parquet_extra_and_action_dogfood() -> None:
    ci_yml = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    text = ci_yml.read_text(encoding="utf-8")
    assert '"3.13"' in text
    assert "parquet-extra:" in text
    assert ".[dev,parquet]" in text
    assert "action-dogfood:" in text
    assert "uses: ./" in text
    for block in _iter_run_blocks(text):
        assert "${{" not in block


def test_publish_workflow_automates_github_release_and_avoids_run_interpolation() -> None:
    publish_yml = REPO_ROOT / ".github" / "workflows" / "publish.yml"
    text = publish_yml.read_text(encoding="utf-8")
    assert "pypa/gh-action-pypi-publish@release/v1" in text
    assert "github-release:" in text
    assert "gh release create" in text
    assert "发布说明" in text
    assert "安装 / 升级" in text
    assert "must be written in Simplified Chinese" in text
    for block in _iter_run_blocks(text):
        assert "${{" not in block


def test_changelog_uses_simplified_chinese_and_covers_current_version() -> None:
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    ver_match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.MULTILINE)
    assert ver_match is not None
    current_version = ver_match.group(1)

    changelog_text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    sections = re.findall(
        r"^##\s+([^\s]+)\s*$(.*?)(?=^##\s+|\Z)",
        changelog_text,
        re.MULTILINE | re.DOTALL,
    )
    assert sections, "CHANGELOG.md must contain at least one version section"

    versions = [ver for ver, _ in sections]
    assert current_version in versions, f"CHANGELOG.md missing section for {current_version}"

    forbidden_heading = re.compile(
        r"^###?\s+(Added|Changed|Fixed|Highlights|What's New)\s*$",
        re.MULTILINE,
    )
    for ver, body in sections:
        cjk_chars = re.findall(r"[\u4e00-\u9fff]", body)
        assert len(cjk_chars) >= 20, f"CHANGELOG.md section {ver} must be written in Simplified Chinese"
        assert forbidden_heading.search(body) is None, (
            f"CHANGELOG.md section {ver} must use Chinese headings (### 新增 / ### 变更 / ### 修复)"
        )


