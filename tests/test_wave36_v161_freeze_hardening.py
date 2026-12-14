"""Wave 36 (v1.6.1) tests: modular CLI facade, Node 24 Action pins, CI coverage floor & diagrams."""

from __future__ import annotations

from pathlib import Path

from aistudio_dataset_guard import (
    _cli_audit,
    _cli_common,
    _cli_legacy,
    _cli_prep,
    _cli_remote,
    cli,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_facade_is_thin_and_preserves_backwards_compatible_exports() -> None:
    cli_path = REPO_ROOT / "src" / "aistudio_dataset_guard" / "cli.py"
    line_count = len(cli_path.read_text(encoding="utf-8").splitlines())
    assert line_count < 250, f"cli.py should remain a thin facade (<250 lines), got {line_count}"

    assert cli.SUBCOMMANDS is _cli_common.SUBCOMMANDS
    assert cli.TOP_LEVEL_HELP is _cli_common.TOP_LEVEL_HELP
    assert cli._build_legacy_parser is _cli_legacy._build_legacy_parser
    assert cli._run_legacy is _cli_legacy._run_legacy
    assert cli._cmd_upload is _cli_remote._cmd_upload
    assert cli._cmd_audit is _cli_audit._cmd_audit
    assert cli._cmd_fix is _cli_prep._cmd_fix
    assert hasattr(cli, "lfs")
    assert hasattr(cli, "local_sources")

    for subcommand in cli.SUBCOMMANDS:
        handler_name = f"_cmd_{subcommand.replace('-', '_')}"
        assert callable(getattr(cli, handler_name, None)), f"missing handler {handler_name}"


def test_workflows_and_action_use_node24_major_pins() -> None:
    targets = [
        REPO_ROOT / "action.yml",
        REPO_ROOT / ".github" / "workflows" / "ci.yml",
        REPO_ROOT / ".github" / "workflows" / "publish.yml",
    ]
    deprecated_pins = (
        "actions/checkout@v4",
        "actions/setup-python@v5",
        "actions/upload-artifact@v4",
        "actions/download-artifact@v4",
        "github/codeql-action/upload-sarif@v3",
    )
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for pin in deprecated_pins:
            assert pin not in text, f"deprecated Node 20 pin {pin!r} still present in {path.name}"

    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "actions/checkout@v7" in ci_text
    assert "actions/setup-python@v7" in ci_text
    assert "--cov-fail-under=88" in ci_text
    assert 'near-leakage: "true"' in ci_text
    assert 'check-quality: "true"' in ci_text
    assert "benchmark: /tmp/action-dogfood-bench" in ci_text
    assert "Cross-Split / Benchmark Leaks" in ci_text
    assert "Quality Probes" in ci_text

    publish_text = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "actions/checkout@v7" in publish_text
    assert "actions/setup-python@v7" in publish_text
    assert "actions/upload-artifact@v7" in publish_text
    assert "actions/download-artifact@v8" in publish_text


def test_archify_diagram_svgs_exist_and_referenced_in_readmes() -> None:
    diagrams_dir = REPO_ROOT / "docs" / "assets" / "diagrams"
    expected_svgs = (
        "system-architecture-dark.svg",
        "system-architecture-light.svg",
        "guarded-upload-workflow-dark.svg",
        "guarded-upload-workflow-light.svg",
    )
    for name in expected_svgs:
        svg_path = diagrams_dir / name
        assert svg_path.is_file(), f"missing diagram SVG: {name}"
        content = svg_path.read_text(encoding="utf-8")
        assert "<svg" in content and "</svg>" in content
        assert len(content) > 5_000

    for readme_name in ("README.md", "README_EN.md"):
        text = (REPO_ROOT / readme_name).read_text(encoding="utf-8")
        for name in expected_svgs:
            assert f"docs/assets/diagrams/{name}" in text, f"{readme_name} missing {name}"


def test_showcase_screenshots_exist_and_referenced_in_docs() -> None:
    shots_dir = REPO_ROOT / "docs" / "assets" / "screenshots"
    expected_pngs = ("audit-html-report.png", "pr-sticky-comment.png")
    for name in expected_pngs:
        png_path = shots_dir / name
        assert png_path.is_file(), f"missing screenshot: {name}"
        raw = png_path.read_bytes()
        assert raw.startswith(b"\x89PNG\r\n\x1a\n"), f"{name} is not a valid PNG"
        assert len(raw) > 20_000

    for doc_name in ("README.md", "README_EN.md"):
        text = (REPO_ROOT / doc_name).read_text(encoding="utf-8")
        for name in expected_pngs:
            assert f"docs/assets/screenshots/{name}" in text, f"{doc_name} missing {name}"

    action_doc = (REPO_ROOT / "docs" / "github-action.md").read_text(encoding="utf-8")
    assert "docs/assets/screenshots/pr-sticky-comment.png" in action_doc
