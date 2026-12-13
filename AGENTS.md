# Repository Conventions (`aistudio-dataset-guard`)

## Release Notes & Changelog Language Policy (Mandatory)

- **Single source of truth**: `CHANGELOG.md` is the sole source for GitHub Release notes (automatically extracted by `.github/workflows/publish.yml`).
- **Locked language**: All `CHANGELOG.md` entries and all GitHub Release notes **MUST be written in Simplified Chinese (简体中文)** to match the primary `README.md` and target Baidu AI Studio / Xinghe dataset users.
- **Required headings**: Use `## X.Y.Z` for versions and Chinese subsection headings (`### 新增`, `### 变更`, `### 修复`). Do **not** use English section headings (`### Added`, `### Changed`, `### Fixed`, `## Highlights`, `### What's New`).
- **Automated enforcement**: Both `pytest` (`tests/test_wave26_v140_github_action.py`) and `.github/workflows/publish.yml` enforce the Simplified Chinese check and block releases that drift into English.
- **English documentation scope**: Only `README_EN.md`, code identifiers, Conventional Commit titles, and PR titles/descriptions use English.

## Core Engineering Invariants

- **Zero extra core dependencies**: `[project].dependencies` in `pyproject.toml` stays strictly `["requests>=2.28,<3"]`. Heavy optional capabilities (such as `pyarrow`) belong in `[project.optional-dependencies]` and must load dynamically with graceful fallback.
- **Branch protection**: Never edit or push directly to `main`. Always work on a task branch or worktree and open a PR.
- **Local verification commands**:
  - `ruff check src tests`
  - `python -m mypy` (`strict = true`, must pass both with and without optional `pyarrow`)
  - `pytest` (offline suite)
