<div align="center">

<img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/icon.svg" alt="AI Studio Dataset Guard" width="80" height="80" />

# AI Studio Dataset Guard

**Offline AI dataset validation, leakage auditing & SHA-256 lockfiles — plus guarded Baidu AI Studio publishing.**

`Platform-Agnostic Offline Checks` · `Guarded AI Studio Publishing` · `CLI` · `Python SDK` · `GitHub Action` · Only `requests` required

<p>
  <a href="https://pypi.org/project/aistudio-dataset-guard/"><img src="https://img.shields.io/pypi/v/aistudio-dataset-guard?style=flat-square&color=0969da&label=PyPI" alt="PyPI" /></a>
  <a href="https://github.com/marketplace/actions/ai-studio-dataset-guard"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-2563eb?style=flat-square&logo=githubactions&logoColor=white" alt="GitHub Marketplace" /></a>
  <a href="https://pypi.org/project/aistudio-dataset-guard/"><img src="https://img.shields.io/pypi/pyversions/aistudio-dataset-guard?style=flat-square&color=3776ab&label=Python" alt="Python" /></a>
  <a href="https://github.com/YOIMIYA66/aistudio-dataset-guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/YOIMIYA66/aistudio-dataset-guard/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-2ea44f?style=flat-square" alt="License" /></a>
</p>

<p>
  <a href="https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/SKILL.md"><img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/codex-skill.svg" alt="Codex Skill" /></a>
  <a href="#quick-start"><img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/platform-baidu-ai-studio.svg" alt="Baidu AI Studio" /></a>
  <a href="#safety-guarantees"><img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/guard-no-lfs-pointer-sha-256-manifest.svg" alt="Verified Real Files" /></a>
</p>

[中文](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/README.md) · **English** · [Highlights](#highlights) · [Installation](#installation) · [Quick Start](#quick-start) · [Benchmarks](#live-ai-studio-benchmarks) · [Python SDK](#python-sdk) · [GitHub Action](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/github-action.md)

</div>

---

## Highlights

Although named after Baidu AI Studio, the toolkit is cleanly split into two layers:

- **Universal offline dataset toolkit (platform-agnostic, zero account/token needed)**: Works on any local, Hugging Face, ModelScope, or Kaggle dataset for deep JSONL/CSV/Parquet validation (`check --deep`), PII/secret scanning (`scan`), cross-split & benchmark leakage auditing (`audit`), cryptographic SHA-256 lockfiles (`lock`), preprocessing utilities, and the official PR-auditing GitHub Action.
- **Guarded Baidu AI Studio publishing engine (built-in remote backend)**: Adds Git LFS pointer blocking, TOCTOU local snapshot binding, SQLite WAL resume state, incremental delta `sync`, and exact Git blob SHA remote `verify`.

Zero runtime dependencies beyond `requests` (Python 3.9–3.13), strictly typed (`mypy --strict`, PEP 561 `py.typed`), and 100% backwards-compatible with the legacy single-script workflow.

| Pillar | What it delivers |
| :--- | :--- |
| **Correctness** | **Offline (any dataset)**: `check --deep`, `scan`, and `audit` catch corrupt JSONL/CSV/Parquet, LFS pointers, secrets/PII, and split leakage; **AI Studio remote**: `--verify` confirms uploaded byte size, LFS status, and exact Git blob SHA |
| **Reliability** | **Offline (any dataset)**: dual-hash SHA-256 + Git blob SHA lockfiles and drift checks; **AI Studio remote**: TOCTOU local snapshot binding, SQLite WAL resume state, incremental delta sync, and manifest-authorized cleanup |
| **Performance** | Streaming large-file handling, local digest caching, remote tree-index preflight batching, and concurrent verification / atomic pull |
| **Simplicity** | Unified CLI, typed Python SDK, and platform-agnostic [GitHub Marketplace Action](https://github.com/marketplace/actions/ai-studio-dataset-guard) |

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" />
    <img alt="AI Studio Dataset Guard guarded release workflow" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" width="100%" />
  </picture>
</p>
<p align="center">
  <sub>Validate → preflight & TOCTOU snapshot transfer → post-upload verification & cryptographic lockfile (adapts to GitHub light / dark themes).</sub>
</p>

---

## Installation

```bash
pipx install aistudio-dataset-guard
# or
pip install aistudio-dataset-guard
pip install "aistudio-dataset-guard[parquet]"   # optional Parquet support
```

Installs `aistudio-dataset-guard`, short alias `aistudio-guard`, and `python -m aistudio_dataset_guard`. **All local checks, audits, lockfiles, and the GitHub Action run completely offline with no token required.** Set `AISTUDIO_ACCESS_TOKEN` only when using Baidu AI Studio remote commands (`upload`, `sync`, `verify`, `pull`, `ls`, `clean`, `lock --remote`):

```bash
export AISTUDIO_ACCESS_TOKEN="your_token_here"
```

---

## Quick Start

<p align="center">
  <img alt="aistudio-guard offline CLI demo: check, stats, audit and SHA-256 lockfile verification" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/demo/cli-demo.gif" width="92%" />
</p>

> [!NOTE]
> Replace `Owner/my-dataset` with your repository ID and resolve check errors before uploading. Neither `upload` nor `sync --apply` runs `check --deep` automatically.

```bash
# 1. Offline dataset checks, leakage audit & SHA-256 lockfile (works on any local dataset, no token needed)
aistudio-guard check ./processed --deep --format table
aistudio-guard audit ./processed --schema openai-chat --check-leakage
aistudio-guard lock ./processed --output dataset.lock.json
aistudio-guard lock ./processed --verify dataset.lock.json

# 2. Optional: initialize Baidu AI Studio defaults & run guarded upload
aistudio-guard init ./processed --repo-id Owner/my-dataset
aistudio-guard upload ./processed \
  --skip-unchanged --state-file .upload-state.sqlite3 --resume \
  --verify --receipt upload-receipt.json

# 3. Preview and apply an incremental AI Studio sync plan (ADD / UPDATE / SKIP / REMOTE_ONLY)
aistudio-guard sync ./processed --format table
aistudio-guard sync ./processed --apply --verify

# 4. Standalone remote SHA verify, remote lockfile drift check & concurrent atomic pull
aistudio-guard verify ./processed --cache-file .digest-cache.sqlite3
aistudio-guard lock --verify dataset.lock.json --remote
aistudio-guard pull ./local_copy --repo-id Owner/my-dataset --workers 8
```

Pass `--json` to any subcommand to emit exactly one machine-readable JSON document on `stdout` while routing diagnostics to `stderr` with mandatory token redaction.

---

## Live AI Studio Benchmarks

Measured against a live Baidu AI Studio dataset repository (Python 3.11 / Windows, default `--upload-workers 1` + `--workers 8`, SQLite WAL resume state & digest cache enabled; `pytest -m live` passed):

| Scenario | Workload | Wall Time | Highlights |
| :--- | :--- | :---: | :--- |
| Cold guarded upload + `--verify` | 50 files × ~8 KiB (5 subdirs) | **138.47 s** | Tree-index preflight saved 50 requests; 36 KB SQLite WAL state |
| No-op resume (`--skip-unchanged --resume`) | 50 files | **3.66 s** | 0 files re-uploaded (**37.8× faster**) |
| Delta `sync --apply --verify` | 5 modified + 5 added (45 skipped) | **42.86 s** | Only 10 changed files committed & verified (**3.2× faster**) |
| Zero-download `lock --verify --remote` | 55 remote files | **3.83 s** | Verifies all remote Git blob SHAs without downloading bodies |
| Larger-shard upload + `--verify` | 10 × 2 MiB (20 MiB) | **56.66 s** | 16 MiB pre-staging cap engaged automatically |
| Concurrent atomic `pull --workers 8` | 10 × 2 MiB (20 MiB) | **11.60 s** | **1.72 MiB/s**, 10/10 LFS-checked & SHA-verified |

> [!NOTE]
> AI Studio's Gitea Contents API serializes commits on a single branch; `--upload-workers 8` triggers server-side HTTP 500 branch-lock contention. Keep the default `--upload-workers 1` for writes and scale `--workers 8` for preflight, verification, remote lock checks, and `pull`.

---

## Python SDK

```python
from aistudio_dataset_guard import GuardClient

guard = GuardClient("Owner/my-dataset", branch="master", workers=8)
findings = guard.check("./processed", deep=True, remote=False)
if any(f.severity == "error" for f in findings):
    raise SystemExit("Resolve dataset errors before uploading")
plan = guard.plan_sync("./processed")
uploaded = guard.upload(
    "./processed",
    skip_unchanged=True,
    state_file=".upload-state.sqlite3",
    resume=True,
    receipt_path="receipt.json",
)
guard.verify("./processed", cache_file=".digest-cache.sqlite3")
guard.write_lock("./processed", "dataset.lock.json", force=True)
drifts = guard.verify_remote_lock("dataset.lock.json")
```

---

## `pre-commit` & GitHub Action

```yaml
repos:
  - repo: https://github.com/YOIMIYA66/aistudio-dataset-guard
    rev: v1.6.6
    hooks:
      - id: aistudio-guard-check
```

For automated PR audits, SARIF upload, and sticky PR comments, see [docs/github-action.md](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/github-action.md).

---

## Safety Guarantees

| # | Guardrail | Behavior |
| :-: | :--- | :--- |
| 1 | **Preflight Checks** | Blocks local Git LFS pointers, `.gitattributes` accidents, and remote overwrite conflicts before any write |
| 2 | **TOCTOU Snapshot Binding** | Binds local file identities before remote preflight so files modified mid-run abort with exit code `30` |
| 3 | **Controlled `.gitattributes` Edits** | Requires preview + SHA-256 manifest authorization and rolls back automatically on write failure |
| 4 | **Post-Upload Verification** | With `--verify`, concurrently verifies remote byte sizes, `is_lfs=False`, non-pointer content, and exact Git blob SHA; evicts failed items from resume state |
| 5 | **Manifest-Authorized Cleanup** | `clean` never deletes remote files without a SHA-256-verified manifest and explicit `--apply` |
| 6 | **Deterministic Exit Codes** | `0` ok, `1` remote/IO error, `2` usage error, `10` preflight failure, `20` verification failure, `30` snapshot drift, `40` manifest authorization mismatch |

---

## More Reference

<details>
<summary><strong>Optional prep/audit commands & visual previews</strong></summary>

Additional built-in commands for local dataset preparation and CI reporting: `scan` (streaming secret/PII detection & redaction), `fix` (BOM/CRLF/JSONL dedupe), `split` (RFC-4180 streaming sharding), `audit` (HTML/SARIF readiness report, with media-aware split leakage detection when `--check-media` and `--check-leakage` are enabled), `pipeline`, `stats`, `filter`, `convert`, `sample`, `ls`, `diff`, `clean`, `init-card`, `doctor`, and `completion`.

<p align="center">
  <img alt="Self-contained HTML readiness report" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/audit-html-report.png" width="96%" />
</p>
<p align="center">
  <img alt="GitHub Action sticky PR comment" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/pr-sticky-comment.png" width="96%" />
</p>

</details>

<details>
<summary><strong>System architecture & development</strong></summary>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" />
    <img alt="AI Studio Dataset Guard system architecture" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" width="100%" />
  </picture>
</p>

Full module boundaries and `--json` contracts are documented in [docs/architecture.md](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/architecture.md).

```bash
pip install -e ".[dev]"
ruff check src tests
mypy
pytest --cov=aistudio_dataset_guard

# Optional live integration check against a real AI Studio dataset repo:
AISTUDIO_LIVE_TEST=1 AISTUDIO_ACCESS_TOKEN=... AISTUDIO_LIVE_REPO_ID=Owner/repo pytest -m live -v
```

</details>

---

## Maintenance Status & License

This project is feature-complete and in **stable maintenance mode**. New subcommands and speculative analysis features are paused; bug reports and compatibility fixes are welcome via [GitHub Issues](https://github.com/YOIMIYA66/aistudio-dataset-guard/issues).

Licensed under the [MIT License](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/LICENSE).
