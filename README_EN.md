<div align="center">

<img src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/icon.svg" alt="AI Studio Dataset Guard" width="80" height="80" />

# AI Studio Dataset Guard

[中文](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/README.md) | **English**

[![PyPI](https://img.shields.io/pypi/v/aistudio-dataset-guard?style=flat-square&color=0969da&label=PyPI)](https://pypi.org/project/aistudio-dataset-guard/)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-AI%20Studio%20Dataset%20Guard-2563eb?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/ai-studio-dataset-guard)
[![Codex Skill](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/codex-skill.svg)](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/SKILL.md)
[![Baidu AI Studio](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/platform-baidu-ai-studio.svg)](#quick-start)
[![Verified Real Files](https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/badges/guard-no-lfs-pointer-sha-256-manifest.svg)](#safety-guarantees)

</div>

**A safety-first CLI and Python SDK for Baidu AI Studio dataset repositories: preflight checks, deep dataset inspection, auto-fix & streaming sharding, Git LFS protection, incremental sync with resume state, cryptographic lockfiles, and manifest-authorized cleanup.**

Zero extra runtime dependencies beyond `requests`, 100% backwards-compatible with the legacy single-script interface and tab-separated output protocol, and strictly typed (`mypy --strict`, PEP 561 `py.typed`).

## What's New in v1.6.2

- **Verification, audit & Marketplace Action correctness hardening**: standalone `verify` (CLI & SDK) now enforces exact Git blob SHA comparison via streaming cached digests; explicit `--benchmark` paths with zero parseable records now fail loudly with `benchmark_incomplete` instead of silently scoring 100; `--exclude` and `.guardignore` flow end-to-end into streaming Dataset Card generation and SDK `run_pipeline` lockfiles; final audit `ready` verdicts unify `--min-score` and `--baseline-report` across CLI exit code, JSON, HTML, PR comments, and Action outputs; `action.yml` fixes `package-version` + `parquet: 'true'` pip requirement syntax (`aistudio-dataset-guard[parquet]==<ver>`); `leakageRatio` counts affected evaluation rows accurately with `uniqueEvalLeakageRatio`; and `pipeline` reuses leakage/quality caches across `check,audit` while supporting `--baseline-report` / `--max-score-drop`.
- **v1.6.1 & v1.6.0 highlights**: modular thin `cli.py` facade + five internal command modules; Node 24 GitHub Actions with 88% CI coverage floor; 64-bit SimHash + LSH near-duplicate leakage & benchmark contamination detection with SQLite spill-to-disk; BiDi/zero-width poisoning detection/redaction; streaming quality probes; and full `.jsonl.gz` prep pipeline parity ([docs/github-action.md](https://github.com/YOIMIYA66/aistudio-dataset-guard/blob/main/docs/github-action.md)).

## Architecture & Guarded Workflow

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" />
    <img alt="AI Studio Dataset Guard guarded release workflow" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/guarded-upload-workflow-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" />
    <img alt="AI Studio Dataset Guard system architecture" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/diagrams/system-architecture-light.svg" width="100%" />
  </picture>
</p>

## Report & PR Comment Previews

<p align="center">
  <img alt="Self-contained HTML readiness report" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/audit-html-report.png" width="96%" />
</p>

<p align="center">
  <img alt="GitHub Action sticky PR comment" src="https://raw.githubusercontent.com/YOIMIYA66/aistudio-dataset-guard/main/docs/assets/screenshots/pr-sticky-comment.png" width="96%" />
</p>

## Installation

```bash
pipx install aistudio-dataset-guard
# or
pip install aistudio-dataset-guard
```

Both `aistudio-dataset-guard` and the short alias `aistudio-guard` (plus `python -m aistudio_dataset_guard`) are installed.

```bash
export AISTUDIO_ACCESS_TOKEN="your_token_here"
```

## Quick Start

```bash
# 0. Scaffold .aistudio-guard.toml and .guardignore
aistudio-guard init ./processed --repo-id <owner>/<dataset-repo>

# 1. All-in-one 0-100 readiness audit (+ self-contained HTML report) & declarative pipeline
aistudio-guard audit ./processed --html readiness.html --sarif audit.sarif
aistudio-guard pipeline ./processed --steps fix,scan,check,stats,audit,card,lock --apply
aistudio-guard filter ./raw.jsonl --output ./clean.jsonl --min-chars 10 --require-keys instruction,output --dedupe-normalized

# 2. Read-only preflight + deep dataset health check (+ SARIF 2.1.0 for GitHub Code Scanning)
aistudio-guard check ./processed --deep --format table --sarif report.sarif --fail-on-warning
aistudio-guard scan ./processed --redact --apply                  # detect & redact leaked keys/PII
aistudio-guard stats ./processed --format markdown
aistudio-guard convert ./raw.csv --output ./train.jsonl --to openai
aistudio-guard sample ./train.jsonl --output ./train_split.jsonl --val-ratio 0.1 --seed 42

# 3. Auto-fix UTF-8 BOM, CRLF endings, blank lines, and JSONL duplicates
aistudio-guard fix ./processed --dedupe-jsonl --format table     # dry-run preview
aistudio-guard fix ./processed --dedupe-jsonl --apply

# 4. Stream-split oversized JSONL / CSV / TSV files (preserving CSV/TSV headers)
aistudio-guard split ./processed/big.jsonl --max-mb 40 --output-dir ./processed/shards

# 5. Guarded upload with skip-unchanged, resume state, verification, and receipt
aistudio-guard upload ./processed --skip-unchanged --state-file .upload-state.json --resume --verify --receipt upload-receipt.json

# 6. Terraform-style incremental sync plan (ADD / UPDATE / SKIP / REMOTE_ONLY)
aistudio-guard sync ./processed --format table
aistudio-guard sync ./processed --apply --verify

# 7. Incremental pull (blocks LFS pointers + verifies SHA) & snapshot diff
aistudio-guard pull ./local_copy --repo-id <owner>/<dataset-repo> --workers 8
aistudio-guard diff v1/dataset.lock.json v2/dataset.lock.json --format table
aistudio-guard ls --prefix data/ --format table

# 8. Cryptographic dataset lockfile (local + zero-download remote verification)
aistudio-guard lock ./processed --output dataset.lock.json
aistudio-guard lock ./processed --verify dataset.lock.json
aistudio-guard lock --verify dataset.lock.json --remote

# 9. Generate a Dataset Card README.md & check environment health
aistudio-guard init-card ./processed --output ./processed/README.md
aistudio-guard doctor --repo-id <owner>/<dataset-repo>
aistudio-guard completion bash   # also supports zsh and powershell
```

Pass `--json` to any subcommand to emit exactly one machine-readable JSON document on `stdout` while routing diagnostics to `stderr` with mandatory token redaction.

## `pre-commit` Integration

Add to your dataset repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/YOIMIYA66/aistudio-dataset-guard
    rev: v1.6.2
    hooks:
      - id: aistudio-guard-check
```

## Python SDK

```python
from aistudio_dataset_guard import GuardClient

guard = GuardClient("Owner/my-dataset", branch="master", workers=8)
findings = guard.check("./processed", deep=True)
guard.fix("./processed", dedupe_jsonl=True, apply=True)
plan = guard.plan_sync("./processed")
uploaded = guard.upload("./processed", skip_unchanged=True, state_file=".state.json", resume=True)
guard.write_lock("./processed", "dataset.lock.json", force=True)
drifts = guard.verify_remote_lock("dataset.lock.json")
```

## Safety Guarantees

1. **Preflight & Deep Health Checks**: Blocks local Git LFS pointers, `.gitattributes` accidents, malformed JSON/JSONL, inconsistent CSV columns, and remote overwrite conflicts before any write.
2. **TOCTOU Snapshot Binding**: Binds local file identities before remote preflight and reads from verified snapshots so files modified mid-run are never uploaded silently.
3. **Controlled `.gitattributes` Edits**: Requires preview + SHA-256 manifest authorization and rolls back automatically if the write fails.
4. **Post-Upload Verification**: Verifies remote byte sizes, `is_lfs=False`, non-pointer content, and clean `.gitattributes` rules concurrently.
5. **Manifest-Authorized Cleanup**: `clean` never deletes remote files without a previewed, SHA-256-verified manifest and explicit `--apply`.
6. **Deterministic Exit Codes**: `0` ok, `1` remote/IO error, `2` usage error, `10` preflight failure, `20` verification failure, `30` local snapshot drift, `40` manifest authorization mismatch.

## Live AI Studio Benchmarks

Measured against a live Baidu AI Studio dataset repository (`v1.6.1`, Python 3.11 / Windows, default `--upload-workers 1` + `--workers 8`, SQLite WAL resume state & digest cache enabled; `pytest -m live` 2/2 passed in 2.91 s):

| Scenario | Workload | Wall Time | Verified Highlights |
| :--- | :--- | :---: | :--- |
| Cold guarded upload + `--verify` | 50 files × ~8 KiB (5 subdirs) | **138.47 s** | `treeIndexUsed=true`, 50 remote preflight requests saved, 36 KB SQLite WAL state, 0 throttles |
| No-op incremental resume (`--skip-unchanged --resume`) | 50 files | **3.66 s** | 0 files re-uploaded (**37.8× faster** than cold upload) |
| Delta `sync --apply --verify` | 5 modified + 5 added (45 skipped) | **42.86 s** | Only 10 changed files committed & verified (**3.2× faster** than full upload) |
| Zero-download `lock --verify --remote` | 55 remote files | **3.83 s** | Verifies all remote Git blob SHAs without downloading file bodies |
| Larger-shard guarded upload + `--verify` | 10 × 2 MiB (20 MiB) | **56.66 s** | 0.35 MiB/s; 16 MiB pre-staging cap engaged automatically (`8` in-memory, `2` streamed on demand) |
| Concurrent atomic `pull --workers 8` | 10 × 2 MiB (20 MiB) | **11.60 s** | **1.72 MiB/s**, 10/10 files LFS-checked, SHA-verified & atomically persisted |

> **Live tuning note**: AI Studio's Gitea Contents API serializes commits on a single branch; running `--upload-workers 8` triggers server-side HTTP 500 branch-lock contention. Keep the default `--upload-workers 1` for writes while scaling `--workers 8` for preflight, verification, remote lock checks, and `pull`.

## Development & Testing

```bash
pip install -e ".[dev]"
ruff check src tests
mypy
pytest --cov=aistudio_dataset_guard

# Optional live integration check against a real AI Studio dataset repo:
AISTUDIO_LIVE_TEST=1 AISTUDIO_ACCESS_TOKEN=... AISTUDIO_LIVE_REPO_ID=Owner/repo pytest -m live -v
```

## License

MIT — see [LICENSE](LICENSE).
