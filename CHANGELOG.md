# Changelog

## 1.4.0

Modern AI dataset & CI ecosystem release: optional `[parquet]` extra (`pyarrow`), zero-dependency SFT schema and multimodal media reference integrity validation, and an official composite GitHub Action with SARIF Code Scanning + sticky PR audit/diff comments. Backed by strict `mypy` (30 modules), `ruff`, and 389 cross-platform offline tests (zero new core runtime dependencies).

### Added

- Optional `aistudio-dataset-guard[parquet]` extra (`pyarrow>=14.0.0`) with dynamic `importlib` loading (`parquet_io.py`), adding row-group streaming `.parquet` deep inspection (`check --deep`, `audit`), profiling (`stats` `parquetRows` + token estimates), secret/PII scanning (`scan`), and bounded-memory atomic conversion (`convert --to parquet` and `.parquet` input) with graceful fallback when `pyarrow` is not installed.
- Zero-dependency SFT/chat schema validation (`validators.py`, `--schema openai-chat|sharegpt|alpaca|auto`) streaming JSONL in O(1) memory with per-file finding truncation caps.
- Zero-dependency multimodal asset reference integrity checks (`--check-media`) across top-level media fields and OpenAI Vision `image_url.url` local relative paths, detecting path traversal, missing assets, Git LFS pointers, empty files, and corrupt magic-byte headers across 11 image/audio/video formats.
- CLI `--schema` and `--check-media` flags on `check`, `audit`, and `pipeline`, plus matching `schema=` and `check_media=` parameters on `GuardClient.check()`, `audit()`, and `run_pipeline()`.
- Official composite GitHub Action (`action.yml`), zero-dependency PR comment & Step Summary renderer (`python -m aistudio_dataset_guard.ci_comment`), and workflow guide (`docs/github-action.md`) with injection-safe `env:`-only input passing, SARIF Code Scanning upload, and sticky PR diff/audit comments.

## 1.3.0

Zero-temp-disk windowed staging, NTFS/POSIX syscall deduplication, single-pass readiness audit, streaming `sample`/`fix`, and global `--cache-file` digest reuse across `lock`, `diff`, `sync`, and `upload`. Backed by strict `mypy`, `ruff`, and 305 cross-platform offline tests.

### Added

- Standalone verifiable SQLite digest cache (`--cache-file <path.sqlite3|.db>` in CLI and `cache_file=` in `GuardClient`) shared across `lock` (`--output`/`--verify`), `diff`, `sync`, and `upload`, enforcing `.sqlite3`/`.db` validation and dataset-root exclusion.
- Structured upload & sync telemetry (`UploadBatchResult.telemetry`, `SyncApplyResult.telemetry`, CLI `--json` `data.telemetry`) plus AIMD throttle counters (`AdaptiveConcurrencyController.stats()`).

### Changed

- Replaced whole-batch `tempfile.SpooledTemporaryFile` staging in `engine.py` with hybrid bounded-memory pre-staging (`STAGE_MEMORY_BUDGET_BYTES = 16 MiB`) + prefix-verified (`read_bound_prefix(1024)`) on-demand streaming under AIMD in-flight byte budgets, eliminating temporary disk doubling while preserving all pre-write TOCTOU and LFS-pointer gates.
- Deduplicated `lstat`/`resolve` syscalls in `snapshot.py` via single-`lstat` `_is_link_or_reparse_stat()` and recursive `os.scandir()` in `iter_files()` (~63% fewer `lstat` calls and ~6.2× faster 3,000-file mocked-network upload on Windows NTFS).
- Fused `pipeline.compute_readiness_audit()` (and consecutive read-only `run_local_pipeline()` steps) into a single-pass streaming multi-visitor scanner with a single-decode/single-hash/single-JSON-parse JSONL fast path and exact parity with standalone `check`/`scan`/`stats`.
- Rewrote `transform.sample_dataset_file()` (2-pass O(1)-content-memory streaming with identical seed determinism) and `sanitizer.fix_dataset_files()` (streaming inspection + atomic same-directory temp-file replacement), reducing 10 MiB JSONL peak RAM to `< 1 MiB` (`0.82 MiB` / `0.04 MiB`).

## 1.2.0

Performance and scalability release: unified upload orchestration, persistent upload state, O(1)-memory streaming, and adaptive concurrency. Strict `mypy`, `ruff`, and cross-platform offline tests remain green.

### Added

- Unified snapshot-bound upload & sync execution engine (`engine.py`) shared by the CLI and `GuardClient`, eliminating ~780 lines of duplicated orchestration.
- Persistent single-connection SQLite WAL upload state session (`receipt.open_upload_state_writer()`) with sidecar-free read-only loads (`?mode=ro&immutable=1` / crash-recovery `?mode=ro`) and a dataset-root exclusion guard (210× faster 3,000-file state persistence vs JSON).
- Remote directory-tree index (`client.list_repo_tree_index()`) and $O(D)$ batch fast paths across `preflight_upload_targets`, `resolve_resumed_skips`, and `verify_files` (with safe per-file fallback and parallel single-pass local digest reuse via `inspector.precompute_local_digests()`).
- Verifiable local SQLite digest cache (`receipt.LocalDigestCache` / `open_digest_cache()`) inside `.sqlite3`/`.db` state databases, strictly checked against the 5-field `lstat` identity `(dev, ino, size, mtime_ns, ctime_ns)` stored as `TEXT` for unsigned 64-bit NTFS/ReFS safety; symlink-safe and TOCTOU-guarded.
- AIMD adaptive concurrency controller with a 64 MiB default in-flight byte budget (`client.AdaptiveConcurrencyController`), coupled to `_RateLimitGate` 429 throttle events.

### Changed

- Rewrote `inspector.inspect_local_files(..., deep=True)` and `transform.convert_dataset_file()` to true O(1)-memory streaming (`open_bound_file` with pre-close `fstat`/`st_ctime_ns`/`samestat` drift checks, file-level UTF-8 byte offsets, CSV UTF-8 precedence, and atomic same-directory temp-file commits; < 0.1 MiB peak memory on 10 MiB JSONL).
- Updated `README.md` diagram URLs to PyPI-safe `raw.githubusercontent.com` URLs so both GitHub and PyPI render the Archify diagrams cleanly.

## 1.0.0

First stable production release, verified end-to-end against live Baidu AI Studio repositories and backed by strict `mypy`, `ruff`, and 226+ cross-platform offline tests.

### Added

- Optional zero-dependency SQLite WAL upload resume backend (`--state-file progress.sqlite3` / `.db`) with O(1) single-row commits for large datasets (default JSON backend preserved).
- `lfs.assert_not_local_lfs_pointer()` pre-write batch guard across all four upload paths (CLI `upload`, CLI `sync --apply`, SDK `upload`, SDK `sync(apply=True)`).
- `lfs.assert_no_blocking_lfs_rules()` `.gitattributes` LFS preflight guard before `sync --apply` (CLI & SDK).
- `inspector.resolve_resumed_skips()` remote Git blob verification for `--resume` candidates so missing or drifted remote files are never silently skipped.
- `python -m mypy` (`strict = true`) CI gate across Ubuntu and Windows matrices.

### Changed

- Strict post-upload verification (`verifier.verify_file` & `inspector.verify_files`) now enforces exact remote Git blob SHA matching in addition to size, `is_lfs=False`, and pointer checks; verification failures evict affected entries from resume state `completed` into `failed`.
- Post-upload `--receipt` generation (`receipt.build_receipt(..., precomputed=...)`) hashes the exact sent snapshot bytes rather than re-reading from disk after upload.
- Expanded `snapshot.DEFAULT_LFS_EXTENSIONS` to include `.tsv` and `.txt` to match Baidu AI Studio's default `.gitattributes` LFS rules.
- Updated `sample` and `split` to preserve RFC-4180 quoted multi-line CSV/TSV fields and clean up partial shards on mid-stream errors; raised platform-safe 64 MiB `csv.field_size_limit` (`config.ensure_csv_field_size_limit()`).
- Hardened `scan --redact --apply` to preserve original line endings and refuse lossy UTF-8 rewrites; `init-card` now marks unexecuted verification checks honestly as `pending` and redacts/truncates sample records.
- Made `pull` stage downloads in temp files and commit atomically only after all files pass LFS and SHA checks, inspecting only the first 1 KiB for LFS pointers.
- Reordered default `pipeline` steps to run `card` before `lock`, refreshed file inventory after `card --apply`, excluded target lockfiles from themselves, and cached `check`/`scan`/`stats` into `audit`.
- Clarified `doctor` endpoint reachability status (`reachable (HTTP <status>)`) and polished `README.md`.

## 1.0.0rc2

### Changed

- Updated package URLs, README badges/pre-commit snippets, and SARIF `informationUri` to match the renamed repository `YOIMIYA66/aistudio-dataset-guard`.
- Bumped package version to `1.0.0rc2` for PyPI Trusted Publishing verification.

## 1.0.0rc1

First packaged release candidate. The pre-package single script is now a full-featured PyPI CLI and Python SDK with zero extra runtime dependencies beyond `requests` and strict PEP 561 typing (`mypy --strict`).

### Added

- `src/` package layout with modular architecture: `client`, `paths`, `snapshot`,
  `lfs`, `manifest`, `verifier`, `cleanup`, `inspector`, `ignore`, `receipt`,
  `sanitizer`, `formatting`, `sdk`, `reporters`, `models`, `config`, `exceptions`,
  `lifecycle`, `pipeline`, `profiler`, `sarif`, `security`, `transform`, `cli`.
- Public Python SDK (`GuardClient`, `load_project_config`, `build_receipt`,
  `verify_against_lock`, `verify_remote_against_lock`, `fix_dataset_files`,
  `split_dataset_file`, `load_upload_state`, `save_upload_state`) exported from
  `aistudio_dataset_guard`.
- Project-level configuration auto-discovery (`.aistudio-guard.toml`,
  `aistudio-guard.toml`, or `[tool.aistudio-guard]` in `pyproject.toml`, with a
  zero-dependency TOML fallback for Python 3.9/3.10).
- `.guardignore` and repeatable `--exclude` glob filtering across `check`, `fix`,
  `upload`, `sync`, `verify`, and `lock`.
- 22 Subcommands:
  - `audit` (all-in-one 0-100 Dataset Readiness Score combining deep health, secret/PII scan, and ML profiling, with zero-dependency self-contained `--html` and `--sarif` export).
  - `pipeline` (declarative fail-fast local dataset preparation runner chaining `fix,scan,check,stats,audit,lock,card` in one command).
  - `filter` (atomic streaming JSONL LLM corpus filter supporting safe in-place `--force`, min/max char bounds, required schema keys, invalid-line isolation, and case/punctuation/whitespace-normalized near-deduplication).
  - `init` (scaffold starter `.aistudio-guard.toml` and `.guardignore`).
  - `check` (read-only preflight + `--deep` dataset health inspection including CSV column consistency, JSONL exact duplicate detection, BOM/CRLF warnings, `--sarif` 2.1.0 output for GitHub Code Scanning, `--fail-on-warning`, and `--format table`).
  - `scan` (zero-dependency O(1)-memory streaming secret & PII scanner/redactor with 10 built-in rules: full multi-line PEM private key blocks, GitHub/AWS/Google/Slack/JWT/OpenAI/Anthropic/HF keys, emails, phones, and checksum-verified China ID cards, with atomic `--redact --apply` and `--sarif`).
  - `convert` (zero-dependency converter across JSONL, JSON, CSV, TSV, OpenAI chat JSONL, and ShareGPT JSONL with atomic output writes).
  - `sample` (deterministic seed-based sampler and one-command train/val splitter for JSONL, CSV, and TSV).
  - `stats` (zero-dependency streaming ML dataset profiler: JSONL record/duplicate/percentile/CJK-aware token estimation, CSV/TSV column null rates, Markdown & table output).
  - `fix` (dry-run by default; `--apply` atomically strips UTF-8 BOM, normalizes CRLF to LF, removes blank lines and optional `--dedupe-jsonl` duplicates safely in binary mode).
  - `split` (zero-dependency streaming splitter for oversized `.jsonl`, `.csv`, and `.tsv` files by `--max-lines` or `--max-mb`, preserving CSV/TSV headers on every shard).
  - `upload` (preflight → TOCTOU snapshot → offset-indexed concurrent upload → verify, with `--skip-unchanged`, `--state-file` / `--resume` crash-safe atomic state persistence, `--workers`, `--upload-workers`, `--branch`, `--exclude`, and `--receipt`).
  - `sync` (Terraform-style `ADD / UPDATE / SKIP / REMOTE_ONLY` diff plan with `--format table`, atomic TOCTOU snapshot isolation, `--upload-workers`, `--apply`, and `--receipt`).
  - `pull` (guarded incremental remote dataset pull with LFS-pointer blocking, same-origin credential-safe `download_url` fetching, collision-free atomic temp writes, symlink-escape blocking, `as_completed` concurrent progress + ETA, and Git blob SHA-1 verification).
  - `diff` (parallel-hashed comparison of any two dataset directories or `dataset.lock.json` snapshots with signed byte deltas).
  - `ls` (list remote dataset files and Git blob SHAs with `--prefix` and `--format table`).
  - `verify` (concurrent post-hoc audit of remote files and `.gitattributes`).
  - `lock` (generate and verify cryptographic `dataset.lock.json` files using single-pass O(1)-memory streaming dual hashing with `--workers`, locally or zero-download against remote repositories via `--remote`).
  - `clean` (manifest-authorized prefix and backslash cleanup).
  - `init-card` (automated Dataset Card `README.md` generator with real file inventory and sample schema detection).
  - `doctor` (environment, config, token, endpoint, and optional `--repo-id` probe).
  - `completion` (`bash`, `zsh`, and `powershell` completion scripts).
- Native `.pre-commit-hooks.yaml` for running `aistudio-guard check --deep` and `fix --apply` in Git pre-commit workflows.
- High-concurrency & resilience networking:
  - `HTTPAdapter` connection pooling (`pool_maxsize=32`), connect/read timeout splitting (`(min(15s, timeout), timeout)`), bounded jittered exponential backoff, and thread-safe shared `_RateLimitGate` so one worker's `HTTP 429` pauses sibling workers.
  - RFC 7231 HTTP-date & numeric `Retry-After` parsing with `nan`/`inf` rejection, strict JSON-dict payload validation, and cyclic directory traversal protection in `list_repo_file_entries()`.
  - Adaptive write retry with idempotent Git blob SHA-1 recovery and O(1)-memory streaming `git_blob_sha_file()` / `dual_hash_file()`.
- Security boundary hardening:
  - Conflict-aware transactional rollback of `.gitattributes` (skips rollback on `HTTP 409`/`422` to avoid clobbering concurrent commits) and UTF-8 BOM + quoted-pattern LFS rule matching.
  - Constant-time `hmac.compare_digest()` manifest verification, 16 MiB manifest DoS cap, and symlink rejection across manifest, lockfile, upload state, pull, fix, redact, and transform operations.
  - Mandatory secret redaction across human stdout, stderr, and JSON `errors`.
- Policy-as-Code quality gates in `.aistudio-guard.toml` (`fail_on_warning`, `min_audit_score`, `upload_workers`), structured `--json` `Report.data` payloads across analytical subcommands, and CLI subcommand typo suggestions (`difflib`).
- Full `GuardClient` Python SDK parity, `SECURITY.md`, `CONTRIBUTING.md`, `docs/architecture.md`, opt-in `@pytest.mark.live` integration test fixture, and bilingual documentation (`README.md` + `README_EN.md`).

### Changed

- `scripts/upload_real_files.py` is now a thin compatibility shim; all legacy flags
  and the tab-separated output protocol are unchanged.
- Documentation (`README.md`, `README_EN.md`) uses PyPI-safe absolute asset URLs.
