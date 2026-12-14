# Architecture & Contracts

## Module Map (`src/aistudio_dataset_guard/`)

39 modules across five layers:

| Layer | Modules | Responsibility |
| --- | --- | --- |
| **CLI & UX** | `cli.py`, `_cli_common.py`, `_cli_legacy.py`, `_cli_remote.py`, `_cli_audit.py`, `_cli_prep.py`, `formatting.py`, `reporters.py`, `models.py`, `ci_comment.py` | Thin `cli.py` entry facade delegating to 5 cohesive internal command modules covering 22 subcommands and legacy flag compatibility, `difflib` typo suggestions, `--json` single-document reporter with secret redaction, table/ETA formatting, shell completions, and zero-dependency GitHub Actions PR comment / Step Summary renderer |
| **SDK & Engine** | `sdk.py`, `engine.py` | High-level `GuardClient` programmatic API with TOCTOU snapshot isolation and concurrent operations; unified snapshot-bound upload & sync execution engine with 16 MiB bounded-memory pre-staging + prefix-verified on-demand streaming and structured `telemetry` |
| **Transport** | `client.py`, `config.py`, `paths.py` | Pooled `requests.Session` (`pool_maxsize=32`), adaptive retry with `Retry-After` and idempotent SHA-1 recovery, strict forward-slash path normalization, remote directory-tree index (`list_repo_tree_index`), AIMD `AdaptiveConcurrencyController` with a 64 MiB in-flight byte budget, throttle telemetry, and shared `_RateLimitGate` |
| **Safety & Integrity** | `snapshot.py`, `manifest.py`, `lfs.py`, `verifier.py`, `cleanup.py`, `receipt.py` | Single-`lstat` symlink/reparse & `os.scandir` snapshot binding, two-phase SHA-256 manifests, `.gitattributes` LFS-rule guard, post-upload verification, `dataset.lock.json`, resumable state files, persistent SQLite WAL upload state session (`open_upload_state_writer`), and global verifiable SQLite digest cache (`--cache-file` / `LocalDigestCache`) |
| **Data Prep & Audit** | `inspector.py`, `validators.py`, `leakage.py`, `quality.py`, `archives.py`, `regression.py`, `parquet_io.py`, `security.py`, `sanitizer.py`, `profiler.py`, `transform.py`, `pipeline.py`, `sarif.py`, `lifecycle.py`, `ignore.py` | Deep health checks, SFT/DPO/OpenAI-Tools schema presets & multimodal reference/header validation, cross-split exact/SimHash near-duplicate leakage & benchmark contamination detection with SQLite spill-to-disk, streaming quality degradation probes, BiDi/zero-width poisoning & secret/PII scan/redaction, streaming `.jsonl.gz` & WebDataset archive inspection, incremental audit baseline regression diffing, optional `pyarrow` streaming Parquet inspect/profile/scan/convert, streaming `.jsonl.gz`/text BOM/CRLF/dedupe fixes, sharding, conversion & sampling, JSONL corpus filtering, single-pass 0–100 readiness audit (HTML/SARIF), declarative pipeline, incremental `pull`/`diff`, Policy-as-Code `.aistudio-guard.toml` |

## Deterministic Exit Code Contract

| Code | Category | Meaning |
| --- | --- | --- |
| `0` | — | Success |
| `1` | `remote` / `error` | Remote API, network, or unexpected I/O failure |
| `2` | `usage` | Invalid CLI arguments, unknown command, or missing required parameter |
| `10` | `preflight` | Local/remote preflight failure, secret/PII exposure, or policy gate rejection |
| `20` | `verification` | Post-upload size/LFS/pointer verification or lockfile drift failure |
| `30` | `snapshot_drift` | Local file changed during TOCTOU snapshot validation |
| `40` | `manifest_auth` | Missing, tampered, or mismatched SHA-256 authorization manifest |

## `--json` Output Contract

When `--json` is supplied, stdout emits **exactly one** JSON object; progress and diagnostics go to stderr:

```json
{
  "tool": "aistudio-dataset-guard",
  "version": "1.6.1",
  "status": "ok",
  "code": 0,
  "category": null,
  "errors": [],
  "artifacts": [],
  "digests": [],
  "events": [],
  "data": {}
}
```

`data` is included on analytical commands (`audit`, `stats`, `diff`, `filter`, `pipeline`, `check`, `scan`, `split`, `pull`, `convert`, `sample`) and omitted when unset.
