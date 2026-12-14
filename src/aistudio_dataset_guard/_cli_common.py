"""Shared constants and helpers for the CLI command modules."""

from __future__ import annotations

import json
from pathlib import Path

from . import (
    __version__,
    client,
    config,
    ignore,
    models,
    paths,
    reporters,
    snapshot,
)
from .exceptions import UsageError, die

SUBCOMMANDS = (
    "init",
    "audit",
    "pipeline",
    "check",
    "scan",
    "stats",
    "fix",
    "filter",
    "split",
    "convert",
    "sample",
    "upload",
    "verify",
    "sync",
    "pull",
    "diff",
    "ls",
    "clean",
    "lock",
    "init-card",
    "doctor",
    "completion",
)

TOP_LEVEL_HELP = """\
usage: aistudio-guard [--json] [--version] <command> [options]
       aistudio-guard --repo-id OWNER/REPO [--local-dir DIR | --local-file FILE] [legacy options]

Safety-first dataset upload guard for Baidu AI Studio dataset repositories.

commands:
  init        Scaffold .aistudio-guard.toml and .guardignore in a dataset directory
  audit       All-in-one 0-100 readiness score + self-contained --html & --sarif report
  pipeline    Run a declarative fail-fast preparation pipeline (--steps fix,scan,check,lock)
  check       Read-only preflight (LFS pointers, --deep health check, --sarif, remote conflicts)
  scan        Scan and optionally --redact leaked API keys, tokens, emails, phones and IDs
  stats       Deep ML dataset profile (records, duplicates, token estimate, CSV null rates)
  fix         Auto-fix UTF-8 BOM, CRLF endings, blank lines and JSONL duplicates (--apply)
  filter      Stream-filter JSONL corpus by length, required keys and normalized near-dedupe
  split       Stream-split large JSONL/CSV/TSV files into upload-friendly shards
  convert     Convert between JSONL, CSV, TSV, OpenAI chat JSONL and ShareGPT JSONL
  sample      Deterministically sample or train/val split JSONL, CSV or TSV files
  upload      Preflight, snapshot, upload (--skip-unchanged / --workers / --receipt) and verify
  verify      Post-hoc concurrent audit of remote file sizes, is_lfs flags and .gitattributes
  sync        Terraform-style diff plan (ADD / UPDATE / SKIP / REMOTE_ONLY) with --apply
  pull        Incrementally pull remote dataset with LFS-pointer blocking and SHA check
  diff        Compare two dataset directories or dataset.lock.json snapshots
  ls          List remote dataset files and Git blob SHAs without downloading
  clean       Manifest-authorized remote cleanup (--prefix or --backslash; requires --apply)
  lock        Generate or verify a cryptographic dataset.lock.json for reproducible releases
  init-card   Generate a Dataset Card README.md with real file inventory and schema sample
  doctor      Environment, token, endpoint and optional --repo-id health check
  completion  Output shell completion script (bash, zsh, powershell)

global options:
  --json      Emit exactly one machine-readable JSON report on stdout (diagnostics go to stderr)
  -V, --version
              Show package version and exit
  -h, --help  Show this help message and exit

Project defaults can be stored in .aistudio-guard.toml or [tool.aistudio-guard] in pyproject.toml.
Run `aistudio-guard <command> --help` for subcommand options.
Legacy single-script flags (`--repo-id ... --local-dir ...`) remain fully supported.
"""


def _write_remote_file(
    repo_id: str,
    repo_path: str,
    data: bytes,
    token: str,
    message: str,
    *,
    authorized_remote_sha: str | None,
    branch: str,
) -> None:
    if branch == config.DEFAULT_BRANCH:
        client.write_file(
            repo_id,
            repo_path,
            data,
            token,
            message,
            authorized_remote_sha=authorized_remote_sha,
        )
    else:
        client.write_file(
            repo_id,
            repo_path,
            data,
            token,
            message,
            authorized_remote_sha=authorized_remote_sha,
            branch=branch,
        )


def _emit_report(code: int, category: str | None = None, message: str | None = None) -> None:
    """Print the machine-readable report when ``--json`` is active."""

    if not reporters.json_mode():
        return
    safe_errors = [reporters.redact(message)] if message else []
    report = models.Report(
        tool="aistudio-dataset-guard",
        version=__version__,
        status="ok" if code == 0 else "error",
        code=code,
        category=category,
        errors=safe_errors,
        artifacts=reporters.artifacts(),
        digests=reporters.digests(),
        events=reporters.events(),
        data=reporters.data(),
    )
    print(json.dumps(report.as_dict(), ensure_ascii=False, sort_keys=True))


def _collect_files(
    path: str,
    path_in_repo: str | None,
    *,
    excludes: list[str] | None = None,
) -> list[tuple[Path, str]]:
    """Bind local sources, apply .guardignore/exclude filters, and pair with repo paths."""

    candidate = Path(path)
    if candidate.exists() and not candidate.is_symlink() and candidate.is_dir():
        root = snapshot.validate_local_upload_root(candidate)
        files = snapshot.iter_files(root)
        patterns = list(excludes or []) + ignore.load_guardignore(root)
        if patterns:
            files, ignored_paths = ignore.filter_files(files, patterns)
            for ignored_path in ignored_paths:
                reporters.line(f"IGNORED\t{ignored_path}")
        return files
    local = snapshot.validate_local_upload_file(candidate)
    target = paths.normalize_repo_path(path_in_repo or local.name)
    if not target:
        die("Upload target path cannot be empty.", error=UsageError)
    return [(local, target)]


def _resolve_repo_id(cli_repo_id: str | None, proj: ignore.ProjectConfig) -> str:
    resolved = cli_repo_id or proj.repo_id
    if not resolved:
        die(
            "--repo-id is required (pass --repo-id or configure repo_id in .aistudio-guard.toml).",
            error=UsageError,
        )
    return resolved
