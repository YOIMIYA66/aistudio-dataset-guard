"""Local dataset preparation CLI subcommands: init, lock, init-card, fix, split, convert, sample, filter, completion."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from . import (
    __version__,
    config,
    formatting,
    ignore,
    inspector,
    paths,
    receipt,
    reporters,
    sanitizer,
    transform,
)
from ._cli_common import _collect_files
from .exceptions import PreflightError, UsageError, VerificationError, die


def _cmd_init(rest: list[str]) -> None:
    """Scaffold .aistudio-guard.toml and .guardignore in a dataset directory."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard init",
        description="Create starter .aistudio-guard.toml and .guardignore files.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Target directory (default: current directory)")
    parser.add_argument("--repo-id", required=True, help="AI Studio dataset repo_id (Owner/repo)")
    parser.add_argument("--branch", default=config.default_branch())
    parser.add_argument("--workers", type=int, default=config.DEFAULT_WORKERS)
    parser.add_argument("--force", action="store_true", help="Overwrite existing config files")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    cfg_path, ignore_path = ignore.scaffold_project_files(
        Path(args.path),
        repo_id=args.repo_id,
        branch=args.branch,
        workers=args.workers,
        force=args.force,
    )
    reporters.line(f"INIT_CONFIG\t{cfg_path}")
    reporters.line(f"INIT_IGNORE\t{ignore_path}")


def _cmd_lock(rest: list[str]) -> None:
    """Generate or verify a cryptographic dataset.lock.json (locally or against remote repo)."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard lock",
        description="Create or verify a cryptographic dataset.lock.json file.",
    )
    parser.add_argument("path", nargs="?", help="Local dataset directory (optional when using --verify --remote)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", help="Write a new dataset.lock.json to this path")
    mode.add_argument("--verify", help="Verify local directory (or remote repo with --remote) against this lockfile")
    parser.add_argument(
        "--remote",
        action="store_true",
        help="Verify remote AI Studio repository Git blob SHAs against --verify lockfile without downloading",
    )
    parser.add_argument("--repo-id")
    parser.add_argument("--branch")
    parser.add_argument("--workers", type=int, help="Concurrent hashing workers for lockfile creation")
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--force", action="store_true", help="Allow overwriting --output")
    parser.add_argument(
        "--cache-file",
        help="Optional SQLite (.sqlite3/.db) verifiable digest cache to accelerate repeated lock/verify runs",
    )
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    if args.remote and not args.verify:
        die("--remote is only valid with --verify.", error=UsageError)
    if args.remote and args.cache_file:
        die("--cache-file is not used by remote lockfile verification.", error=UsageError)

    cache_path = receipt.validate_digest_cache_path(Path(args.cache_file)) if args.cache_file else None

    start_dir = Path(args.path) if args.path and Path(args.path).exists() else None
    proj = ignore.load_project_config(start_dir)

    if args.remote:
        lock_payload = receipt.load_receipt(Path(args.verify))
        repo_id = args.repo_id or lock_payload.get("repoId") or proj.repo_id
        if not repo_id:
            die("--repo-id is required when lockfile does not record repoId.", error=UsageError)
        paths.normalize_repo_id(repo_id)
        branch = args.branch or lock_payload.get("branch") or proj.branch or config.default_branch()
        token = config.token_from_env()
        drifts = receipt.verify_remote_against_lock(repo_id, token, lock_payload, branch=branch)
        for drift in drifts:
            reporters.line(f"LOCK_DRIFT\t{drift['kind']}\t{drift['path']}\t{drift['detail']}")
        if drifts:
            die(f"Remote lockfile verification detected {len(drifts)} drift(s).", error=VerificationError)
        reporters.line(f"LOCK_REMOTE_OK\t{len(lock_payload['files'])} remote file(s) match lockfile")
        return

    if not args.path:
        die("Provide a local dataset directory path.", error=UsageError)

    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, None, excludes=excludes)

    if args.output:
        repo_id = args.repo_id or proj.repo_id
        branch = args.branch or proj.branch or config.default_branch()
        workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
        dataset_root = Path(args.path) if Path(args.path).is_dir() else None

        def _build_payload(digest_cache: receipt.LocalDigestCache | None) -> dict[str, Any]:
            return receipt.build_receipt(
                files,
                repo_id=repo_id,
                branch=branch,
                tool_version=__version__,
                workers=workers,
                exclude_path=Path(args.output),
                digest_cache=digest_cache,
            )

        if cache_path is not None:
            with receipt.open_digest_cache(cache_path, dataset_root=dataset_root) as digest_cache:
                payload = _build_payload(digest_cache)
        else:
            payload = _build_payload(None)
        resolved, digest = receipt.write_receipt(Path(args.output), payload, force=args.force)
        reporters.line(f"LOCK_WRITTEN\t{resolved}\tfiles={payload['fileCount']}")
        reporters.line(f"LOCK_SHA256\t{digest}")
        return

    lock_payload = receipt.load_receipt(Path(args.verify))
    workers = max(1, args.workers or proj.workers or config.DEFAULT_WORKERS)
    dataset_root = Path(args.path) if Path(args.path).is_dir() else None
    if cache_path is not None:
        with receipt.open_digest_cache(cache_path, dataset_root=dataset_root) as digest_cache:
            drifts = receipt.verify_against_lock(
                files,
                lock_payload,
                lock_file_path=Path(args.verify),
                workers=workers,
                digest_cache=digest_cache,
            )
    else:
        drifts = receipt.verify_against_lock(
            files,
            lock_payload,
            lock_file_path=Path(args.verify),
            workers=workers,
        )
    for drift in drifts:
        reporters.line(f"LOCK_DRIFT\t{drift['kind']}\t{drift['path']}\t{drift['detail']}")
    if drifts:
        die(f"Lockfile verification detected {len(drifts)} drift(s).", error=VerificationError)
    reporters.line(f"LOCK_OK\t{len(files)} file(s) match lockfile")


def _cmd_init_card(rest: list[str]) -> None:
    """Generate a Dataset Card README.md from a local dataset directory."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard init-card",
        description="Scan a local dataset directory and generate a structured Dataset Card README.md.",
    )
    parser.add_argument("path", help="Local dataset directory to scan")
    parser.add_argument("--repo-id", help="Optional AI Studio repo_id to embed in the card")
    parser.add_argument("--name", help="Dataset display name (defaults to repo or folder name)")
    parser.add_argument(
        "--output",
        help="Write the generated README to this file path (prints to stdout if omitted)",
    )
    parser.add_argument(
        "--force", action="store_true", help="Allow overwriting an existing --output file"
    )
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    repo_id = args.repo_id or proj.repo_id
    root = Path(args.path).resolve()
    out_path = Path(args.output).resolve() if args.output else root / "README.md"
    excludes = list(proj.ignore) + list(args.exclude or [])
    card = inspector.generate_dataset_card(
        Path(args.path),
        repo_id=repo_id,
        name=args.name,
        excludes=excludes,
        exclude_paths={out_path, root / "dataset.lock.json"},
    )
    if args.output:
        if out_path.exists() and not args.force:
            die(
                f"Refusing to overwrite existing file: {out_path}. Pass --force to replace it.",
                error=PreflightError,
            )
        paths.atomic_write_bytes(out_path, card.encode("utf-8"))
        reporters.line(f"CARD_WRITTEN\t{out_path}\t{len(card.encode('utf-8'))} bytes")
    else:
        if reporters.json_mode():
            reporters.line(f"CARD_GENERATED\tbytes={len(card.encode('utf-8'))}")
        else:
            print(card, end="")


def _cmd_fix(rest: list[str]) -> None:
    """Auto-fix common dataset hygiene issues (BOM, CRLF, JSONL blank lines/duplicates)."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard fix",
        description="Inspect and optionally repair UTF-8 BOM, CRLF endings, and JSONL duplicates.",
    )
    parser.add_argument("path", help="Local dataset directory or file to inspect/repair")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write fixes in-place (default is dry-run preview without modifying files)",
    )
    parser.add_argument(
        "--no-strip-bom",
        action="store_true",
        help="Do not strip UTF-8 BOM headers",
    )
    parser.add_argument(
        "--no-normalize-lf",
        action="store_true",
        help="Do not convert CRLF/CR line endings to LF",
    )
    parser.add_argument(
        "--keep-blank-jsonl",
        action="store_true",
        help="Keep empty/whitespace-only lines in .jsonl files",
    )
    parser.add_argument(
        "--dedupe-jsonl",
        action="store_true",
        help="Remove exact duplicate lines in .jsonl files (preserving first occurrence)",
    )
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    proj = ignore.load_project_config(Path(args.path) if Path(args.path).exists() else None)
    excludes = list(proj.ignore) + list(args.exclude or [])
    files = _collect_files(args.path, None, excludes=excludes)
    items = sanitizer.fix_dataset_files(
        files,
        strip_bom=not args.no_strip_bom,
        normalize_lf=not args.no_normalize_lf,
        strip_blank_jsonl=not args.keep_blank_jsonl,
        dedupe_jsonl=args.dedupe_jsonl,
        apply=args.apply,
    )
    mode_tag = "FIX_APPLIED" if args.apply else "FIX_WOULD_APPLY"
    if args.format == "table" and not reporters.json_mode() and items:
        rows = [
            (
                "APPLIED" if item.applied else "DRY_RUN",
                item.path,
                ", ".join(item.changes),
                f"{item.bytes_before} -> {item.bytes_after}",
            )
            for item in items
        ]
        print(formatting.render_table(("STATUS", "PATH", "CHANGES", "BYTES"), rows))
    else:
        for item in items:
            reporters.line(
                f"{mode_tag}\t{item.path}\t{','.join(item.changes)}\t"
                f"{item.bytes_before}->{item.bytes_after}"
            )
    if not items:
        reporters.line("FIX_OK\tno changes needed")
    elif not args.apply:
        reporters.line(f"FIX_DRY_RUN\t{len(items)} file(s) would be updated. Re-run with --apply.")


def _cmd_split(rest: list[str]) -> None:
    """Stream-split a large JSONL, CSV, or TSV file into upload-friendly shards."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard split",
        description="Split a large .jsonl, .csv, or .tsv file into smaller shards (preserving CSV/TSV headers).",
    )
    parser.add_argument("path", help="Local .jsonl, .csv, or .tsv file to split")
    parser.add_argument("--output-dir", help="Directory to write shards into")
    parser.add_argument("--max-lines", type=int, help="Maximum data records per shard")
    parser.add_argument("--max-mb", type=float, help="Approximate maximum shard size in MiB")
    parser.add_argument("--prefix", help="Filename prefix for shards (defaults to input stem)")
    parser.add_argument("--dry-run", action="store_true", help="Compute shard plan without writing files")
    parser.add_argument("--format", choices=("tab", "table"), default="tab")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    max_bytes: int | None = None
    if args.max_mb is not None:
        if args.max_mb <= 0:
            die("--max-mb must be positive.", error=UsageError)
        max_bytes = max(1, int(args.max_mb * 1024 * 1024))

    result = sanitizer.split_dataset_file(
        Path(args.path),
        output_dir=Path(args.output_dir) if args.output_dir else None,
        max_lines=args.max_lines,
        max_bytes=max_bytes,
        prefix=args.prefix,
        dry_run=args.dry_run,
    )
    reporters.set_data(result)
    reporters.line(
        f"SPLIT_SUMMARY\tformat={result['format']}\trecords={result['totalRecords']}\t"
        f"shards={result['shardCount']}\toutput_dir={result['outputDir']}"
    )
    shards = result["shards"]
    if args.format == "table" and not reporters.json_mode() and shards:
        rows = [
            (s["name"], str(s["records"]), formatting.human_bytes(s["bytes"]))
            for s in shards
        ]
        print(formatting.render_table(("SHARD", "RECORDS", "SIZE"), rows))
    else:
        tag = "SPLIT_WOULD_WRITE" if args.dry_run else "SPLIT_SHARD"
        for shard in shards:
            reporters.line(
                f"{tag}\t{shard['path']}\trecords={shard['records']}\tbytes={shard['bytes']}"
            )


def _cmd_convert(rest: list[str]) -> None:
    """Convert dataset files between JSONL, CSV, TSV, OpenAI chat, and ShareGPT formats."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard convert",
        description="Convert between JSONL, JSON, CSV, TSV, OpenAI chat JSONL, and ShareGPT JSONL.",
    )
    parser.add_argument("path", help="Input dataset file (.jsonl, .json, .csv, .tsv, .parquet)")
    parser.add_argument("--output", required=True, help="Output file path")
    parser.add_argument(
        "--to",
        required=True,
        choices=("jsonl", "csv", "tsv", "openai", "sharegpt", "parquet"),
        help="Target dataset format",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing output file")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    res = transform.convert_dataset_file(
        Path(args.path), Path(args.output), target_format=args.to, force=args.force
    )
    reporters.set_data(res)
    reporters.line(
        f"CONVERT_OK\t{res['output']}\tformat={res['targetFormat']}\t"
        f"records={res['records']}\tbytes={res['bytes']}"
    )


def _cmd_sample(rest: list[str]) -> None:
    """Deterministically sample or train/val split a JSONL, CSV, or TSV file."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard sample",
        description="Deterministically sample or split a .jsonl, .csv, or .tsv file into train/val.",
    )
    parser.add_argument("path", help="Input .jsonl, .csv, or .tsv file")
    parser.add_argument("--output", required=True, help="Output path for sampled/train file")
    parser.add_argument("--n", type=int, help="Exact number of records to sample")
    parser.add_argument("--ratio", type=float, help="Fraction of records to sample in (0, 1]")
    parser.add_argument("--val-ratio", type=float, help="Split out this fraction into --val-output")
    parser.add_argument("--val-output", help="Optional output path for validation split")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing output files")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    res = transform.sample_dataset_file(
        Path(args.path),
        Path(args.output),
        n=args.n,
        ratio=args.ratio,
        seed=args.seed,
        val_output=Path(args.val_output) if args.val_output else None,
        val_ratio=args.val_ratio,
        force=args.force,
    )
    reporters.set_data(res)
    reporters.line(
        f"SAMPLE_OK\t{res['output']}\twritten={res['writtenRecords']}\t"
        f"total={res['totalRecords']}\tseed={res['seed']}"
    )
    if res["valOutput"]:
        reporters.line(f"SAMPLE_VAL\t{res['valOutput']}\trecords={res['valRecords']}")


def _cmd_filter(rest: list[str]) -> None:
    """Stream-filter a JSONL corpus by validity, schema keys, text length, and normalized near-dedupe."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard filter",
        description="Clean and filter a JSONL LLM corpus without external dependencies.",
    )
    parser.add_argument("path", help="Input .jsonl file")
    parser.add_argument("--output", required=True, help="Output filtered .jsonl file")
    parser.add_argument("--min-chars", type=int, help="Minimum extracted text length in characters")
    parser.add_argument("--max-chars", type=int, help="Maximum extracted text length in characters")
    parser.add_argument("--require-keys", help="Comma-separated required non-empty JSON keys")
    parser.add_argument(
        "--dedupe-normalized",
        action="store_true",
        help="Remove near-duplicate rows ignoring case, whitespace, and punctuation differences",
    )
    parser.add_argument("--strict-json", action="store_true", help="Fail instead of dropping invalid JSONL lines")
    parser.add_argument("--force", action="store_true", help="Overwrite existing output file")
    parser.add_argument("--json", action="store_true", help="Emit one JSON report on stdout")
    args = parser.parse_args(rest)
    if args.json:
        reporters.set_json_mode(True)

    req_keys = [k.strip() for k in (args.require_keys or "").split(",") if k.strip()] or None
    res = transform.filter_jsonl_file(
        Path(args.path),
        Path(args.output),
        min_chars=args.min_chars,
        max_chars=args.max_chars,
        require_keys=req_keys,
        dedupe_normalized=args.dedupe_normalized,
        drop_invalid=not args.strict_json,
        force=args.force,
    )
    reporters.set_data(res)
    reporters.line(
        f"FILTER_OK\t{res['output']}\tkept={res['kept']}/{res['total']}\t"
        f"retention={res['retentionRatio'] * 100:.1f}%\tdropped_invalid={res['droppedInvalid']}\t"
        f"dropped_schema={res['droppedSchema']}\tdropped_length={res['droppedLength']}\t"
        f"dropped_dupe={res['droppedDuplicate']}"
    )


def _cmd_completion(rest: list[str]) -> None:
    """Output shell completion script for bash, zsh, or powershell."""

    parser = argparse.ArgumentParser(
        prog="aistudio-guard completion",
        description="Generate shell completion script for bash, zsh, or powershell.",
    )
    parser.add_argument("shell", choices=("bash", "zsh", "powershell"))
    args = parser.parse_args(rest)
    print(formatting.generate_completion(args.shell), end="")
