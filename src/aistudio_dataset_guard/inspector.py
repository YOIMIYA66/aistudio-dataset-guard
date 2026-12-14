"""Deep dataset health inspection, sync planning, and dataset card generation."""

from __future__ import annotations

import codecs
import contextlib
import csv
import gzip
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Collection, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import IO, Any

from . import (
    client,
    config,
    formatting,
    ignore,
    lfs,
    models,
    parquet_io,
    paths,
    receipt,
    security,
    snapshot,
    validators,
)
from .exceptions import SnapshotDriftError, UsageError, die

TEXT_EXTENSIONS = frozenset({".jsonl", ".json", ".csv", ".tsv", ".txt", ".md"})


config.ensure_csv_field_size_limit()


_SAMPLE_STRING_LIMIT = 512


def _safe_sample_text(value: str) -> str:
    redacted = security.redact_text(value)
    if len(redacted) > _SAMPLE_STRING_LIMIT:
        return redacted[:_SAMPLE_STRING_LIMIT] + "...[truncated]"
    return redacted


def _safe_sample_value(value: Any) -> Any:
    if isinstance(value, str):
        return _safe_sample_text(value)
    if isinstance(value, list):
        return [_safe_sample_value(item) for item in value]
    if isinstance(value, dict):
        return {_safe_sample_text(str(key)): _safe_sample_value(item) for key, item in value.items()}
    return value


_UTF8_CHUNK_BYTES = 64 * 1024
# str.splitlines() treated a lone CR as a record separator; keep CR-only files valid while streaming.
_LONE_CR_RE = re.compile(rb"\r(?!\n)")


def _invalid_utf8_finding(repo_path: str, exc: UnicodeDecodeError) -> models.HealthFinding:
    return models.HealthFinding(
        path=repo_path,
        severity="error",
        code="invalid_utf8",
        message=f"invalid UTF-8 encoding in {repo_path}: {exc}",
    )


@contextlib.contextmanager
def open_bound_file(local_path: Path, opener: Callable[[], IO[Any]]) -> Iterator[IO[Any]]:
    """Stream a snapshot-bound source with the identity, link, and drift checks of a verified read."""

    snapshot.read_bound_prefix(local_path, 0)
    try:
        handle = opener()
    except OSError as exc:
        die(f"Unable to read the bound local upload source {local_path}: {exc}", error=SnapshotDriftError)
    with handle:
        snapshot.read_bound_prefix(local_path, 0)
        opened = os.fstat(handle.fileno())
        current = local_path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or not os.path.samestat(opened, current)
        ):
            die(
                f"Local upload source identity changed while opening it: {local_path}",
                error=SnapshotDriftError,
            )
        yield handle
        opened_after = os.fstat(handle.fileno())
        current_after = local_path.lstat()
        if (
            opened_after.st_ctime_ns != opened.st_ctime_ns
            or opened_after.st_mtime_ns != opened.st_mtime_ns
            or opened_after.st_size != opened.st_size
            or not os.path.samestat(opened_after, current_after)
        ):
            die(
                f"Local upload source changed while it was being read: {local_path}",
                error=SnapshotDriftError,
            )
    snapshot.read_bound_prefix(local_path, 0)


def _inspect_jsonl(local_path: Path, repo_path: str) -> list[models.HealthFinding]:
    has_bom = False
    has_crlf = False
    non_empty = 0
    duplicates = 0
    seen_hashes: set[bytes] = set()
    invalid: models.HealthFinding | None = None
    invalid_utf8: UnicodeDecodeError | None = None
    lineno = 0
    file_offset = 0
    with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
        for raw_line in handle:
            has_crlf = has_crlf or b"\r\n" in raw_line
            line_cursor = file_offset
            file_offset += len(raw_line)
            segments = _LONE_CR_RE.split(raw_line)
            for seg_idx, segment in enumerate(segments):
                if seg_idx > 0:
                    line_cursor += 1
                seg_start = line_cursor
                line_cursor += len(segment)
                lineno += 1
                if lineno == 1:
                    while segment.startswith(client.UTF8_BOM):
                        has_bom = True
                        seg_start += len(client.UTF8_BOM)
                        segment = segment[len(client.UTF8_BOM) :]
                try:
                    stripped = segment.decode("utf-8").strip()
                except UnicodeDecodeError as exc:
                    invalid_utf8 = UnicodeDecodeError(
                        exc.encoding,
                        exc.object,
                        seg_start + exc.start,
                        seg_start + exc.end,
                        exc.reason,
                    )
                    break
                # The whole-file scan still saw later CRLFs and UTF-8, so keep reading after bad JSON.
                if invalid is not None or not stripped:
                    continue
                non_empty += 1
                try:
                    json.loads(stripped)
                except json.JSONDecodeError as exc:
                    invalid = models.HealthFinding(
                        path=repo_path,
                        severity="error",
                        code="invalid_jsonl",
                        message=f"invalid JSONL in {repo_path} at line {lineno}: {exc.msg}",
                    )
                    continue
                record_hash = hashlib.sha256(stripped.encode("utf-8")).digest()
                if record_hash in seen_hashes:
                    duplicates += 1
                else:
                    seen_hashes.add(record_hash)
            if invalid_utf8 is not None:
                break
    if invalid_utf8 is not None:
        return [_invalid_utf8_finding(repo_path, invalid_utf8)]

    findings: list[models.HealthFinding] = []
    if has_bom:
        findings.append(
            models.HealthFinding(
                path=repo_path,
                severity="warning",
                code="utf8_bom",
                message=f"JSONL file starts with UTF-8 BOM which may break some trainers: {repo_path}",
            )
        )
    if has_crlf:
        findings.append(
            models.HealthFinding(
                path=repo_path,
                severity="warning",
                code="crlf_line_endings",
                message=f"JSONL file uses CRLF line endings; prefer LF for Linux training jobs: {repo_path}",
            )
        )
    if invalid is not None:
        findings.append(invalid)
    if non_empty == 0:
        findings.append(
            models.HealthFinding(
                path=repo_path,
                severity="error",
                code="empty_jsonl",
                message=f"JSONL file contains no records: {repo_path}",
            )
        )
    elif duplicates > 0:
        findings.append(
            models.HealthFinding(
                path=repo_path,
                severity="warning",
                code="duplicate_jsonl_records",
                message=f"JSONL file contains {duplicates} exact duplicate record(s): {repo_path}",
            )
        )
    return findings


def _inspect_csv(local_path: Path, repo_path: str) -> list[models.HealthFinding]:
    config.ensure_csv_field_size_limit()
    expected_cols: int | None = None
    mismatch: models.HealthFinding | None = None
    try:
        with open_bound_file(
            local_path, lambda: local_path.open("r", encoding="utf-8-sig", newline="")
        ) as handle:
            for lineno, row in enumerate(csv.reader(handle), start=1):
                if expected_cols is None:
                    expected_cols = len(row)
                elif mismatch is None and row and len(row) != expected_cols:
                    mismatch = models.HealthFinding(
                        path=repo_path,
                        severity="error",
                        code="csv_column_mismatch",
                        message=(
                            f"CSV column mismatch in {repo_path} at line {lineno}: "
                            f"expected {expected_cols} column(s), found {len(row)}"
                        ),
                    )
    except UnicodeDecodeError as exc:
        return [_invalid_utf8_finding(repo_path, exc)]
    except csv.Error as exc:
        return [
            models.HealthFinding(
                path=repo_path,
                severity="error",
                code="invalid_csv",
                message=f"malformed CSV in {repo_path}: {exc}",
            )
        ]
    return [mismatch] if mismatch is not None else []


def _inspect_json(local_path: Path, repo_path: str) -> list[models.HealthFinding]:
    try:
        with open_bound_file(local_path, lambda: local_path.open("r", encoding="utf-8")) as handle:
            json.load(handle)
    except UnicodeDecodeError as exc:
        return [_invalid_utf8_finding(repo_path, exc)]
    except json.JSONDecodeError as exc:
        return [
            models.HealthFinding(
                path=repo_path,
                severity="error",
                code="invalid_json",
                message=f"invalid JSON in {repo_path}: {exc.msg} (line {exc.lineno})",
            )
        ]
    return []


def _inspect_plain_text(local_path: Path, repo_path: str) -> list[models.HealthFinding]:
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            for chunk in iter(lambda: handle.read(_UTF8_CHUNK_BYTES), b""):
                decoder.decode(chunk)
        decoder.decode(b"", final=True)
    except UnicodeDecodeError as exc:
        return [_invalid_utf8_finding(repo_path, exc)]
    return []


def inspect_local_files(
    files: list[tuple[Path, str]],
    *,
    deep: bool = False,
    large_file_bytes: int = config.LARGE_FILE_WARN_BYTES,
    schema: str | None = None,
    check_media: bool = False,
    check_leakage: bool = False,
    near_leakage: bool = False,
    near_threshold: int = 3,
    benchmark: Path | None = None,
    check_quality: bool = False,
) -> list[models.HealthFinding]:
    """Inspect bound local files for LFS pointers, config hazards, and optional deep integrity."""

    findings: list[models.HealthFinding] = []
    for local_path, repo_path in files:
        if repo_path.rsplit("/", 1)[-1] == ".gitattributes":
            findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity="error",
                    code="config_target",
                    message=(
                        f"repository configuration is not an ordinary upload target: {repo_path}"
                    ),
                )
            )
            continue

        head = snapshot.read_bound_prefix(local_path, 512)
        if lfs.is_lfs_pointer(head.decode("utf-8", errors="replace")):
            findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity="error",
                    code="lfs_pointer",
                    message=f"local file looks like a Git LFS pointer: {repo_path}",
                )
            )

        if not deep:
            continue

        size = local_path.stat().st_size
        if size == 0:
            findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity="error",
                    code="empty_file",
                    message=f"local file is empty (0 bytes): {repo_path}",
                )
            )
            continue

        if size > large_file_bytes:
            findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity="warning",
                    code="large_file",
                    message=(
                        f"local file exceeds {formatting.human_bytes(large_file_bytes)} "
                        f"({formatting.human_bytes(size)}) and may hit contents API limits: {repo_path}"
                    ),
                )
            )

        if "\\" in repo_path:
            findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity="error",
                    code="backslash_path",
                    message=f"path contains backslash separator: {repo_path}",
                )
            )

        from . import archives

        ext = Path(repo_path).suffix.lower()
        if archives.is_compressed_jsonl(repo_path):
            findings.extend(archives.inspect_compressed_jsonl(local_path, repo_path))
        elif archives.is_webdataset_tar(repo_path):
            findings.extend(archives.inspect_webdataset_tar(local_path, repo_path))
        elif ext == ".jsonl":
            findings.extend(_inspect_jsonl(local_path, repo_path))
        elif ext == ".csv":
            findings.extend(_inspect_csv(local_path, repo_path))
        elif ext == ".json":
            findings.extend(_inspect_json(local_path, repo_path))
        elif ext == ".parquet":
            findings.extend(parquet_io.inspect_parquet_file(local_path, repo_path))
        elif ext in TEXT_EXTENSIONS:
            findings.extend(_inspect_plain_text(local_path, repo_path))
    if schema is not None:
        normalized_schema = validators.validate_schema_name(schema)
        if normalized_schema is not None:
            findings.extend(validators.validate_dataset_schema(files, schema=normalized_schema))
    if check_media:
        findings.extend(validators.validate_multimodal_references(files))
    if check_leakage or near_leakage or benchmark is not None:
        from . import leakage

        benchmark_files = leakage.collect_benchmark_files(benchmark) if benchmark is not None else None
        findings.extend(
            leakage.leakage_to_findings(
                leakage.detect_split_leakage(
                    files,
                    near_duplicate=near_leakage,
                    near_threshold=near_threshold,
                    benchmark_files=benchmark_files,
                    multimodal_aware=check_media,
                )
            )
        )
    if check_quality:
        from . import quality

        findings.extend(quality.quality_to_findings(quality.analyze_dataset_quality(files)))
    return findings


def build_sync_plan(
    repo_id: str,
    token: str,
    files: list[tuple[Path, str]],
    *,
    branch: str = config.DEFAULT_BRANCH,
    workers: int = config.DEFAULT_WORKERS,
    digest_cache: receipt.LocalDigestCache | None = None,
) -> models.SyncPlan:
    """Compare bound local files against remote repository contents using Git blob SHAs."""

    normalized_repo = paths.normalize_repo_id(repo_id)
    remote_entries = (
        client.list_repo_file_entries(normalized_repo, token)
        if branch == config.DEFAULT_BRANCH
        else client.list_repo_file_entries(normalized_repo, token, branch=branch)
    )
    remote_map = {entry["path"]: entry["sha"] for entry in remote_entries}

    def _hash_one(item: tuple[Path, str]) -> tuple[str, str, int]:
        local_path, repo_path = item
        if digest_cache is not None:
            size, _sha256, local_sha = digest_cache.get_or_compute(local_path)
            return repo_path, local_sha, size
        size = local_path.stat().st_size
        return repo_path, client.git_blob_sha_file(local_path), size

    if workers > 1 and len(files) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(files))) as pool:
            local_hashes = list(pool.map(_hash_one, files))
    else:
        local_hashes = [_hash_one(item) for item in files]

    items: list[models.SyncItem] = []
    seen_local: set[str] = set()
    for repo_path, local_sha, size in local_hashes:
        seen_local.add(repo_path)
        remote_sha = remote_map.get(repo_path)
        if remote_sha is None:
            action = "add"
        elif remote_sha == local_sha:
            action = "skip"
        else:
            action = "update"
        items.append(
            models.SyncItem(
                path=repo_path,
                action=action,
                local_sha=local_sha,
                remote_sha=remote_sha,
                size=size,
            )
        )

    for remote_path in sorted(remote_map):
        if remote_path not in seen_local:
            items.append(
                models.SyncItem(
                    path=remote_path,
                    action="remote_only",
                    local_sha=None,
                    remote_sha=remote_map[remote_path],
                    size=None,
                )
            )

    return models.SyncPlan(repo_id=normalized_repo, branch=branch, items=items)


def _infer_usage(repo_path: str) -> str:
    lower = repo_path.lower()
    if "train" in lower:
        return "training"
    if any(key in lower for key in ("dev", "val", "valid")):
        return "validation"
    if "test" in lower:
        return "evaluation"
    if lower.endswith("readme.md"):
        return "documentation"
    return "dataset"


_JSON_INLINE_PARSE_LIMIT_BYTES = 64 * 1024 * 1024


def _count_jsonl_stream(handle: IO[str]) -> tuple[str, dict[str, Any] | None]:
    rows = 0
    sample: dict[str, Any] | None = None
    first_line = True
    for line in handle:
        if first_line:
            first_line = False
            line = line.lstrip("\ufeff")
        stripped = line.strip()
        if not stripped:
            continue
        rows += 1
        if sample is None:
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                sample = parsed
    return str(rows), sample


def _count_csv_stream(handle: IO[str], *, delimiter: str = ",") -> tuple[str, None]:
    row_count = 0
    for _row in csv.reader(handle, delimiter=delimiter):
        row_count += 1
    return str(max(row_count - 1, 0)), None


def _count_rows_and_sample(local_path: Path, ext: str) -> tuple[str, dict[str, Any] | None]:
    try:
        if ext == ".jsonl":
            with local_path.open("r", encoding="utf-8", errors="strict") as handle:
                return _count_jsonl_stream(handle)
        if local_path.name.lower().endswith(".jsonl.gz"):
            with gzip.open(local_path, "rt", encoding="utf-8", errors="strict") as handle:
                return _count_jsonl_stream(handle)
        if ext in (".csv", ".tsv"):
            with local_path.open("r", encoding="utf-8", newline="") as handle:
                return _count_csv_stream(handle, delimiter="\t" if ext == ".tsv" else ",")
    except (UnicodeDecodeError, OSError):
        return "-", None
    except csv.Error:
        return "-", None

    if ext == ".json":
        if local_path.stat().st_size > _JSON_INLINE_PARSE_LIMIT_BYTES:
            return "-", None
        try:
            with local_path.open("r", encoding="utf-8") as handle:
                parsed = json.load(handle)
        except (UnicodeDecodeError, json.JSONDecodeError, OSError):
            return "-", None
        if isinstance(parsed, list):
            first = parsed[0] if parsed and isinstance(parsed[0], dict) else None
            return str(len(parsed)), first
        if isinstance(parsed, dict):
            return "1", parsed
    return "-", None


def generate_dataset_card(
    local_dir: Path,
    *,
    repo_id: str | None = None,
    name: str | None = None,
    files: list[tuple[Path, str]] | None = None,
    excludes: Sequence[str] | None = None,
    exclude_paths: Collection[Path] | None = None,
) -> str:
    """Scan a local dataset directory and render a structured Markdown Dataset Card."""

    root = snapshot.validate_local_upload_root(local_dir)
    if files is not None:
        selected = list(files)
    else:
        selected = snapshot.iter_files(root)
        patterns = list(excludes or []) + ignore.load_guardignore(root)
        if patterns:
            selected, _ignored = ignore.filter_files(selected, patterns)
    if exclude_paths:
        resolved_excludes = {path.resolve() for path in exclude_paths}
        selected = [
            (local_path, repo_path)
            for local_path, repo_path in selected
            if local_path.resolve() not in resolved_excludes
        ]
    if not selected:
        die(f"No files found in directory: {root}", error=UsageError)

    dataset_name = name or (repo_id.split("/", 1)[1] if repo_id and "/" in repo_id else root.name)
    repo_label = paths.normalize_repo_id(repo_id) if repo_id else "OWNER/REPO"

    total_bytes = 0
    inventory_rows: list[str] = []
    tree_lines: list[str] = [f"{dataset_name}/"]
    sample_schema: dict[str, Any] | None = None

    for local_path, repo_path in selected:
        size = local_path.stat().st_size
        total_bytes += size
        ext = Path(repo_path).suffix.lower()
        fmt = ext.lstrip(".").upper() if ext else "FILE"
        rows_str, sample = _count_rows_and_sample(local_path, ext)
        if sample is not None and sample_schema is None:
            sample_schema = _safe_sample_value(sample)
        usage = _infer_usage(repo_path)
        inventory_rows.append(
            f"| `{repo_path}` | {fmt} | {rows_str} | {formatting.human_bytes(size)} | {usage} |"
        )
        tree_lines.append(f"  {repo_path}")

    schema_block = (
        json.dumps(sample_schema, ensure_ascii=False, indent=2)
        if sample_schema is not None
        else '{"messages": [{"role": "user", "content": "..."}, {"role": "assistant", "content": "..."}]}'
    )

    lines = [
        f"# {dataset_name}",
        "",
        "## Overview",
        "",
        (
            f"This dataset contains {len(selected)} file(s) ({formatting.human_bytes(total_bytes)} total) "
            "prepared for AI Studio / PaddlePaddle community usage. Real files are stored "
            "directly in the dataset Git repository rather than Git LFS pointer files."
        ),
        "",
        "## Repository",
        "",
        f"- AI Studio repo_id: `{repo_label}`",
        f"- Total files: {len(selected)}",
        f"- Total size: {formatting.human_bytes(total_bytes)}",
        "",
        "## Directory Structure",
        "",
        "```text",
        *tree_lines,
        "```",
        "",
        "## File Inventory",
        "",
        "| File | Format | Rows | Size | Usage |",
        "| --- | --- | ---: | ---: | --- |",
        *inventory_rows,
        "",
        "## Format",
        "",
        "Detected sample record:",
        "",
        "```json",
        schema_block,
        "```",
        "",
        "## Pre-upload Verification Checklist",
        "",
        "These checks have not been executed against the remote repository.",
        "",
        "| Check | Result |",
        "| --- | --- |",
        "| Remote file size equals local size | pending |",
        "| `is_lfs:false` | pending |",
        "| No Git LFS pointer text | pending |",
        "| No JSON/JSONL/CSV LFS rules in `.gitattributes` | pending |",
        "| Repository paths use forward slashes | pending |",
        "",
        "## License",
        "",
        "State the dataset license and any upstream attribution requirements.",
        "",
    ]
    return "\n".join(lines)


SKIP_UNCHANGED_MARKER = "__SKIP_UNCHANGED__"
BATCH_TREE_INDEX_THRESHOLD = 8


def precompute_local_digests(
    files: list[tuple[Path, str]],
    *,
    workers: int = 1,
    digest_cache: receipt.LocalDigestCache | None = None,
) -> dict[str, tuple[int, str, str]]:
    """Hash each bound file once, optionally in parallel."""

    def _hash_one(item: tuple[Path, str]) -> tuple[str, tuple[int, str, str]]:
        local_path, repo_path = item
        digest = (
            digest_cache.get_or_compute(local_path)
            if digest_cache is not None
            else receipt.dual_hash_file(local_path)
        )
        return repo_path, digest

    if workers > 1 and len(files) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(files))) as pool:
            hashed = list(pool.map(_hash_one, files))
    else:
        hashed = [_hash_one(item) for item in files]
    return dict(hashed)


def compute_expected_file_digests(
    files: list[tuple[Path, str]],
    *,
    cache_file: Path | None = None,
    dataset_root: Path | None = None,
    workers: int = 1,
) -> tuple[dict[str, int], dict[str, str]]:
    """Return expected remote sizes and Git blob SHAs keyed by normalized repo path."""

    normalized = [
        (local_path, paths.normalize_repo_path(repo_path)) for local_path, repo_path in files
    ]
    resolved_cache = receipt.validate_digest_cache_path(cache_file)
    if resolved_cache is not None:
        with receipt.open_digest_cache(resolved_cache, dataset_root=dataset_root) as digest_cache:
            digests = precompute_local_digests(
                normalized, workers=workers, digest_cache=digest_cache
            )
    else:
        digests = precompute_local_digests(normalized, workers=workers)
    expected_sizes = {
        repo_path: size for repo_path, (size, _sha256, _git_sha) in digests.items()
    }
    expected_shas = {
        repo_path: git_sha for repo_path, (_size, _sha256, git_sha) in digests.items()
    }
    return expected_sizes, expected_shas


def _fetch_remote_contents(repo_id: str, repo_path: str, token: str, branch: str) -> Any:
    if branch == config.DEFAULT_BRANCH:
        return client.get_contents(repo_id, repo_path, token)
    return client.get_contents(repo_id, repo_path, token, branch=branch)


def preflight_upload_targets(
    repo_id: str,
    token: str,
    files: list[tuple[Path, str]],
    overwrite_existing: bool,
    expected_remote_sha: str | None = None,
    *,
    branch: str = config.DEFAULT_BRANCH,
    workers: int = 1,
    skip_unchanged: bool = False,
    precomputed_blob_shas: dict[str, str] | None = None,
    remote_tree_index: dict[str, dict[str, Any]] | None = None,
    probe_tree_index: bool = True,
) -> dict[str, str | None]:
    """Preflight upload targets with optional concurrency, custom branch, and skip-unchanged."""

    from . import reporters
    from .exceptions import PreflightError, RemoteError

    paths.normalize_repo_id(repo_id)
    normalized_items: list[tuple[Path, str]] = []
    for local_path, raw_repo_path in files:
        repo_path = paths.normalize_repo_path(raw_repo_path)
        if not repo_path:
            die("Upload target path cannot be empty.", error=UsageError)
        if repo_path.rsplit("/", 1)[-1] == ".gitattributes":
            die(
                f"Repository configuration is not an ordinary upload target: {repo_path}. "
                "Exclude it from the upload set and use a separately approved configuration change; "
                "LFS-rule removal has its own manifest authorization flow.",
                error=PreflightError,
            )
        normalized_items.append((local_path, repo_path))

    tree_index = remote_tree_index
    if probe_tree_index and tree_index is None and len(normalized_items) >= BATCH_TREE_INDEX_THRESHOLD:
        tree_index = client.list_repo_tree_index(repo_id, token, branch=branch)
    if tree_index is not None:
        remotes: list[Any] = []
        for _local_path, repo_path in normalized_items:
            entry = tree_index.get(repo_path)
            remotes.append([entry] if entry is not None and entry.get("type") == "dir" else entry)
    elif workers > 1 and len(normalized_items) > 1:
        max_workers = min(workers, len(normalized_items))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            remotes = list(
                pool.map(
                    lambda item: _fetch_remote_contents(repo_id, item[1], token, branch),
                    normalized_items,
                )
            )
    else:
        remotes = [
            _fetch_remote_contents(repo_id, repo_path, token, branch)
            for _local_path, repo_path in normalized_items
        ]

    authorized: dict[str, str | None] = {}
    for (local_path, repo_path), current in zip(normalized_items, remotes):
        if isinstance(current, list):
            die(
                f"Remote upload target is a directory, not a file: {repo_path}",
                error=PreflightError,
            )
        if current is None:
            if expected_remote_sha is not None:
                die(
                    f"Expected remote SHA {expected_remote_sha} but target does not exist: {repo_path}",
                    error=PreflightError,
                )
            authorized[repo_path] = None
            continue

        current_sha = current.get("sha")
        if not isinstance(current_sha, str) or not current_sha.strip():
            die(f"Remote upload target has no stable SHA: {repo_path}", error=RemoteError)

        if skip_unchanged:
            local_sha = (
                precomputed_blob_shas.get(repo_path)
                if precomputed_blob_shas is not None and repo_path in precomputed_blob_shas
                else client.git_blob_sha_file(local_path)
            )
            if current_sha == local_sha:
                authorized[repo_path] = SKIP_UNCHANGED_MARKER
                reporters.line(f"SKIPPED_UNCHANGED\t{repo_path}\tsha={current_sha}")
                continue

        if not overwrite_existing:
            die(
                f"Remote upload target already exists: {repo_path} (sha={current_sha}). "
                "Re-run with --overwrite-existing only when replacing that remote file is explicitly intended.",
                error=PreflightError,
            )
        if expected_remote_sha is not None and current_sha != expected_remote_sha:
            die(
                f"Remote upload target changed: {repo_path} (expected {expected_remote_sha}, found {current_sha}).",
                error=PreflightError,
            )
        authorized[repo_path] = current_sha
        reporters.line(f"OVERWRITE_TARGET\t{repo_path}\tsha={current_sha}")
    return authorized


def resolve_resumed_skips(
    repo_id: str,
    token: str,
    candidates: list[tuple[Path, str, str]],
    *,
    branch: str = config.DEFAULT_BRANCH,
    workers: int = 1,
    remote_tree_index: dict[str, dict[str, Any]] | None = None,
    probe_tree_index: bool = True,
) -> set[str]:
    """Verify locally completed resume candidates against remote blobs; skip only verified matches."""

    if not candidates:
        return set()

    tree_index = remote_tree_index
    if probe_tree_index and tree_index is None and len(candidates) >= BATCH_TREE_INDEX_THRESHOLD:
        tree_index = client.list_repo_tree_index(repo_id, token, branch=branch)
    if tree_index is not None:
        verified_from_tree: set[str] = set()
        for local_path, repo_path, expected_blob_sha in candidates:
            entry = tree_index.get(repo_path)
            if entry is None or entry.get("type") == "dir":
                continue
            local_head = snapshot.read_bound_prefix(local_path, 1024)
            if (
                entry.get("sha") == expected_blob_sha
                and entry.get("is_lfs") is not True
                and not lfs.is_lfs_pointer(local_head.decode("utf-8", errors="replace"))
            ):
                verified_from_tree.add(repo_path)
        return verified_from_tree

    if workers > 1 and len(candidates) > 1:
        max_workers = min(workers, len(candidates))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            remotes = list(
                pool.map(
                    lambda item: _fetch_remote_contents(repo_id, item[1], token, branch),
                    candidates,
                )
            )
    else:
        remotes = [
            _fetch_remote_contents(repo_id, repo_path, token, branch)
            for _lp, repo_path, _sha in candidates
        ]

    verified_skips: set[str] = set()
    for (_local_path, repo_path, expected_blob_sha), info in zip(candidates, remotes):
        if not isinstance(info, dict):
            continue
        remote_sha = info.get("sha")
        if (
            isinstance(remote_sha, str)
            and remote_sha == expected_blob_sha
            and info.get("is_lfs") is not True
            and not lfs.is_lfs_pointer(client.decode_inline_content(info))
        ):
            verified_skips.add(repo_path)
    return verified_skips


def verify_files(
    repo_id: str,
    files: list[tuple[Path, str]],
    token: str,
    *,
    expected_sizes: dict[str, int] | None = None,
    expected_shas: dict[str, str] | None = None,
    branch: str = config.DEFAULT_BRANCH,
    workers: int = 1,
    failed_paths: list[str] | None = None,
    use_tree_index: bool = False,
) -> int:
    """Verify multiple files (concurrently when workers > 1) and return failure count."""

    from . import reporters, verifier

    if (
        use_tree_index
        and len(files) >= BATCH_TREE_INDEX_THRESHOLD
        and expected_shas is not None
        and all(repo_path in expected_shas for _local_path, repo_path in files)
        and getattr(verifier.verify_file, "__module__", "")
        == "aistudio_dataset_guard.verifier"
    ):
        tree_index = client.list_repo_tree_index(repo_id, token, branch=branch)
        if tree_index is not None:
            remaining: list[tuple[Path, str]] = []
            failures = 0
            for local_path, repo_path in files:
                expected_size = expected_sizes.get(repo_path) if expected_sizes else None
                local_size = local_path.stat().st_size if expected_size is None else expected_size
                expected_tree_sha = expected_shas[repo_path]
                entry = tree_index.get(repo_path)
                remote_size = entry.get("size") if entry is not None else None
                is_lfs = entry.get("is_lfs") if entry is not None else None
                if (
                    entry is not None
                    and entry.get("type") != "dir"
                    and entry.get("sha") == expected_tree_sha
                    and remote_size is not None
                    and remote_size == local_size
                    and is_lfs is not True
                ):
                    reporters.line(
                        f"OK\t{repo_path}\tlocal={local_size}\tremote={remote_size}"
                        f"\tis_lfs={is_lfs}\tpointer=False\tsha_match=True"
                    )
                else:
                    remaining.append((local_path, repo_path))
            if remaining:
                failures += verify_files(
                    repo_id,
                    remaining,
                    token,
                    expected_sizes=expected_sizes,
                    expected_shas=expected_shas,
                    branch=branch,
                    workers=workers,
                    failed_paths=failed_paths,
                )
            return failures

    if (workers <= 1 or len(files) <= 1) and branch == config.DEFAULT_BRANCH:
        failures = 0
        for local_path, repo_path in files:
            expected_size = expected_sizes.get(repo_path) if expected_sizes else None
            expected_sha = expected_shas.get(repo_path) if expected_shas else None
            ok = (
                verifier.verify_file(
                    repo_id,
                    local_path,
                    repo_path,
                    token,
                    expected_size=expected_size,
                    expected_sha=expected_sha,
                )
                if expected_sha is not None
                else verifier.verify_file(
                    repo_id,
                    local_path,
                    repo_path,
                    token,
                    expected_size=expected_size,
                )
            )
            if not ok:
                failures += 1
                if failed_paths is not None:
                    failed_paths.append(repo_path)
        return failures

    if workers > 1 and len(files) > 1:
        max_workers = min(workers, len(files))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            infos = list(
                pool.map(
                    lambda item: _fetch_remote_contents(repo_id, item[1], token, branch),
                    files,
                )
            )
    else:
        infos = [_fetch_remote_contents(repo_id, repo_path, token, branch) for _lp, repo_path in files]

    failures = 0
    for (local_path, repo_path), info in zip(files, infos):
        expected_size = expected_sizes.get(repo_path) if expected_sizes else None
        expected_sha = expected_shas.get(repo_path) if expected_shas else None
        if not isinstance(info, dict):
            reporters.line(f"BAD\t{repo_path}\tmissing")
            failures += 1
            if failed_paths is not None:
                failed_paths.append(repo_path)
            continue
        remote_size = info.get("size")
        local_size = local_path.stat().st_size if expected_size is None else expected_size
        pointer = lfs.is_lfs_pointer(client.decode_inline_content(info))
        is_lfs = info.get("is_lfs")
        remote_sha = info.get("sha")
        sha_ok = expected_sha is None or (
            isinstance(remote_sha, str) and bool(remote_sha) and remote_sha == expected_sha
        )
        ok = remote_size == local_size and is_lfs is False and not pointer and sha_ok
        status = "OK" if ok else "BAD"
        sha_detail = f"\tsha_match={sha_ok}" if expected_sha is not None else ""
        reporters.line(
            f"{status}\t{repo_path}\tlocal={local_size}\tremote={remote_size}\tis_lfs={is_lfs}\tpointer={pointer}{sha_detail}"
        )
        if not ok:
            failures += 1
            if failed_paths is not None:
                failed_paths.append(repo_path)
    return failures
