"""Dataset sanitizer (auto-fix BOM, CRLF, JSONL duplicates) and streaming file splitter."""

from __future__ import annotations

import csv
import hashlib
import io
import os
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from . import config, snapshot
from .exceptions import UsageError, die
from .inspector import open_bound_file

TEXT_FIX_EXTENSIONS = frozenset(
    {".jsonl", ".json", ".csv", ".tsv", ".txt", ".md", ".yaml", ".yml"}
)
UTF8_BOM = b"\xef\xbb\xbf"
DEFAULT_SPLIT_MAX_BYTES = 45 * 1024 * 1024  # 45 MiB (safely under 50 MiB warning threshold)


config.ensure_csv_field_size_limit()


def _csv_row_bytes(row: list[str], delimiter: str) -> bytes:
    buffer = io.StringIO(newline="")
    csv.writer(buffer, delimiter=delimiter, lineterminator="\n").writerow(row)
    return buffer.getvalue().encode("utf-8")


@dataclass
class FixItem:
    """Result of inspecting or repairing a single dataset file."""

    path: str
    changes: list[str] = field(default_factory=list)
    bytes_before: int = 0
    bytes_after: int = 0
    applied: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "changes": list(self.changes),
            "bytesBefore": self.bytes_before,
            "bytesAfter": self.bytes_after,
            "applied": self.applied,
        }


def _looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def fix_dataset_files(
    files: list[tuple[Path, str]],
    *,
    strip_bom: bool = True,
    normalize_lf: bool = True,
    strip_blank_jsonl: bool = True,
    dedupe_jsonl: bool = False,
    apply: bool = False,
) -> list[FixItem]:
    """Inspect and optionally repair common dataset hygiene issues atomically in-place.

    Default ``apply=False`` performs a non-destructive dry-run preview.
    Only known text/data extensions are touched; binary files are skipped.
    Writes use binary mode with LF line endings via atomic replace so Windows never re-introduces CRLF.
    """

    results: list[FixItem] = []
    for local_path, repo_path in files:
        suffix = local_path.suffix.lower()
        if suffix not in TEXT_FIX_EXTENSIONS:
            continue
        if repo_path.rsplit("/", 1)[-1] in {".gitattributes", "dataset.lock.json"}:
            continue
        if apply and local_path.is_symlink():
            die(
                f"Refusing to modify dataset file through symbolic link: {local_path}",
                error=UsageError,
            )
        local_path = snapshot.validate_local_upload_file(local_path)

        bytes_before = 0
        bytes_after = 0
        crlf_count = 0
        has_cr = False
        has_bom = False
        blanks_removed = 0
        dupes_removed = 0
        reconstructed_bytes = 0
        jsonl_valid_utf8 = True
        seen_hashes: set[bytes] = set()
        process_jsonl = suffix == ".jsonl" and (strip_blank_jsonl or dedupe_jsonl)

        with open_bound_file(local_path, partial(local_path.open, "rb")) as handle:
            head = handle.read(8192)
            if not head or _looks_binary(head):
                continue
            has_bom = strip_bom and head.startswith(UTF8_BOM)
            handle.seek(0)
            for raw_line in handle:
                bytes_before += len(raw_line)
                if has_bom:
                    raw_line = raw_line[len(UTF8_BOM) :]
                    has_bom = False
                if normalize_lf:
                    crlf_count += raw_line.count(b"\r\n")
                    has_cr = has_cr or b"\r" in raw_line
                    raw_line = raw_line.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                bytes_after += len(raw_line)
                if not process_jsonl or not jsonl_valid_utf8:
                    continue
                try:
                    text = raw_line.decode("utf-8")
                except UnicodeDecodeError:
                    jsonl_valid_utf8 = False
                    continue
                for line in text.splitlines():
                    stripped = line.strip()
                    if not stripped and strip_blank_jsonl:
                        blanks_removed += 1
                        continue
                    if stripped and dedupe_jsonl:
                        digest = hashlib.sha256(stripped.encode("utf-8")).digest()
                        if digest in seen_hashes:
                            dupes_removed += 1
                            continue
                        seen_hashes.add(digest)
                    reconstructed_bytes += len(line.encode("utf-8")) + 1

        strip_bom_changed = strip_bom and head.startswith(UTF8_BOM)
        if not jsonl_valid_utf8:
            blanks_removed = 0
            dupes_removed = 0
        elif blanks_removed or dupes_removed:
            bytes_after = reconstructed_bytes

        changes: list[str] = []
        if strip_bom_changed:
            changes.append("strip_utf8_bom")
        if normalize_lf and has_cr:
            changes.append(f"normalize_lf({crlf_count or 'cr'})")
        if blanks_removed:
            changes.append(f"strip_blank_lines({blanks_removed})")
        if dupes_removed:
            changes.append(f"dedupe_jsonl({dupes_removed})")

        if changes:
            item = FixItem(
                path=repo_path,
                changes=changes,
                bytes_before=bytes_before,
                bytes_after=bytes_after,
                applied=False,
            )
            if apply:
                if local_path.is_symlink():
                    die(
                        f"Refusing to modify dataset file through symbolic link: {local_path}",
                        error=UsageError,
                    )
                tmp_path: Path | None = None
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=local_path.parent,
                        prefix=f".{local_path.name}.",
                        suffix=".tmp",
                        delete=False,
                    ) as dst:
                        tmp_path = Path(dst.name)
                        written = 0
                        with open_bound_file(local_path, partial(local_path.open, "rb")) as src:
                            first_line = True
                            write_jsonl_records = process_jsonl and jsonl_valid_utf8 and (
                                blanks_removed > 0 or dupes_removed > 0
                            )
                            write_hashes: set[bytes] = set()
                            for raw_line in src:
                                if first_line and strip_bom_changed:
                                    raw_line = raw_line[len(UTF8_BOM) :]
                                first_line = False
                                if write_jsonl_records:
                                    for line in raw_line.decode("utf-8").splitlines():
                                        stripped = line.strip()
                                        if not stripped and strip_blank_jsonl:
                                            continue
                                        if stripped and dedupe_jsonl:
                                            digest = hashlib.sha256(stripped.encode("utf-8")).digest()
                                            if digest in write_hashes:
                                                continue
                                            write_hashes.add(digest)
                                        encoded = line.encode("utf-8") + b"\n"
                                        dst.write(encoded)
                                        written += len(encoded)
                                else:
                                    if normalize_lf:
                                        raw_line = raw_line.replace(b"\r\n", b"\n").replace(
                                            b"\r", b"\n"
                                        )
                                    dst.write(raw_line)
                                    written += len(raw_line)
                        dst.flush()
                    item.bytes_after = written
                    os.replace(tmp_path, local_path)
                    tmp_path = None
                finally:
                    if tmp_path is not None:
                        tmp_path.unlink(missing_ok=True)
                item.applied = True
            results.append(item)

    return results


def split_dataset_file(
    input_path: Path,
    *,
    output_dir: Path | None = None,
    max_lines: int | None = None,
    max_bytes: int | None = None,
    prefix: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Stream-split a large ``.jsonl``, ``.csv``, or ``.tsv`` file into upload-friendly shards.

    For CSV/TSV files, the header row is automatically preserved at the top of every shard.
    """

    resolved_in = snapshot.validate_local_upload_file(input_path)
    suffix = resolved_in.suffix.lower()
    if suffix not in {".jsonl", ".csv", ".tsv"}:
        die(
            f"Unsupported file format for split: {resolved_in.name} (supported: .jsonl, .csv, .tsv).",
            error=UsageError,
        )
    if max_lines is not None and max_lines <= 0:
        die("--max-lines must be a positive integer.", error=UsageError)
    if max_bytes is not None and max_bytes <= 0:
        die("--max-mb / max_bytes must be positive.", error=UsageError)
    if max_lines is None and max_bytes is None:
        max_bytes = DEFAULT_SPLIT_MAX_BYTES

    if output_dir is not None and output_dir.is_symlink():
        die(f"Output directory cannot be a symbolic link: {output_dir}", error=UsageError)
    target_dir = (
        output_dir.resolve()
        if output_dir is not None
        else (resolved_in.parent / f"{resolved_in.stem}_shards").resolve()
    )
    shard_prefix = (prefix or resolved_in.stem).strip()
    if (
        not shard_prefix
        or shard_prefix in {".", ".."}
        or "/" in shard_prefix
        or "\\" in shard_prefix
        or ".." in shard_prefix
    ):
        die(f"Invalid shard prefix: {shard_prefix!r}", error=UsageError)

    is_tabular = suffix in {".csv", ".tsv"}
    shards: list[dict[str, Any]] = []
    total_records = 0

    if not dry_run:
        target_dir.mkdir(parents=True, exist_ok=True)

    with ExitStack() as stack:
        shard_index = 0
        shard_records = 0
        shard_bytes = 0
        out_handle = None
        current_path: Path | None = None

        def _close_shard() -> None:
            nonlocal out_handle, shard_records, shard_bytes, current_path
            if out_handle is not None:
                out_handle.close()
                out_handle = None
            if current_path is not None and shard_records > 0:
                shards.append(
                    {
                        "path": str(current_path),
                        "name": current_path.name,
                        "records": shard_records,
                        "bytes": shard_bytes,
                    }
                )
            shard_records = 0
            shard_bytes = 0
            current_path = None

        def _open_next_shard() -> None:
            nonlocal shard_index, out_handle, shard_bytes, current_path
            shard_index += 1
            current_path = target_dir / f"{shard_prefix}-part-{shard_index:04d}{suffix}"
            if not dry_run:
                out_handle = current_path.open("wb")
            if header_bytes:
                if out_handle is not None:
                    out_handle.write(header_bytes)
                shard_bytes = len(header_bytes)
            else:
                shard_bytes = 0

        try:
            header_bytes = b""
            records: Iterator[bytes]
            if is_tabular:
                delimiter = "\t" if suffix == ".tsv" else ","
                src_text = stack.enter_context(
                    resolved_in.open("r", encoding="utf-8-sig", newline="")
                )
                reader = csv.reader(src_text, delimiter=delimiter)
                header_row = next(reader, None)
                if header_row is None:
                    die(f"Input file is empty: {resolved_in}", error=UsageError)
                header_bytes = _csv_row_bytes(header_row, delimiter)
                records = (_csv_row_bytes(row, delimiter) for row in reader if row)
            else:
                src_binary = stack.enter_context(resolved_in.open("rb"))
                records = iter(src_binary)

            for raw_line in records:
                if not raw_line.strip():
                    continue
                if is_tabular:
                    line = raw_line
                else:
                    line = raw_line.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                    if not line.endswith(b"\n"):
                        line += b"\n"

                need_new = current_path is None
                if not need_new and max_lines is not None and shard_records >= max_lines:
                    need_new = True
                if (
                    not need_new
                    and max_bytes is not None
                    and shard_records > 0
                    and (shard_bytes + len(line)) > max_bytes
                ):
                    need_new = True

                if need_new:
                    _close_shard()
                    _open_next_shard()

                if out_handle is not None:
                    out_handle.write(line)
                shard_bytes += len(line)
                shard_records += 1
                total_records += 1
        except (UnicodeDecodeError, csv.Error) as exc:
            _close_shard()
            if not dry_run:
                for created in shards:
                    Path(created["path"]).unlink(missing_ok=True)
            die(f"Malformed tabular file {resolved_in.name}: {exc}", error=UsageError)
        finally:
            _close_shard()

    return {
        "input": str(resolved_in),
        "outputDir": str(target_dir),
        "format": suffix.lstrip("."),
        "totalRecords": total_records,
        "shardCount": len(shards),
        "shards": shards,
        "dryRun": dry_run,
    }
