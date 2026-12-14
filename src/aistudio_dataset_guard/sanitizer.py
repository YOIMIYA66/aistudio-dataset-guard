"""Dataset sanitizer (auto-fix BOM, CRLF, JSONL duplicates) and streaming file splitter."""

from __future__ import annotations

import contextlib
import csv
import gzip
import hashlib
import io
import itertools
import os
import tempfile
import zlib
from collections.abc import Generator, Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import IO, Any, cast

from . import config, snapshot
from .exceptions import UsageError, die
from .inspector import open_bound_file

TEXT_FIX_EXTENSIONS = frozenset(
    {".jsonl", ".json", ".csv", ".tsv", ".txt", ".md", ".yaml", ".yml"}
)
UTF8_BOM = b"\xef\xbb\xbf"
DEFAULT_SPLIT_MAX_BYTES = 45 * 1024 * 1024  # 45 MiB (safely under 50 MiB warning threshold)

MAX_GZIP_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # matches archives.DEFAULT_MAX_DECOMPRESSED_BYTES
_GZIP_STREAM_ERRORS = (gzip.BadGzipFile, EOFError, OSError, zlib.error)
_STREAM_CHUNK_BYTES = 64 * 1024
_MAX_LINE_BYTES = 16 * 1024 * 1024


config.ensure_csv_field_size_limit()


def _is_jsonl_gz(path: Path) -> bool:
    """Return True for gzip-compressed JSONL paths (``.jsonl.gz``, case-insensitive)."""

    return path.name.lower().endswith(".jsonl.gz")


def _split_stem(path: Path) -> str:
    name = path.name
    if name.lower().endswith(".jsonl.gz"):
        return name[: -len(".jsonl.gz")]
    return path.stem


def _iter_gzip_chunks(local_path: Path) -> Generator[bytes, None, None]:
    """Stream-decompress a bound ``.jsonl.gz`` file under the bomb cap and corruption guard."""

    total = 0
    try:
        with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            with gzip.GzipFile(filename="", fileobj=handle, mode="rb") as stream:
                while True:
                    chunk = stream.read(_STREAM_CHUNK_BYTES)
                    if not chunk:
                        return
                    total += len(chunk)
                    if total > MAX_GZIP_DECOMPRESSED_BYTES:
                        die(
                            f"Decompressed size of {local_path.name} exceeds the "
                            f"{MAX_GZIP_DECOMPRESSED_BYTES} byte safety budget.",
                            error=UsageError,
                        )
                    yield chunk
    except _GZIP_STREAM_ERRORS as exc:
        die(f"Corrupt or truncated gzip stream {local_path.name}: {exc}", error=UsageError)


def _iter_gzip_raw_lines(local_path: Path) -> Generator[bytes, None, None]:
    """Yield decompressed lines with trailing newlines preserved, bounded by ``_MAX_LINE_BYTES``."""

    pending = b""
    for chunk in _iter_gzip_chunks(local_path):
        if len(pending) >= _MAX_LINE_BYTES:
            yield pending
            pending = b""
        *lines, pending = (pending + chunk).split(b"\n")
        for line in lines:
            yield line + b"\n"
    if pending:
        yield pending


@dataclass
class _Scan:
    bytes_before: int = 0
    bytes_after: int = 0
    crlf_count: int = 0
    has_cr: bool = False
    has_bom: bool = False
    blanks_removed: int = 0
    dupes_removed: int = 0
    reconstructed_bytes: int = 0
    valid_utf8: bool = True


def _scan_jsonlish(
    lines: Iterable[bytes],
    *,
    strip_bom: bool,
    normalize_lf: bool,
    strip_blank_jsonl: bool,
    dedupe_jsonl: bool,
    process_jsonl: bool,
) -> _Scan:
    scan = _Scan()
    seen: set[bytes] = set()
    first = True
    for raw_line in lines:
        scan.bytes_before += len(raw_line)
        if first and strip_bom and raw_line.startswith(UTF8_BOM):
            scan.has_bom = True
            raw_line = raw_line[len(UTF8_BOM) :]
        first = False
        if normalize_lf:
            scan.crlf_count += raw_line.count(b"\r\n")
            scan.has_cr = scan.has_cr or b"\r" in raw_line
            raw_line = raw_line.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        scan.bytes_after += len(raw_line)
        if not process_jsonl or not scan.valid_utf8:
            continue
        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            scan.valid_utf8 = False
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped and strip_blank_jsonl:
                scan.blanks_removed += 1
                continue
            if stripped and dedupe_jsonl:
                digest = hashlib.sha256(stripped.encode("utf-8")).digest()
                if digest in seen:
                    scan.dupes_removed += 1
                    continue
                seen.add(digest)
            scan.reconstructed_bytes += len(line.encode("utf-8")) + 1
    return scan


def _write_fixed_lines(
    dst: IO[bytes],
    lines: Iterable[bytes],
    *,
    strip_bom_changed: bool,
    normalize_lf: bool,
    strip_blank_jsonl: bool,
    dedupe_jsonl: bool,
    process_jsonl: bool,
    valid_utf8: bool,
    blanks_removed: int,
    dupes_removed: int,
) -> int:
    """Write sanitized lines and return the uncompressed byte count written."""

    write_jsonl_records = process_jsonl and valid_utf8 and (blanks_removed > 0 or dupes_removed > 0)
    write_hashes: set[bytes] = set()
    written = 0
    first_line = True
    for raw_line in lines:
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
                raw_line = raw_line.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            dst.write(raw_line)
            written += len(raw_line)
    return written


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


def _apply_plain_fix(
    local_path: Path,
    *,
    strip_bom_changed: bool,
    normalize_lf: bool,
    strip_blank_jsonl: bool,
    dedupe_jsonl: bool,
    process_jsonl: bool,
    valid_utf8: bool,
    blanks_removed: int,
    dupes_removed: int,
) -> int:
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
            with open_bound_file(local_path, partial(local_path.open, "rb")) as src:
                written = _write_fixed_lines(
                    dst,
                    src,
                    strip_bom_changed=strip_bom_changed,
                    normalize_lf=normalize_lf,
                    strip_blank_jsonl=strip_blank_jsonl,
                    dedupe_jsonl=dedupe_jsonl,
                    process_jsonl=process_jsonl,
                    valid_utf8=valid_utf8,
                    blanks_removed=blanks_removed,
                    dupes_removed=dupes_removed,
                )
        os.replace(tmp_path, local_path)
        tmp_path = None
        return written
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _apply_gzip_fix(
    local_path: Path,
    *,
    strip_bom_changed: bool,
    normalize_lf: bool,
    strip_blank_jsonl: bool,
    dedupe_jsonl: bool,
    process_jsonl: bool,
    valid_utf8: bool,
    blanks_removed: int,
    dupes_removed: int,
) -> int:
    handle = tempfile.NamedTemporaryFile(
        mode="wb",
        dir=local_path.parent,
        prefix=f".{local_path.name}.",
        suffix=".tmp",
        delete=False,
    )
    tmp_path: Path | None = Path(handle.name)
    try:
        with gzip.GzipFile(filename="", fileobj=handle, mode="wb", mtime=0) as stream:
            written = _write_fixed_lines(
                cast(IO[bytes], stream),
                _iter_gzip_raw_lines(local_path),
                strip_bom_changed=strip_bom_changed,
                normalize_lf=normalize_lf,
                strip_blank_jsonl=strip_blank_jsonl,
                dedupe_jsonl=dedupe_jsonl,
                process_jsonl=process_jsonl,
                valid_utf8=valid_utf8,
                blanks_removed=blanks_removed,
                dupes_removed=dupes_removed,
            )
        handle.flush()
        handle.close()
        assert tmp_path is not None
        os.replace(tmp_path, local_path)
        tmp_path = None
        return written
    finally:
        with suppress(OSError):
            handle.close()
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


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
        is_gz = _is_jsonl_gz(local_path)
        suffix = local_path.suffix.lower()
        if not is_gz and suffix not in TEXT_FIX_EXTENSIONS:
            continue
        if repo_path.rsplit("/", 1)[-1] in {".gitattributes", "dataset.lock.json"}:
            continue
        if apply and local_path.is_symlink():
            die(
                f"Refusing to modify dataset file through symbolic link: {local_path}",
                error=UsageError,
            )
        local_path = snapshot.validate_local_upload_file(local_path)

        process_jsonl = (is_gz or suffix == ".jsonl") and (strip_blank_jsonl or dedupe_jsonl)

        if is_gz:
            gz_lines = _iter_gzip_raw_lines(local_path)
            first = next(gz_lines, None)
            if first is None or _looks_binary(first):
                continue
            scan = _scan_jsonlish(
                itertools.chain((first,), gz_lines),
                strip_bom=strip_bom,
                normalize_lf=normalize_lf,
                strip_blank_jsonl=strip_blank_jsonl,
                dedupe_jsonl=dedupe_jsonl,
                process_jsonl=process_jsonl,
            )
        else:
            with open_bound_file(local_path, partial(local_path.open, "rb")) as handle:
                head = handle.read(8192)
                if not head or _looks_binary(head):
                    continue
                handle.seek(0)
                scan = _scan_jsonlish(
                    handle,
                    strip_bom=strip_bom,
                    normalize_lf=normalize_lf,
                    strip_blank_jsonl=strip_blank_jsonl,
                    dedupe_jsonl=dedupe_jsonl,
                    process_jsonl=process_jsonl,
                )

        strip_bom_changed = scan.has_bom
        blanks_removed = scan.blanks_removed
        dupes_removed = scan.dupes_removed
        bytes_after = scan.bytes_after
        if not scan.valid_utf8:
            blanks_removed = 0
            dupes_removed = 0
        elif blanks_removed or dupes_removed:
            bytes_after = scan.reconstructed_bytes

        changes: list[str] = []
        if strip_bom_changed:
            changes.append("strip_utf8_bom")
        if normalize_lf and scan.has_cr:
            changes.append(f"normalize_lf({scan.crlf_count or 'cr'})")
        if blanks_removed:
            changes.append(f"strip_blank_lines({blanks_removed})")
        if dupes_removed:
            changes.append(f"dedupe_jsonl({dupes_removed})")

        if changes:
            item = FixItem(
                path=repo_path,
                changes=changes,
                bytes_before=scan.bytes_before,
                bytes_after=bytes_after,
                applied=False,
            )
            if apply:
                if local_path.is_symlink():
                    die(
                        f"Refusing to modify dataset file through symbolic link: {local_path}",
                        error=UsageError,
                    )
                fix_kwargs: dict[str, Any] = {
                    "strip_bom_changed": strip_bom_changed,
                    "normalize_lf": normalize_lf,
                    "strip_blank_jsonl": strip_blank_jsonl,
                    "dedupe_jsonl": dedupe_jsonl,
                    "process_jsonl": process_jsonl,
                    "valid_utf8": scan.valid_utf8,
                    "blanks_removed": blanks_removed,
                    "dupes_removed": dupes_removed,
                }
                if is_gz:
                    item.bytes_after = _apply_gzip_fix(local_path, **fix_kwargs)
                else:
                    item.bytes_after = _apply_plain_fix(local_path, **fix_kwargs)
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
    """Stream-split a large ``.jsonl``, ``.jsonl.gz``, ``.csv``, or ``.tsv`` file into shards.

    For CSV/TSV files, the header row is automatically preserved at the top of every shard.
    ``max_bytes`` bounds the uncompressed record payload per shard so that ``.jsonl.gz``
    shard sizes stay predictable; shard ``bytes`` are reported uncompressed for that reason.
    """

    resolved_in = snapshot.validate_local_upload_file(input_path)
    suffix = resolved_in.suffix.lower()
    is_gz = _is_jsonl_gz(resolved_in)
    if not is_gz and suffix not in {".jsonl", ".csv", ".tsv"}:
        die(
            f"Unsupported file format for split: {resolved_in.name} "
            f"(supported: .jsonl, .jsonl.gz, .csv, .tsv).",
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
    default_stem = _split_stem(resolved_in)
    target_dir = (
        output_dir.resolve()
        if output_dir is not None
        else (resolved_in.parent / f"{default_stem}_shards").resolve()
    )
    shard_prefix = (prefix or default_stem).strip()
    if (
        not shard_prefix
        or shard_prefix in {".", ".."}
        or "/" in shard_prefix
        or "\\" in shard_prefix
        or ".." in shard_prefix
    ):
        die(f"Invalid shard prefix: {shard_prefix!r}", error=UsageError)

    is_tabular = not is_gz and suffix in {".csv", ".tsv"}
    shards: list[dict[str, Any]] = []
    total_records = 0

    if not dry_run:
        target_dir.mkdir(parents=True, exist_ok=True)

    with contextlib.ExitStack() as stack:
        shard_index = 0
        shard_records = 0
        shard_bytes = 0
        out_handle: IO[bytes] | None = None
        shard_raw: IO[bytes] | None = None
        shard_tmp: Path | None = None
        current_path: Path | None = None
        failed = False
        header_bytes = b""

        def _close_shard(commit: bool = True) -> None:
            nonlocal out_handle, shard_raw, shard_tmp, current_path, shard_records, shard_bytes
            if out_handle is not None:
                out_handle.close()
                out_handle = None
            if shard_raw is not None:
                shard_raw.close()
                shard_raw = None
            if shard_tmp is not None:
                if commit and current_path is not None and shard_records > 0:
                    os.replace(shard_tmp, current_path)
                else:
                    shard_tmp.unlink(missing_ok=True)
                shard_tmp = None
            elif not commit and current_path is not None and not dry_run:
                # Plain shards write straight to their final path; drop the partial file on error.
                current_path.unlink(missing_ok=True)
            if commit and current_path is not None and shard_records > 0:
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
            nonlocal shard_index, out_handle, shard_raw, shard_tmp, shard_bytes, current_path
            shard_index += 1
            if is_gz:
                current_path = target_dir / f"{shard_prefix}_part{shard_index:04d}.jsonl.gz"
            else:
                current_path = target_dir / f"{shard_prefix}-part-{shard_index:04d}{suffix}"
            if not dry_run:
                if is_gz:
                    raw = tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=target_dir,
                        prefix=f".{current_path.name}.",
                        suffix=".tmp",
                        delete=False,
                    )
                    shard_raw = raw
                    shard_tmp = Path(raw.name)
                    out_handle = cast(
                        IO[bytes],
                        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0),
                    )
                else:
                    out_handle = current_path.open("wb")
                if header_bytes and out_handle is not None:
                    out_handle.write(header_bytes)
            shard_bytes = len(header_bytes) if header_bytes else 0

        def _unlink_created() -> None:
            if dry_run:
                return
            for created in shards:
                Path(created["path"]).unlink(missing_ok=True)

        try:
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
            elif is_gz:
                records = stack.enter_context(contextlib.closing(_iter_gzip_raw_lines(resolved_in)))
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
            failed = True
            _close_shard(commit=False)
            _unlink_created()
            die(f"Malformed tabular file {resolved_in.name}: {exc}", error=UsageError)
        except BaseException:
            failed = True
            _close_shard(commit=False)
            _unlink_created()
            raise
        finally:
            _close_shard(commit=not failed)

    return {
        "input": str(resolved_in),
        "outputDir": str(target_dir),
        "format": "jsonl.gz" if is_gz else suffix.lstrip("."),
        "totalRecords": total_records,
        "shardCount": len(shards),
        "shards": shards,
        "dryRun": dry_run,
    }
