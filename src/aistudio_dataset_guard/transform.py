"""Zero-dependency ML dataset format converter (CSV/TSV/JSONL/OpenAI/ShareGPT) and deterministic sampler."""

from __future__ import annotations

import contextlib
import csv
import gzip
import hashlib
import io
import json
import os
import random
import re
import tempfile
import zlib
from collections.abc import Generator, Iterator
from pathlib import Path
from typing import IO, Any, cast

from . import config, parquet_io, snapshot
from .exceptions import UsageError, die
from .inspector import open_bound_file

SUPPORTED_TARGETS = frozenset({"jsonl", "csv", "tsv", "openai", "sharegpt", "parquet"})

MAX_GZIP_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # matches archives.DEFAULT_MAX_DECOMPRESSED_BYTES
_GZIP_STREAM_ERRORS = (gzip.BadGzipFile, EOFError, OSError, zlib.error)
_STREAM_CHUNK_BYTES = 64 * 1024
_MAX_LINE_BYTES = 16 * 1024 * 1024


config.ensure_csv_field_size_limit()


def _is_jsonl_gz(path: Path) -> bool:
    """Return True for gzip-compressed JSONL paths (``.jsonl.gz``, case-insensitive)."""

    return path.name.lower().endswith(".jsonl.gz")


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


def _iter_gzip_lines(local_path: Path) -> Generator[bytes, None, None]:
    """Yield newline-stripped records from a gzip stream in O(1) content memory."""

    pending = b""
    for chunk in _iter_gzip_chunks(local_path):
        if len(pending) >= _MAX_LINE_BYTES:
            yield pending
            pending = b""
        *lines, pending = (pending + chunk).split(b"\n")
        yield from lines
    if pending:
        yield pending


def _iter_gzip_record_lines(local_path: Path) -> Generator[bytes, None, None]:
    """Yield CR/LF-normalized, non-blank JSONL records from a gzip stream (no trailing newline)."""

    for physical in _iter_gzip_lines(local_path):
        for line in physical.replace(b"\r", b"\n").splitlines():
            if line.strip():
                yield line


@contextlib.contextmanager
def _atomic_output(output_path: Path, *, gzip_output: bool) -> Iterator[IO[bytes]]:
    """Write to a sibling temp file and atomically commit, optionally as deterministic gzip."""

    handle = tempfile.NamedTemporaryFile(
        mode="wb",
        dir=output_path.parent,
        prefix=f".{output_path.name}.",
        suffix=".tmp",
        delete=False,
    )
    tmp_path = Path(handle.name)
    committed = False
    try:
        if gzip_output:
            with gzip.GzipFile(filename="", fileobj=handle, mode="wb", mtime=0) as stream:
                yield cast("IO[bytes]", stream)
        else:
            yield handle
        handle.close()
        os.replace(tmp_path, output_path)
        committed = True
    finally:
        if not committed:
            with contextlib.suppress(OSError):
                handle.close()
            tmp_path.unlink(missing_ok=True)


def _csv_row_bytes(row: list[str], delimiter: str) -> bytes:
    buffer = io.StringIO(newline="")
    csv.writer(buffer, delimiter=delimiter, lineterminator="\n").writerow(row)
    return buffer.getvalue().encode("utf-8")


def _iter_records(input_path: Path) -> Generator[dict[str, Any], None, None]:
    """Yield input records one at a time so conversions run in O(1) memory."""

    suffix = input_path.suffix.lower()
    if _is_jsonl_gz(input_path):
        for idx, raw in enumerate(_iter_gzip_lines(input_path), start=1):
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                die(f"Input file {input_path.name} is not valid UTF-8: {exc}", error=UsageError)
            stripped = text.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                die(
                    f"Invalid JSONL at line {idx} of {input_path.name}: {exc}",
                    error=UsageError,
                )
            if not isinstance(obj, dict):
                die(
                    f"Expected JSON object at line {idx} of {input_path.name}.",
                    error=UsageError,
                )
            yield obj
        return
    if suffix == ".jsonl":
        try:
            with open_bound_file(
                input_path, lambda: input_path.open("r", encoding="utf-8-sig", newline="")
            ) as handle:
                for idx, line in enumerate(handle, start=1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        obj = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        die(
                            f"Invalid JSONL at line {idx} of {input_path.name}: {exc}",
                            error=UsageError,
                        )
                    if not isinstance(obj, dict):
                        die(
                            f"Expected JSON object at line {idx} of {input_path.name}.",
                            error=UsageError,
                        )
                    yield obj
        except UnicodeDecodeError as exc:
            die(f"Input file {input_path.name} is not valid UTF-8: {exc}", error=UsageError)
        return
    if suffix in {".csv", ".tsv"}:
        delimiter = "\t" if suffix == ".tsv" else ","
        try:
            with open_bound_file(
                input_path, lambda: input_path.open("r", encoding="utf-8-sig", newline="")
            ) as handle:
                reader = csv.DictReader(handle, delimiter=delimiter)
                for row in reader:
                    yield dict(row)
        except UnicodeDecodeError as exc:
            die(f"Input file {input_path.name} is not valid UTF-8: {exc}", error=UsageError)
        except csv.Error as exc:
            die(f"Malformed tabular file {input_path.name}: {exc}", error=UsageError)
        return
    if suffix == ".json":
        try:
            with open_bound_file(
                input_path, lambda: input_path.open("r", encoding="utf-8-sig")
            ) as handle:
                parsed = json.load(handle)
        except UnicodeDecodeError as exc:
            die(f"Input file {input_path.name} is not valid UTF-8: {exc}", error=UsageError)
        except json.JSONDecodeError as exc:
            die(f"Invalid JSON in {input_path.name}: {exc}", error=UsageError)
        if not isinstance(parsed, list) or not all(isinstance(x, dict) for x in parsed):
            die(f"JSON input {input_path.name} must be a list of objects.", error=UsageError)
        yield from parsed
        return
    if suffix == ".parquet":
        yield from parquet_io.iter_parquet_records(input_path)
        return
    die(
        f"Unsupported input format: {input_path.name} "
        f"(supported: .jsonl, .jsonl.gz, .json, .csv, .tsv, .parquet).",
        error=UsageError,
    )


def _write_line_records(dst: IO[bytes], input_path: Path, fmt: str) -> int:
    record_count = 0
    with contextlib.closing(_iter_records(input_path)) as records:
        for rec in records:
            if fmt == "openai":
                rec = _record_to_openai_messages(rec)
            elif fmt == "sharegpt":
                rec = _record_to_sharegpt(rec)
            dst.write((json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
            record_count += 1
    return record_count


def _write_tabular_records(dst: IO[bytes], input_path: Path, delimiter: str) -> int:
    fieldnames: list[str] = []
    seen: set[str] = set()
    with contextlib.closing(_iter_records(input_path)) as records:
        for rec in records:
            for key in rec:
                if key not in seen:
                    seen.add(key)
                    fieldnames.append(key)
    record_count = 0
    if not fieldnames:
        return record_count
    with io.TextIOWrapper(dst, encoding="utf-8", newline="") as text:
        writer = csv.DictWriter(
            text, fieldnames=fieldnames, delimiter=delimiter, lineterminator="\n"
        )
        writer.writeheader()
        with contextlib.closing(_iter_records(input_path)) as records:
            for rec in records:
                flat = {
                    k: (json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v)
                    for k, v in rec.items()
                }
                writer.writerow(flat)
                record_count += 1
    return record_count


def _record_to_openai_messages(rec: dict[str, Any]) -> dict[str, Any]:
    if isinstance(rec.get("messages"), list):
        return {"messages": rec["messages"]}
    if isinstance(rec.get("conversations"), list):
        role_map = {"human": "user", "user": "user", "gpt": "assistant", "assistant": "assistant", "system": "system"}
        msgs = [
            {
                "role": role_map.get(str(turn.get("from", "user")).lower(), "user"),
                "content": str(turn.get("value", "")),
            }
            for turn in rec["conversations"]
            if isinstance(turn, dict)
        ]
        return {"messages": msgs}
    # Alpaca / instruction-input-output or prompt-response style
    messages: list[dict[str, str]] = []
    if rec.get("system"):
        messages.append({"role": "system", "content": str(rec["system"])})
    user_parts = [
        str(rec[k])
        for k in ("instruction", "prompt", "question", "input")
        if rec.get(k) not in (None, "")
    ]
    if user_parts:
        messages.append({"role": "user", "content": "\n".join(user_parts)})
    for ans_key in ("output", "response", "answer", "completion"):
        if rec.get(ans_key) not in (None, ""):
            messages.append({"role": "assistant", "content": str(rec[ans_key])})
            break
    return {"messages": messages}


def _record_to_sharegpt(rec: dict[str, Any]) -> dict[str, Any]:
    if isinstance(rec.get("conversations"), list):
        return {"conversations": rec["conversations"]}
    openai_rec = _record_to_openai_messages(rec)
    role_map = {"user": "human", "assistant": "gpt", "system": "system"}
    conv = [
        {
            "from": role_map.get(str(m.get("role", "user")).lower(), "human"),
            "value": str(m.get("content", "")),
        }
        for m in openai_rec["messages"]
        if isinstance(m, dict)
    ]
    return {"conversations": conv}


def convert_dataset_file(
    input_path: Path,
    output_path: Path,
    *,
    target_format: str,
    force: bool = False,
) -> dict[str, Any]:
    """Convert a dataset file between JSONL, CSV, TSV, OpenAI chat JSONL, and ShareGPT JSONL."""

    fmt = target_format.strip().lower()
    if fmt not in SUPPORTED_TARGETS:
        die(
            f"Unsupported target format {target_format!r}. Choose from: {', '.join(sorted(SUPPORTED_TARGETS))}.",
            error=UsageError,
        )
    resolved_in = snapshot.validate_local_upload_file(input_path)
    if output_path.is_symlink():
        die(f"Refusing to write converted output through symbolic link: {output_path}", error=UsageError)
    resolved_out = output_path.resolve()
    if resolved_out.exists() and not force:
        die(
            f"Refusing to overwrite existing file: {resolved_out}. Pass --force to replace it.",
            error=UsageError,
        )
    if fmt == "parquet":
        parquet_io.require_pyarrow()
    output_is_gz = _is_jsonl_gz(resolved_out)
    if output_is_gz and fmt not in {"jsonl", "openai", "sharegpt"}:
        die(
            f"Cannot write {fmt} output to a .jsonl.gz path: {resolved_out.name}. "
            f"Use a matching suffix (.csv/.tsv/.parquet) instead.",
            error=UsageError,
        )
    resolved_out.parent.mkdir(parents=True, exist_ok=True)

    record_count = 0
    bytes_written = 0
    if fmt == "parquet":
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                dir=resolved_out.parent, prefix=f".{resolved_out.name}.", suffix=".tmp"
            )
            os.close(fd)
            tmp_path = Path(tmp_name)
            record_count = parquet_io.write_parquet_records(tmp_path, _iter_records(resolved_in))
            bytes_written = tmp_path.stat().st_size
            os.replace(tmp_path, resolved_out)
            tmp_path = None
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
    else:
        with _atomic_output(resolved_out, gzip_output=output_is_gz) as dst:
            if fmt in {"jsonl", "openai", "sharegpt"}:
                record_count = _write_line_records(dst, resolved_in, fmt)
            else:
                record_count = _write_tabular_records(
                    dst, resolved_in, "\t" if fmt == "tsv" else ","
                )
        bytes_written = resolved_out.stat().st_size
    return {
        "input": str(resolved_in),
        "output": str(resolved_out),
        "targetFormat": fmt,
        "records": record_count,
        "bytes": bytes_written,
    }


def _default_val_path(output_path: Path, in_suffix: str, input_is_gz: bool) -> Path:
    if _is_jsonl_gz(output_path):
        base = output_path.name[: -len(".jsonl.gz")]
        return output_path.with_name(f"{base}_val.jsonl.gz")
    ext = ".jsonl" if input_is_gz else in_suffix
    return output_path.with_name(f"{output_path.stem}_val{ext}")


def sample_dataset_file(
    input_path: Path,
    output_path: Path,
    *,
    n: int | None = None,
    ratio: float | None = None,
    seed: int = 42,
    val_output: Path | None = None,
    val_ratio: float | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Deterministically sample (or train/val split) a .jsonl, .jsonl.gz, .csv, or .tsv file."""

    resolved_in = snapshot.validate_local_upload_file(input_path)
    suffix = resolved_in.suffix.lower()
    input_is_gz = _is_jsonl_gz(resolved_in)
    if not input_is_gz and suffix not in {".jsonl", ".csv", ".tsv"}:
        die(
            f"Unsupported format for sample: {resolved_in.name} "
            f"(supported: .jsonl, .jsonl.gz, .csv, .tsv).",
            error=UsageError,
        )
    if n is not None and n <= 0:
        die("--n must be a positive integer.", error=UsageError)
    if ratio is not None and not (0.0 < ratio <= 1.0):
        die("--ratio must be in (0, 1].", error=UsageError)
    if val_ratio is not None and not (0.0 < val_ratio < 1.0):
        die("--val-ratio must be in (0, 1).", error=UsageError)
    if n is None and ratio is None and val_ratio is None:
        die("Provide --n, --ratio, or --val-ratio.", error=UsageError)

    if output_path.is_symlink():
        die(f"Refusing to write sampled output through symbolic link: {output_path}", error=UsageError)
    resolved_out = output_path.resolve()
    if resolved_out.exists() and not force:
        die(f"Refusing to overwrite existing file: {resolved_out}. Pass --force.", error=UsageError)
    resolved_out.parent.mkdir(parents=True, exist_ok=True)

    is_tabular = not input_is_gz and suffix in {".csv", ".tsv"}
    delimiter = "\t" if suffix == ".tsv" else ","
    header: bytes | None = None
    total_records = 0
    if is_tabular:
        try:
            with open_bound_file(
                resolved_in, lambda: resolved_in.open("r", encoding="utf-8-sig", newline="")
            ) as handle:
                rows = csv.reader(handle, delimiter=delimiter)
                header_row = next(rows, None)
                if header_row is not None:
                    header = _csv_row_bytes(header_row, delimiter)
                    total_records = sum(1 for row in rows if row)
        except (UnicodeDecodeError, csv.Error) as exc:
            die(f"Malformed tabular file {resolved_in.name}: {exc}", error=UsageError)
    elif input_is_gz:
        total_records = sum(1 for _ in _iter_gzip_record_lines(resolved_in))
    else:
        with open_bound_file(resolved_in, lambda: resolved_in.open("rb")) as handle:
            for raw_line in handle:
                for line in raw_line.replace(b"\r\n", b"\n").replace(b"\r", b"\n").splitlines():
                    if line.strip():
                        total_records += 1

    rng = random.Random(seed)
    indices = list(range(total_records))
    rng.shuffle(indices)

    val_idx: set[int] = set()
    chosen_set: set[int] = set()
    resolved_val: Path | None = None
    if val_ratio is not None:
        val_count = max(1, int(round(total_records * val_ratio))) if total_records > 1 else 0
        val_idx = set(indices[:val_count])
        if val_output is not None and val_output.is_symlink():
            die(f"Refusing to write val output through symbolic link: {val_output}", error=UsageError)
        resolved_val = (
            val_output.resolve()
            if val_output is not None
            else _default_val_path(resolved_out, suffix, input_is_gz)
        )
        if resolved_val.exists() and not force:
            die(f"Refusing to overwrite existing val file: {resolved_val}. Pass --force.", error=UsageError)
        resolved_val.parent.mkdir(parents=True, exist_ok=True)
    else:
        target_k = n if n is not None else max(1, int(round(total_records * (ratio or 1.0))))
        chosen_set = set(indices[: min(target_k, total_records)])

    written_records = 0
    val_written = 0
    with contextlib.ExitStack() as stack:
        out_dst = stack.enter_context(
            _atomic_output(resolved_out, gzip_output=_is_jsonl_gz(resolved_out))
        )
        val_dst: IO[bytes] | None = None
        if resolved_val is not None:
            val_dst = stack.enter_context(
                _atomic_output(resolved_val, gzip_output=_is_jsonl_gz(resolved_val))
            )
        if header is not None:
            out_dst.write(header)
            if val_dst is not None:
                val_dst.write(header)

        record_index = 0
        if is_tabular:
            try:
                with open_bound_file(
                    resolved_in,
                    lambda: resolved_in.open("r", encoding="utf-8-sig", newline=""),
                ) as handle:
                    rows = csv.reader(handle, delimiter=delimiter)
                    next(rows, None)
                    for row in rows:
                        if not row:
                            continue
                        encoded = _csv_row_bytes(row, delimiter)
                        if val_dst is not None:
                            if record_index in val_idx:
                                val_dst.write(encoded)
                                val_written += 1
                            else:
                                out_dst.write(encoded)
                                written_records += 1
                        elif record_index in chosen_set:
                            out_dst.write(encoded)
                            written_records += 1
                        record_index += 1
            except (UnicodeDecodeError, csv.Error) as exc:
                die(f"Malformed tabular file {resolved_in.name}: {exc}", error=UsageError)
        elif input_is_gz:
            for line in _iter_gzip_record_lines(resolved_in):
                if val_dst is not None:
                    if record_index in val_idx:
                        val_dst.write(line + b"\n")
                        val_written += 1
                    else:
                        out_dst.write(line + b"\n")
                        written_records += 1
                elif record_index in chosen_set:
                    out_dst.write(line + b"\n")
                    written_records += 1
                record_index += 1
        else:
            with open_bound_file(resolved_in, lambda: resolved_in.open("rb")) as handle:
                for raw_line in handle:
                    normalized = raw_line.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                    for line in normalized.splitlines():
                        if not line.strip():
                            continue
                        if val_dst is not None:
                            if record_index in val_idx:
                                val_dst.write(line + b"\n")
                                val_written += 1
                            else:
                                out_dst.write(line + b"\n")
                                written_records += 1
                        elif record_index in chosen_set:
                            out_dst.write(line + b"\n")
                            written_records += 1
                        record_index += 1

    return {
        "input": str(resolved_in),
        "output": str(resolved_out),
        "totalRecords": total_records,
        "writtenRecords": written_records,
        "valOutput": str(resolved_val) if resolved_val is not None else None,
        "valRecords": val_written,
        "seed": seed,
    }


_NORM_SPACE_RE = re.compile(r"\s+")
_NORM_PUNCT_RE = re.compile(r"[^\w\u4e00-\u9fff]+")


def _extract_row_text(obj: dict[str, Any]) -> str:
    parts: list[str] = []
    for val in obj.values():
        if isinstance(val, str):
            parts.append(val)
        elif isinstance(val, list):
            for elem in val:
                if isinstance(elem, dict):
                    for v in elem.values():
                        if isinstance(v, str):
                            parts.append(v)
                elif isinstance(elem, str):
                    parts.append(elem)
    return " ".join(parts)


def _normalized_fingerprint(text: str) -> str:
    folded = _NORM_PUNCT_RE.sub(" ", text.lower())
    collapsed = _NORM_SPACE_RE.sub(" ", folded).strip()
    return hashlib.sha256(collapsed.encode("utf-8")).hexdigest()


def filter_jsonl_file(
    input_path: Path,
    output_path: Path,
    *,
    min_chars: int | None = None,
    max_chars: int | None = None,
    require_keys: list[str] | None = None,
    dedupe_exact: bool = False,
    dedupe_normalized: bool = False,
    drop_invalid: bool = True,
    rejected_output_path: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Stream-filter a JSONL/.jsonl.gz corpus atomically by validity, schema keys, length, and dedupe."""

    resolved_in = snapshot.validate_local_upload_file(input_path)
    input_is_gz = _is_jsonl_gz(resolved_in)
    if not input_is_gz and resolved_in.suffix.lower() != ".jsonl":
        die(
            f"filter only supports .jsonl or .jsonl.gz files, got: {resolved_in.name}",
            error=UsageError,
        )
    if min_chars is not None and min_chars < 0:
        die("--min-chars must be >= 0.", error=UsageError)
    if max_chars is not None and max_chars <= 0:
        die("--max-chars must be > 0.", error=UsageError)
    if min_chars is not None and max_chars is not None and min_chars > max_chars:
        die("--min-chars cannot exceed --max-chars.", error=UsageError)

    if output_path.is_symlink():
        die(f"Refusing to write filtered output through symbolic link: {output_path}", error=UsageError)
    resolved_out = output_path.resolve()
    if resolved_out.exists() and not force:
        die(f"Refusing to overwrite existing file: {resolved_out}. Pass --force.", error=UsageError)
    resolved_out.parent.mkdir(parents=True, exist_ok=True)

    resolved_rejected: Path | None = None
    if rejected_output_path is not None:
        if rejected_output_path.is_symlink():
            die(
                f"Refusing to write rejected output through symbolic link: {rejected_output_path}",
                error=UsageError,
            )
        resolved_rejected = rejected_output_path.resolve()
        if resolved_rejected.exists() and not force:
            die(
                f"Refusing to overwrite existing rejected file: {resolved_rejected}. Pass --force.",
                error=UsageError,
            )
        resolved_rejected.parent.mkdir(parents=True, exist_ok=True)

    req_keys = [k.strip() for k in (require_keys or []) if k.strip()]
    seen_fps: set[str] = set()
    seen_exact: set[bytes] = set()
    total = 0
    kept = 0
    dropped_invalid = 0
    dropped_schema = 0
    dropped_length = 0
    dropped_duplicate = 0

    with contextlib.ExitStack() as stack:
        out_dst = stack.enter_context(
            _atomic_output(resolved_out, gzip_output=_is_jsonl_gz(resolved_out))
        )
        rejected_dst: IO[bytes] | None = None
        if resolved_rejected is not None:
            rejected_dst = stack.enter_context(
                _atomic_output(resolved_rejected, gzip_output=_is_jsonl_gz(resolved_rejected))
            )
        source: Iterator[bytes]
        if input_is_gz:
            source = stack.enter_context(contextlib.closing(_iter_gzip_lines(resolved_in)))
        else:
            source = stack.enter_context(resolved_in.open("rb"))
        for raw_line in source:
            stripped = raw_line.strip()
            if not stripped:
                continue
            total += 1
            rejected_line: bytes | None = None
            obj: dict[str, Any] | None = None
            try:
                parsed = json.loads(stripped.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                if not drop_invalid:
                    die(f"Invalid JSONL line {total} in {resolved_in.name}.", error=UsageError)
                dropped_invalid += 1
                rejected_line = stripped
            else:
                if not isinstance(parsed, dict):
                    if not drop_invalid:
                        die(
                            f"Expected JSON object at line {total} in {resolved_in.name}.",
                            error=UsageError,
                        )
                    dropped_invalid += 1
                    rejected_line = stripped
                else:
                    obj = parsed

            if obj is not None:
                if req_keys and not all(k in obj and obj[k] not in (None, "") for k in req_keys):
                    dropped_schema += 1
                    rejected_line = stripped
                else:
                    row_text = _extract_row_text(obj)
                    text_len = len(row_text)
                    if (min_chars is not None and text_len < min_chars) or (
                        max_chars is not None and text_len > max_chars
                    ):
                        dropped_length += 1
                        rejected_line = stripped
                    else:
                        duplicate = False
                        if dedupe_exact:
                            if stripped in seen_exact:
                                duplicate = True
                            else:
                                seen_exact.add(stripped)
                        if not duplicate and dedupe_normalized:
                            fp = _normalized_fingerprint(row_text)
                            if fp in seen_fps:
                                duplicate = True
                            else:
                                seen_fps.add(fp)
                        if duplicate:
                            dropped_duplicate += 1
                            rejected_line = stripped

            if rejected_line is None:
                assert obj is not None
                out_dst.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
                kept += 1
            elif rejected_dst is not None:
                rejected_dst.write(rejected_line + b"\n")

    return {
        "input": str(resolved_in),
        "output": str(resolved_out),
        "rejectedOutput": str(resolved_rejected) if resolved_rejected is not None else None,
        "total": total,
        "kept": kept,
        "retentionRatio": round(kept / total, 4) if total else 0.0,
        "droppedInvalid": dropped_invalid,
        "droppedSchema": dropped_schema,
        "droppedLength": dropped_length,
        "droppedDuplicate": dropped_duplicate,
    }
