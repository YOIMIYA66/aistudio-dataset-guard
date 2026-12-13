"""Streaming Parquet helpers backed by the optional ``pyarrow`` dependency (``[parquet]`` extra).

``pyarrow`` is loaded dynamically so the core package stays importable (and strictly type-checked)
on environments where it is not installed.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Iterator
from contextlib import AbstractContextManager
from importlib import import_module
from pathlib import Path
from typing import IO, Any

from . import models
from .exceptions import GuardError, UsageError, die

_PARQUET_INSTALL_HINT = (
    "Parquet support requires optional dependency pyarrow. "
    'Install with: pip install "aistudio-dataset-guard[parquet]"'
)
_STRING_TYPES = frozenset({"string", "large_string"})
_PROFILE_BATCH_SIZE = 4096


def has_pyarrow() -> bool:
    try:
        if importlib.util.find_spec("pyarrow") is None:
            return False
        import_module("pyarrow.parquet")
    except ImportError:
        return False
    return True


def require_pyarrow() -> tuple[Any, Any]:
    if not has_pyarrow():
        die(_PARQUET_INSTALL_HINT, error=UsageError)
    return import_module("pyarrow"), import_module("pyarrow.parquet")


def _string_columns(schema: Any) -> list[str]:
    return [field.name for field in schema if str(field.type) in _STRING_TYPES]


def inspect_parquet_file(local_path: Path, repo_path: str) -> list[models.HealthFinding]:
    """Validate a Parquet footer/schema and stream every row group to detect corrupt data pages."""

    if not has_pyarrow():
        return [
            models.HealthFinding(
                path=repo_path,
                severity="warning",
                code="parquet_optional_dependency",
                message=(
                    f"skipping deep Parquet validation for {repo_path}: "
                    "install aistudio-dataset-guard[parquet]"
                ),
            )
        ]

    _, pq = require_pyarrow()
    from . import snapshot
    from .inspector import open_bound_file

    try:
        ctx: AbstractContextManager[IO[Any]]
        if snapshot.bound_file_size(local_path) is not None:
            ctx = open_bound_file(local_path, lambda: local_path.open("rb"))
        else:
            ctx = local_path.open("rb")
        with ctx as handle:
            parquet_file = pq.ParquetFile(handle)
            num_rows = int(parquet_file.metadata.num_rows)
            _ = parquet_file.schema_arrow
            if num_rows == 0:
                return [
                    models.HealthFinding(
                        path=repo_path,
                        severity="error",
                        code="empty_parquet",
                        message=f"Parquet file contains no rows: {repo_path}",
                    )
                ]
            for row_group in range(parquet_file.num_row_groups):
                _ = parquet_file.read_row_group(row_group)
    except (GuardError, SystemExit):
        raise
    except Exception as exc:
        return [
            models.HealthFinding(
                path=repo_path,
                severity="error",
                code="invalid_parquet",
                message=f"malformed Parquet file {repo_path}: {exc}",
            )
        ]
    return []


def profile_parquet_file(local_path: Path) -> dict[str, Any] | None:
    """Stream-profile a Parquet file in bounded memory, or return ``None`` without ``pyarrow``."""

    if not has_pyarrow():
        return None

    empty = {
        "format": "parquet",
        "rows": 0,
        "rowGroups": 0,
        "columnCount": 0,
        "estimatedTokens": 0,
        "columns": [],
    }
    _, pq = require_pyarrow()
    try:
        with local_path.open("rb") as handle:
            return _profile_open_parquet(pq, handle)
    except Exception as exc:
        return {**empty, "warnings": [f"Parquet profiling failed: {exc}"]}


def _profile_open_parquet(pq: Any, handle: IO[Any]) -> dict[str, Any]:
    from .profiler import _estimate_tokens

    parquet_file = pq.ParquetFile(handle)
    schema = parquet_file.schema_arrow
    rows = int(parquet_file.metadata.num_rows)
    string_names = set(_string_columns(schema))
    column_names = [field.name for field in schema][:20]
    null_counts = [0] * len(column_names)
    est_tokens = 0

    if column_names:
        for batch in parquet_file.iter_batches(batch_size=_PROFILE_BATCH_SIZE, columns=column_names):
            for idx, name in enumerate(column_names):
                column = batch.column(idx)
                null_counts[idx] += int(column.null_count)
                if name in string_names:
                    for value in column.to_pylist():
                        if isinstance(value, str):
                            est_tokens += _estimate_tokens(value)

    columns = [
        {
            "name": name,
            "type": str(schema.field(name).type),
            "nullCount": null_counts[idx],
            "nullRatio": round(null_counts[idx] / rows, 4) if rows else 0.0,
        }
        for idx, name in enumerate(column_names)
    ]
    return {
        "format": "parquet",
        "rows": rows,
        "rowGroups": int(parquet_file.num_row_groups),
        "columnCount": len(schema),
        "estimatedTokens": est_tokens,
        "columns": columns,
        "warnings": [],
    }


def iter_parquet_text_values(
    local_path: Path, *, batch_size: int = 1024
) -> Iterator[tuple[int, str, str]]:
    """Yield ``(row_number_1based, column_name, text)`` for every string cell, or nothing if unreadable."""

    if not has_pyarrow():
        return
    _, pq = require_pyarrow()
    row_no = 0
    try:
        with local_path.open("rb") as handle:
            parquet_file = pq.ParquetFile(handle)
            string_cols = _string_columns(parquet_file.schema_arrow)
            if not string_cols:
                return
            for batch in parquet_file.iter_batches(batch_size=batch_size, columns=string_cols):
                values_by_col = [batch.column(idx).to_pylist() for idx in range(len(string_cols))]
                for row_idx in range(batch.num_rows):
                    row_no += 1
                    for name, values in zip(string_cols, values_by_col):
                        value = values[row_idx]
                        if isinstance(value, str):
                            yield row_no, name, value
    except Exception:
        return


def iter_parquet_records(local_path: Path, *, batch_size: int = 1024) -> Iterator[dict[str, Any]]:
    """Yield Parquet rows as dicts in bounded batches; requires ``pyarrow`` and a bound source."""

    _, pq = require_pyarrow()
    from .inspector import open_bound_file

    try:
        with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            parquet_file = pq.ParquetFile(handle)
            for batch in parquet_file.iter_batches(batch_size=batch_size):
                yield from batch.to_pylist()
    except GuardError:
        raise
    except Exception as exc:
        die(f"Malformed Parquet file {local_path.name}: {exc}", error=UsageError)


def write_parquet_records(
    dst_path: Path, records: Iterator[dict[str, Any]], *, batch_size: int = 4096
) -> int:
    """Write ``records`` to ``dst_path`` in bounded batches and return the record count."""

    pa, pq = require_pyarrow()
    record_count = 0
    with dst_path.open("wb") as sink:
        writer: Any = None
        schema: Any = None
        buffer: list[dict[str, Any]] = []
        try:
            for record in records:
                buffer.append(record)
                if len(buffer) >= batch_size:
                    table = pa.Table.from_pylist(buffer, schema=schema)
                    if writer is None:
                        schema = table.schema
                        writer = pq.ParquetWriter(sink, schema)
                    writer.write_table(table)
                    record_count += len(buffer)
                    buffer = []
            if writer is None:
                table = pa.Table.from_pylist(buffer) if buffer else pa.table({})
                pq.write_table(table, sink)
                return len(buffer)
            if buffer:
                writer.write_table(pa.Table.from_pylist(buffer, schema=schema))
            record_count += len(buffer)
        finally:
            if writer is not None:
                writer.close()
    return record_count
