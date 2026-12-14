"""Zero-dependency streaming ML dataset profiler (JSONL, CSV/TSV, JSON, and file inventory)."""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import config, formatting, parquet_io

config.ensure_csv_field_size_limit()


def _percentile(sorted_vals: list[int], pct: float) -> int:
    if not sorted_vals:
        return 0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return sorted_vals[idx]


def _estimate_tokens(text: str) -> int:
    """Fast CJK-aware token heuristic without external tokenizer dependencies."""

    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cjk
    return cjk + max(0, (other + 3) // 4)


def _profile_jsonl(path: Path) -> dict[str, Any]:
    total_lines = 0
    valid_records = 0
    invalid_records = 0
    seen_hashes: set[str] = set()
    duplicates = 0
    key_counts: Counter[str] = Counter()
    text_lengths: list[int] = []
    est_tokens = 0

    with path.open("rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            total_lines += 1
            stripped = raw.strip()
            if total_lines == 1 and stripped.startswith(b"\xef\xbb\xbf"):
                stripped = stripped[3:]
            digest = hashlib.sha256(stripped).hexdigest()
            if digest in seen_hashes:
                duplicates += 1
            else:
                seen_hashes.add(digest)
            try:
                obj = json.loads(stripped.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                invalid_records += 1
                continue
            valid_records += 1
            if isinstance(obj, dict):
                row_chars = 0
                for key, val in obj.items():
                    key_counts[str(key)] += 1
                    if isinstance(val, str):
                        row_chars += len(val)
                        est_tokens += _estimate_tokens(val)
                    elif isinstance(val, list):
                        for elem in val:
                            if isinstance(elem, dict):
                                for v in elem.values():
                                    if isinstance(v, str):
                                        row_chars += len(v)
                                        est_tokens += _estimate_tokens(v)
                            elif isinstance(elem, str):
                                row_chars += len(elem)
                                est_tokens += _estimate_tokens(elem)
                text_lengths.append(row_chars)

    text_lengths.sort()
    dup_ratio = (duplicates / total_lines) if total_lines else 0.0
    return {
        "format": "jsonl",
        "records": total_lines,
        "validRecords": valid_records,
        "invalidRecords": invalid_records,
        "duplicates": duplicates,
        "duplicateRatio": round(dup_ratio, 4),
        "estimatedTokens": est_tokens,
        "topKeys": [
            {"key": k, "count": c, "coverage": round(c / valid_records, 4) if valid_records else 0.0}
            for k, c in key_counts.most_common(12)
        ],
        "charLength": {
            "min": text_lengths[0] if text_lengths else 0,
            "p50": _percentile(text_lengths, 50),
            "p95": _percentile(text_lengths, 95),
            "max": text_lengths[-1] if text_lengths else 0,
        },
    }


def _profile_tabular(path: Path, delimiter: str) -> dict[str, Any]:
    """Stream-profile a CSV/TSV file in O(1) memory without reading the full file into RAM."""

    headers: list[str] = []
    rows = 0
    empty_cells: Counter[int] = Counter()
    mismatched_rows = 0
    truncated = False
    warnings: list[str] = []

    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.reader(fh, delimiter=delimiter)
        try:
            for idx, row in enumerate(reader):
                if idx == 0:
                    headers = row
                    continue
                if not any(cell.strip() for cell in row):
                    continue
                rows += 1
                if len(row) != len(headers):
                    mismatched_rows += 1
                for col_i, cell in enumerate(row[: len(headers)]):
                    if not cell.strip():
                        empty_cells[col_i] += 1
        except csv.Error as exc:
            mismatched_rows += 1
            truncated = True
            warnings.append(f"CSV parsing stopped early: {exc}")

    columns = [
        {
            "name": name,
            "emptyCount": empty_cells.get(i, 0),
            "emptyRatio": round(empty_cells.get(i, 0) / rows, 4) if rows else 0.0,
        }
        for i, name in enumerate(headers[:20])
    ]
    return {
        "format": "tsv" if delimiter == "\t" else "csv",
        "rows": rows,
        "columnCount": len(headers),
        "mismatchedRows": mismatched_rows,
        "truncated": truncated,
        "warnings": warnings,
        "columns": columns,
    }


def profile_dataset(files: list[tuple[Path, str]], *, workers: int = 1) -> dict[str, Any]:
    """Compute a comprehensive ML dataset profile across ``files`` (optionally parallelized)."""

    ordered = sorted(files, key=lambda item: item[1])

    def _profile_one(item: tuple[Path, str]) -> dict[str, Any]:
        from . import archives

        local_path, repo_path = item
        size = local_path.stat().st_size
        suffix = local_path.suffix.lower() or "(none)"
        entry: dict[str, Any] = {"path": repo_path, "bytes": size, "extension": suffix}
        if archives.is_compressed_jsonl(repo_path):
            try:
                entry["profile"] = archives.profile_compressed_jsonl(local_path, repo_path)
            except Exception:
                pass
        elif archives.is_webdataset_tar(repo_path):
            try:
                entry["profile"] = archives.profile_webdataset_tar(local_path, repo_path)
            except Exception:
                pass
        elif suffix == ".jsonl":
            entry["profile"] = _profile_jsonl(local_path)
        elif suffix in {".csv", ".tsv"}:
            entry["profile"] = _profile_tabular(local_path, "\t" if suffix == ".tsv" else ",")
        elif suffix == ".parquet":
            detail = parquet_io.profile_parquet_file(local_path)
            if detail is not None:
                entry["profile"] = detail
        return entry

    if workers > 1 and len(ordered) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(ordered))) as pool:
            file_profiles = list(pool.map(_profile_one, ordered))
    else:
        file_profiles = [_profile_one(item) for item in ordered]

    total_bytes = 0
    ext_counts: Counter[str] = Counter()
    ext_bytes: Counter[str] = Counter()
    total_jsonl_records = 0
    total_jsonl_dupes = 0
    total_est_tokens = 0
    total_tabular_rows = 0
    total_parquet_rows = 0
    total_webdataset_samples = 0

    for entry in file_profiles:
        size = int(entry["bytes"])
        suffix = str(entry["extension"])
        total_bytes += size
        ext_counts[suffix] += 1
        ext_bytes[suffix] += size
        detail = entry.get("profile")
        if isinstance(detail, dict):
            fmt = detail.get("format")
            if fmt in {"jsonl", "jsonl.gz"}:
                total_jsonl_records += int(detail["records"])
                total_jsonl_dupes += int(detail["duplicates"])
                total_est_tokens += int(detail["estimatedTokens"])
            elif fmt == "parquet":
                total_parquet_rows += int(detail["rows"])
                total_est_tokens += int(detail["estimatedTokens"])
            elif fmt == "webdataset":
                total_webdataset_samples += int(detail["sampleCount"])
                total_est_tokens += int(detail["estimatedTokens"])
            else:
                total_tabular_rows += int(detail["rows"])

    extensions = [
        {
            "extension": ext,
            "files": ext_counts[ext],
            "bytes": ext_bytes[ext],
            "share": round(ext_bytes[ext] / total_bytes, 4) if total_bytes else 0.0,
        }
        for ext in sorted(ext_bytes, key=lambda e: (-ext_bytes[e], e))
    ]
    return {
        "fileCount": len(files),
        "totalBytes": total_bytes,
        "totalHuman": formatting.human_bytes(total_bytes),
        "jsonlRecords": total_jsonl_records,
        "jsonlDuplicates": total_jsonl_dupes,
        "jsonlDuplicateRatio": round(total_jsonl_dupes / total_jsonl_records, 4)
        if total_jsonl_records
        else 0.0,
        "estimatedTokens": total_est_tokens,
        "tabularRows": total_tabular_rows,
        "parquetRows": total_parquet_rows,
        "webdatasetSamples": total_webdataset_samples,
        "extensions": extensions,
        "files": file_profiles,
    }


def render_stats_markdown(profile: dict[str, Any]) -> str:
    """Render a profile dict as a clean Markdown report."""

    lines = [
        "# Dataset Profile",
        "",
        f"- **Files**: {profile['fileCount']}",
        f"- **Total Size**: {profile['totalHuman']} ({profile['totalBytes']:,} bytes)",
    ]
    if profile["jsonlRecords"]:
        pct = profile["jsonlDuplicateRatio"] * 100.0
        lines.append(
            f"- **JSONL Records**: {profile['jsonlRecords']:,} "
            f"(duplicates: {profile['jsonlDuplicates']:,} / {pct:.2f}%, "
            f"est. tokens: ~{profile['estimatedTokens']:,})"
        )
    if profile["tabularRows"]:
        lines.append(f"- **CSV/TSV Rows**: {profile['tabularRows']:,}")
    if profile.get("parquetRows"):
        lines.append(f"- **Parquet Rows**: {profile['parquetRows']:,}")
    if profile.get("webdatasetSamples"):
        lines.append(f"- **WebDataset Samples**: {profile['webdatasetSamples']:,}")

    lines.extend(["", "## Extension Breakdown", "", "| Extension | Files | Size | Share |", "| --- | ---: | ---: | ---: |"])
    for ext in profile["extensions"]:
        lines.append(
            f"| `{ext['extension']}` | {ext['files']} | {formatting.human_bytes(ext['bytes'])} | {ext['share'] * 100:.1f}% |"
        )

    detailed = [f for f in profile["files"] if "profile" in f]
    if detailed:
        lines.extend(["", "## Structured Data Files", ""])
        for item in detailed:
            prof = item["profile"]
            if prof["format"] in {"jsonl", "jsonl.gz"}:
                cl = prof["charLength"]
                lines.append(
                    f"- **`{item['path']}`** ({formatting.human_bytes(item['bytes'])}): "
                    f"{prof['records']:,} records ({prof['validRecords']:,} valid, "
                    f"{prof['duplicates']:,} dupes), chars min/p50/p95/max = "
                    f"{cl['min']}/{cl['p50']}/{cl['p95']}/{cl['max']}, "
                    f"~{prof['estimatedTokens']:,} tokens"
                )
            elif prof["format"] == "parquet":
                lines.append(
                    f"- **`{item['path']}`** ({formatting.human_bytes(item['bytes'])}): "
                    f"{prof['rows']:,} rows x {prof['columnCount']} cols "
                    f"({prof['rowGroups']} row groups), ~{prof['estimatedTokens']:,} tokens"
                )
            elif prof["format"] == "webdataset":
                lines.append(
                    f"- **`{item['path']}`** ({formatting.human_bytes(item['bytes'])}): "
                    f"{prof['sampleCount']:,} samples ({prof['memberCount']:,} members), "
                    f"~{prof['estimatedTokens']:,} tokens"
                )
            else:
                trunc_note = ", TRUNCATED" if prof.get("truncated") else ""
                lines.append(
                    f"- **`{item['path']}`** ({formatting.human_bytes(item['bytes'])}): "
                    f"{prof['rows']:,} rows x {prof['columnCount']} cols "
                    f"(mismatched rows: {prof['mismatchedRows']}{trunc_note})"
                )
    return "\n".join(lines) + "\n"
