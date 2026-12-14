"""Dataset Readiness Audit (0-100 score + self-contained HTML report) and Declarative Pipeline Runner."""

from __future__ import annotations

import codecs
import csv
import hashlib
import html
import io
import json
import re
import time
from collections import Counter
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import IO, Any, cast

from . import (
    __version__,
    archives,
    config,
    formatting,
    ignore,
    inspector,
    leakage,
    lfs,
    models,
    parquet_io,
    paths,
    profiler,
    quality,
    receipt,
    regression,
    sanitizer,
    sarif,
    security,
    snapshot,
    validators,
)
from .exceptions import PreflightError, UsageError, die

_AUDIT_UTF8_BOM = b"\xef\xbb\xbf"
_AUDIT_LONE_CR_RE = re.compile(rb"\r(?!\n)")


def _audit_fast_path_available() -> bool:
    return all(
        getattr(function, "__module__", None) == module
        for function, module in (
            (inspector.inspect_local_files, "aistudio_dataset_guard.inspector"),
            (security.scan_dataset_files, "aistudio_dataset_guard.security"),
            (profiler.profile_dataset, "aistudio_dataset_guard.profiler"),
        )
    )


def _audit_invalid_utf8(repo_path: str, exc: UnicodeDecodeError) -> models.HealthFinding:
    return models.HealthFinding(
        path=repo_path,
        severity="error",
        code="invalid_utf8",
        message=f"invalid UTF-8 encoding in {repo_path}: {exc}",
    )


def _audit_scan_line(
    repo_path: str,
    line_no: int,
    raw_line: str,
    findings: list[models.HealthFinding],
    counts_by_rule: dict[str, int],
) -> None:
    line = raw_line.rstrip("\r\n")
    for rule in security.DEFAULT_RULES:
        for match in rule.pattern.finditer(line):
            matched = match.group(0)
            if rule.validator is not None and not rule.validator(matched):
                continue
            counts_by_rule[rule.rule_id] = counts_by_rule.get(rule.rule_id, 0) + 1
            findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity=rule.severity,
                    code=rule.rule_id,
                    message=(
                        f"line {line_no}: detected {rule.rule_id} "
                        f"({security._mask_preview(matched)})"
                    ),
                )
            )


class _AuditJsonlProfile:
    def __init__(self) -> None:
        self.total_lines = 0
        self.valid_records = 0
        self.invalid_records = 0
        self.seen_hashes: set[bytes] = set()
        self.duplicates = 0
        self.key_counts: Counter[str] = Counter()
        self.text_lengths: list[int] = []
        self.estimated_tokens = 0

    def _record_obj(self, obj: Any) -> None:
        self.valid_records += 1
        if not isinstance(obj, dict):
            return
        row_chars = 0
        for key, val in obj.items():
            self.key_counts[str(key)] += 1
            if isinstance(val, str):
                row_chars += len(val)
                self.estimated_tokens += profiler._estimate_tokens(val)
            elif isinstance(val, list):
                for elem in val:
                    if isinstance(elem, dict):
                        for value in elem.values():
                            if isinstance(value, str):
                                row_chars += len(value)
                                self.estimated_tokens += profiler._estimate_tokens(value)
                    elif isinstance(elem, str):
                        row_chars += len(elem)
                        self.estimated_tokens += profiler._estimate_tokens(elem)
        self.text_lengths.append(row_chars)

    def add_parsed(self, digest: bytes, obj: Any, *, valid: bool) -> None:
        self.total_lines += 1
        if digest in self.seen_hashes:
            self.duplicates += 1
        else:
            self.seen_hashes.add(digest)
        if not valid:
            self.invalid_records += 1
            return
        self._record_obj(obj)

    def add(self, raw: bytes) -> None:
        if not raw.strip():
            return
        self.total_lines += 1
        stripped = raw.strip()
        if self.total_lines == 1 and stripped.startswith(_AUDIT_UTF8_BOM):
            stripped = stripped[3:]
        digest = hashlib.sha256(stripped).digest()
        if digest in self.seen_hashes:
            self.duplicates += 1
        else:
            self.seen_hashes.add(digest)
        try:
            obj = json.loads(stripped.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.invalid_records += 1
            return
        self._record_obj(obj)

    def finish(self) -> dict[str, Any]:
        self.text_lengths.sort()
        valid_records = self.valid_records
        return {
            "format": "jsonl",
            "records": self.total_lines,
            "validRecords": valid_records,
            "invalidRecords": self.invalid_records,
            "duplicates": self.duplicates,
            "duplicateRatio": round(self.duplicates / self.total_lines, 4)
            if self.total_lines
            else 0.0,
            "estimatedTokens": self.estimated_tokens,
            "topKeys": [
                {
                    "key": key,
                    "count": count,
                    "coverage": round(count / valid_records, 4) if valid_records else 0.0,
                }
                for key, count in self.key_counts.most_common(12)
            ],
            "charLength": {
                "min": self.text_lengths[0] if self.text_lengths else 0,
                "p50": profiler._percentile(self.text_lengths, 50),
                "p95": profiler._percentile(self.text_lengths, 95),
                "max": self.text_lengths[-1] if self.text_lengths else 0,
            },
        }


def _stream_audit_jsonl(
    handle: IO[bytes],
    repo_path: str,
    *,
    health_enabled: bool,
    scan_enabled: bool,
    profile_enabled: bool,
    scan_findings: list[models.HealthFinding],
    counts_by_rule: dict[str, int],
) -> tuple[list[models.HealthFinding], dict[str, Any] | None]:
    has_bom = False
    has_crlf = False
    non_empty = 0
    duplicates = 0
    seen_hashes: set[bytes] = set()
    invalid: models.HealthFinding | None = None
    invalid_utf8: UnicodeDecodeError | None = None
    lineno = 0
    file_offset = 0
    scan_line_no = 0
    jsonl_profile = _AuditJsonlProfile() if profile_enabled else None

    for raw_line in handle:
        has_cr = b"\r" in raw_line
        simple_line = (not has_cr) or (
            raw_line.endswith(b"\r\n") and b"\r" not in raw_line[:-2]
        )
        if (
            simple_line
            and health_enabled
            and invalid_utf8 is None
            and not (lineno == 0 and raw_line.startswith(_AUDIT_UTF8_BOM))
            and not (
                jsonl_profile is not None
                and jsonl_profile.total_lines == 0
                and raw_line.strip().startswith(_AUDIT_UTF8_BOM)
            )
        ):
            try:
                decoded = raw_line.decode("utf-8")
            except UnicodeDecodeError:
                decoded = ""
            else:
                raw_stripped = raw_line.strip()
                stripped = decoded.strip()
                same_stripped = (not raw_stripped and not stripped) or (
                    bool(raw_stripped)
                    and (decoded.isascii() or len(stripped.encode("utf-8")) == len(raw_stripped))
                )
                if same_stripped:
                    has_crlf = has_crlf or has_cr
                    file_offset += len(raw_line)
                    lineno += 1
                    if scan_enabled:
                        scan_line_no += 1
                        _audit_scan_line(
                            repo_path, scan_line_no, decoded, scan_findings, counts_by_rule
                        )
                    if not raw_stripped:
                        continue
                    digest = hashlib.sha256(raw_stripped).digest()
                    parsed_ok = False
                    parsed_obj: Any = None
                    was_valid = invalid is None
                    if was_valid or jsonl_profile is not None:
                        try:
                            parsed_obj = json.loads(stripped)
                            parsed_ok = True
                        except json.JSONDecodeError as exc:
                            if was_valid:
                                invalid = models.HealthFinding(
                                    path=repo_path,
                                    severity="error",
                                    code="invalid_jsonl",
                                    message=f"invalid JSONL in {repo_path} at line {lineno}: {exc.msg}",
                                )
                    if was_valid:
                        non_empty += 1
                        if parsed_ok:
                            if digest in seen_hashes:
                                duplicates += 1
                            else:
                                seen_hashes.add(digest)
                    if jsonl_profile is not None:
                        jsonl_profile.add_parsed(digest, parsed_obj, valid=parsed_ok)
                    continue

        if jsonl_profile is not None:
            jsonl_profile.add(raw_line)
        if scan_enabled:
            decoded_scan = raw_line.decode("utf-8", errors="replace")
            if simple_line:
                scan_line_no += 1
                _audit_scan_line(
                    repo_path, scan_line_no, decoded_scan, scan_findings, counts_by_rule
                )
            else:
                with io.StringIO(decoded_scan, newline="") as text:
                    for security_line in text:
                        scan_line_no += 1
                        _audit_scan_line(
                            repo_path, scan_line_no, security_line, scan_findings, counts_by_rule
                        )
        if not health_enabled or invalid_utf8 is not None:
            continue
        has_crlf = has_crlf or b"\r\n" in raw_line
        line_cursor = file_offset
        file_offset += len(raw_line)
        segments = _AUDIT_LONE_CR_RE.split(raw_line)
        for seg_idx, segment in enumerate(segments):
            if seg_idx > 0:
                line_cursor += 1
            seg_start = line_cursor
            line_cursor += len(segment)
            lineno += 1
            if lineno == 1:
                while segment.startswith(_AUDIT_UTF8_BOM):
                    has_bom = True
                    seg_start += len(_AUDIT_UTF8_BOM)
                    segment = segment[len(_AUDIT_UTF8_BOM) :]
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

    findings: list[models.HealthFinding] = []
    if invalid_utf8 is not None:
        findings.append(_audit_invalid_utf8(repo_path, invalid_utf8))
    else:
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
    return findings, jsonl_profile.finish() if jsonl_profile is not None else None


class _AuditValidatingRaw(io.RawIOBase):
    def __init__(self, raw: IO[bytes], encoding: str, *, chunk_size: int | None = None) -> None:
        self._raw = raw
        self._decoder = codecs.getincrementaldecoder(encoding)()
        self.error: UnicodeDecodeError | None = None
        self._chunk_size = chunk_size
        self._pending = b""
        self._finalized = False

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if not self._pending:
            data = self._raw.read(self._chunk_size or len(buffer))
            if not data:
                if self.error is None and not self._finalized:
                    self._finalized = True
                    try:
                        self._decoder.decode(b"", final=True)
                    except UnicodeDecodeError as exc:
                        self.error = exc
                return 0
            if self.error is None:
                try:
                    self._decoder.decode(data)
                except UnicodeDecodeError as exc:
                    self.error = exc
            self._pending = data
        data = self._pending[: len(buffer)]
        self._pending = self._pending[len(data) :]
        buffer[: len(data)] = data
        return len(data)


def _stream_audit_tabular(
    handle: IO[bytes],
    repo_path: str,
    *,
    delimiter: str,
    health_enabled: bool,
    plain_text_health: bool,
    scan_enabled: bool,
    scan_findings: list[models.HealthFinding],
    counts_by_rule: dict[str, int],
) -> tuple[list[models.HealthFinding], dict[str, Any]]:
    validating_raw = _AuditValidatingRaw(
        handle,
        "utf-8" if plain_text_health else "utf-8-sig",
        chunk_size=64 * 1024 if plain_text_health else None,
    )
    text = io.TextIOWrapper(
        cast(IO[bytes], validating_raw), encoding="utf-8-sig", errors="replace", newline=""
    )
    headers: list[str] = []
    rows = 0
    empty_cells: Counter[int] = Counter()
    mismatched_rows = 0
    truncated = False
    warnings: list[str] = []
    expected_cols: int | None = None
    mismatch: models.HealthFinding | None = None
    invalid_csv: models.HealthFinding | None = None
    health_decode_error: UnicodeDecodeError | None = None
    line_no = 0

    def scanned_lines() -> Iterator[str]:
        nonlocal line_no
        for raw_line in text:
            line_no += 1
            if scan_enabled:
                _audit_scan_line(repo_path, line_no, raw_line, scan_findings, counts_by_rule)
            yield raw_line

    try:
        reader = csv.reader(scanned_lines(), delimiter=delimiter)
        try:
            for idx, row in enumerate(reader):
                if health_enabled:
                    lineno = idx + 1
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
            if health_enabled:
                invalid_csv = models.HealthFinding(
                    path=repo_path,
                    severity="error",
                    code="invalid_csv",
                    message=f"malformed CSV in {repo_path}: {exc}",
                )
        health_decode_error = validating_raw.error
        if scan_enabled or plain_text_health:
            for raw_line in text:
                line_no += 1
                if scan_enabled:
                    _audit_scan_line(repo_path, line_no, raw_line, scan_findings, counts_by_rule)
        if plain_text_health:
            health_decode_error = validating_raw.error
    finally:
        text.detach()

    health: list[models.HealthFinding] = []
    if (health_enabled or plain_text_health) and health_decode_error is not None:
        health.append(_audit_invalid_utf8(repo_path, health_decode_error))
    elif health_enabled:
        if invalid_csv is not None:
            health.append(invalid_csv)
        elif mismatch is not None:
            health.append(mismatch)
    detail = {
        "format": "tsv" if delimiter == "\t" else "csv",
        "rows": rows,
        "columnCount": len(headers),
        "mismatchedRows": mismatched_rows,
        "truncated": truncated,
        "warnings": warnings,
        "columns": [
            {
                "name": name,
                "emptyCount": empty_cells.get(i, 0),
                "emptyRatio": round(empty_cells.get(i, 0) / rows, 4) if rows else 0.0,
            }
            for i, name in enumerate(headers[:20])
        ],
    }
    return health, detail


def _stream_audit_text(
    handle: IO[bytes],
    repo_path: str,
    *,
    health_enabled: bool,
    scan_enabled: bool,
    scan_findings: list[models.HealthFinding],
    counts_by_rule: dict[str, int],
) -> list[models.HealthFinding]:
    validating_raw = _AuditValidatingRaw(handle, "utf-8", chunk_size=64 * 1024)
    text = io.TextIOWrapper(
        cast(IO[bytes], validating_raw), encoding="utf-8", errors="replace", newline=""
    )
    try:
        for line_no, raw_line in enumerate(text, start=1):
            if scan_enabled:
                _audit_scan_line(repo_path, line_no, raw_line, scan_findings, counts_by_rule)
    finally:
        text.detach()
    if health_enabled and validating_raw.error is not None:
        return [_audit_invalid_utf8(repo_path, validating_raw.error)]
    return []


def _stream_audit_json(
    handle: IO[bytes],
    repo_path: str,
    *,
    health_enabled: bool,
    scan_enabled: bool,
    scan_findings: list[models.HealthFinding],
    counts_by_rule: dict[str, int],
) -> list[models.HealthFinding]:
    raw = handle.read()
    if scan_enabled:
        with io.StringIO(raw.decode("utf-8", errors="replace"), newline="") as text:
            for line_no, raw_line in enumerate(text, start=1):
                _audit_scan_line(repo_path, line_no, raw_line, scan_findings, counts_by_rule)
    if not health_enabled:
        return []
    try:
        json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        return [_audit_invalid_utf8(repo_path, exc)]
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


def _empty_audit_profile(suffix: str) -> dict[str, Any] | None:
    if suffix == ".jsonl":
        return _AuditJsonlProfile().finish()
    if suffix in {".csv", ".tsv"}:
        return {
            "format": suffix.lstrip("."),
            "rows": 0,
            "columnCount": 0,
            "mismatchedRows": 0,
            "truncated": False,
            "warnings": [],
            "columns": [],
        }
    return None


def _assemble_audit_profile(file_profiles: list[dict[str, Any]]) -> dict[str, Any]:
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
                total_est_tokens += int(detail.get("estimatedTokens", 0))
            elif fmt == "webdataset":
                total_webdataset_samples += int(detail["sampleCount"])
                total_est_tokens += int(detail.get("estimatedTokens", 0))
            else:
                total_tabular_rows += int(detail["rows"])
    return {
        "fileCount": len(file_profiles),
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
        "extensions": [
            {
                "extension": ext,
                "files": ext_counts[ext],
                "bytes": ext_bytes[ext],
                "share": round(ext_bytes[ext] / total_bytes, 4) if total_bytes else 0.0,
            }
            for ext in sorted(ext_bytes, key=lambda item: (-ext_bytes[item], item))
        ],
        "files": file_profiles,
    }


def _single_pass_audit_inputs(
    files: list[tuple[Path, str]],
) -> tuple[list[models.HealthFinding], dict[str, Any], dict[str, Any]]:
    health_findings: list[models.HealthFinding] = []
    scan_findings: list[models.HealthFinding] = []
    counts_by_rule: dict[str, int] = {}
    file_profiles: list[dict[str, Any]] = []

    for local_path, repo_path in files:
        size = local_path.stat().st_size
        suffix = local_path.suffix.lower()
        health_suffix = Path(repo_path).suffix.lower()
        profile_entry: dict[str, Any] = {
            "path": repo_path,
            "bytes": size,
            "extension": suffix or "(none)",
        }
        if repo_path.rsplit("/", 1)[-1] == ".gitattributes":
            health_findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity="error",
                    code="config_target",
                    message=f"repository configuration is not an ordinary upload target: {repo_path}",
                )
            )
            file_profiles.append(profile_entry)
            continue

        detail: dict[str, Any] | None = None
        with inspector.open_bound_file(local_path, partial(local_path.open, "rb")) as handle:
            head = handle.read(8192)
            handle.seek(0)
            if lfs.is_lfs_pointer(head[:512].decode("utf-8", errors="replace")):
                health_findings.append(
                    models.HealthFinding(
                        path=repo_path,
                        severity="error",
                        code="lfs_pointer",
                        message=f"local file looks like a Git LFS pointer: {repo_path}",
                    )
                )
            if not head:
                health_findings.append(
                    models.HealthFinding(
                        path=repo_path,
                        severity="error",
                        code="empty_file",
                        message=f"local file is empty (0 bytes): {repo_path}",
                    )
                )
                detail = _empty_audit_profile(suffix)
            else:
                if size > config.LARGE_FILE_WARN_BYTES:
                    health_findings.append(
                        models.HealthFinding(
                            path=repo_path,
                            severity="warning",
                            code="large_file",
                            message=(
                                f"local file exceeds {formatting.human_bytes(config.LARGE_FILE_WARN_BYTES)} "
                                f"({formatting.human_bytes(size)}) and may hit contents API limits: {repo_path}"
                            ),
                        )
                    )
                if "\\" in repo_path:
                    health_findings.append(
                        models.HealthFinding(
                            path=repo_path,
                            severity="error",
                            code="backslash_path",
                            message=f"path contains backslash separator: {repo_path}",
                        )
                    )

                scan_enabled = suffix in security.TEXT_SCAN_EXTENSIONS and b"\x00" not in head
                if suffix == ".jsonl":
                    deep_findings, detail = _stream_audit_jsonl(
                        handle,
                        repo_path,
                        health_enabled=health_suffix == ".jsonl",
                        scan_enabled=scan_enabled,
                        profile_enabled=True,
                        scan_findings=scan_findings,
                        counts_by_rule=counts_by_rule,
                    )
                    health_findings.extend(deep_findings)
                elif suffix in {".csv", ".tsv"}:
                    deep_findings, detail = _stream_audit_tabular(
                        handle,
                        repo_path,
                        delimiter="\t" if suffix == ".tsv" else ",",
                        health_enabled=health_suffix == ".csv",
                        plain_text_health=health_suffix == ".tsv",
                        scan_enabled=scan_enabled,
                        scan_findings=scan_findings,
                        counts_by_rule=counts_by_rule,
                    )
                    health_findings.extend(deep_findings)
                elif suffix == ".json":
                    health_findings.extend(
                        _stream_audit_json(
                            handle,
                            repo_path,
                            health_enabled=health_suffix == ".json",
                            scan_enabled=scan_enabled,
                            scan_findings=scan_findings,
                            counts_by_rule=counts_by_rule,
                        )
                    )
                elif archives.is_compressed_jsonl(repo_path):
                    health_findings.extend(
                        archives.inspect_compressed_jsonl(local_path, repo_path)
                    )
                    arch_scan_findings, arch_counts = archives.scan_compressed_jsonl(
                        local_path, repo_path
                    )
                    scan_findings.extend(arch_scan_findings)
                    for rule_id, count in arch_counts.items():
                        counts_by_rule[rule_id] = counts_by_rule.get(rule_id, 0) + count
                    try:
                        detail = archives.profile_compressed_jsonl(local_path, repo_path)
                    except Exception:
                        detail = None
                elif archives.is_webdataset_tar(repo_path):
                    health_findings.extend(
                        archives.inspect_webdataset_tar(local_path, repo_path)
                    )
                    arch_scan_findings, arch_counts = archives.scan_webdataset_tar(
                        local_path, repo_path
                    )
                    scan_findings.extend(arch_scan_findings)
                    for rule_id, count in arch_counts.items():
                        counts_by_rule[rule_id] = counts_by_rule.get(rule_id, 0) + count
                    try:
                        detail = archives.profile_webdataset_tar(local_path, repo_path)
                    except Exception:
                        detail = None
                elif suffix == ".parquet":
                    if health_suffix == ".parquet":
                        health_findings.extend(
                            parquet_io.inspect_parquet_file(local_path, repo_path)
                        )
                    if parquet_io.has_pyarrow():
                        for row_no, col_name, text_val in parquet_io.iter_parquet_text_values(
                            local_path
                        ):
                            security._record_rule_matches(
                                scan_findings,
                                counts_by_rule,
                                repo_path,
                                f"row {row_no} ({col_name})",
                                text_val,
                                security.DEFAULT_RULES,
                            )
                        detail = parquet_io.profile_parquet_file(local_path)
                elif suffix in security.TEXT_SCAN_EXTENSIONS or health_suffix in {".txt", ".md"}:
                    health_findings.extend(
                        _stream_audit_text(
                            handle,
                            repo_path,
                            health_enabled=health_suffix in {".txt", ".md"},
                            scan_enabled=scan_enabled,
                            scan_findings=scan_findings,
                            counts_by_rule=counts_by_rule,
                        )
                    )
        if detail is not None:
            profile_entry["profile"] = detail
        file_profiles.append(profile_entry)

    file_profiles.sort(key=lambda entry: str(entry["path"]))
    scan_result = {
        "totalFindings": len(scan_findings),
        "countsByRule": counts_by_rule,
        "findings": scan_findings,
        "redactedFiles": [],
        "applied": False,
    }
    return health_findings, scan_result, _assemble_audit_profile(file_profiles)


def compute_readiness_audit(
    files: list[tuple[Path, str]],
    *,
    health_findings: list[models.HealthFinding] | None = None,
    scan_result: dict[str, Any] | None = None,
    profile: dict[str, Any] | None = None,
    schema: str | None = None,
    check_media: bool = False,
    check_leakage: bool = False,
    near_leakage: bool = False,
    near_threshold: int = 3,
    benchmark: Path | None = None,
    check_quality: bool = False,
    min_score: int = 80,
    baseline_report: str | Path | dict[str, Any] | None = None,
    max_score_drop: int = 0,
    leakage_report: dict[str, Any] | None = None,
    quality_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run deep health check, secret/PII scan, and ML profiler to produce a 0-100 readiness score."""

    if isinstance(min_score, bool) or not isinstance(min_score, int) or not 0 <= min_score <= 100:
        die(
            f"--min-score must be an integer between 0 and 100 (got {min_score!r}).",
            error=UsageError,
        )

    normalized_schema = validators.validate_schema_name(schema)

    if (
        health_findings is None
        and scan_result is None
        and profile is None
        and _audit_fast_path_available()
    ):
        resolved_health, resolved_scan, resolved_profile = _single_pass_audit_inputs(files)
    else:
        resolved_health = (
            health_findings
            if health_findings is not None
            else inspector.inspect_local_files(files, deep=True)
        )
        resolved_scan = (
            scan_result
            if scan_result is not None
            else security.scan_dataset_files(files, redact=False, apply=False)
        )
        resolved_profile = profile if profile is not None else profiler.profile_dataset(files)

    resolved_leakage = leakage_report
    if resolved_leakage is None and (check_leakage or near_leakage or benchmark is not None):
        benchmark_files = leakage.collect_benchmark_files(benchmark) if benchmark is not None else None
        resolved_leakage = leakage.detect_split_leakage(
            files,
            near_duplicate=near_leakage,
            near_threshold=near_threshold,
            benchmark_files=benchmark_files,
            multimodal_aware=check_media,
        )

    resolved_quality = quality_report
    if resolved_quality is None and check_quality:
        resolved_quality = quality.analyze_dataset_quality(files)

    if health_findings is None:
        extra_health: list[models.HealthFinding] = []
        if normalized_schema is not None:
            extra_health.extend(validators.validate_dataset_schema(files, schema=normalized_schema))
        if check_media:
            extra_health.extend(validators.validate_multimodal_references(files))
        if resolved_leakage is not None:
            extra_health.extend(leakage.leakage_to_findings(resolved_leakage))
        if resolved_quality is not None:
            extra_health.extend(quality.quality_to_findings(resolved_quality))
        if extra_health:
            resolved_health = resolved_health + extra_health

    scan_findings: list[models.HealthFinding] = resolved_scan["findings"]

    all_findings = resolved_health + scan_findings
    health_errors = sum(1 for f in resolved_health if f.severity != "warning")
    health_warnings = sum(1 for f in resolved_health if f.severity == "warning")
    secret_errors = sum(1 for f in scan_findings if f.severity != "warning")
    pii_warnings = sum(1 for f in scan_findings if f.severity == "warning")

    score = 100
    score -= min(50, health_errors * 20)
    score -= min(15, health_warnings * 3)
    score -= min(50, secret_errors * 25)
    score -= min(15, pii_warnings * 4)
    if resolved_profile["jsonlDuplicateRatio"] > 0.05:
        score -= 10
    elif resolved_profile["jsonlDuplicateRatio"] > 0.01:
        score -= 5
    score = max(0, min(100, score))

    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    else:
        grade = "F"

    result: dict[str, Any] = {
        "score": score,
        "grade": grade,
        "counts": {
            "healthErrors": health_errors,
            "healthWarnings": health_warnings,
            "secretErrors": secret_errors,
            "piiWarnings": pii_warnings,
            "totalFindings": len(all_findings),
        },
        "profile": resolved_profile,
        "findings": [f.as_dict() for f in all_findings],
        "_finding_objects": all_findings,
    }
    if resolved_leakage is not None:
        result["leakage"] = resolved_leakage
    if resolved_quality is not None:
        result["quality"] = {k: v for k, v in resolved_quality.items() if k != "findings"}

    reg_result: dict[str, Any] | None = None
    if baseline_report is not None:
        baseline_payload = (
            baseline_report
            if isinstance(baseline_report, dict)
            else regression.load_audit_report(Path(baseline_report))
        )
        reg_result = regression.compare_audit_reports(
            baseline_payload, result, max_score_drop=max_score_drop
        )
        result["regression"] = reg_result

    base_ready = score >= 80 and health_errors == 0 and secret_errors == 0
    score_threshold_passed = score >= min_score
    regression_passed = True if reg_result is None else bool(reg_result["passed"])

    blocking_reasons: list[str] = []
    if health_errors > 0:
        blocking_reasons.append(f"{health_errors} health error(s) must be resolved before upload")
    if secret_errors > 0:
        blocking_reasons.append(f"{secret_errors} secret/PII error(s) must be resolved before upload")
    if not score_threshold_passed:
        blocking_reasons.append(
            f"readiness score {score}/100 is below --min-score {min_score}"
        )
    if not regression_passed and reg_result is not None:
        blocking_reasons.extend(str(reason) for reason in reg_result.get("reasons", []))

    result["baseReady"] = base_ready
    result["minScore"] = min_score
    result["scoreThresholdPassed"] = score_threshold_passed
    result["regressionPassed"] = regression_passed
    result["blockingReasons"] = blocking_reasons
    result["ready"] = (
        health_errors == 0 and secret_errors == 0 and score_threshold_passed and regression_passed
    )
    return result


def render_audit_html(audit: dict[str, Any], *, title: str = "AI Studio Dataset Readiness Report") -> str:
    """Render a zero-dependency, CSP-hardened self-contained HTML audit report."""

    score = int(audit["score"])
    grade = str(audit["grade"])
    ready = bool(audit["ready"])
    profile = audit["profile"]
    counts = audit["counts"]
    if not ready:
        badge_color = "#b91c1c"
    elif score >= 85:
        badge_color = "#15803d"
    elif score >= 60:
        badge_color = "#b45309"
    else:
        badge_color = "#b91c1c"
    ready_label = "READY FOR UPLOAD" if ready else "ACTION REQUIRED"

    ext_rows = "".join(
        f"<tr><td><code>{html.escape(str(e['extension']))}</code></td>"
        f"<td>{e['files']}</td>"
        f"<td>{html.escape(formatting.human_bytes(int(e['bytes'])))}</td>"
        f"<td>{e['share'] * 100:.1f}%</td></tr>"
        for e in profile["extensions"]
    )
    finding_rows = "".join(
        f"<tr><td><span class='sev sev-{html.escape(str(f['severity']))}'>"
        f"{html.escape(str(f['severity']).upper())}</span></td>"
        f"<td><code>{html.escape(str(f['code']))}</code></td>"
        f"<td><code>{html.escape(str(f['path']))}</code></td>"
        f"<td>{html.escape(str(f['message']))}</td></tr>"
        for f in audit["findings"]
    ) or "<tr><td colspan='4' style='text-align:center;color:#15803d'>No issues detected.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }}
  .wrap {{ max-width: 980px; margin: 32px auto; padding: 0 20px; }}
  .hero {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 24px; display: flex; justify-content: space-between; align-items: center; gap: 16px; }}
  .score-box {{ text-align: center; background: {badge_color}; color: #fff; padding: 16px 24px; border-radius: 10px; min-width: 120px; }}
  .score-num {{ font-size: 36px; font-weight: 800; line-height: 1; }}
  .score-grade {{ font-size: 14px; opacity: .95; margin-top: 4px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 20px 0; }}
  .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi-val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin: 16px 0; }}
  h2 {{ margin: 0 0 12px 0; font-size: 18px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
  th {{ color: #475569; font-weight: 600; background: #f8fafc; }}
  .sev {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .sev-error {{ background: #fee2e2; color: #991b1b; }}
  .sev-warning {{ background: #fef3c7; color: #92400e; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12.5px; }}
  .footer {{ text-align: center; color: #64748b; font-size: 12px; margin-top: 24px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1 style="margin:0 0 6px 0;font-size:24px">{html.escape(title)}</h1>
      <div style="color:#475569;font-size:14px">Status: <strong>{ready_label}</strong> &middot; aistudio-dataset-guard v{html.escape(__version__)}</div>
    </div>
    <div class="score-box">
      <div class="score-num">{score}</div>
      <div class="score-grade">Grade {html.escape(grade)} / 100</div>
    </div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Files</div><div class="kpi-val">{profile['fileCount']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Total Size</div><div class="kpi-val">{html.escape(str(profile['totalHuman']))}</div></div>
    <div class="kpi"><div class="kpi-label">JSONL Records</div><div class="kpi-val">{profile['jsonlRecords']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Est. Tokens</div><div class="kpi-val">~{profile['estimatedTokens']:,}</div></div>
    <div class="kpi"><div class="kpi-label">Errors / Warnings</div><div class="kpi-val">{counts['healthErrors'] + counts['secretErrors']} / {counts['healthWarnings'] + counts['piiWarnings']}</div></div>
  </div>
  <div class="card">
    <h2>Extension Breakdown</h2>
    <table><thead><tr><th>Extension</th><th>Files</th><th>Size</th><th>Share</th></tr></thead><tbody>{ext_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>Health &amp; Security Findings ({counts['totalFindings']})</h2>
    <table><thead><tr><th>Severity</th><th>Rule</th><th>Path</th><th>Detail</th></tr></thead><tbody>{finding_rows}</tbody></table>
  </div>
  <div class="footer">Generated by aistudio-dataset-guard v{html.escape(__version__)}</div>
</div>
</body>
</html>
"""


SUPPORTED_PIPELINE_STEPS = frozenset({"fix", "scan", "check", "stats", "audit", "lock", "card"})


def run_local_pipeline(
    dataset_dir: Path,
    files: list[tuple[Path, str]],
    *,
    steps: list[str],
    apply: bool = False,
    repo_id: str | None = None,
    branch: str = "master",
    lock_output: Path | None = None,
    card_output: Path | None = None,
    html_output: Path | None = None,
    sarif_output: Path | None = None,
    excludes: list[str] | None = None,
    schema: str | None = None,
    check_media: bool = False,
    check_leakage: bool = False,
    near_leakage: bool = False,
    near_threshold: int = 3,
    benchmark: Path | None = None,
    check_quality: bool = False,
    min_score: int = 80,
    baseline_report: str | Path | None = None,
    max_score_drop: int = 0,
) -> dict[str, Any]:
    """Execute a fail-fast declarative local dataset preparation pipeline."""

    if not steps:
        die("Pipeline requires at least one step.", error=UsageError)
    for step in steps:
        if step not in SUPPORTED_PIPELINE_STEPS:
            die(
                f"Unsupported pipeline step {step!r}. Supported: {', '.join(sorted(SUPPORTED_PIPELINE_STEPS))}.",
                error=UsageError,
            )
    normalized_schema = validators.validate_schema_name(schema)

    step_results: list[dict[str, Any]] = []
    started_all = time.monotonic()
    active_files = list(files)
    root_resolved = dataset_dir.resolve() if dataset_dir.is_dir() else None
    cached_health: list[models.HealthFinding] | None = None
    cached_scan: dict[str, Any] | None = None
    cached_profile: dict[str, Any] | None = None
    cached_leakage: dict[str, Any] | None = None
    cached_quality: dict[str, Any] | None = None

    def _invalidate_caches() -> None:
        nonlocal cached_health, cached_scan, cached_profile, cached_leakage, cached_quality
        cached_health = None
        cached_scan = None
        cached_profile = None
        cached_leakage = None
        cached_quality = None

    def _rebind() -> None:
        nonlocal active_files
        active_files = [
            (snapshot.validate_local_upload_file(lp, root=root_resolved), rp)
            for lp, rp in active_files
        ]
        _invalidate_caches()

    def _refresh_from_dir() -> None:
        nonlocal active_files
        if root_resolved is None:
            _rebind()
            return
        refreshed = snapshot.iter_files(root_resolved)
        patterns = list(excludes or []) + ignore.load_guardignore(root_resolved)
        if patterns:
            refreshed, _ignored = ignore.filter_files(refreshed, patterns)
        active_files = refreshed
        _invalidate_caches()

    for step_index, step in enumerate(steps):
        read_only_step = step in {"check", "stats", "audit"} or (step == "scan" and not apply)
        has_later_read_only = False
        if read_only_step:
            for later_step in steps[step_index + 1 :]:
                if later_step == "fix" or (later_step == "scan" and apply):
                    break
                if later_step in {"check", "stats", "audit"} or later_step == "scan":
                    has_later_read_only = True
                    break
        if (
            has_later_read_only
            and schema is None
            and not check_media
            and not check_leakage
            and not near_leakage
            and benchmark is None
            and not check_quality
            and cached_health is None
            and cached_scan is None
            and cached_profile is None
            and _audit_fast_path_available()
        ):
            cached_health, cached_scan, cached_profile = _single_pass_audit_inputs(active_files)

        t0 = time.monotonic()
        detail = ""
        if step == "fix":
            fixed = sanitizer.fix_dataset_files(active_files, dedupe_jsonl=False, apply=apply)
            if apply and fixed:
                _rebind()
            detail = f"{len(fixed)} file(s) {'fixed' if apply else 'would be fixed'}"
        elif step == "scan":
            scan_res = (
                cached_scan
                if not apply and cached_scan is not None
                else security.scan_dataset_files(active_files, redact=apply, apply=apply)
            )
            n = int(scan_res["totalFindings"])
            if apply and scan_res["redactedFiles"]:
                _rebind()
            else:
                cached_scan = scan_res
            detail = f"{n} finding(s)"
            if n and not apply:
                die(f"Pipeline blocked at step 'scan': {n} secret/PII finding(s).", error=PreflightError)
        elif step == "check":
            if cached_health is not None:
                findings = cached_health
            else:
                if cached_leakage is None and (
                    check_leakage or near_leakage or benchmark is not None
                ):
                    benchmark_files = (
                        leakage.collect_benchmark_files(benchmark) if benchmark is not None else None
                    )
                    cached_leakage = leakage.detect_split_leakage(
                        active_files,
                        near_duplicate=near_leakage,
                        near_threshold=near_threshold,
                        benchmark_files=benchmark_files,
                        multimodal_aware=check_media,
                    )
                if cached_quality is None and check_quality:
                    cached_quality = quality.analyze_dataset_quality(active_files)
                findings = inspector.inspect_local_files(
                    active_files,
                    deep=True,
                    schema=normalized_schema,
                    check_media=check_media,
                    check_leakage=False,
                    near_leakage=False,
                    benchmark=None,
                    check_quality=False,
                )
                if cached_leakage is not None:
                    findings = findings + leakage.leakage_to_findings(cached_leakage)
                if cached_quality is not None:
                    findings = findings + quality.quality_to_findings(cached_quality)
            cached_health = findings
            errs = [f for f in findings if f.severity != "warning"]
            detail = f"{len(errs)} error(s), {len(findings) - len(errs)} warning(s)"
            if errs:
                die(f"Pipeline blocked at step 'check': {len(errs)} preflight error(s).", error=PreflightError)
        elif step == "stats":
            prof = cached_profile if cached_profile is not None else profiler.profile_dataset(active_files)
            cached_profile = prof
            detail = f"{prof['fileCount']} files, {prof['totalHuman']}, {prof['jsonlRecords']} jsonl records"
        elif step == "audit":
            audit = compute_readiness_audit(
                active_files,
                health_findings=cached_health,
                scan_result=cached_scan,
                profile=cached_profile,
                schema=normalized_schema,
                check_media=check_media,
                check_leakage=check_leakage,
                near_leakage=near_leakage,
                near_threshold=near_threshold,
                benchmark=benchmark,
                check_quality=check_quality,
                min_score=min_score,
                baseline_report=baseline_report,
                max_score_drop=max_score_drop,
                leakage_report=cached_leakage,
                quality_report=cached_quality,
            )
            detail = f"score={audit['score']}/100 grade={audit['grade']}"
            if html_output is not None:
                html_output.parent.mkdir(parents=True, exist_ok=True)
                paths.atomic_write_bytes(html_output, render_audit_html(audit).encode("utf-8"))
            if sarif_output is not None:
                doc = sarif.build_sarif_report(audit["_finding_objects"], tool_version=__version__)
                sarif.write_sarif_report(sarif_output, doc)
            if not audit["ready"]:
                die(
                    f"Pipeline blocked at step 'audit': readiness score {audit['score']}/100 ({audit['grade']}).",
                    error=PreflightError,
                )
        elif step == "lock":
            target = lock_output or (dataset_dir / "dataset.lock.json")
            payload = receipt.build_receipt(
                active_files,
                repo_id=repo_id,
                branch=branch,
                tool_version=__version__,
                exclude_path=target,
            )
            if apply:
                resolved, digest = receipt.write_receipt(target, payload, force=True)
                detail = f"wrote {resolved.name} ({digest[:12]})"
            else:
                detail = f"dry-run would write {target.name} ({payload['fileCount']} files)"
        elif step == "card":
            target = card_output or (dataset_dir / "README.md")
            lock_target = lock_output or (dataset_dir / "dataset.lock.json")
            card_md = inspector.generate_dataset_card(
                dataset_dir,
                repo_id=repo_id,
                files=active_files,
                excludes=excludes,
                exclude_paths={target.resolve(), lock_target.resolve()},
            )
            if apply:
                card_bytes = card_md.encode("utf-8")
                paths.atomic_write_bytes(target, card_bytes)
                _refresh_from_dir()
                detail = f"wrote {target.name} ({len(card_bytes)} bytes)"
            else:
                detail = f"dry-run would write {target.name}"

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        step_results.append(
            {"step": step, "status": "ok", "elapsedMs": elapsed_ms, "detail": detail}
        )

    return {
        "steps": step_results,
        "totalElapsedMs": int((time.monotonic() - started_all) * 1000),
        "applied": apply,
    }
