"""Zero-dependency streaming inspect, profile, and scan for ``.jsonl.gz`` and WebDataset tar archives."""

from __future__ import annotations

import codecs
import gzip
import hashlib
import json
import ntpath
import tarfile
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import IO, Any

from . import client, inspector, lfs, models, profiler, security, validators

DEFAULT_MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_TAR_MEMBERS = 100_000
MAX_FINDINGS_PER_ARCHIVE = 50
MAX_JSON_MEMBER_BYTES = 16 * 1024 * 1024

TEXT_MEMBER_EXTENSIONS = frozenset(
    {".txt", ".json", ".jsonl", ".caption", ".csv", ".tsv", ".yaml", ".yml", ".md"}
)
_TOKEN_MEMBER_EXTENSIONS = frozenset({".txt", ".json", ".caption"})

_GZIP_STREAM_ERRORS = (gzip.BadGzipFile, EOFError, OSError, zlib.error)
_TAR_STREAM_ERRORS = (tarfile.TarError, EOFError, OSError, zlib.error)
_STREAM_CHUNK_BYTES = 64 * 1024
# A line without a newline this long is pathological; yield it instead of buffering to the budget.
_MAX_LINE_BYTES = 16 * 1024 * 1024
_LFS_POINTER_HEAD_BYTES = 1024
_MAX_LISTED_SAMPLE_KEYS = 5


def is_compressed_jsonl(path: str | Path) -> bool:
    """Return True for gzip-compressed JSONL files (``.jsonl.gz``, case-insensitive)."""

    return Path(path).name.lower().endswith(".jsonl.gz")


def is_webdataset_tar(path: str | Path) -> bool:
    """Return True for WebDataset tar archives (``.tar``, ``.tar.gz``, ``.tgz``, case-insensitive)."""

    return Path(path).name.lower().endswith((".tar", ".tar.gz", ".tgz"))


class _Budget:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.consumed = 0
        self.exceeded = False

    def charge(self, count: int) -> None:
        self.consumed += count
        if self.consumed > self.limit:
            self.exceeded = True


class _Collector:
    """Cap stored findings while always keeping stream-level limit and corruption findings."""

    def __init__(self, repo_path: str) -> None:
        self._repo_path = repo_path
        self._critical: list[models.HealthFinding] = []
        self._items: list[models.HealthFinding] = []

    def add(self, severity: str, code: str, message: str, *, critical: bool = False) -> None:
        target = self._critical if critical else self._items
        if len(target) < MAX_FINDINGS_PER_ARCHIVE:
            target.append(
                models.HealthFinding(
                    path=self._repo_path, severity=severity, code=code, message=message
                )
            )

    def extend(self, items: list[models.HealthFinding]) -> None:
        for item in items:
            if len(self._items) >= MAX_FINDINGS_PER_ARCHIVE:
                return
            self._items.append(item)

    def findings(self) -> list[models.HealthFinding]:
        return (self._critical + self._items)[:MAX_FINDINGS_PER_ARCHIVE]


def _iter_stream_lines(chunks: Iterable[bytes], budget: _Budget | None = None) -> Iterator[bytes]:
    """Yield newline-split lines while charging every decompressed chunk to ``budget``."""

    pending = b""
    for chunk in chunks:
        if budget is not None:
            budget.charge(len(chunk))
            if budget.exceeded:
                return
        if len(pending) >= _MAX_LINE_BYTES:
            yield pending
            pending = b""
        *lines, pending = (pending + chunk).split(b"\n")
        yield from lines
    if pending:
        yield pending


class _GzipJsonlReader:
    def __init__(self, local_path: Path, repo_path: str, *, max_decompressed_bytes: int) -> None:
        self._local_path = local_path
        self.repo_path = repo_path
        self.budget = _Budget(max_decompressed_bytes)
        self.collector = _Collector(repo_path)
        self.corrupt: Exception | None = None

    def lines(self) -> Iterator[bytes]:
        try:
            with inspector.open_bound_file(
                self._local_path, lambda: self._local_path.open("rb")
            ) as handle:
                with gzip.GzipFile(fileobj=handle, mode="rb") as compressed:
                    yield from _iter_stream_lines(
                        iter(lambda: compressed.read(_STREAM_CHUNK_BYTES), b""), self.budget
                    )
        except _GZIP_STREAM_ERRORS as exc:
            self.corrupt = exc

    def record_stream_findings(self) -> None:
        if self.budget.exceeded:
            self.collector.add(
                "error",
                "archive_bomb_limit",
                f"decompressed size of {self.repo_path} exceeds the "
                f"{self.budget.limit} byte safety budget; reading stopped",
                critical=True,
            )
        if self.corrupt is not None:
            self.collector.add(
                "error",
                "corrupt_gzip",
                f"corrupt or truncated gzip stream {self.repo_path}: {self.corrupt}",
                critical=True,
            )


def _is_unsafe_member(member: tarfile.TarInfo) -> bool:
    parts = member.name.replace("\\", "/").split("/")
    return (
        member.name.startswith(("/", "\\"))
        or ".." in parts
        or bool(ntpath.splitdrive(member.name)[0])
        or member.issym()
        or member.islnk()
        or member.isdev()
        or member.isfifo()
    )


def _sample_key(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return name[: len(name) - len(base)] + base.partition(".")[0]


class _TarReader:
    """Stream a WebDataset tar once, enforcing member, path-safety, and decompression limits."""

    def __init__(
        self, local_path: Path, repo_path: str, *, max_decompressed_bytes: int, max_members: int
    ) -> None:
        self._local_path = local_path
        self.repo_path = repo_path
        self.budget = _Budget(max_decompressed_bytes)
        self._max_members = max_members
        self.collector = _Collector(repo_path)
        self.corrupt: Exception | None = None
        self.truncated = False
        self._stopped = False
        self.member_count = 0
        self.total_uncompressed_bytes = 0
        self.extensions: Counter[str] = Counter()
        self.samples: dict[str, set[str]] = {}

    def iter_members(self) -> Iterator[tuple[tarfile.TarInfo, IO[bytes]]]:
        # tarfile treats a stream that ends inside a header or block padding as a regular end-of-archive.
        try:
            with inspector.open_bound_file(
                self._local_path, lambda: self._local_path.open("rb")
            ) as handle:
                with tarfile.open(fileobj=handle, mode="r|*") as archive:
                    for member in archive:
                        stream = self._accept(member, archive)
                        if self._stopped:
                            return
                        if stream is not None:
                            yield member, stream
        except _TAR_STREAM_ERRORS as exc:
            self._record_corrupt(exc)

    def _record_corrupt(self, exc: Exception) -> None:
        if self.corrupt is not None:
            return
        self.corrupt = exc
        self.truncated = True
        self.collector.add(
            "error",
            "corrupt_tar",
            f"corrupt or truncated tar archive {self.repo_path}: {exc}",
            critical=True,
        )

    def read(self, stream: IO[bytes], size: int = -1) -> bytes | None:
        """Read member payload under the corruption guard; None once the stream is corrupt."""

        try:
            return stream.read(size)
        except _TAR_STREAM_ERRORS as exc:
            self._record_corrupt(exc)
            return None

    def iter_chunks(self, stream: IO[bytes]) -> Iterator[bytes]:
        while chunk := self.read(stream, _STREAM_CHUNK_BYTES):
            yield chunk

    def _accept(self, member: tarfile.TarInfo, archive: tarfile.TarFile) -> IO[bytes] | None:
        self.member_count += 1
        if self.member_count > self._max_members:
            self.truncated = True
            self._stopped = True
            self.collector.add(
                "error",
                "archive_member_limit",
                f"tar archive {self.repo_path} exceeds the maximum of {self._max_members} members",
                critical=True,
            )
            return None
        if _is_unsafe_member(member):
            self.collector.add(
                "error", "tar_unsafe_member", f"unsafe tar member rejected: {member.name}"
            )
            return None
        if not member.isreg():
            return None
        # Tar headers declare the exact payload size, so the budget is charged before any payload read.
        self.budget.charge(member.size)
        if self.budget.exceeded:
            self.truncated = True
            self._stopped = True
            self.collector.add(
                "error",
                "archive_bomb_limit",
                f"decompressed size of {self.repo_path} exceeds the "
                f"{self.budget.limit} byte safety budget; reading stopped",
                critical=True,
            )
            return None
        self.total_uncompressed_bytes += member.size
        extension = Path(member.name).suffix.lower()
        self.extensions[extension] += 1
        self.samples.setdefault(_sample_key(member.name), set()).add(extension)
        if member.size == 0:
            self.collector.add(
                "warning", "tar_empty_member", f"tar member is empty (0 bytes): {member.name}"
            )
            return None
        return archive.extractfile(member)


def inspect_compressed_jsonl(
    local_path: Path,
    repo_path: str,
    *,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> list[models.HealthFinding]:
    """Inspect a gzip-compressed JSONL file in a single bounded stream."""

    reader = _GzipJsonlReader(local_path, repo_path, max_decompressed_bytes=max_decompressed_bytes)
    records = 0
    duplicates = 0
    seen: set[bytes] = set()
    for lineno, raw in enumerate(reader.lines(), start=1):
        stripped = raw.strip()
        if lineno == 1:
            stripped = stripped.removeprefix(client.UTF8_BOM)
        if not stripped:
            continue
        records += 1
        try:
            text = stripped.decode("utf-8")
        except UnicodeDecodeError as exc:
            reader.collector.add(
                "error",
                "invalid_utf8",
                f"invalid UTF-8 encoding in {repo_path} at line {lineno}: {exc}",
            )
            break
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            reader.collector.add(
                "error",
                "invalid_jsonl",
                f"invalid JSONL in {repo_path} at line {lineno}: {exc.msg}",
            )
            continue
        digest = hashlib.sha256(stripped).digest()
        if digest in seen:
            duplicates += 1
        else:
            seen.add(digest)
    reader.record_stream_findings()
    if duplicates:
        reader.collector.add(
            "warning",
            "duplicate_jsonl_lines",
            f"JSONL file contains {duplicates} exact duplicate line(s): {repo_path}",
        )
    if records == 0 and reader.corrupt is None and not reader.budget.exceeded:
        reader.collector.add("error", "empty_jsonl", f"JSONL file is empty: {repo_path}")
    return reader.collector.findings()


def profile_compressed_jsonl(
    local_path: Path,
    repo_path: str,
    *,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> dict[str, Any]:
    """Profile a gzip-compressed JSONL file with the ``profiler._profile_jsonl`` summary shape.

    Raises the decompression error for a corrupt stream and returns the partial summary with
    ``truncated=True`` when the decompression budget stopped the read.
    """

    reader = _GzipJsonlReader(local_path, repo_path, max_decompressed_bytes=max_decompressed_bytes)
    total_lines = 0
    valid_records = 0
    invalid_records = 0
    duplicates = 0
    seen: set[bytes] = set()
    key_counts: Counter[str] = Counter()
    text_lengths: list[int] = []
    est_tokens = 0
    for raw in reader.lines():
        stripped = raw.strip()
        if not stripped:
            continue
        total_lines += 1
        digest = hashlib.sha256(stripped).digest()
        if digest in seen:
            duplicates += 1
        else:
            seen.add(digest)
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
                    est_tokens += profiler._estimate_tokens(val)
                elif isinstance(val, list):
                    for elem in val:
                        if isinstance(elem, dict):
                            for v in elem.values():
                                if isinstance(v, str):
                                    row_chars += len(v)
                                    est_tokens += profiler._estimate_tokens(v)
                        elif isinstance(elem, str):
                            row_chars += len(elem)
                            est_tokens += profiler._estimate_tokens(elem)
            text_lengths.append(row_chars)
    corrupt = reader.corrupt
    if corrupt is not None:
        raise corrupt
    text_lengths.sort()
    dup_ratio = (duplicates / total_lines) if total_lines else 0.0
    return {
        "format": "jsonl.gz",
        "records": total_lines,
        "validRecords": valid_records,
        "invalidRecords": invalid_records,
        "duplicates": duplicates,
        "duplicateRatio": round(dup_ratio, 4),
        "estimatedTokens": est_tokens,
        "topKeys": [
            {
                "key": k,
                "count": c,
                "coverage": round(c / valid_records, 4) if valid_records else 0.0,
            }
            for k, c in key_counts.most_common(12)
        ],
        "charLength": {
            "min": text_lengths[0] if text_lengths else 0,
            "p50": profiler._percentile(text_lengths, 50),
            "p95": profiler._percentile(text_lengths, 95),
            "max": text_lengths[-1] if text_lengths else 0,
        },
        "truncated": reader.budget.exceeded,
    }


def scan_compressed_jsonl(
    local_path: Path,
    repo_path: str,
    *,
    rules: tuple[security.ScanRule, ...] = security.DEFAULT_RULES,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> tuple[list[models.HealthFinding], dict[str, int]]:
    """Scan a gzip-compressed JSONL file line by line for secrets and PII."""

    reader = _GzipJsonlReader(local_path, repo_path, max_decompressed_bytes=max_decompressed_bytes)
    findings: list[models.HealthFinding] = []
    counts_by_rule: dict[str, int] = {}
    for lineno, raw in enumerate(reader.lines(), start=1):
        line = raw.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        security._record_rule_matches(
            findings, counts_by_rule, repo_path, f"line {lineno}", line, rules
        )
        if len(findings) >= MAX_FINDINGS_PER_ARCHIVE:
            break
    reader.record_stream_findings()
    reader.collector.extend(findings)
    return reader.collector.findings(), counts_by_rule


def _incomplete_samples_message(reader: _TarReader) -> str | None:
    """Describe samples missing modalities of the modal extension set, if a strict majority has it."""

    if len(reader.samples) < 2:
        return None
    modal_extensions, modal_count = Counter(
        frozenset(extensions) for extensions in reader.samples.values()
    ).most_common(1)[0]
    if modal_count * 2 <= len(reader.samples):
        return None
    missing = sorted(
        key for key, extensions in reader.samples.items() if not modal_extensions <= extensions
    )
    if not missing:
        return None
    listed = ", ".join(missing[:_MAX_LISTED_SAMPLE_KEYS])
    if len(missing) > _MAX_LISTED_SAMPLE_KEYS:
        listed += ", ..."
    return (
        f"{len(missing)} of {len(reader.samples)} WebDataset samples in {reader.repo_path} lack "
        f"modalities of the common set {sorted(modal_extensions)}: {listed}"
    )


def inspect_webdataset_tar(
    local_path: Path,
    repo_path: str,
    *,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_members: int = DEFAULT_MAX_TAR_MEMBERS,
) -> list[models.HealthFinding]:
    """Inspect a WebDataset tar archive in one streaming pass without extracting to disk."""

    reader = _TarReader(
        local_path,
        repo_path,
        max_decompressed_bytes=max_decompressed_bytes,
        max_members=max_members,
    )
    for member, stream in reader.iter_members():
        head = reader.read(stream, _LFS_POINTER_HEAD_BYTES)
        if head is None:
            break
        if lfs.is_lfs_pointer(head.decode("utf-8", errors="ignore")):
            reader.collector.add(
                "error",
                "tar_lfs_pointer",
                f"tar member is a Git LFS pointer instead of real data: {member.name}",
            )
            continue
        extension = Path(member.name).suffix.lower()
        magic_checker = validators._MAGIC_CHECKS.get(extension)
        if magic_checker is not None:
            if not magic_checker(head):
                reader.collector.add(
                    "error",
                    "tar_corrupt_media",
                    f"media member header does not match {extension} signature: {member.name}",
                )
            continue
        if extension == ".json" and member.size <= MAX_JSON_MEMBER_BYTES:
            tail = reader.read(stream)
            if tail is None:
                continue
            try:
                json.loads((head + tail).decode("utf-8"))
            except UnicodeDecodeError as exc:
                reader.collector.add(
                    "error",
                    "tar_invalid_json",
                    f"JSON member is not valid UTF-8: {member.name}: {exc}",
                )
            except json.JSONDecodeError as exc:
                reader.collector.add(
                    "error",
                    "tar_invalid_json",
                    f"invalid JSON member {member.name} at line {exc.lineno}: {exc.msg}",
                )
    if not reader.truncated:
        incomplete = _incomplete_samples_message(reader)
        if incomplete is not None:
            reader.collector.add("warning", "webdataset_incomplete_samples", incomplete)
    return reader.collector.findings()


def _estimate_member_tokens(chunks: Iterable[bytes]) -> int:
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    total = 0
    for chunk in chunks:
        total += profiler._estimate_tokens(decoder.decode(chunk))
    tail = decoder.decode(b"", final=True)
    if tail:
        total += profiler._estimate_tokens(tail)
    return total


def profile_webdataset_tar(
    local_path: Path,
    repo_path: str,
    *,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_members: int = DEFAULT_MAX_TAR_MEMBERS,
) -> dict[str, Any]:
    """Profile a WebDataset tar archive in one streaming pass.

    Raises the archive error for a corrupt tar and returns the partial summary with
    ``truncated=True`` when the member or decompression limit stopped the read.
    """

    reader = _TarReader(
        local_path,
        repo_path,
        max_decompressed_bytes=max_decompressed_bytes,
        max_members=max_members,
    )
    est_tokens = 0
    for member, stream in reader.iter_members():
        if Path(member.name).suffix.lower() in _TOKEN_MEMBER_EXTENSIONS:
            est_tokens += _estimate_member_tokens(reader.iter_chunks(stream))
    corrupt = reader.corrupt
    if corrupt is not None:
        raise corrupt
    return {
        "format": "webdataset",
        "memberCount": reader.member_count,
        "sampleCount": len(reader.samples),
        "totalUncompressedBytes": reader.total_uncompressed_bytes,
        "extensions": dict(reader.extensions.most_common()),
        "estimatedTokens": est_tokens,
        "truncated": reader.truncated,
    }


def scan_webdataset_tar(
    local_path: Path,
    repo_path: str,
    *,
    rules: tuple[security.ScanRule, ...] = security.DEFAULT_RULES,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_members: int = DEFAULT_MAX_TAR_MEMBERS,
) -> tuple[list[models.HealthFinding], dict[str, int]]:
    """Scan the text-like members of a WebDataset tar for secrets and PII without extracting to disk."""

    reader = _TarReader(
        local_path,
        repo_path,
        max_decompressed_bytes=max_decompressed_bytes,
        max_members=max_members,
    )
    findings: list[models.HealthFinding] = []
    counts_by_rule: dict[str, int] = {}
    for member, stream in reader.iter_members():
        if Path(member.name).suffix.lower() not in TEXT_MEMBER_EXTENSIONS:
            continue
        member_path = f"{repo_path}::{member.name}"
        for lineno, raw in enumerate(_iter_stream_lines(reader.iter_chunks(stream)), start=1):
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            security._record_rule_matches(
                findings, counts_by_rule, member_path, f"line {lineno}", line, rules
            )
            if len(findings) >= MAX_FINDINGS_PER_ARCHIVE:
                break
        if len(findings) >= MAX_FINDINGS_PER_ARCHIVE:
            break
    reader.collector.extend(findings)
    return reader.collector.findings(), counts_by_rule
