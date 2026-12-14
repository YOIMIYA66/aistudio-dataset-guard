"""Zero-dependency, streaming, TOCTOU-safe cross-split (``train`` / ``val`` / ``test``) leakage detection.

Every data file is read through :func:`inspector.open_bound_file`, so symbolic links and sources that
drift between binding and reading are rejected instead of being hashed.

Near-duplicate detection pairs a deterministic 64-bit SimHash with band LSH, and oversized per-split
indexes spill transparently to a temporary SQLite database that is removed in a ``finally`` block.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
import re
import sqlite3
import string
import tempfile
import unicodedata
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from . import config, models, parquet_io, paths, security, snapshot, validators
from .exceptions import GuardError, UsageError, die
from .inspector import open_bound_file

SPLITS: tuple[str, ...] = ("train", "val", "test")
EVAL_SPLITS: tuple[str, ...] = ("val", "test")
MODES: tuple[str, ...] = ("exact", "normalized", "both")
FINDING_CODE = "split_leakage"
BENCHMARK_FINDING_CODE = "benchmark_contamination"
BENCHMARK_INCOMPLETE_CODE = "benchmark_incomplete"
BENCHMARK_PARTIAL_SKIP_CODE = "benchmark_partial_skip"
TEXT_TEMPLATE_OVERLAP_CODE = "text_template_overlap"
NEAR_THRESHOLD_MAX = 8

_MEDIA_PREFIX = "__adg_media__:"
_MEDIA_HASH_CHUNK = 64 * 1024
_MEDIA_TEXT_INDEX_LIMIT = 50_000
_MEDIA_TUPLES_PER_TEXT = 8

_MediaTextEntry = tuple[str, int, str]
_MediaTextIndex = dict[str, dict[tuple[str, ...], _MediaTextEntry]]

_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("train", "test", "train_test"),
    ("train", "val", "train_val"),
    ("val", "test", "val_test"),
)
_FINDING_RULES: tuple[tuple[str, str, str], ...] = (
    ("train_test", "error", "train/test"),
    ("train_val", "warning", "train/val"),
    ("val_test", "warning", "val/test"),
)
_SPLIT_TOKENS: dict[str, frozenset[str]] = {
    "train": frozenset({"train", "training", "trn"}),
    "val": frozenset({"val", "valid", "validation", "dev", "eval_dev"}),
    "test": frozenset({"test", "testing", "eval", "evaluation", "benchmark", "holdout"}),
}
_SPLIT_DELIMITERS = re.compile(r"[_\-./\s]+")
_SUPPORTED_SUFFIXES = (".jsonl", ".jsonl.gz", ".json", ".csv", ".tsv", ".parquet")
_PUNCTUATION_RE = re.compile(
    f"[{re.escape(string.punctuation)}\u2000-\u206f\u3000-\u303f\uff00-\uffef]+"
)
_WHITESPACE_RE = re.compile(r"\s+")

_DIGEST_BYTES = 16
_PREVIEW_CHARS = 120
_PREVIEW_CACHE_LIMIT = 4096

_Hit = tuple[str, int, str]


def infer_split_name(repo_path: str, split_overrides: dict[str, str] | None = None) -> str | None:
    """Infer ``train`` / ``val`` / ``test`` from a repository path, or return ``None`` for non-split files."""

    override = split_overrides.get(repo_path) if split_overrides is not None else None
    if override is not None:
        if override not in SPLITS:
            die(
                f"Invalid split override {override!r} for {repo_path}: expected one of {', '.join(SPLITS)}.",
                error=UsageError,
            )
        return override

    lower = repo_path.lower()
    for segment in lower.split("/"):
        root = _segment_root(segment)
        for split in SPLITS:
            if root in _SPLIT_TOKENS[split]:
                return split
    for token in _SPLIT_DELIMITERS.split(lower):
        for split in SPLITS:
            if token in _SPLIT_TOKENS[split]:
                return split
    return None


def _flatten(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(_flatten(item) for item in value)
    if isinstance(value, dict):
        for key in ("text", "content"):
            inner = value.get(key)
            if isinstance(inner, (str, list, dict)):
                return _flatten(inner)
    return ""


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=repr)


def canonical_text(record: Any) -> str:
    """Flatten one record (chat, preference, instruction, plain text, or arbitrary JSON) to text."""

    if not isinstance(record, dict):
        return _as_text(record)
    parts: list[str] = []
    messages = record.get("messages")
    conversations = record.get("conversations")
    if isinstance(messages, list) and messages:
        parts.extend(_flatten(message) for message in messages)
    elif isinstance(conversations, list) and conversations:
        for turn in conversations:
            if isinstance(turn, dict):
                parts.extend((_as_text(turn.get("from")), _as_text(turn.get("value"))))
            else:
                parts.append(_as_text(turn))
    elif "prompt" in record:
        parts.extend(_as_text(record[key]) for key in ("prompt", "chosen", "rejected") if key in record)
    elif "instruction" in record:
        parts.extend(_as_text(record[key]) for key in ("instruction", "input", "output") if key in record)
    elif "text" in record or "content" in record:
        parts.append(_flatten(record["text"] if "text" in record else record["content"]))
    if not parts:
        return json.dumps(record, sort_keys=True, ensure_ascii=False, default=repr)
    return "\n".join(parts)


def normalize_text(text: str) -> str:
    """Fold to NFKC, lowercase, strip punctuation, and collapse whitespace runs."""

    folded = unicodedata.normalize("NFKC", text).lower()
    return _WHITESPACE_RE.sub(" ", _PUNCTUATION_RE.sub("", folded)).strip()


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()[:_DIGEST_BYTES]


_WORD_TOKEN_RE = re.compile(r"[a-z0-9]+")
_CJK_RUN_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]+")
_NEAR_MIN_CHARS = 20
_CJK_GRAM = 3


def _near_tokens(text: str) -> list[str]:
    """Word tokens for Latin text plus character 3-grams for CJK runs; falls back to 3-grams."""

    folded = normalize_text(text)
    tokens = _WORD_TOKEN_RE.findall(folded)
    cjk = "".join(_CJK_RUN_RE.findall(folded))
    tokens.extend(cjk[start : start + _CJK_GRAM] for start in range(len(cjk) - _CJK_GRAM + 1))
    if len(tokens) < _CJK_GRAM:
        compact = folded.replace(" ", "")
        tokens = [compact[start : start + _CJK_GRAM] for start in range(len(compact) - _CJK_GRAM + 1)]
        tokens = tokens or list(compact)
    return tokens


def simhash64(text: str) -> int:
    """Return a deterministic 64-bit SimHash fingerprint of ``text``."""

    media_mask = 0
    body = text
    if text.startswith(_MEDIA_PREFIX):
        header, _, remainder = text.partition("\n")
        media_mask = int.from_bytes(
            hashlib.blake2b(header.encode("utf-8"), digest_size=8).digest(),
            "big",
        )
        body = remainder
    weights = [0] * 64
    for token, weight in Counter(_near_tokens(body)).items():
        hashed = int.from_bytes(hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            weights[bit] += weight if hashed >> bit & 1 else -weight
    fingerprint = 0
    for bit, weight in enumerate(weights):
        if weight > 0:
            fingerprint |= 1 << bit
    return fingerprint ^ media_mask


def hamming_distance64(a: int, b: int) -> int:
    """Return the number of differing bits between two 64-bit fingerprints."""

    return bin(a ^ b).count("1")


def _band_layout(near_threshold: int) -> tuple[int, int]:
    """Return ``(bands, bits_per_band)`` so any two fingerprints within the threshold share a band."""

    if near_threshold <= 3:
        return 4, 16
    if near_threshold <= 7:
        return 8, 8
    return 16, 4


def _segment_root(segment: str) -> str:
    """Strip ``.jsonl.gz`` / ``.csv`` style suffixes from one path segment."""

    root = segment[: -3] if segment.endswith(".gz") else segment
    return root.rsplit(".", 1)[0] if "." in root else root


def _iter_jsonl_full(
    lines: Iterable[bytes], notes: list[str]
) -> Iterator[tuple[int, str, Any]]:
    invalid = 0
    for lineno, raw in enumerate(lines, start=1):
        text = raw.decode("utf-8")
        if lineno == 1:
            text = text.lstrip("\ufeff")
        stripped = text.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            invalid += 1
            continue
        yield lineno, canonical_text(record), record
    if invalid:
        notes.append(f"skipped {invalid} unparseable JSON line(s)")


def _iter_jsonl(lines: Iterable[bytes], notes: list[str]) -> Iterator[tuple[int, str]]:
    for lineno, text, _record in _iter_jsonl_full(lines, notes):
        yield lineno, text


def _iter_file_records_full(
    local_path: Path, repo_path: str, notes: list[str]
) -> Iterator[tuple[int, str, Any]]:
    lower = repo_path.lower()
    if lower.endswith(".jsonl.gz"):
        with open_bound_file(local_path, lambda: local_path.open("rb")) as raw:
            with gzip.GzipFile(fileobj=raw) as compressed:
                yield from _iter_jsonl_full(compressed, notes)
    elif lower.endswith(".jsonl"):
        with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            yield from _iter_jsonl_full(handle, notes)
    elif lower.endswith(".json"):
        with open_bound_file(local_path, lambda: local_path.open("r", encoding="utf-8-sig")) as handle:
            data = json.load(handle)
        if isinstance(data, list):
            for index, record in enumerate(data, start=1):
                yield index, canonical_text(record), record
        else:
            yield 1, canonical_text(data), data
    elif lower.endswith((".csv", ".tsv")):
        config.ensure_csv_field_size_limit()
        delimiter = "\t" if lower.endswith(".tsv") else ","
        with open_bound_file(
            local_path, lambda: local_path.open("r", encoding="utf-8-sig", newline="")
        ) as handle:
            header: list[str] | None = None
            for lineno, row in enumerate(csv.reader(handle, delimiter=delimiter), start=1):
                if lineno == 1:
                    header = row
                    continue
                record = dict(zip(header, row)) if header is not None else None
                yield lineno, "\t".join(cell.strip() for cell in row), record
    elif lower.endswith(".parquet"):
        if not parquet_io.has_pyarrow():
            notes.append("skipped Parquet file: optional dependency pyarrow is not installed")
            return
        try:
            for lineno, record in enumerate(parquet_io.iter_parquet_records(local_path), start=1):
                yield lineno, canonical_text(record), record
        except UsageError as exc:
            notes.append(f"skipped unreadable Parquet file: {exc}")


def _iter_file_records(local_path: Path, repo_path: str, notes: list[str]) -> Iterator[tuple[int, str]]:
    for lineno, text, _record in _iter_file_records_full(local_path, repo_path, notes):
        yield lineno, text


_SPILL_BATCH = 2000
_SPILL_SCHEMA: tuple[str, ...] = (
    "CREATE TABLE exact ("
    "seq INTEGER PRIMARY KEY, digest BLOB UNIQUE, path TEXT, lineno INTEGER, preview TEXT, "
    "count INTEGER, affected INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE norm (seq INTEGER PRIMARY KEY, digest BLOB UNIQUE, path TEXT, lineno INTEGER, preview TEXT)",
    "CREATE TABLE variants (digest BLOB, exact BLOB, PRIMARY KEY (digest, exact))",
    "CREATE TABLE near (seq INTEGER PRIMARY KEY, exact BLOB UNIQUE, fp BLOB, norm BLOB)",
    "CREATE TABLE bands (band INTEGER, value INTEGER, exact BLOB, PRIMARY KEY (band, value, exact))",
)
_HIT_TABLES: dict[str, str] = {"exact": "exact", "norm": "norm"}
_HIT_INSERTS: dict[str, str] = {
    "exact": "INSERT OR IGNORE INTO exact VALUES (NULL, ?, ?, ?, ?, ?, 0)",
    "norm": "INSERT OR IGNORE INTO norm VALUES (NULL, ?, ?, ?, ?)",
}
_PENDING_INSERTS: dict[str, str] = {
    **_HIT_INSERTS,
    "variants": "INSERT OR IGNORE INTO variants VALUES (?, ?)",
    "near": "INSERT OR IGNORE INTO near VALUES (NULL, ?, ?, ?)",
    "bands": "INSERT OR IGNORE INTO bands VALUES (?, ?, ?)",
}


class _SplitIndex:
    """Per-split digest index; within-split duplicates collapse onto their first location.

    Records live in dicts until ``records`` exceeds ``max_memory_records``, after which everything is
    flushed to a temporary SQLite database (and later rows are batched into it) with identical query
    semantics. Call :meth:`close` (or use the index as a context manager) to drop the temp files.

    Occurrence counts per exact digest and the set of digests flagged by :meth:`mark_affected` are
    stored alongside the digests, so they respect the same memory bound.
    """

    __slots__ = (
        "affected",
        "bands",
        "exact",
        "exact_counts",
        "files",
        "near",
        "norm",
        "records",
        "variants",
        "_conn",
        "_max_memory_records",
        "_near_threshold",
        "_pending_counts",
        "_pending_hits",
        "_pending_near",
        "_pending_rows",
        "_pending_variants",
        "_previews",
        "_spilled",
        "_tmpdir",
    )

    def __init__(
        self, *, max_memory_records: int = 200_000, near_threshold: int | None = None
    ) -> None:
        self.exact: dict[bytes, _Hit] = {}
        self.exact_counts: dict[bytes, int] = {}
        self.affected: set[bytes] = set()
        self.norm: dict[bytes, _Hit] = {}
        self.variants: dict[bytes, bytes | set[bytes]] = {}
        self.near: dict[bytes, tuple[int, bytes | None]] = {}
        self.bands: dict[tuple[int, int], list[bytes]] = {}
        self.files: list[str] = []
        self.records = 0
        self._max_memory_records = max_memory_records
        self._near_threshold = near_threshold
        self._previews = 0
        self._conn: sqlite3.Connection | None = None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._pending_rows: dict[str, list[tuple[Any, ...]]] = {}
        self._pending_hits: dict[str, dict[bytes, _Hit]] = {}
        self._pending_variants: dict[bytes, set[bytes]] = {}
        self._pending_near: dict[bytes, tuple[int, bytes | None]] = {}
        self._pending_counts: dict[bytes, int] = {}
        self._spilled = False

    def __enter__(self) -> _SplitIndex:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def spilled(self) -> bool:
        return self._spilled

    def close(self) -> None:
        conn, self._conn = self._conn, None
        tmpdir, self._tmpdir = self._tmpdir, None
        self._pending_rows.clear()
        self._pending_hits.clear()
        self._pending_variants.clear()
        self._pending_near.clear()
        self._pending_counts.clear()
        try:
            if conn is not None:
                conn.close()
        finally:
            if tmpdir is not None:
                tmpdir.cleanup()

    def _spill(self) -> None:
        tmpdir = tempfile.TemporaryDirectory(prefix="aistudio-leakage-")
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(os.path.join(tmpdir.name, "index.sqlite"), isolation_level=None)
            for pragma in ("journal_mode=MEMORY", "synchronous=OFF", "temp_store=MEMORY"):
                conn.execute(f"PRAGMA {pragma}")
            for statement in _SPILL_SCHEMA:
                conn.execute(statement)
            conn.execute("BEGIN")
            for table in ("exact", "norm"):
                conn.executemany(_HIT_INSERTS[table], self._hit_rows(table))
            conn.executemany(
                "INSERT INTO variants VALUES (?, ?)",
                (
                    (norm_digest, exact)
                    for norm_digest, variants in self.variants.items()
                    for exact in ((variants,) if isinstance(variants, bytes) else variants)
                ),
            )
            conn.executemany(
                "INSERT INTO near VALUES (NULL, ?, ?, ?)",
                (
                    (exact, fingerprint.to_bytes(8, "big"), norm_digest)
                    for exact, (fingerprint, norm_digest) in self.near.items()
                ),
            )
            conn.executemany(
                "INSERT INTO bands VALUES (?, ?, ?)",
                (
                    (band, value, exact)
                    for (band, value), digests in self.bands.items()
                    for exact in digests
                ),
            )
            if self.affected:
                conn.executemany(
                    "UPDATE exact SET affected = 1 WHERE digest = ?",
                    ((digest,) for digest in self.affected),
                )
            conn.execute("COMMIT")
        except BaseException:
            if conn is not None:
                conn.close()
            tmpdir.cleanup()
            raise
        self._conn = conn
        self._tmpdir = tmpdir
        self._spilled = True
        self.exact = {}
        self.exact_counts = {}
        self.affected = set()
        self.norm = {}
        self.variants = {}
        self.near = {}
        self.bands = {}

    def _hit_rows(self, table: str) -> Iterator[tuple[Any, ...]]:
        hits = self.exact if table == "exact" else self.norm
        for digest, (path, lineno, preview) in hits.items():
            if table == "exact":
                yield digest, path, lineno, preview, self.exact_counts.get(digest, 1)
            else:
                yield digest, path, lineno, preview

    def _flush_pending(self) -> None:
        conn = self._conn
        if conn is None or not (self._pending_rows or self._pending_counts):
            return
        conn.execute("BEGIN")
        for table, rows in self._pending_rows.items():
            conn.executemany(_PENDING_INSERTS[table], rows)
        conn.executemany(
            "UPDATE exact SET count = count + ? WHERE digest = ?",
            ((extra, digest) for digest, extra in self._pending_counts.items()),
        )
        conn.execute("COMMIT")
        self._pending_rows.clear()
        self._pending_hits.clear()
        self._pending_variants.clear()
        self._pending_near.clear()
        self._pending_counts.clear()

    def _queue(self, table: str, row: tuple[Any, ...]) -> None:
        self._pending_rows.setdefault(table, []).append(row)
        if sum(len(rows) for rows in self._pending_rows.values()) >= _SPILL_BATCH:
            self._flush_pending()

    def _insert_hit(self, table: str, digest: bytes, hit: _Hit) -> None:
        if self._conn is None:
            hits = self.exact if table == "exact" else self.norm
            hits[digest] = hit
            return
        self._pending_hits.setdefault(table, {})[digest] = hit
        self._queue(table, (digest, hit[0], hit[1], hit[2], 1) if table == "exact" else (digest, *hit))

    def _get_hit(self, table: str, digest: bytes) -> _Hit | None:
        if self._conn is None:
            hits = self.exact if table == "exact" else self.norm
            return hits.get(digest)
        pending_hit = self._pending_hits.get(table, {}).get(digest)
        if pending_hit is not None:
            return pending_hit
        row = self._conn.execute(
            f"SELECT path, lineno, preview FROM {_HIT_TABLES[table]} WHERE digest = ?", (digest,)
        ).fetchone()
        if row is None:
            return None
        return str(row[0]), int(row[1]), str(row[2])

    def _iter_hits(self, table: str) -> Iterator[tuple[bytes, _Hit]]:
        if self._conn is None:
            hits = self.exact if table == "exact" else self.norm
            yield from hits.items()
            return
        self._flush_pending()
        cursor = self._conn.execute(
            f"SELECT digest, path, lineno, preview FROM {_HIT_TABLES[table]} ORDER BY seq"
        )
        for row in cursor:
            yield bytes(row[0]), (str(row[1]), int(row[2]), str(row[3]))

    def _count(self, table: str) -> int:
        if self._conn is None:
            hits = self.exact if table == "exact" else self.norm
            return len(hits)
        self._flush_pending()
        row = self._conn.execute(f"SELECT COUNT(*) FROM {_HIT_TABLES[table]}").fetchone()
        return int(row[0])

    def count_exact(self) -> int:
        return self._count("exact")

    def count_norm(self) -> int:
        return self._count("norm")

    def mark_affected(self, exact: bytes) -> None:
        """Flag every occurrence of ``exact`` as leaked; repeated calls are idempotent."""

        if self._conn is None:
            if exact in self.exact:
                self.affected.add(exact)
            return
        self._flush_pending()
        self._conn.execute("UPDATE exact SET affected = 1 WHERE digest = ?", (exact,))

    def affected_counts(self) -> tuple[int, int]:
        """Return ``(affected row occurrences, affected unique records)``."""

        if self._conn is None:
            return (
                sum(self.exact_counts.get(exact, 1) for exact in self.affected),
                len(self.affected),
            )
        self._flush_pending()
        row = self._conn.execute(
            "SELECT COALESCE(SUM(count), 0), COUNT(*) FROM exact WHERE affected = 1"
        ).fetchone()
        return int(row[0]), int(row[1])

    def get_exact(self, digest: bytes) -> _Hit | None:
        return self._get_hit("exact", digest)

    def get_norm(self, digest: bytes) -> _Hit | None:
        return self._get_hit("norm", digest)

    def variants_of(self, norm_digest: bytes) -> bytes | set[bytes] | None:
        if self._conn is None:
            return self.variants.get(norm_digest)
        rows = self._conn.execute(
            "SELECT exact FROM variants WHERE digest = ?", (norm_digest,)
        ).fetchall()
        variants = {bytes(row[0]) for row in rows} | self._pending_variants.get(norm_digest, set())
        return variants or None

    def fingerprint(self, exact: bytes) -> int | None:
        if self._conn is None:
            entry = self.near.get(exact)
            return None if entry is None else entry[0]
        pending_entry = self._pending_near.get(exact)
        if pending_entry is not None:
            return pending_entry[0]
        row = self._conn.execute("SELECT fp FROM near WHERE exact = ?", (exact,)).fetchone()
        return None if row is None else int.from_bytes(bytes(row[0]), "big")

    def band_candidates(self, band: int, value: int) -> list[bytes]:
        if self._conn is None:
            return self.bands.get((band, value), [])
        self._flush_pending()
        rows = self._conn.execute(
            "SELECT exact FROM bands WHERE band = ? AND value = ? ORDER BY rowid", (band, value)
        ).fetchall()
        return [bytes(row[0]) for row in rows]

    def iter_near(self) -> Iterator[tuple[bytes, int, bytes | None]]:
        if self._conn is None:
            for exact, (fingerprint, norm_digest) in self.near.items():
                yield exact, fingerprint, norm_digest
            return
        self._flush_pending()
        cursor = self._conn.execute("SELECT exact, fp, norm FROM near ORDER BY seq")
        for row in cursor:
            norm_digest = bytes(row[2]) if row[2] is not None else None
            yield bytes(row[0]), int.from_bytes(bytes(row[1]), "big"), norm_digest

    def add(self, text: str, repo_path: str, lineno: int, *, normalized: bool) -> None:
        stripped = text.strip()
        if not stripped:
            return
        self.records += 1
        exact = _digest(stripped)
        if self._get_hit("exact", exact) is None:
            self._insert_hit("exact", exact, (repo_path, lineno, self._preview(stripped)))
        elif self._conn is None:
            self.exact_counts[exact] = self.exact_counts.get(exact, 1) + 1
        else:
            self._pending_counts[exact] = self._pending_counts.get(exact, 0) + 1
            if len(self._pending_counts) >= _SPILL_BATCH:
                self._flush_pending()
        folded = normalize_text(stripped) if normalized or self._near_threshold is not None else ""
        norm = _digest(folded) if folded else None
        if normalized and norm is not None:
            if self._get_hit("norm", norm) is None:
                first = self._get_hit("exact", exact)
                if first is not None:
                    self._insert_hit("norm", norm, first)
            current = self.variants_of(norm)
            if current is None:
                self._insert_variants(norm, (exact,))
            elif isinstance(current, bytes):
                if current != exact:
                    self._insert_variants(norm, (current, exact))
            elif exact not in current:
                self._insert_variants(norm, (exact,))
        if self._near_threshold is not None and len(folded) >= _NEAR_MIN_CHARS:
            fingerprint = simhash64(stripped)
            self._insert_near(exact, fingerprint, norm)
        if self._conn is None and self.records > self._max_memory_records:
            self._spill()

    def _insert_variants(self, norm_digest: bytes, exacts: tuple[bytes, ...]) -> None:
        if self._conn is not None:
            self._pending_variants.setdefault(norm_digest, set()).update(exacts)
            for exact in exacts:
                self._queue("variants", (norm_digest, exact))
            return
        current = self.variants.get(norm_digest)
        variants: set[bytes] = set(current) if isinstance(current, set) else {current} if current else set()
        variants.update(exacts)
        self.variants[norm_digest] = next(iter(variants)) if len(variants) == 1 else variants

    def _insert_near(self, exact: bytes, fingerprint: int, norm: bytes | None) -> None:
        if self._conn is None:
            if exact in self.near:
                return
            self.near[exact] = (fingerprint, norm)
        else:
            if self.fingerprint(exact) is not None:
                return
            self._pending_near[exact] = (fingerprint, norm)
            self._queue("near", (exact, fingerprint.to_bytes(8, "big"), norm))
        self._insert_bands(exact, fingerprint)

    def _insert_bands(self, exact: bytes, fingerprint: int) -> None:
        bands, width = _band_layout(self._near_threshold or 0)
        mask = (1 << width) - 1
        for band in range(bands):
            value = (fingerprint >> (width * band)) & mask
            if self._conn is None:
                self.bands.setdefault((band, value), []).append(exact)
            else:
                self._queue("bands", (band, value, exact))

    def _preview(self, text: str) -> str:
        if self._previews >= _PREVIEW_CACHE_LIMIT:
            return ""
        self._previews += 1
        return security.redact_text(text)[:_PREVIEW_CHARS]


def _ordered_overlap(
    left: _SplitIndex, right: _SplitIndex, table: str
) -> Iterator[tuple[bytes, _Hit, _Hit]]:
    small, large = (left, right) if left._count(table) <= right._count(table) else (right, left)
    for digest, hit in small._iter_hits(table):
        other = large._get_hit(table, digest)
        if other is None:
            continue
        yield (digest, hit, other) if small is left else (digest, other, hit)


def _variants_overlap(left: bytes | set[bytes] | None, right: bytes | set[bytes] | None) -> bool:
    if left is None or right is None:
        return False
    left_set = left if isinstance(left, set) else {left}
    right_set = right if isinstance(right, set) else {right}
    return not left_set.isdisjoint(right_set)


def _variant_set(variants: bytes | set[bytes] | None) -> set[bytes]:
    if variants is None:
        return set()
    return {variants} if isinstance(variants, bytes) else variants


def _iter_normalized_overlap(
    left: _SplitIndex, right: _SplitIndex, *, skip_exact: bool
) -> Iterator[tuple[bytes, _Hit, _Hit]]:
    """Yield ``(norm_digest, source, target)`` for normalized matches on the right side."""

    for norm, source, target in _ordered_overlap(left, right, "norm"):
        if skip_exact and _variants_overlap(left.variants_of(norm), right.variants_of(norm)):
            continue
        yield norm, source, target


def _iter_near_overlap(
    left: _SplitIndex, right: _SplitIndex, *, near_threshold: int, normalized: bool
) -> Iterator[tuple[_Hit, _Hit, int, bytes]]:
    """Yield ``(source, target, hamming_distance, target_digest)`` for right records that only near-match left."""

    bands, width = _band_layout(near_threshold)
    mask = (1 << width) - 1
    for exact, fingerprint, norm in right.iter_near():
        if left.get_exact(exact) is not None:
            continue
        if normalized and norm is not None and left.get_norm(norm) is not None:
            continue
        best: tuple[int, bytes] | None = None
        seen: set[bytes] = set()
        for band in range(bands):
            value = (fingerprint >> (width * band)) & mask
            for candidate in left.band_candidates(band, value):
                if candidate in seen:
                    continue
                seen.add(candidate)
                candidate_fp = left.fingerprint(candidate)
                if candidate_fp is None:
                    continue
                distance = hamming_distance64(fingerprint, candidate_fp)
                if distance <= near_threshold and (best is None or (distance, candidate) < best):
                    best = (distance, candidate)
        if best is None:
            continue
        source = left.get_exact(best[1])
        target = right.get_exact(exact)
        if source is not None and target is not None:
            yield source, target, best[0], exact


def _add_example(
    examples: list[dict[str, Any]],
    max_examples: int,
    pair: str,
    match_type: str,
    source: _Hit,
    target: _Hit,
    hamming_distance: int | None = None,
) -> None:
    if len(examples) >= max_examples:
        return
    example: dict[str, Any] = {
        "pair": pair,
        "matchType": match_type,
        "sourcePath": source[0],
        "sourceLine": source[1],
        "targetPath": target[0],
        "targetLine": target[1],
        "preview": source[2],
    }
    if hamming_distance is not None:
        example["hammingDistance"] = hamming_distance
    examples.append(example)


def _count_matches(
    left: _SplitIndex,
    right: _SplitIndex,
    pair: str,
    examples: list[dict[str, Any]],
    max_examples: int,
    *,
    mode: str,
    near_duplicate: bool,
    near_threshold: int,
) -> dict[str, int]:
    counts = {"exact": 0, "normalized": 0}
    if near_duplicate:
        counts["near"] = 0
    if mode != "normalized":
        for digest, source, target in _ordered_overlap(left, right, "exact"):
            counts["exact"] += 1
            right.mark_affected(digest)
            _add_example(examples, max_examples, pair, "exact", source, target)
    if mode != "exact":
        for norm, source, target in _iter_normalized_overlap(left, right, skip_exact=mode == "both"):
            counts["normalized"] += 1
            for exact in _variant_set(right.variants_of(norm)):
                right.mark_affected(exact)
            _add_example(examples, max_examples, pair, "normalized", source, target)
    if near_duplicate:
        for source, target, distance, exact in _iter_near_overlap(
            left, right, near_threshold=near_threshold, normalized=mode != "exact"
        ):
            counts["near"] = counts.get("near", 0) + 1
            right.mark_affected(exact)
            _add_example(examples, max_examples, pair, "near", source, target, distance)
    counts["total"] = sum(counts.values())
    return counts


def _bind(local_path: Path) -> Path:
    if snapshot.bound_file_size(local_path) is not None:
        return local_path
    return snapshot.validate_local_upload_file(local_path)


def _read_records(
    local_path: Path, repo_path: str, targets: list[_SplitIndex], *, normalized: bool
) -> list[str]:
    notes: list[str] = []
    try:
        bound = _bind(local_path)
        for lineno, text in _iter_file_records(bound, repo_path, notes):
            for target in targets:
                target.add(text, repo_path, lineno, normalized=normalized)
    except GuardError:
        raise
    except (OSError, EOFError, UnicodeDecodeError, ValueError, csv.Error) as exc:
        notes.append(f"skipped unreadable file: {exc}")
    return notes


def _dataset_root(local_path: Path, repo_path: str) -> Path:
    segments = [segment for segment in repo_path.replace("\\", "/").split("/") if segment]
    root = local_path
    for _segment in segments:
        root = root.parent
    return root


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        common = os.path.commonpath(
            [os.path.normcase(str(root)), os.path.normcase(str(candidate))]
        )
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(str(root))


def _hash_media_file(path: Path, root: Path, cache: dict[str, str]) -> str | None:
    """Return the streaming SHA-256 of a local media file, rejecting links and escapes."""

    try:
        if path.is_symlink():
            return None
        resolved = path.resolve(strict=True)
    except (OSError, ValueError):
        return None
    if not _is_within_root(root, resolved) or not resolved.is_file():
        return None
    key = os.path.normcase(str(resolved))
    cached = cache.get(key)
    if cached is not None:
        return cached
    digest = hashlib.sha256()
    try:
        bound = _bind(resolved)
        with open_bound_file(bound, lambda: bound.open("rb")) as handle:
            while True:
                chunk = handle.read(_MEDIA_HASH_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError:
        return None
    hexdigest = digest.hexdigest()
    cache[key] = hexdigest
    return hexdigest


def _resolve_media_local_path(
    ref: str,
    parent_parts: list[str],
    record_local_path: Path,
    file_map: dict[str, Path],
    root: Path,
) -> Path | None:
    root_candidate = validators._resolve_relative([], ref)
    parent_candidate = validators._resolve_relative(parent_parts, ref)
    for candidate in (root_candidate, parent_candidate):
        if candidate is not None and candidate in file_map:
            return file_map[candidate]
    for base in (root, record_local_path.parent):
        try:
            # Collapse ``..`` lexically and keep the symlink itself so it can be rejected downstream.
            candidate_path = Path(os.path.normpath(str(base / ref)))
        except (OSError, ValueError):
            continue
        if not _is_within_root(root, candidate_path):
            continue
        if candidate_path.is_symlink() or candidate_path.exists():
            return candidate_path
    return None


def _record_media_hashes(
    record: Any,
    record_local_path: Path,
    repo_path: str,
    file_map: dict[str, Path],
    root: Path,
    cache: dict[str, str],
) -> tuple[str, ...]:
    if not isinstance(record, dict):
        return ()
    normalized_repo_path = paths.normalize_repo_path(repo_path).replace("\\", "/")
    parent_parts = normalized_repo_path.split("/")[:-1]
    hashes: set[str] = set()
    for raw_ref in validators._extract_media_refs(record):
        ref = raw_ref.strip()
        if not ref or validators._is_remote_ref(ref) or validators._looks_absolute(ref):
            continue
        local = _resolve_media_local_path(ref, parent_parts, record_local_path, file_map, root)
        if local is None:
            continue
        digest = _hash_media_file(local, root, cache)
        if digest is not None:
            hashes.add(digest)
    return tuple(sorted(hashes))


def _media_bound_text(text: str, media_hashes: tuple[str, ...]) -> str:
    if not media_hashes:
        return text
    prefix = f"{_MEDIA_PREFIX}{','.join(media_hashes)}"
    return f"{prefix}\n{text}" if text else prefix


def _record_media_text(
    index: _MediaTextIndex,
    text: str,
    media_hashes: tuple[str, ...],
    repo_path: str,
    lineno: int,
    preview: str,
) -> None:
    key = normalize_text(text.strip())
    if not key:
        return
    entry = index.get(key)
    if entry is None:
        if len(index) >= _MEDIA_TEXT_INDEX_LIMIT:
            return
        entry = {}
        index[key] = entry
    if media_hashes in entry or len(entry) >= _MEDIA_TUPLES_PER_TEXT:
        return
    entry[media_hashes] = (repo_path, lineno, preview)


def _text_template_overlap(
    media_index: dict[str, _MediaTextIndex], max_examples: int
) -> dict[str, Any]:
    pair_counts: dict[str, int] = {"train_val": 0, "train_test": 0, "val_test": 0}
    examples: list[dict[str, Any]] = []
    for left, right, pair in _PAIRS:
        left_map = media_index[left]
        right_map = media_index[right]
        for text, left_tuples in left_map.items():
            right_tuples = right_map.get(text)
            if not right_tuples:
                continue
            for left_tuple, (source_path, source_line, preview) in left_tuples.items():
                left_hashes = set(left_tuple)
                for right_tuple, (target_path, target_line, _) in right_tuples.items():
                    if not left_hashes.isdisjoint(right_tuple):
                        continue
                    pair_counts[pair] += 1
                    if len(examples) < max_examples:
                        examples.append(
                            {
                                "pair": pair,
                                "sourcePath": source_path,
                                "sourceLine": source_line,
                                "targetPath": target_path,
                                "targetLine": target_line,
                                "preview": preview,
                            }
                        )
    return {
        "pairCounts": pair_counts,
        "total": sum(pair_counts.values()),
        "examples": examples,
    }


def _read_records_multimodal(
    local_path: Path,
    repo_path: str,
    targets: list[_SplitIndex],
    *,
    normalized: bool,
    split: str | None,
    file_map: dict[str, Path],
    media_index: dict[str, _MediaTextIndex],
    cache: dict[str, str],
) -> list[str]:
    notes: list[str] = []
    try:
        bound = _bind(local_path)
        root = _dataset_root(bound, repo_path)
        for lineno, text, record in _iter_file_records_full(bound, repo_path, notes):
            media_hashes = _record_media_hashes(record, bound, repo_path, file_map, root, cache)
            indexed = _media_bound_text(text, media_hashes)
            for target in targets:
                target.add(indexed, repo_path, lineno, normalized=normalized)
            if split is not None and media_hashes:
                _record_media_text(
                    media_index[split],
                    text,
                    media_hashes,
                    repo_path,
                    lineno,
                    security.redact_text(text)[:_PREVIEW_CHARS],
                )
    except GuardError:
        raise
    except (OSError, EOFError, UnicodeDecodeError, ValueError, csv.Error) as exc:
        notes.append(f"skipped unreadable file: {exc}")
    return notes


def _is_supported(repo_path: str) -> bool:
    return repo_path.lower().endswith(_SUPPORTED_SUFFIXES)


def detect_split_leakage(
    files: list[tuple[Path, str]],
    *,
    mode: str = "both",
    max_examples: int = 20,
    split_overrides: dict[str, str] | None = None,
    near_duplicate: bool = False,
    near_threshold: int = 3,
    benchmark_files: list[tuple[Path, str]] | None = None,
    max_memory_records: int = 200_000,
    multimodal_aware: bool = False,
) -> dict[str, Any]:
    """Hash every split file and report exact / normalized / near overlaps across ``train`` / ``val`` / ``test``.

    CSV and TSV files treat their first row as a header. Files that are not already bound by
    :func:`snapshot.iter_files` are bound on first use, so plain paths work too.

    ``near_duplicate`` adds SimHash + LSH near-duplicate matching (``near_threshold`` is the maximum
    Hamming distance, 0..8). ``benchmark_files`` (when not ``None``) are compared against the ``train``
    records (or every dataset record when no ``train`` split exists) for benchmark contamination;
    ``benchmark["status"]`` reports whether that check completed. ``leakageRatio`` is the share of
    ``val``/``test`` row occurrences that match another split. Per-split indexes spill to a temporary
    SQLite database once they hold more than ``max_memory_records`` records.

    ``multimodal_aware`` binds each record's identity to the SHA-256 of its referenced local media, so
    identical text paired with different images is not treated as split leakage; pure-text records keep
    the legacy behaviour, and distinct-media text templates are reported via ``textTemplateOverlap``.
    """

    if mode not in MODES:
        die(f"Invalid leakage detection mode {mode!r}: expected one of {', '.join(MODES)}.", error=UsageError)
    if isinstance(near_threshold, bool) or not isinstance(near_threshold, int) or not 0 <= near_threshold <= NEAR_THRESHOLD_MAX:
        die(
            f"Invalid near-duplicate threshold {near_threshold!r}: expected an integer between "
            f"0 and {NEAR_THRESHOLD_MAX}.",
            error=UsageError,
        )
    if isinstance(max_memory_records, bool) or not isinstance(max_memory_records, int) or max_memory_records < 1:
        die(
            f"Invalid max memory records {max_memory_records!r}: expected an integer >= 1.",
            error=UsageError,
        )
    normalized = mode != "exact"
    benchmarks = list(benchmark_files) if benchmark_files is not None else []
    has_train = any(
        _is_supported(repo_path) and infer_split_name(repo_path, split_overrides) == "train"
        for _, repo_path in files
    )
    near_arg = near_threshold if near_duplicate else None

    def _new_index() -> _SplitIndex:
        return _SplitIndex(max_memory_records=max_memory_records, near_threshold=near_arg)

    indexes: dict[str, _SplitIndex] = {split: _new_index() for split in SPLITS}
    fallback: _SplitIndex | None = _new_index() if benchmark_files is not None and not has_train else None
    benchmark_index: _SplitIndex | None = _new_index() if benchmark_files is not None else None
    skipped: list[dict[str, str]] = []
    examples: list[dict[str, Any]] = []

    file_map: dict[str, Path] = {}
    benchmark_map: dict[str, Path] = {}
    media_index: dict[str, _MediaTextIndex] = {split: {} for split in SPLITS}
    media_cache: dict[str, str] = {}
    if multimodal_aware:
        # Relative media paths belong to their own dataset root.
        for local_path, repo_path in files:
            file_map.setdefault(paths.normalize_repo_path(repo_path), local_path)
        for local_path, repo_path in benchmarks:
            benchmark_map.setdefault(paths.normalize_repo_path(repo_path), local_path)

    try:
        for local_path, repo_path in files:
            if not _is_supported(repo_path):
                continue
            split = infer_split_name(repo_path, split_overrides)
            targets: list[_SplitIndex] = [indexes[split]] if split is not None else []
            if fallback is not None:
                targets.append(fallback)
            if not targets:
                continue
            if split is not None:
                indexes[split].files.append(repo_path)
            if multimodal_aware:
                notes = _read_records_multimodal(
                    local_path,
                    repo_path,
                    targets,
                    normalized=normalized,
                    split=split,
                    file_map=file_map,
                    media_index=media_index,
                    cache=media_cache,
                )
            else:
                notes = _read_records(local_path, repo_path, targets, normalized=normalized)
            skipped.extend({"path": repo_path, "reason": note} for note in notes)

        pair_counts: dict[str, dict[str, int]] = {}
        for left, right, pair in _PAIRS:
            pair_counts[pair] = _count_matches(
                indexes[left],
                indexes[right],
                pair,
                examples,
                max_examples,
                mode=mode,
                near_duplicate=near_duplicate,
                near_threshold=near_threshold,
            )

        benchmark: dict[str, Any] | None = None
        if benchmark_index is not None:
            benchmark_examples: list[dict[str, Any]] = []
            benchmark_skipped: list[dict[str, str]] = []
            files_parsed = files_skipped = 0
            for local_path, repo_path in benchmarks:
                if not _is_supported(repo_path):
                    files_skipped += 1
                    benchmark_skipped.append(
                        {"path": repo_path, "reason": "skipped unsupported benchmark file type"}
                    )
                    continue
                records_before = benchmark_index.records
                if multimodal_aware:
                    notes = _read_records_multimodal(
                        local_path,
                        repo_path,
                        [benchmark_index],
                        normalized=normalized,
                        split=None,
                        file_map=benchmark_map,
                        media_index=media_index,
                        cache=media_cache,
                    )
                else:
                    notes = _read_records(
                        local_path, repo_path, [benchmark_index], normalized=normalized
                    )
                if benchmark_index.records > records_before:
                    files_parsed += 1
                else:
                    files_skipped += 1
                    notes = notes or ["skipped benchmark file with no parseable records"]
                benchmark_skipped.extend({"path": repo_path, "reason": note} for note in notes)
            skipped.extend(benchmark_skipped)
            source = indexes["train"] if has_train else fallback
            source_records = source.records if source is not None else 0
            counts: dict[str, int] = {"exact": 0, "normalized": 0, "total": 0}
            if near_duplicate:
                counts["near"] = 0
            status: str
            reason: str | None
            if not benchmarks:
                status, reason = "incomplete", "no_benchmark_files"
            elif benchmark_index.records == 0:
                status, reason = "incomplete", "no_parseable_benchmark_records"
            elif source_records == 0:
                status, reason = "incomplete", "no_dataset_records"
            elif source is not None:
                counts = _count_matches(
                    source,
                    benchmark_index,
                    "train_benchmark",
                    benchmark_examples,
                    max_examples,
                    mode=mode,
                    near_duplicate=near_duplicate,
                    near_threshold=near_threshold,
                )
                status, reason = ("contaminated" if counts["total"] > 0 else "clean"), None
            benchmark = {
                "status": status,
                "reason": reason,
                "files": [repo_path for _, repo_path in benchmarks],
                "filesFound": len(benchmarks),
                "filesParsed": files_parsed,
                "filesSkipped": files_skipped,
                "records": benchmark_index.records,
                "comparedDatasetRecords": source_records,
                "skippedFiles": benchmark_skipped,
                "examples": benchmark_examples,
                **counts,
            }

        affected_eval_records = unique_leaked_eval_records = 0
        for split in EVAL_SPLITS:
            affected, unique = indexes[split].affected_counts()
            affected_eval_records += affected
            unique_leaked_eval_records += unique
        total_eval_records = sum(indexes[split].records for split in EVAL_SPLITS)
        unique_eval_records = sum(indexes[split].count_exact() for split in EVAL_SPLITS)
        total_leaked = sum(counts["total"] for counts in pair_counts.values())
        benchmark_total = int(benchmark["total"]) if benchmark is not None else 0
        report: dict[str, Any] = {
            "mode": mode,
            "splits": {
                split: {
                    "files": indexes[split].files,
                    "records": indexes[split].records,
                    "uniqueExact": indexes[split].count_exact(),
                }
                for split in SPLITS
            },
            "pairCounts": pair_counts,
            "totalLeakedRecords": total_leaked,
            "leakageRatio": (
                min(1.0, round(affected_eval_records / total_eval_records, 4))
                if total_eval_records
                else 0.0
            ),
            "affectedEvalRecords": affected_eval_records,
            "totalEvalRecords": total_eval_records,
            "uniqueLeakedEvalRecords": unique_leaked_eval_records,
            "uniqueEvalRecords": unique_eval_records,
            "uniqueEvalLeakageRatio": (
                min(1.0, round(unique_leaked_eval_records / unique_eval_records, 4))
                if unique_eval_records
                else 0.0
            ),
            "examples": examples,
            "skippedFiles": skipped,
            "hasLeakage": total_leaked > 0 or benchmark_total > 0,
            "nearDuplicate": bool(near_duplicate),
            "nearThreshold": near_threshold,
            "multimodalAware": bool(multimodal_aware),
            "spilledToDisk": any(
                index.spilled for index in (fallback, benchmark_index, *indexes.values())
                if index is not None
            ),
            "benchmark": benchmark,
        }
        if multimodal_aware:
            report["textTemplateOverlap"] = _text_template_overlap(media_index, max_examples)
        return report
    finally:
        for index in (fallback, benchmark_index, *indexes.values()):
            if index is not None:
                index.close()


def collect_benchmark_files(target: Path) -> list[tuple[Path, str]]:
    """Collect supported benchmark data files from a single file or a directory (symlinks rejected)."""

    if target.is_dir():
        return [(local_path, repo_path) for local_path, repo_path in snapshot.iter_files(target) if _is_supported(repo_path)]
    if not _is_supported(target.name):
        die(f"Unsupported benchmark file type {target.name!r}: expected one of {', '.join(_SUPPORTED_SUFFIXES)}.", error=UsageError)
    return [(snapshot.validate_local_upload_file(target), target.name)]


def _counts_message(counts: dict[str, Any]) -> str:
    near = int(counts.get("near", 0) or 0)
    message = (
        f"{int(counts.get('exact', 0))} exact, {int(counts.get('normalized', 0))} normalized"
        f"{f', {near} near' if near > 0 else ''}"
    )
    return f"{message} ({int(counts.get('total', 0))} total)"


def _example_references(examples: Iterable[Any], pair: str, limit: int = 3) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for example in examples:
        if isinstance(example, dict) and example.get("pair") == pair:
            selected.append(example)
            if len(selected) >= limit:
                break
    return selected


def _format_references(pair_examples: list[dict[str, Any]]) -> str:
    return "; ".join(
        f"{example['sourcePath']}:{example['sourceLine']} -> "
        f"{example['targetPath']}:{example['targetLine']}"
        for example in pair_examples
    )


def _benchmark_path(benchmark: dict[str, Any]) -> str:
    files = benchmark.get("files")
    if isinstance(files, list) and files:
        return str(files[0])
    return "benchmark"


_INCOMPLETE_REASONS: dict[str, str] = {
    "no_benchmark_files": "no supported benchmark files were found",
    "no_parseable_benchmark_records": "no records could be parsed from the benchmark files",
    "no_dataset_records": "the dataset contains no records to compare against",
}


def leakage_to_findings(report: dict[str, Any]) -> list[models.HealthFinding]:
    """Convert a leakage report into findings: ``train``/``test`` leaks are errors, the rest warnings.

    Benchmark contamination (``benchmark["total"] > 0``) is always an error with code
    ``benchmark_contamination``. An explicitly requested benchmark check that could not complete
    (``benchmark["status"] == "incomplete"``) is an error with code ``benchmark_incomplete``, and a
    check that skipped some benchmark files is a warning with code ``benchmark_partial_skip``.
    """

    pair_counts = report.get("pairCounts")
    counts_by_pair: dict[str, Any] = pair_counts if isinstance(pair_counts, dict) else {}
    raw_examples = report.get("examples")
    examples: Iterable[Any] = raw_examples if isinstance(raw_examples, list) else []

    findings: list[models.HealthFinding] = []
    for pair, severity, label in _FINDING_RULES:
        counts = counts_by_pair.get(pair)
        if not isinstance(counts, dict):
            continue
        total = int(counts.get("total", 0))
        if total <= 0:
            continue
        pair_examples = _example_references(examples, pair)
        message = f"cross-split leakage between {label}: {_counts_message(counts)}"
        if pair_examples:
            message = f"{message}. Examples: {_format_references(pair_examples)}"
        findings.append(
            models.HealthFinding(
                path=str(pair_examples[0]["sourcePath"]) if pair_examples else pair,
                severity=severity,
                code=FINDING_CODE,
                message=message,
            )
        )

    benchmark = report.get("benchmark")
    if isinstance(benchmark, dict):
        if benchmark.get("status") == "incomplete":
            reason = str(benchmark.get("reason"))
            files_found = int(benchmark.get("filesFound", 0) or 0)
            findings.append(
                models.HealthFinding(
                    path=_benchmark_path(benchmark),
                    severity="error",
                    code=BENCHMARK_INCOMPLETE_CODE,
                    message=(
                        f"benchmark contamination check incomplete ({reason}): "
                        f"{_INCOMPLETE_REASONS.get(reason, 'the check could not complete')}. "
                        f"Benchmark cleanliness of the dataset could not be verified "
                        f"({files_found} benchmark file(s) requested)."
                    ),
                )
            )
        elif int(benchmark.get("filesSkipped", 0) or 0) > 0:
            raw_skipped = benchmark.get("skippedFiles")
            skipped_reasons = "; ".join(
                f"{entry.get('path')}: {entry.get('reason')}"
                for entry in (raw_skipped if isinstance(raw_skipped, list) else [])
                if isinstance(entry, dict)
            )
            findings.append(
                models.HealthFinding(
                    path=_benchmark_path(benchmark),
                    severity="warning",
                    code=BENCHMARK_PARTIAL_SKIP_CODE,
                    message=(
                        f"benchmark contamination check skipped {int(benchmark.get('filesSkipped', 0))} "
                        f"of {int(benchmark.get('filesFound', 0))} benchmark file(s) "
                        f"({int(benchmark.get('filesParsed', 0))} parsed): {skipped_reasons}"
                    ),
                )
            )
        if int(benchmark.get("total", 0) or 0) > 0:
            raw_benchmark_examples = benchmark.get("examples")
            benchmark_examples = [
                example
                for example in (raw_benchmark_examples if isinstance(raw_benchmark_examples, list) else [])
                if isinstance(example, dict)
            ]
            message = f"benchmark contamination: {_counts_message(benchmark)}"
            if benchmark_examples:
                message = f"{message}. Examples: {_format_references(benchmark_examples[:3])}"
            findings.append(
                models.HealthFinding(
                    path=str(benchmark_examples[0]["sourcePath"]) if benchmark_examples else "benchmark",
                    severity="error",
                    code=BENCHMARK_FINDING_CODE,
                    message=message,
                )
            )

    template_overlap = report.get("textTemplateOverlap")
    if isinstance(template_overlap, dict):
        overlap_total = int(template_overlap.get("total", 0) or 0)
        if overlap_total > 0:
            raw_template_examples = template_overlap.get("examples")
            template_examples = [
                example
                for example in (
                    raw_template_examples if isinstance(raw_template_examples, list) else []
                )
                if isinstance(example, dict)
            ]
            message = (
                f"multimodal text template overlap across splits: {overlap_total} record pair(s) "
                "share identical Q&A/label text but reference different media"
            )
            if template_examples:
                message = f"{message}. Examples: {_format_references(template_examples[:3])}"
            findings.append(
                models.HealthFinding(
                    path=(
                        str(template_examples[0]["sourcePath"])
                        if template_examples
                        else "multimodal"
                    ),
                    severity="warning",
                    code=TEXT_TEMPLATE_OVERLAP_CODE,
                    message=message,
                )
            )
    return findings
