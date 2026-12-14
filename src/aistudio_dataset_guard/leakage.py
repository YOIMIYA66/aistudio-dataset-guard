"""Zero-dependency, streaming, TOCTOU-safe cross-split (``train`` / ``val`` / ``test``) leakage detection.

Every data file is read through :func:`inspector.open_bound_file`, so symbolic links and sources that
drift between binding and reading are rejected instead of being hashed.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
import string
import unicodedata
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from . import config, models, parquet_io, security, snapshot
from .exceptions import GuardError, UsageError, die
from .inspector import open_bound_file

SPLITS: tuple[str, ...] = ("train", "val", "test")
MODES: tuple[str, ...] = ("exact", "normalized", "both")
FINDING_CODE = "split_leakage"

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


def _segment_root(segment: str) -> str:
    """Strip ``.jsonl.gz`` / ``.csv`` style suffixes from one path segment."""

    root = segment[: -3] if segment.endswith(".gz") else segment
    return root.rsplit(".", 1)[0] if "." in root else root


def _iter_jsonl(lines: Iterable[bytes], notes: list[str]) -> Iterator[tuple[int, str]]:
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
        yield lineno, canonical_text(record)
    if invalid:
        notes.append(f"skipped {invalid} unparseable JSON line(s)")


def _iter_file_records(local_path: Path, repo_path: str, notes: list[str]) -> Iterator[tuple[int, str]]:
    lower = repo_path.lower()
    if lower.endswith(".jsonl.gz"):
        with open_bound_file(local_path, lambda: local_path.open("rb")) as raw:
            with gzip.GzipFile(fileobj=raw) as compressed:
                yield from _iter_jsonl(compressed, notes)
    elif lower.endswith(".jsonl"):
        with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            yield from _iter_jsonl(handle, notes)
    elif lower.endswith(".json"):
        with open_bound_file(local_path, lambda: local_path.open("r", encoding="utf-8-sig")) as handle:
            data = json.load(handle)
        if isinstance(data, list):
            for index, record in enumerate(data, start=1):
                yield index, canonical_text(record)
        else:
            yield 1, canonical_text(data)
    elif lower.endswith((".csv", ".tsv")):
        config.ensure_csv_field_size_limit()
        delimiter = "\t" if lower.endswith(".tsv") else ","
        with open_bound_file(
            local_path, lambda: local_path.open("r", encoding="utf-8-sig", newline="")
        ) as handle:
            for lineno, row in enumerate(csv.reader(handle, delimiter=delimiter), start=1):
                if lineno == 1:
                    continue
                yield lineno, "\t".join(cell.strip() for cell in row)
    elif lower.endswith(".parquet"):
        if not parquet_io.has_pyarrow():
            notes.append("skipped Parquet file: optional dependency pyarrow is not installed")
            return
        try:
            for lineno, record in enumerate(parquet_io.iter_parquet_records(local_path), start=1):
                yield lineno, canonical_text(record)
        except UsageError as exc:
            notes.append(f"skipped unreadable Parquet file: {exc}")


class _SplitIndex:
    """Per-split digest index; within-split duplicates collapse onto their first location."""

    __slots__ = ("exact", "files", "norm", "records", "variants", "_previews")

    def __init__(self) -> None:
        self.exact: dict[bytes, _Hit] = {}
        self.norm: dict[bytes, _Hit] = {}
        self.variants: dict[bytes, bytes | set[bytes]] = {}
        self.files: list[str] = []
        self.records = 0
        self._previews = 0

    def add(self, text: str, repo_path: str, lineno: int, *, normalized: bool) -> None:
        stripped = text.strip()
        if not stripped:
            return
        self.records += 1
        exact = _digest(stripped)
        if exact not in self.exact:
            self.exact[exact] = (repo_path, lineno, self._preview(stripped))
        if not normalized:
            return
        folded = normalize_text(stripped)
        if not folded:
            return
        norm = _digest(folded)
        if norm not in self.norm:
            self.norm[norm] = self.exact[exact]
        current = self.variants.get(norm)
        if current is None:
            self.variants[norm] = exact
        elif current != exact:
            if isinstance(current, set):
                current.add(exact)
            else:
                self.variants[norm] = {current, exact}

    def _preview(self, text: str) -> str:
        if self._previews >= _PREVIEW_CACHE_LIMIT:
            return ""
        self._previews += 1
        return security.redact_text(text)[:_PREVIEW_CHARS]


def _ordered_overlap(
    left: dict[bytes, _Hit], right: dict[bytes, _Hit]
) -> Iterator[tuple[bytes, _Hit, _Hit]]:
    small, large = (left, right) if len(left) <= len(right) else (right, left)
    for digest, hit in small.items():
        other = large.get(digest)
        if other is None:
            continue
        yield (digest, hit, other) if small is left else (digest, other, hit)


def _variants_overlap(left: bytes | set[bytes], right: bytes | set[bytes]) -> bool:
    left_set = left if isinstance(left, set) else {left}
    right_set = right if isinstance(right, set) else {right}
    return not left_set.isdisjoint(right_set)


def _iter_normalized_overlap(
    left: _SplitIndex, right: _SplitIndex, *, skip_exact: bool
) -> Iterator[tuple[_Hit, _Hit]]:
    for norm, source, target in _ordered_overlap(left.norm, right.norm):
        if skip_exact and _variants_overlap(left.variants[norm], right.variants[norm]):
            continue
        yield source, target


def _add_example(
    examples: list[dict[str, Any]],
    max_examples: int,
    pair: str,
    match_type: str,
    source: _Hit,
    target: _Hit,
) -> None:
    if len(examples) >= max_examples:
        return
    examples.append(
        {
            "pair": pair,
            "matchType": match_type,
            "sourcePath": source[0],
            "sourceLine": source[1],
            "targetPath": target[0],
            "targetLine": target[1],
            "preview": source[2],
        }
    )


def _bind(local_path: Path) -> Path:
    if snapshot.bound_file_size(local_path) is not None:
        return local_path
    return snapshot.validate_local_upload_file(local_path)


def detect_split_leakage(
    files: list[tuple[Path, str]],
    *,
    mode: str = "both",
    max_examples: int = 20,
    split_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Hash every split file and report exact / normalized overlaps across ``train`` / ``val`` / ``test``.

    CSV and TSV files treat their first row as a header. Files that are not already bound by
    :func:`snapshot.iter_files` are bound on first use, so plain paths work too.
    """

    if mode not in MODES:
        die(f"Invalid leakage detection mode {mode!r}: expected one of {', '.join(MODES)}.", error=UsageError)
    normalized = mode != "exact"
    indexes: dict[str, _SplitIndex] = {split: _SplitIndex() for split in SPLITS}
    skipped: list[dict[str, str]] = []
    examples: list[dict[str, Any]] = []

    for local_path, repo_path in files:
        split = infer_split_name(repo_path, split_overrides)
        if split is None or not repo_path.lower().endswith(_SUPPORTED_SUFFIXES):
            continue
        index = indexes[split]
        index.files.append(repo_path)
        notes: list[str] = []
        try:
            bound = _bind(local_path)
            for lineno, text in _iter_file_records(bound, repo_path, notes):
                index.add(text, repo_path, lineno, normalized=normalized)
        except GuardError:
            raise
        except (OSError, EOFError, UnicodeDecodeError, ValueError, csv.Error) as exc:
            notes.append(f"skipped unreadable file: {exc}")
        skipped.extend({"path": repo_path, "reason": note} for note in notes)

    pair_counts: dict[str, dict[str, int]] = {}
    for left, right, pair in _PAIRS:
        exact_count = 0
        if mode != "normalized":
            for _digest_key, source, target in _ordered_overlap(
                indexes[left].exact, indexes[right].exact
            ):
                exact_count += 1
                _add_example(examples, max_examples, pair, "exact", source, target)
        normalized_count = 0
        if normalized:
            for source, target in _iter_normalized_overlap(
                indexes[left], indexes[right], skip_exact=mode == "both"
            ):
                normalized_count += 1
                _add_example(examples, max_examples, pair, "normalized", source, target)
        pair_counts[pair] = {
            "exact": exact_count,
            "normalized": normalized_count,
            "total": exact_count + normalized_count,
        }

    total_leaked = sum(counts["total"] for counts in pair_counts.values())
    eval_records = indexes["val"].records + indexes["test"].records
    return {
        "mode": mode,
        "splits": {
            split: {
                "files": indexes[split].files,
                "records": indexes[split].records,
                "uniqueExact": len(indexes[split].exact),
            }
            for split in SPLITS
        },
        "pairCounts": pair_counts,
        "totalLeakedRecords": total_leaked,
        "leakageRatio": min(1.0, round(total_leaked / eval_records, 4)) if eval_records else 0.0,
        "examples": examples,
        "skippedFiles": skipped,
        "hasLeakage": total_leaked > 0,
    }


def _example_references(examples: Iterable[Any], pair: str, limit: int = 3) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for example in examples:
        if isinstance(example, dict) and example.get("pair") == pair:
            selected.append(example)
            if len(selected) >= limit:
                break
    return selected


def leakage_to_findings(report: dict[str, Any]) -> list[models.HealthFinding]:
    """Convert a leakage report into findings: ``train``/``test`` leaks are errors, the rest warnings."""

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
        message = (
            f"cross-split leakage between {label}: {int(counts.get('exact', 0))} exact, "
            f"{int(counts.get('normalized', 0))} normalized ({total} total)"
        )
        if pair_examples:
            references = "; ".join(
                f"{example['sourcePath']}:{example['sourceLine']} -> "
                f"{example['targetPath']}:{example['targetLine']}"
                for example in pair_examples
            )
            message = f"{message}. Examples: {references}"
        findings.append(
            models.HealthFinding(
                path=str(pair_examples[0]["sourcePath"]) if pair_examples else pair,
                severity=severity,
                code=FINDING_CODE,
                message=message,
            )
        )
    return findings
