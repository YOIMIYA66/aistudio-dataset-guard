"""Zero-dependency streaming training-data quality probes.

Detects extreme-length records (OOM risk), empty or boilerplate-refusal assistant responses, DPO
length bias / verbosity reward-hacking, and duplicate-prompt template collapse in chat, instruction,
preference and tabular datasets. Every file is read through :func:`inspector.open_bound_file`, so
symbolic links and sources that drift between binding and reading are rejected.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import unicodedata
import zlib
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from . import config, models, parquet_io, snapshot
from .exceptions import GuardError, UsageError, die
from .inspector import open_bound_file

MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_UNIQUE_PROMPTS = 50_000
MIN_PROMPTS_FOR_COLLAPSE = 10
MIN_REFUSALS_FOR_DRIFT = 3
VERBOSE_CHOSEN_SHARE = 0.9

_SUPPORTED_SUFFIXES = (".jsonl", ".jsonl.gz", ".json", ".csv", ".tsv", ".parquet")
_STREAM_CHUNK_BYTES = 64 * 1024
_MAX_LINE_BYTES = 16 * 1024 * 1024

_RESPONSE_KEYS = ("output", "response", "completion", "answer")
_PROMPT_KEYS = ("prompt", "instruction", "question")
_ASSISTANT_ROLES = frozenset({"assistant", "gpt", "chatgpt", "model", "bot"})
_USER_ROLES = frozenset({"user", "human", "instruction"})
_PREFERENCE_KEYS = ("chosen", "rejected")

_REFUSAL_RE = re.compile(
    "as an ai language model|as a large language model|i cannot fulfill this request|"
    "i'm sorry, but i cannot|i apologize, but i cannot|作为人工智能|作为一个人工智能|"
    "作为ai语言模型|抱歉，我无法|很抱歉，我不能"
)
_WHITESPACE_RE = re.compile(r"\s+")


def _all_text(value: Any) -> str:
    """Concatenate every string inside a record (chat turns, lists, nested dicts)."""

    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(_all_text(item) for item in value)
    if isinstance(value, dict):
        return "".join(_all_text(item) for item in value.values())
    return ""


def _message_text(message: Any) -> str:
    if isinstance(message, str):
        return message
    if isinstance(message, dict):
        for key in ("content", "text", "value"):
            inner = message.get(key)
            if isinstance(inner, (str, list, dict)):
                return _all_text(inner)
    return ""


def _has_role(message: Any, roles: frozenset[str]) -> bool:
    if not isinstance(message, dict):
        return False
    role = message.get("role", message.get("from"))
    return isinstance(role, str) and role.strip().lower() in roles


def _extract(record: dict[str, Any]) -> tuple[list[str], str, tuple[str, str] | None]:
    """Return ``(responses, prompt, (chosen, rejected) or None)`` for one record."""

    responses: list[str] = []
    prompt = ""
    turns = record.get("messages")
    if not isinstance(turns, list):
        turns = record.get("conversations")
    if isinstance(turns, list):
        responses.extend(_message_text(turn) for turn in turns if _has_role(turn, _ASSISTANT_ROLES))
        for turn in turns:
            if _has_role(turn, _USER_ROLES):
                prompt = _message_text(turn)
                break
        if not prompt:
            prompt = _message_text(turns[0]) if turns else ""
    for key in _RESPONSE_KEYS:
        if isinstance(record.get(key), str):
            responses.append(record[key])
    if not prompt:
        for key in _PROMPT_KEYS:
            if isinstance(record.get(key), str):
                prompt = record[key]
                break
        if isinstance(record.get("input"), str):
            prompt = f"{prompt}\n{record['input']}" if prompt else record["input"]
    pair: tuple[str, str] | None = None
    if all(isinstance(record.get(key), (str, list, dict)) for key in _PREFERENCE_KEYS):
        pair = (_all_text(record["chosen"]), _all_text(record["rejected"]))
        responses.extend(pair)
    return responses, prompt, pair


def _normalize_prompt(prompt: str) -> bytes:
    folded = unicodedata.normalize("NFKC", prompt).lower()
    return hashlib.sha256(_WHITESPACE_RE.sub(" ", folded).strip().encode("utf-8")).digest()[:8]


class _FileStats:
    """Bounded per-file accumulators; individual findings stop at the per-file cap."""

    __slots__ = (
        "repo_path",
        "max_findings",
        "records",
        "responses",
        "extreme_length",
        "max_chars",
        "empty_responses",
        "refusals",
        "dpo_pairs",
        "sum_chosen",
        "sum_rejected",
        "longer_chosen",
        "longer_rejected",
        "verbose_chosen",
        "prompts",
        "prompt_overflow",
        "decompress_exceeded",
        "stream_error",
        "findings",
        "_individual",
        "_listed",
    )

    def __init__(self, repo_path: str, max_findings: int) -> None:
        self.repo_path = repo_path
        self.max_findings = max_findings
        self.records = 0
        self.responses = 0
        self.extreme_length = 0
        self.max_chars = 0
        self.empty_responses = 0
        self.refusals = 0
        self.dpo_pairs = 0
        self.sum_chosen = 0
        self.sum_rejected = 0
        self.longer_chosen = 0
        self.longer_rejected = 0
        self.verbose_chosen = 0
        self.prompts: Counter[bytes] = Counter()
        self.prompt_overflow = 0
        self.decompress_exceeded = False
        self.stream_error: Exception | None = None
        self.findings: list[models.HealthFinding] = []
        self._individual = 0
        self._listed: Counter[str] = Counter()

    def add_finding(self, severity: str, code: str, message: str) -> None:
        self.findings.append(
            models.HealthFinding(path=self.repo_path, severity=severity, code=code, message=message)
        )

    def add_individual(self, code: str, message: str) -> None:
        self._individual += 1
        if self._individual <= self.max_findings:
            self._listed[code] += 1
            self.add_finding("warning", code, message)

    def process(self, lineno: int, record: Any, max_record_chars: int, min_response_chars: int) -> None:
        self.records += 1
        length = len(_all_text(record))
        if length > self.max_chars:
            self.max_chars = length
        if length > max_record_chars:
            self.extreme_length += 1
            self.add_individual(
                "quality_extreme_length",
                f"record {lineno}: flattened text is {length} chars, "
                f"exceeding max_record_chars={max_record_chars}",
            )
        if not isinstance(record, dict):
            return
        responses, prompt, pair = _extract(record)
        for response in responses:
            self.responses += 1
            stripped = len(response.strip())
            if stripped < min_response_chars:
                self.empty_responses += 1
                self.add_individual(
                    "quality_empty_response",
                    f"record {lineno}: assistant response has {stripped} chars after stripping, "
                    f"below min_response_chars={min_response_chars}",
                )
            if _REFUSAL_RE.search(response.lower()):
                self.refusals += 1
        if pair is not None:
            chosen, rejected = pair
            chosen_len, rejected_len = len(chosen), len(rejected)
            self.dpo_pairs += 1
            self.sum_chosen += chosen_len
            self.sum_rejected += rejected_len
            if chosen_len > rejected_len:
                self.longer_chosen += 1
            elif rejected_len > chosen_len:
                self.longer_rejected += 1
            if chosen_len > 2 * rejected_len:
                self.verbose_chosen += 1
        if prompt.strip():
            key = _normalize_prompt(prompt)
            if key in self.prompts or len(self.prompts) < MAX_UNIQUE_PROMPTS:
                self.prompts[key] += 1
            else:
                self.prompt_overflow += 1

    def _summary_if_capped(self, code: str, count: int, label: str) -> None:
        listed = self._listed[code]
        hidden = count - listed
        if hidden > 0:
            self.add_finding(
                "warning", code, f"{count} {label} in total; only the first {listed} listed"
            )

    def finalize(
        self,
        *,
        max_refusal_ratio: float,
        max_dpo_length_ratio: float,
        min_dpo_pairs_for_bias: int,
    ) -> None:
        if self.decompress_exceeded:
            self.add_finding(
                "error",
                "quality_gzip_limit",
                f"decompressed size exceeds the {MAX_DECOMPRESSED_BYTES} byte safety budget; "
                "reading stopped",
            )
        if self.stream_error is not None:
            self.add_finding(
                "error", "quality_corrupt_gzip", f"corrupt or truncated gzip stream: {self.stream_error}"
            )
        self._summary_if_capped("quality_extreme_length", self.extreme_length, "extreme-length records")
        self._summary_if_capped("quality_empty_response", self.empty_responses, "empty responses")
        if (
            self.refusals >= MIN_REFUSALS_FOR_DRIFT
            and self.responses
            and self.refusals / self.responses > max_refusal_ratio
        ):
            share = self.refusals / self.responses
            self.add_finding(
                "warning",
                "quality_refusal_drift",
                f"{self.refusals} of {self.responses} responses ({share:.1%}) match refusal "
                f"boilerplate, exceeding max_refusal_ratio={max_refusal_ratio}",
            )
        self._finalize_dpo(max_dpo_length_ratio, min_dpo_pairs_for_bias)
        self._finalize_prompts()

    def _finalize_dpo(self, max_dpo_length_ratio: float, min_dpo_pairs_for_bias: int) -> None:
        if self.dpo_pairs < min_dpo_pairs_for_bias:
            return
        avg_chosen = self.sum_chosen / self.dpo_pairs
        avg_rejected = self.sum_rejected / self.dpo_pairs
        ratio = max_dpo_length_ratio
        skewed = False
        if avg_rejected > 0 and avg_chosen / avg_rejected >= ratio:
            skewed = True
        elif avg_chosen > 0 and avg_rejected / avg_chosen >= ratio:
            skewed = True
        verbose_share = self.verbose_chosen / self.dpo_pairs
        verbose = verbose_share >= VERBOSE_CHOSEN_SHARE
        if skewed or verbose:
            detail = (
                f"avg chosen {avg_chosen:.0f} chars vs avg rejected {avg_rejected:.0f} chars "
                f"(longer chosen: {self.longer_chosen}, longer rejected: {self.longer_rejected})"
            )
            if verbose:
                detail += (
                    f"; {verbose_share:.0%} of pairs have chosen more than 2x longer than rejected"
                )
            self.add_finding(
                "warning",
                "quality_dpo_length_bias",
                f"{self.dpo_pairs} DPO pairs: {detail}; responses differing mainly in length "
                "teach verbosity reward hacking",
            )

    def _finalize_prompts(self) -> None:
        prompt_total = sum(self.prompts.values()) + self.prompt_overflow
        if prompt_total < MIN_PROMPTS_FOR_COLLAPSE:
            return
        top_share = self.prompts.most_common(1)[0][1] / prompt_total if self.prompts else 0.0
        unique_ratio = (len(self.prompts) + self.prompt_overflow) / prompt_total
        if top_share > 0.5 or unique_ratio < 0.2:
            self.add_finding(
                "warning",
                "quality_prompt_collapse",
                f"most frequent prompt accounts for {top_share:.1%} of {prompt_total} prompts "
                f"(unique prompt ratio {unique_ratio:.2f}); prompt diversity is too low",
            )


class _GzipState:
    __slots__ = ("consumed", "exceeded", "error")

    def __init__(self) -> None:
        self.consumed = 0
        self.exceeded = False
        self.error: Exception | None = None


def _iter_gzip_lines(handle: IO[Any], state: _GzipState) -> Iterator[bytes]:
    """Yield newline-split lines from a gzip stream with bounded decompression per step.

    Uses ``zlib`` directly so a stream that ends before its end-of-stream marker or carries a bad
    CRC is reported instead of silently returning partial data.
    """

    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    fed = False
    pending = b""
    raw = handle.read(_STREAM_CHUNK_BYTES)
    while True:
        while raw:
            fed = True
            try:
                chunk = decomp.decompress(raw, _STREAM_CHUNK_BYTES)
            except zlib.error as exc:
                state.error = exc
                return
            state.consumed += len(chunk)
            if state.consumed > MAX_DECOMPRESSED_BYTES:
                state.exceeded = True
                return
            pending += chunk
            if b"\n" in pending:
                *lines, pending = pending.split(b"\n")
                yield from lines
            elif len(pending) > _MAX_LINE_BYTES:
                yield pending
                pending = b""
            if decomp.eof:
                raw, decomp, fed = decomp.unused_data, zlib.decompressobj(16 + zlib.MAX_WBITS), False
            else:
                raw = decomp.unconsumed_tail
        raw = handle.read(_STREAM_CHUNK_BYTES)
        if not raw:
            if fed and not decomp.eof:
                state.error = EOFError(
                    "Compressed file ended before the end-of-stream marker was reached"
                )
            break
    if pending:
        yield pending


def _iter_jsonl(lines: Iterator[bytes]) -> Iterator[tuple[int, Any]]:
    for lineno, raw in enumerate(lines, start=1):
        text = raw.decode("utf-8", errors="replace")
        if lineno == 1:
            text = text.removeprefix("\ufeff")
        stripped = text.strip()
        if not stripped:
            continue
        try:
            yield lineno, json.loads(stripped)
        except json.JSONDecodeError:
            continue


def _iter_records(
    local_path: Path, repo_path: str, stats: _FileStats
) -> Iterator[tuple[int, Any]]:
    lower = repo_path.lower()
    if lower.endswith(".jsonl.gz"):
        state = _GzipState()
        with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            yield from _iter_jsonl(_iter_gzip_lines(handle, state))
        stats.decompress_exceeded = state.exceeded
        stats.stream_error = state.error
    elif lower.endswith(".jsonl"):
        with open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            yield from _iter_jsonl(handle)
    elif lower.endswith(".json"):
        with open_bound_file(local_path, lambda: local_path.open("r", encoding="utf-8-sig")) as handle:
            data = json.load(handle)
        if isinstance(data, list):
            yield from enumerate(data, start=1)
        else:
            yield 1, data
    elif lower.endswith((".csv", ".tsv")):
        config.ensure_csv_field_size_limit()
        delimiter = "\t" if lower.endswith(".tsv") else ","
        with open_bound_file(
            local_path, lambda: local_path.open("r", encoding="utf-8-sig", newline="")
        ) as handle:
            for lineno, row in enumerate(csv.DictReader(handle, delimiter=delimiter), start=2):
                yield lineno, {str(key): value for key, value in row.items() if key is not None}
    elif lower.endswith(".parquet"):
        if not parquet_io.has_pyarrow():
            return
        yield from enumerate(parquet_io.iter_parquet_records(local_path), start=1)


def _bind(local_path: Path) -> Path:
    if snapshot.bound_file_size(local_path) is not None:
        return local_path
    return snapshot.validate_local_upload_file(local_path)


def analyze_dataset_quality(
    files: list[tuple[Path, str]],
    *,
    max_record_chars: int = 32_768,
    min_response_chars: int = 2,
    max_refusal_ratio: float = 0.15,
    max_dpo_length_ratio: float = 4.0,
    min_dpo_pairs_for_bias: int = 5,
    max_findings_per_file: int = 25,
) -> dict[str, Any]:
    """Stream every supported data file once and report training-data quality degradation risks."""

    if max_record_chars < 1:
        die(f"max_record_chars must be >= 1, got {max_record_chars}.", error=UsageError)
    if min_response_chars < 0:
        die(f"min_response_chars must be >= 0, got {min_response_chars}.", error=UsageError)
    if not 0.0 < max_refusal_ratio <= 1.0:
        die(f"max_refusal_ratio must be in (0.0, 1.0], got {max_refusal_ratio}.", error=UsageError)
    if max_dpo_length_ratio <= 1.0:
        die(f"max_dpo_length_ratio must be > 1.0, got {max_dpo_length_ratio}.", error=UsageError)

    files_analyzed = 0
    records = 0
    responses = 0
    max_chars_observed = 0
    extreme_length = 0
    empty_responses = 0
    refusals = 0
    dpo_pairs = 0
    sum_chosen = 0
    sum_rejected = 0
    findings: list[models.HealthFinding] = []

    for local_path, repo_path in files:
        if not repo_path.lower().endswith(_SUPPORTED_SUFFIXES):
            continue
        files_analyzed += 1
        stats = _FileStats(repo_path, max_findings_per_file)
        try:
            bound = _bind(local_path)
            for lineno, record in _iter_records(bound, repo_path, stats):
                stats.process(lineno, record, max_record_chars, min_response_chars)
        except GuardError:
            raise
        except (OSError, EOFError, ValueError, UnicodeDecodeError, csv.Error) as exc:
            stats.add_finding("warning", "quality_unreadable_file", f"skipped unreadable file: {exc}")
        stats.finalize(
            max_refusal_ratio=max_refusal_ratio,
            max_dpo_length_ratio=max_dpo_length_ratio,
            min_dpo_pairs_for_bias=min_dpo_pairs_for_bias,
        )
        records += stats.records
        responses += stats.responses
        max_chars_observed = max(max_chars_observed, stats.max_chars)
        extreme_length += stats.extreme_length
        empty_responses += stats.empty_responses
        refusals += stats.refusals
        dpo_pairs += stats.dpo_pairs
        sum_chosen += stats.sum_chosen
        sum_rejected += stats.sum_rejected
        findings.extend(stats.findings)

    avg_chosen = sum_chosen / dpo_pairs if dpo_pairs else 0.0
    avg_rejected = sum_rejected / dpo_pairs if dpo_pairs else 0.0
    return {
        "filesAnalyzed": files_analyzed,
        "recordsAnalyzed": records,
        "responsesAnalyzed": responses,
        "extremeLengthCount": extreme_length,
        "maxRecordCharsObserved": max_chars_observed,
        "emptyResponseCount": empty_responses,
        "refusalCount": refusals,
        "refusalRatio": round(refusals / responses, 4) if responses else 0.0,
        "dpoPairs": dpo_pairs,
        "dpoAvgChosenChars": round(avg_chosen, 2),
        "dpoAvgRejectedChars": round(avg_rejected, 2),
        "dpoLengthRatio": round(avg_chosen / avg_rejected, 4) if avg_rejected > 0 else 0.0,
        "findings": findings,
        "hasWarnings": bool(findings),
    }


def quality_to_findings(report: dict[str, Any]) -> list[models.HealthFinding]:
    """Return the ``HealthFinding`` list stored in a quality report."""

    raw = report.get("findings")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, models.HealthFinding)]
