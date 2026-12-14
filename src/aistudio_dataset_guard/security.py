"""Zero-dependency PII and secret scanner/redactor for datasets before upload."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import models, parquet_io, paths
from .exceptions import UsageError, die

TEXT_SCAN_EXTENSIONS = frozenset(
    {".jsonl", ".json", ".csv", ".tsv", ".txt", ".md", ".yaml", ".yml"}
)

# Unicode BiDi override/isolate/mark characters used by Trojan Source attacks.
BIDI_OVERRIDE_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u061c\u200e\u200f")
# Zero-width / invisible injection characters (U+FEFF is only malicious when embedded mid-text).
ZERO_WIDTH_CHARS = frozenset("\u200b\u200c\u200d\u2060\ufeff")
# A single ZWJ between two emoji codepoints is a legitimate emoji sequence, not an injection.
_EMOJI_ADJACENT = r"(?:[\U0001f000-\U0010ffff\u2600-\u27bf])"
_BIDI_CLASS = "".join(sorted(BIDI_OVERRIDE_CHARS))
_BIDI_OVERRIDE_RE = re.compile(f"[{_BIDI_CLASS}]+")
# Always-flagged zero-width runs, an embedded BOM (a leading one at the start of a line is a
# legitimate file marker since every scanner works line by line), repeated ZWJ runs, then a lone
# ZWJ not sandwiched between emoji.
_ZERO_WIDTH_RE = re.compile(
    "[\u200b\u200c\u2060]+|(?<=.)\ufeff+"
    f"|\u200d\u200d+|(?<!{_EMOJI_ADJACENT})\u200d|\u200d(?!{_EMOJI_ADJACENT})"
)

_CN_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_CHECK = "10X98765432"

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def _valid_cn_id(number: str) -> bool:
    """Validate 18-digit China mainland resident ID checksum (ISO 7064 Mod 11-2)."""

    if len(number) != 18 or not number[:17].isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(number[:17], _CN_ID_WEIGHTS))
    return _CN_ID_CHECK[total % 11] == number[17].upper()




@dataclass(frozen=True)
class ScanRule:
    """Compiled detection rule for a secret or PII pattern."""

    rule_id: str
    severity: str
    placeholder: str
    pattern: re.Pattern[str]
    validator: Any = None


DEFAULT_RULES: tuple[ScanRule, ...] = (
    ScanRule(
        rule_id="secret_private_key",
        severity="error",
        placeholder="[REDACTED_PRIVATE_KEY]",
        pattern=re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    ScanRule(
        rule_id="secret_github_token",
        severity="error",
        placeholder="[REDACTED_GITHUB_TOKEN]",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    ScanRule(
        rule_id="secret_aws_access_key",
        severity="error",
        placeholder="[REDACTED_AWS_KEY]",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    ScanRule(
        rule_id="secret_google_api_key",
        severity="error",
        placeholder="[REDACTED_GOOGLE_KEY]",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    ScanRule(
        rule_id="secret_slack_token",
        severity="error",
        placeholder="[REDACTED_SLACK_TOKEN]",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    ScanRule(
        rule_id="secret_jwt_token",
        severity="error",
        placeholder="[REDACTED_JWT]",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    ScanRule(
        rule_id="secret_openai_or_api_key",
        severity="error",
        placeholder="[REDACTED_API_KEY]",
        pattern=re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b|\bhf_[A-Za-z0-9]{20,}\b"),
    ),
    ScanRule(
        rule_id="pii_email",
        severity="warning",
        placeholder="[REDACTED_EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    ScanRule(
        rule_id="pii_cn_phone",
        severity="warning",
        placeholder="[REDACTED_PHONE]",
        pattern=re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    ),
    ScanRule(
        rule_id="pii_cn_id_card",
        severity="error",
        placeholder="[REDACTED_ID_CARD]",
        pattern=re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
        validator=_valid_cn_id,
    ),
    ScanRule(
        rule_id="poison_bidi_override",
        severity="error",
        placeholder="",
        pattern=_BIDI_OVERRIDE_RE,
    ),
    ScanRule(
        rule_id="poison_zero_width",
        severity="warning",
        placeholder="",
        pattern=_ZERO_WIDTH_RE,
    ),
)


def _mask_preview(raw: str) -> str:
    invisible = Counter(char for char in raw if char in BIDI_OVERRIDE_CHARS or char in ZERO_WIDTH_CHARS)
    if invisible:
        codepoints = ", ".join(f"U+{ord(char):04X}" for char in invisible)
        count = sum(invisible.values())
        if count == len(raw):
            return codepoints if len(raw) == 1 else f"{len(raw)} invisible chars ({codepoints})"
        return f"*** + {count} invisible chars ({codepoints})"
    if len(raw) <= 6:
        return "***"
    return f"{raw[:3]}...{raw[-2:]}"


def _is_empty_or_binary(file_path: Path) -> bool:
    with file_path.open("rb") as handle:
        head = handle.read(8192)
    return (not head) or (b"\x00" in head)


def redact_text(text: str, *, rules: tuple[ScanRule, ...] = DEFAULT_RULES) -> str:
    leading_bom = text.startswith("\ufeff")
    if leading_bom:
        text = text[1:]
    for rule in rules:
        if rule.rule_id == "secret_private_key":
            text = _PEM_BLOCK_RE.sub(rule.placeholder, text)

        def _repl(match: re.Match[str], current: ScanRule = rule) -> str:
            value = match.group(0)
            if current.validator is not None and not current.validator(value):
                return value
            return current.placeholder

        text = rule.pattern.sub(_repl, text)
    return "\ufeff" + text if leading_bom else text


def _record_rule_matches(
    findings: list[models.HealthFinding],
    counts_by_rule: dict[str, int],
    repo_path: str,
    location: str,
    text: str,
    rules: tuple[ScanRule, ...],
) -> int:
    hits = 0
    for rule in rules:
        for match in rule.pattern.finditer(text):
            matched = match.group(0)
            if rule.validator is not None and not rule.validator(matched):
                continue
            hits += 1
            counts_by_rule[rule.rule_id] = counts_by_rule.get(rule.rule_id, 0) + 1
            findings.append(
                models.HealthFinding(
                    path=repo_path,
                    severity=rule.severity,
                    code=rule.rule_id,
                    message=f"{location}: detected {rule.rule_id} ({_mask_preview(matched)})",
                )
            )
    return hits


def scan_dataset_files(
    files: list[tuple[Path, str]],
    *,
    redact: bool = False,
    apply: bool = False,
    rules: tuple[ScanRule, ...] = DEFAULT_RULES,
) -> dict[str, Any]:
    """Scan text dataset files for leaked secrets and PII, with optional atomic in-place redaction."""

    findings: list[models.HealthFinding] = []
    counts_by_rule: dict[str, int] = {}
    redacted_files: list[dict[str, Any]] = []

    for local_path, repo_path in files:
        from . import archives

        if archives.is_compressed_jsonl(repo_path) or archives.is_webdataset_tar(repo_path):
            arch_findings, arch_counts = (
                archives.scan_compressed_jsonl(local_path, repo_path, rules=rules)
                if archives.is_compressed_jsonl(repo_path)
                else archives.scan_webdataset_tar(local_path, repo_path, rules=rules)
            )
            rule_hits = sum(arch_counts.values())
            findings.extend(arch_findings)
            for rule_id, count in arch_counts.items():
                counts_by_rule[rule_id] = counts_by_rule.get(rule_id, 0) + count
            if redact and rule_hits:
                if apply:
                    die(
                        f"In-place redaction is not supported for archive file {repo_path}; "
                        "extract, redact, and repack.",
                        error=UsageError,
                    )
                redacted_files.append({"path": repo_path, "redactions": rule_hits, "applied": False})
            continue
        if local_path.suffix.lower() == ".parquet":
            if not parquet_io.has_pyarrow():
                continue
            file_hits = 0
            for row_no, col_name, text_val in parquet_io.iter_parquet_text_values(local_path):
                file_hits += _record_rule_matches(
                    findings,
                    counts_by_rule,
                    repo_path,
                    f"row {row_no} ({col_name})",
                    text_val,
                    rules,
                )
            if redact and file_hits:
                if apply:
                    die(
                        f"In-place redaction is not supported for Parquet file {repo_path}; "
                        "convert to JSONL, redact, and convert back.",
                        error=UsageError,
                    )
                redacted_files.append({"path": repo_path, "redactions": file_hits, "applied": False})
            continue
        if local_path.suffix.lower() not in TEXT_SCAN_EXTENSIONS:
            continue
        if _is_empty_or_binary(local_path):
            continue

        file_hits = 0
        with local_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                line = raw_line.rstrip("\r\n")
                file_hits += _record_rule_matches(
                    findings, counts_by_rule, repo_path, f"line {line_no}", line, rules
                )

        if redact and file_hits:
            if apply and local_path.is_symlink():
                die(
                    f"Refusing to redact dataset file through symbolic link: {local_path}",
                    error=UsageError,
                )
            if apply:
                try:
                    updated_text = local_path.read_bytes().decode("utf-8")
                except UnicodeDecodeError as exc:
                    die(f"Input file {repo_path} is not valid UTF-8: {exc}", error=UsageError)
                paths.atomic_write_bytes(local_path, redact_text(updated_text, rules=rules).encode("utf-8"))
            redacted_files.append(
                {"path": repo_path, "redactions": file_hits, "applied": apply}
            )

    return {
        "totalFindings": len(findings),
        "countsByRule": counts_by_rule,
        "findings": findings,
        "redactedFiles": redacted_files,
        "applied": bool(redact and apply),
    }
