"""Zero-dependency streaming validators for SFT/chat schemas and multimodal assets."""

from __future__ import annotations

import gzip
import json
import re
import zlib
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

from . import lfs, models, paths, snapshot
from .exceptions import UsageError, die

SUPPORTED_SCHEMAS = frozenset(
    {"openai-chat", "openai-tools", "sharegpt", "alpaca", "dpo", "auto"}
)

MAX_SCHEMA_FINDINGS_PER_FILE = 20
MAX_MEDIA_FINDINGS_PER_FILE = 50

_JSON_EXTENSIONS = frozenset({".jsonl", ".json"})

_OPENAI_ROLES = frozenset({"system", "user", "assistant", "tool", "developer"})
_OPENAI_ACTIVE_ROLES = frozenset({"user", "assistant"})
_SHAREGPT_ROLES = frozenset(
    {"human", "user", "gpt", "assistant", "system", "function_call", "observation"}
)

_TOP_MEDIA_KEYS = (
    "image",
    "images",
    "audio",
    "audios",
    "video",
    "videos",
    "file_name",
    "media",
    "image_path",
    "audio_path",
    "video_path",
)
_VISION_PART_TYPES = frozenset({"image", "audio", "video"})

_REMOTE_PREFIXES = ("http://", "https://", "data:", "s3://", "gs://", "ftp://", "hf://")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def _magic_png(head: bytes) -> bool:
    return head.startswith(b"\x89PNG\r\n\x1a\n")


def _magic_jpeg(head: bytes) -> bool:
    return head.startswith(b"\xff\xd8\xff")


def _magic_gif(head: bytes) -> bool:
    return head.startswith((b"GIF87a", b"GIF89a"))


def _magic_webp(head: bytes) -> bool:
    return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"


def _magic_bmp(head: bytes) -> bool:
    return head.startswith(b"BM")


def _magic_wav(head: bytes) -> bool:
    return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE"


def _magic_flac(head: bytes) -> bool:
    return head.startswith(b"fLaC")


def _magic_ogg(head: bytes) -> bool:
    return head.startswith(b"OggS")


def _magic_mp3(head: bytes) -> bool:
    if head.startswith(b"ID3"):
        return True
    return len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0


def _magic_mp4(head: bytes) -> bool:
    return len(head) >= 12 and head[4:8] == b"ftyp"


def _magic_ebml(head: bytes) -> bool:
    return head.startswith(b"\x1a\x45\xdf\xa3")


_MAGIC_CHECKS: dict[str, Callable[[bytes], bool]] = {
    ".png": _magic_png,
    ".jpg": _magic_jpeg,
    ".jpeg": _magic_jpeg,
    ".gif": _magic_gif,
    ".webp": _magic_webp,
    ".bmp": _magic_bmp,
    ".wav": _magic_wav,
    ".flac": _magic_flac,
    ".ogg": _magic_ogg,
    ".mp3": _magic_mp3,
    ".mp4": _magic_mp4,
    ".m4a": _magic_mp4,
    ".mov": _magic_mp4,
    ".webm": _magic_ebml,
    ".mkv": _magic_ebml,
}


class _FindingCollector:
    """Accumulate findings for a single file while capping stored records."""

    def __init__(self, repo_path: str, limit: int) -> None:
        self._repo_path = repo_path
        self._limit = limit
        self._items: list[models.HealthFinding] = []
        self._total = 0

    def add(self, finding: models.HealthFinding) -> bool:
        self._total += 1
        if len(self._items) < self._limit:
            self._items.append(finding)
            return True
        return False

    def add_parts(self, finding_path: str, severity: str, code: str, message: str) -> None:
        self.add(
            models.HealthFinding(
                path=finding_path, severity=severity, code=code, message=message
            )
        )

    def finalize(self, *, code: str, label: str) -> list[models.HealthFinding]:
        if self._total > self._limit:
            omitted = self._total - self._limit
            self._items.append(
                models.HealthFinding(
                    path=self._repo_path,
                    severity="warning",
                    code=code,
                    message=f"{omitted} additional {label}",
                )
            )
        return self._items


def validate_schema_name(schema: str | None) -> str | None:
    """Normalize a schema preset name, raising ``UsageError`` for unknown presets."""

    if schema is None:
        return None
    normalized = schema.strip().lower()
    if normalized not in SUPPORTED_SCHEMAS:
        die(
            f"Unsupported schema preset {schema!r}. "
            f"Choose from: {', '.join(sorted(SUPPORTED_SCHEMAS))}.",
            error=UsageError,
        )
    return normalized


def _record_kind(repo_path: str) -> str | None:
    """Classify a repository path as a supported JSON source, if any."""

    lower = repo_path.lower()
    if lower.endswith(".jsonl.gz"):
        return ".jsonl.gz"
    suffix = Path(lower).suffix
    return suffix if suffix in _JSON_EXTENSIONS else None


def _iter_jsonl_lines(handle: Iterable[bytes]) -> Iterator[tuple[int, Any]]:
    for lineno, raw_line in enumerate(handle, start=1):
        try:
            text = raw_line.decode("utf-8").strip()
        except UnicodeDecodeError:
            continue
        if not text:
            continue
        try:
            yield lineno, json.loads(text)
        except json.JSONDecodeError:
            continue


def _iter_records(local_path: Path, repo_path: str) -> Iterator[tuple[int, Any]]:
    """Yield ``(line_no, record)`` for JSONL (incl. ``.jsonl.gz``) and JSON files in O(1) memory."""

    from . import inspector

    kind = _record_kind(repo_path)
    if kind == ".jsonl":
        with inspector.open_bound_file(local_path, lambda: local_path.open("rb")) as handle:
            yield from _iter_jsonl_lines(handle)
    elif kind == ".jsonl.gz":
        try:
            with inspector.open_bound_file(local_path, lambda: local_path.open("rb")) as raw:
                with gzip.GzipFile(fileobj=raw, mode="rb") as handle:
                    yield from _iter_jsonl_lines(handle)
        except (gzip.BadGzipFile, EOFError, OSError, zlib.error):
            return
    elif kind == ".json":
        with inspector.open_bound_file(
            local_path, lambda: local_path.open("r", encoding="utf-8")
        ) as handle:
            try:
                payload = json.load(handle)
            except (UnicodeDecodeError, json.JSONDecodeError):
                return
        if isinstance(payload, list):
            yield from enumerate(payload, start=1)
        elif isinstance(payload, dict):
            yield 1, payload


def _valid_openai_content(content: Any) -> bool:
    if isinstance(content, str):
        return content != ""
    if isinstance(content, list):
        if not content:
            return False
        return all(isinstance(part, dict) and "type" in part for part in content)
    return False


def _validate_openai_record(
    record: Any, repo_path: str, line_no: int, collector: _FindingCollector
) -> None:
    if not isinstance(record, dict):
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: openai-chat record must be a JSON object",
        )
        return
    messages = record.get("messages")
    if not isinstance(messages, list) or not messages:
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: openai-chat record requires a non-empty 'messages' list",
        )
        return
    has_active_role = False
    for index, message in enumerate(messages, start=1):
        if not isinstance(message, dict):
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: message {index} must be a JSON object",
            )
            continue
        role = message.get("role")
        if not isinstance(role, str) or role not in _OPENAI_ROLES:
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: message {index} has invalid role {role!r}",
            )
            continue
        if role in _OPENAI_ACTIVE_ROLES:
            has_active_role = True
        tool_calls = message.get("tool_calls")
        has_tool_calls = role == "assistant" and isinstance(tool_calls, list) and bool(tool_calls)
        content = message.get("content")
        if has_tool_calls and (content is None or content == ""):
            continue
        if not _valid_openai_content(content):
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: message {index} ({role}) requires non-empty content",
            )
    if not has_active_role:
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: openai-chat record requires at least one user or assistant message",
        )


def _validate_sharegpt_record(
    record: Any, repo_path: str, line_no: int, collector: _FindingCollector
) -> None:
    if not isinstance(record, dict):
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: sharegpt record must be a JSON object",
        )
        return
    conversations = record.get("conversations")
    if not isinstance(conversations, list) or not conversations:
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: sharegpt record requires a non-empty 'conversations' list",
        )
        return
    for index, turn in enumerate(conversations, start=1):
        if not isinstance(turn, dict):
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: conversation turn {index} must be a JSON object",
            )
            continue
        speaker = turn.get("from")
        value = turn.get("value")
        if not isinstance(speaker, str) or speaker not in _SHAREGPT_ROLES or not isinstance(value, str):
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: conversation turn {index} needs a valid 'from' and string 'value'",
            )
            continue
        if value.strip() == "":
            collector.add_parts(
                repo_path,
                "warning",
                "schema_empty_turn",
                f"line {line_no}: conversation turn {index} has an empty 'value'",
            )


def _validate_alpaca_record(
    record: Any, repo_path: str, line_no: int, collector: _FindingCollector
) -> None:
    if not isinstance(record, dict):
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: alpaca record must be a JSON object",
        )
        return
    instruction = record.get("instruction")
    if not isinstance(instruction, str) or instruction.strip() == "":
        instruction = record.get("prompt")
    output = record.get("output")
    if not isinstance(output, str):
        output = record.get("response")
    instruction_ok = isinstance(instruction, str) and instruction.strip() != ""
    output_ok = isinstance(output, str)
    if not instruction_ok or not output_ok:
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: alpaca record requires a non-empty 'instruction' and string 'output'",
        )
        return
    if isinstance(output, str) and output.strip() == "":
        collector.add_parts(
            repo_path,
            "warning",
            "schema_empty_turn",
            f"line {line_no}: alpaca record has an empty 'output'",
        )


def _valid_message_list(value: Any) -> bool:
    if not isinstance(value, list) or not value:
        return False
    for message in value:
        if not isinstance(message, dict):
            return False
        role = message.get("role")
        if not isinstance(role, str) or role not in _OPENAI_ROLES:
            return False
        if not _valid_openai_content(message.get("content")):
            return False
    return True


def _valid_dpo_payload(value: Any) -> bool:
    if isinstance(value, str):
        return value != ""
    return _valid_message_list(value)


def _dpo_payloads_equal(left: Any, right: Any) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left.strip() == right.strip()
    if isinstance(left, list) and isinstance(right, list):
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)
    return False


def _validate_dpo_record(
    record: Any, repo_path: str, line_no: int, collector: _FindingCollector
) -> None:
    if not isinstance(record, dict):
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: dpo record must be a JSON object",
        )
        return
    if not {"prompt", "chosen", "rejected"} <= record.keys():
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: dpo record requires 'prompt', 'chosen', and 'rejected'",
        )
        return
    prompt = record.get("prompt")
    chosen = record.get("chosen")
    rejected = record.get("rejected")
    if not _valid_dpo_payload(prompt):
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: dpo 'prompt' must be a non-empty string or message list",
        )
    if not _valid_dpo_payload(chosen):
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: dpo 'chosen' must be a non-empty string or message list",
        )
    if not _valid_dpo_payload(rejected):
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: dpo 'rejected' must be a non-empty string or message list",
        )
    if _dpo_payloads_equal(chosen, rejected):
        collector.add_parts(
            repo_path,
            "warning",
            "dpo_identical_pair",
            f"line {line_no}: dpo 'chosen' and 'rejected' responses are identical",
        )


def _valid_tool_arguments(arguments: Any) -> bool:
    if isinstance(arguments, dict):
        return True
    if isinstance(arguments, str):
        try:
            json.loads(arguments)
        except json.JSONDecodeError:
            return False
        return True
    return False


def _validate_tools_field(
    record: dict[str, Any], repo_path: str, line_no: int, collector: _FindingCollector
) -> tuple[bool, set[str]]:
    declared_names: set[str] = set()
    if "tools" not in record:
        return False, declared_names
    tools = record.get("tools")
    if not isinstance(tools, list) or not tools:
        collector.add_parts(
            repo_path,
            "error",
            "schema_violation",
            f"line {line_no}: openai-tools 'tools' must be a non-empty list",
        )
        return True, declared_names
    for index, tool in enumerate(tools, start=1):
        if not isinstance(tool, dict):
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: tool {index} must be a JSON object",
            )
            continue
        if tool.get("type") != "function":
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: tool {index} must have type 'function'",
            )
            continue
        function = tool.get("function")
        if not isinstance(function, dict):
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: tool {index} requires a 'function' object",
            )
            continue
        name = function.get("name")
        if not isinstance(name, str) or name == "":
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: tool {index} requires a non-empty function name",
            )
            continue
        parameters = function.get("parameters")
        if parameters is not None and not isinstance(parameters, dict):
            collector.add_parts(
                repo_path,
                "error",
                "schema_violation",
                f"line {line_no}: tool {index} 'parameters' must be a JSON object",
            )
        declared_names.add(name)
    return True, declared_names


def _validate_tool_calls_and_messages(
    messages: list[Any],
    repo_path: str,
    line_no: int,
    collector: _FindingCollector,
    tools_declared: bool,
    declared_names: set[str],
) -> None:
    emitted_ids: set[str] = set()
    for index, message in enumerate(messages, start=1):
        if not isinstance(message, dict):
            continue
        role = message.get("role")
        if role == "assistant":
            tool_calls = message.get("tool_calls")
            if tool_calls is None:
                continue
            if not isinstance(tool_calls, list) or not tool_calls:
                collector.add_parts(
                    repo_path,
                    "error",
                    "schema_violation",
                    f"line {line_no}: message {index} 'tool_calls' must be a non-empty list",
                )
                continue
            for call_index, call in enumerate(tool_calls, start=1):
                if not isinstance(call, dict):
                    collector.add_parts(
                        repo_path,
                        "error",
                        "schema_violation",
                        f"line {line_no}: message {index} tool_call {call_index} "
                        "must be a JSON object",
                    )
                    continue
                call_id = call.get("id")
                if not isinstance(call_id, str) or call_id == "":
                    collector.add_parts(
                        repo_path,
                        "error",
                        "schema_violation",
                        f"line {line_no}: message {index} tool_call {call_index} "
                        "requires a non-empty 'id'",
                    )
                else:
                    emitted_ids.add(call_id)
                if call.get("type") != "function":
                    collector.add_parts(
                        repo_path,
                        "error",
                        "schema_violation",
                        f"line {line_no}: message {index} tool_call {call_index} "
                        "must have type 'function'",
                    )
                function = call.get("function")
                if not isinstance(function, dict):
                    collector.add_parts(
                        repo_path,
                        "error",
                        "schema_violation",
                        f"line {line_no}: message {index} tool_call {call_index} "
                        "requires a 'function' object",
                    )
                    continue
                name = function.get("name")
                if not isinstance(name, str) or name == "":
                    collector.add_parts(
                        repo_path,
                        "error",
                        "schema_violation",
                        f"line {line_no}: message {index} tool_call {call_index} "
                        "requires a non-empty function name",
                    )
                elif tools_declared and name not in declared_names:
                    collector.add_parts(
                        repo_path,
                        "error",
                        "schema_violation",
                        f"line {line_no}: message {index} tool_call {call_index} "
                        f"references undeclared tool {name!r}",
                    )
                if not _valid_tool_arguments(function.get("arguments")):
                    collector.add_parts(
                        repo_path,
                        "error",
                        "schema_violation",
                        f"line {line_no}: message {index} tool_call {call_index} "
                        "'arguments' must be a JSON object or valid JSON string",
                    )
        elif role == "tool":
            call_id = message.get("tool_call_id")
            if not isinstance(call_id, str) or call_id == "":
                collector.add_parts(
                    repo_path,
                    "error",
                    "schema_violation",
                    f"line {line_no}: message {index} (tool) requires a non-empty 'tool_call_id'",
                )
            elif call_id not in emitted_ids:
                collector.add_parts(
                    repo_path,
                    "error",
                    "schema_violation",
                    f"line {line_no}: message {index} (tool) references unknown "
                    f"tool_call_id {call_id!r}",
                )


def _validate_openai_tools_record(
    record: Any, repo_path: str, line_no: int, collector: _FindingCollector
) -> None:
    _validate_openai_record(record, repo_path, line_no, collector)
    if not isinstance(record, dict):
        return
    tools_declared, declared_names = _validate_tools_field(record, repo_path, line_no, collector)
    messages = record.get("messages")
    if isinstance(messages, list):
        _validate_tool_calls_and_messages(
            messages, repo_path, line_no, collector, tools_declared, declared_names
        )


def _detect_schema_from_record(record: Any) -> str | None:
    """Best-effort schema detection used by the ``auto`` preset."""

    if not isinstance(record, dict):
        return None
    if "chosen" in record and "rejected" in record:
        return "dpo"
    if "messages" in record:
        messages = record.get("messages")
        if "tools" in record:
            return "openai-tools"
        if isinstance(messages, list):
            for message in messages:
                if not isinstance(message, dict):
                    continue
                if message.get("role") == "tool":
                    return "openai-tools"
                if message.get("role") == "assistant" and "tool_calls" in message:
                    return "openai-tools"
        return "openai-chat"
    if "conversations" in record:
        return "sharegpt"
    if any(key in record for key in ("instruction", "output", "prompt", "response")):
        return "alpaca"
    return None


def _validate_auto_record(
    record: Any, repo_path: str, line_no: int, collector: _FindingCollector
) -> None:
    detected = _detect_schema_from_record(record)
    if detected == "openai-tools":
        _validate_openai_tools_record(record, repo_path, line_no, collector)
    elif detected == "openai-chat":
        _validate_openai_record(record, repo_path, line_no, collector)
    elif detected == "dpo":
        _validate_dpo_record(record, repo_path, line_no, collector)
    elif detected == "sharegpt":
        _validate_sharegpt_record(record, repo_path, line_no, collector)
    elif detected == "alpaca":
        _validate_alpaca_record(record, repo_path, line_no, collector)


def validate_dataset_schema(
    files: list[tuple[Path, str]], *, schema: str
) -> list[models.HealthFinding]:
    """Validate SFT/chat record schemas for the requested preset across JSONL/JSON files."""

    preset = schema.strip().lower()
    if preset not in SUPPORTED_SCHEMAS:
        validate_schema_name(preset)

    findings: list[models.HealthFinding] = []
    for local_path, repo_path in files:
        if _record_kind(repo_path) is None:
            continue
        collector = _FindingCollector(repo_path, MAX_SCHEMA_FINDINGS_PER_FILE)
        for line_no, record in _iter_records(local_path, repo_path):
            if preset == "auto":
                _validate_auto_record(record, repo_path, line_no, collector)
            elif preset == "openai-tools":
                _validate_openai_tools_record(record, repo_path, line_no, collector)
            elif preset == "dpo":
                _validate_dpo_record(record, repo_path, line_no, collector)
            elif preset == "openai-chat":
                _validate_openai_record(record, repo_path, line_no, collector)
            elif preset == "sharegpt":
                _validate_sharegpt_record(record, repo_path, line_no, collector)
            elif preset == "alpaca":
                _validate_alpaca_record(record, repo_path, line_no, collector)
        findings.extend(
            collector.finalize(
                code="schema_findings_truncated",
                label=f"schema finding(s) omitted for {repo_path}",
            )
        )
    return findings


def _extract_media_refs(record: Any) -> Iterator[str]:
    if not isinstance(record, dict):
        return
    for key in _TOP_MEDIA_KEYS:
        value = record.get(key)
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str):
                    yield item
    messages = record.get("messages")
    if not isinstance(messages, list):
        return
    for message in messages:
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict):
                continue
            part_type = part.get("type")
            if part_type == "image_url":
                image_url = part.get("image_url")
                if isinstance(image_url, dict):
                    url = image_url.get("url")
                    if isinstance(url, str):
                        yield url
                elif isinstance(image_url, str):
                    yield image_url
            elif isinstance(part_type, str) and part_type in _VISION_PART_TYPES:
                for key in ("image", "url", "path"):
                    value = part.get(key)
                    if isinstance(value, str):
                        yield value


def _is_remote_ref(ref: str) -> bool:
    return ref.strip().lower().startswith(_REMOTE_PREFIXES)


def _looks_absolute(ref: str) -> bool:
    if ref.startswith(("/", "\\")):
        return True
    return _DRIVE_PREFIX_RE.match(ref) is not None


def _resolve_relative(base_parts: list[str], ref: str) -> str | None:
    stack = list(base_parts)
    for segment in ref.replace("\\", "/").split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not stack:
                return None
            stack.pop()
        else:
            stack.append(segment)
    return "/".join(stack) if stack else None


def _compute_asset_findings(
    target_repo_path: str, target_local_path: Path
) -> list[models.HealthFinding]:
    head = snapshot.read_bound_prefix(target_local_path, 512)
    if len(head) == 0:
        return [
            models.HealthFinding(
                path=target_repo_path,
                severity="error",
                code="empty_media_file",
                message=f"referenced media file is empty (0 bytes): {target_repo_path}",
            )
        ]
    if lfs.is_lfs_pointer(head.decode("utf-8", errors="replace")):
        return [
            models.HealthFinding(
                path=target_repo_path,
                severity="error",
                code="media_lfs_pointer",
                message=f"referenced media file is a Git LFS pointer: {target_repo_path}",
            )
        ]
    ext = Path(target_repo_path).suffix.lower()
    checker = _MAGIC_CHECKS.get(ext)
    if checker is not None and not checker(head):
        return [
            models.HealthFinding(
                path=target_repo_path,
                severity="error",
                code="corrupt_media_header",
                message=f"media file header does not match {ext} signature: {target_repo_path}",
            )
        ]
    return []


def _check_media_reference(
    ref: str,
    repo_path: str,
    line_no: int,
    parent_parts: list[str],
    repo_index: dict[str, Path],
    collector: _FindingCollector,
    asset_cache: dict[str, list[models.HealthFinding]],
    emitted_asset_codes: set[tuple[str, str]],
) -> None:
    stripped = ref.strip()
    if not stripped or _is_remote_ref(stripped):
        return
    if _looks_absolute(stripped):
        collector.add_parts(
            repo_path,
            "error",
            "invalid_media_path",
            f"line {line_no}: media reference must stay inside the dataset root: {ref}",
        )
        return
    root_candidate = _resolve_relative([], stripped)
    parent_candidate = _resolve_relative(parent_parts, stripped)
    if root_candidate is None and parent_candidate is None:
        collector.add_parts(
            repo_path,
            "error",
            "invalid_media_path",
            f"line {line_no}: media reference escapes the dataset root: {ref}",
        )
        return
    target_repo_path: str | None = None
    if root_candidate is not None and root_candidate in repo_index:
        target_repo_path = root_candidate
    elif parent_candidate is not None and parent_candidate in repo_index:
        target_repo_path = parent_candidate
    if target_repo_path is None:
        collector.add_parts(
            repo_path,
            "error",
            "missing_media_reference",
            f"line {line_no}: referenced media file not found in dataset: {ref}",
        )
        return
    if target_repo_path not in asset_cache:
        asset_cache[target_repo_path] = _compute_asset_findings(
            target_repo_path, repo_index[target_repo_path]
        )
    for finding in asset_cache[target_repo_path]:
        marker = (finding.code, target_repo_path)
        if marker in emitted_asset_codes:
            continue
        if collector.add(finding):
            emitted_asset_codes.add(marker)


def validate_multimodal_references(
    files: list[tuple[Path, str]],
) -> list[models.HealthFinding]:
    """Validate local multimodal asset references and asset headers across JSONL/JSON files."""

    repo_index: dict[str, Path] = {
        paths.normalize_repo_path(repo_path): local_path for local_path, repo_path in files
    }
    findings: list[models.HealthFinding] = []
    asset_cache: dict[str, list[models.HealthFinding]] = {}
    emitted_asset_codes: set[tuple[str, str]] = set()

    for local_path, repo_path in files:
        if _record_kind(repo_path) is None:
            continue
        normalized_repo_path = paths.normalize_repo_path(repo_path)
        parent_parts = normalized_repo_path.split("/")[:-1]
        collector = _FindingCollector(repo_path, MAX_MEDIA_FINDINGS_PER_FILE)
        for line_no, record in _iter_records(local_path, repo_path):
            for ref in _extract_media_refs(record):
                _check_media_reference(
                    ref,
                    repo_path,
                    line_no,
                    parent_parts,
                    repo_index,
                    collector,
                    asset_cache,
                    emitted_asset_codes,
                )
        findings.extend(
            collector.finalize(
                code="media_findings_truncated",
                label=f"media finding(s) omitted for {repo_path}",
            )
        )
    return findings
