"""Local source validation, identity binding and read-time drift protection."""

from __future__ import annotations

import os
import stat
import threading
from pathlib import Path
from typing import TYPE_CHECKING

from . import paths
from .exceptions import PreflightError, SnapshotDriftError, UsageError, die

DEFAULT_LFS_EXTENSIONS = {".jsonl", ".json", ".csv", ".tsv", ".txt"}

_LOCK = threading.RLock()


def _is_link_or_reparse_stat(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _is_link_or_reparse(path: Path, info: os.stat_result | None = None) -> bool:
    if info is not None:
        return _is_link_or_reparse_stat(info)
    try:
        current = path.lstat()
    except OSError as exc:
        die(f"Unable to inspect local upload source {path}: {exc}", error=PreflightError)
    return _is_link_or_reparse_stat(current)


def _resolved_local_path(path: Path) -> Path:
    lexical = path.expanduser()
    if not lexical.is_absolute():
        lexical = Path.cwd() / lexical
    if _is_link_or_reparse(lexical):
        die(
            f"Local upload source cannot be a symbolic link, junction, or reparse point: {lexical}",
            error=PreflightError,
        )
    try:
        return lexical.resolve(strict=True)
    except OSError as exc:
        die(
            f"Local upload source not found or cannot be resolved safely: {lexical}: {exc}",
            error=UsageError,
        )


def _assert_within_local_root(root: Path, candidate: Path) -> None:
    try:
        common = os.path.commonpath([os.path.normcase(str(root)), os.path.normcase(str(candidate))])
    except ValueError:
        die(
            f"Local upload source escapes the selected directory: {candidate}", error=PreflightError
        )
    if os.path.normcase(common) != os.path.normcase(str(root)):
        die(
            f"Local upload source escapes the selected directory: {candidate}", error=PreflightError
        )


if TYPE_CHECKING:
    _ConcretePathType = Path
else:
    _ConcretePathType = type(Path())


_BOUND_LOCAL_IDENTITIES: dict[str, tuple[int, int, int, int, int]] = {}


_BOUND_LOCAL_ROOTS: dict[str, Path | None] = {}


def _bound_path_key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(path)))


def _local_file_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    # Windows stat and fstat can expose different ctime semantics on newer
    # Python versions. Compare their explicit creation time when available.
    birthtime_ns = getattr(info, "st_birthtime_ns", None) if os.name == "nt" else None
    identity_time_ns = (
        birthtime_ns
        if birthtime_ns is not None
        else getattr(info, "st_ctime_ns", int(info.st_ctime * 1_000_000_000))
    )
    return (
        int(info.st_dev),
        int(info.st_ino),
        int(info.st_size),
        int(getattr(info, "st_mtime_ns", int(info.st_mtime * 1_000_000_000))),
        int(identity_time_ns),
    )


def _read_bound_local_upload_bytes(path: Path, *, max_bytes: int | None = None) -> bytes:
    key = _bound_path_key(path)
    with _LOCK:
        expected_identity = _BOUND_LOCAL_IDENTITIES.get(key)
        root = _BOUND_LOCAL_ROOTS.get(key)
    if expected_identity is None:
        die(
            f"Local upload source was not bound before remote preflight: {path}",
            error=SnapshotDriftError,
        )

    try:
        before = path.lstat()
        if _is_link_or_reparse_stat(before):
            die(
                f"Local upload source changed into a link or reparse point after validation: {path}",
                error=SnapshotDriftError,
            )
        if not stat.S_ISREG(before.st_mode) or _local_file_identity(before) != expected_identity:
            die(f"Local upload source changed after validation: {path}", error=SnapshotDriftError)

        with path.open("rb") as source:
            opened = os.fstat(source.fileno())
            current = path.lstat()
            if (
                not stat.S_ISREG(opened.st_mode)
                or not stat.S_ISREG(current.st_mode)
                or _local_file_identity(opened) != expected_identity
                or _local_file_identity(current) != expected_identity
                or not os.path.samestat(opened, current)
                or _is_link_or_reparse_stat(current)
            ):
                die(
                    f"Local upload source identity changed while opening it: {path}",
                    error=SnapshotDriftError,
                )

            if root is not None:
                _assert_within_local_root(root, path.resolve(strict=True))

            data = source.read() if max_bytes is None else source.read(max_bytes)

            opened_after = os.fstat(source.fileno())
            current_after = path.lstat()
            if (
                _local_file_identity(opened_after) != expected_identity
                or opened_after.st_ctime_ns != opened.st_ctime_ns
                or _local_file_identity(current_after) != expected_identity
                or not os.path.samestat(opened_after, current_after)
                or _is_link_or_reparse_stat(current_after)
            ):
                die(
                    f"Local upload source changed while it was being read: {path}",
                    error=SnapshotDriftError,
                )
            if root is not None:
                _assert_within_local_root(root, path.resolve(strict=True))
            return data
    except SystemExit:
        raise
    except OSError as exc:
        die(f"Unable to read the bound local upload source {path}: {exc}", error=SnapshotDriftError)


def read_bound_prefix(path: Path, max_bytes: int = 512) -> bytes:
    """Read up to ``max_bytes`` from a bound local file with identity verification."""

    return _read_bound_local_upload_bytes(path, max_bytes=max_bytes)


def bound_file_size(path: Path) -> int | None:
    key = _bound_path_key(path)
    with _LOCK:
        identity = _BOUND_LOCAL_IDENTITIES.get(key)
    return identity[2] if identity is not None else None


class _BoundUploadPath(_ConcretePathType):
    def read_bytes(self) -> bytes:
        return _read_bound_local_upload_bytes(self)


def _bind_local_upload_file(
    resolved: Path, root: Path | None, info: os.stat_result
) -> Path:
    bound = _BoundUploadPath(resolved)
    key = _bound_path_key(bound)
    with _LOCK:
        _BOUND_LOCAL_IDENTITIES[key] = _local_file_identity(info)
        _BOUND_LOCAL_ROOTS[key] = Path(root) if root is not None else None
    return bound


def _bind_scanned_upload_file(path: Path, root: Path, info: os.stat_result) -> Path:
    if _is_link_or_reparse_stat(info) or not stat.S_ISREG(info.st_mode):
        die(
            f"Local upload source is no longer a regular file: {path}", error=SnapshotDriftError
        )
    try:
        resolved = path.resolve(strict=True)
        bound_info = resolved.lstat()
    except OSError as exc:
        die(f"Unable to bind local upload source identity {path}: {exc}", error=PreflightError)
    if _is_link_or_reparse_stat(bound_info) or not stat.S_ISREG(bound_info.st_mode):
        die(
            f"Local upload source is no longer a regular file: {path}", error=SnapshotDriftError
        )
    _assert_within_local_root(root, resolved)
    return _bind_local_upload_file(resolved, root, bound_info)


def validate_local_upload_file(path: Path, root: Path | None = None) -> Path:
    resolved = _resolved_local_path(path)
    if root is not None:
        _assert_within_local_root(root, resolved)
    try:
        info = resolved.lstat()
    except FileNotFoundError:
        die(f"File not found: {resolved}", error=UsageError)
    except OSError as exc:
        die(f"Unable to bind local upload source identity {resolved}: {exc}", error=PreflightError)
    if _is_link_or_reparse_stat(info):
        die(
            f"Local upload source is no longer a regular file: {resolved}", error=SnapshotDriftError
        )
    if not stat.S_ISREG(info.st_mode):
        die(f"File not found: {resolved}", error=UsageError)
    return _bind_local_upload_file(resolved, root, info)


def validate_local_upload_root(path: Path) -> Path:
    resolved = _resolved_local_path(path)
    if not resolved.is_dir():
        die(f"Directory not found: {resolved}", error=UsageError)
    return resolved


def iter_files(local_dir: Path) -> list[tuple[Path, str]]:
    root = validate_local_upload_root(local_dir)
    result: list[tuple[Path, str]] = []

    def _scan(directory: Path) -> None:
        with os.scandir(directory) as entries:
            ordered = sorted(entries, key=lambda entry: entry.name)
        for entry in ordered:
            path = Path(entry.path)
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                die(f"Unable to inspect local upload source {path}: {exc}", error=PreflightError)
            try:
                is_link = _is_link_or_reparse(path, info)
            except TypeError:
                is_link = _is_link_or_reparse(path)
            if is_link:
                die(
                    f"Local upload directory contains a symbolic link, junction, or reparse point: {path}",
                    error=PreflightError,
                )
            if stat.S_ISDIR(info.st_mode):
                _scan(path)
            elif stat.S_ISREG(info.st_mode):
                safe_path = _bind_scanned_upload_file(path, root, info)
                rel = paths.normalize_repo_path(path.relative_to(root).as_posix())
                result.append((safe_path, rel))

    _scan(root)
    result.sort(key=lambda item: item[1])
    return result


def upload_extensions(files: list[tuple[Path, str]], explicit_extensions: str | None) -> set[str]:
    if explicit_extensions is not None:
        return {ext.strip().lower() for ext in explicit_extensions.split(",") if ext.strip()}
    return {
        suffix
        for _local_path, repo_path in files
        if (suffix := Path(paths.normalize_repo_path(repo_path)).suffix.lower())
        in DEFAULT_LFS_EXTENSIONS
    }
