"""Project configuration discovery (.aistudio-guard.toml) and .guardignore filtering."""

from __future__ import annotations

import fnmatch
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONFIG_FILENAMES = (".aistudio-guard.toml", "aistudio-guard.toml")
GUARDIGNORE_FILENAME = ".guardignore"


@dataclass(frozen=True)
class ProjectConfig:
    """Optional project-level defaults loaded from TOML config."""

    source: Path | None = None
    repo_id: str | None = None
    branch: str | None = None
    workers: int | None = None
    extensions: str | None = None
    verify: bool | None = None
    skip_unchanged: bool | None = None
    fail_on_warning: bool | None = None
    min_audit_score: int | None = None
    upload_workers: int | None = None
    ignore: tuple[str, ...] = field(default_factory=tuple)


def _parse_toml(text: str) -> dict[str, Any]:
    """Parse TOML using stdlib tomllib (3.11+) or a minimal zero-dep fallback (3.9/3.10)."""

    if sys.version_info >= (3, 11):
        import tomllib

        return tomllib.loads(text)
    return _parse_toml_minimal(text)


def _parse_toml_scalar(raw: str) -> Any:
    value = raw.strip()
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        return value[1:-1]
    if value.startswith("'") and value.endswith("'") and len(value) >= 2:
        return value[1:-1]
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_scalar(part) for part in inner.split(",") if part.strip()]
    try:
        return int(value)
    except ValueError:
        return value


def _parse_toml_minimal(text: str) -> dict[str, Any]:
    """Minimal TOML subset parser for Python 3.9/3.10 without extra dependencies."""

    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section_path = [part.strip() for part in line[1:-1].split(".") if part.strip()]
            cursor = root
            for part in section_path:
                nxt = cursor.setdefault(part, {})
                if isinstance(nxt, dict):
                    cursor = nxt
            current = cursor
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        current[key.strip()] = _parse_toml_scalar(val)
    return root


def _extract_guard_section(data: dict[str, Any], is_pyproject: bool) -> dict[str, Any]:
    if is_pyproject:
        tool = data.get("tool")
        if isinstance(tool, dict):
            for key in ("aistudio-guard", "aistudio_dataset_guard"):
                section = tool.get(key)
                if isinstance(section, dict):
                    return section
        return {}
    guard_table = data.get("guard")
    if isinstance(guard_table, dict):
        merged = dict(data)
        merged.update(guard_table)
        return merged
    return data


def load_project_config(start_dir: Path | None = None) -> ProjectConfig:
    """Walk upward from ``start_dir`` (or CWD) looking for .aistudio-guard.toml or pyproject.toml."""

    cursor = (start_dir or Path.cwd()).resolve()
    if cursor.is_file():
        cursor = cursor.parent

    for directory in (cursor, *cursor.parents):
        for filename in CONFIG_FILENAMES:
            candidate = directory / filename
            if candidate.is_file():
                data = _parse_toml(candidate.read_text(encoding="utf-8"))
                return _build_project_config(candidate, _extract_guard_section(data, False))
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file():
            data = _parse_toml(pyproject.read_text(encoding="utf-8"))
            section = _extract_guard_section(data, True)
            if section:
                return _build_project_config(pyproject, section)
    return ProjectConfig()


def _build_project_config(source: Path, section: dict[str, Any]) -> ProjectConfig:
    raw_ignore = section.get("ignore")
    ignore_tuple = (
        tuple(str(item).strip() for item in raw_ignore if str(item).strip())
        if isinstance(raw_ignore, list)
        else ()
    )
    workers = section.get("workers")
    min_score = section.get("min_audit_score")
    u_workers = section.get("upload_workers")
    return ProjectConfig(
        source=source,
        repo_id=str(section["repo_id"]).strip() if section.get("repo_id") else None,
        branch=str(section["branch"]).strip() if section.get("branch") else None,
        workers=(
            int(workers)
            if isinstance(workers, int) and not isinstance(workers, bool) and workers > 0
            else None
        ),
        extensions=str(section["extensions"]).strip() if section.get("extensions") else None,
        verify=bool(section["verify"]) if isinstance(section.get("verify"), bool) else None,
        skip_unchanged=(
            bool(section["skip_unchanged"])
            if isinstance(section.get("skip_unchanged"), bool)
            else None
        ),
        fail_on_warning=(
            bool(section["fail_on_warning"])
            if isinstance(section.get("fail_on_warning"), bool)
            else None
        ),
        min_audit_score=(
            int(min_score)
            if isinstance(min_score, int)
            and not isinstance(min_score, bool)
            and 0 <= min_score <= 100
            else None
        ),
        upload_workers=(
            int(u_workers)
            if isinstance(u_workers, int) and not isinstance(u_workers, bool) and u_workers > 0
            else None
        ),
        ignore=ignore_tuple,
    )


def load_guardignore(root: Path) -> list[str]:
    """Load glob patterns from ``.guardignore`` inside ``root`` if present."""

    ignore_file = root / GUARDIGNORE_FILENAME
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    for raw_line in ignore_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def is_ignored(repo_path: str, patterns: list[str]) -> bool:
    """Return True if ``repo_path`` matches any gitignore-like glob pattern."""

    if not patterns:
        return False
    normalized = repo_path.replace("\\", "/").lstrip("/")
    parts = normalized.split("/")
    basename = parts[-1]
    for raw_pattern in patterns:
        pattern = raw_pattern.replace("\\", "/").strip()
        if not pattern:
            continue
        if pattern.endswith("/"):
            dir_pat = pattern.rstrip("/")
            if any(fnmatch.fnmatchcase(part, dir_pat) for part in parts[:-1]):
                return True
            if normalized.startswith(dir_pat + "/"):
                return True
            continue
        if "/" not in pattern:
            if fnmatch.fnmatchcase(basename, pattern) or fnmatch.fnmatchcase(normalized, pattern):
                return True
        else:
            clean = pattern.lstrip("/")
            if fnmatch.fnmatchcase(normalized, clean):
                return True
            if clean.endswith("/**") and normalized.startswith(clean[:-3] + "/"):
                return True
    return False


def filter_files(
    files: list[tuple[Path, str]],
    patterns: list[str],
) -> tuple[list[tuple[Path, str]], list[str]]:
    """Split ``files`` into (kept_files, ignored_repo_paths)."""

    if not patterns:
        return files, []
    kept: list[tuple[Path, str]] = []
    ignored: list[str] = []
    for local_path, repo_path in files:
        if repo_path == GUARDIGNORE_FILENAME or is_ignored(repo_path, patterns):
            ignored.append(repo_path)
        else:
            kept.append((local_path, repo_path))
    return kept, ignored


DEFAULT_GUARDIGNORE_CONTENT = """\
# Generated by aistudio-guard init
.DS_Store
Thumbs.db
*.tmp
*.swp
*.bak
__pycache__/
.ipynb_checkpoints/
.git/
.aistudio-guard.toml
"""


def scaffold_project_files(
    target_dir: Path,
    *,
    repo_id: str,
    branch: str = "master",
    workers: int = 4,
    force: bool = False,
) -> tuple[Path, Path]:
    """Create ``.aistudio-guard.toml`` and ``.guardignore`` in ``target_dir``."""

    from . import paths
    from .exceptions import PreflightError, UsageError, die

    normalized_repo = paths.normalize_repo_id(repo_id)
    root = target_dir.resolve()
    if not root.is_dir():
        die(f"Directory not found: {root}", error=UsageError)

    config_path = root / CONFIG_FILENAMES[0]
    ignore_path = root / GUARDIGNORE_FILENAME
    if not force:
        for existing in (config_path, ignore_path):
            if existing.exists():
                die(
                    f"Refusing to overwrite existing file: {existing}. Pass --force to replace it.",
                    error=PreflightError,
                )

    config_text = (
        "# Generated by aistudio-guard init\n"
        f'repo_id = "{normalized_repo}"\n'
        f'branch = "{branch}"\n'
        f"workers = {max(1, workers)}\n"
        "verify = true\n"
        "skip_unchanged = true\n"
        "# fail_on_warning = false\n"
        "# min_audit_score = 80\n"
        "# upload_workers = 1\n"
        'ignore = ["*.tmp", ".DS_Store", "__pycache__/"]\n'
    )
    paths.atomic_write_bytes(config_path, config_text.encode("utf-8"))
    paths.atomic_write_bytes(ignore_path, DEFAULT_GUARDIGNORE_CONTENT.encode("utf-8"))
    return config_path, ignore_path
