"""Git LFS pointer detection and controlled .gitattributes rule removal."""

from __future__ import annotations

import base64
import hashlib
import shlex
from pathlib import Path

from . import client, config, manifest, reporters
from .exceptions import (
    ManifestAuthError,
    PreflightError,
    RemoteError,
    UsageError,
    die,
)


def is_lfs_pointer(text: str) -> bool:
    cleaned = text.lstrip("\ufeff")
    return cleaned.startswith("version https://git-lfs.github.com/spec/v1") and "\noid sha256:" in cleaned


def assert_not_local_lfs_pointer(repo_path: str, data: bytes) -> None:
    """Reject local Git LFS pointer payloads before any remote write is issued."""

    if is_lfs_pointer(data[:1024].decode("utf-8", errors="ignore")):
        die(
            f"Refusing to upload local Git LFS pointer file instead of real data: {repo_path}",
            error=PreflightError,
        )


def line_matches_lfs_extensions(line_body: str, extensions: set[str]) -> bool:
    """Return True if a .gitattributes line assigns ``filter=lfs`` to any extension in ``extensions``."""

    stripped = line_body.strip()
    if not stripped or stripped.startswith("#"):
        return False
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        tokens = stripped.split()
    if len(tokens) < 2:
        return False
    pattern = tokens[0].strip('"\'').lower()
    attrs = tokens[1:]
    if "filter=lfs" not in attrs:
        return False
    return any(pattern.endswith(f"*{ext.lower()}") for ext in extensions)


def _get_gitattributes(repo_id: str, token: str, branch: str) -> object:
    if branch == config.DEFAULT_BRANCH:
        return client.get_contents(repo_id, ".gitattributes", token)
    return client.get_contents(repo_id, ".gitattributes", token, branch=branch)


def remove_lfs_rules(
    repo_id: str,
    token: str,
    extensions: set[str],
    *,
    manifest_path: Path | None = None,
    manifest_sha256: str | None = None,
    confirm: bool = False,
    expected_gitattributes_sha: str | None = None,
    dry_run: bool = False,
    branch: str = config.DEFAULT_BRANCH,
) -> list[str]:
    approved_change = None
    if confirm:
        if manifest_path is None or not manifest_sha256:
            die(
                "Confirmed LFS-rule changes require the approved manifest and its SHA-256 digest.",
                error=ManifestAuthError,
            )
        approved_change = manifest.load_lfs_rule_manifest(manifest_path, repo_id, manifest_sha256)
    if not extensions:
        if approved_change is not None:
            die(
                "The current upload has no LFS extensions and no longer matches the approved manifest.",
                error=ManifestAuthError,
            )
        return []
    info = _get_gitattributes(repo_id, token, branch)
    if not isinstance(info, dict):
        if approved_change is not None:
            die(
                "Remote .gitattributes no longer exists; preview the configuration change again.",
                error=ManifestAuthError,
            )
        return []

    _raw_bytes, text, bom = client.decode_inline_utf8_strict(info, "Remote .gitattributes")
    kept_chunks: list[str] = []
    removed: list[str] = []
    for line in text.splitlines(keepends=True):
        line_body = line.rstrip("\r\n")
        if line_matches_lfs_extensions(line_body, extensions):
            removed.append(line_body)
        else:
            kept_chunks.append(line)
    if not removed:
        if approved_change is not None:
            die(
                "The current LFS-rule selection no longer matches the approved manifest.",
                error=ManifestAuthError,
            )
        return []

    replacement_bytes = bom + "".join(kept_chunks).encode("utf-8")
    current_sha = info.get("sha")
    if not isinstance(current_sha, str) or not current_sha.strip():
        die("Remote .gitattributes has no stable SHA.", error=RemoteError)
    reporters.line(f"GITATTRIBUTES_CHANGE\t.gitattributes\tsha={current_sha}")
    for line in removed:
        reporters.line(f"  REMOVE_LFS_RULE\t{line}")

    if not confirm:
        if manifest_path is None:
            die(
                "LFS-rule preview requires --lfs-rule-manifest with a new unique path.",
                error=UsageError,
            )
        resolved_manifest, manifest_digest = manifest.write_lfs_rule_manifest(
            manifest_path,
            repo_id,
            current_sha,
            extensions,
            removed,
            replacement_bytes,
        )
        reporters.line(f"LFS_RULE_MANIFEST\t{resolved_manifest}")
        reporters.line(f"LFS_RULE_MANIFEST_SHA256\t{manifest_digest}")
        die(
            "Matching LFS rules require an explicit repository-config write. "
            "Authorize the displayed rules, SHA and manifest digest, then re-run with "
            "--confirm-lfs-rule-change and the approved manifest values.",
            error=PreflightError,
        )
    if expected_gitattributes_sha != current_sha:
        die(
            f"Remote .gitattributes changed since approval: expected {expected_gitattributes_sha!r}, "
            f"found {current_sha!r}. Preview and authorize the current rules again.",
            error=ManifestAuthError,
        )

    expected_replacement_digest = hashlib.sha256(replacement_bytes).hexdigest()
    if (
        approved_change is None
        or approved_change["gitattributesSha"] != current_sha
        or approved_change["extensions"] != sorted(extensions)
        or approved_change["removedRules"] != removed
        or approved_change["replacementContentSha256"] != expected_replacement_digest
    ):
        die(
            "The current LFS-rule change differs from the approved manifest. Preview and authorize it again.",
            error=ManifestAuthError,
        )

    if dry_run:
        return removed

    try:
        _write_gitattributes(
            repo_id,
            token,
            current_sha,
            replacement_bytes,
            "chore: store dataset text files as plain files",
            branch=branch,
        )
    except BaseException as exc:
        if isinstance(exc, RemoteError) and any(
            code in str(exc) for code in ("HTTP 409", "HTTP 422")
        ):
            reporters.note(
                "Skipped .gitattributes rollback after remote conflict (HTTP 409/422) "
                "to avoid overwriting concurrent changes."
            )
        else:
            _restore_gitattributes(repo_id, token, _raw_bytes, branch=branch)
        raise
    return removed


def _write_gitattributes(
    repo_id: str,
    token: str,
    sha: str,
    content: bytes,
    message: str,
    *,
    branch: str = config.DEFAULT_BRANCH,
) -> None:
    """Write one .gitattributes revision bound to an expected remote SHA."""

    payload = {
        "branch": branch,
        "message": message,
        "sha": sha,
        "content": base64.b64encode(content).decode("ascii"),
    }
    client.request_json("PUT", client.api_url(repo_id, ".gitattributes"), token, json=payload)


def _restore_gitattributes(
    repo_id: str,
    token: str,
    original_bytes: bytes,
    *,
    branch: str = config.DEFAULT_BRANCH,
) -> None:
    """Best-effort rollback after a failed or partial .gitattributes write."""

    try:
        info = _get_gitattributes(repo_id, token, branch)
        if not isinstance(info, dict):
            return
        sha = info.get("sha")
        if not isinstance(sha, str) or not sha.strip():
            return
        if client.decode_inline_bytes(info) == original_bytes:
            return
        _write_gitattributes(
            repo_id,
            token,
            sha,
            original_bytes,
            "chore: restore .gitattributes after a failed LFS-rule change",
            branch=branch,
        )
        reporters.line("RESTORED_GITATTRIBUTES\t.gitattributes")
    except Exception:  # noqa: BLE001 - rollback must never mask the primary failure
        reporters.note(
            "Rollback failed: restore .gitattributes manually from the previewed manifest."
        )


def assert_no_blocking_lfs_rules(
    repo_id: str,
    token: str,
    extensions: set[str],
    *,
    branch: str = config.DEFAULT_BRANCH,
) -> None:
    """Fail preflight before remote writes if .gitattributes keeps LFS rules for ``extensions``."""

    if not extensions:
        return
    info = _get_gitattributes(repo_id, token, branch)
    text = client.decode_inline_content(info if isinstance(info, dict) else None)
    blocking = [
        line.strip() for line in text.splitlines() if line_matches_lfs_extensions(line, extensions)
    ]
    if blocking:
        die(
            "Remote .gitattributes keeps LFS rules matching sync targets ("
            + "; ".join(blocking)
            + "). Remove them with `aistudio-guard upload --remove-lfs-rules` before syncing.",
            error=PreflightError,
        )


def verify_lfs_rules(
    repo_id: str,
    token: str,
    extensions: set[str],
    *,
    branch: str = config.DEFAULT_BRANCH,
) -> bool:
    if not extensions:
        reporters.line("OK\tNo uploaded training-data extensions require LFS rule checks")
        return True
    info = _get_gitattributes(repo_id, token, branch)
    text = client.decode_inline_content(info if isinstance(info, dict) else None)
    bad = [
        line for line in text.splitlines() if line_matches_lfs_extensions(line, extensions)
    ]
    if bad:
        reporters.line("BAD_LFS_RULES")
        for line in bad:
            reporters.line(f"  {line}")
        return False
    reporters.line("OK\t.gitattributes has no LFS rules for checked extensions")
    return True
