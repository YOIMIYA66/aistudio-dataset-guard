"""Remote target preflight and post-upload verification."""

from __future__ import annotations

from pathlib import Path

from . import client, lfs, paths, reporters
from .exceptions import PreflightError, RemoteError, UsageError, die


def preflight_upload_targets(
    repo_id: str,
    token: str,
    files: list[tuple[Path, str]],
    overwrite_existing: bool,
    expected_remote_sha: str | None = None,
) -> dict[str, str | None]:
    paths.normalize_repo_id(repo_id)
    authorized: dict[str, str | None] = {}
    for _local_path, raw_repo_path in files:
        repo_path = paths.normalize_repo_path(raw_repo_path)
        if not repo_path:
            die("Upload target path cannot be empty.", error=UsageError)
        if repo_path.rsplit("/", 1)[-1] == ".gitattributes":
            die(
                f"Repository configuration is not an ordinary upload target: {repo_path}. "
                "Exclude it from the upload set and use a separately approved configuration change; "
                "LFS-rule removal has its own manifest authorization flow.",
                error=PreflightError,
            )
        current = client.get_contents(repo_id, repo_path, token)
        if isinstance(current, list):
            die(
                f"Remote upload target is a directory, not a file: {repo_path}",
                error=PreflightError,
            )
        if current is None:
            if expected_remote_sha is not None:
                die(
                    f"Expected remote SHA {expected_remote_sha} but target does not exist: {repo_path}",
                    error=PreflightError,
                )
            authorized[repo_path] = None
            continue

        current_sha = current.get("sha")
        if not isinstance(current_sha, str) or not current_sha.strip():
            die(f"Remote upload target has no stable SHA: {repo_path}", error=RemoteError)
        if not overwrite_existing:
            die(
                f"Remote upload target already exists: {repo_path} (sha={current_sha}). "
                "Re-run with --overwrite-existing only when replacing that remote file is explicitly intended.",
                error=PreflightError,
            )
        if expected_remote_sha is not None and current_sha != expected_remote_sha:
            die(
                f"Remote upload target changed: {repo_path} (expected {expected_remote_sha}, found {current_sha}).",
                error=PreflightError,
            )
        authorized[repo_path] = current_sha
        reporters.line(f"OVERWRITE_TARGET\t{repo_path}\tsha={current_sha}")
    return authorized


def verify_file(
    repo_id: str,
    local_path: Path,
    repo_path: str,
    token: str,
    expected_size: int | None = None,
    *,
    expected_sha: str | None = None,
) -> bool:
    info = client.get_contents(repo_id, repo_path, token)
    if not isinstance(info, dict):
        reporters.line(f"BAD\t{repo_path}\tmissing")
        return False
    remote_size = info.get("size")
    local_size = local_path.stat().st_size if expected_size is None else expected_size
    pointer = lfs.is_lfs_pointer(client.decode_inline_content(info))
    is_lfs = info.get("is_lfs")
    remote_sha = info.get("sha")
    sha_ok = expected_sha is None or (isinstance(remote_sha, str) and remote_sha == expected_sha)
    ok = remote_size == local_size and is_lfs is False and not pointer and sha_ok
    status = "OK" if ok else "BAD"
    sha_detail = f"\tsha_match={sha_ok}" if expected_sha is not None else ""
    reporters.line(
        f"{status}\t{repo_path}\tlocal={local_size}\tremote={remote_size}\tis_lfs={is_lfs}\tpointer={pointer}{sha_detail}"
    )
    return ok
