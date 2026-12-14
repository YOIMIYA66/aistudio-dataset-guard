"""Cryptographic dataset lockfiles, verifiable upload receipts, and resume state."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import __version__, client, paths
from .exceptions import ManifestAuthError, UsageError, die

LOCKFILE_SCHEMA = 1
STATE_SCHEMA = 1
DEFAULT_STATE_FILENAME = ".aistudio-guard-state.json"
SQLITE_STATE_SUFFIXES = frozenset({".sqlite3", ".db"})


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of ``data``."""

    return hashlib.sha256(data).hexdigest()


def sha256_file(file_path: Path, *, chunk_size: int = 1024 * 1024) -> str:
    """Stream-hash ``file_path`` with SHA-256 in O(1) memory."""

    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def dual_hash_file(
    file_path: Path, *, chunk_size: int = 1024 * 1024
) -> tuple[int, str, str]:
    """Compute ``(size, sha256_hex, git_blob_sha1_hex)`` in a single O(1)-memory pass."""

    size = file_path.stat().st_size
    sha256_h = hashlib.sha256()
    git_h = hashlib.sha1()
    git_h.update(f"blob {size}\0".encode("ascii"))
    read_total = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            read_total += len(chunk)
            sha256_h.update(chunk)
            git_h.update(chunk)
    if read_total != size:
        # Rare concurrent resize fallback: recompute exact Git blob header from actual bytes
        return (
            read_total,
            sha256_h.hexdigest(),
            client.git_blob_sha_file(file_path, chunk_size=chunk_size),
        )
    return size, sha256_h.hexdigest(), git_h.hexdigest()


def build_receipt(
    files: list[tuple[Path, str]],
    *,
    repo_id: str | None = None,
    branch: str = "master",
    tool_version: str | None = None,
    statuses: dict[str, str] | None = None,
    workers: int = 1,
    precomputed: dict[str, tuple[int, str, str]] | None = None,
    exclude_path: Path | None = None,
    digest_cache: LocalDigestCache | None = None,
) -> dict[str, Any]:
    """Build a deterministic cryptographic receipt/lockfile using O(1)-memory streaming hashing."""

    resolved_exclude = exclude_path.resolve() if exclude_path is not None else None
    ordered = sorted(
        (
            item
            for item in files
            if resolved_exclude is None or item[0].resolve() != resolved_exclude
        ),
        key=lambda item: item[1],
    )

    def _hash_entry(item: tuple[Path, str]) -> dict[str, Any]:
        local_path, repo_path = item
        if precomputed is not None and repo_path in precomputed:
            size, digest_sha256, git_sha = precomputed[repo_path]
        elif digest_cache is not None:
            size, digest_sha256, git_sha = digest_cache.get_or_compute(local_path)
        else:
            size, digest_sha256, git_sha = dual_hash_file(local_path)
        entry: dict[str, Any] = {
            "path": repo_path,
            "size": size,
            "sha256": digest_sha256,
            "gitBlobSha": git_sha,
        }
        if statuses and repo_path in statuses:
            entry["status"] = statuses[repo_path]
        return entry

    if workers > 1 and len(ordered) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(ordered))) as pool:
            entries = list(pool.map(_hash_entry, ordered))
    else:
        entries = [_hash_entry(item) for item in ordered]
    total_bytes = sum(int(entry["size"]) for entry in entries)

    payload: dict[str, Any] = {
        "schemaVersion": LOCKFILE_SCHEMA,
        "tool": "aistudio-dataset-guard",
        "toolVersion": tool_version or __version__,
        "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "repoId": paths.normalize_repo_id(repo_id) if repo_id else None,
        "branch": branch,
        "fileCount": len(entries),
        "totalBytes": total_bytes,
        "files": entries,
    }
    return payload


def write_receipt(
    output_path: Path, receipt: dict[str, Any], *, force: bool = True
) -> tuple[Path, str]:
    """Atomically write receipt JSON to ``output_path`` and return ``(resolved_path, sha256_digest)``."""

    if output_path.is_symlink():
        die(f"Refusing to write lockfile through symbolic link: {output_path}", error=ManifestAuthError)
    resolved = output_path.resolve()
    if not resolved.parent.is_dir():
        die(f"Receipt parent directory not found: {resolved.parent}", error=UsageError)
    if resolved.exists() and not force:
        die(
            f"Refusing to overwrite existing lockfile: {resolved}. Pass --force to replace it.",
            error=UsageError,
        )
    raw = (json.dumps(receipt, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    paths.atomic_write_bytes(resolved, raw)
    return resolved, sha256_bytes(raw)


def _validate_lock_entries(
    payload: dict[str, Any], *, source: str = "lockfile"
) -> dict[str, dict[str, Any]]:
    """Validate lockfile payload structure and return entries keyed by normalized repo path."""

    if not isinstance(payload, dict):
        die(f"Malformed {source}: payload must be a JSON object.", error=ManifestAuthError)
    if "schemaVersion" in payload:
        schema_version = payload.get("schemaVersion")
        if isinstance(schema_version, bool) or schema_version != LOCKFILE_SCHEMA:
            die(
                f"Unsupported or malformed {source}: schemaVersion must be {LOCKFILE_SCHEMA}.",
                error=ManifestAuthError,
            )
    files_list = payload.get("files")
    if not isinstance(files_list, list):
        die(f"Malformed {source}: files must be a list.", error=ManifestAuthError)
    if "fileCount" in payload:
        file_count = payload["fileCount"]
        if (
            isinstance(file_count, bool)
            or not isinstance(file_count, int)
            or file_count != len(files_list)
        ):
            die(
                f"Malformed {source}: fileCount={file_count!r} does not match "
                f"{len(files_list)} file entr{'y' if len(files_list) == 1 else 'ies'}.",
                error=ManifestAuthError,
            )
    expected: dict[str, dict[str, Any]] = {}
    for index, entry in enumerate(files_list):
        if not isinstance(entry, dict):
            die(
                f"Malformed {source}: files[{index}] must be an object.",
                error=ManifestAuthError,
            )
        raw_path = entry.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            die(
                f"Malformed {source}: files[{index}] is missing a valid path.",
                error=ManifestAuthError,
            )
        try:
            normalized = paths.normalize_repo_path(raw_path)
        except UsageError as exc:
            die(
                f"Malformed {source}: invalid path {raw_path!r}: {exc}",
                error=ManifestAuthError,
            )
        if not normalized:
            die(
                f"Malformed {source}: files[{index}] is missing a valid path.",
                error=ManifestAuthError,
            )
        if normalized in expected:
            die(
                f"Malformed {source}: duplicate path {normalized!r}.",
                error=ManifestAuthError,
            )
        if "size" in entry:
            size = entry["size"]
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                die(
                    f"Malformed {source}: files[{index}].size must be a non-negative integer.",
                    error=ManifestAuthError,
                )
        expected[normalized] = entry
    return expected


def load_receipt(lock_path: Path) -> dict[str, Any]:
    """Load and validate a lockfile/receipt JSON document."""

    if lock_path.is_symlink():
        die(f"Refusing to read lockfile from symbolic link: {lock_path}", error=ManifestAuthError)
    resolved = lock_path.resolve()
    if not resolved.is_file():
        die(f"Lockfile not found: {resolved}", error=UsageError)
    try:
        payload = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        die(f"Unable to parse lockfile {resolved}: {exc}", error=ManifestAuthError)
    if (
        not isinstance(payload, dict)
        or isinstance(payload.get("schemaVersion"), bool)
        or payload.get("schemaVersion") != LOCKFILE_SCHEMA
        or not isinstance(payload.get("files"), list)
    ):
        die(f"Unsupported or malformed lockfile: {resolved}", error=ManifestAuthError)
    _validate_lock_entries(payload, source=str(resolved))
    return payload


def verify_against_lock(
    files: list[tuple[Path, str]],
    lock_payload: dict[str, Any],
    *,
    lock_file_path: Path | None = None,
    workers: int = 1,
    digest_cache: LocalDigestCache | None = None,
) -> list[dict[str, str]]:
    """Compare local ``files`` against ``lock_payload`` and return a list of drift dicts."""

    expected = _validate_lock_entries(lock_payload)
    resolved_lock = lock_file_path.resolve() if lock_file_path is not None else None
    actual_map = {
        repo_path: local_path
        for local_path, repo_path in files
        if resolved_lock is None or local_path.resolve() != resolved_lock
    }

    def _verify_expected(repo_path: str) -> list[dict[str, str]]:
        entry = expected[repo_path]
        if repo_path not in actual_map:
            return [{"path": repo_path, "kind": "missing", "detail": "file missing locally"}]
        local_path = actual_map[repo_path]
        actual_size = local_path.stat().st_size
        expected_size = entry.get("size")
        if expected_size is not None and actual_size != expected_size:
            return [
                {
                    "path": repo_path,
                    "kind": "modified",
                    "detail": f"size expected={expected_size} actual={actual_size}",
                }
            ]
        actual_sha = (
            digest_cache.get_or_compute(local_path)[1]
            if digest_cache is not None
            else sha256_file(local_path)
        )
        if actual_sha != entry.get("sha256"):
            return [
                {
                    "path": repo_path,
                    "kind": "modified",
                    "detail": f"sha256 expected={entry.get('sha256')} actual={actual_sha}",
                }
            ]
        return []

    ordered_expected = sorted(expected)
    if workers > 1 and len(ordered_expected) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(ordered_expected))) as pool:
            expected_results = list(pool.map(_verify_expected, ordered_expected))
        drifts = [drift for result in expected_results for drift in result]
    else:
        drifts = [drift for repo_path in ordered_expected for drift in _verify_expected(repo_path)]

    for repo_path in sorted(actual_map):
        if repo_path not in expected:
            drifts.append({"path": repo_path, "kind": "extra", "detail": "untracked local file"})

    return drifts


def verify_remote_against_lock(
    repo_id: str,
    token: str,
    lock_payload: dict[str, Any],
    *,
    branch: str = "master",
) -> list[dict[str, str]]:
    """Compare remote repository Git blob SHAs against ``lock_payload`` without downloading files."""

    from . import config

    expected = _validate_lock_entries(lock_payload)
    normalized_repo = paths.normalize_repo_id(repo_id)
    remote_entries = (
        client.list_repo_file_entries(normalized_repo, token)
        if branch == config.DEFAULT_BRANCH
        else client.list_repo_file_entries(normalized_repo, token, branch=branch)
    )
    remote_map = {entry["path"]: entry["sha"] for entry in remote_entries}
    drifts: list[dict[str, str]] = []

    for repo_path in sorted(expected):
        entry = expected[repo_path]
        if repo_path not in remote_map:
            drifts.append(
                {"path": repo_path, "kind": "missing_remote", "detail": "file missing on remote"}
            )
            continue
        actual_blob_sha = remote_map[repo_path]
        if actual_blob_sha != entry.get("gitBlobSha"):
            drifts.append(
                {
                    "path": repo_path,
                    "kind": "modified_remote",
                    "detail": f"gitBlobSha expected={entry.get('gitBlobSha')} actual={actual_blob_sha}",
                }
            )

    for repo_path in sorted(remote_map):
        if repo_path not in expected and repo_path != ".gitattributes":
            drifts.append(
                {
                    "path": repo_path,
                    "kind": "extra_remote",
                    "detail": f"untracked remote file (sha={remote_map[repo_path]})",
                }
            )
    return drifts


def _is_sqlite_state_path(state_path: Path) -> bool:
    return state_path.suffix.lower() in SQLITE_STATE_SUFFIXES


def validate_digest_cache_path(cache_path: Path | None) -> Path | None:
    if cache_path is None:
        return None
    if not _is_sqlite_state_path(cache_path):
        die(
            f"Digest cache file must end with .sqlite3 or .db: {cache_path}",
            error=UsageError,
        )
    return cache_path


def _connect_state_db(resolved: Path, *, check_same_thread: bool = True) -> sqlite3.Connection:
    conn = sqlite3.connect(str(resolved), check_same_thread=check_same_thread)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS entries (
            repo_path TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            sha256 TEXT,
            size INTEGER,
            error TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS digest_cache (
            path TEXT PRIMARY KEY,
            dev TEXT NOT NULL,
            ino TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime_ns TEXT NOT NULL,
            ctime_ns TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            git_blob_sha TEXT NOT NULL
        )
        """
    )
    return conn


def _reject_sqlite_state_in_dataset_root(
    resolved: Path, dataset_root: Path | None
) -> None:
    if dataset_root is None or not _is_sqlite_state_path(resolved):
        return
    root = dataset_root.resolve()
    if resolved == root or root in resolved.parents:
        die(
            f"SQLite upload state must be outside the uploaded dataset: {resolved}",
            error=UsageError,
        )


_DigestCacheEntry = tuple[int, int, int, int, int, str, str]


class LocalDigestCache:
    def __init__(
        self,
        db_path: Path | None,
        *,
        read_only: bool = False,
        dataset_root: Path | None = None,
        dataset_roots: Sequence[Path] | None = None,
    ) -> None:
        self.hits = 0
        self.misses = 0
        self.read_only = read_only
        self._lock = threading.Lock()
        self._memory: dict[str, _DigestCacheEntry] = {}
        self._pending: dict[str, _DigestCacheEntry] = {}
        self._conn: sqlite3.Connection | None = None
        self._resolved: Path | None = None
        self._has_table = False
        if db_path is None or not _is_sqlite_state_path(db_path):
            return
        if db_path.is_symlink():
            die(
                f"Refusing to access digest cache through symbolic link: {db_path}",
                error=ManifestAuthError,
            )
        resolved = db_path.resolve()
        _reject_sqlite_state_in_dataset_root(resolved, dataset_root)
        for root in dataset_roots or ():
            _reject_sqlite_state_in_dataset_root(resolved, root)
        self._resolved = resolved
        if read_only:
            if not resolved.exists():
                return
            wal_sidecar = resolved.with_name(resolved.name + "-wal")
            pending_wal = wal_sidecar.exists() and wal_sidecar.stat().st_size > 0
            uri = resolved.as_uri() + ("?mode=ro" if pending_wal else "?mode=ro&immutable=1")
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
                self._has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'digest_cache'"
                ).fetchone() is not None
            except sqlite3.Error as exc:
                if conn is not None:
                    conn.close()
                die(f"Unable to read SQLite digest cache {resolved}: {exc}", error=ManifestAuthError)
            self._conn = conn
            return
        if not resolved.parent.is_dir():
            die(f"State file parent directory not found: {resolved.parent}", error=UsageError)
        try:
            self._conn = _connect_state_db(resolved, check_same_thread=False)
            self._has_table = True
        except sqlite3.Error as exc:
            self.close()
            die(f"Unable to write SQLite digest cache {resolved}: {exc}", error=ManifestAuthError)

    def _lookup(self, key: str) -> _DigestCacheEntry | None:
        with self._lock:
            cached = self._memory.get(key)
            if cached is not None:
                return cached
            if self._conn is None or not self._has_table:
                return None
            try:
                row = self._conn.execute(
                    "SELECT dev, ino, size, mtime_ns, ctime_ns, sha256, git_blob_sha "
                    "FROM digest_cache WHERE path = ?",
                    (key,),
                ).fetchone()
            except sqlite3.Error as exc:
                die(
                    f"Unable to read SQLite digest cache {self._resolved}: {exc}",
                    error=ManifestAuthError,
                )
            if row is None:
                return None
            entry: _DigestCacheEntry = (
                int(row[0]),
                int(row[1]),
                int(row[2]),
                int(row[3]),
                int(row[4]),
                str(row[5]),
                str(row[6]),
            )
            self._memory[key] = entry
            return entry

    def _record(
        self, key: str, identity: tuple[int, int, int, int, int], sha256: str, git_blob_sha: str
    ) -> None:
        entry: _DigestCacheEntry = (*identity, sha256, git_blob_sha)
        with self._lock:
            if self.read_only or self._conn is None:
                return
            self._memory[key] = entry
            self._pending[key] = entry

    def get_or_compute(self, local_path: Path) -> tuple[int, str, str]:
        if local_path.is_symlink():
            with self._lock:
                self.misses += 1
            return dual_hash_file(local_path)
        st = local_path.lstat()
        identity = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        cached = self._lookup(str(local_path.resolve()))
        if cached is not None and cached[:5] == identity:
            with self._lock:
                self.hits += 1
            return st.st_size, cached[5], cached[6]
        with self._lock:
            self.misses += 1
        computed = dual_hash_file(local_path)
        self._record(str(local_path.resolve()), identity, computed[1], computed[2])
        return computed

    def put(
        self,
        local_path: Path,
        size: int,
        sha256: str,
        git_blob_sha: str,
        *,
        expected_identity: tuple[int, int, int, int, int] | None = None,
    ) -> None:
        if self.read_only or self._conn is None or local_path.is_symlink():
            return
        st = local_path.lstat()
        identity = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if st.st_size != size or (expected_identity is not None and identity != expected_identity):
            return
        self._record(str(local_path.resolve()), identity, sha256, git_blob_sha)

    def flush(self) -> None:
        with self._lock:
            if self.read_only or self._conn is None or not self._pending:
                return
            rows = [
                (
                    path,
                    str(entry[0]),
                    str(entry[1]),
                    entry[2],
                    str(entry[3]),
                    str(entry[4]),
                    entry[5],
                    entry[6],
                )
                for path, entry in self._pending.items()
            ]
            try:
                with self._conn:
                    self._conn.executemany(
                        "INSERT OR REPLACE INTO digest_cache"
                        "(path, dev, ino, size, mtime_ns, ctime_ns, sha256, git_blob_sha) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        rows,
                    )
            except sqlite3.Error as exc:
                die(
                    f"Unable to write SQLite digest cache {self._resolved}: {exc}",
                    error=ManifestAuthError,
                )
            self._pending.clear()

    def close(self) -> None:
        try:
            self.flush()
        finally:
            with self._lock:
                conn = self._conn
                self._conn = None
            if conn is not None:
                conn.close()


@contextmanager
def open_digest_cache(
    db_path: Path | None,
    *,
    read_only: bool = False,
    dataset_root: Path | None = None,
    dataset_roots: Sequence[Path] | None = None,
) -> Iterator[LocalDigestCache]:
    cache = LocalDigestCache(
        db_path,
        read_only=read_only,
        dataset_root=dataset_root,
        dataset_roots=dataset_roots,
    )
    try:
        yield cache
    finally:
        cache.close()


def _load_sqlite_state(
    resolved: Path, *, normalized_repo: str, branch: str, base: dict[str, Any]
) -> dict[str, Any]:
    if not resolved.exists() or resolved.stat().st_size == 0:
        return base
    # A plain mode=ro open still creates -wal/-shm sidecars for WAL databases; the DB
    # file is self-contained (and safe to treat as immutable) only without a pending WAL.
    wal_sidecar = resolved.with_name(resolved.name + "-wal")
    pending_wal = wal_sidecar.exists() and wal_sidecar.stat().st_size > 0
    uri = resolved.as_uri() + ("?mode=ro" if pending_wal else "?mode=ro&immutable=1")
    try:
        conn = sqlite3.connect(uri, uri=True)
        try:
            meta_rows = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            if not meta_rows:
                return base
            if meta_rows.get("schemaVersion") != str(STATE_SCHEMA):
                die(f"Unsupported or malformed upload state file: {resolved}", error=ManifestAuthError)
            if meta_rows.get("repoId") != normalized_repo or meta_rows.get("branch") != branch:
                die(
                    f"Upload state file {resolved} targets {meta_rows.get('repoId')}@{meta_rows.get('branch')}, "
                    f"not {normalized_repo}@{branch}.",
                    error=ManifestAuthError,
                )
            completed: dict[str, dict[str, Any]] = {}
            failed: dict[str, str] = {}
            for repo_path, status, digest, size, err in conn.execute(
                "SELECT repo_path, status, sha256, size, error FROM entries"
            ).fetchall():
                if status == "completed":
                    completed[str(repo_path)] = {"sha256": str(digest or ""), "size": int(size or 0)}
                elif status == "failed":
                    failed[str(repo_path)] = str(err or "")
            return {
                "schemaVersion": STATE_SCHEMA,
                "repoId": normalized_repo,
                "branch": branch,
                "updatedAt": meta_rows.get("updatedAt") or base["updatedAt"],
                "completed": completed,
                "failed": failed,
            }
        finally:
            conn.close()
    except sqlite3.Error as exc:
        die(f"Unable to read SQLite upload state {resolved}: {exc}", error=ManifestAuthError)


class _UploadStateWriter:
    def __init__(
        self,
        state_path: Path | None,
        state: dict[str, Any] | None,
        *,
        dry_run: bool,
        dataset_root: Path | None,
    ) -> None:
        self.state_path = state_path
        self.state = state
        self.dry_run = dry_run
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._resolved: Path | None = None
        if state_path is None or state is None:
            return
        if state_path.is_symlink():
            die(
                f"Refusing to write upload state through symbolic link: {state_path}",
                error=ManifestAuthError,
            )
        resolved = state_path.resolve()
        _reject_sqlite_state_in_dataset_root(resolved, dataset_root)
        self._resolved = resolved
        if dry_run or not _is_sqlite_state_path(resolved):
            return
        if not resolved.parent.is_dir():
            die(f"State file parent directory not found: {resolved.parent}", error=UsageError)
        try:
            conn = _connect_state_db(resolved, check_same_thread=False)
            self._conn = conn
            meta_rows = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            if meta_rows:
                if meta_rows.get("schemaVersion") != str(STATE_SCHEMA):
                    self.close()
                    die(
                        f"Unsupported or malformed upload state file: {resolved}",
                        error=ManifestAuthError,
                    )
                if (
                    meta_rows.get("repoId") != str(state.get("repoId") or "")
                    or meta_rows.get("branch") != str(state.get("branch") or "")
                ):
                    self.close()
                    die(
                        f"Upload state file {resolved} targets "
                        f"{meta_rows.get('repoId')}@{meta_rows.get('branch')}, "
                        f"not {state.get('repoId')}@{state.get('branch')}.",
                        error=ManifestAuthError,
                    )
            with conn:
                conn.executemany(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                    [
                        ("schemaVersion", str(STATE_SCHEMA)),
                        ("repoId", str(state.get("repoId") or "")),
                        ("branch", str(state.get("branch") or "")),
                        ("updatedAt", str(state.get("updatedAt") or "")),
                    ],
                )
        except sqlite3.Error as exc:
            self.close()
            die(f"Unable to write SQLite upload state {resolved}: {exc}", error=ManifestAuthError)

    def record(
        self,
        repo_path: str,
        *,
        sha256: str | None = None,
        size: int | None = None,
        error: str | None = None,
    ) -> Path | None:
        state = self.state
        if state is None or self._resolved is None:
            return None
        with self._lock:
            if error is not None:
                state["completed"].pop(repo_path, None)
                state["failed"][repo_path] = error
            else:
                state["completed"][repo_path] = {
                    "sha256": sha256 or "",
                    "size": int(size or 0),
                }
                state["failed"].pop(repo_path, None)
            if self.dry_run:
                return self._resolved
            if self._conn is None:
                return record_upload_state_entry(
                    self._resolved,
                    state,
                    repo_path,
                    sha256=sha256,
                    size=size,
                    error=error,
                )
            try:
                with self._conn:
                    if error is not None:
                        self._conn.execute(
                            "INSERT OR REPLACE INTO entries"
                            "(repo_path, status, sha256, size, error) "
                            "VALUES (?, 'failed', NULL, NULL, ?)",
                            (repo_path, error),
                        )
                    else:
                        self._conn.execute(
                            "INSERT OR REPLACE INTO entries"
                            "(repo_path, status, sha256, size, error) "
                            "VALUES (?, 'completed', ?, ?, NULL)",
                            (repo_path, sha256 or "", int(size or 0)),
                        )
            except sqlite3.Error as exc:
                die(
                    f"Unable to update SQLite upload state {self._resolved}: {exc}",
                    error=ManifestAuthError,
                )
            return self._resolved

    def flush(self) -> None:
        if self.state is None or self._resolved is None or self.dry_run:
            return
        with self._lock:
            now_iso = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
            self.state["updatedAt"] = now_iso
            if self._conn is not None:
                try:
                    with self._conn:
                        self._conn.execute(
                            "INSERT OR REPLACE INTO meta(key, value) VALUES ('updatedAt', ?)",
                            (now_iso,),
                        )
                except sqlite3.Error as exc:
                    die(
                        f"Unable to update SQLite upload state {self._resolved}: {exc}",
                        error=ManifestAuthError,
                    )

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            conn.close()


@contextmanager
def open_upload_state_writer(
    state_path: Path | None,
    state: dict[str, Any] | None,
    *,
    dry_run: bool = False,
    dataset_root: Path | None = None,
) -> Iterator[_UploadStateWriter]:
    """Keep one thread-safe state writer open for an entire upload batch."""

    writer = _UploadStateWriter(
        state_path, state, dry_run=dry_run, dataset_root=dataset_root
    )
    try:
        yield writer
    finally:
        try:
            writer.flush()
        finally:
            writer.close()


def load_upload_state(
    state_path: Path,
    *,
    repo_id: str,
    branch: str,
    dataset_root: Path | None = None,
) -> dict[str, Any]:
    """Load an existing upload resume state file (JSON or SQLite WAL), or initialize an empty one."""

    if state_path.is_symlink():
        die(f"Refusing to read upload state from symbolic link: {state_path}", error=ManifestAuthError)
    normalized_repo = paths.normalize_repo_id(repo_id)
    base: dict[str, Any] = {
        "schemaVersion": STATE_SCHEMA,
        "repoId": normalized_repo,
        "branch": branch,
        "updatedAt": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "completed": {},
        "failed": {},
    }
    resolved = state_path.resolve()
    _reject_sqlite_state_in_dataset_root(resolved, dataset_root)
    if _is_sqlite_state_path(resolved):
        return _load_sqlite_state(resolved, normalized_repo=normalized_repo, branch=branch, base=base)
    if not resolved.exists():
        return base
    try:
        loaded = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        die(f"Unable to parse upload state file {resolved}: {exc}", error=ManifestAuthError)
    if (
        not isinstance(loaded, dict)
        or loaded.get("schemaVersion") != STATE_SCHEMA
        or not isinstance(loaded.get("completed"), dict)
        or not isinstance(loaded.get("failed"), dict)
    ):
        die(f"Unsupported or malformed upload state file: {resolved}", error=ManifestAuthError)
    if loaded.get("repoId") != normalized_repo or loaded.get("branch") != branch:
        die(
            f"Upload state file {resolved} targets {loaded.get('repoId')}@{loaded.get('branch')}, "
            f"not {normalized_repo}@{branch}.",
            error=ManifestAuthError,
        )
    return loaded


def save_upload_state(state_path: Path, state: dict[str, Any]) -> Path:
    """Atomically persist upload resume state (JSON or SQLite WAL) to ``state_path``."""

    if state_path.is_symlink():
        die(f"Refusing to write upload state through symbolic link: {state_path}", error=ManifestAuthError)
    resolved = state_path.resolve()
    if not resolved.parent.is_dir():
        die(f"State file parent directory not found: {resolved.parent}", error=UsageError)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    state["updatedAt"] = now_iso
    if _is_sqlite_state_path(resolved):
        try:
            conn = _connect_state_db(resolved)
            try:
                with conn:
                    conn.executemany(
                        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                        [
                            ("schemaVersion", str(STATE_SCHEMA)),
                            ("repoId", str(state.get("repoId") or "")),
                            ("branch", str(state.get("branch") or "")),
                            ("updatedAt", now_iso),
                        ],
                    )
                    conn.execute("DELETE FROM entries")
                    rows: list[tuple[str, str, str | None, int | None, str | None]] = []
                    for rp, info in (state.get("completed") or {}).items():
                        if isinstance(info, dict):
                            rows.append(
                                (str(rp), "completed", str(info.get("sha256") or ""), int(info.get("size") or 0), None)
                            )
                    for rp, err in (state.get("failed") or {}).items():
                        rows.append((str(rp), "failed", None, None, str(err)))
                    if rows:
                        conn.executemany(
                            "INSERT OR REPLACE INTO entries(repo_path, status, sha256, size, error) VALUES (?, ?, ?, ?, ?)",
                            rows,
                        )
            finally:
                conn.close()
        except sqlite3.Error as exc:
            die(f"Unable to write SQLite upload state {resolved}: {exc}", error=ManifestAuthError)
        return resolved
    raw = (json.dumps(state, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    paths.atomic_write_bytes(resolved, raw)
    return resolved


def record_upload_state_entry(
    state_path: Path,
    state: dict[str, Any],
    repo_path: str,
    *,
    sha256: str | None = None,
    size: int | None = None,
    error: str | None = None,
) -> Path:
    """Update one file entry in ``state`` and persist (O(1) single-row write for SQLite WAL)."""

    if error is not None:
        state["completed"].pop(repo_path, None)
        state["failed"][repo_path] = error
    else:
        state["completed"][repo_path] = {"sha256": sha256 or "", "size": int(size or 0)}
        state["failed"].pop(repo_path, None)

    if not _is_sqlite_state_path(state_path):
        return save_upload_state(state_path, state)

    if state_path.is_symlink():
        die(f"Refusing to write upload state through symbolic link: {state_path}", error=ManifestAuthError)
    resolved = state_path.resolve()
    if not resolved.parent.is_dir():
        die(f"State file parent directory not found: {resolved.parent}", error=UsageError)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    state["updatedAt"] = now_iso
    try:
        conn = _connect_state_db(resolved)
        try:
            with conn:
                conn.executemany(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                    [
                        ("schemaVersion", str(STATE_SCHEMA)),
                        ("repoId", str(state.get("repoId") or "")),
                        ("branch", str(state.get("branch") or "")),
                        ("updatedAt", now_iso),
                    ],
                )
                if error is not None:
                    conn.execute(
                        "INSERT OR REPLACE INTO entries(repo_path, status, sha256, size, error) VALUES (?, 'failed', NULL, NULL, ?)",
                        (repo_path, error),
                    )
                else:
                    conn.execute(
                        "INSERT OR REPLACE INTO entries(repo_path, status, sha256, size, error) VALUES (?, 'completed', ?, ?, NULL)",
                        (repo_path, sha256 or "", int(size or 0)),
                    )
        finally:
            conn.close()
    except sqlite3.Error as exc:
        die(f"Unable to update SQLite upload state {resolved}: {exc}", error=ManifestAuthError)
    return resolved


def is_completed_in_state(state: dict[str, Any], repo_path: str, local_sha256: str) -> bool:
    """Return True if ``repo_path`` was already uploaded with the exact ``local_sha256``."""

    completed = state.get("completed")
    if not isinstance(completed, dict):
        return False
    entry = completed.get(repo_path)
    return isinstance(entry, dict) and entry.get("sha256") == local_sha256
