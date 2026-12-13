"""HTTP client for the AI Studio dataset Git contents API."""

from __future__ import annotations

import base64
import datetime as dt
import email.utils
import hashlib
import math
import random
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, cast
from urllib.parse import quote, urlsplit

try:
    import requests as requests
except ImportError:  # pragma: no cover - dependency guard
    print("Missing dependency: requests. Install with: pip install requests", file=sys.stderr)
    raise

from . import config, paths
from .exceptions import PreflightError, RemoteError, die

GIT_BASE_URL = config.default_base_url()
UTF8_BOM = b"\xef\xbb\xbf"

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_GET_ATTEMPTS = 3
MAX_WRITE_ATTEMPTS = 3
POOL_SIZE = 32
BACKOFF_SECONDS = 1.0
MAX_RETRY_AFTER_SECONDS = 30.0
DEFAULT_CONNECT_TIMEOUT = 15
DEFAULT_GET_TIMEOUT = 60
DEFAULT_WRITE_TIMEOUT = 180
DEFAULT_MAX_IN_FLIGHT_BYTES = 64 * 1024 * 1024

_ORIG_REQUESTS_GET = getattr(requests, "get", None)
_ORIG_REQUESTS_REQUEST = getattr(requests, "request", None)
_THREAD_LOCAL = threading.local()


class AdaptiveConcurrencyController:
    def __init__(
        self,
        max_workers: int,
        max_in_flight_bytes: int = DEFAULT_MAX_IN_FLIGHT_BYTES,
        increase_after: int = 4,
    ) -> None:
        self.max_workers = max(1, max_workers)
        self.max_in_flight_bytes = max_in_flight_bytes
        self.increase_after = increase_after
        self.current_limit = self.max_workers
        self.throttle_events = 0
        self.min_limit_observed = self.max_workers
        self.active_slots = 0
        self.in_flight_bytes = 0
        self.success_streak = 0
        self._condition = threading.Condition()

    def on_throttle(self) -> int:
        with self._condition:
            self.current_limit = max(1, self.current_limit // 2)
            self.throttle_events += 1
            self.min_limit_observed = min(self.min_limit_observed, self.current_limit)
            self.success_streak = 0
            self._condition.notify_all()
            return self.current_limit

    def stats(self) -> dict[str, int]:
        with self._condition:
            return {
                "maxWorkers": self.max_workers,
                "currentLimit": self.current_limit,
                "minLimitObserved": self.min_limit_observed,
                "throttleEvents": self.throttle_events,
                "maxInFlightBytes": self.max_in_flight_bytes,
            }

    def on_success(self) -> int:
        with self._condition:
            self.success_streak += 1
            if self.success_streak >= self.increase_after and self.current_limit < self.max_workers:
                self.current_limit += 1
                self.success_streak = 0
                self._condition.notify_all()
            return self.current_limit

    @contextmanager
    def acquire(self, byte_cost: int) -> Iterator[None]:
        with self._condition:
            self._condition.wait_for(
                lambda: self.active_slots < self.current_limit
                and (
                    self.active_slots == 0
                    or self.in_flight_bytes + byte_cost <= self.max_in_flight_bytes
                )
            )
            self.active_slots += 1
            self.in_flight_bytes += byte_cost
        try:
            yield
        finally:
            with self._condition:
                self.active_slots -= 1
                self.in_flight_bytes -= byte_cost
                self._condition.notify_all()


class _RateLimitGate:
    """Thread-safe shared cooldown gate so one worker's HTTP 429 pauses sibling workers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._resume_at = 0.0
        self._throttle_listeners: set[Callable[[], object]] = set()

    def defer(self, delay_seconds: float) -> None:
        if not math.isfinite(delay_seconds) or delay_seconds <= 0:
            return
        capped = min(delay_seconds, MAX_RETRY_AFTER_SECONDS)
        deadline = time.monotonic() + capped
        with self._lock:
            if deadline > self._resume_at:
                self._resume_at = deadline
            listeners = tuple(self._throttle_listeners)
        for listener in listeners:
            listener()

    def wait(self) -> float:
        with self._lock:
            remaining = self._resume_at - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)
            return remaining
        return 0.0

    def reset(self) -> None:
        with self._lock:
            self._resume_at = 0.0

    def register_throttle_listener(self, callback: Callable[[], object]) -> None:
        with self._lock:
            self._throttle_listeners.add(callback)

    def unregister_throttle_listener(self, callback: Callable[[], object]) -> None:
        with self._lock:
            self._throttle_listeners.discard(callback)


_RATE_LIMIT_GATE = _RateLimitGate()


def _backoff_seconds(attempt: int) -> float:
    """Return bounded jittered exponential backoff in seconds (0.5x..1.0x)."""

    base = BACKOFF_SECONDS * float(1 << min(max(0, attempt - 1), 16))
    jitter = 0.5 + (random.random() * 0.5)
    return min(base * jitter, MAX_RETRY_AFTER_SECONDS)


def _normalize_timeout(timeout: int | float | tuple[float, float]) -> tuple[float, float]:
    """Split scalar timeouts into ``(connect_timeout, read_timeout)`` for fast dead-host failure."""

    if isinstance(timeout, tuple):
        return timeout
    read_timeout = max(1.0, float(timeout))
    connect_timeout = min(float(DEFAULT_CONNECT_TIMEOUT), read_timeout)
    return (connect_timeout, read_timeout)


def _origin_key(url: str) -> tuple[str, str, int] | None:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, effective_port)


def is_same_origin(url: str, *, base_url: str | None = None) -> bool:
    """Return True iff ``url`` has the exact same scheme, host, and port as the API base URL."""

    target = _origin_key(url)
    expected = _origin_key(_resolve_base_url(base_url))
    return target is not None and expected is not None and target == expected


def _get_session() -> Any | None:
    """Return a thread-local requests.Session for TLS/keep-alive reuse."""

    session_cls = getattr(requests, "Session", None)
    if session_cls is None:
        return None
    session = getattr(_THREAD_LOCAL, "session", None)
    if session is None:
        session = session_cls()
        adapters_mod = getattr(requests, "adapters", None)
        adapter_cls = getattr(adapters_mod, "HTTPAdapter", None) if adapters_mod else None
        if adapter_cls is not None and hasattr(session, "mount"):
            adapter = adapter_cls(pool_connections=POOL_SIZE, pool_maxsize=POOL_SIZE)
            session.mount("https://", adapter)
            session.mount("http://", adapter)
        _THREAD_LOCAL.session = session
    return session


def _http_get(
    url: str,
    *,
    headers: dict[str, str],
    params: dict[str, str] | None,
    timeout: int | float | tuple[float, float],
) -> Any:
    """Issue a GET via pooled Session unless ``requests.get`` is monkeypatched."""

    norm_timeout = _normalize_timeout(timeout)
    if getattr(requests, "get", None) is _ORIG_REQUESTS_GET:
        session = _get_session()
        if session is not None:
            return session.get(url, headers=headers, params=params, timeout=norm_timeout)
    return requests.get(url, headers=headers, params=params, timeout=norm_timeout)


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    timeout: int | float | tuple[float, float],
    **kwargs: Any,
) -> Any:
    """Issue a request via pooled Session unless ``requests.request`` is monkeypatched."""

    norm_timeout = _normalize_timeout(timeout)
    if getattr(requests, "request", None) is _ORIG_REQUESTS_REQUEST:
        session = _get_session()
        if session is not None:
            return session.request(method, url, headers=headers, timeout=norm_timeout, **kwargs)
    return requests.request(method, url, headers=headers, timeout=norm_timeout, **kwargs)


def git_blob_sha(data: bytes) -> str:
    """Compute the exact Git blob SHA-1 digest used by Git contents APIs."""

    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def _parse_retry_after(resp: Any) -> float | None:
    """Parse numeric or RFC 7231 HTTP-date Retry-After header, capped to MAX_RETRY_AFTER_SECONDS."""

    headers = getattr(resp, "headers", None)
    if not headers or not hasattr(headers, "get"):
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        seconds = float(text)
    except ValueError:
        try:
            retry_dt = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
        if retry_dt.tzinfo is None:
            retry_dt = retry_dt.replace(tzinfo=dt.timezone.utc)
        seconds = (retry_dt - dt.datetime.now(dt.timezone.utc)).total_seconds()
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return min(seconds, MAX_RETRY_AFTER_SECONDS)


def git_blob_sha_file(file_path: Any, chunk_size: int = 1024 * 1024) -> str:
    """Stream-compute Git blob SHA-1 for large files without loading all bytes into RAM."""

    from pathlib import Path

    path = Path(file_path)
    size = path.stat().st_size
    digest = hashlib.sha1(f"blob {size}\0".encode("ascii"))
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_base_url(base_url: str | None = None) -> str:
    if base_url:
        return base_url.rstrip("/")
    return GIT_BASE_URL.rstrip("/")


def api_url(repo_id: str, path: str, *, base_url: str | None = None) -> str:
    repo = quote(paths.normalize_repo_id(repo_id), safe="/")
    repo_path = quote(paths.normalize_repo_path(path), safe="/")
    return f"{_resolve_base_url(base_url)}/api/v1/repos/{repo}/contents/{repo_path}"


def exact_api_url(repo_id: str, path: str, *, base_url: str | None = None) -> str:
    """Build a URL preserving literal backslashes after strict traversal checks."""
    repo = quote(paths.normalize_repo_id(repo_id), safe="/")
    repo_path = quote(paths.validate_exact_repo_path(path), safe="/")
    return f"{_resolve_base_url(base_url)}/api/v1/repos/{repo}/contents/{repo_path}"


def request_json(
    method: str,
    url: str,
    token: str,
    *,
    timeout: int = DEFAULT_WRITE_TIMEOUT,
    max_attempts: int = 1,
    **kwargs: Any,
) -> dict[str, Any]:
    headers = dict(kwargs.pop("headers", {}))
    headers["Authorization"] = f"token {token}"
    req_exc = getattr(requests, "RequestException", OSError)
    attempts = max(1, max_attempts)
    resp: Any = None
    for attempt in range(1, attempts + 1):
        if attempt == 1:
            _RATE_LIMIT_GATE.wait()
        try:
            resp = _http_request(method, url, headers=headers, timeout=timeout, **kwargs)
        except req_exc as exc:
            if attempt == attempts:
                die(f"{method} {url} failed: {exc}", error=RemoteError)
            time.sleep(_backoff_seconds(attempt))
            continue
        if resp.status_code in RETRY_STATUSES and attempt < attempts:
            retry_after = _parse_retry_after(resp)
            delay = retry_after if retry_after is not None else _backoff_seconds(attempt)
            _RATE_LIMIT_GATE.defer(delay)
            t0 = time.monotonic()
            time.sleep(delay)
            if delay > 0 and (time.monotonic() - t0) < delay * 0.5:
                _RATE_LIMIT_GATE.reset()
            continue
        break
    if resp.status_code >= 400:
        die(f"{method} {url} failed: HTTP {resp.status_code}: {resp.text[:500]}", error=RemoteError)
    try:
        parsed = resp.json()
    except ValueError as exc:
        die(f"{method} {url} returned invalid JSON: {exc}", error=RemoteError)
    if not isinstance(parsed, dict):
        die(
            f"{method} {url} returned unexpected JSON payload type: {type(parsed).__name__}",
            error=RemoteError,
        )
    return cast(dict[str, Any], parsed)


def _get_with_retry(
    url: str,
    token: str | None,
    params: dict[str, str] | None = None,
    *,
    timeout: int = DEFAULT_GET_TIMEOUT,
) -> Any:
    """GET with bounded retries; only idempotent reads are retried."""

    headers: dict[str, str] = {"Authorization": f"token {token}"} if token else {}
    req_exc = getattr(requests, "RequestException", OSError)
    last_error = "unknown failure"
    for attempt in range(1, MAX_GET_ATTEMPTS + 1):
        if attempt == 1:
            _RATE_LIMIT_GATE.wait()
        try:
            resp = _http_get(url, headers=headers, params=params, timeout=timeout)
        except req_exc as exc:
            last_error = f"request error: {exc}"
            if attempt == MAX_GET_ATTEMPTS:
                die(f"GET {url} failed after {attempt} attempt(s): {exc}", error=RemoteError)
        else:
            if resp.status_code not in RETRY_STATUSES or attempt == MAX_GET_ATTEMPTS:
                return resp
            last_error = f"HTTP {resp.status_code}"
            retry_after = _parse_retry_after(resp)
            delay = retry_after if retry_after is not None else _backoff_seconds(attempt)
            _RATE_LIMIT_GATE.defer(delay)
            t0 = time.monotonic()
            time.sleep(delay)
            if delay > 0 and (time.monotonic() - t0) < delay * 0.5:
                _RATE_LIMIT_GATE.reset()
            continue
        time.sleep(_backoff_seconds(attempt))
    die(f"GET {url} failed after {MAX_GET_ATTEMPTS} attempt(s): {last_error}", error=RemoteError)


def download_bytes(
    url: str,
    token: str,
    *,
    base_url: str | None = None,
    timeout: int = DEFAULT_GET_TIMEOUT,
) -> bytes:
    """Download raw bytes from an HTTP(S) URL, sending auth credentials ONLY to same-origin hosts."""

    if _origin_key(url) is None:
        die(f"Refusing to download from unsupported or malformed URL: {url}", error=RemoteError)
    auth_token: str | None = token if is_same_origin(url, base_url=base_url) else None
    resp = _get_with_retry(url, auth_token, timeout=timeout)
    if resp.status_code >= 400:
        die(f"Failed to download {url}: HTTP {resp.status_code}", error=RemoteError)
    return bytes(resp.content)


def get_contents(
    repo_id: str,
    path: str,
    token: str,
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
) -> dict[str, Any] | list[dict[str, Any]] | None:
    url = api_url(repo_id, path, base_url=base_url)
    resp = _get_with_retry(url, token, params={"ref": branch})
    if resp.status_code == 404:
        return None
    if resp.status_code >= 400:
        die(f"GET {path} failed: HTTP {resp.status_code}: {resp.text[:500]}", error=RemoteError)
    try:
        return cast("dict[str, Any] | list[dict[str, Any]] | None", resp.json())
    except ValueError as exc:
        die(f"GET {path} returned invalid JSON: {exc}", error=RemoteError)


def get_exact_contents(
    repo_id: str,
    path: str,
    token: str,
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
) -> dict[str, Any] | None:
    url = exact_api_url(repo_id, path, base_url=base_url)
    resp = _get_with_retry(url, token, params={"ref": branch})
    if resp.status_code == 404:
        return None
    if resp.status_code >= 400:
        die(
            f"GET exact path {path} failed: HTTP {resp.status_code}: {resp.text[:500]}",
            error=RemoteError,
        )
    try:
        return cast("dict[str, Any] | None", resp.json())
    except ValueError as exc:
        die(f"GET exact path {path} returned invalid JSON: {exc}", error=RemoteError)


def list_repo_files(
    repo_id: str,
    token: str,
    path: str = "",
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
) -> list[str]:
    return [
        entry["path"]
        for entry in list_repo_file_entries(repo_id, token, path, branch=branch, base_url=base_url)
    ]


def list_repo_file_entries(
    repo_id: str,
    token: str,
    path: str = "",
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
    _visited_dirs: set[str] | None = None,
) -> list[dict[str, str]]:
    visited = set() if _visited_dirs is None else _visited_dirs
    current_dir = paths.normalize_repo_path(path) if path else ""
    visited.add(current_dir)
    info = get_contents(repo_id, path, token, branch=branch, base_url=base_url)
    if not info:
        return []
    items = info if isinstance(info, list) else [info]
    result: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        item_path = paths.normalize_repo_path(item.get("path") or item.get("name") or "")
        if not item_path:
            continue
        if item.get("type") == "dir":
            if item_path in visited:
                continue
            result.extend(
                list_repo_file_entries(
                    repo_id,
                    token,
                    item_path,
                    branch=branch,
                    base_url=base_url,
                    _visited_dirs=visited,
                )
            )
            continue
        sha = item.get("sha")
        if not isinstance(sha, str) or not sha.strip():
            die(f"Remote path has no stable SHA: {item_path}", error=RemoteError)
        result.append({"path": item_path, "sha": sha})
    return result


def list_repo_tree_index(
    repo_id: str,
    token: str,
    path: str = "",
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
) -> dict[str, dict[str, Any]] | None:
    """Return a recursive path index, or None when the root is not a directory listing."""

    root_info = get_contents(repo_id, path, token, branch=branch, base_url=base_url)
    if not isinstance(root_info, list):
        return None
    result: dict[str, dict[str, Any]] = {}
    visited_dirs: set[str] = set()

    def _visit(dir_path: str, items: list[dict[str, Any]]) -> None:
        current_dir = paths.normalize_repo_path(dir_path) if dir_path else ""
        if current_dir in visited_dirs:
            return
        visited_dirs.add(current_dir)
        for item in items:
            if not isinstance(item, dict):
                continue
            item_path = paths.normalize_repo_path(item.get("path") or item.get("name") or "")
            if not item_path:
                continue
            result[item_path] = {
                "path": item_path,
                "sha": item.get("sha"),
                "size": item.get("size"),
                "is_lfs": item.get("is_lfs"),
                "type": item.get("type"),
            }
            if item.get("type") == "dir" and item_path not in visited_dirs:
                child = get_contents(
                    repo_id, item_path, token, branch=branch, base_url=base_url
                )
                if isinstance(child, list):
                    _visit(item_path, child)

    _visit(path, root_info)
    return result


def decode_inline_bytes(info: dict[str, Any] | None) -> bytes:
    if not info:
        return b""
    raw = (info.get("content") or "").strip()
    if not raw:
        return b""
    try:
        return base64.b64decode(raw)
    except Exception as exc:
        die(f"Unable to decode remote inline content: {exc}", error=RemoteError)


def decode_inline_content(info: dict[str, Any] | None) -> str:
    if not info:
        return ""
    try:
        return decode_inline_bytes(info).decode("utf-8", errors="replace")
    except Exception:
        return ""


def decode_inline_utf8_strict(info: dict[str, Any] | None, label: str) -> tuple[bytes, str, bytes]:
    raw_bytes = decode_inline_bytes(info)
    bom = UTF8_BOM if raw_bytes.startswith(UTF8_BOM) else b""
    body_bytes = raw_bytes[len(bom) :]
    try:
        return raw_bytes, body_bytes.decode("utf-8"), bom
    except UnicodeDecodeError as exc:
        die(
            f"{label} is not valid UTF-8 and cannot be rewritten safely: {exc}",
            error=PreflightError,
        )


def write_file(
    repo_id: str,
    path: str,
    data: bytes,
    token: str,
    message: str,
    authorized_remote_sha: str | None = None,
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
) -> None:
    payload: dict[str, Any] = {
        "branch": branch,
        "message": message,
        "content": base64.b64encode(data).decode("ascii"),
    }
    method = "POST"
    if authorized_remote_sha is not None:
        payload["sha"] = authorized_remote_sha
        method = "PUT"
    url = api_url(repo_id, path, base_url=base_url)
    try:
        request_json(method, url, token, max_attempts=MAX_WRITE_ATTEMPTS, json=payload)
    except RemoteError:
        # Idempotent recovery: if a transient timeout/5xx occurred after the server committed
        # the exact blob we sent, treat it as succeeded instead of failing the batch.
        expected_sha = git_blob_sha(data)
        try:
            current = (
                get_contents(repo_id, path, token, base_url=base_url)
                if branch == config.DEFAULT_BRANCH
                else get_contents(repo_id, path, token, branch=branch, base_url=base_url)
            )
        except Exception:
            current = None
        if isinstance(current, dict) and current.get("sha") == expected_sha:
            return
        raise


def delete_file_at_sha(
    repo_id: str,
    path: str,
    sha: str,
    token: str,
    message: str,
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
) -> None:
    request_json(
        "DELETE",
        api_url(repo_id, path, base_url=base_url),
        token,
        json={"branch": branch, "message": message, "sha": sha},
    )


def delete_exact_file_at_sha(
    repo_id: str,
    path: str,
    sha: str,
    token: str,
    message: str,
    *,
    branch: str = config.DEFAULT_BRANCH,
    base_url: str | None = None,
) -> None:
    request_json(
        "DELETE",
        exact_api_url(repo_id, path, base_url=base_url),
        token,
        json={"branch": branch, "message": message, "sha": sha},
    )
