"""Environment configuration and access-token handling."""

from __future__ import annotations

import csv
import os

from . import reporters
from .exceptions import UsageError, die

TOKEN_ENV = "AISTUDIO_ACCESS_TOKEN"
BASE_URL_ENV = "AISTUDIO_GIT_BASE_URL"
BRANCH_ENV = "AISTUDIO_DEFAULT_BRANCH"

DEFAULT_BASE_URL = "https://git.aistudio.baidu.com"
DEFAULT_BRANCH = "master"
DEFAULT_WORKERS = 4
LARGE_FILE_WARN_BYTES = 50 * 1024 * 1024  # 50 MiB
CSV_FIELD_SIZE_LIMIT = 64 * 1024 * 1024  # 64 MiB


def ensure_csv_field_size_limit(limit: int = CSV_FIELD_SIZE_LIMIT) -> None:
    """Safely raise Python's global csv field size limit within platform C long bounds."""

    current = limit
    while current > 0:
        try:
            csv.field_size_limit(current)
            return
        except OverflowError:
            current //= 2


def token_from_env() -> str:
    """Return the access token from the environment and register it for redaction."""

    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token:
        die(f"Set {TOKEN_ENV} in the current shell first.", UsageError)
    reporters.register_secret(token)
    return token


def default_base_url() -> str:
    """Return the configured Git API base URL without a trailing slash."""

    raw = os.environ.get(BASE_URL_ENV, "").strip()
    return raw.rstrip("/") if raw else DEFAULT_BASE_URL


def default_branch() -> str:
    """Return the configured default repository branch."""

    raw = os.environ.get(BRANCH_ENV, "").strip()
    return raw if raw else DEFAULT_BRANCH
