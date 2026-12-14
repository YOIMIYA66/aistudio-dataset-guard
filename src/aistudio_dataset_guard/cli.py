"""Command-line interface facade: legacy flag mode plus guarded subcommands."""

from __future__ import annotations

import difflib
import sys

from . import __version__, lfs, reporters, snapshot
from ._cli_audit import (
    _cmd_audit,
    _cmd_check,
    _cmd_diff,
    _cmd_pipeline,
    _cmd_scan,
    _cmd_stats,
)
from ._cli_common import (
    SUBCOMMANDS,
    TOP_LEVEL_HELP,
    _collect_files,
    _emit_report,
    _resolve_repo_id,
    _write_remote_file,
)
from ._cli_legacy import _build_legacy_parser, _run_legacy
from ._cli_prep import (
    _cmd_completion,
    _cmd_convert,
    _cmd_filter,
    _cmd_fix,
    _cmd_init,
    _cmd_init_card,
    _cmd_lock,
    _cmd_sample,
    _cmd_split,
)
from ._cli_remote import (
    _cmd_clean,
    _cmd_doctor,
    _cmd_ls,
    _cmd_pull,
    _cmd_sync,
    _cmd_upload,
    _cmd_verify,
)
from .exceptions import GuardError, UsageError, die

local_sources = snapshot

__all__ = [
    "SUBCOMMANDS",
    "TOP_LEVEL_HELP",
    "_build_legacy_parser",
    "_cmd_audit",
    "_cmd_check",
    "_cmd_clean",
    "_cmd_completion",
    "_cmd_convert",
    "_cmd_diff",
    "_cmd_doctor",
    "_cmd_filter",
    "_cmd_fix",
    "_cmd_init",
    "_cmd_init_card",
    "_cmd_lock",
    "_cmd_ls",
    "_cmd_pipeline",
    "_cmd_pull",
    "_cmd_sample",
    "_cmd_scan",
    "_cmd_split",
    "_cmd_stats",
    "_cmd_sync",
    "_cmd_upload",
    "_cmd_verify",
    "_collect_files",
    "_dispatch",
    "_emit_report",
    "_resolve_repo_id",
    "_run_legacy",
    "_write_remote_file",
    "lfs",
    "local_sources",
    "main",
]


def _dispatch(name: str, rest: list[str]) -> None:
    handlers = {
        "init": _cmd_init,
        "audit": _cmd_audit,
        "pipeline": _cmd_pipeline,
        "check": _cmd_check,
        "scan": _cmd_scan,
        "stats": _cmd_stats,
        "fix": _cmd_fix,
        "filter": _cmd_filter,
        "split": _cmd_split,
        "convert": _cmd_convert,
        "sample": _cmd_sample,
        "upload": _cmd_upload,
        "verify": _cmd_verify,
        "sync": _cmd_sync,
        "pull": _cmd_pull,
        "diff": _cmd_diff,
        "ls": _cmd_ls,
        "clean": _cmd_clean,
        "lock": _cmd_lock,
        "init-card": _cmd_init_card,
        "doctor": _cmd_doctor,
        "completion": _cmd_completion,
    }
    handlers[name](rest)


def main(argv: list[str] | None = None) -> None:
    """Entry point: dispatch a subcommand or the legacy flag interface."""

    raw = list(sys.argv[1:] if argv is None else argv)
    json_mode = False
    while raw and raw[0] == "--json":
        json_mode = True
        raw.pop(0)
    reporters.set_json_mode(json_mode)

    if raw and raw[0] in ("--version", "-V"):
        reporters.line(f"aistudio-dataset-guard {__version__}")
        _emit_report(0)
        return

    if raw and raw[0] in ("-h", "--help"):
        print(TOP_LEVEL_HELP, end="")
        return

    code = 0
    category: str | None = None
    message: str | None = None
    try:
        if raw and raw[0] in SUBCOMMANDS:
            _dispatch(raw[0], raw[1:])
        elif not raw:
            print(TOP_LEVEL_HELP, file=sys.stderr, end="")
            message = "no arguments provided"
            reporters.error(message)
            code = UsageError.exit_code
            category = UsageError.category
        elif not raw[0].startswith("-"):
            suggestions = difflib.get_close_matches(raw[0], SUBCOMMANDS, n=3, cutoff=0.6)
            hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
            die(
                f"Unknown command '{raw[0]}'.{hint} Run `aistudio-guard --help` to list commands.",
                error=UsageError,
            )
        else:
            parsed = _build_legacy_parser().parse_args(raw)
            if parsed.json:
                reporters.set_json_mode(True)
            _run_legacy(parsed)
    except GuardError as exc:
        code = exc.exit_code
        category = exc.category
        message = str(exc)
    except SystemExit as exc:
        exit_code = exc.code if isinstance(exc.code, int) else UsageError.exit_code
        if exit_code != 0:
            _emit_report(exit_code, UsageError.category, "invalid arguments")
        raise
    _emit_report(code, category, message)
    if code:
        raise SystemExit(code)
