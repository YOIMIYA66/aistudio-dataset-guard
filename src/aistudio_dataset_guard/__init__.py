"""Safety-first dataset upload guard for Baidu AI Studio dataset repositories."""

from __future__ import annotations

__version__ = "1.4.2"

from .exceptions import (
    GuardError,
    ManifestAuthError,
    PreflightError,
    RemoteError,
    SnapshotDriftError,
    UsageError,
    VerificationError,
)
from .ignore import ProjectConfig, load_project_config
from .leakage import detect_split_leakage
from .lifecycle import diff_snapshots, pull_dataset
from .models import HealthFinding, Report, SyncItem, SyncPlan
from .pipeline import compute_readiness_audit, render_audit_html, run_local_pipeline
from .profiler import profile_dataset, render_stats_markdown
from .receipt import (
    build_receipt,
    dual_hash_file,
    load_upload_state,
    save_upload_state,
    sha256_file,
    verify_against_lock,
    verify_remote_against_lock,
)
from .regression import compare_audit_reports, load_audit_report
from .sanitizer import FixItem, fix_dataset_files, split_dataset_file
from .sarif import build_sarif_report, write_sarif_report
from .sdk import GuardClient
from .security import scan_dataset_files
from .transform import convert_dataset_file, filter_jsonl_file, sample_dataset_file

__all__ = [
    "FixItem",
    "GuardClient",
    "GuardError",
    "HealthFinding",
    "ManifestAuthError",
    "PreflightError",
    "ProjectConfig",
    "RemoteError",
    "Report",
    "SnapshotDriftError",
    "SyncItem",
    "SyncPlan",
    "UsageError",
    "VerificationError",
    "__version__",
    "build_receipt",
    "dual_hash_file",
    "sha256_file",
    "build_sarif_report",
    "compare_audit_reports",
    "compute_readiness_audit",
    "convert_dataset_file",
    "detect_split_leakage",
    "diff_snapshots",
    "filter_jsonl_file",
    "fix_dataset_files",
    "load_audit_report",
    "load_project_config",
    "load_upload_state",
    "profile_dataset",
    "pull_dataset",
    "render_audit_html",
    "render_stats_markdown",
    "run_local_pipeline",
    "sample_dataset_file",
    "save_upload_state",
    "scan_dataset_files",
    "split_dataset_file",
    "verify_against_lock",
    "verify_remote_against_lock",
    "write_sarif_report",
]
