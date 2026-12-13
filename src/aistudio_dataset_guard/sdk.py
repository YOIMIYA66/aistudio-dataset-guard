"""Public Python SDK for programmatic use of aistudio-dataset-guard."""

from __future__ import annotations

import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import (
    client,
    config,
    ignore,
    inspector,
    lfs,
    lifecycle,
    models,
    paths,
    pipeline,
    profiler,
    receipt,
    reporters,
    sanitizer,
    security,
    snapshot,
    transform,
)
from .exceptions import PreflightError, UsageError, VerificationError, die


class GuardClient:
    """High-level, ergonomic client for guarded AI Studio dataset operations."""

    def __init__(
        self,
        repo_id: str | None = None,
        token: str | None = None,
        *,
        branch: str | None = None,
        workers: int | None = None,
        upload_workers: int | None = None,
        exclude: list[str] | None = None,
        config_dir: str | Path | None = None,
    ) -> None:
        proj = ignore.load_project_config(Path(config_dir) if config_dir else None)
        resolved_repo = repo_id or proj.repo_id
        if not resolved_repo:
            die(
                "repo_id is required (pass it directly or set repo_id in .aistudio-guard.toml).",
                error=UsageError,
            )
        self.repo_id = paths.normalize_repo_id(resolved_repo)
        self._explicit_token = token.strip() if token else None
        if self._explicit_token:
            reporters.register_secret(self._explicit_token)
        self.branch = branch or proj.branch or config.default_branch()
        self.workers = max(1, workers or proj.workers or config.DEFAULT_WORKERS)
        self.upload_workers = max(1, upload_workers or proj.upload_workers or 1)
        self.exclude = list(proj.ignore) + list(exclude or [])

    def _token(self) -> str:
        return self._explicit_token or config.token_from_env()

    def _collect(
        self, path: str | Path, path_in_repo: str | None = None
    ) -> list[tuple[Path, str]]:
        candidate = Path(path)
        if candidate.exists() and not candidate.is_symlink() and candidate.is_dir():
            root = snapshot.validate_local_upload_root(candidate)
            files = snapshot.iter_files(root)
            patterns = self.exclude + ignore.load_guardignore(root)
            kept, _ignored = ignore.filter_files(files, patterns)
            return kept
        local = snapshot.validate_local_upload_file(candidate)
        target = paths.normalize_repo_path(path_in_repo or local.name)
        if not target:
            die("Upload target path cannot be empty.", error=UsageError)
        return [(local, target)]

    def ls(self, prefix: str = "") -> list[dict[str, str]]:
        """List remote repository files and their Git blob SHAs."""

        normalized = paths.normalize_repo_prefix(prefix) if prefix else ""
        token = self._token()
        if self.branch == config.DEFAULT_BRANCH:
            return client.list_repo_file_entries(self.repo_id, token, normalized)
        return client.list_repo_file_entries(self.repo_id, token, normalized, branch=self.branch)

    def check(
        self,
        path: str | Path,
        *,
        path_in_repo: str | None = None,
        deep: bool = False,
        remote: bool = True,
        extensions: str | None = None,
    ) -> list[models.HealthFinding]:
        """Run local (and optionally remote) preflight checks and return findings."""

        files = self._collect(path, path_in_repo)
        findings = inspector.inspect_local_files(files, deep=deep)
        if not remote:
            return findings

        token = self._token()
        exts = snapshot.upload_extensions(files, extensions)
        info = (
            client.get_contents(self.repo_id, ".gitattributes", token)
            if self.branch == config.DEFAULT_BRANCH
            else client.get_contents(self.repo_id, ".gitattributes", token, branch=self.branch)
        )
        text = client.decode_inline_content(info if isinstance(info, dict) else None)
        for line in text.splitlines():
            if lfs.line_matches_lfs_extensions(line, exts):
                findings.append(
                    models.HealthFinding(
                        path=".gitattributes",
                        severity="error",
                        code="remote_lfs_rule",
                        message=f"remote .gitattributes keeps an LFS rule: {line.strip()}",
                    )
                )
        def _probe(repo_path: str) -> object:
            if self.branch == config.DEFAULT_BRANCH:
                return client.get_contents(self.repo_id, repo_path, token)
            return client.get_contents(self.repo_id, repo_path, token, branch=self.branch)

        repo_paths = [repo_path for _lp, repo_path in files]
        if self.workers > 1 and len(repo_paths) > 1:
            with ThreadPoolExecutor(max_workers=min(self.workers, len(repo_paths))) as pool:
                remotes = list(pool.map(_probe, repo_paths))
        else:
            remotes = [_probe(rp) for rp in repo_paths]

        for repo_path, current in zip(repo_paths, remotes):
            if current is not None:
                sha = current.get("sha") if isinstance(current, dict) else None
                findings.append(
                    models.HealthFinding(
                        path=repo_path,
                        severity="error",
                        code="remote_exists",
                        message=f"remote target already exists: {repo_path} (sha={sha})",
                    )
                )
        return findings

    def fix(
        self,
        path: str | Path,
        *,
        strip_bom: bool = True,
        normalize_lf: bool = True,
        strip_blank_jsonl: bool = True,
        dedupe_jsonl: bool = False,
        apply: bool = False,
    ) -> list[sanitizer.FixItem]:
        """Inspect and optionally auto-fix dataset hygiene issues (BOM, CRLF, JSONL duplicates)."""

        files = self._collect(path)
        return sanitizer.fix_dataset_files(
            files,
            strip_bom=strip_bom,
            normalize_lf=normalize_lf,
            strip_blank_jsonl=strip_blank_jsonl,
            dedupe_jsonl=dedupe_jsonl,
            apply=apply,
        )

    @staticmethod
    def split(
        input_path: str | Path,
        *,
        output_dir: str | Path | None = None,
        max_lines: int | None = None,
        max_bytes: int | None = None,
        prefix: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Stream-split a large JSONL/CSV/TSV file into upload-friendly shards."""

        return sanitizer.split_dataset_file(
            Path(input_path),
            output_dir=Path(output_dir) if output_dir is not None else None,
            max_lines=max_lines,
            max_bytes=max_bytes,
            prefix=prefix,
            dry_run=dry_run,
        )

    def plan_sync(self, local_dir: str | Path) -> models.SyncPlan:
        """Compute a Terraform-style sync plan comparing ``local_dir`` against remote."""

        files = self._collect(local_dir)
        return inspector.build_sync_plan(
            self.repo_id,
            self._token(),
            files,
            branch=self.branch,
            workers=self.workers,
        )

    def sync(
        self,
        local_dir: str | Path,
        *,
        apply: bool = False,
        verify_after: bool = True,
        receipt_path: str | Path | None = None,
    ) -> models.SyncPlan:
        """Plan and optionally apply incremental synchronization (never deletes remote-only files)."""

        files = self._collect(local_dir)
        for _lp, repo_path in files:
            if repo_path.rsplit("/", 1)[-1] == ".gitattributes":
                die(
                    f"Repository configuration is not an ordinary sync target: {repo_path}.",
                    error=PreflightError,
                )
        token = self._token()
        plan = inspector.build_sync_plan(
            self.repo_id, token, files, branch=self.branch, workers=self.workers
        )
        if not apply:
            return plan

        local_map = {repo_path: local_path for local_path, repo_path in files}
        actionable = [item for item in plan.items if item.action in ("add", "update")]
        has_remote_gitattributes = any(item.path == ".gitattributes" for item in plan.items)
        if actionable and has_remote_gitattributes:
            sync_pairs = [(local_map[item.path], item.path) for item in actionable]
            sync_exts = snapshot.upload_extensions(sync_pairs, None)
            lfs.assert_no_blocking_lfs_rules(self.repo_id, token, sync_exts, branch=self.branch)
        uploaded_pairs: list[tuple[Path, str]] = []
        sizes: dict[str, int] = {}
        shas: dict[str, str] = {}
        sync_digests: dict[str, tuple[int, str, str]] = {}
        with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as snap_buf:
            for item in actionable:
                raw = local_map[item.path].read_bytes()
                lfs.assert_not_local_lfs_pointer(item.path, raw)
                snap_buf.write(raw)
                blob_sha = client.git_blob_sha(raw)
                sizes[item.path] = len(raw)
                shas[item.path] = blob_sha
                sync_digests[item.path] = (len(raw), receipt.sha256_bytes(raw), blob_sha)
                del raw
            snap_buf.seek(0)
            for item in actionable:
                data = snap_buf.read(sizes[item.path])
                auth_sha = item.remote_sha if item.action == "update" else None
                if self.branch == config.DEFAULT_BRANCH:
                    client.write_file(
                        self.repo_id,
                        item.path,
                        data,
                        token,
                        f"sync real file {item.path}",
                        authorized_remote_sha=auth_sha,
                    )
                else:
                    client.write_file(
                        self.repo_id,
                        item.path,
                        data,
                        token,
                        f"sync real file {item.path}",
                        authorized_remote_sha=auth_sha,
                        branch=self.branch,
                    )
                uploaded_pairs.append((local_map[item.path], item.path))
                del data

        if verify_after and uploaded_pairs:
            exts = snapshot.upload_extensions(uploaded_pairs, None)
            failures = inspector.verify_files(
                self.repo_id,
                uploaded_pairs,
                token,
                expected_sizes=sizes,
                expected_shas=shas,
                branch=self.branch,
                workers=self.workers,
            )
            if not lfs.verify_lfs_rules(self.repo_id, token, exts, branch=self.branch):
                failures += 1
            if failures:
                die(f"Verification failed for {failures} check(s).", error=VerificationError)

        if receipt_path is not None:
            statuses = {
                item.path: ("uploaded" if item.action in ("add", "update") else item.action)
                for item in plan.items
                if item.action != "remote_only"
            }
            payload = receipt.build_receipt(
                files,
                repo_id=self.repo_id,
                branch=self.branch,
                statuses=statuses,
                workers=self.workers,
                precomputed=sync_digests,
            )
            receipt.write_receipt(Path(receipt_path), payload, force=True)
        return plan

    def verify(
        self,
        path: str | Path,
        *,
        path_in_repo: str | None = None,
        extensions: str | None = None,
    ) -> bool:
        """Verify remote files and .gitattributes without uploading."""

        files = self._collect(path, path_in_repo)
        token = self._token()
        exts = snapshot.upload_extensions(files, extensions)
        failures = inspector.verify_files(
            self.repo_id, files, token, branch=self.branch, workers=self.workers
        )
        if not lfs.verify_lfs_rules(self.repo_id, token, exts, branch=self.branch):
            failures += 1
        if failures:
            die(f"Verification failed for {failures} check(s).", error=VerificationError)
        return True

    def upload(
        self,
        path: str | Path,
        *,
        path_in_repo: str | None = None,
        overwrite_existing: bool = False,
        skip_unchanged: bool = False,
        verify_after: bool = True,
        dry_run: bool = False,
        receipt_path: str | Path | None = None,
        state_file: str | Path | None = None,
        resume: bool = False,
        upload_workers: int | None = None,
    ) -> list[str]:
        """Preflight, snapshot, upload, and optionally verify files. Returns uploaded paths."""

        files = self._collect(path, path_in_repo)
        token = self._token()

        resolved_state_path: Path | None = None
        upload_state: dict[str, Any] | None = None
        if resume or state_file is not None:
            resolved_state_path = Path(state_file or receipt.DEFAULT_STATE_FILENAME)
            upload_state = receipt.load_upload_state(
                resolved_state_path, repo_id=self.repo_id, branch=self.branch
            )

        pending_files: list[tuple[Path, str]] = []
        statuses: dict[str, str] = {}
        local_digests: dict[str, str] = {}
        precomputed_digests: dict[str, tuple[int, str, str]] = {}
        resume_candidates: list[tuple[Path, str, str]] = []
        for local_path, repo_path in files:
            size, digest, blob_sha = receipt.dual_hash_file(local_path)
            local_digests[repo_path] = digest
            precomputed_digests[repo_path] = (size, digest, blob_sha)
            if (
                resume
                and upload_state is not None
                and receipt.is_completed_in_state(upload_state, repo_path, digest)
            ):
                resume_candidates.append((local_path, repo_path, blob_sha))
            else:
                pending_files.append((local_path, repo_path))
        if resume_candidates:
            verified_skips = inspector.resolve_resumed_skips(
                self.repo_id, token, resume_candidates, branch=self.branch, workers=self.workers
            )
            for local_path, repo_path, _blob_sha in resume_candidates:
                if repo_path in verified_skips:
                    statuses[repo_path] = "resumed_skip"
                else:
                    if upload_state is not None:
                        upload_state["completed"].pop(repo_path, None)
                    pending_files.append((local_path, repo_path))

        authorized = (
            inspector.preflight_upload_targets(
                self.repo_id,
                token,
                pending_files,
                overwrite_existing=overwrite_existing,
                branch=self.branch,
                workers=self.workers,
                skip_unchanged=skip_unchanged,
            )
            if pending_files
            else {}
        )
        to_upload = [
            (local_path, repo_path)
            for local_path, repo_path in pending_files
            if authorized[repo_path] != inspector.SKIP_UNCHANGED_MARKER
        ]
        for _lp, repo_path in pending_files:
            if authorized[repo_path] == inspector.SKIP_UNCHANGED_MARKER:
                statuses[repo_path] = "skipped"

        if dry_run:
            for local_path, repo_path in to_upload:
                lfs.assert_not_local_lfs_pointer(
                    repo_path, snapshot.read_bound_prefix(local_path, 1024)
                )
            return [repo_path for _lp, repo_path in to_upload]

        effective_upload_workers = max(1, upload_workers or self.upload_workers or 1)
        uploaded: list[str] = []
        sizes: dict[str, int] = {}
        shas: dict[str, str] = {}
        offsets: dict[str, int] = {}
        with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as snap_buf:
            for local_path, repo_path in to_upload:
                offsets[repo_path] = snap_buf.tell()
                raw = local_path.read_bytes()
                lfs.assert_not_local_lfs_pointer(repo_path, raw)
                snap_buf.write(raw)
                raw_sha256 = receipt.sha256_bytes(raw)
                raw_blob_sha = client.git_blob_sha(raw)
                sizes[repo_path] = len(raw)
                shas[repo_path] = raw_blob_sha
                local_digests[repo_path] = raw_sha256
                precomputed_digests[repo_path] = (len(raw), raw_sha256, raw_blob_sha)
                del raw
            snap_buf.seek(0)

            def _send_one(repo_path: str, data: bytes) -> None:
                if self.branch == config.DEFAULT_BRANCH:
                    client.write_file(
                        self.repo_id,
                        repo_path,
                        data,
                        token,
                        f"upload real file {repo_path}",
                        authorized_remote_sha=authorized[repo_path],
                    )
                else:
                    client.write_file(
                        self.repo_id,
                        repo_path,
                        data,
                        token,
                        f"upload real file {repo_path}",
                        authorized_remote_sha=authorized[repo_path],
                        branch=self.branch,
                    )

            if effective_upload_workers > 1 and len(to_upload) > 1:
                items = [
                    (repo_path, offsets[repo_path], sizes[repo_path])
                    for _lp, repo_path in to_upload
                ]
                buf_lock = threading.Lock()
                lock = threading.Lock()

                def _worker(item: tuple[str, int, int]) -> None:
                    rp, offset, size = item
                    with buf_lock:
                        snap_buf.seek(offset)
                        payload_bytes = snap_buf.read(size)
                    try:
                        _send_one(rp, payload_bytes)
                    except Exception as exc:
                        with lock:
                            if upload_state is not None and resolved_state_path is not None:
                                receipt.record_upload_state_entry(
                                    resolved_state_path, upload_state, rp, error=str(exc)
                                )
                        raise
                    with lock:
                        uploaded.append(rp)
                        statuses[rp] = "uploaded"
                        if upload_state is not None and resolved_state_path is not None:
                            receipt.record_upload_state_entry(
                                resolved_state_path,
                                upload_state,
                                rp,
                                sha256=local_digests[rp],
                                size=len(payload_bytes),
                            )

                with ThreadPoolExecutor(
                    max_workers=min(effective_upload_workers, len(to_upload))
                ) as pool:
                    list(pool.map(_worker, items))
            else:
                for _local_path, repo_path in to_upload:
                    data = snap_buf.read(sizes[repo_path])
                    try:
                        _send_one(repo_path, data)
                    except Exception as exc:
                        if upload_state is not None and resolved_state_path is not None:
                            receipt.record_upload_state_entry(
                                resolved_state_path, upload_state, repo_path, error=str(exc)
                            )
                        raise
                    uploaded.append(repo_path)
                    statuses[repo_path] = "uploaded"
                    if upload_state is not None and resolved_state_path is not None:
                        receipt.record_upload_state_entry(
                            resolved_state_path,
                            upload_state,
                            repo_path,
                            sha256=local_digests[repo_path],
                            size=len(data),
                        )
                    del data

        if verify_after and to_upload:
            exts = snapshot.upload_extensions(to_upload, None)
            failed_verify_paths: list[str] = []
            failures = inspector.verify_files(
                self.repo_id,
                to_upload,
                token,
                expected_sizes=sizes,
                expected_shas=shas,
                branch=self.branch,
                workers=self.workers,
                failed_paths=failed_verify_paths,
            )
            if failed_verify_paths and upload_state is not None and resolved_state_path is not None:
                for bad_path in failed_verify_paths:
                    receipt.record_upload_state_entry(
                        resolved_state_path,
                        upload_state,
                        bad_path,
                        error="post-upload verification failed",
                    )
            if not lfs.verify_lfs_rules(self.repo_id, token, exts, branch=self.branch):
                failures += 1
            if failures:
                die(f"Verification failed for {failures} check(s).", error=VerificationError)

        if receipt_path is not None:
            payload = receipt.build_receipt(
                files,
                repo_id=self.repo_id,
                branch=self.branch,
                statuses=statuses,
                workers=self.workers,
                precomputed=precomputed_digests,
            )
            receipt.write_receipt(Path(receipt_path), payload, force=True)
        return uploaded

    def write_lock(
        self, local_dir: str | Path, output_path: str | Path, *, force: bool = False
    ) -> tuple[Path, str]:
        """Generate a cryptographic dataset.lock.json for ``local_dir``."""

        files = self._collect(local_dir)
        payload = receipt.build_receipt(
            files,
            repo_id=self.repo_id,
            branch=self.branch,
            workers=self.workers,
            exclude_path=Path(output_path),
        )
        return receipt.write_receipt(Path(output_path), payload, force=force)

    def verify_lock(self, local_dir: str | Path, lock_path: str | Path) -> list[dict[str, Any]]:
        """Compare ``local_dir`` against ``lock_path`` and return any drift entries."""

        files = self._collect(local_dir)
        payload = receipt.load_receipt(Path(lock_path))
        return receipt.verify_against_lock(files, payload, lock_file_path=Path(lock_path))

    def verify_remote_lock(self, lock_path: str | Path) -> list[dict[str, Any]]:
        """Compare remote repository Git blob SHAs against ``lock_path`` without downloading."""

        payload = receipt.load_receipt(Path(lock_path))
        return receipt.verify_remote_against_lock(
            self.repo_id, self._token(), payload, branch=self.branch
        )

    def pull(
        self,
        dest_dir: str | Path,
        *,
        prefix: str = "",
        overwrite: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Incrementally pull remote dataset files with LFS-pointer blocking and SHA verification."""

        return lifecycle.pull_dataset(
            self.repo_id,
            self._token(),
            Path(dest_dir),
            prefix=prefix,
            branch=self.branch,
            workers=self.workers,
            overwrite=overwrite,
            dry_run=dry_run,
        )

    def stats(self, path: str | Path) -> dict[str, Any]:
        """Compute a zero-dependency ML dataset profile (records, dupes, token estimate, CSV nulls)."""

        files = self._collect(path)
        return profiler.profile_dataset(files)

    def diff(self, source_a: str | Path, source_b: str | Path) -> dict[str, Any]:
        """Compare two dataset directories or dataset.lock.json files."""

        return lifecycle.diff_snapshots(Path(source_a), Path(source_b), excludes=self.exclude, workers=self.workers)

    def scan(self, path: str | Path, *, redact: bool = False, apply: bool = False) -> dict[str, Any]:
        """Scan dataset files for leaked secrets and PII, with optional in-place redaction."""

        files = self._collect(path)
        return security.scan_dataset_files(files, redact=redact, apply=apply)

    @staticmethod
    def convert(
        input_path: str | Path,
        output_path: str | Path,
        *,
        target_format: str,
        force: bool = False,
    ) -> dict[str, Any]:
        """Convert between JSONL, CSV, TSV, OpenAI chat JSONL, and ShareGPT JSONL."""

        return transform.convert_dataset_file(
            Path(input_path), Path(output_path), target_format=target_format, force=force
        )

    @staticmethod
    def sample(
        input_path: str | Path,
        output_path: str | Path,
        *,
        n: int | None = None,
        ratio: float | None = None,
        seed: int = 42,
        val_output: str | Path | None = None,
        val_ratio: float | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Deterministically sample or train/val split a JSONL, CSV, or TSV file."""

        return transform.sample_dataset_file(
            Path(input_path),
            Path(output_path),
            n=n,
            ratio=ratio,
            seed=seed,
            val_output=Path(val_output) if val_output is not None else None,
            val_ratio=val_ratio,
            force=force,
        )

    def audit(self, path: str | Path) -> dict[str, Any]:
        """Run full readiness audit (deep health + secret/PII scan + stats) returning 0-100 score."""

        files = self._collect(path)
        return pipeline.compute_readiness_audit(files)

    def run_pipeline(
        self,
        local_dir: str | Path,
        *,
        steps: list[str],
        apply: bool = False,
    ) -> dict[str, Any]:
        """Run a declarative local dataset preparation pipeline."""

        files = self._collect(local_dir)
        return pipeline.run_local_pipeline(
            Path(local_dir), files, steps=steps, apply=apply, repo_id=self.repo_id, branch=self.branch
        )

    @staticmethod
    def filter_jsonl(
        input_path: str | Path,
        output_path: str | Path,
        *,
        min_chars: int | None = None,
        max_chars: int | None = None,
        require_keys: list[str] | None = None,
        dedupe_normalized: bool = False,
        drop_invalid: bool = True,
        force: bool = False,
    ) -> dict[str, Any]:
        """Stream-filter a JSONL corpus by validity, schema keys, length, and normalized dedupe."""

        return transform.filter_jsonl_file(
            Path(input_path),
            Path(output_path),
            min_chars=min_chars,
            max_chars=max_chars,
            require_keys=require_keys,
            dedupe_normalized=dedupe_normalized,
            drop_invalid=drop_invalid,
            force=force,
        )

    def generate_card(self, local_dir: str | Path, *, name: str | None = None) -> str:
        """Render a Markdown Dataset Card for ``local_dir``."""

        return inspector.generate_dataset_card(Path(local_dir), repo_id=self.repo_id, name=name)


__all__ = ["GuardClient", "PreflightError", "VerificationError"]
