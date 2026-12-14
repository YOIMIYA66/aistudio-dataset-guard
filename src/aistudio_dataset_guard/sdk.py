"""Public Python SDK for programmatic use of aistudio-dataset-guard."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import (
    client,
    config,
    engine,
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

    @staticmethod
    def _cache_path(cache_file: str | Path | None) -> Path | None:
        return receipt.validate_digest_cache_path(Path(cache_file)) if cache_file is not None else None

    @staticmethod
    def _dataset_root(path: str | Path) -> Path | None:
        candidate = Path(path)
        if candidate.is_dir() and not candidate.is_symlink():
            return candidate
        return None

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
        schema: str | None = None,
        check_media: bool = False,
        check_leakage: bool = False,
        near_leakage: bool = False,
        near_threshold: int = 3,
        benchmark: str | Path | None = None,
        check_quality: bool = False,
    ) -> list[models.HealthFinding]:
        """Run local (and optionally remote) preflight checks and return findings."""

        files = self._collect(path, path_in_repo)
        inspect_kwargs: dict[str, Any] = {"deep": deep}
        if schema is not None:
            inspect_kwargs["schema"] = schema
        if check_media:
            inspect_kwargs["check_media"] = True
        if check_leakage:
            inspect_kwargs["check_leakage"] = True
        if near_leakage:
            inspect_kwargs["near_leakage"] = True
            inspect_kwargs["near_threshold"] = near_threshold
        if benchmark is not None:
            inspect_kwargs["benchmark"] = Path(benchmark)
        if check_quality:
            inspect_kwargs["check_quality"] = True
        findings = inspector.inspect_local_files(files, **inspect_kwargs)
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

    def plan_sync(
        self, local_dir: str | Path, *, cache_file: str | Path | None = None
    ) -> models.SyncPlan:
        """Compute a Terraform-style sync plan comparing ``local_dir`` against remote."""

        files = self._collect(local_dir)
        cache_path = self._cache_path(cache_file)
        if cache_path is not None:
            with receipt.open_digest_cache(cache_path, dataset_root=self._dataset_root(local_dir)) as digest_cache:
                return inspector.build_sync_plan(
                    self.repo_id,
                    self._token(),
                    files,
                    branch=self.branch,
                    workers=self.workers,
                    digest_cache=digest_cache,
                )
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
        cache_file: str | Path | None = None,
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
        cache_path = self._cache_path(cache_file)
        if cache_path is not None:
            with receipt.open_digest_cache(cache_path, dataset_root=self._dataset_root(local_dir)) as digest_cache:
                plan = inspector.build_sync_plan(
                    self.repo_id,
                    token,
                    files,
                    branch=self.branch,
                    workers=self.workers,
                    digest_cache=digest_cache,
                )
        else:
            plan = inspector.build_sync_plan(
                self.repo_id, token, files, branch=self.branch, workers=self.workers
            )
        if not apply:
            return plan

        engine.execute_sync_apply(
            plan=plan,
            files=files,
            repo_id=self.repo_id,
            token=token,
            branch=self.branch,
            workers=self.workers,
            upload_workers=self.upload_workers,
            verify_after=verify_after,
            receipt_path=Path(receipt_path) if receipt_path is not None else None,
            cache_file=cache_path,
            dataset_root=self._dataset_root(local_dir),
        )
        return plan

    def verify(
        self,
        path: str | Path,
        *,
        path_in_repo: str | None = None,
        extensions: str | None = None,
        cache_file: str | Path | None = None,
    ) -> bool:
        """Verify remote files (size, is_lfs, non-pointer, exact Git blob SHA) and .gitattributes."""

        files = self._collect(path, path_in_repo)
        token = self._token()
        exts = snapshot.upload_extensions(files, extensions)
        cache_path = Path(cache_file) if cache_file is not None else None
        expected_sizes, expected_shas = inspector.compute_expected_file_digests(
            files,
            cache_file=cache_path,
            dataset_root=self._dataset_root(path),
            workers=self.workers,
        )
        failures = inspector.verify_files(
            self.repo_id,
            files,
            token,
            expected_sizes=expected_sizes,
            expected_shas=expected_shas,
            branch=self.branch,
            workers=self.workers,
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
        cache_file: str | Path | None = None,
        resume: bool = False,
        upload_workers: int | None = None,
    ) -> list[str]:
        """Preflight, snapshot, upload, and optionally verify files. Returns uploaded paths."""

        files = self._collect(path, path_in_repo)
        token = self._token()

        resolved_state_path = (
            Path(state_file or receipt.DEFAULT_STATE_FILENAME)
            if resume or state_file is not None
            else None
        )
        resolved_cache_path = self._cache_path(cache_file)
        candidate = Path(path)
        dataset_root = candidate if candidate.is_dir() and not candidate.is_symlink() else None
        result = engine.execute_upload_batch(
            files=files,
            repo_id=self.repo_id,
            token=token,
            branch=self.branch,
            workers=self.workers,
            upload_workers=max(1, upload_workers or self.upload_workers or 1),
            overwrite_existing=overwrite_existing,
            skip_unchanged=skip_unchanged,
            state_file=resolved_state_path,
            cache_file=resolved_cache_path,
            resume=resume,
            verify_after=verify_after,
            receipt_path=Path(receipt_path) if receipt_path is not None else None,
            dry_run=dry_run,
            dataset_root=dataset_root,
        )
        return result.uploaded

    def write_lock(
        self,
        local_dir: str | Path,
        output_path: str | Path,
        *,
        force: bool = False,
        cache_file: str | Path | None = None,
    ) -> tuple[Path, str]:
        """Generate a cryptographic dataset.lock.json for ``local_dir``."""

        files = self._collect(local_dir)

        def _build_payload(digest_cache: receipt.LocalDigestCache | None) -> dict[str, Any]:
            return receipt.build_receipt(
                files,
                repo_id=self.repo_id,
                branch=self.branch,
                workers=self.workers,
                exclude_path=Path(output_path),
                digest_cache=digest_cache,
            )

        cache_path = self._cache_path(cache_file)
        if cache_path is not None:
            with receipt.open_digest_cache(
                cache_path, dataset_root=self._dataset_root(local_dir)
            ) as digest_cache:
                payload = _build_payload(digest_cache)
        else:
            payload = _build_payload(None)
        return receipt.write_receipt(Path(output_path), payload, force=force)

    def verify_lock(
        self,
        local_dir: str | Path,
        lock_path: str | Path,
        *,
        cache_file: str | Path | None = None,
    ) -> list[dict[str, Any]]:
        """Compare ``local_dir`` against ``lock_path`` and return any drift entries."""

        files = self._collect(local_dir)
        payload = receipt.load_receipt(Path(lock_path))
        cache_path = self._cache_path(cache_file)
        if cache_path is not None:
            with receipt.open_digest_cache(
                cache_path, dataset_root=self._dataset_root(local_dir)
            ) as digest_cache:
                return receipt.verify_against_lock(
                    files,
                    payload,
                    lock_file_path=Path(lock_path),
                    workers=self.workers,
                    digest_cache=digest_cache,
                )
        return receipt.verify_against_lock(
            files,
            payload,
            lock_file_path=Path(lock_path),
            workers=self.workers,
        )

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

    def diff(
        self, source_a: str | Path, source_b: str | Path, *, cache_file: str | Path | None = None
    ) -> dict[str, Any]:
        """Compare two dataset directories or dataset.lock.json files."""

        diff_kwargs: dict[str, Any] = {}
        if cache_file is not None:
            diff_kwargs["cache_file"] = Path(cache_file)
        return lifecycle.diff_snapshots(
            Path(source_a),
            Path(source_b),
            excludes=self.exclude,
            workers=self.workers,
            **diff_kwargs,
        )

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

    def audit(
        self,
        path: str | Path,
        *,
        schema: str | None = None,
        check_media: bool = False,
        check_leakage: bool = False,
        near_leakage: bool = False,
        near_threshold: int = 3,
        benchmark: str | Path | None = None,
        check_quality: bool = False,
        min_score: int = 80,
        baseline_report: str | Path | dict[str, Any] | None = None,
        max_score_drop: int = 0,
    ) -> dict[str, Any]:
        """Run full readiness audit (deep health + secret/PII scan + stats) returning 0-100 score."""

        files = self._collect(path)
        audit_kwargs: dict[str, Any] = {
            "min_score": min_score,
            "max_score_drop": max_score_drop,
        }
        if schema is not None:
            audit_kwargs["schema"] = schema
        if check_media:
            audit_kwargs["check_media"] = True
        if check_leakage:
            audit_kwargs["check_leakage"] = True
        if near_leakage:
            audit_kwargs["near_leakage"] = True
            audit_kwargs["near_threshold"] = near_threshold
        if benchmark is not None:
            audit_kwargs["benchmark"] = Path(benchmark)
        if check_quality:
            audit_kwargs["check_quality"] = True
        if baseline_report is not None:
            audit_kwargs["baseline_report"] = baseline_report
        return pipeline.compute_readiness_audit(files, **audit_kwargs)

    def detect_leakage(
        self,
        path: str | Path,
        *,
        mode: str = "both",
        max_examples: int = 20,
        split_overrides: dict[str, str] | None = None,
        near_duplicate: bool = False,
        near_threshold: int = 3,
        benchmark: str | Path | None = None,
        max_memory_records: int = 200_000,
        multimodal_aware: bool = False,
    ) -> dict[str, Any]:
        """Detect exact, normalized, and optional near-duplicate cross-split leakage and benchmark contamination."""

        from . import leakage

        files = self._collect(path)
        benchmark_files = (
            leakage.collect_benchmark_files(Path(benchmark)) if benchmark is not None else None
        )
        return leakage.detect_split_leakage(
            files,
            mode=mode,
            max_examples=max_examples,
            split_overrides=split_overrides,
            near_duplicate=near_duplicate,
            near_threshold=near_threshold,
            benchmark_files=benchmark_files,
            max_memory_records=max_memory_records,
            multimodal_aware=multimodal_aware,
        )

    def analyze_quality(
        self,
        path: str | Path,
        *,
        max_record_chars: int = 32_768,
        min_response_chars: int = 2,
        max_refusal_ratio: float = 0.15,
        max_dpo_length_ratio: float = 4.0,
        min_dpo_pairs_for_bias: int = 5,
        max_findings_per_file: int = 25,
    ) -> dict[str, Any]:
        """Run streaming dataset quality degradation probes (length outliers, refusals, DPO bias, collapse)."""

        from . import quality

        files = self._collect(path)
        return quality.analyze_dataset_quality(
            files,
            max_record_chars=max_record_chars,
            min_response_chars=min_response_chars,
            max_refusal_ratio=max_refusal_ratio,
            max_dpo_length_ratio=max_dpo_length_ratio,
            min_dpo_pairs_for_bias=min_dpo_pairs_for_bias,
            max_findings_per_file=max_findings_per_file,
        )

    def run_pipeline(
        self,
        local_dir: str | Path,
        *,
        steps: list[str],
        apply: bool = False,
        schema: str | None = None,
        check_media: bool = False,
        check_leakage: bool = False,
        near_leakage: bool = False,
        near_threshold: int = 3,
        benchmark: str | Path | None = None,
        check_quality: bool = False,
        min_score: int = 80,
        baseline_report: str | Path | None = None,
        max_score_drop: int = 0,
    ) -> dict[str, Any]:
        """Run a declarative local dataset preparation pipeline."""

        files = self._collect(local_dir)
        pipeline_kwargs: dict[str, Any] = {
            "excludes": list(self.exclude),
            "min_score": min_score,
            "max_score_drop": max_score_drop,
        }
        if schema is not None:
            pipeline_kwargs["schema"] = schema
        if check_media:
            pipeline_kwargs["check_media"] = True
        if check_leakage:
            pipeline_kwargs["check_leakage"] = True
        if near_leakage:
            pipeline_kwargs["near_leakage"] = True
            pipeline_kwargs["near_threshold"] = near_threshold
        if benchmark is not None:
            pipeline_kwargs["benchmark"] = Path(benchmark)
        if check_quality:
            pipeline_kwargs["check_quality"] = True
        if baseline_report is not None:
            pipeline_kwargs["baseline_report"] = Path(baseline_report)
        return pipeline.run_local_pipeline(
            Path(local_dir),
            files,
            steps=steps,
            apply=apply,
            repo_id=self.repo_id,
            branch=self.branch,
            **pipeline_kwargs,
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

        root = Path(local_dir)
        return inspector.generate_dataset_card(
            root,
            repo_id=self.repo_id,
            name=name,
            excludes=list(self.exclude),
            exclude_paths={
                (root / "README.md").resolve(),
                (root / "dataset.lock.json").resolve(),
            },
        )


__all__ = ["GuardClient", "PreflightError", "VerificationError"]
