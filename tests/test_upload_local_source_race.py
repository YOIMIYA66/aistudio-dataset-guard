from __future__ import annotations

import base64
import io
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

if "requests" not in sys.modules:
    sys.modules["requests"] = types.SimpleNamespace()

from aistudio_dataset_guard import (
    cli,
    client,
    lfs,
    verifier,
)
from aistudio_dataset_guard import config as guard_config
from aistudio_dataset_guard import manifest as guard_manifest


class UploadLocalSourceRaceTests(unittest.TestCase):
    repo_id = "Owner/repo"

    def test_symlink_swap_after_remote_preflight_is_rejected_before_upload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            root = base / "approved"
            root.mkdir()
            local_file = root / "train.jsonl"
            outside = base / "secret.jsonl"
            local_file.write_text('{"safe": true}\n', encoding="utf-8")
            outside.write_text('{"secret": true}\n', encoding="utf-8")

            def swap_after_preflight(*_args, **_kwargs):
                local_file.unlink()
                try:
                    os.symlink(outside, local_file)
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"symlink creation is unavailable on this runner: {exc}")
                return {"train.jsonl": None}

            with (
                patch.object(
                    sys,
                    "argv",
                    [
                        "upload_real_files.py",
                        "--repo-id",
                        self.repo_id,
                        "--local-dir",
                        str(root),
                    ],
                ),
                patch.object(guard_config, "token_from_env", return_value="token"),
                patch.object(
                    verifier, "preflight_upload_targets", side_effect=swap_after_preflight
                ),
                patch.object(client, "write_file") as write_file,
                redirect_stderr(io.StringIO()) as errors,
            ):
                with self.assertRaises(SystemExit):
                    cli.main()

            self.assertIn("after validation", errors.getvalue())
            write_file.assert_not_called()

    def test_regular_file_replacement_after_preflight_is_rejected_by_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            local_file = root / "train.jsonl"
            local_file.write_text('{"original": true}\n', encoding="utf-8")

            def replace_after_preflight(*_args, **_kwargs):
                replacement = root / "replacement.tmp"
                replacement.write_text('{"replacement": true}\n', encoding="utf-8")
                os.replace(replacement, local_file)
                return {"train.jsonl": None}

            with (
                patch.object(
                    sys,
                    "argv",
                    [
                        "upload_real_files.py",
                        "--repo-id",
                        self.repo_id,
                        "--local-file",
                        str(local_file),
                        "--path-in-repo",
                        "train.jsonl",
                    ],
                ),
                patch.object(guard_config, "token_from_env", return_value="token"),
                patch.object(
                    verifier, "preflight_upload_targets", side_effect=replace_after_preflight
                ),
                patch.object(client, "write_file") as write_file,
                redirect_stderr(io.StringIO()) as errors,
            ):
                with self.assertRaises(SystemExit):
                    cli.main()

            self.assertIn("changed after validation", errors.getvalue())
            write_file.assert_not_called()

    def test_later_source_replacement_blocks_entire_upload_set(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "a.jsonl").write_bytes(b"first file\n")
            later = root / "z.jsonl"
            later.write_bytes(b"last file\n")

            def replace_after_preflight(*_args, **_kwargs):
                replacement = root / "replacement.tmp"
                replacement.write_bytes(b"changed file\n")
                os.replace(replacement, later)
                return {"a.jsonl": None, "z.jsonl": None}

            with (
                patch.object(
                    sys,
                    "argv",
                    ["upload_real_files.py", "--repo-id", self.repo_id, "--local-dir", str(root)],
                ),
                patch.object(guard_config, "token_from_env", return_value="token"),
                patch.object(
                    verifier, "preflight_upload_targets", side_effect=replace_after_preflight
                ),
                patch.object(client, "request_json") as remote_write,
                redirect_stderr(io.StringIO()),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaises(SystemExit):
                    cli.main()
            remote_write.assert_not_called()

    def test_source_replacement_blocks_approved_lfs_configuration_write(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            local_file = root / "train.jsonl"
            local_file.write_bytes(b"original\n")
            rules = "*.jsonl filter=lfs diff=lfs merge=lfs -text"
            attributes = {
                "sha": "approved-sha",
                "content": base64.b64encode((rules + "\n").encode()).decode(),
            }
            manifest, digest = guard_manifest.write_lfs_rule_manifest(
                root / "approved.json",
                self.repo_id,
                "approved-sha",
                {".jsonl"},
                [rules],
                b"",
            )

            def replace_after_preflight(*_args, **_kwargs):
                replacement = root / "replacement.tmp"
                replacement.write_bytes(b"changed\n")
                os.replace(replacement, local_file)
                return {"train.jsonl": None}

            with (
                patch.object(
                    sys,
                    "argv",
                    [
                        "upload_real_files.py",
                        "--repo-id",
                        self.repo_id,
                        "--local-file",
                        str(local_file),
                        "--remove-lfs-rules",
                        "--confirm-lfs-rule-change",
                        "--expected-gitattributes-sha",
                        "approved-sha",
                        "--lfs-rule-manifest",
                        str(manifest),
                        "--lfs-rule-manifest-sha256",
                        digest,
                    ],
                ),
                patch.object(guard_config, "token_from_env", return_value="token"),
                patch.object(
                    verifier, "preflight_upload_targets", side_effect=replace_after_preflight
                ),
                patch.object(client, "get_contents", return_value=attributes),
                patch.object(client, "request_json") as remote_write,
                redirect_stderr(io.StringIO()),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaises(SystemExit):
                    cli.main()
            remote_write.assert_not_called()

    def test_upload_and_verification_use_snapshot_after_later_local_save(self) -> None:
        # Cover both in-memory and disk-backed snapshots with real bound reads.
        for first_size in (10, 8 * 1024 * 1024 + 1):
            with self.subTest(first_size=first_size), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                originals = {"a.jsonl": b"a" * first_size, "z.jsonl": b"original last file\n"}
                for name, data in originals.items():
                    (root / name).write_bytes(data)

                def save_after_first_upload(_repo, repo_path, *_args, **_kwargs):
                    if repo_path == "a.jsonl":
                        (root / "z.jsonl").write_bytes(
                            b"different local content saved after snapshot\n"
                        )

                def remote_info(_repo, repo_path, _token):
                    data = originals[repo_path]
                    return {"sha": client.git_blob_sha(data), "size": len(data), "is_lfs": False}

                with (
                    patch.object(
                        sys,
                        "argv",
                        [
                            "upload_real_files.py",
                            "--repo-id",
                            self.repo_id,
                            "--local-dir",
                            str(root),
                            "--verify",
                        ],
                    ),
                    patch.object(guard_config, "token_from_env", return_value="token"),
                    patch.object(
                        verifier,
                        "preflight_upload_targets",
                        return_value={name: None for name in originals},
                    ),
                    patch.object(
                        client, "write_file", side_effect=save_after_first_upload
                    ) as upload,
                    patch.object(client, "get_contents", side_effect=remote_info),
                    patch.object(lfs, "verify_lfs_rules", return_value=True),
                    redirect_stdout(io.StringIO()),
                ):
                    cli.main()
                self.assertEqual(
                    [(call.args[1], call.args[2]) for call in upload.call_args_list],
                    list(originals.items()),
                )


if __name__ == "__main__":
    unittest.main()
