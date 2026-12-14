"""Wave 38 (v1.6.2): standalone verify Git blob SHA and exclusion-aware streaming dataset cards."""

from __future__ import annotations

import gzip
import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pytest

from aistudio_dataset_guard import cli, client, config, inspector, lfs, receipt
from aistudio_dataset_guard.exceptions import VerificationError


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with redirect_stdout(out), redirect_stderr(err):
        try:
            cli.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _fake_remote(ds: Path, *, mutate: dict[str, bytes] | None = None):
    def fake_get(
        _repo_id: str, path: str, _token: str, branch: str = "master"
    ) -> dict[str, object]:
        data = ds.joinpath(path).read_bytes()
        if mutate is not None and path in mutate:
            data = mutate[path]
        return {
            "sha": client.git_blob_sha(data),
            "size": len(data),
            "is_lfs": False,
            "content": "",
        }

    return fake_get


@pytest.mark.parametrize("workers", [1, 4])
def test_verify_cli_detects_same_size_different_content(
    tmp_path: Path, workers: int
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a.jsonl").write_bytes(b'{"v": 1}\n')
    (ds / "b.jsonl").write_bytes(b'{"v": 2}\n')
    # Remote bytes keep the same length but differ in content -> Git blob SHA differs.
    mutated = {"a.jsonl": b'{"v": 9}\n', "b.jsonl": b'{"v": 8}\n'}

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "get_contents", side_effect=_fake_remote(ds, mutate=mutated)),
        patch.object(lfs, "verify_lfs_rules", return_value=True),
    ):
        code, _out, _err = _run_cli(
            ["verify", str(ds), "--repo-id", "Owner/repo", "--workers", str(workers)]
        )

    assert code == VerificationError.exit_code == 20


@pytest.mark.parametrize("workers", [1, 4])
def test_verify_cli_passes_with_matching_sha_on_custom_branch(
    tmp_path: Path, workers: int
) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a.jsonl").write_bytes(b'{"v": 1}\n')
    (ds / "b.jsonl").write_bytes(b'{"v": 2}\n')
    seen_branches: list[str] = []

    def fake_get(
        _repo_id: str, path: str, _token: str, branch: str = "master"
    ) -> dict[str, object]:
        seen_branches.append(branch)
        data = ds.joinpath(path).read_bytes()
        return {"sha": client.git_blob_sha(data), "size": len(data), "is_lfs": False, "content": ""}

    with (
        patch.object(config, "token_from_env", return_value="tok"),
        patch.object(client, "get_contents", side_effect=fake_get),
        patch.object(lfs, "verify_lfs_rules", return_value=True),
    ):
        code, _out, _err = _run_cli(
            [
                "verify",
                str(ds),
                "--repo-id",
                "Owner/repo",
                "--branch",
                "dev",
                "--workers",
                str(workers),
            ]
        )

    assert code == 0
    assert seen_branches
    assert set(seen_branches) == {"dev"}


@pytest.mark.parametrize("workers", [1, 3])
@pytest.mark.parametrize(
    "remote_info",
    [
        {"size": 8, "is_lfs": False, "content": ""},
        {"sha": "", "size": 8, "is_lfs": False, "content": ""},
    ],
)
def test_verify_files_fails_when_remote_sha_missing(
    tmp_path: Path, workers: int, remote_info: dict[str, object]
) -> None:
    data = b'{"v": 1}\n'
    local = tmp_path / "a.jsonl"
    local.write_bytes(data)
    expected_sizes = {"a.jsonl": len(data)}
    expected_shas = {"a.jsonl": client.git_blob_sha(data)}
    files = [(local, "a.jsonl")] if workers == 1 else [(local, "a.jsonl"), (local, "a.jsonl")]

    with patch.object(client, "get_contents", return_value=remote_info):
        failures = inspector.verify_files(
            "Owner/repo",
            files,
            "tok",
            expected_sizes=expected_sizes,
            expected_shas=expected_shas,
            workers=workers,
        )

    assert failures == len(files)


def test_compute_expected_file_digests_reuses_cache_file(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    data = b'{"v": 1}\n'
    local = ds / "a.jsonl"
    local.write_bytes(data)
    cache_file = tmp_path / "digest.db"

    sizes, shas = inspector.compute_expected_file_digests(
        [(local, "a.jsonl")], cache_file=cache_file, dataset_root=ds
    )
    assert sizes == {"a.jsonl": len(data)}
    assert shas == {"a.jsonl": client.git_blob_sha(data)}
    assert cache_file.is_file()

    # A warm cache must answer from LocalDigestCache without re-reading the file bytes.
    with patch.object(
        receipt, "dual_hash_file", side_effect=AssertionError("cache should be reused")
    ):
        sizes2, shas2 = inspector.compute_expected_file_digests(
            [(local, "a.jsonl")], cache_file=cache_file, dataset_root=ds
        )
    assert (sizes2, shas2) == (sizes, shas)


def test_generate_card_and_init_card_exclude_files(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "a_ignore.jsonl").write_text(
        '{"secret": "IGNORE_SAMPLE_TEXT"}\n', encoding="utf-8"
    )
    (ds / "b_keep.jsonl").write_text('{"keep": "KEEP_SAMPLE_TEXT"}\n', encoding="utf-8")

    unfiltered = inspector.generate_dataset_card(ds, repo_id="Owner/ds")
    assert "a_ignore.jsonl" in unfiltered
    assert "IGNORE_SAMPLE_TEXT" in unfiltered

    filtered = inspector.generate_dataset_card(ds, excludes=["a_ignore.jsonl"])
    assert "a_ignore.jsonl" not in filtered
    assert "IGNORE_SAMPLE_TEXT" not in filtered
    assert "b_keep.jsonl" in filtered

    out_path = tmp_path / "README.md"
    code, _out, _err = _run_cli(
        [
            "init-card",
            str(ds),
            "--repo-id",
            "Owner/ds",
            "--output",
            str(out_path),
            "--exclude",
            "a_ignore.jsonl",
        ]
    )
    assert code == 0
    written = out_path.read_text(encoding="utf-8")
    assert "a_ignore.jsonl" not in written
    assert "IGNORE_SAMPLE_TEXT" not in written
    assert "b_keep.jsonl" in written


def test_generate_dataset_card_respects_guardignore(tmp_path: Path) -> None:
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / ".guardignore").write_text("*.hidden.jsonl\n", encoding="utf-8")
    (ds / "secret.hidden.jsonl").write_text(
        '{"secret": "HIDDEN_MARKER"}\n', encoding="utf-8"
    )
    (ds / "public.jsonl").write_text('{"public": "PUBLIC_MARKER"}\n', encoding="utf-8")

    card = inspector.generate_dataset_card(ds)

    assert "secret.hidden.jsonl" not in card
    assert "HIDDEN_MARKER" not in card
    assert "public.jsonl" in card
    assert "PUBLIC_MARKER" in card


def test_count_rows_and_sample_streams_jsonl_and_csv_without_read_bytes(
    tmp_path: Path,
) -> None:
    jsonl = tmp_path / "data.jsonl"
    jsonl.write_bytes(b'\xef\xbb\xbf{"a": 1}\n{"a": 2}\n\n{"a": 3}\n')
    csv_file = tmp_path / "data.csv"
    csv_file.write_text(
        'name,note\n"alice","line1\nline2"\n"bob","x"\n', encoding="utf-8"
    )

    with patch.object(
        Path, "read_bytes", side_effect=AssertionError("read_bytes must not be used")
    ):
        rows, sample = inspector._count_rows_and_sample(jsonl, ".jsonl")
        csv_rows, csv_sample = inspector._count_rows_and_sample(csv_file, ".csv")

    assert rows == "3"
    assert sample == {"a": 1}
    # RFC-4180 quoted newline spans one logical record: header + 2 data rows.
    assert csv_rows == "2"
    assert csv_sample is None


def test_count_rows_and_sample_streams_jsonl_gz(tmp_path: Path) -> None:
    archive = tmp_path / "data.jsonl.gz"
    with gzip.open(archive, "wt", encoding="utf-8") as handle:
        handle.write('{"a": 1}\n{"a": 2}\n')

    with patch.object(
        Path, "read_bytes", side_effect=AssertionError("read_bytes must not be used")
    ):
        rows, sample = inspector._count_rows_and_sample(archive, ".gz")

    assert rows == "2"
    assert sample == {"a": 1}


def test_count_rows_and_sample_skips_oversized_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    big = tmp_path / "data.json"
    big.write_text('[{"a": 1}]', encoding="utf-8")
    monkeypatch.setattr(inspector, "_JSON_INLINE_PARSE_LIMIT_BYTES", 0)

    assert inspector._count_rows_and_sample(big, ".json") == ("-", None)
