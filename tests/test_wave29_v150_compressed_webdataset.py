"""v1.5.0 zero-dependency streaming ``.jsonl.gz`` and WebDataset ``.tar`` support."""

from __future__ import annotations

import gzip
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from aistudio_dataset_guard import archives, profiler, security, snapshot
from aistudio_dataset_guard.exceptions import PreflightError

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
JPEG_BYTES = b"\xff\xd8\xff\xe0" + b"\x00" * 16
LEAKED_TOKEN = "ghp_" + "a" * 30
LEAKED_EMAIL = "someone@example.com"
VALID_CN_ID = "11010519491231002X"
INVALID_CN_ID = "110105194912310021"
LFS_POINTER = (
    b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"0" * 64 + b"\nsize 123\n"
)


def _bind(path: Path) -> Path:
    bound = {
        repo_path: local_path
        for local_path, repo_path in snapshot.iter_files(
            snapshot.validate_local_upload_root(path.parent)
        )
    }
    return bound[path.name]


def _write_gzip(path: Path, payload: bytes) -> Path:
    path.write_bytes(gzip.compress(payload))
    return path


def _write_jsonl_gz(path: Path, records: list[Any]) -> Path:
    return _write_gzip(path, "".join(json.dumps(rec) + "\n" for rec in records).encode("utf-8"))


def _member(name: str, data: bytes = b"") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info, data


def _link_member(name: str, target: str, *, hard: bool = False) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE if hard else tarfile.SYMTYPE
    info.linkname = target
    return info, b""


def _sample(prefix: str, *, text: bytes = b"a cat", json_data: bytes = b'{"id": 1}') -> list[Any]:
    return [
        _member(f"{prefix}.png", PNG_BYTES),
        _member(f"{prefix}.json", json_data),
        _member(f"{prefix}.txt", text),
    ]


def _write_tar(path: Path, members: list[Any], *, compress: bool = False) -> Path:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for info, data in members:
            archive.addfile(info, io.BytesIO(data))
    payload = raw.getvalue()
    path.write_bytes(gzip.compress(payload) if compress else payload)
    return path


def _codes(findings: list[Any]) -> list[str]:
    return [finding.code for finding in findings]


# --------------------------------------------------------------------------- format detection


@pytest.mark.parametrize(
    ("name", "jsonl", "tar"),
    [
        ("data.JSONL.GZ", True, False),
        ("data.jsonl.gz", True, False),
        ("data.jsonl", False, False),
        ("shard.tar", False, True),
        ("shard.TAR.GZ", False, True),
        ("shard.Tgz", False, True),
        ("shard.tar.bz2", False, False),
        ("shard.gz", False, False),
    ],
)
def test_format_detection_helpers_match_extensions_case_insensitively(
    name: str, jsonl: bool, tar: bool
) -> None:
    assert archives.is_compressed_jsonl(name) is jsonl
    assert archives.is_compressed_jsonl(Path("dir") / name) is jsonl
    assert archives.is_webdataset_tar(name) is tar
    assert archives.is_webdataset_tar(Path("dir") / name) is tar


# --------------------------------------------------------------------------- .jsonl.gz: inspect


def test_inspect_compressed_jsonl_valid_file_has_no_findings(tmp_path: Path) -> None:
    src = _write_jsonl_gz(tmp_path / "ok.jsonl.gz", [{"text": "hello"}, {"text": "world"}])

    assert archives.inspect_compressed_jsonl(_bind(src), "ok.jsonl.gz") == []


@pytest.mark.parametrize("payload", [b"plain text, not gzip", gzip.compress(b'{"a": 1}\n')[:10]])
def test_inspect_compressed_jsonl_reports_corrupt_gzip(tmp_path: Path, payload: bytes) -> None:
    src = tmp_path / "corrupt.jsonl.gz"
    src.write_bytes(payload)

    findings = archives.inspect_compressed_jsonl(_bind(src), "corrupt.jsonl.gz")

    assert _codes(findings) == ["corrupt_gzip"]
    assert findings[0].severity == "error"
    assert findings[0].path == "corrupt.jsonl.gz"


def test_inspect_compressed_jsonl_reports_invalid_json_line(tmp_path: Path) -> None:
    src = _write_gzip(tmp_path / "bad.jsonl.gz", b'{"a": 1}\nnot json\n{"a": 3}\n')

    findings = archives.inspect_compressed_jsonl(_bind(src), "bad.jsonl.gz")

    assert _codes(findings) == ["invalid_jsonl"]
    assert findings[0].severity == "error"
    assert "at line 2" in findings[0].message


def test_inspect_compressed_jsonl_warns_on_exact_duplicate_lines(tmp_path: Path) -> None:
    src = _write_gzip(tmp_path / "dup.jsonl.gz", b'{"a": 1}\n{"a": 1}\n{"a": 2}\n{"a": 1}\n')

    findings = archives.inspect_compressed_jsonl(_bind(src), "dup.jsonl.gz")

    assert _codes(findings) == ["duplicate_jsonl_lines"]
    assert findings[0].severity == "warning"
    assert "2 exact duplicate line(s)" in findings[0].message


def test_inspect_compressed_jsonl_reports_empty_file(tmp_path: Path) -> None:
    src = _write_gzip(tmp_path / "empty.jsonl.gz", b"")

    findings = archives.inspect_compressed_jsonl(_bind(src), "empty.jsonl.gz")

    assert _codes(findings) == ["empty_jsonl"]
    assert findings[0].severity == "error"


def test_inspect_compressed_jsonl_reports_invalid_utf8(tmp_path: Path) -> None:
    src = _write_gzip(tmp_path / "utf8.jsonl.gz", b'{"a": 1}\n{"a": "\xff"}\nnot json\n')

    assert _codes(archives.inspect_compressed_jsonl(_bind(src), "utf8.jsonl.gz")) == [
        "invalid_utf8"
    ]


def test_inspect_compressed_jsonl_accepts_utf8_bom_and_blank_lines(tmp_path: Path) -> None:
    src = _write_gzip(tmp_path / "bom.jsonl.gz", b'\xef\xbb\xbf{"a": 1}\n\n{"a": 2}\n')

    assert archives.inspect_compressed_jsonl(_bind(src), "bom.jsonl.gz") == []


def test_inspect_compressed_jsonl_enforces_decompression_budget(tmp_path: Path) -> None:
    line = b'{"text": "hello world"}\n'
    src = _write_gzip(tmp_path / "big.jsonl.gz", line * 4)
    budget = len(line) * 2 + 1

    findings = archives.inspect_compressed_jsonl(
        _bind(src), "big.jsonl.gz", max_decompressed_bytes=budget
    )

    assert _codes(findings) == ["archive_bomb_limit"]
    assert findings[0].severity == "error"
    assert str(budget) in findings[0].message


# --------------------------------------------------------------------------- .jsonl.gz: profile


def test_profile_compressed_jsonl_matches_plain_jsonl_summary_shape(tmp_path: Path) -> None:
    records = [
        {"text": "hello world", "meta": {"n": 1}, "tags": ["a", "b"]},
        {"text": "你好世界", "meta": {"n": 2}, "tags": ["c"]},
        {"text": "hello world", "meta": {"n": 1}, "tags": ["a", "b"]},
    ]
    plain = tmp_path / "plain.jsonl"
    plain.write_bytes("".join(json.dumps(rec) + "\n" for rec in records).encode("utf-8"))
    src = _write_jsonl_gz(tmp_path / "data.jsonl.gz", records)

    profile = archives.profile_compressed_jsonl(_bind(src), "data.jsonl.gz")

    expected = profiler._profile_jsonl(plain)
    assert profile["format"] == "jsonl.gz"
    assert profile["truncated"] is False
    assert {k: v for k, v in profile.items() if k not in ("format", "truncated")} == {
        k: v for k, v in expected.items() if k != "format"
    }
    assert profile["records"] == 3
    assert profile["validRecords"] == 3
    assert profile["duplicates"] == 1
    assert profile["estimatedTokens"] > 0


def test_profile_compressed_jsonl_counts_invalid_and_cjk_records(tmp_path: Path) -> None:
    src = _write_gzip(
        tmp_path / "mixed.jsonl.gz", b'{"text": "\xe4\xbd\xa0\xe5\xa5\xbd"}\nnot json\n'
    )

    profile = archives.profile_compressed_jsonl(_bind(src), "mixed.jsonl.gz")

    assert profile["records"] == 2
    assert profile["validRecords"] == 1
    assert profile["invalidRecords"] == 1
    assert profile["estimatedTokens"] == 2
    assert profile["charLength"] == {"min": 2, "p50": 2, "p95": 2, "max": 2}


def test_profile_compressed_jsonl_raises_on_corrupt_gzip(tmp_path: Path) -> None:
    src = tmp_path / "corrupt.jsonl.gz"
    src.write_bytes(gzip.compress(b'{"a": 1}\n{"a": 2}\n')[:10])

    with pytest.raises(EOFError):
        archives.profile_compressed_jsonl(_bind(src), "corrupt.jsonl.gz")


def test_profile_compressed_jsonl_marks_truncated_when_budget_stops_reading(tmp_path: Path) -> None:
    src = _write_jsonl_gz(tmp_path / "big.jsonl.gz", [{"text": "hello world"}] * 4000)

    profile = archives.profile_compressed_jsonl(
        _bind(src), "big.jsonl.gz", max_decompressed_bytes=70_000
    )

    assert profile["truncated"] is True
    assert 0 < profile["records"] < 4000


# --------------------------------------------------------------------------- .jsonl.gz: scan


def test_scan_compressed_jsonl_detects_secrets_and_pii_with_masked_previews(tmp_path: Path) -> None:
    src = _write_jsonl_gz(
        tmp_path / "leak.jsonl.gz",
        [{"text": f"token {LEAKED_TOKEN}"}, {"text": "clean"}, {"text": f"mail {LEAKED_EMAIL}"}],
    )

    findings, counts = archives.scan_compressed_jsonl(_bind(src), "leak.jsonl.gz")

    assert [(f.code, f.severity, f.path) for f in findings] == [
        ("secret_github_token", "error", "leak.jsonl.gz"),
        ("pii_email", "warning", "leak.jsonl.gz"),
    ]
    assert "line 1" in findings[0].message
    assert "line 3" in findings[1].message
    assert LEAKED_TOKEN not in findings[0].message
    assert "ghp...aa" in findings[0].message
    assert counts == {"secret_github_token": 1, "pii_email": 1}


def test_scan_compressed_jsonl_respects_rule_validators_and_custom_rules(tmp_path: Path) -> None:
    src = _write_jsonl_gz(
        tmp_path / "ids.jsonl.gz",
        [{"id": VALID_CN_ID}, {"id": INVALID_CN_ID}, {"text": LEAKED_TOKEN}],
    )
    bound = _bind(src)

    findings, counts = archives.scan_compressed_jsonl(bound, "ids.jsonl.gz")

    assert counts == {"pii_cn_id_card": 1, "secret_github_token": 1}
    by_code = {finding.code: finding.message for finding in findings}
    assert "line 1" in by_code["pii_cn_id_card"]
    assert "line 3" in by_code["secret_github_token"]

    only_email = next(rule for rule in security.DEFAULT_RULES if rule.rule_id == "pii_email")
    assert archives.scan_compressed_jsonl(bound, "ids.jsonl.gz", rules=(only_email,)) == ([], {})
    assert archives.scan_compressed_jsonl(bound, "ids.jsonl.gz", rules=()) == ([], {})


def test_scan_compressed_jsonl_stops_reading_at_decompression_budget(tmp_path: Path) -> None:
    padding = b'{"text": "padding padding padding"}\n' * 10
    src = _write_gzip(
        tmp_path / "bomb.jsonl.gz", padding + f'{{"text": "{LEAKED_TOKEN}"}}\n'.encode()
    )

    findings, counts = archives.scan_compressed_jsonl(
        _bind(src), "bomb.jsonl.gz", max_decompressed_bytes=100
    )

    assert _codes(findings) == ["archive_bomb_limit"]
    assert counts == {}


def test_scan_compressed_jsonl_reports_corrupt_gzip(tmp_path: Path) -> None:
    src = _write_gzip(tmp_path / "corrupt.jsonl.gz", f'{{"text": "{LEAKED_TOKEN}"}}\n'.encode())
    src.write_bytes(src.read_bytes()[:12])

    findings, counts = archives.scan_compressed_jsonl(_bind(src), "corrupt.jsonl.gz")

    assert _codes(findings) == ["corrupt_gzip"]
    assert counts == {}


def test_compressed_jsonl_rejects_symlink_archive_path(tmp_path: Path) -> None:
    src = _write_jsonl_gz(tmp_path / "real.jsonl.gz", [{"text": "hello"}])
    link = tmp_path / "link.jsonl.gz"
    try:
        link.symlink_to(src)
    except OSError:
        pytest.skip("file symlinks are unavailable on this platform")

    with pytest.raises(PreflightError):
        archives.inspect_compressed_jsonl(
            snapshot.validate_local_upload_file(link), "link.jsonl.gz"
        )


# --------------------------------------------------------------------------- tar: inspect


@pytest.mark.parametrize("compress", [False, True])
def test_inspect_webdataset_tar_valid_paired_samples_have_no_findings(
    tmp_path: Path, compress: bool
) -> None:
    name = "shard.tar.gz" if compress else "shard.tar"
    members = [m for key in ("dir/00001", "dir/00002", "dir/00003") for m in _sample(key)]
    src = _write_tar(tmp_path / name, members, compress=compress)

    assert archives.inspect_webdataset_tar(_bind(src), name) == []


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("garbage.tar", b"not a tar archive at all" * 64),
        ("empty.tar", b""),
        ("truncated.tar", b"truncated"),
        ("plain.tgz", b"plain bytes where gzip was expected"),
    ],
)
def test_inspect_webdataset_tar_reports_corrupt_tar(
    tmp_path: Path, name: str, payload: bytes
) -> None:
    src = tmp_path / name
    src.write_bytes(payload)

    findings = archives.inspect_webdataset_tar(_bind(src), name)

    assert _codes(findings) == ["corrupt_tar"]
    assert findings[0].severity == "error"
    assert findings[0].path == name


@pytest.mark.parametrize("compress", [False, True])
def test_inspect_webdataset_tar_reports_truncated_member_data(
    tmp_path: Path, compress: bool
) -> None:
    name = "truncated.tar.gz" if compress else "truncated.tar"
    src = _write_tar(
        tmp_path / name,
        [_member("00001.json", b'{"text": "' + b"x" * 1000)] + _sample("00002"),
        compress=compress,
    )
    inner = gzip.decompress(src.read_bytes()) if compress else src.read_bytes()
    # tarfile only reports truncation when missing member payload bytes are read, so cut inside payload.
    truncated = inner[: 512 + 500]
    src.write_bytes(gzip.compress(truncated) if compress else truncated)

    assert _codes(archives.inspect_webdataset_tar(_bind(src), name)) == ["corrupt_tar"]
    with pytest.raises(tarfile.TarError):
        archives.profile_webdataset_tar(_bind(src), name)


@pytest.mark.parametrize(
    "member_name",
    [
        "../evil.txt",
        "..\\evil.txt",
        "/etc/evil.txt",
        "C:\\evil.txt",
        "c:evil.txt",
        "dir/../../evil.txt",
    ],
)
def test_inspect_webdataset_tar_rejects_path_traversal_members(
    tmp_path: Path, member_name: str
) -> None:
    src = _write_tar(tmp_path / "evil.tar", _sample("00001") + [_member(member_name, b"payload")])

    findings = archives.inspect_webdataset_tar(_bind(src), "evil.tar")

    assert _codes(findings) == ["tar_unsafe_member"]
    assert findings[0].severity == "error"
    assert member_name in findings[0].message


@pytest.mark.parametrize("hard", [False, True])
def test_inspect_webdataset_tar_rejects_link_members(tmp_path: Path, hard: bool) -> None:
    src = _write_tar(
        tmp_path / "links.tar",
        _sample("00001") + [_link_member("00002.txt", "/etc/passwd", hard=hard)],
    )

    findings = archives.inspect_webdataset_tar(_bind(src), "links.tar")

    assert _codes(findings) == ["tar_unsafe_member"]
    assert "00002.txt" in findings[0].message


def test_inspect_webdataset_tar_rejects_device_and_fifo_members(tmp_path: Path) -> None:
    fifo = tarfile.TarInfo("pipe")
    fifo.type = tarfile.FIFOTYPE
    device = tarfile.TarInfo("dev")
    device.type = tarfile.CHRTYPE
    device.devmajor = 1
    device.devminor = 3
    src = _write_tar(tmp_path / "special.tar", _sample("00001") + [(fifo, b""), (device, b"")])

    assert _codes(archives.inspect_webdataset_tar(_bind(src), "special.tar")) == [
        "tar_unsafe_member",
        "tar_unsafe_member",
    ]


def test_inspect_webdataset_tar_accepts_directory_members(tmp_path: Path) -> None:
    directory = tarfile.TarInfo("dir/")
    directory.type = tarfile.DIRTYPE
    src = _write_tar(tmp_path / "dirs.tar", [(directory, b"")] + _sample("dir/00001"))

    assert archives.inspect_webdataset_tar(_bind(src), "dirs.tar") == []


@pytest.mark.parametrize("member_name", ["00002.txt", "00002.png", "00002.bin"])
def test_inspect_webdataset_tar_reports_lfs_pointer_members(
    tmp_path: Path, member_name: str
) -> None:
    src = _write_tar(tmp_path / "lfs.tar", _sample("00001") + [_member(member_name, LFS_POINTER)])

    findings = archives.inspect_webdataset_tar(_bind(src), "lfs.tar")

    assert _codes(findings) == ["tar_lfs_pointer"]
    assert findings[0].severity == "error"
    assert member_name in findings[0].message


@pytest.mark.parametrize(
    ("member_name", "data"),
    [("00002.png", b"\x89PNG"), ("00002.jpg", PNG_BYTES), ("00002.mp4", b"\x00" * 32)],
)
def test_inspect_webdataset_tar_reports_corrupt_media_magic(
    tmp_path: Path, member_name: str, data: bytes
) -> None:
    src = _write_tar(tmp_path / "media.tar", _sample("00001") + [_member(member_name, data)])

    findings = archives.inspect_webdataset_tar(_bind(src), "media.tar")

    assert _codes(findings) == ["tar_corrupt_media"]
    assert findings[0].severity == "error"
    extension = Path(member_name).suffix
    assert extension in findings[0].message


def test_inspect_webdataset_tar_accepts_valid_media_magic(tmp_path: Path) -> None:
    src = _write_tar(
        tmp_path / "media.tar",
        _sample("00001")
        + [
            _member("00001.jpg", JPEG_BYTES),
            _member("00001.mp4", b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 8),
        ],
    )

    assert archives.inspect_webdataset_tar(_bind(src), "media.tar") == []


@pytest.mark.parametrize("payload", [b"{nope", b'{"a": "\xff"}', b'{"a": 1,}'])
def test_inspect_webdataset_tar_reports_invalid_json_members(
    tmp_path: Path, payload: bytes
) -> None:
    src = _write_tar(tmp_path / "json.tar", _sample("00001", json_data=payload))

    findings = archives.inspect_webdataset_tar(_bind(src), "json.tar")

    assert _codes(findings) == ["tar_invalid_json"]
    assert findings[0].severity == "error"
    assert "00001.json" in findings[0].message


def test_inspect_webdataset_tar_warns_on_empty_members(tmp_path: Path) -> None:
    src = _write_tar(
        tmp_path / "empty.tar", _sample("00001") + [_member("00002.png", b""), _member("00002.txt")]
    )

    findings = archives.inspect_webdataset_tar(_bind(src), "empty.tar")

    assert _codes(findings) == ["tar_empty_member", "tar_empty_member"]
    assert all(finding.severity == "warning" for finding in findings)


def test_inspect_webdataset_tar_warns_once_on_incomplete_samples(tmp_path: Path) -> None:
    members = [m for key in ("00001", "00002", "00003") for m in _sample(key)]
    members += [_member("00004.png", PNG_BYTES), _member("00004.json", b"{}")]
    src = _write_tar(tmp_path / "partial.tar", members)

    findings = archives.inspect_webdataset_tar(_bind(src), "partial.tar")

    assert _codes(findings) == ["webdataset_incomplete_samples"]
    assert findings[0].severity == "warning"
    assert "1 of 4" in findings[0].message
    assert ".txt" in findings[0].message
    assert "00004" in findings[0].message


def test_inspect_webdataset_tar_skips_incomplete_warning_without_modal_majority(
    tmp_path: Path,
) -> None:
    members = _sample("00001") + [_member("00002.png", PNG_BYTES), _member("00003.json", b"{}")]
    src = _write_tar(tmp_path / "mixed.tar", members)

    assert archives.inspect_webdataset_tar(_bind(src), "mixed.tar") == []


def test_inspect_webdataset_tar_enforces_member_count_limit(tmp_path: Path) -> None:
    members = [m for key in ("00001", "00002") for m in _sample(key)] + [
        _member("00003.png", b"broken")
    ]
    src = _write_tar(tmp_path / "many.tar", members)

    findings = archives.inspect_webdataset_tar(_bind(src), "many.tar", max_members=4)

    assert _codes(findings) == ["archive_member_limit"]
    assert findings[0].severity == "error"
    assert "4" in findings[0].message


def test_inspect_webdataset_tar_enforces_decompression_budget(tmp_path: Path) -> None:
    src = _write_tar(tmp_path / "big.tar", _sample("00001") + _sample("00002"))

    findings = archives.inspect_webdataset_tar(_bind(src), "big.tar", max_decompressed_bytes=64)

    assert _codes(findings) == ["archive_bomb_limit"]
    assert findings[0].severity == "error"
    assert "64" in findings[0].message


def test_inspect_webdataset_tar_caps_findings_but_keeps_limit_findings(tmp_path: Path) -> None:
    members = [_member(f"{i:05d}.png", b"broken") for i in range(60)]
    src = _write_tar(tmp_path / "cap.tar", members)

    findings = archives.inspect_webdataset_tar(_bind(src), "cap.tar", max_members=55)

    assert len(findings) == archives.MAX_FINDINGS_PER_ARCHIVE
    assert findings[0].code == "archive_member_limit"
    assert _codes(findings[1:]) == ["tar_corrupt_media"] * (archives.MAX_FINDINGS_PER_ARCHIVE - 1)
    assert (
        len(archives.inspect_webdataset_tar(_bind(src), "cap.tar"))
        == archives.MAX_FINDINGS_PER_ARCHIVE
    )


# --------------------------------------------------------------------------- tar: profile


@pytest.mark.parametrize("compress", [False, True])
def test_profile_webdataset_tar_summarizes_samples(tmp_path: Path, compress: bool) -> None:
    name = "shard.tgz" if compress else "shard.tar"
    members = [
        _member("dir/00001.png", PNG_BYTES),
        _member("dir/00001.json", b'{"caption": "a cat"}'),
        _member("dir/00001.txt", b"a cat"),
        _member("dir/00002.png", PNG_BYTES),
        _member("dir/00002.txt", b""),
        _member("README.md", b"notes"),
    ]
    src = _write_tar(tmp_path / name, members, compress=compress)

    profile = archives.profile_webdataset_tar(_bind(src), name)

    assert profile == {
        "format": "webdataset",
        "memberCount": 6,
        "sampleCount": 3,
        "totalUncompressedBytes": 2 * len(PNG_BYTES)
        + len(b'{"caption": "a cat"}')
        + len(b"a cat")
        + len(b"notes"),
        "extensions": {".png": 2, ".txt": 2, ".json": 1, ".md": 1},
        "estimatedTokens": profiler._estimate_tokens('{"caption": "a cat"}')
        + profiler._estimate_tokens("a cat"),
        "truncated": False,
    }


def test_profile_webdataset_tar_marks_truncated_when_limits_stop_reading(tmp_path: Path) -> None:
    src = _write_tar(tmp_path / "big.tar", _sample("00001") + _sample("00002"))

    budget = archives.profile_webdataset_tar(_bind(src), "big.tar", max_decompressed_bytes=10)
    members = archives.profile_webdataset_tar(_bind(src), "big.tar", max_members=1)

    assert budget["truncated"] is True
    assert budget["memberCount"] == 1
    assert budget["sampleCount"] == 0
    assert budget["totalUncompressedBytes"] == 0
    assert members["truncated"] is True
    assert members["memberCount"] == 2
    assert members["sampleCount"] == 1


def test_profile_webdataset_tar_raises_on_corrupt_tar(tmp_path: Path) -> None:
    src = tmp_path / "corrupt.tar"
    src.write_bytes(b"garbage" * 32)

    with pytest.raises(tarfile.TarError):
        archives.profile_webdataset_tar(_bind(src), "corrupt.tar")


# --------------------------------------------------------------------------- tar: scan


def test_scan_webdataset_tar_scans_text_members_only(tmp_path: Path) -> None:
    members = [
        _member("00001.txt", f"token {LEAKED_TOKEN}\nclean\n".encode()),
        _member("00001.json", f'{{"mail": "{LEAKED_EMAIL}"}}'.encode()),
        _member("00001.caption", LEAKED_TOKEN.encode()),
        _member("00002.yaml", f"id: {VALID_CN_ID}\n".encode()),
        _member("00002.png", LEAKED_TOKEN.encode()),
        _member("00002.bin", LEAKED_TOKEN.encode()),
    ]
    src = _write_tar(tmp_path / "leak.tar.gz", members, compress=True)

    findings, counts = archives.scan_webdataset_tar(_bind(src), "leak.tar.gz")

    assert [(f.code, f.path) for f in findings] == [
        ("secret_github_token", "leak.tar.gz::00001.txt"),
        ("pii_email", "leak.tar.gz::00001.json"),
        ("secret_github_token", "leak.tar.gz::00001.caption"),
        ("pii_cn_id_card", "leak.tar.gz::00002.yaml"),
    ]
    assert "line 1" in findings[0].message
    assert "line 3" not in findings[0].message
    assert all(LEAKED_TOKEN not in f.message for f in findings)
    assert counts == {"secret_github_token": 2, "pii_email": 1, "pii_cn_id_card": 1}
    assert archives.scan_webdataset_tar(_bind(src), "leak.tar.gz", rules=()) == ([], {})


def test_scan_webdataset_tar_reports_unsafe_members_and_corruption(tmp_path: Path) -> None:
    src = _write_tar(tmp_path / "evil.tar", [_member("../evil.txt", LEAKED_TOKEN.encode())])
    corrupt = tmp_path / "corrupt.tar"
    corrupt.write_bytes(b"garbage" * 32)

    findings, counts = archives.scan_webdataset_tar(_bind(src), "evil.tar")

    assert _codes(findings) == ["tar_unsafe_member"]
    assert counts == {}
    corrupt_findings, corrupt_counts = archives.scan_webdataset_tar(_bind(corrupt), "corrupt.tar")
    assert _codes(corrupt_findings) == ["corrupt_tar"]
    assert corrupt_counts == {}

    truncated = _write_tar(
        tmp_path / "truncated.tar", [_member("00001.txt", LEAKED_TOKEN.encode() * 40)]
    )
    truncated.write_bytes(truncated.read_bytes()[: 512 + 100])
    truncated_findings, _ = archives.scan_webdataset_tar(_bind(truncated), "truncated.tar")
    assert _codes(truncated_findings) == ["corrupt_tar"]


def test_webdataset_tar_rejects_symlink_archive_path(tmp_path: Path) -> None:
    src = _write_tar(tmp_path / "real.tar", _sample("00001"))
    link = tmp_path / "link.tar"
    try:
        link.symlink_to(src)
    except OSError:
        pytest.skip("file symlinks are unavailable on this platform")

    with pytest.raises(PreflightError):
        archives.inspect_webdataset_tar(snapshot.validate_local_upload_file(link), "link.tar")
