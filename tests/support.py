"""Shared helpers for the archguard test suite."""

from __future__ import annotations

import contextlib
import io
import stat
import struct
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from archguard.cli import main
from archguard.model import Finding

ROOT = Path(__file__).resolve().parent.parent
ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def run_cli(*args: str) -> Tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
    except SystemExit as exc:
        value = exc.code
        code = value if isinstance(value, int) else (0 if value is None else 2)
    return code, out.getvalue(), err.getvalue()


def _patch_zip(
    data: bytes,
    name: str,
    *,
    occurrence: int = 0,
    flag: Optional[int] = None,
    method: Optional[int] = None,
) -> bytes:
    """Set flag bits and/or compression method on one central and local entry header."""

    buf = bytearray(data)
    target = name.encode("utf-8")
    position = 0
    seen = 0
    while True:
        central = buf.find(b"PK\x01\x02", position)
        if central < 0:
            break
        name_len = struct.unpack_from("<H", buf, central + 28)[0]
        extra_len = struct.unpack_from("<H", buf, central + 30)[0]
        comment_len = struct.unpack_from("<H", buf, central + 32)[0]
        entry_name = bytes(buf[central + 46 : central + 46 + name_len])
        if entry_name == target:
            if seen == occurrence:
                local = struct.unpack_from("<I", buf, central + 42)[0]
                if flag is not None:
                    buf[central + 8] |= flag
                    buf[local + 6] |= flag
                if method is not None:
                    struct.pack_into("<H", buf, central + 10, method)
                    struct.pack_into("<H", buf, local + 8, method)
                return bytes(buf)
            seen += 1
        position = central + 46 + name_len + extra_len + comment_len
    raise ValueError("zip entry {!r} not found".format(name))


def make_zip(
    path: Path,
    members: Sequence[Dict[str, Any]],
    *,
    compression: int = zipfile.ZIP_STORED,
) -> Path:
    """Create a zip archive from member dictionaries for tests.

    Each member supports ``name``, ``data``, ``mode`` (full st_mode bits),
    ``flag`` (OR-ed into general-purpose flags), and ``patch_method``
    (overwrites the recorded compression method after writing).
    """

    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Duplicate name", category=UserWarning)
        with zipfile.ZipFile(str(path), "w", compression) as archive:
            for member in members:
                name = member["name"]
                data = member.get("data", b"")
                if "mode" in member:
                    mode = member["mode"]
                elif name.endswith("/"):
                    mode = stat.S_IFDIR | 0o755
                else:
                    mode = stat.S_IFREG | 0o644
                info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
                info.compress_type = compression
                info.create_system = 3
                info.external_attr = mode << 16
                archive.writestr(info, data)
    raw = path.read_bytes()
    for member in members:
        flag = member.get("flag")
        method = member.get("patch_method")
        if flag is None and method is None:
            continue
        raw = _patch_zip(raw, member["name"], flag=flag, method=method)
    if raw != path.read_bytes():
        path.write_bytes(raw)
    return path


def make_tar(
    path: Path,
    members: Sequence[Dict[str, Any]],
    *,
    mode: str = "w",
) -> Path:
    """Create a tar archive from member dictionaries for tests."""

    with tarfile.open(str(path), mode, format=tarfile.USTAR_FORMAT) as archive:
        for member in members:
            info = tarfile.TarInfo(member["name"])
            kind = member.get("type", tarfile.REGTYPE)
            data = member.get("data", b"")
            info.type = kind
            info.mode = member.get("mode", 0o644)
            info.mtime = member.get("mtime", 0)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.linkname = member.get("linkname", "")
            info.devmajor = member.get("devmajor", 0)
            info.devminor = member.get("devminor", 0)
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                if data:
                    archive.addfile(info, io.BytesIO(data))
                else:
                    archive.addfile(info)
            else:
                info.size = 0
                archive.addfile(info)
    return path


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory(prefix="archguard-test-")
        self.addCleanup(self._tempdir.cleanup)
        self.tmp = Path(self._tempdir.name)

    def zip_path(
        self, members: Sequence[Dict[str, Any]], name: str = "test.zip", **kwargs: Any
    ) -> Path:
        return make_zip(self.tmp / name, members, **kwargs)

    def tar_path(
        self, members: Sequence[Dict[str, Any]], name: str = "test.tar", **kwargs: Any
    ) -> Path:
        return make_tar(self.tmp / name, members, **kwargs)


def codes(findings: List[Finding]) -> List[str]:
    return [finding.code for finding in findings]


def entries(findings: List[Finding]) -> List[Optional[str]]:
    return [finding.entry for finding in findings]
