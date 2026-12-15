#!/usr/bin/env python3
"""Write the synthetic archguard example archives deterministically.

Usage:
    python tools/make_demo.py           # write examples/
    python tools/make_demo.py --check   # fail if examples/ differs from the generator
"""

from __future__ import annotations

import argparse
import io
import stat
import struct
import sys
import tarfile
import warnings
import zipfile
from pathlib import Path
from typing import Callable, Dict, Optional

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples"
ZIP_DATE = (2026, 1, 1, 0, 0, 0)
TAR_MTIME = 0


def _zip_file(archive: zipfile.ZipFile, name: str, data: bytes, mode: int = 0o644) -> None:
    info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | mode) << 16
    archive.writestr(info, data)


def _zip_link(archive: zipfile.ZipFile, name: str, target: str) -> None:
    info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    archive.writestr(info, target.encode("utf-8"))


def _zip_directory(archive: zipfile.ZipFile, name: str) -> None:
    info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = (stat.S_IFDIR | 0o755) << 16
    archive.writestr(info, b"")


def _patch_zip_fields(
    data: bytes,
    name: str,
    *,
    flag: Optional[int] = None,
    method: Optional[int] = None,
) -> bytes:
    """Set general-purpose flag bits and/or the compression method for one entry."""

    buf = bytearray(data)
    target = name.encode("utf-8")
    position = 0
    found = False
    while True:
        central = buf.find(b"PK\x01\x02", position)
        if central < 0:
            break
        name_len = struct.unpack_from("<H", buf, central + 28)[0]
        extra_len = struct.unpack_from("<H", buf, central + 30)[0]
        comment_len = struct.unpack_from("<H", buf, central + 32)[0]
        entry_name = bytes(buf[central + 46 : central + 46 + name_len])
        local = struct.unpack_from("<I", buf, central + 42)[0]
        if entry_name == target:
            if flag is not None:
                buf[central + 8] |= flag
                buf[local + 6] |= flag
            if method is not None:
                struct.pack_into("<H", buf, central + 10, method)
                struct.pack_into("<H", buf, local + 8, method)
            found = True
        position = central + 46 + name_len + extra_len + comment_len
    if not found:
        raise RuntimeError("zip entry {!r} was not generated".format(name))
    return bytes(buf)


def build_unsafe_zip() -> bytes:
    """Zip with traversal, absolute path, duplicate, setuid, link, encrypted and legacy entries."""

    buf = io.BytesIO()
    with warnings.catch_warnings():
        # The duplicate entry is deliberate; zipfile warns when a name repeats.
        warnings.filterwarnings("ignore", message="Duplicate name", category=UserWarning)
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
            _zip_file(archive, "../outside.txt", b"outside\n")
            _zip_file(archive, "/etc/passwd", b"root:x:0:0\n")
            _zip_file(archive, "docs/readme.txt", b"read me\n")
            _zip_file(archive, "docs/readme.txt", b"duplicate\n")
            _zip_file(archive, "bin/run.sh", b"#!/bin/sh\n", mode=0o4755)
            _zip_link(archive, "link", "../../etc/shadow")
            _zip_file(archive, "encrypted.txt", b"ciphertext\n")
            _zip_file(archive, "legacy.bin", b"legacy method\n")
    data = _patch_zip_fields(buf.getvalue(), "encrypted.txt", flag=0x1)
    data = _patch_zip_fields(data, "legacy.bin", method=99)
    return data


def _tar_add(
    archive: tarfile.TarFile,
    name: str,
    *,
    data: bytes = b"",
    kind: bytes = tarfile.REGTYPE,
    mode: int = 0o644,
    linkname: str = "",
    devmajor: int = 0,
    devminor: int = 0,
) -> None:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.mtime = TAR_MTIME
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.linkname = linkname
    info.devmajor = devmajor
    info.devminor = devminor
    if kind == tarfile.REGTYPE:
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    else:
        info.size = 0
        archive.addfile(info)


def build_unsafe_tar() -> bytes:
    """Tar with traversal, absolute path, setuid, duplicate, symlink/hardlink and device."""

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        _tar_add(archive, "../escape.txt", data=b"outside\n")
        _tar_add(archive, "/root/.ssh/authorized_keys", data=b"synthetic key\n")
        _tar_add(archive, "bin/tool", data=b"#!/bin/sh\n", mode=0o4755)
        _tar_add(archive, "etc/app.conf", data=b"mode=test\n")
        _tar_add(archive, "etc/app.conf", data=b"mode=duplicate\n")
        _tar_add(archive, "link", kind=tarfile.SYMTYPE, mode=0o777, linkname="../outside")
        _tar_add(archive, "hard", kind=tarfile.LNKTYPE, linkname="/etc/passwd")
        _tar_add(
            archive,
            "dev/null",
            kind=tarfile.CHRTYPE,
            mode=0o600,
            devmajor=1,
            devminor=3,
        )
    return buf.getvalue()


def build_budget_zip() -> bytes:
    """Small clean zip used to demonstrate custom zip-bomb thresholds."""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
        _zip_file(archive, "data/a.txt", b"a" * 79 + b"\n")
        _zip_file(archive, "data/b.txt", b"b" * 79 + b"\n")
        _zip_file(archive, "data/c.txt", b"c" * 79 + b"\n")
    return buf.getvalue()


def build_clean_zip() -> bytes:
    """Clean stored zip with a directory, a text file and a Python file."""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
        _zip_directory(archive, "docs/")
        _zip_file(archive, "docs/readme.txt", b"archguard clean example\n")
        _zip_file(archive, "src/main.py", b"print('ok')\n", mode=0o755)
    return buf.getvalue()


GENERATORS: Dict[str, Callable[[], bytes]] = {
    "budget.zip": build_budget_zip,
    "clean.zip": build_clean_zip,
    "unsafe.tar": build_unsafe_tar,
    "unsafe.zip": build_unsafe_zip,
}


def generated() -> Dict[str, bytes]:
    return {name: generator() for name, generator in GENERATORS.items()}


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output directory")
    args = parser.parse_args(argv)
    out = Path(args.out)
    files = generated()
    if args.check:
        differences = []
        for name, data in sorted(files.items()):
            path = out / name
            if not path.is_file() or path.read_bytes() != data:
                differences.append(name)
        if differences:
            for name in differences:
                print("out of date: {}".format(out / name), file=sys.stderr)
            return 1
        print("{} is up to date ({} files)".format(out, len(files)))
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(files.items()):
        (out / name).write_bytes(data)
    print("wrote {} files to {}".format(len(files), out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
