"""Read-only tar and zip archive auditing."""

from __future__ import annotations

import os
import stat
import tarfile
import zipfile
from typing import Dict, List, Optional

from archguard.errors import ArchiveError, InputError
from archguard.model import (
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    AuditResult,
    Finding,
    Limits,
)
from archguard.paths import (
    hardlink_escapes,
    has_traversal,
    is_absolute_name,
    normalize_member,
    quote_name,
    symlink_escapes,
)

SUPPORTED_ZIP_METHODS = {0, 8, 12, 14}
ZIP_METHOD_STORED = 0
ZIP_METHOD_DEFLATED = 8
ZIP_METHOD_BZIP2 = 12
ZIP_METHOD_LZMA = 14
ZIP_SYMLINK_TARGET_LIMIT = 4096


def _check_readable(path: str) -> None:
    try:
        with open(path, "rb"):
            pass
    except OSError as exc:
        raise InputError("cannot read {}: {}".format(path, exc.strerror or exc)) from exc


def _name_findings(name: str, index: int, seen: Dict[str, int]) -> List[Finding]:
    findings: List[Finding] = []
    if not name:
        findings.append(
            Finding(
                code="unsupported-entry",
                severity=SEVERITY_WARNING,
                message="entry has an empty name",
                entry=name,
            )
        )
    if is_absolute_name(name):
        findings.append(
            Finding(
                code="absolute-path",
                severity=SEVERITY_ERROR,
                message="entry path is absolute",
                entry=name,
            )
        )
    if has_traversal(name):
        findings.append(
            Finding(
                code="path-traversal",
                severity=SEVERITY_ERROR,
                message="entry path contains a parent-directory segment",
                entry=name,
            )
        )
    key = normalize_member(name)
    first = seen.get(key)
    if first is None:
        seen[key] = index
    else:
        findings.append(
            Finding(
                code="duplicate-entry",
                severity=SEVERITY_WARNING,
                message="duplicate entry for path {} (first seen at entry {})".format(
                    quote_name(key), first
                ),
                entry=name,
            )
        )
    return findings


def _setuid_finding(name: str, mode: int) -> Optional[Finding]:
    if not mode & 0o6000:
        return None
    return Finding(
        code="setuid",
        severity=SEVERITY_WARNING,
        message="entry has setuid or setgid mode {:04o}".format(mode & 0o7777),
        entry=name,
    )


def _limit_findings(
    entries: int,
    total_uncompressed: int,
    compressed_size: int,
    limits: Limits,
) -> List[Finding]:
    findings: List[Finding] = []
    if entries > limits.max_entries:
        findings.append(
            Finding(
                code="too-many-entries",
                severity=SEVERITY_WARNING,
                message="archive has {} entries (limit {})".format(entries, limits.max_entries),
            )
        )
    if total_uncompressed > limits.max_uncompressed:
        findings.append(
            Finding(
                code="large-uncompressed",
                severity=SEVERITY_WARNING,
                message="archive expands to {} bytes (limit {})".format(
                    total_uncompressed, limits.max_uncompressed
                ),
            )
        )
    if compressed_size > 0 and total_uncompressed > 0:
        ratio = total_uncompressed / compressed_size
        if ratio > limits.max_ratio:
            findings.append(
                Finding(
                    code="high-compression-ratio",
                    severity=SEVERITY_WARNING,
                    message="compression ratio {:.2f} exceeds limit {:.2f}".format(
                        ratio, limits.max_ratio
                    ),
                )
            )
    return findings


def _read_zip_symlink_target(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    with archive.open(info) as handle:
        data = handle.read(ZIP_SYMLINK_TARGET_LIMIT + 1)
    if len(data) > ZIP_SYMLINK_TARGET_LIMIT:
        data = data[:ZIP_SYMLINK_TARGET_LIMIT]
    return data.decode("utf-8", "replace")


def _audit_zip(path: str, limits: Limits) -> AuditResult:
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        raise ArchiveError("cannot read zip archive {}: {}".format(path, exc)) from exc

    findings: List[Finding] = []
    seen: Dict[str, int] = {}
    total_uncompressed = 0
    total_compressed = 0
    entries = 0
    try:
        with archive:
            infos = archive.infolist()
            entries = len(infos)
            for index, info in enumerate(infos, 1):
                name = info.filename
                size = (
                    info.file_size if isinstance(info.file_size, int) and info.file_size > 0 else 0
                )
                compressed = (
                    info.compress_size
                    if isinstance(info.compress_size, int) and info.compress_size > 0
                    else 0
                )
                total_uncompressed += size
                total_compressed += compressed

                findings.extend(_name_findings(name, index, seen))

                mode = info.external_attr >> 16
                encrypted = bool(info.flag_bits & 0x1)
                supported_method = info.compress_type in SUPPORTED_ZIP_METHODS
                if stat.S_ISLNK(mode):
                    target: Optional[str] = None
                    failed = False
                    if not encrypted and supported_method:
                        try:
                            target = _read_zip_symlink_target(archive, info)
                        except Exception:
                            # Decompression libraries raise different exception types
                            # (BadZipFile, zlib.error, OSError, ...) for corrupt data.
                            failed = True
                    if target is not None and symlink_escapes(name, target):
                        findings.append(
                            Finding(
                                code="symlink-escape",
                                severity=SEVERITY_ERROR,
                                message="symlink target {} escapes the archive root".format(
                                    quote_name(target)
                                ),
                                entry=name,
                            )
                        )
                    if failed:
                        findings.append(
                            Finding(
                                code="unsupported-entry",
                                severity=SEVERITY_WARNING,
                                message="symlink target could not be read",
                                entry=name,
                            )
                        )
                else:
                    mode_type = stat.S_IFMT(mode)
                    if mode and mode_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                        findings.append(
                            Finding(
                                code="unsupported-entry",
                                severity=SEVERITY_WARNING,
                                message="entry has unsupported file mode {:06o}".format(mode),
                                entry=name,
                            )
                        )

                setuid = _setuid_finding(name, mode)
                if setuid is not None:
                    findings.append(setuid)

                if encrypted:
                    findings.append(
                        Finding(
                            code="encrypted-entry",
                            severity=SEVERITY_WARNING,
                            message="entry is encrypted and cannot be inspected",
                            entry=name,
                        )
                    )
                if not supported_method:
                    findings.append(
                        Finding(
                            code="unsupported-entry",
                            severity=SEVERITY_WARNING,
                            message="unsupported zip compression method {}".format(
                                info.compress_type
                            ),
                            entry=name,
                        )
                    )
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        raise ArchiveError("cannot read zip archive {}: {}".format(path, exc)) from exc

    findings.extend(_limit_findings(entries, total_uncompressed, total_compressed, limits))
    return AuditResult(
        archive=path,
        format="zip",
        entries=entries,
        total_uncompressed=total_uncompressed,
        compressed_size=total_compressed,
        findings=findings,
        limits=limits,
    )


def _tar_type_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("latin-1", "replace")
    return str(value)


def _audit_tar(path: str, limits: Limits) -> AuditResult:
    try:
        archive = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise ArchiveError("not a zip or tar archive: {}".format(path)) from exc

    findings: List[Finding] = []
    seen: Dict[str, int] = {}
    total_uncompressed = 0
    entries = 0
    try:
        with archive:
            for index, member in enumerate(archive, 1):
                entries = index
                name = member.name
                total_uncompressed += member.size if member.size > 0 else 0

                findings.extend(_name_findings(name, index, seen))

                if member.issym():
                    target = member.linkname
                    if symlink_escapes(name, target):
                        findings.append(
                            Finding(
                                code="symlink-escape",
                                severity=SEVERITY_ERROR,
                                message="symlink target {} escapes the archive root".format(
                                    quote_name(target)
                                ),
                                entry=name,
                            )
                        )
                elif member.islnk():
                    target = member.linkname
                    if hardlink_escapes(target):
                        findings.append(
                            Finding(
                                code="hardlink-escape",
                                severity=SEVERITY_ERROR,
                                message="hardlink target {} escapes the archive root".format(
                                    quote_name(target)
                                ),
                                entry=name,
                            )
                        )
                elif member.isreg() or member.isdir():
                    pass
                else:
                    findings.append(
                        Finding(
                            code="unsupported-entry",
                            severity=SEVERITY_WARNING,
                            message="unsupported tar entry type {}".format(
                                quote_name(_tar_type_text(member.type))
                            ),
                            entry=name,
                        )
                    )

                setuid = _setuid_finding(name, member.mode)
                if setuid is not None:
                    findings.append(setuid)
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise ArchiveError("cannot read tar archive {}: {}".format(path, exc)) from exc

    compressed_size = os.path.getsize(path)
    findings.extend(_limit_findings(entries, total_uncompressed, compressed_size, limits))
    return AuditResult(
        archive=path,
        format="tar",
        entries=entries,
        total_uncompressed=total_uncompressed,
        compressed_size=compressed_size,
        findings=findings,
        limits=limits,
    )


def audit_archive(path: str, limits: Optional[Limits] = None) -> AuditResult:
    """Audit one tar or zip archive without extracting or modifying it."""

    active_limits = limits if limits is not None else Limits()
    _check_readable(path)
    try:
        is_zip = zipfile.is_zipfile(path)
    except OSError as exc:
        raise InputError("cannot read {}: {}".format(path, exc.strerror or exc)) from exc
    if is_zip:
        return _audit_zip(path, active_limits)
    return _audit_tar(path, active_limits)
