"""Auditor behavior for zip and tar archives, limits, errors and read-only guarantees."""

from __future__ import annotations

import os
import stat
import tarfile
import unittest
import zipfile

from archguard.auditor import audit_archive
from archguard.errors import ArchiveError, InputError
from archguard.model import Limits
from tests.support import TempDirTestCase, codes, entries, make_tar, make_zip


class ZipAuditTests(TempDirTestCase):
    def test_clean_zip_is_silent(self):
        path = self.zip_path(
            [
                {"name": "docs/"},
                {"name": "docs/readme.txt", "data": b"hello\n"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(result.archive, str(path))
        self.assertEqual(result.format, "zip")
        self.assertEqual(result.entries, 2)
        self.assertEqual(result.total_uncompressed, 6)
        self.assertEqual(result.compressed_size, 6)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.limits, Limits())

    def test_empty_zip_is_silent(self):
        path = self.tmp / "empty.zip"
        with zipfile.ZipFile(str(path), "w"):
            pass
        result = audit_archive(str(path))
        self.assertEqual(result.format, "zip")
        self.assertEqual(result.entries, 0)
        self.assertEqual(result.findings, [])

    def test_zip_path_traversal(self):
        path = self.zip_path(
            [
                {"name": "ok.txt", "data": b"ok"},
                {"name": "../outside.txt", "data": b"x"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["path-traversal"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "error")
        self.assertEqual(finding.entry, "../outside.txt")
        self.assertEqual(finding.message, "entry path contains a parent-directory segment")

    def test_zip_nested_traversal(self):
        path = self.zip_path([{"name": "docs/../secret.txt", "data": b"x"}])
        self.assertEqual(codes(audit_archive(str(path)).findings), ["path-traversal"])

    def test_zip_backslash_traversal(self):
        path = self.zip_path([{"name": "..\\win.txt", "data": b"x"}])
        self.assertEqual(codes(audit_archive(str(path)).findings), ["path-traversal"])

    def test_zip_absolute_paths(self):
        path = self.zip_path(
            [
                {"name": "/etc/passwd", "data": b"x"},
                {"name": "C:\\Windows\\win.ini", "data": b"x"},
                {"name": "\\\\server\\share\\x", "data": b"x"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(
            [(f.code, f.severity, f.entry) for f in result.findings],
            [
                ("absolute-path", "error", "/etc/passwd"),
                ("absolute-path", "error", "C:\\Windows\\win.ini"),
                ("absolute-path", "error", "\\\\server\\share\\x"),
            ],
        )
        for finding in result.findings:
            self.assertEqual(finding.message, "entry path is absolute")

    def test_zip_duplicate_entries(self):
        path = self.zip_path(
            [
                {"name": "docs/readme.txt", "data": b"first\n"},
                {"name": "docs/readme.txt", "data": b"second\n"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["duplicate-entry"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.entry, "docs/readme.txt")
        self.assertEqual(
            finding.message,
            'duplicate entry for path "docs/readme.txt" (first seen at entry 1)',
        )

    def test_zip_normalized_duplicate_entries(self):
        path = self.zip_path(
            [
                {"name": "docs/readme.txt", "data": b"first\n"},
                {"name": "docs//./readme.txt", "data": b"second\n"},
                {"name": "docs/readme.txt", "data": b"third\n"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["duplicate-entry", "duplicate-entry"])
        self.assertEqual(entries(result.findings), ["docs//./readme.txt", "docs/readme.txt"])
        self.assertIn("(first seen at entry 1)", result.findings[0].message)

    def test_zip_file_and_directory_same_normalized_path(self):
        path = self.zip_path(
            [
                {"name": "docs/", "mode": stat.S_IFDIR | 0o755},
                {"name": "docs", "data": b"x"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["duplicate-entry"])
        self.assertIn('"docs" (first seen at entry 1)', result.findings[0].message)

    def test_zip_empty_name(self):
        path = self.zip_path([{"name": "", "data": b"x"}])
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["unsupported-entry"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.entry, "")
        self.assertEqual(finding.message, "entry has an empty name")

    def test_zip_symlink_escape(self):
        path = self.zip_path(
            [{"name": "link", "data": b"../../etc/shadow", "mode": stat.S_IFLNK | 0o777}]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["symlink-escape"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "error")
        self.assertEqual(finding.entry, "link")
        self.assertEqual(
            finding.message,
            'symlink target "../../etc/shadow" escapes the archive root',
        )

    def test_zip_symlink_absolute_target(self):
        path = self.zip_path(
            [{"name": "docs/link", "data": b"/etc/passwd", "mode": stat.S_IFLNK | 0o777}]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["symlink-escape"])
        self.assertEqual(result.findings[0].entry, "docs/link")

    def test_zip_safe_symlinks(self):
        path = self.zip_path(
            [
                {"name": "docs/readme.txt", "data": b"x"},
                {"name": "docs/link", "data": b"../readme.txt", "mode": stat.S_IFLNK | 0o777},
                {"name": "link2", "data": b"docs/readme.txt", "mode": stat.S_IFLNK | 0o777},
            ]
        )
        self.assertEqual(audit_archive(str(path)).findings, [])

    def test_zip_encrypted_symlink_is_not_read(self):
        path = self.zip_path(
            [
                {
                    "name": "link",
                    "data": b"/etc/passwd",
                    "mode": stat.S_IFLNK | 0o777,
                    "flag": 1,
                }
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["encrypted-entry"])

    def test_zip_symlink_read_failure_is_unsupported(self):
        # Stored bytes labelled as deflate: opening the link data fails inside zlib.
        path = self.zip_path(
            [
                {
                    "name": "link",
                    "data": b"../../etc/shadow",
                    "mode": stat.S_IFLNK | 0o777,
                    "patch_method": 8,
                }
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["unsupported-entry"])
        finding = result.findings[0]
        self.assertEqual(finding.entry, "link")
        self.assertEqual(finding.message, "symlink target could not be read")

    def test_zip_unsupported_compression_method(self):
        path = self.zip_path([{"name": "legacy.bin", "data": b"x", "patch_method": 99}])
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["unsupported-entry"])
        self.assertEqual(result.findings[0].message, "unsupported zip compression method 99")

    def test_zip_deflated_entry_is_accepted(self):
        path = self.zip_path(
            [{"name": "docs/readme.txt", "data": b"hello " * 20}],
            compression=zipfile.ZIP_DEFLATED,
        )
        result = audit_archive(str(path))
        self.assertEqual(result.findings, [])
        self.assertEqual(result.total_uncompressed, 120)
        self.assertLess(result.compressed_size, 120)

    def test_zip_bzip2_and_lzma_methods_are_accepted(self):
        path = self.zip_path(
            [
                {"name": "a.bin", "data": b"x", "patch_method": 12},
                {"name": "b.bin", "data": b"x", "patch_method": 14},
            ]
        )
        self.assertEqual(audit_archive(str(path)).findings, [])

    def test_zip_encrypted_entry(self):
        path = self.zip_path([{"name": "secret.txt", "data": b"x", "flag": 1}])
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["encrypted-entry"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.entry, "secret.txt")
        self.assertEqual(finding.message, "entry is encrypted and cannot be inspected")

    def test_zip_setuid_and_setgid(self):
        path = self.zip_path(
            [
                {"name": "bin/suid", "data": b"x", "mode": stat.S_IFREG | 0o4755},
                {"name": "bin/sgid", "data": b"x", "mode": stat.S_IFREG | 0o2755},
                {"name": "bin/both", "data": b"x", "mode": stat.S_IFREG | 0o6755},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["setuid", "setuid", "setuid"])
        self.assertEqual(
            [finding.message for finding in result.findings],
            [
                "entry has setuid or setgid mode 4755",
                "entry has setuid or setgid mode 2755",
                "entry has setuid or setgid mode 6755",
            ],
        )

    def test_zip_sticky_bit_is_not_setuid(self):
        path = self.zip_path([{"name": "tmp/", "mode": stat.S_IFDIR | 0o1777}])
        self.assertEqual(audit_archive(str(path)).findings, [])

    def test_zip_unsupported_file_mode(self):
        path = self.zip_path(
            [
                {"name": "pipe", "data": b"", "mode": stat.S_IFIFO | 0o644},
                {"name": "plain", "data": b"x", "mode": 0},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["unsupported-entry"])
        finding = result.findings[0]
        self.assertEqual(finding.entry, "pipe")
        self.assertEqual(finding.message, "entry has unsupported file mode 010644")

    def test_zip_limits_entries(self):
        members = [{"name": "f{}.txt".format(i), "data": b"x"} for i in range(3)]
        path = self.zip_path(members)
        result = audit_archive(str(path), Limits(max_entries=2))
        self.assertEqual(codes(result.findings), ["too-many-entries"])
        finding = result.findings[0]
        self.assertIsNone(finding.entry)
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.message, "archive has 3 entries (limit 2)")
        self.assertEqual(audit_archive(str(path), Limits(max_entries=3)).findings, [])

    def test_zip_limits_uncompressed(self):
        members = [{"name": "f{}.txt".format(i), "data": b"x" * 80} for i in range(3)]
        path = self.zip_path(members)
        result = audit_archive(str(path), Limits(max_uncompressed=200))
        self.assertEqual(codes(result.findings), ["large-uncompressed"])
        self.assertIsNone(result.findings[0].entry)
        self.assertEqual(result.findings[0].message, "archive expands to 240 bytes (limit 200)")
        self.assertEqual(audit_archive(str(path), Limits(max_uncompressed=240)).findings, [])

    def test_zip_limits_ratio(self):
        members = [{"name": "f{}.txt".format(i), "data": b"x" * 80} for i in range(3)]
        path = self.zip_path(members)
        result = audit_archive(str(path), Limits(max_ratio=0.9))
        self.assertEqual(codes(result.findings), ["high-compression-ratio"])
        self.assertIsNone(result.findings[0].entry)
        self.assertEqual(result.findings[0].message, "compression ratio 1.00 exceeds limit 0.90")
        self.assertEqual(audit_archive(str(path), Limits(max_ratio=1.0)).findings, [])

    def test_zip_ratio_is_not_checked_without_sizes(self):
        path = self.zip_path([{"name": "empty.txt", "data": b""}])
        result = audit_archive(str(path), Limits(max_ratio=0.001))
        self.assertEqual(result.total_uncompressed, 0)
        self.assertEqual(result.compressed_size, 0)
        self.assertEqual(result.findings, [])

    def test_zip_entry_findings_precede_limit_findings(self):
        path = self.zip_path(
            [
                {"name": "bin/suid", "data": b"x" * 80, "mode": stat.S_IFREG | 0o4755},
                {"name": "f2.txt", "data": b"x" * 80},
            ]
        )
        result = audit_archive(
            str(path), Limits(max_entries=1, max_uncompressed=100, max_ratio=0.5)
        )
        self.assertEqual(
            codes(result.findings),
            [
                "setuid",
                "too-many-entries",
                "large-uncompressed",
                "high-compression-ratio",
            ],
        )

    def test_zip_regular_entry_data_is_never_read(self):
        # Corrupt compressed data on a regular entry is irrelevant to metadata auditing.
        path = self.zip_path(
            [
                {
                    "name": "corrupt.bin",
                    "data": b"not really deflated",
                    "patch_method": 8,
                }
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(result.format, "zip")
        self.assertEqual(result.findings, [])

    def test_zip_counts_match_infolist(self):
        path = self.zip_path(
            [
                {"name": "a.txt", "data": b"a" * 10},
                {"name": "b.txt", "data": b"b" * 20},
                {"name": "docs/"},
            ]
        )
        result = audit_archive(str(path))
        with zipfile.ZipFile(str(path)) as archive:
            expected_uncompressed = sum(info.file_size for info in archive.infolist())
            expected_compressed = sum(info.compress_size for info in archive.infolist())
        self.assertEqual(result.entries, 3)
        self.assertEqual(result.total_uncompressed, 30)
        self.assertEqual(result.total_uncompressed, expected_uncompressed)
        self.assertEqual(result.compressed_size, expected_compressed)


class TarAuditTests(TempDirTestCase):
    def test_clean_tar_is_silent(self):
        path = self.tar_path(
            [
                {"name": "docs/", "type": tarfile.DIRTYPE, "mode": 0o755},
                {"name": "docs/readme.txt", "data": b"hello"},
                {
                    "name": "docs/link",
                    "type": tarfile.SYMTYPE,
                    "linkname": "../docs/readme.txt",
                    "mode": 0o777,
                },
                {
                    "name": "copy.txt",
                    "type": tarfile.LNKTYPE,
                    "linkname": "docs/readme.txt",
                },
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(result.format, "tar")
        self.assertEqual(result.entries, 4)
        self.assertEqual(result.total_uncompressed, 5)
        self.assertEqual(result.compressed_size, path.stat().st_size)
        self.assertEqual(result.findings, [])

    def test_clean_gzip_tar_is_silent(self):
        path = self.tar_path(
            [{"name": "data.txt", "data": b"hello\n"}],
            name="test.tar.gz",
            mode="w:gz",
        )
        result = audit_archive(str(path))
        self.assertEqual(result.format, "tar")
        self.assertEqual(result.entries, 1)
        self.assertEqual(result.total_uncompressed, 6)
        self.assertEqual(result.compressed_size, path.stat().st_size)
        self.assertEqual(result.findings, [])

    def test_clean_bzip2_and_xz_tars_are_silent(self):
        for module_name, mode, suffix in (
            ("bz2", "w:bz2", "tar.bz2"),
            ("lzma", "w:xz", "tar.xz"),
        ):
            try:
                __import__(module_name)
            except ImportError:
                continue
            with self.subTest(suffix=suffix):
                path = self.tar_path(
                    [{"name": "data.txt", "data": b"hello\n"}],
                    name="test." + suffix,
                    mode=mode,
                )
                result = audit_archive(str(path))
                self.assertEqual(result.format, "tar")
                self.assertEqual(result.entries, 1)
                self.assertEqual(result.total_uncompressed, 6)
                self.assertEqual(result.findings, [])

    def test_empty_tar_is_silent(self):
        path = self.tar_path([])
        result = audit_archive(str(path), Limits(max_ratio=0.001))
        self.assertEqual(result.entries, 0)
        self.assertEqual(result.total_uncompressed, 0)
        self.assertGreater(result.compressed_size, 0)
        self.assertEqual(result.findings, [])

    def test_tar_path_traversal(self):
        path = self.tar_path(
            [
                {"name": "ok.txt", "data": b"ok"},
                {"name": "../escape.txt", "data": b"x"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["path-traversal"])
        self.assertEqual(result.findings[0].severity, "error")
        self.assertEqual(result.findings[0].entry, "../escape.txt")

    def test_tar_backslash_traversal(self):
        path = self.tar_path([{"name": "..\\escape.txt", "data": b"x"}])
        self.assertEqual(codes(audit_archive(str(path)).findings), ["path-traversal"])

    def test_tar_absolute_path(self):
        path = self.tar_path([{"name": "/root/.ssh/authorized_keys", "data": b"x"}])
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["absolute-path"])
        self.assertEqual(result.findings[0].severity, "error")
        self.assertEqual(result.findings[0].entry, "/root/.ssh/authorized_keys")

    def test_tar_windows_absolute_path(self):
        path = self.tar_path([{"name": "C:\\Windows\\win.ini", "data": b"x"}])
        self.assertEqual(codes(audit_archive(str(path)).findings), ["absolute-path"])

    def test_tar_setuid_and_setgid(self):
        path = self.tar_path(
            [
                {"name": "bin/tool", "data": b"x", "mode": 0o4755},
                {"name": "bin/helper", "data": b"x", "mode": 0o2755},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["setuid", "setuid"])
        self.assertEqual(
            [finding.message for finding in result.findings],
            [
                "entry has setuid or setgid mode 4755",
                "entry has setuid or setgid mode 2755",
            ],
        )

    def test_tar_duplicate_entries(self):
        path = self.tar_path(
            [
                {"name": "etc/app.conf", "data": b"one"},
                {"name": "etc/app.conf", "data": b"two"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["duplicate-entry"])
        self.assertEqual(
            result.findings[0].message,
            'duplicate entry for path "etc/app.conf" (first seen at entry 1)',
        )

    def test_tar_normalized_duplicate_entries(self):
        path = self.tar_path(
            [
                {"name": "./a.txt", "data": b"one"},
                {"name": "a.txt", "data": b"two"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["duplicate-entry"])
        self.assertEqual(result.findings[0].entry, "a.txt")

    def test_tar_symlink_escape(self):
        path = self.tar_path(
            [
                {"name": "link", "type": tarfile.SYMTYPE, "linkname": "../outside"},
                {
                    "name": "docs/abs",
                    "type": tarfile.SYMTYPE,
                    "linkname": "/etc/passwd",
                },
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["symlink-escape", "symlink-escape"])
        self.assertEqual([finding.entry for finding in result.findings], ["link", "docs/abs"])
        self.assertEqual(
            result.findings[0].message,
            'symlink target "../outside" escapes the archive root',
        )
        self.assertEqual(
            result.findings[1].message,
            'symlink target "/etc/passwd" escapes the archive root',
        )

    def test_tar_safe_symlink(self):
        path = self.tar_path(
            [
                {"name": "docs/file.txt", "data": b"x"},
                {
                    "name": "docs/link",
                    "type": tarfile.SYMTYPE,
                    "linkname": "../file.txt",
                },
            ]
        )
        self.assertEqual(audit_archive(str(path)).findings, [])

    def test_tar_hardlink_escape(self):
        path = self.tar_path(
            [
                {"name": "hard", "type": tarfile.LNKTYPE, "linkname": "/etc/passwd"},
                {"name": "hard2", "type": tarfile.LNKTYPE, "linkname": "../outside"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(codes(result.findings), ["hardlink-escape", "hardlink-escape"])
        self.assertEqual(result.findings[0].severity, "error")
        self.assertEqual(
            result.findings[0].message,
            'hardlink target "/etc/passwd" escapes the archive root',
        )
        self.assertEqual(
            result.findings[1].message,
            'hardlink target "../outside" escapes the archive root',
        )

    def test_tar_safe_hardlink(self):
        path = self.tar_path(
            [
                {"name": "docs/original.txt", "data": b"x"},
                {"name": "copy.txt", "type": tarfile.LNKTYPE, "linkname": "docs/original.txt"},
            ]
        )
        self.assertEqual(audit_archive(str(path)).findings, [])

    def test_tar_unsupported_types(self):
        for kind in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE):
            with self.subTest(kind=kind):
                path = self.tar_path(
                    [
                        {
                            "name": "special",
                            "type": kind,
                            "devmajor": 1,
                            "devminor": 3,
                        }
                    ]
                )
                result = audit_archive(str(path))
                self.assertEqual(codes(result.findings), ["unsupported-entry"])
                finding = result.findings[0]
                self.assertEqual(finding.severity, "warning")
                self.assertEqual(finding.entry, "special")
                self.assertEqual(
                    finding.message,
                    'unsupported tar entry type "{}"'.format(kind.decode("ascii")),
                )

    def test_tar_limits(self):
        path = self.tar_path(
            [
                {"name": "big.bin", "data": b"0" * 100000},
                {"name": "small.txt", "data": b"x"},
            ],
            name="bomb.tar.gz",
            mode="w:gz",
        )
        result = audit_archive(str(path), Limits(max_entries=1, max_uncompressed=10, max_ratio=2.0))
        self.assertEqual(
            codes(result.findings),
            ["too-many-entries", "large-uncompressed", "high-compression-ratio"],
        )
        self.assertEqual([finding.entry for finding in result.findings], [None, None, None])
        self.assertEqual(result.findings[0].message, "archive has 2 entries (limit 1)")
        self.assertEqual(result.findings[1].message, "archive expands to 100001 bytes (limit 10)")
        self.assertRegex(
            result.findings[2].message, r"^compression ratio [0-9]+\.[0-9]{2} exceeds limit 2\.00$"
        )

    def test_tar_limits_accept_exact_boundary(self):
        path = self.tar_path([{"name": "a.txt", "data": b"hello"}])
        result = audit_archive(
            str(path),
            Limits(max_entries=1, max_uncompressed=5, max_ratio=100.0),
        )
        self.assertEqual(result.findings, [])

    def test_tar_counts_regular_file_sizes_only(self):
        path = self.tar_path(
            [
                {"name": "a.txt", "data": b"12345"},
                {"name": "b.txt", "data": b"6789"},
                {"name": "link", "type": tarfile.SYMTYPE, "linkname": "a.txt"},
            ]
        )
        result = audit_archive(str(path))
        self.assertEqual(result.entries, 3)
        self.assertEqual(result.total_uncompressed, 9)


class ReadOnlyTests(TempDirTestCase):
    def test_zip_audit_does_not_extract_or_modify(self):
        sandbox = self.tmp / "sandbox"
        sandbox.mkdir()
        archive_path = make_zip(
            sandbox / "hostile.zip",
            [
                {"name": "../outside.txt", "data": b"outside\n"},
                {"name": "docs/", "mode": stat.S_IFDIR | 0o755},
                {
                    "name": "link",
                    "data": b"../../etc/shadow",
                    "mode": stat.S_IFLNK | 0o777,
                },
                {"name": "bin/run.sh", "data": b"#!/bin/sh\n", "mode": stat.S_IFREG | 0o4755},
            ],
        )
        before = archive_path.read_bytes()
        archive_path.chmod(0o444)
        self.addCleanup(lambda: archive_path.chmod(0o644) if archive_path.exists() else None)
        result = audit_archive(str(archive_path))
        self.assertEqual(
            codes(result.findings),
            ["path-traversal", "symlink-escape", "setuid"],
        )
        self.assertEqual(archive_path.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(archive_path.stat().st_mode), 0o444)
        self.assertEqual(sorted(path.name for path in sandbox.iterdir()), ["hostile.zip"])
        self.assertEqual(sorted(path.name for path in self.tmp.iterdir()), ["sandbox"])
        self.assertFalse((self.tmp / "outside.txt").exists())
        self.assertFalse((sandbox / "link").exists())

    def test_tar_audit_does_not_extract_or_modify(self):
        sandbox = self.tmp / "sandbox"
        sandbox.mkdir()
        archive_path = make_tar(
            sandbox / "hostile.tar",
            [
                {"name": "../outside.txt", "data": b"outside\n"},
                {"name": "link", "type": tarfile.SYMTYPE, "linkname": "/etc/passwd"},
                {"name": "hard", "type": tarfile.LNKTYPE, "linkname": "../outside.txt"},
                {"name": "bin/tool", "data": b"#!/bin/sh\n", "mode": 0o4755},
            ],
        )
        before = archive_path.read_bytes()
        archive_path.chmod(0o444)
        self.addCleanup(lambda: archive_path.chmod(0o644) if archive_path.exists() else None)
        result = audit_archive(str(archive_path))
        self.assertEqual(
            codes(result.findings),
            ["path-traversal", "symlink-escape", "hardlink-escape", "setuid"],
        )
        self.assertEqual(archive_path.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(archive_path.stat().st_mode), 0o444)
        self.assertEqual(sorted(path.name for path in sandbox.iterdir()), ["hostile.tar"])
        self.assertEqual(sorted(path.name for path in self.tmp.iterdir()), ["sandbox"])
        self.assertFalse((self.tmp / "outside.txt").exists())
        self.assertFalse((sandbox / "link").exists())
        self.assertFalse((sandbox / "hard").exists())


class ArchiveErrorTests(TempDirTestCase):
    def test_missing_file_raises_input_error(self):
        path = self.tmp / "missing.zip"
        with self.assertRaises(InputError) as ctx:
            audit_archive(str(path))
        message = str(ctx.exception)
        self.assertTrue(message.startswith("cannot read {}".format(path)), message)
        self.assertIn("No such file or directory", message)

    def test_directory_raises_input_error(self):
        with self.assertRaises(InputError) as ctx:
            audit_archive(str(self.tmp))
        message = str(ctx.exception)
        self.assertTrue(message.startswith("cannot read {}".format(self.tmp)), message)
        if os.name == "posix":
            self.assertIn("Is a directory", message)

    def test_text_file_raises_archive_error(self):
        path = self.tmp / "notes.txt"
        path.write_text("this is not an archive\n", encoding="utf-8")
        with self.assertRaises(ArchiveError) as ctx:
            audit_archive(str(path))
        self.assertEqual(str(ctx.exception), "not a zip or tar archive: {}".format(path))

    def test_empty_file_raises_archive_error(self):
        path = self.tmp / "empty.bin"
        path.write_bytes(b"")
        with self.assertRaises(ArchiveError) as ctx:
            audit_archive(str(path))
        self.assertEqual(str(ctx.exception), "not a zip or tar archive: {}".format(path))

    def test_truncated_zip_raises_archive_error(self):
        path = self.zip_path(
            [{"name": "a.txt", "data": b"hello"}, {"name": "b.txt", "data": b"world"}]
        )
        truncated = self.tmp / "truncated.zip"
        truncated.write_bytes(path.read_bytes()[:-20])
        with self.assertRaises(ArchiveError) as ctx:
            audit_archive(str(truncated))
        self.assertIn("not a zip or tar archive", str(ctx.exception))
        self.assertIn(str(truncated), str(ctx.exception))

    def test_truncated_tar_raises_archive_error(self):
        path = self.tar_path(
            [{"name": "a.txt", "data": b"hello"}, {"name": "b.txt", "data": b"world"}]
        )
        truncated = self.tmp / "truncated.tar"
        truncated.write_bytes(path.read_bytes()[:700])
        with self.assertRaises(ArchiveError) as ctx:
            audit_archive(str(truncated))
        message = str(ctx.exception)
        self.assertTrue(message.startswith("cannot read tar archive {}".format(truncated)), message)

    def test_truncated_gzip_tar_raises_archive_error(self):
        path = self.tar_path([{"name": "a.txt", "data": b"hello"}], name="test.tar.gz", mode="w:gz")
        truncated = self.tmp / "truncated.tar.gz"
        truncated.write_bytes(path.read_bytes()[:8])
        with self.assertRaises(ArchiveError) as ctx:
            audit_archive(str(truncated))
        message = str(ctx.exception)
        self.assertIn(str(truncated), message)
        self.assertTrue(
            message.startswith("not a zip or tar archive")
            or message.startswith("cannot read tar archive"),
            message,
        )


if __name__ == "__main__":
    unittest.main()
