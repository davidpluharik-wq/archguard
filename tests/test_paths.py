"""Path rules, limits, findings model and text rendering."""

from __future__ import annotations

import unittest

from archguard.model import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_RATIO,
    DEFAULT_MAX_UNCOMPRESSED,
    SEVERITY_ERROR,
    SEVERITY_ORDER,
    SEVERITY_WARNING,
    AuditResult,
    Finding,
    Limits,
    finding_fails,
    summarize_findings,
)
from archguard.paths import (
    escapes_root,
    hardlink_escapes,
    has_traversal,
    is_absolute_name,
    normalize_member,
    quote_name,
    slash_name,
    symlink_escapes,
)
from archguard.render import plural, render_findings


class QuoteNameTests(unittest.TestCase):
    def test_plain_name_is_quoted(self):
        self.assertEqual(quote_name("docs/readme.txt"), '"docs/readme.txt"')

    def test_quotes_and_backslashes_are_escaped(self):
        self.assertEqual(quote_name('a"b'), '"a\\"b"')
        self.assertEqual(quote_name("a\\b"), '"a\\\\b"')

    def test_common_whitespace_escapes(self):
        self.assertEqual(quote_name("a\nb\rc\td"), '"a\\nb\\rc\\td"')

    def test_other_control_characters_use_hex_escapes(self):
        self.assertEqual(quote_name("a\x00\x01\x1fb\x7fc"), '"a\\x00\\x01\\x1fb\\x7fc"')

    def test_printable_unicode_is_left_alone(self):
        self.assertEqual(quote_name("složka/čtení.txt"), '"složka/čtení.txt"')


class SlashNameTests(unittest.TestCase):
    def test_backslashes_become_slashes(self):
        self.assertEqual(slash_name("a\\b\\c.txt"), "a/b/c.txt")

    def test_empty_and_forward_slash_names_are_unchanged(self):
        self.assertEqual(slash_name(""), "")
        self.assertEqual(slash_name("a/b"), "a/b")


class AbsoluteNameTests(unittest.TestCase):
    def test_posix_absolute_paths(self):
        for name in ("/etc/passwd", "/", "//server/share", "\\etc\\passwd"):
            with self.subTest(name=name):
                self.assertTrue(is_absolute_name(name))

    def test_windows_drive_paths(self):
        for name in ("C:\\Windows\\win.ini", "C:/Windows/win.ini", "c:", "C:relative"):
            with self.subTest(name=name):
                self.assertTrue(is_absolute_name(name))

    def test_unc_paths(self):
        self.assertTrue(is_absolute_name("\\\\server\\share\\file"))

    def test_relative_paths_are_not_absolute(self):
        for name in ("", "etc/passwd", "a/b:c", "folder/C:/x", "./x", "../x"):
            with self.subTest(name=name):
                self.assertFalse(is_absolute_name(name))


class TraversalTests(unittest.TestCase):
    def test_parent_segments_are_detected(self):
        for name in ("../x", "..", "a/../b", "a/..", "a\\..\\b", "a/b/../../c"):
            with self.subTest(name=name):
                self.assertTrue(has_traversal(name))

    def test_names_containing_dots_are_not_traversal(self):
        for name in ("..hidden", "a/..b", "a/b...", "foo..bar", "a/b", ""):
            with self.subTest(name=name):
                self.assertFalse(has_traversal(name))


class NormalizeTests(unittest.TestCase):
    def test_collapses_separators_and_dot_segments(self):
        self.assertEqual(normalize_member("a//b/./c"), "a/b/c")
        self.assertEqual(normalize_member("a\\b\\c"), "a/b/c")
        self.assertEqual(normalize_member("./a"), "a")

    def test_strips_trailing_slashes(self):
        self.assertEqual(normalize_member("docs/"), "docs")
        self.assertEqual(normalize_member("docs//"), "docs")

    def test_preserves_parent_segments(self):
        self.assertEqual(normalize_member("a/../b"), "a/../b")
        self.assertEqual(normalize_member("../x"), "../x")

    def test_empty_names_normalize_to_empty(self):
        for name in ("", ".", "/", "\\"):
            with self.subTest(name=name):
                self.assertEqual(normalize_member(name), "")


class EscapesRootTests(unittest.TestCase):
    def test_paths_inside_root_are_safe(self):
        for path in ("", "a", "a/b/c", "a/../b", "a/..", "a/./b"):
            with self.subTest(path=path):
                self.assertFalse(escapes_root(path))

    def test_parent_traversal_escapes(self):
        for path in ("..", "../x", "a/../../b", "a/b/../../../c"):
            with self.subTest(path=path):
                self.assertTrue(escapes_root(path))

    def test_absolute_paths_escape(self):
        for path in ("/etc/passwd", "/", "\\etc\\passwd"):
            with self.subTest(path=path):
                self.assertTrue(escapes_root(path))

    def test_windows_absolute_paths_escape(self):
        for path in ("C:\\Windows", "C:/Windows", "\\\\server\\share"):
            with self.subTest(path=path):
                self.assertTrue(escapes_root(path))


class SymlinkEscapesTests(unittest.TestCase):
    def test_relative_target_inside(self):
        self.assertFalse(symlink_escapes("link", "file.txt"))
        self.assertFalse(symlink_escapes("docs/link", "readme.txt"))

    def test_parent_target_inside_root(self):
        self.assertFalse(symlink_escapes("docs/link", "../readme.txt"))
        self.assertFalse(symlink_escapes("a/b/link", "../../c/d"))

    def test_parent_target_escaping_root(self):
        self.assertTrue(symlink_escapes("link", "../outside"))
        self.assertTrue(symlink_escapes("docs/link", "../../outside"))
        self.assertTrue(symlink_escapes("a/b/link", "../../../c"))

    def test_absolute_targets_escape(self):
        for target in ("/etc/passwd", "C:\\Windows\\x", "\\\\server\\share"):
            with self.subTest(target=target):
                self.assertTrue(symlink_escapes("docs/link", target))

    def test_empty_target_is_not_an_escape(self):
        self.assertFalse(symlink_escapes("link", ""))

    def test_backslash_target_is_treated_as_separator(self):
        self.assertTrue(symlink_escapes("link", "..\\outside"))
        self.assertTrue(symlink_escapes("docs\\link", "..\\..\\outside"))


class HardlinkEscapesTests(unittest.TestCase):
    def test_relative_target_inside_root(self):
        self.assertFalse(hardlink_escapes("docs/original.txt"))
        self.assertFalse(hardlink_escapes("a/../b"))

    def test_absolute_target_escapes(self):
        for target in ("/etc/passwd", "C:\\Windows\\x", "\\\\server\\share"):
            with self.subTest(target=target):
                self.assertTrue(hardlink_escapes(target))

    def test_parent_traversal_escapes(self):
        self.assertTrue(hardlink_escapes("../outside"))
        self.assertTrue(hardlink_escapes("a/../../outside"))

    def test_empty_target_is_not_an_escape(self):
        self.assertFalse(hardlink_escapes(""))


class LimitsTests(unittest.TestCase):
    def test_defaults(self):
        limits = Limits()
        self.assertEqual(limits.max_entries, DEFAULT_MAX_ENTRIES)
        self.assertEqual(limits.max_entries, 10000)
        self.assertEqual(limits.max_uncompressed, DEFAULT_MAX_UNCOMPRESSED)
        self.assertEqual(limits.max_uncompressed, 1073741824)
        self.assertEqual(limits.max_ratio, DEFAULT_MAX_RATIO)
        self.assertEqual(limits.max_ratio, 100.0)

    def test_to_dict(self):
        self.assertEqual(
            Limits(max_entries=3, max_uncompressed=50, max_ratio=2.5).to_dict(),
            {"max_entries": 3, "max_uncompressed": 50, "max_ratio": 2.5},
        )

    def test_rejects_non_positive_entries(self):
        for value in (0, -1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as ctx:
                    Limits(max_entries=value)
                self.assertIn("max_entries", str(ctx.exception))

    def test_rejects_non_positive_uncompressed(self):
        for value in (0, -5):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as ctx:
                    Limits(max_uncompressed=value)
                self.assertIn("max_uncompressed", str(ctx.exception))

    def test_rejects_non_positive_ratio(self):
        for value in (0.0, -0.5):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as ctx:
                    Limits(max_ratio=value)
                self.assertIn("max_ratio", str(ctx.exception))


class FindingModelTests(unittest.TestCase):
    def test_finding_to_dict(self):
        finding = Finding(code="setuid", severity="warning", message="x", entry="bin/tool")
        self.assertEqual(
            finding.to_dict(),
            {"code": "setuid", "severity": "warning", "entry": "bin/tool", "message": "x"},
        )

    def test_summarize_counts_and_sorted_codes(self):
        findings = [
            Finding("path-traversal", SEVERITY_ERROR, "a", "x"),
            Finding("setuid", SEVERITY_WARNING, "b", "y"),
            Finding("setuid", SEVERITY_WARNING, "c", "z"),
        ]
        self.assertEqual(
            summarize_findings(findings),
            {
                "total": 3,
                "errors": 1,
                "warnings": 2,
                "by_code": {"path-traversal": 1, "setuid": 2},
            },
        )

    def test_summarize_empty(self):
        self.assertEqual(
            summarize_findings([]),
            {"total": 0, "errors": 0, "warnings": 0, "by_code": {}},
        )

    def test_finding_fails_on_errors_and_warnings_only(self):
        self.assertTrue(finding_fails([Finding("x", SEVERITY_ERROR, "m")]))
        self.assertTrue(finding_fails([Finding("x", SEVERITY_WARNING, "m")]))
        self.assertFalse(finding_fails([]))

    def test_severity_order_puts_errors_first(self):
        self.assertLess(SEVERITY_ORDER[SEVERITY_ERROR], SEVERITY_ORDER[SEVERITY_WARNING])

    def test_audit_result_to_dict_shape(self):
        result = AuditResult(
            archive="a.zip",
            format="zip",
            entries=2,
            total_uncompressed=10,
            compressed_size=8,
            findings=[Finding("setuid", SEVERITY_WARNING, "m", "bin/x")],
            limits=Limits(max_entries=5, max_uncompressed=100, max_ratio=3.0),
        )
        data = result.to_dict()
        self.assertEqual(data["archive"], "a.zip")
        self.assertEqual(data["format"], "zip")
        self.assertEqual(data["entries"], 2)
        self.assertEqual(data["total_uncompressed"], 10)
        self.assertEqual(data["compressed_size"], 8)
        self.assertEqual(
            data["limits"], {"max_entries": 5, "max_uncompressed": 100, "max_ratio": 3.0}
        )
        self.assertEqual(data["findings"], [finding_dict("setuid", "warning", "bin/x", "m")])
        self.assertEqual(data["summary"]["total"], 1)
        self.assertEqual(result.summary()["by_code"], {"setuid": 1})


def finding_dict(code: str, severity: str, entry: str, message: str) -> dict:
    return {"code": code, "severity": severity, "entry": entry, "message": message}


class RenderTests(unittest.TestCase):
    def test_no_findings_message(self):
        self.assertEqual(render_findings([]), "no findings\n")

    def test_entry_finding_line(self):
        finding = Finding(
            code="path-traversal",
            severity="error",
            message="entry path contains a parent-directory segment",
            entry="../outside.txt",
        )
        self.assertEqual(
            render_findings([finding]),
            '"../outside.txt": error [path-traversal] entry path contains a parent-directory segment\n'
            "1 finding: 1 error, 0 warnings\n",
        )

    def test_archive_level_finding_uses_archive_label(self):
        finding = Finding(
            code="too-many-entries",
            severity="warning",
            message="archive has 3 entries (limit 2)",
        )
        self.assertEqual(
            render_findings([finding]),
            "archive: warning [too-many-entries] archive has 3 entries (limit 2)\n"
            "1 finding: 0 errors, 1 warning\n",
        )

    def test_entry_name_is_escaped_in_output(self):
        finding = Finding(
            code="setuid",
            severity="warning",
            message="entry has setuid or setgid mode 4755",
            entry="bad\nname",
        )
        self.assertIn('"bad\\nname": warning [setuid]', render_findings([finding]))

    def test_summary_pluralization(self):
        findings = [
            Finding("a", SEVERITY_ERROR, "e", "m"),
            Finding("b", SEVERITY_WARNING, "f", "m"),
            Finding("c", SEVERITY_WARNING, "g", "m"),
        ]
        lines = render_findings(findings).splitlines()
        self.assertEqual(lines[-1], "3 findings: 1 error, 2 warnings")

    def test_summary_uses_supplied_summary(self):
        finding = Finding("a", SEVERITY_WARNING, "e", "m")
        text = render_findings([finding], {"total": 5, "errors": 2, "warnings": 3})
        self.assertEqual(text.splitlines()[-1], "5 findings: 2 errors, 3 warnings")

    def test_plural_helper(self):
        self.assertEqual(plural(0, "finding"), "0 findings")
        self.assertEqual(plural(1, "warning"), "1 warning")
        self.assertEqual(plural(2, "index", "indices"), "2 indices")


if __name__ == "__main__":
    unittest.main()
