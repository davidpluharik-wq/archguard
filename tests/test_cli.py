"""Command line behavior: version/help, argument errors, text and JSON output."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import unittest

from tests.support import ROOT, TempDirTestCase, run_cli

EXAMPLES = ROOT / "examples"
UNSAFE_ZIP = EXAMPLES / "unsafe.zip"
UNSAFE_TAR = EXAMPLES / "unsafe.tar"
CLEAN_ZIP = EXAMPLES / "clean.zip"
BUDGET_ZIP = EXAMPLES / "budget.zip"

UNSAFE_ZIP_OUTPUT = """\
"../outside.txt": error [path-traversal] entry path contains a parent-directory segment
"/etc/passwd": error [absolute-path] entry path is absolute
"docs/readme.txt": warning [duplicate-entry] duplicate entry for path "docs/readme.txt" (first seen at entry 3)
"bin/run.sh": warning [setuid] entry has setuid or setgid mode 4755
"link": error [symlink-escape] symlink target "../../etc/shadow" escapes the archive root
"encrypted.txt": warning [encrypted-entry] entry is encrypted and cannot be inspected
"legacy.bin": warning [unsupported-entry] unsupported zip compression method 99
7 findings: 3 errors, 4 warnings
"""

UNSAFE_TAR_OUTPUT = """\
"../escape.txt": error [path-traversal] entry path contains a parent-directory segment
"/root/.ssh/authorized_keys": error [absolute-path] entry path is absolute
"bin/tool": warning [setuid] entry has setuid or setgid mode 4755
"etc/app.conf": warning [duplicate-entry] duplicate entry for path "etc/app.conf" (first seen at entry 4)
"link": error [symlink-escape] symlink target "../outside" escapes the archive root
"hard": error [hardlink-escape] hardlink target "/etc/passwd" escapes the archive root
"dev/null": warning [unsupported-entry] unsupported tar entry type "3"
7 findings: 4 errors, 3 warnings
"""

BUDGET_LIMITS_ARGS = (
    "--max-entries",
    "2",
    "--max-uncompressed",
    "200",
    "--max-ratio",
    "0.9",
)

BUDGET_LIMITS_OUTPUT = """\
archive: warning [too-many-entries] archive has 3 entries (limit 2)
archive: warning [large-uncompressed] archive expands to 240 bytes (limit 200)
archive: warning [high-compression-ratio] compression ratio 1.00 exceeds limit 0.90
3 findings: 0 errors, 3 warnings
"""


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        code, out, err = run_cli("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out, "archguard 0.1.0\n")
        self.assertEqual(err, "")

    def test_top_level_help(self):
        code, out, err = run_cli("--help")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for phrase in (
            "usage: archguard",
            "audit",
            "--json",
            "--version",
            "Offline tar and zip archive safety auditor",
        ):
            self.assertIn(phrase, out)

    def test_audit_help(self):
        code, out, err = run_cli("audit", "--help")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for phrase in (
            "usage: archguard audit",
            "ARCHIVE",
            "--max-entries",
            "--max-uncompressed",
            "--max-ratio",
            "--json",
        ):
            self.assertIn(phrase, out)

    def test_module_execution_version(self):
        proc = subprocess.run(
            [sys.executable, "-m", "archguard", "--version"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "archguard 0.1.0\n")
        self.assertEqual(proc.stderr, "")

    def test_module_execution_clean_audit(self):
        proc = subprocess.run(
            [sys.executable, "-m", "archguard", "audit", "examples/clean.zip"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "no findings\n")
        self.assertEqual(proc.stderr, "")

    def test_module_execution_reports_missing_file_without_traceback(self):
        proc = subprocess.run(
            [sys.executable, "-m", "archguard", "audit", "examples/missing.zip"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr.startswith("archguard: cannot read "), proc.stderr)
        self.assertIn("examples/missing.zip", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)


class ArgumentErrorTests(TempDirTestCase):
    def test_no_command(self):
        code, out, err = run_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "archguard: a command is required (audit)\n")

    def test_unknown_command(self):
        code, out, err = run_cli("lint", str(CLEAN_ZIP))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("invalid choice: 'lint'", err)
        self.assertIn("choose from 'audit'", err)
        self.assertTrue(err.startswith("archguard: argument COMMAND: "))

    def test_audit_requires_archive(self):
        code, out, err = run_cli("audit")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "archguard: the following arguments are required: ARCHIVE\n")

    def test_missing_archive_file(self):
        path = self.tmp / "missing.zip"
        code, out, err = run_cli("audit", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("archguard: cannot read {}".format(path)), err)
        self.assertIn("No such file or directory", err)

    def test_directory_is_reported(self):
        code, out, err = run_cli("audit", str(self.tmp))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("archguard: cannot read {}".format(self.tmp)), err)
        self.assertIn("Is a directory", err)

    def test_non_archive_file(self):
        path = self.tmp / "notes.txt"
        path.write_text("not an archive\n", encoding="utf-8")
        code, out, err = run_cli("audit", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "archguard: not a zip or tar archive: {}\n".format(path))

    def test_invalid_max_entries_values(self):
        for value in ("0", "-1", "abc", "1.5"):
            with self.subTest(value=value):
                code, out, err = run_cli("audit", str(CLEAN_ZIP), "--max-entries", value)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(
                    err,
                    "archguard: argument --max-entries: expected a positive integer, "
                    "got '{}'\n".format(value),
                )

    def test_invalid_max_uncompressed_values(self):
        for value in ("0", "-1", "abc"):
            with self.subTest(value=value):
                code, out, err = run_cli("audit", str(CLEAN_ZIP), "--max-uncompressed", value)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(
                    err,
                    "archguard: argument --max-uncompressed: expected a positive integer, "
                    "got '{}'\n".format(value),
                )

    def test_invalid_max_ratio_values(self):
        for value in ("0", "-1", "abc", "nan", "inf"):
            with self.subTest(value=value):
                code, out, err = run_cli("audit", str(CLEAN_ZIP), "--max-ratio", value)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(
                    err,
                    "archguard: argument --max-ratio: expected a positive number, "
                    "got '{}'\n".format(value),
                )

    def test_unrecognized_argument(self):
        code, out, err = run_cli("audit", str(CLEAN_ZIP), "--bogus")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "archguard: unrecognized arguments: --bogus\n")

    def test_json_error_keeps_stdout_empty(self):
        path = self.tmp / "missing.zip"
        code, out, err = run_cli("--json", "audit", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("archguard: cannot read "), err)

    def test_extra_positional_argument(self):
        code, out, err = run_cli("audit", str(CLEAN_ZIP), "extra")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "archguard: unrecognized arguments: extra\n")


class AuditTextTests(TempDirTestCase):
    def test_clean_zip_exits_zero(self):
        code, out, err = run_cli("audit", str(CLEAN_ZIP))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "no findings\n")

    def test_unsafe_zip_text_output(self):
        code, out, err = run_cli("audit", str(UNSAFE_ZIP))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(out, UNSAFE_ZIP_OUTPUT)

    def test_unsafe_tar_text_output(self):
        code, out, err = run_cli("audit", str(UNSAFE_TAR))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(out, UNSAFE_TAR_OUTPUT)

    def test_budget_zip_is_clean_by_default(self):
        code, out, err = run_cli("audit", str(BUDGET_ZIP))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "no findings\n")

    def test_budget_zip_with_custom_limits(self):
        code, out, err = run_cli("audit", str(BUDGET_ZIP), *BUDGET_LIMITS_ARGS)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(out, BUDGET_LIMITS_OUTPUT)

    def test_warning_only_archive_exits_one(self):
        path = self.zip_path([{"name": "bin/tool", "data": b"x", "mode": stat.S_IFREG | 0o4755}])
        code, out, err = run_cli("audit", str(path))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            '"bin/tool": warning [setuid] entry has setuid or setgid mode 4755\n'
            "1 finding: 0 errors, 1 warning\n",
        )

    def test_entry_names_with_control_characters_are_escaped(self):
        path = self.zip_path([{"name": "bad\nname", "data": b"x", "mode": stat.S_IFREG | 0o4755}])
        code, out, err = run_cli("audit", str(path))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            '"bad\\nname": warning [setuid] entry has setuid or setgid mode 4755\n'
            "1 finding: 0 errors, 1 warning\n",
        )
        code, out, err = run_cli("audit", str(path), "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["findings"][0]["entry"], "bad\nname")

    def test_single_limit_flags_trigger_only_their_finding(self):
        cases = (
            (
                ("--max-entries", "2"),
                "archive: warning [too-many-entries] archive has 3 entries (limit 2)\n"
                "1 finding: 0 errors, 1 warning\n",
            ),
            (
                ("--max-uncompressed", "200"),
                "archive: warning [large-uncompressed] archive expands to 240 bytes "
                "(limit 200)\n1 finding: 0 errors, 1 warning\n",
            ),
            (
                ("--max-ratio", "0.9"),
                "archive: warning [high-compression-ratio] compression ratio 1.00 "
                "exceeds limit 0.90\n1 finding: 0 errors, 1 warning\n",
            ),
        )
        for args, expected in cases:
            with self.subTest(args=args):
                code, out, err = run_cli("audit", str(BUDGET_ZIP), *args)
                self.assertEqual(code, 1)
                self.assertEqual(err, "")
                self.assertEqual(out, expected)


class AuditJsonTests(TempDirTestCase):
    def test_clean_zip_json(self):
        code, out, err = run_cli("audit", str(CLEAN_ZIP), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertTrue(out.endswith("\n"))
        data = json.loads(out)
        self.assertEqual(
            set(data),
            {
                "archive",
                "format",
                "entries",
                "total_uncompressed",
                "compressed_size",
                "limits",
                "findings",
                "summary",
            },
        )
        self.assertEqual(data["archive"], str(CLEAN_ZIP))
        self.assertEqual(data["format"], "zip")
        self.assertEqual(data["entries"], 3)
        self.assertEqual(data["total_uncompressed"], 36)
        self.assertEqual(data["compressed_size"], 36)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"], {"total": 0, "errors": 0, "warnings": 0, "by_code": {}})
        self.assertEqual(
            data["limits"],
            {"max_entries": 10000, "max_uncompressed": 1073741824, "max_ratio": 100.0},
        )

    def test_json_before_and_after_subcommand_match(self):
        code_before, out_before, err_before = run_cli(
            "--json", "audit", str(BUDGET_ZIP), *BUDGET_LIMITS_ARGS
        )
        code_after, out_after, err_after = run_cli(
            "audit", str(BUDGET_ZIP), *BUDGET_LIMITS_ARGS, "--json"
        )
        self.assertEqual(code_before, 1)
        self.assertEqual(code_after, 1)
        self.assertEqual(err_before, "")
        self.assertEqual(err_after, "")
        self.assertEqual(out_before, out_after)
        data = json.loads(out_before)
        self.assertEqual(data["archive"], str(BUDGET_ZIP))
        self.assertEqual(data["format"], "zip")
        self.assertEqual(data["entries"], 3)
        self.assertEqual(data["total_uncompressed"], 240)
        self.assertEqual(data["compressed_size"], 240)
        self.assertEqual(
            data["limits"], {"max_entries": 2, "max_uncompressed": 200, "max_ratio": 0.9}
        )
        self.assertEqual(
            [finding["code"] for finding in data["findings"]],
            ["too-many-entries", "large-uncompressed", "high-compression-ratio"],
        )
        for finding in data["findings"]:
            self.assertIsNone(finding["entry"])
            self.assertEqual(finding["severity"], "warning")
        self.assertEqual(
            data["summary"],
            {
                "total": 3,
                "errors": 0,
                "warnings": 3,
                "by_code": {
                    "high-compression-ratio": 1,
                    "large-uncompressed": 1,
                    "too-many-entries": 1,
                },
            },
        )

    def test_unsafe_zip_json_findings(self):
        code, out, err = run_cli("audit", str(UNSAFE_ZIP), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(len(data["findings"]), 7)
        self.assertEqual(
            [(f["code"], f["severity"], f["entry"]) for f in data["findings"]],
            [
                ("path-traversal", "error", "../outside.txt"),
                ("absolute-path", "error", "/etc/passwd"),
                ("duplicate-entry", "warning", "docs/readme.txt"),
                ("setuid", "warning", "bin/run.sh"),
                ("symlink-escape", "error", "link"),
                ("encrypted-entry", "warning", "encrypted.txt"),
                ("unsupported-entry", "warning", "legacy.bin"),
            ],
        )
        for finding in data["findings"]:
            self.assertEqual(set(finding), {"code", "severity", "entry", "message"})
        self.assertEqual(data["summary"]["total"], 7)
        self.assertEqual(data["summary"]["errors"], 3)
        self.assertEqual(data["summary"]["warnings"], 4)
        self.assertEqual(
            data["summary"]["by_code"],
            {
                "absolute-path": 1,
                "duplicate-entry": 1,
                "encrypted-entry": 1,
                "path-traversal": 1,
                "setuid": 1,
                "symlink-escape": 1,
                "unsupported-entry": 1,
            },
        )

    def test_unsafe_tar_json_findings(self):
        code, out, err = run_cli("audit", str(UNSAFE_TAR), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["format"], "tar")
        self.assertEqual(data["entries"], 8)
        self.assertEqual(len(data["findings"]), 7)
        self.assertEqual(
            [finding["code"] for finding in data["findings"]],
            [
                "path-traversal",
                "absolute-path",
                "setuid",
                "duplicate-entry",
                "symlink-escape",
                "hardlink-escape",
                "unsupported-entry",
            ],
        )
        self.assertEqual(
            data["summary"]["by_code"],
            {
                "absolute-path": 1,
                "duplicate-entry": 1,
                "hardlink-escape": 1,
                "path-traversal": 1,
                "setuid": 1,
                "symlink-escape": 1,
                "unsupported-entry": 1,
            },
        )
        self.assertEqual(data["summary"]["errors"], 4)
        self.assertEqual(data["summary"]["warnings"], 3)

    def test_custom_limits_are_reflected_in_json(self):
        code, out, err = run_cli(
            "audit",
            str(CLEAN_ZIP),
            "--max-entries",
            "5",
            "--max-uncompressed",
            "1000",
            "--max-ratio",
            "2.5",
            "--json",
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(
            data["limits"],
            {"max_entries": 5, "max_uncompressed": 1000, "max_ratio": 2.5},
        )
        self.assertEqual(data["findings"], [])

    def test_json_only_flag_before_subcommand(self):
        code, out, err = run_cli("--json", "audit", str(CLEAN_ZIP))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["entries"], 3)


if __name__ == "__main__":
    unittest.main()
