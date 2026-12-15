"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from archguard import __version__
from archguard.auditor import audit_archive
from archguard.model import Limits
from tests.support import ROOT, codes, run_cli

EXAMPLES = ROOT / "examples"
EXPECTED_FILES = ["budget.zip", "clean.zip", "unsafe.tar", "unsafe.zip"]
EXPECTED_SIZES = {
    "budget.zip": 550,
    "clean.zip": 348,
    "unsafe.tar": 10240,
    "unsafe.zip": 902,
}
EXPECTED_UNIT_TESTS = 172

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


class ToolTestCase(unittest.TestCase):
    def run_tool(self, *args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )


class DemoFileTests(ToolTestCase):
    def test_make_demo_check_passes(self):
        proc = self.run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "{} is up to date (4 files)\n".format(EXAMPLES))
        self.assertEqual(proc.stderr, "")

    def test_expected_demo_files_exist_with_expected_sizes(self):
        files = sorted(path.name for path in EXAMPLES.iterdir())
        self.assertEqual(files, EXPECTED_FILES)
        for name in EXPECTED_FILES:
            path = EXAMPLES / name
            self.assertTrue(path.is_file(), name)
            self.assertEqual(path.stat().st_size, EXPECTED_SIZES[name], name)
            self.assertLess(path.stat().st_size, 20_000, name)
            self.assertGreater(path.stat().st_size, 0, name)

    def test_example_unsafe_zip_findings(self):
        result = audit_archive(str(EXAMPLES / "unsafe.zip"))
        self.assertEqual(result.format, "zip")
        self.assertEqual(result.entries, 8)
        self.assertEqual(result.total_uncompressed, 88)
        self.assertEqual(result.compressed_size, 88)
        self.assertEqual(
            [(f.code, f.severity, f.entry) for f in result.findings],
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
        self.assertEqual(
            result.findings[2].message,
            'duplicate entry for path "docs/readme.txt" (first seen at entry 3)',
        )
        self.assertEqual(
            result.findings[4].message,
            'symlink target "../../etc/shadow" escapes the archive root',
        )
        self.assertEqual(result.findings[6].message, "unsupported zip compression method 99")
        self.assertEqual(
            result.summary(),
            {
                "total": 7,
                "errors": 3,
                "warnings": 4,
                "by_code": {
                    "absolute-path": 1,
                    "duplicate-entry": 1,
                    "encrypted-entry": 1,
                    "path-traversal": 1,
                    "setuid": 1,
                    "symlink-escape": 1,
                    "unsupported-entry": 1,
                },
            },
        )

    def test_example_unsafe_tar_findings(self):
        result = audit_archive(str(EXAMPLES / "unsafe.tar"))
        self.assertEqual(result.format, "tar")
        self.assertEqual(result.entries, 8)
        self.assertEqual(result.total_uncompressed, 57)
        self.assertEqual(result.compressed_size, 10240)
        self.assertEqual(
            [(f.code, f.severity, f.entry) for f in result.findings],
            [
                ("path-traversal", "error", "../escape.txt"),
                ("absolute-path", "error", "/root/.ssh/authorized_keys"),
                ("setuid", "warning", "bin/tool"),
                ("duplicate-entry", "warning", "etc/app.conf"),
                ("symlink-escape", "error", "link"),
                ("hardlink-escape", "error", "hard"),
                ("unsupported-entry", "warning", "dev/null"),
            ],
        )
        self.assertEqual(
            result.findings[3].message,
            'duplicate entry for path "etc/app.conf" (first seen at entry 4)',
        )
        self.assertEqual(
            result.findings[5].message,
            'hardlink target "/etc/passwd" escapes the archive root',
        )
        self.assertEqual(result.findings[6].message, 'unsupported tar entry type "3"')
        self.assertEqual(result.summary()["errors"], 4)
        self.assertEqual(result.summary()["warnings"], 3)

    def test_example_clean_zip_shape(self):
        result = audit_archive(str(EXAMPLES / "clean.zip"))
        self.assertEqual(result.format, "zip")
        self.assertEqual(result.entries, 3)
        self.assertEqual(result.total_uncompressed, 36)
        self.assertEqual(result.compressed_size, 36)
        self.assertEqual(result.findings, [])

    def test_example_budget_zip_default_and_limits(self):
        path = str(EXAMPLES / "budget.zip")
        clean = audit_archive(path)
        self.assertEqual(clean.entries, 3)
        self.assertEqual(clean.total_uncompressed, 240)
        self.assertEqual(clean.compressed_size, 240)
        self.assertEqual(clean.findings, [])
        limits = Limits(max_entries=2, max_uncompressed=200, max_ratio=0.9)
        result = audit_archive(path, limits)
        self.assertEqual(result.limits, limits)
        self.assertEqual(
            codes(result.findings),
            ["too-many-entries", "large-uncompressed", "high-compression-ratio"],
        )
        self.assertEqual([finding.entry for finding in result.findings], [None, None, None])
        self.assertEqual(
            [finding.message for finding in result.findings],
            [
                "archive has 3 entries (limit 2)",
                "archive expands to 240 bytes (limit 200)",
                "compression ratio 1.00 exceeds limit 0.90",
            ],
        )

    def test_example_files_match_fresh_generator_run(self):
        with tempfile.TemporaryDirectory(prefix="archguard-demo-test-") as tmp:
            proc = self.run_tool("tools/make_demo.py", "--out", tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertIn("wrote 4 files", proc.stdout)
            self.assertEqual(proc.stderr, "")
            generated_dir = Path(tmp)
            names = sorted(path.name for path in generated_dir.iterdir())
            self.assertEqual(names, EXPECTED_FILES)
            for name in EXPECTED_FILES:
                self.assertEqual(
                    (generated_dir / name).read_bytes(), (EXAMPLES / name).read_bytes(), name
                )

    def test_generator_is_deterministic_across_runs(self):
        with tempfile.TemporaryDirectory(prefix="archguard-demo-a-") as first:
            with tempfile.TemporaryDirectory(prefix="archguard-demo-b-") as second:
                for directory in (first, second):
                    proc = self.run_tool("tools/make_demo.py", "--out", directory)
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stderr, "")
                for name in EXPECTED_FILES:
                    self.assertEqual(
                        (Path(first) / name).read_bytes(),
                        (Path(second) / name).read_bytes(),
                        name,
                    )

    def test_examples_do_not_contain_real_credentials(self):
        zip_bytes = (EXAMPLES / "unsafe.zip").read_bytes()
        tar_bytes = (EXAMPLES / "unsafe.tar").read_bytes()
        for blob in (zip_bytes, tar_bytes):
            self.assertNotIn(b"BEGIN PRIVATE KEY", blob)
            self.assertNotIn(b"BEGIN RSA PRIVATE KEY", blob)
            self.assertNotIn(b"ghp_", blob)
        self.assertIn(b"synthetic key", tar_bytes)


class DocumentationTests(ToolTestCase):
    def test_check_readme_script_matches_current_output(self):
        proc = self.run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "5 of 5 documented command blocks match real output\n")
        self.assertEqual(proc.stderr, "")

    def test_readme_documents_commands_sections_and_codes(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "# archguard",
            "## What it does",
            "## Quick start",
            "## Install",
            "## Commands",
            "## Finding codes",
            "## Limits and zip-bomb thresholds",
            "## Exit codes and errors",
            "## Security note",
            "## Development",
            "## Limitations",
            "## License",
            "archguard audit",
            "--max-entries",
            "--max-uncompressed",
            "--max-ratio",
            "--json",
            "--version",
            "0.1.0",
            "Python 3.9",
            "MIT",
            "tar",
            "zip",
            "no findings",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@" + "@", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_documents_finding_codes_and_limits(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "path-traversal",
            "absolute-path",
            "symlink-escape",
            "hardlink-escape",
            "setuid",
            "duplicate-entry",
            "encrypted-entry",
            "unsupported-entry",
            "too-many-entries",
            "large-uncompressed",
            "high-compression-ratio",
            "warning",
            "error",
            "Exit status",
            "read-only",
            "never extracts",
            "without extracting",
            "without a traceback",
            "0o6000",
            "10000",
            "1073741824",
            "100.0",
            "4096",
            "archive",
            "zipfile",
            "tarfile",
            "JSON",
        ):
            self.assertIn(phrase, text, phrase)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 5)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ archguard audit examples/unsafe.zip",
                "$ archguard audit examples/unsafe.tar",
                "$ archguard audit examples/clean.zip",
                "$ archguard audit examples/budget.zip",
                "$ archguard audit examples/budget.zip --max-entries 2 "
                "--max-uncompressed 200 --max-ratio 0.9",
            ],
        )

    def test_readme_json_example_matches_cli(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        parts = text.split("```json\n")
        self.assertEqual(len(parts), 2)
        block = parts[1].split("```")[0]
        documented = json.loads(block)
        proc = self.run_tool("-m", "archguard", "audit", "examples/clean.zip", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), documented)
        self.assertEqual(documented["findings"], [])
        self.assertEqual(documented["summary"]["total"], 0)

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Changelog\n\n## 0.1.0\n\nFirst release.\n"))
        for phrase in (
            "audit",
            "path-traversal",
            "absolute-path",
            "symlink-escape",
            "hardlink-escape",
            "setuid",
            "duplicate-entry",
            "encrypted-entry",
            "unsupported-entry",
            "too-many-entries",
            "large-uncompressed",
            "high-compression-ratio",
            "Python 3.9",
            "README drift check",
            "make_demo.py --check",
            "read-only",
            "never extracts",
            "--max-entries",
            "--max-uncompressed",
            "--max-ratio",
            "--json",
            "MIT licensed",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- {} unit tests; MIT licensed.".format(EXPECTED_UNIT_TESTS),
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "archguard --version",
            "archguard audit examples/clean.zip",
            "archguard audit examples/unsafe.zip",
            "archguard audit examples/missing.zip",
            "archguard audit examples/budget.zip",
            "--max-entries 2 --max-uncompressed 200 --max-ratio 0.9",
            "test $? -eq 1",
            "test $? -eq 2",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('archguard = "archguard.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for phrase in (
            "include LICENSE",
            "include README.md",
            "include CHANGELOG.md",
            "recursive-include examples *",
            "recursive-include tests *.py",
            "recursive-include scripts *.py",
            "recursive-include tools *.py",
        ):
            self.assertIn(phrase, manifest, phrase)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "archguard"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/archguard",
            "Offline tar and zip archive safety auditor",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["archguard"]',
            'archguard = ["py.typed"]',
            'packages = ["archguard"]',
            '"archive"',
            '"tar"',
            '"zip"',
            '"security"',
            '"supply-chain"',
            '"path-traversal"',
            '"zip-bomb"',
            '"cli"',
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_no_runtime_dependencies_declared(self):
        pyproject = self.pyproject()
        self.assertNotIn("dependencies", pyproject)
        self.assertNotIn("optional-dependencies", pyproject)

    def test_package_imports_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "dataclasses",
            "json",
            "os",
            "pathlib",
            "re",
            "stat",
            "sys",
            "tarfile",
            "typing",
            "zipfile",
            "archguard",
        }

        for path in sorted((ROOT / "archguard").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                else:
                    continue
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_license_text(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertEqual(text, MIT_TEXT)

    def test_publish_script_metadata_and_executable(self):
        path = ROOT / "publish.sh"
        self.assertTrue(path.is_file())
        self.assertTrue(path.stat().st_mode & 0o111)
        text = path.read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/archguard"',
            'TAG="v0.1.0"',
            "archguard 0.1.0",
            "Offline tar and zip archive safety auditor",
            '"archive"',
            '"tar"',
            '"zip"',
            '"security"',
            '"supply-chain"',
            '"path-traversal"',
            '"zip-bomb"',
            '"cli"',
            "never extracts",
            "{} unit tests".format(EXPECTED_UNIT_TESTS),
            "MIT licensed",
            "badge.svg?branch=main",
            "https://github.com/davidpluharik-wq/archguard/actions/workflows/ci.yml",
        ):
            self.assertIn(phrase, text, phrase)
        proc = subprocess.run(
            ["bash", "-n", str(path)], capture_output=True, text=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_version_matches_everywhere(self):
        self.assertEqual(__version__, "0.1.0")
        init_text = (ROOT / "archguard" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "0.1.0"', init_text)
        self.assertIn('version = "0.1.0"', self.pyproject())
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## 0.1.0", changelog)
        publish = (ROOT / "publish.sh").read_text(encoding="utf-8")
        self.assertIn('TAG="v0.1.0"', publish)

    def test_expected_unit_tests_matches_suite(self):
        loader = unittest.TestLoader()
        suite = loader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
        self.assertEqual(suite.countTestCases(), EXPECTED_UNIT_TESTS)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("{} unit tests; MIT licensed.".format(EXPECTED_UNIT_TESTS), changelog)
        publish = (ROOT / "publish.sh").read_text(encoding="utf-8")
        self.assertIn("{} unit tests".format(EXPECTED_UNIT_TESTS), publish)

    def test_package_typing_marker_and_entries(self):
        self.assertTrue((ROOT / "archguard" / "py.typed").is_file())
        for name in (
            "__init__.py",
            "__main__.py",
            "auditor.py",
            "cli.py",
            "errors.py",
            "model.py",
            "paths.py",
            "render.py",
        ):
            self.assertTrue((ROOT / "archguard" / name).is_file(), name)

    def test_script_and_tool_files_exist(self):
        for name in ("scripts/check_readme.py", "tools/make_demo.py", "CHANGELOG.md"):
            self.assertTrue((ROOT / name).is_file(), name)

    def test_gitignore_keeps_examples_and_ignores_caches(self):
        text = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("__pycache__/", text)
        self.assertIn(".ruff_cache/", text)
        self.assertIn("*.egg-info/", text)
        self.assertNotIn("examples", text)
        self.assertNotIn("*.zip", text)
        self.assertNotIn("*.tar", text)
        self.assertNotIn("*.gz", text)

    def test_no_placeholder_markers_in_project_files(self):
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if "examples" in path.parts:
                continue
            if path.suffix not in (".py", ".md", ".toml", ".yml", ".sh", ".in"):
                continue
            text = path.read_text(encoding="utf-8")
            for marker in ("TO" + "DO", "FIX" + "ME", "@" + "@"):
                self.assertNotIn(marker, text, "{}: {}".format(path, marker))

    def test_cli_returns_clean_and_failing_exit_codes(self):
        code, out, err = run_cli("audit", str(EXAMPLES / "clean.zip"))
        self.assertEqual((code, out, err), (0, "no findings\n", ""))
        code, out, err = run_cli("audit", str(EXAMPLES / "unsafe.zip"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("7 findings: 3 errors, 4 warnings", out)


if __name__ == "__main__":
    unittest.main()
