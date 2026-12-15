#!/usr/bin/env python3
"""Verify that every console block in README.md matches real output.

Usage:
    python scripts/check_readme.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"


def console_blocks(text: str) -> List[str]:
    parts = text.split("```console\n")
    return [part.split("```")[0] for part in parts[1:]]


def run(*args: str, expected_code: int) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "archguard", *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if proc.returncode != expected_code:
        raise SystemExit(
            "unexpected exit {} for: archguard {}\n{}".format(
                proc.returncode, " ".join(args), proc.stderr
            )
        )
    if proc.stderr:
        raise SystemExit(
            "unexpected stderr for: archguard {}\n{}".format(" ".join(args), proc.stderr)
        )
    return proc.stdout


LIMITS_ARGS = ("--max-entries", "2", "--max-uncompressed", "200", "--max-ratio", "0.9")


def expected_blocks() -> List[Tuple[str, str]]:
    specs = [
        (
            "audit-unsafe-zip",
            ("audit", "examples/unsafe.zip"),
            "$ archguard audit examples/unsafe.zip\n",
            1,
        ),
        (
            "audit-unsafe-tar",
            ("audit", "examples/unsafe.tar"),
            "$ archguard audit examples/unsafe.tar\n",
            1,
        ),
        (
            "audit-clean-zip",
            ("audit", "examples/clean.zip"),
            "$ archguard audit examples/clean.zip\n",
            0,
        ),
        (
            "audit-budget-default",
            ("audit", "examples/budget.zip"),
            "$ archguard audit examples/budget.zip\n",
            0,
        ),
        (
            "audit-budget-limits",
            ("audit", "examples/budget.zip", *LIMITS_ARGS),
            "$ archguard audit examples/budget.zip --max-entries 2 --max-uncompressed 200 --max-ratio 0.9\n",
            1,
        ),
    ]
    return [
        (label, command + run(*args, expected_code=code)) for label, args, command, code in specs
    ]


def main() -> int:
    documented = console_blocks(README.read_text(encoding="utf-8"))
    expected = expected_blocks()
    failures = 0
    checked = 0
    for label, wanted in expected:
        if wanted not in documented:
            failures += 1
            print("DRIFT  {}".format(label))
            closest = _closest(documented, wanted)
            for real, shown in zip(wanted.splitlines(), closest.splitlines()):
                if real != shown:
                    print("   real:   {}".format(real))
                    print("   README: {}".format(shown))
            continue
        checked += 1
    print("{} of {} documented command blocks match real output".format(checked, len(expected)))
    return 1 if failures else 0


def _closest(blocks: List[str], wanted: str) -> str:
    def score(block: str) -> int:
        return len(set(block.splitlines()) & set(wanted.splitlines()))

    return max(blocks, key=score)


if __name__ == "__main__":
    sys.exit(main())
