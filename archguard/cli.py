"""Command line interface for archguard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Optional, Sequence

from archguard import __version__
from archguard.auditor import audit_archive
from archguard.errors import ArchguardError
from archguard.model import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_RATIO,
    DEFAULT_MAX_UNCOMPRESSED,
    AuditResult,
    Limits,
    finding_fails,
)
from archguard.render import render_findings


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("archguard: {}\n".format(message))
        raise SystemExit(2)


def fail(message: str) -> None:
    sys.stderr.write("archguard: {}\n".format(message))
    raise SystemExit(2)


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "expected a positive integer, got {!r}".format(value)
        ) from None
    if number <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer, got {!r}".format(value))
    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "expected a positive number, got {!r}".format(value)
        ) from None
    if number <= 0 or number != number or number in (float("inf"),):
        raise argparse.ArgumentTypeError("expected a positive number, got {!r}".format(value))
    return number


def dump_json(data: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, indent=2) + "\n")


def build_parser() -> CliParser:
    parser = CliParser(
        prog="archguard",
        description=(
            "Offline tar and zip archive safety auditor: path traversal, absolute paths, "
            "link escapes, setuid bits, duplicate entries, zip bombs and unsupported entries."
        ),
    )
    parser.add_argument("--version", action="version", version="archguard {}".format(__version__))
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="emit JSON instead of text (accepted before or after the subcommand)",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    common = CliParser(add_help=False)
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of text",
    )

    audit = subparsers.add_parser(
        "audit",
        parents=[common],
        help="audit one tar or zip archive without extracting it",
        description=(
            "Read archive metadata (and symlink targets) without extracting files. "
            "Exits 1 when any error or warning finding is reported."
        ),
    )
    audit.add_argument("archive", metavar="ARCHIVE", help="tar or zip archive to audit")
    audit.add_argument(
        "--max-entries",
        type=positive_int,
        default=DEFAULT_MAX_ENTRIES,
        metavar="N",
        help="warn when the archive has more than N entries (default: %(default)s)",
    )
    audit.add_argument(
        "--max-uncompressed",
        type=positive_int,
        default=DEFAULT_MAX_UNCOMPRESSED,
        metavar="BYTES",
        help="warn when total uncompressed size exceeds BYTES (default: %(default)s)",
    )
    audit.add_argument(
        "--max-ratio",
        type=positive_float,
        default=DEFAULT_MAX_RATIO,
        metavar="RATIO",
        help="warn when uncompressed/compressed ratio exceeds RATIO (default: %(default)s)",
    )
    audit.set_defaults(func=cmd_audit)

    return parser


def make_result_json(result: AuditResult) -> Dict[str, Any]:
    return result.to_dict()


def cmd_audit(args: argparse.Namespace) -> int:
    limits = Limits(
        max_entries=args.max_entries,
        max_uncompressed=args.max_uncompressed,
        max_ratio=args.max_ratio,
    )
    result = audit_archive(args.archive, limits)
    if args.json:
        dump_json(make_result_json(result))
    else:
        sys.stdout.write(render_findings(result.findings, result.summary()))
    return 1 if finding_fails(result.findings) else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.error("a command is required (audit)")
    try:
        return int(args.func(args))
    except ArchguardError as exc:
        fail(str(exc))
        return 2
    except ValueError as exc:
        fail(str(exc))
        return 2
