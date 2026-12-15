"""Archive member path and link-target checks.

Archive names are untrusted text. Separators are treated as both ``/`` and ``\\``
so Windows-style paths in an archive are checked the same way as POSIX ones.
"""

from __future__ import annotations

import re
from typing import List

DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")


def quote_name(name: str) -> str:
    """Quote a member name for terminal output, escaping control characters."""

    parts: List[str] = []
    for char in name:
        code = ord(char)
        if char == "\\":
            parts.append("\\\\")
        elif char == '"':
            parts.append('\\"')
        elif char == "\n":
            parts.append("\\n")
        elif char == "\r":
            parts.append("\\r")
        elif char == "\t":
            parts.append("\\t")
        elif code < 0x20 or code == 0x7F:
            parts.append("\\x{:02x}".format(code))
        else:
            parts.append(char)
    return '"' + "".join(parts) + '"'


def slash_name(name: str) -> str:
    """Return a member name with backslashes converted to forward slashes."""

    return name.replace("\\", "/")


def is_absolute_name(name: str) -> bool:
    """True for POSIX absolute paths, Windows drive paths and UNC paths."""

    text = slash_name(name)
    if text.startswith("/"):
        return True
    if DRIVE_PREFIX.match(text):
        return True
    return bool(DRIVE_PREFIX.match(name))


def has_traversal(name: str) -> bool:
    """True when any path component is exactly ``..``."""

    return any(part == ".." for part in slash_name(name).split("/"))


def normalize_member(name: str) -> str:
    """Normalize separators, duplicate slashes, ``.`` segments and trailing slashes."""

    text = slash_name(name)
    segments = [part for part in text.split("/") if part not in ("", ".")]
    return "/".join(segments)


def escapes_root(path: str) -> bool:
    """True when an absolute path or a path with too many ``..`` escapes the root."""

    if is_absolute_name(path):
        return True
    stack: List[str] = []
    for part in slash_name(path).split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return True
            stack.pop()
        else:
            stack.append(part)
    return False


def symlink_escapes(member_name: str, target: str) -> bool:
    """True when a symlink target resolves outside the archive extraction root."""

    if target == "":
        return False
    if is_absolute_name(target):
        return True
    base_parts = slash_name(member_name).split("/")[:-1]
    base = "/".join(base_parts)
    combined = base + "/" + target if base else target
    return escapes_root(combined)


def hardlink_escapes(target: str) -> bool:
    """True when a hardlink target is absolute or escapes the archive root."""

    if target == "":
        return False
    return escapes_root(target)
