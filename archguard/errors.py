"""Exceptions raised by the archguard library."""

from __future__ import annotations


class ArchguardError(Exception):
    """Base class for errors that should be reported without a traceback."""


class InputError(ArchguardError):
    """An archive path could not be read."""


class ArchiveError(ArchguardError):
    """A file is not a readable zip or tar archive."""
