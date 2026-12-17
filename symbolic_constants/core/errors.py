"""Exception types raised by the core.

The parsers raise :class:`ParseError` (or its subclass :class:`LimitError`)
for bad or oversized input and :class:`AnalysisCancelled` when the caller
asked them to stop.  Apart from ``TypeError``/``ValueError`` for wrong
arguments, no other exception leaves the core.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["AnalysisCancelled", "LimitError", "ParseError"]


class ParseError(ValueError):
    """Malformed, truncated or implausible input.

    ``offset`` is the position (byte offset or line number, as the raiser
    documents) where the problem was detected, if known.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        self.message = str(message)
        self.offset = offset
        super().__init__(self.message if offset is None else f"{self.message} (at {offset})")


class LimitError(ParseError):
    """A hard cap on a count, size, length or nesting depth was exceeded."""


class AnalysisCancelled(Exception):
    """Raised by long-running work when the caller asked it to stop."""
