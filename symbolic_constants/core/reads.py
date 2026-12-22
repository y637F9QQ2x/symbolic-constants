"""The answer of one read of Binary Ninja's data: found, absent or unreadable.

A :class:`Read` holds what one read of the view gave.  :data:`FOUND` carries
the value; :data:`ABSENT` means Binary Ninja answered that there is nothing
there (no such type, no stored record, no function at an address);
:data:`UNREADABLE` means it raised, or gave an answer it never gives for that
question (``None`` for an image base, an empty architecture name), so what
is there is unknown, and ``error`` says why.

An unreadable answer is never an absent one, and neither is ever a value:
:meth:`Read.get` raises unless the read was found, and there is deliberately
no getter with a default.  Whoever uses a read decides, in the open, what an
unknown means there: a count over it becomes a lower bound
(:class:`.counts.Count`), and no change of the view is made from it
(:mod:`.policy`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Generic, TypeVar

__all__ = ["ABSENT", "FOUND", "MAX_ERROR", "STATUSES", "UNREADABLE", "Read", "absent", "describe_error",
           "describe_value", "found", "unreadable"]

FOUND = "found"
ABSENT = "absent"
UNREADABLE = "unreadable"
STATUSES = (FOUND, ABSENT, UNREADABLE)
#: Longest text :func:`describe_error` gives (an exception can carry a message of any size).
MAX_ERROR = 1000

T = TypeVar("T")
U = TypeVar("U")


@dataclass(frozen=True)
class Read(Generic[T]):
    """What one read gave: its ``status`` (one of :data:`STATUSES`), the ``value`` when found, what was read
    (``source``, for reports) and, when it could not be read, why (``error``)."""

    status: str
    value: Any = None
    source: str = ""
    error: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"unknown read status {self.status!r}")
        if self.status != FOUND and self.value is not None:
            raise ValueError("only a found read holds a value")
        if self.status == UNREADABLE and not self.error:
            raise ValueError("an unreadable read says why")

    @property
    def is_found(self) -> bool:
        return self.status == FOUND

    @property
    def is_absent(self) -> bool:
        return self.status == ABSENT

    @property
    def is_unreadable(self) -> bool:
        return self.status == UNREADABLE

    def get(self) -> T:
        """The value; ``ValueError`` when the read was not found (an unknown is never a value)."""
        if self.status != FOUND:
            raise ValueError(f"{self.source or 'the read'} is {self.status}, so it has no value")
        return self.value  # type: ignore[no-any-return]

    def map(self, function: Callable[[T], U]) -> "Read[U]":
        """``function`` of the value when found; an absent or unreadable read stays as it is."""
        if self.status != FOUND:
            return self  # type: ignore[return-value]
        return Read(FOUND, function(self.value), self.source)

    def describe(self) -> str:
        """``source`` and, when it could not be read, why: for a problem line or a note."""
        what = self.source or "the read"
        if self.status == UNREADABLE:
            return f"{what} could not be read ({self.error})"
        return f"{what} is {self.status}"


def found(value: Any, source: str = "") -> Read:
    """A read that gave ``value``."""
    return Read(FOUND, value, source)


def absent(source: str = "") -> Read:
    """A read whose answer is that there is nothing there."""
    return Read(ABSENT, None, source)


def unreadable(source: str, error: object) -> Read:
    """A read that raised or gave an answer the API never gives; ``error`` (an exception or a text) says why."""
    return Read(UNREADABLE, None, source, describe_error(error))


def _type_name(value: object) -> str:
    """The name of ``value``'s type, or a stand-in when even that cannot be had."""
    try:
        name = type(value).__name__
    except Exception:  # a hostile metaclass: there is nothing else to name it by
        return "object"
    return name if isinstance(name, str) and name else "object"


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 3] + "..."


def describe_error(error: object) -> str:
    """An exception as ``Type: message`` (just its type when it has no message), any other object as text.

    It never raises: an object whose text cannot be made (its ``__str__`` raises, or gives no text) is given by
    its type's name, so a failure handler that describes what failed never fails itself.  The text is at most
    :data:`MAX_ERROR` characters.
    """
    try:
        if isinstance(error, BaseException):
            message = str(error)  # str() gives a str or raises
            text = f"{_type_name(error)}: {message}" if message else _type_name(error)
        else:
            text = str(error) or "no reason given"
    except Exception:  # the object cannot say what it is: its type still can
        text = _type_name(error)
    return _cut(text, MAX_ERROR)


def describe_value(value: object, limit: int = 60) -> str:
    """``repr(value)`` cut to ``limit`` characters; never raises (a value whose ``repr`` fails is named by type)."""
    try:
        text = repr(value)  # repr() gives a str or raises
    except Exception:  # a value that cannot be shown is still named by its type
        text = f"<{_type_name(value)}>"
    return _cut(text, max(limit, 4))
