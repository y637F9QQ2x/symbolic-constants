"""The numbers a report prints: exact, a lower bound, or not counted.

A :class:`Count` is a number of things together with how far it is known.
It is a lower bound (``lower_bound``) when some of the things it counts could
not be read, or a limit stopped the reading, and ``reasons`` says what; it is
not counted at all (``value`` None) when the command never got to count them.
:class:`Tally` builds one while things are counted one at a time, so a count
is tied to the reads that produced it: whoever counts says, for each thing it
could not tell, that it could not (:meth:`Tally.unknown`), and the count then
reads as a lower bound wherever it is shown.

Only :func:`.report.render` turns a count into text (``N``, ``at least N`` or
``not counted``), so whether a number reads as exact is decided in one place,
from the count itself.  A count may carry the unit of what it counts
(``unit``, ``(noun, plural)``, such as operands of the record): it is then
written with that noun, and :func:`.report.render` refuses to write it with
another one, so a count of operands can never read as one of sites.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

__all__ = ["Count", "Tally", "at_least", "count_of", "exactly", "not_counted"]


def _reasons(reasons: Iterable[str]) -> Tuple[str, ...]:
    """``reasons`` without empty or repeated ones, in their order."""
    kept: List[str] = []
    for reason in reasons:
        if not isinstance(reason, str):
            raise TypeError(f"a reason is text, not {type(reason).__name__}")
        if reason and reason not in kept:
            kept.append(reason)
    return tuple(kept)


def _unit(unit: object) -> Tuple[str, ...]:
    """``unit`` as ``()`` (none) or ``(noun, plural)``."""
    if unit == () or unit is None:
        return ()
    if not isinstance(unit, tuple) or len(unit) != 2 or not all(isinstance(word, str) and word for word in unit):
        raise TypeError("a unit is (noun, plural)")
    return unit  # type: ignore[return-value]


@dataclass(frozen=True)
class Count:
    """``value`` things (None: not counted), a lower bound when ``lower_bound``, for ``reasons``; ``unit`` is the
    ``(noun, plural)`` of what it counts, when the count carries it (it then takes no other noun)."""

    value: Optional[int]
    lower_bound: bool = False
    reasons: Tuple[str, ...] = ()
    unit: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.value is not None and (isinstance(self.value, bool) or not isinstance(self.value, int) or
                                       self.value < 0):
            raise ValueError(f"a count is a non-negative int or None, not {self.value!r}")
        if not isinstance(self.lower_bound, bool):
            raise TypeError("lower_bound is true or false")
        if self.value is None and self.lower_bound:
            raise ValueError("a count that was not taken is no lower bound")
        object.__setattr__(self, "reasons", _reasons(self.reasons))
        object.__setattr__(self, "unit", _unit(self.unit))

    @property
    def counted(self) -> bool:
        """Whether the things were counted at all."""
        return self.value is not None

    @property
    def is_exact(self) -> bool:
        """Whether the count is the number of things, not a lower bound or uncounted."""
        return self.value is not None and not self.lower_bound

    def of(self, noun: str, plural: str = "") -> "Count":
        """This count of ``noun`` (``plural`` defaults to the noun with an ``s``): it is written with that noun only."""
        return Count(self.value, self.lower_bound, self.reasons, (noun, plural or noun + "s"))

    def bounded(self, *reasons: str) -> "Count":
        """This count as a lower bound for ``reasons`` (unchanged when none is given, or when it was not taken)."""
        given = _reasons(reasons)
        if not given or self.value is None:
            return self
        return Count(self.value, True, self.reasons + given, self.unit)

    def less(self, amount: int) -> "Count":
        """What is left of this count once ``amount`` of the things it counts are set apart (never below 0): a
        lower bound stays one, with its reasons, and a count that was not taken stays so."""
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValueError(f"cannot set {amount!r} things apart")
        if self.value is None:
            return self
        return Count(max(0, self.value - amount), self.lower_bound, self.reasons, self.unit)

    def __add__(self, other: "Count") -> "Count":
        if not isinstance(other, Count):
            return NotImplemented
        if self.unit and other.unit and self.unit != other.unit:
            raise ValueError(f"cannot add {other.unit[1]} to {self.unit[1]}")
        unit = self.unit or other.unit
        if self.value is None or other.value is None:
            return Count(None, False, self.reasons + other.reasons, unit)
        return Count(self.value + other.value, self.lower_bound or other.lower_bound, self.reasons + other.reasons,
                     unit)


def exactly(value: int) -> Count:
    """``value`` things, every one of them counted."""
    return Count(value)


def at_least(value: int, *reasons: str) -> Count:
    """At least ``value`` things: ``reasons`` say why the others could not be counted (at least one)."""
    given = _reasons(reasons)
    if not given:
        raise ValueError("a lower bound says why it is one")
    return Count(value, True, given)


def not_counted(*reasons: str) -> Count:
    """Things that were not counted at all, for ``reasons``."""
    return Count(None, False, _reasons(reasons))


def count_of(value: int, reasons: Iterable[str] = ()) -> Count:
    """``value`` things: exact when ``reasons`` is empty, otherwise a lower bound for them."""
    given = _reasons(reasons)
    return Count(value, bool(given), given)


class Tally:
    """Counts things one at a time; each thing that could not be told makes the count a lower bound.

    ``add`` counts things that are known; ``unknown`` says that one or more
    things could not be told (whether they belong to the count), with why.
    :attr:`count` is exact exactly when nothing was unknown.
    """

    __slots__ = ("_value", "_reasons")

    def __init__(self) -> None:
        self._value = 0
        self._reasons: List[str] = []

    def add(self, amount: int = 1) -> None:
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValueError(f"cannot add {amount!r} to a count")
        self._value += amount

    def unknown(self, reason: str) -> None:
        """Something that may belong to the count could not be told, for ``reason``."""
        if not isinstance(reason, str) or not reason:
            raise ValueError("an unknown says why")
        if reason not in self._reasons:
            self._reasons.append(reason)

    @property
    def value(self) -> int:
        """The things counted so far (a lower bound when :attr:`count` says so)."""
        return self._value

    def __bool__(self) -> bool:
        """Whether anything was counted, or could not be told."""
        return bool(self._value or self._reasons)

    @property
    def count(self) -> Count:
        return count_of(self._value, self._reasons)
