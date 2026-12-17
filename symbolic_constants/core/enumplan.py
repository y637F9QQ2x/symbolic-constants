"""Which enumeration type a family's names go into, and what has to be added to it.

The display of a constant as a name is an enumeration display, so every
name lives in a small *family enumeration* such as ``HKEY_DEFINES_64``
(family ``HKEY``, 8-byte operands).  :func:`plan_family_enum` picks the
first of ``<FAMILY>_DEFINES_<bits>``, ``..._2`` ... ``..._16`` that can take
the wanted members: a free name (a new enumeration), or an enumeration of
the same width that has none of the names with another value and none of
the values under another name, so every value of an enumeration shows one
name.  A type of that name that is not an enumeration, or has another
width, is skipped; the user's own types are never changed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .corpus import is_identifier
from .defines import DefineSet, sanitize_family
from .errors import LimitError, ParseError
from .values import VALID_WIDTHS, fits, to_unsigned

__all__ = ["MAX_MEMBERS", "MAX_SUFFIX", "EnumPlan", "TypeInfo", "enum_name", "plan_family_enum", "plan_import",
           "stem_of"]

MAX_MEMBERS = 4096
MAX_SUFFIX = 16


@dataclass(frozen=True)
class TypeInfo:
    """What the view holds under a type name: an enumeration (``members``) or another type."""

    is_enum: bool
    width: int = 0
    members: Tuple[Tuple[str, int], ...] = ()


@dataclass(frozen=True)
class EnumPlan:
    """Define (``create``) or extend the enumeration ``type_name``; ``added`` are the new members."""

    type_name: str
    width: int
    members: Tuple[Tuple[str, int], ...]
    added: Tuple[Tuple[str, int], ...]
    create: bool

    @property
    def changes(self) -> bool:
        return self.create or bool(self.added)


Lookup = Callable[[str], Optional[TypeInfo]]


def enum_name(family: str, width: int, index: int = 1) -> str:
    """``<FAMILY>_DEFINES_<bits>`` (``index`` 1) or ``..._<index>``."""
    base = f"{sanitize_family(family)}_DEFINES_{8 * width}"
    return base if index == 1 else f"{base}_{index}"


def stem_of(type_name: str) -> Optional[str]:
    """The family of a type named like :func:`enum_name` (``HKEY_DEFINES_64_2`` -> ``HKEY``), else None."""
    head, sep, tail = type_name.rpartition("_DEFINES_")
    if not sep or not head:
        return None
    bits, _, index = tail.partition("_")
    if bits not in ("8", "16", "32", "64") or (index and (not index.isdigit() or not 2 <= int(index) <= MAX_SUFFIX)):
        return None
    return head


def _members(wanted: Sequence[Tuple[str, int]], width: int, allow_aliases: bool) -> List[Tuple[str, int]]:
    out: Dict[str, int] = {}
    values: Dict[int, str] = {}
    for name, value in wanted:
        if not is_identifier(name):
            raise ParseError(f"{str(name)[:64]!r} is not a C identifier")
        if isinstance(value, bool) or not isinstance(value, int) or not fits(value, width):
            raise ParseError(f"the value of {name} does not fit in {width} bytes")
        masked = to_unsigned(value, width)
        if name in out:
            if out[name] != masked:
                raise ParseError(f"{name} is wanted with two values")
            continue
        if masked in values and not allow_aliases:
            raise ParseError(f"{name} and {values[masked]} have the same value")
        out[name] = masked
        values.setdefault(masked, name)
    return list(out.items())


def _fits_into(info: TypeInfo, width: int, wanted: List[Tuple[str, int]], allow_aliases: bool) -> bool:
    if not info.is_enum or info.width != width:
        return False
    names = {name: to_unsigned(value, width) for name, value in info.members}
    values = {to_unsigned(value, width): name for name, value in info.members}
    for name, value in wanted:
        if name in names and names[name] != value:
            return False
        if not allow_aliases and value in values and values[value] != name and name not in names:
            return False
    return True


def plan_family_enum(lookup: Lookup, family: str, width: int, wanted: Sequence[Tuple[str, int]],
                     allow_aliases: bool = False) -> EnumPlan:
    """The enumeration for ``wanted`` ``(name, value)`` members of ``family`` at ``width`` bytes.

    ``lookup(type_name)`` tells what the view holds under a name (None when
    nothing).  Values are masked to ``width``.  :class:`LimitError` when no
    suffix up to ``_16`` fits or the enumeration would pass
    :data:`MAX_MEMBERS` members.
    """
    if isinstance(width, bool) or width not in VALID_WIDTHS:
        raise ValueError(f"invalid width {width!r}")
    members = _members(wanted, width, allow_aliases)
    if not members:
        raise ParseError("no members to add")
    if len(members) > MAX_MEMBERS:
        raise LimitError(f"more than {MAX_MEMBERS} members for one enumeration")
    for index in range(1, MAX_SUFFIX + 1):
        name = enum_name(family, width, index)
        info = lookup(name)
        if info is None:
            return EnumPlan(name, width, tuple(members), tuple(members), True)
        if not _fits_into(info, width, members, allow_aliases):
            continue
        present = {member for member, _value in info.members}
        added = tuple((member, value) for member, value in members if member not in present)
        combined = tuple((member, to_unsigned(value, width)) for member, value in info.members) + added
        if len(combined) > MAX_MEMBERS:
            continue
        return EnumPlan(name, width, combined, added, False)
    raise LimitError(f"no free enumeration name for family {family} at {8 * width} bits "
                     f"({enum_name(family, width)} to {enum_name(family, width, MAX_SUFFIX)} are taken)")


def plan_import(lookup: Lookup, define_set: DefineSet, width: int = 4) -> Tuple[EnumPlan, ...]:
    """One plan per family of an imported header.

    A family whose values do not all fit in ``width`` bytes gets 8-byte
    enumerations; names that share a value stay together (C enumerations
    allow it).  Enumerations of the same name from earlier imports are
    extended when they agree.
    """
    plans: List[EnumPlan] = []
    for family, members in define_set.families.items():
        family_width = width if all(fits(value, width) for _name, value in members) else 8
        for start in range(0, len(members), MAX_MEMBERS):
            plans.append(plan_family_enum(_overlay(lookup, plans), family, family_width,
                                          members[start:start + MAX_MEMBERS], allow_aliases=True))
    return tuple(plans)


def _overlay(lookup: Lookup, plans: Sequence[EnumPlan]) -> Lookup:
    """``lookup`` that also sees the enumerations ``plans`` will define."""
    planned = {plan.type_name: TypeInfo(True, plan.width, plan.members) for plan in plans}

    def find(name: str) -> Optional[TypeInfo]:
        return planned[name] if name in planned else lookup(name)

    return find
