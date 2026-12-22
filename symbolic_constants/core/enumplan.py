"""Which enumeration type a family's names go into, and what has to be added to it.

The display of a constant as a name is an enumeration display, so every
name lives in a small *family enumeration* such as ``HKEY_DEFINES_64``
(family ``HKEY``, 8-byte operands).  :func:`plan_family_enum` picks the
first of ``<FAMILY>_DEFINES_<bits>``, ``..._2`` ... ``..._16`` that can take
the wanted members: a free name (a new enumeration), or an enumeration of
the same width that has none of the names with another value and none of
the values under another name (judged on its whole member list, whatever
the names), so each wanted value shows its name.  Such an enumeration is
only extended: a plan holds the members to add (``added``), never a copy of
the members it has, and the writer appends them to the enumeration as the
view holds it when it is changed (after checking it again on a fresh read),
so its members stay exactly as they are.  An enumeration is planned for
extension only when every member value ``v`` it gave fits its width as an
unsigned number (``0 <= v < 1 << (8 * width)``), as Binary Ninja gives
them.  A type of that name that is not an enumeration, has another width,
has another member value, or cannot be read (the lookup says so with
``TypeInfo(False)``) is skipped and left unchanged.

Name stability: an enumeration the view already holds is never given a
new member (a name it does not hold yet) with a value one of its members
already holds, by either planner.  An enumeration display shows one member
per value, so such a member could change the name the operands showing
that enumeration display now, also the operands a recorded equate named.
:func:`plan_import` keeps the aliases a header defines among its own new
names, and names the enumeration holds already, with their value, stay
as they are.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from .corpus import is_identifier
from .defines import DefineSet, sanitize_family
from .errors import AnalysisCancelled, LimitError, ParseError
from .values import VALID_WIDTHS, fits, to_unsigned

__all__ = ["MAX_MEMBERS", "MAX_SUFFIX", "EnumChange", "EnumPlan", "TypeInfo", "aliased_values", "enum_name",
           "fits_into", "plan_family_enum", "plan_import", "stem_of"]

MAX_MEMBERS = 4096
MAX_SUFFIX = 16
#: Family chunks :func:`plan_import` plans between two cancellation checks.
_POLL_CHUNKS = 64


@dataclass(frozen=True)
class TypeInfo:
    """What the view holds under a type name: an enumeration (``members``), or (``is_enum`` False) another type,
    one that cannot be read, or an enumeration that may not be changed; the planners never change the latter.

    ``members`` are the enumeration's members as the view gave them, to decide whether it can take new ones
    (a plan never redefines them).  ``reason`` says why a name is skipped, and ``unknown`` that it is skipped
    because what it holds could not be read or confirmed (not because it is taken); both are for reports and
    take no part in comparisons.
    """

    is_enum: bool
    width: int = 0
    members: Tuple[Tuple[str, int], ...] = ()
    reason: str = field(default="", compare=False)
    unknown: bool = field(default=False, compare=False)


@dataclass(frozen=True)
class EnumPlan:
    """Define (``create``) the enumeration ``type_name``, or extend it with ``added``, the new members.

    A plan holds only what it adds: the writer appends ``added`` to the enumeration as the view holds it when it
    is changed, after checking again with :func:`fits_into` (``allow_aliases`` as it was planned).
    ``existing`` is the number of members the enumeration had when it was planned (0 for a new one); ``skipped``
    says why each name before ``type_name`` was passed over (for reports).  None of the three takes part in
    comparisons.
    """

    type_name: str
    width: int
    added: Tuple[Tuple[str, int], ...]
    create: bool
    skipped: Tuple[str, ...] = field(default=(), compare=False)
    existing: int = field(default=0, compare=False)
    allow_aliases: bool = field(default=False, compare=False)

    @property
    def changes(self) -> bool:
        return self.create or bool(self.added)


@dataclass(frozen=True)
class EnumChange:
    """What the change an :class:`EnumPlan` planned did, as it was read back once it was made.

    ``type_id`` and ``members`` (how many it holds) are the enumeration's as read back; ``created`` tells whether it
    was defined anew and ``added`` holds the members appended to it: none when it held them already when it was
    changed (the user added them while the command ran, for example), so nothing was done.  A report says what was
    created or extended, and counts the members added, from this alone, never from the plan.
    """

    type_id: str
    members: int
    created: bool = False
    added: Tuple[Tuple[str, int], ...] = ()

    @property
    def changed(self) -> bool:
        return self.created or bool(self.added)


Lookup = Callable[[str], Optional[TypeInfo]]


def enum_name(family: str, width: int, index: int = 1) -> str:
    """``<FAMILY>_DEFINES_<bits>`` (``index`` 1) or ``..._<index>``."""
    base = f"{sanitize_family(family)}_DEFINES_{8 * width}"
    return base if index == 1 else f"{base}_{index}"


def _suffix_index(index: str) -> bool:
    """Whether ``index`` is the ``_<n>`` suffix of :func:`enum_name` (one or two ASCII digits, 2 to 16)."""
    return len(index) <= 2 and index.isascii() and index.isdigit() and 2 <= int(index) <= MAX_SUFFIX


def stem_of(type_name: str) -> Optional[str]:
    """The family of a type named like :func:`enum_name` (``HKEY_DEFINES_64_2`` -> ``HKEY``), else None.

    Never raises for any text: a suffix of other digits (superscript, circled
    or Arabic-Indic digits, or thousands of digits) is simply not a suffix.
    """
    head, sep, tail = type_name.rpartition("_DEFINES_")
    if not sep or not head:
        return None
    bits, _, index = tail.partition("_")
    if bits not in ("8", "16", "32", "64") or (index and not _suffix_index(index)):
        return None
    return head


def aliased_values(members: Iterable[Tuple[object, object]], width: int) -> FrozenSet[int]:
    """The values, unsigned at ``width`` bytes, that members of two or more different names hold.

    ``members`` is the whole member list of an enumeration, whatever its
    names: a member whose name is no C identifier, or longer than a corpus
    keeps (see :func:`.corpus.from_records`), is never offered as a name, but
    Binary Ninja's enumeration display may still show it for its value.  The
    display shows one member per value, so an enumeration cannot be relied on
    to show a chosen member of one of these values.  The same name twice
    with one value is no alias; a value that is not an int is ignored.
    ``ValueError`` for a width other than 1, 2, 4 or 8.
    """
    if isinstance(width, bool) or width not in VALID_WIDTHS:
        raise ValueError(f"invalid width {width!r}")
    first_holder: Dict[int, object] = {}
    aliased: Set[int] = set()
    for name, value in members:
        if isinstance(value, bool) or not isinstance(value, int):
            continue
        masked = to_unsigned(value, width)
        if first_holder.setdefault(masked, name) != name:
            aliased.add(masked)
    return frozenset(aliased)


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


def fits_into(info: TypeInfo, width: int, wanted: Sequence[Tuple[str, int]], allow_aliases: bool) -> bool:
    """Whether ``info`` can take ``wanted`` (masked to ``width``) without changing a name it shows.

    It must be an enumeration of ``width`` bytes whose every member value is
    an int ``v`` with ``0 <= v < 1 << (8 * width)`` (as Binary Ninja gives
    them; another value is an answer it never gives, so the type is left as
    it is), and judged on its whole member list (whatever the names):

    - no wanted name may be a member with another value;
    - no wanted name that is not a member yet may have a value a member
      already holds, whatever ``allow_aliases`` says: an enumeration display
      shows one member per value, so the new name could replace the name
      the operands showing this enumeration display now (name stability);
    - unless ``allow_aliases``, a wanted name that is a member already may
      not share its value with another member either, since of two aliases
      only one can ever be shown.

    With ``allow_aliases`` (a header import) names that are members already
    with their value, and aliases among the new names themselves, are fine.
    """
    if not info.is_enum or info.width != width:
        return False
    limit = 1 << (8 * width)
    names: Dict[str, int] = {}
    holders: Dict[int, Set[str]] = {}
    for name, value in info.members:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < limit:
            return False  # not a value Binary Ninja gives for this width: the type is left as it is
        if names.setdefault(name, value) != value:  # one name with two values: no wanted name can rely on it
            names[name] = -1
        holders.setdefault(value, set()).add(name)
    for name, value in wanted:
        if name in names:
            if names[name] != value or (not allow_aliases and holders[value] - {name}):
                return False
        elif value in holders:
            return False
    return True


_fits_into = fits_into  # the former private name


def plan_family_enum(lookup: Lookup, family: str, width: int, wanted: Sequence[Tuple[str, int]],
                     allow_aliases: bool = False) -> EnumPlan:
    """The enumeration for ``wanted`` ``(name, value)`` members of ``family`` at ``width`` bytes.

    ``lookup(type_name)`` tells what the view holds under a name: None only
    when the name is known to be free, ``TypeInfo(False)`` for a type that
    is no enumeration or that cannot be read (it is skipped and never
    replaced).  Wanted values are masked to ``width``.  An enumeration the
    view holds is used only when :func:`fits_into` says so, so it never
    gains a new name for a value one of its members holds; the plan holds
    only the members it adds (``added``).  ``allow_aliases`` lets wanted
    names share a value with each other.  :class:`LimitError` when no suffix
    up to ``_16`` fits or the enumeration would pass :data:`MAX_MEMBERS`
    members.
    """
    return _plan(lookup, family, width, wanted, allow_aliases)[0]


def _plan(lookup: Lookup, family: str, width: int, wanted: Sequence[Tuple[str, int]],
          allow_aliases: bool) -> Tuple[EnumPlan, Tuple[Tuple[str, int], ...]]:
    """:func:`plan_family_enum` and the members the enumeration holds once the plan is carried out (as the
    lookup gave them, then the additions), for planning the next chunk of the same family."""
    if isinstance(width, bool) or width not in VALID_WIDTHS:
        raise ValueError(f"invalid width {width!r}")
    members = _members(wanted, width, allow_aliases)
    if not members:
        raise ParseError("no members to add")
    if len(members) > MAX_MEMBERS:
        raise LimitError(f"more than {MAX_MEMBERS} members for one enumeration")
    skipped: List[str] = []
    unknown: List[str] = []
    for index in range(1, MAX_SUFFIX + 1):
        name = enum_name(family, width, index)
        info = lookup(name)
        if info is None:
            return EnumPlan(name, width, tuple(members), True, tuple(skipped), 0, allow_aliases), tuple(members)
        if not fits_into(info, width, members, allow_aliases):
            skipped.append(info.reason or f"{name} cannot take the names without changing a name it shows")
            if info.unknown:
                unknown.append(info.reason or name)
            continue
        present = {member for member, _value in info.members}
        added = tuple((member, value) for member, value in members if member not in present)
        combined = tuple(info.members) + added
        if len(combined) > MAX_MEMBERS:
            skipped.append(f"{name} would hold more than {MAX_MEMBERS} members")
            continue
        return EnumPlan(name, width, added, False, tuple(skipped), len(info.members), allow_aliases), combined
    names = f"{enum_name(family, width)} to {enum_name(family, width, MAX_SUFFIX)}"
    if unknown:
        listed = "; ".join(unknown[:3]) + ("; and more" if len(unknown) > 3 else "")
        raise LimitError(f"no free enumeration name for family {family} at {8 * width} bits ({names} are taken or "
                         f"could not be read: {listed})")
    raise LimitError(f"no free enumeration name for family {family} at {8 * width} bits ({names} are taken)")


def plan_import(lookup: Lookup, define_set: DefineSet, width: int = 4,
                should_cancel: Optional[Callable[[], bool]] = None) -> Tuple[EnumPlan, ...]:
    """One plan per family of an imported header.

    A family whose values do not all fit in ``width`` bytes gets 8-byte
    enumerations; names of the header that share a value stay together (C
    enumerations allow it).  An enumeration of the same name and width that
    the view already holds (from an earlier import or Name Constant, for
    example) is extended only when ``lookup`` reports it as an enumeration
    that may be extended (see :class:`TypeInfo`), every member value fits the
    width as an unsigned number, none of its members has one of the names
    with another value and none of the names it does not hold yet has a
    value one of its members holds (see :func:`fits_into`), so no name it
    shows changes, also not the name of a recorded equate, and the names it
    lacks are appended to it; otherwise the family goes to the next
    ``..._<n>`` suffix.  Names it holds already,
    with their value, are a re-import and change nothing.  The
    work is linear in the number of families: one overlay of the planned
    enumerations is kept and updated.
    ``should_cancel`` is asked every :data:`_POLL_CHUNKS` family chunks
    (:class:`AnalysisCancelled`).
    """
    plans: List[EnumPlan] = []
    planned: Dict[str, TypeInfo] = {}
    overlay = _overlay(lookup, planned)
    chunks = 0
    for family, members in define_set.families.items():
        family_width = width if all(fits(value, width) for _name, value in members) else 8
        for start in range(0, len(members), MAX_MEMBERS):
            if should_cancel is not None and chunks % _POLL_CHUNKS == 0 and should_cancel():
                raise AnalysisCancelled("cancelled while planning the enumerations")
            chunks += 1
            plan, combined = _plan(overlay, family, family_width, members[start:start + MAX_MEMBERS], True)
            plans.append(plan)
            planned[plan.type_name] = TypeInfo(True, plan.width, combined)
    return tuple(plans)


def _overlay(lookup: Lookup, planned: Dict[str, TypeInfo]) -> Lookup:
    """``lookup`` that also sees the enumerations in ``planned`` (which the caller keeps adding to)."""

    def find(name: str) -> Optional[TypeInfo]:
        return planned[name] if name in planned else lookup(name)

    return find
