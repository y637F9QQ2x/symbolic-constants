"""The decisions behind every change of the view, made only on what was read (never on an unknown).

The adapter reads Binary Ninja's data into :class:`~.reads.Read` answers and
calls these pure functions to decide what it may change; it then only
carries the decisions out.  Each rule refuses to act on an answer it cannot
trust:

- :func:`enum_slot`: whether a family enumeration name may be defined anew
  (only when the type is absent and no recorded equate names it), extended
  (only an unsigned enumeration read in full, every member named and holding
  a value that fits its width; the writer appends to it as the view holds
  it, never defining it again from what was read) or must be skipped, with
  why;
- :func:`shows_alone`: whether an enumeration shows a name for a value (the
  one alias rule: on the one read of the enumeration a command makes, it
  decides every operand's verdict and whether the enumeration may be used;
  a change is confirmed with it once it is made, and the Equates table and
  Remove Equate check a site with it);
- :func:`changed_as_planned`: whether an enumeration read back right after a
  change is exactly the one the change made (its members as they were, then
  the new ones), or the change is refused;
- :func:`operand_verdict`: what happens to one target operand of Name
  Constant (a display is set only when everything it depends on was read),
  for every operand of every width, also where nothing can be applied;
- :func:`is_ours`: whether a display is one this plugin set, from the record
  alone (the record holds the operand under an equate whose enumeration has
  the display's type id), and :func:`previous_display`: which display the
  record keeps for an operand to put back later;
- :func:`site_state`: whether a recorded site still shows its enumeration,
  and which displays Remove Equate may restore (a site whose state is not
  known stays recorded, and an absence that would drop it from the record
  must be confirmed by a second read: the functions at its address are a
  whole list only when the basic blocks there agree), and
  :func:`legacy_split`: how a site of a format-1 record is written as one
  site per function it stands for, from a whole list of them only;
- :func:`record_binding` and :func:`bound_enumeration`: the enumeration a
  recorded equate is tied to (its type id never changes, and a name of a
  type-library enumeration the record holds is not imported again), each
  refusal written from where the binding comes from (:class:`Binding`);
- :func:`equate_binding`: the one decision for an equate whose type id is not
  known (a format-1 record names its enumeration only), from the displays read
  at its sites: a display that is no enumeration (or whose enumeration is
  gone) does not show it whatever its type id, an enumeration display that
  holds its name alone confirms that enumeration's type id, and displays that
  could not be read, a listing not confirmed whole, an enumeration display
  that does not show the name alone (its own enumeration edited since, or
  another one: only its contents could tell) and two enumerations that both
  show it leave it unknown; one that every display decides against shows
  nowhere and is gone like any gone equate;
- :func:`confirmed_slot`: :func:`enum_slot` on two independent reads of an
  enumeration (the type and the copy an extension appends to), so one read
  may refuse an extension but never permit one;
- :func:`operand_outcome` and :func:`tally_operands`: how one operand is
  counted from the verdicts of its displays (Binary Ninja keys a display on a
  token's raw value, and the disassembly and the IL of one operand can carry
  two), and every count of Name Constant's report taken from those outcomes
  alone (a problem kind counts only the operands kept for it);
- :func:`site_operands` and :func:`operand_count`: the one unit of every count
  over the record, an operand of one function (a site of a format-1 record
  stands for the operand of every function of its architecture there).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Collection, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .counts import Count, Tally
from .enumplan import TypeInfo, aliased_values
from .reads import ABSENT, FOUND, UNREADABLE, Read
from .state import MAX_TEXT, Equate, OperandKey, Site, operand_of
from .values import VALID_WIDTHS, to_unsigned

__all__ = [
    "ALIASED",
    "ALREADY",
    "APPLIED",
    "BOUND",
    "CHANGE",
    "DEFAULT_DISPLAY",
    "ENUMERATION_DISPLAY",
    "GONE",
    "KEPT",
    "KEPT_UNREADABLE",
    "KEPT_UNRECORDABLE",
    "LACKS",
    "NOWHERE",
    "OPERAND",
    "OPERANDS_UNKNOWN",
    "OTHER_WIDTH",
    "PENDING",
    "PROBLEM_KINDS",
    "SHOWN",
    "SHOWS",
    "UNKNOWN",
    "UNSPLIT",
    "EXTENSION_CONDITIONS",
    "Binding",
    "EnumFacts",
    "EquateBinding",
    "OperandRead",
    "OperandTally",
    "SeenDisplay",
    "SeenSite",
    "bound_enumeration",
    "c_values",
    "changed_as_planned",
    "confirmed_slot",
    "enum_slot",
    "equate_binding",
    "is_ours",
    "legacy_split",
    "operand_count",
    "operand_outcome",
    "operand_verdict",
    "ours_among",
    "previous_display",
    "problem_kind",
    "record_binding",
    "shows_alone",
    "site_operands",
    "site_state",
    "tally_operands",
]

#: Binary Ninja's ``IntegerDisplayType`` numbers of the two displays the rules name.
DEFAULT_DISPLAY = 0
ENUMERATION_DISPLAY = 12


# --------------------------------------------------------------------------- enumerations


@dataclass(frozen=True)
class EnumFacts:
    """A type as Binary Ninja gives it: an enumeration (``is_enum``) of ``width`` bytes, ``signed`` or not, with
    its ``members`` as ``(name, value)`` in order (``value`` None for an auto-numbered member); or another type."""

    is_enum: bool
    width: int = 0
    signed: bool = False
    members: Tuple[Tuple[str, Optional[int]], ...] = ()


def c_values(members: Iterable[Tuple[object, object]]) -> Tuple[Tuple[object, int], ...]:
    """``members`` with the value C gives each one: an auto-numbered member (None) is one more than the member
    before it, 0 when it is the first."""
    out: List[Tuple[object, int]] = []
    previous = -1
    for name, value in members:
        number = previous + 1 if value is None else value
        if isinstance(number, bool) or not isinstance(number, int):
            raise ValueError(f"the value of {name!r} is not an int")
        previous = number
        out.append((name, number))
    return tuple(out)


#: Every condition an enumeration already in the view must meet before names are appended to it, by Name Constant...
#: and by Import #define Constants from Header... alike, as the README writes it in each place it says when an
#: enumeration is extended (its tests hold the documents to this one list): :func:`enum_slot` refuses an enumeration
#: that misses one of the first five, the planner (``core.enumplan``) one that would pass
#: :data:`.enumplan.MAX_MEMBERS` members, and :func:`.enumplan.fits_into` one that misses one of the last two.
EXTENSION_CONDITIONS = (
    "it is unsigned",
    "it has at least one member",
    "every member of it has a name",
    "it has no auto-numbered member",
    "every member value of it fits its width as an unsigned number",
    "it stays within 4,096 members",
    "none of its members has one of the names with another value",
    "none of the names it does not hold yet has a value one of its members already holds",
)


def enum_slot(read: Read, name: str, named_by_record: bool = False) -> Optional[TypeInfo]:
    """What the family enumeration name ``name`` holds, as :func:`.enumplan.plan_family_enum` takes it.

    ``read`` is what the view gave for the name (its value an :class:`EnumFacts`).  The answer is None (the
    name is free and a new enumeration may be defined) only when the read is absent and no recorded equate
    names the type (``named_by_record``): an equate's enumeration that the view says is gone may yet be there.
    It is ``TypeInfo(True, width, members)`` (the enumeration may be extended; ``members`` as read, to decide
    whether it can take the new ones) only for an unsigned enumeration of 1, 2, 4 or 8 bytes with at least one
    member, every member named and holding an explicit value that fits its width as an unsigned number, as Binary
    Ninja gives the values its display compares.  An enumeration without members is a read like any other (C++
    debug information holds such enumerations); this rule alone leaves it as it is, so the family takes the next
    name.  The writer never defines such an enumeration again from these members: it appends the new ones to the
    enumeration as the view holds it, so the values its members store stay as they are.  Otherwise it is
    ``TypeInfo(False, reason=...)``: the name is skipped and the type there is left unchanged.
    """
    if read.status == ABSENT:
        if named_by_record:
            return TypeInfo(False, reason=f"{name} is named by a recorded equate, but the view gave no type of that "
                                          "name", unknown=True)
        return None
    if read.status == UNREADABLE:
        return TypeInfo(False, reason=f"{name} could not be read ({read.error})", unknown=True)
    facts = read.get()
    if not isinstance(facts, EnumFacts) or not facts.is_enum:
        return TypeInfo(False, reason=f"{name} is another type")
    width = facts.width
    if isinstance(width, bool) or width not in VALID_WIDTHS:
        return TypeInfo(False, reason=f"{name} has {width} bytes")
    if facts.signed:
        return TypeInfo(False, reason=f"{name} is signed")
    if not facts.members:  # a mutation policy: an enumeration without members is not extended
        return TypeInfo(False, reason=f"{name} has no members")
    limit = 1 << (8 * width)
    for member, value in facts.members:
        if not isinstance(member, str) or not member:
            return TypeInfo(False, reason=f"{name} gave a member without a name", unknown=True)
        if value is None:
            return TypeInfo(False, reason=f"{name} has an auto-numbered member")
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < limit:
            return TypeInfo(False, reason=f"{name} has a member value outside its width")
    return TypeInfo(True, width, tuple((member, value) for member, value in facts.members))


def _signedness(facts: EnumFacts) -> str:
    return "signed" if facts.signed else "unsigned"


def _disagreement(mine: object, theirs: object) -> str:
    """Why a copy of an enumeration (``theirs``) does not read as the enumeration did (``mine``): the first fact
    :func:`enum_slot` decides on that differs."""
    if not isinstance(theirs, EnumFacts) or not theirs.is_enum:
        return "a copy of it is no enumeration"
    if isinstance(mine, EnumFacts) and bool(theirs.signed) != bool(mine.signed):
        return f"a copy of it is {_signedness(theirs)}, though it read as {_signedness(mine)}"
    if isinstance(mine, EnumFacts) and theirs.width != mine.width:
        return f"a copy of it has {theirs.width} bytes, though it read as {mine.width}"
    return "a copy of it does not hold the members it was read with"


def confirmed_slot(read: Read, copy: Read, name: str) -> Optional[TypeInfo]:
    """What :func:`enum_slot` decides for the enumeration ``name`` from two independent reads of every fact it decides
    on (its width, its signedness and its members): ``read``, the type as the view gives it, and ``copy``, the copy
    an extension appends to (Binary Ninja reads a copy's facts through other calls than a type's).

    The decision of ``read`` stands only when ``copy`` gives the same one, so a single read may refuse an extension
    but never permit one: an answer that comes back empty (an unsigned answer of a signed enumeration, say) is no
    permission.  When they disagree, or the copy cannot be read, the answer is ``TypeInfo(False, unknown=True)``
    with why."""
    first = enum_slot(read, name)
    if first is None or not first.is_enum:
        return first
    if copy.status == UNREADABLE:
        return TypeInfo(False, reason=f"its copy could not be read ({copy.error})", unknown=True)
    if enum_slot(copy, name) == first:
        return first
    return TypeInfo(False, reason=_disagreement(read.value, copy.value), unknown=True)


#: How an enumeration stands to a name and a value (see :func:`shows_alone`).
SHOWS = "shows"
LACKS = "lacks"
ALIASED = "aliased"
OTHER_WIDTH = "other width"


def shows_alone(width: int, members: Iterable[Tuple[object, object]], name: str, value: int,
                operand_width: int) -> str:
    """How an enumeration of ``width`` bytes with ``members`` stands to ``name`` for an ``operand_width``-byte
    ``value``: the one alias rule.

    :data:`SHOWS` when it has the operand's width, holds ``name`` with that value and no member of another
    name holds the value, so the member Binary Ninja's enumeration display shows for it is ``name``;
    :data:`ALIASED` when it holds ``name`` with the value but another member holds the value too (the display
    shows one member per value, and which one is not known); :data:`OTHER_WIDTH` when it holds ``name`` but
    has another width than the operand (what the display shows then is not known either); :data:`LACKS`
    otherwise.  Every member counts, whatever its name, and values are compared at the enumeration's width
    (an auto-numbered member has the value C gives it).
    """
    numbered = c_values(members)
    if isinstance(width, bool) or width not in VALID_WIDTHS or width != operand_width:
        return OTHER_WIDTH if any(member == name for member, _value in numbered) else LACKS
    masked = to_unsigned(value, width)
    if (name, masked) not in {(member, to_unsigned(member_value, width)) for member, member_value in numbered}:
        return LACKS
    return ALIASED if masked in aliased_values(numbered, width) else SHOWS


def _member_text(member: Tuple[object, object]) -> str:
    name, value = member
    shown = "auto-numbered" if value is None else (f"{value:#x}" if isinstance(value, int) else repr(value))
    return f"{name} = {shown}"


def changed_as_planned(facts: object, expected: Sequence[Tuple[str, int]], width: int) -> str:
    """Why an enumeration read back right after it was changed is not the one the change made, ``""`` when it is.

    It must be an unsigned enumeration (:class:`EnumFacts`) of ``width`` bytes whose members are exactly
    ``expected``, in order: the members it held when the change was made (on the read right before it), each with
    the value it stored, then the members the change added; values are compared at ``width`` bytes.  So a member
    lost or changed on the way, or one that appeared between the two reads (an alias, perhaps), refuses the change,
    whatever the change added.
    """
    if not isinstance(facts, EnumFacts) or not facts.is_enum:
        return "it is no enumeration"
    if isinstance(facts.width, bool) or facts.width != width:
        return f"it has {facts.width} bytes, not {width}"
    if facts.signed:
        return "it is signed"
    limit = 1 << (8 * width)
    got = [(name, value % limit if isinstance(value, int) and not isinstance(value, bool) else value)
           for name, value in facts.members]
    want = [(name, to_unsigned(value, width)) for name, value in expected]
    for index, (held, wanted) in enumerate(zip(got, want)):
        if held != wanted:
            return f"its member {index + 1} is {_member_text(held)}, not {_member_text(wanted)}"
    if len(got) < len(want):
        return f"it lacks {_member_text(want[len(got)])}"
    if len(got) > len(want):
        return f"it holds {_member_text(got[len(want)])} too"
    return ""


# --------------------------------------------------------------------------- one target operand of Name Constant

#: How :func:`operand_verdict` counts one target operand.
ALREADY = "already"
PENDING = "pending"
CHANGE = "change"
KEPT = "kept"
KEPT_UNREADABLE = "kept: display unreadable"
KEPT_UNRECORDABLE = "kept: type id too long for the record"
#: Kept because a site of a format-1 record of the chosen name stands for the operand and could not be written as one
#: site per function (the functions at its address could not be read as a whole list), so the record could not hold
#: the operand's own site beside it (see :func:`legacy_split`).
UNSPLIT = "kept: an earlier record of it could not be written per function"
#: How :func:`operand_outcome` counts a display that was set to show the name.
APPLIED = "applied"


@dataclass(frozen=True)
class OperandRead:
    """What was read about one target operand before anything is changed.

    ``display`` is ``(display type, enumeration type id)``, None when Binary Ninja could not give it.
    ``ours`` tells whether that display is one this plugin set (:func:`is_ours`; None: that could not be told).
    ``recorded`` is the record's entry of the operand (the key of the equate that holds it, and the site).
    ``arch_known`` is False when the operand's function or architecture could not be read, so the record could
    not hold the operand.  ``shows_name`` tells whether the display is another enumeration than the chosen one
    that shows the name for the value already (None: that could not be told).  ``unsplit`` is True when a site of a
    format-1 record of the chosen name stands for the operand and could not be written as one site per function, so
    the record could not hold the operand's own site (:data:`UNSPLIT`).
    """

    display: Optional[Tuple[int, str]]
    ours: Optional[bool] = False
    recorded: Optional[Tuple[str, Site]] = None
    arch_known: bool = True
    shows_name: Optional[bool] = False
    unsplit: bool = False


def is_ours(display: Optional[Tuple[int, str]], recorded: Optional[Tuple[str, Site]], held_type_id: Optional[str],
            enumeration: int = ENUMERATION_DISPLAY) -> Optional[bool]:
    """Whether ``display`` is one this plugin set, decided from the record alone.

    It is when the record holds the operand (``recorded``) under an equate whose enumeration has the type id
    ``held_type_id`` and the display is that enumeration.  A display that merely shows an enumeration some
    equate uses is not: the user may have set it, and neither is any display of an equate that shows nowhere
    (``held_type_id`` ``""``, see :attr:`.state.Equate.nowhere`).  None when the display, or the type id of the
    equate that holds the operand (``held_type_id`` None: a format-1 record whose displays do not tell it), is not
    known.
    """
    if display is None:
        return None
    if recorded is None:
        return False
    if display[0] != enumeration or not display[1]:
        return False
    if held_type_id is None:
        return None
    return bool(held_type_id) and display[1] == held_type_id


def ours_among(display: Optional[Tuple[int, str]], holders: Sequence[Tuple[Tuple[str, Site], Optional[str]]],
               enumeration: int = ENUMERATION_DISPLAY) -> Tuple[Optional[bool], Optional[Tuple[str, Site]]]:
    """Whether ``display`` is one this plugin set, among every recorded site that holds the operand, and the site
    whose display it is.

    ``holders`` are those sites, each ``((key of its equate, site), the type id of the equate's enumeration, None
    when it is not known)``: the record keeps an operand's site under every name it was given (a site never leaves
    the record because of a change Binary Ninja's undo can revert), and the one whose enumeration the display shows
    is the one that set it (:func:`is_ours` of each).  ``(True, that site)`` when one is, ``(None, None)`` when none
    is and one could not tell (or the display is not known), ``(False, None)`` otherwise.
    """
    if display is None:
        return None, None
    unknown = False
    for recorded, type_id in holders:
        answer = is_ours(display, recorded, type_id, enumeration)
        if answer:
            return True, recorded
        unknown = unknown or answer is None
    return (None if unknown else False), None


def previous_display(read: OperandRead, default: int = DEFAULT_DISPLAY) -> Tuple[int, str]:
    """The display the record keeps for an operand whose display is about to be set, to put back later.

    When the operand's display is the enumeration of the equate the record holds it under (:func:`is_ours`), the
    display it had before that equate carries over; otherwise its current display is kept (a display that only
    shows some enumeration of the record, such as one the user selected, is the one to put back).
    """
    if read.recorded is not None and read.ours:
        earlier = read.recorded[1]
        return earlier.prev_display, earlier.prev_typeid
    return read.display if read.display is not None else (default, "")


def operand_verdict(read: OperandRead, known_id: str, shows_known: Callable[[], Optional[bool]], overwrite: bool,
                    settled: Optional[str] = None, enumeration: int = ENUMERATION_DISPLAY,
                    default: int = DEFAULT_DISPLAY) -> str:
    """How one target operand is counted, and whether its display is set: the one place that decides it.

    Before anything is changed (``settled`` None):

    - :data:`KEPT_UNREADABLE` when its display, its architecture, whether that display is one of a recorded
      equate, or whether the enumeration it shows shows the name could not be read: no display is set from
      an unknown, and the operand may show the name (so an already showing count becomes a lower bound);
    - when it shows the chosen enumeration (``known_id``): :data:`ALREADY` when that enumeration shows the
      name for the value now (``shows_known()`` True), :data:`PENDING` when it does not yet (False), whatever
      ``overwrite`` says, and :data:`KEPT_UNREADABLE` when that cannot be told (None);
    - :data:`ALREADY` when it shows another enumeration that shows the name for the value alone: its display
      is left as it is;
    - :data:`KEPT` when another display was set, ``overwrite`` is off and it is no enumeration of a recorded
      equate;
    - :data:`KEPT_UNRECORDABLE` when its display is an enumeration whose type id the record cannot hold as the
      display to restore (longer than :data:`.state.MAX_TEXT`), unless it is ours and the record holds the
      operand already (its first display comes from there);
    - :data:`UNSPLIT` when it would change but the record could not hold its site (``read.unsplit``);
    - :data:`CHANGE` otherwise.

    Once the chosen enumeration was made or not (``settled`` is its type id now, ``""`` when it was not made
    or could not be used): a :data:`PENDING` or :data:`CHANGE` operand whose display is that enumeration is
    :data:`ALREADY`; otherwise a :data:`PENDING` one is :data:`KEPT`, and a :data:`CHANGE` one stays
    :data:`CHANGE` when the enumeration was made and is :data:`KEPT` when not.  The other verdicts do not
    change.
    """
    if read.display is None or read.ours is None or not read.arch_known:
        return KEPT_UNREADABLE
    display, current = read.display
    shows_enum = display == enumeration
    if known_id and shows_enum and current == known_id:
        answer = shows_known()
        if answer is None:
            return KEPT_UNREADABLE
        if answer:
            return ALREADY
        first = PENDING
    elif shows_enum and read.shows_name is None:
        return KEPT_UNREADABLE
    elif shows_enum and read.shows_name:
        return ALREADY
    elif display != default and not overwrite and not read.ours:
        return KEPT
    elif len(current) > MAX_TEXT and not (read.ours and read.recorded is not None):
        return KEPT_UNRECORDABLE
    elif read.unsplit:
        return UNSPLIT
    else:
        first = CHANGE
    if settled is None:
        return first
    if settled and shows_enum and current == settled:
        return ALREADY
    return CHANGE if first == CHANGE and settled else KEPT


# --------------------------------------------------------------------------- a recorded site

#: Where a recorded site stands (see :func:`site_state`).
SHOWN = "shown"
GONE = "gone"
UNKNOWN = "unknown"


def site_state(entries: Sequence[Tuple[Optional[bool], Optional[bool]]], complete: Optional[bool] = False,
               legacy: bool = True) -> Tuple[str, Tuple[int, ...], bool]:
    """Whether a recorded site still shows its enumeration, from the functions that were read for it.

    Each entry is ``(the function is the one that holds the site's display, its display there is the
    enumeration)``, each True, False or None when it could not be read, for every function the listing of the
    site's address gave; ``complete`` is True only when a second, independent read confirmed that listing whole (the
    basic blocks there belong to exactly the functions listed), False or None otherwise.  For a site of the current
    format the function holding the display is the one with the site's start and architecture; for a ``legacy``
    site (format 1, no function recorded) it is every function of the site's architecture, and when no function has
    it and none could have it, every function is (the site was recorded with another architecture name).  The
    answer is ``(state, showing, unknown)``: ``showing`` holds the indexes of the deciding functions whose display
    is the enumeration (those Remove Equate restores), ``unknown`` is True when a deciding display could not be
    read, a function that could not be told apart shows the enumeration or could not be read either, or the listing
    was not confirmed whole (a function that was not listed may hold the display); ``state`` is :data:`SHOWN` when a
    deciding function shows it, :data:`UNKNOWN` when ``unknown``, and :data:`GONE` only on what was read: every
    deciding display was read and none is the enumeration, on a listing confirmed whole.  A site whose state is not
    known stays recorded, even when another function had its display restored.
    """
    deciding = [index for index, (holds, _shows) in enumerate(entries) if holds is True]
    uncertain = [index for index, (holds, _shows) in enumerate(entries) if holds is None]
    if legacy and entries and not deciding and not uncertain:
        deciding = list(range(len(entries)))
    showing = tuple(index for index in deciding if entries[index][1] is True)
    unknown = any(entries[index][1] is None for index in deciding) or \
        any(entries[index][1] is not False for index in uncertain) or complete is not True
    if showing:
        return SHOWN, showing, unknown
    if unknown:  # an absence, or a listing, that is not confirmed never drops a site
        return UNKNOWN, showing, True
    return GONE, showing, False


def legacy_split(entries: Sequence[Tuple[Optional[bool], bool]], complete: Optional[bool]) -> Optional[Tuple[int, ...]]:
    """How a site of a format-1 record is written as one site per function it stands for.

    Such a site names no function: it stands for the display of every function of its architecture that contains
    its address.  Before a site of one of those functions is recorded beside it under the same equate (the record
    holds each display once), it is written again as one site per function, each with the site's previous display,
    so the record says the same as before.  ``entries`` holds, for each function the listing of the address gave,
    ``(its architecture is the site's, None when that could not be read; its start and architecture were read and
    tell it apart from every other function)``, and ``complete`` whether that listing was confirmed whole (see
    :func:`site_state`).  The answer is the indexes of the functions of the site's architecture, or None when it
    cannot be written so: the listing is not confirmed whole, an architecture could not be read, a function of the
    site's architecture could not be told apart, or no function of it is listed.
    """
    if complete is not True:
        return None
    chosen: List[int] = []
    for index, (holds, identified) in enumerate(entries):
        if holds is None or (holds and not identified):
            return None
        if holds:
            chosen.append(index)
    return tuple(chosen) if chosen else None


# --------------------------------------------------------------------------- one operand, several displays


def operand_outcome(verdicts: Sequence[str]) -> str:
    """How one operand is counted from the verdicts of its displays (Binary Ninja keys a display on the raw value of
    a token, so the disassembly and the IL of one operand can be two displays): :data:`APPLIED` when one of them was
    set to show the name, :data:`ALREADY` only when every one of them shows the name already, and otherwise the
    first verdict that kept one of them (the operand is kept)."""
    if APPLIED in verdicts:
        return APPLIED
    if verdicts and all(verdict == ALREADY for verdict in verdicts):
        return ALREADY
    return next((verdict for verdict in verdicts if verdict not in (ALREADY, APPLIED)), KEPT)


#: Why a display of a kept operand was left as it was, the kinds the problem lines of Name Constant count: its display
#: could not be read, whether it is one this plugin set could not be told, whether it shows the name could not be
#: told, its enumeration's type id is too long for the record, or a site of a format-1 record of it could not be
#: written per function.
DISPLAY_UNREAD, OURS_UNKNOWN, SHOWN_UNKNOWN, LONG_TYPE_ID, NOT_SPLIT = (
    "display", "ours", "shown", "long type id", "unsplit")
PROBLEM_KINDS = (LONG_TYPE_ID, DISPLAY_UNREAD, OURS_UNKNOWN, SHOWN_UNKNOWN, NOT_SPLIT)


def problem_kind(verdict: str, read: OperandRead) -> str:
    """The problem kind (:data:`PROBLEM_KINDS`) of a display left as it was for ``verdict``, ``""`` for none (it was
    kept by the rules, or set, or shows the name)."""
    if verdict == KEPT_UNREADABLE:
        return DISPLAY_UNREAD if read.display is None or not read.arch_known else OURS_UNKNOWN if read.ours is None \
            else SHOWN_UNKNOWN
    if verdict == KEPT_UNRECORDABLE:
        return LONG_TYPE_ID
    if verdict == UNSPLIT:
        return NOT_SPLIT
    return ""


@dataclass(frozen=True)
class OperandTally:
    """Every operand of a Name Constant, counted once by :func:`tally_operands`: the operands applied, already
    showing the name and kept (each ``where`` of its entry), the operands kept for each problem kind (a subset of
    ``kept``), and why the already showing count may be larger (an operand kept for something that could not be read
    may show the name)."""

    applied: Tuple[object, ...] = ()
    already: Tuple[object, ...] = ()
    kept: Tuple[object, ...] = ()
    problems: Tuple[Tuple[str, Tuple[object, ...]], ...] = ()
    already_reasons: Tuple[str, ...] = ()

    def problem(self, kind: str) -> Tuple[object, ...]:
        """The operands kept for ``kind``."""
        return next((where for problem, where in self.problems if problem == kind), ())


#: Why an operand kept for something that could not be read makes the already showing count a lower bound.
UNREAD_MAY_SHOW = "an operand whose state could not be read may show the name"


def tally_operands(entries: Iterable[Tuple[object, Sequence[str], Collection[str], bool]]) -> OperandTally:
    """Every operand counted once, from the verdicts of its displays alone: each entry is ``(where, verdicts, kinds,
    partial)``, the verdicts of the operand's displays (see :func:`operand_verdict`, :data:`APPLIED` for one set),
    the problem kinds of the displays left as they were (:func:`problem_kind`) and whether the code holding it was
    read only in part (a display of it may not have been found, so it never counts as already showing the name).

    Its outcome is :func:`operand_outcome`'s; a problem kind counts the operand only when the operand is kept, so the
    problem lines never count an operand that is applied or already shows the name, and every operand a problem line
    counts is in the kept count."""
    applied: List[object] = []
    already: List[object] = []
    kept: List[object] = []
    problems: Dict[str, List[object]] = {}
    unread = False
    for where, verdicts, kinds, partial in entries:
        outcome = operand_outcome(verdicts)
        if outcome == ALREADY and partial:  # the scan's own problem line says why (the code was read in part)
            outcome = KEPT_UNREADABLE
        if outcome == APPLIED:
            applied.append(where)
        elif outcome == ALREADY:
            already.append(where)
        else:
            kept.append(where)
            unread = unread or outcome == KEPT_UNREADABLE or KEPT_UNREADABLE in verdicts
            for kind in PROBLEM_KINDS:
                if kind in kinds:
                    problems.setdefault(kind, []).append(where)
    return OperandTally(tuple(applied), tuple(already), tuple(kept),
                        tuple((kind, tuple(problems[kind])) for kind in PROBLEM_KINDS if kind in problems),
                        (UNREAD_MAY_SHOW,) if unread else ())


# --------------------------------------------------------------------------- what the record ties a name to


@dataclass(frozen=True)
class Binding:
    """What the record says about the enumeration a name is applied through: its ``type_id`` (``""`` when the
    record says nothing of it) or, when nothing may be applied at that width, ``conflict`` (why).

    Where the binding comes from is part of it, so every refusal is written from it (no part of comparisons):
    ``held`` is the name when the record holds that very name for the enumeration, ``names`` the other names the
    record holds for an enumeration of the chosen one's name (a type-library one it does not import again)."""

    type_id: str = ""
    conflict: str = ""
    held: str = field(default="", compare=False)
    names: Tuple[str, ...] = field(default=(), compare=False)

    def holder(self, name: str) -> str:
        """The recorded names the binding comes from, as a refusal names them."""
        return name if self.held or not self.names else _listed(self.names)

    def remedy(self) -> str:
        """What the user can do about a refusal of this binding: remove the recorded names it comes from."""
        listed = _listed(self.names) if self.names and not self.held else self.held or "that equate"
        one = bool(self.held) or len(self.names) <= 1
        return f"remove {listed if one else 'the equates ' + listed} first with Remove Equate..."


def _listed(names: Sequence[str]) -> str:
    """``A``, ``A and B``, ``A, B and 3 more``: recorded names in a refusal (at most three named)."""
    shown = list(names[:3])
    if len(names) > 3:
        return ", ".join(shown) + f" and {len(names) - 3} more"
    return shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + " and " + shown[-1]


def record_binding(name: str, choice: str, value: int, width: int, held: Optional[Equate],
                   named: Sequence[Equate] = (), importing: bool = False, why: str = "") -> Binding:
    """The enumeration the record ties ``name`` (an equate of the enumeration named ``choice``) to, before anything
    is made: the one rule for every source of names.

    ``held`` is the recorded equate ``name@choice`` (None when there is none); its identity never changes (see
    ``core.state``), so the name is applied only with the value and width it holds, and only through the
    enumeration of its type id.  One whose type id is not known (a format-1 record's, see :func:`equate_binding`)
    ties the name to nothing when it shows nowhere (:attr:`.state.Equate.nowhere`: it takes the type id the name is
    applied through); otherwise it is a conflict, and ``why`` says why its type id could not be told.  ``named`` are
    the recorded equates of other names whose enumeration is named ``choice``, and ``importing`` tells that the choice
    would import a type-library enumeration the view holds no type of that name for: a name the record holds is not
    taken for a free one (as a family enumeration name is not), so the import uses the enumeration those equates are
    tied to when they agree on one type id, and is a conflict otherwise; one that shows nowhere ties it to nothing.
    """
    if held is not None:
        if held.width != width or to_unsigned(held.value, held.width) != to_unsigned(value, width):
            return Binding(conflict=f"the record holds {name} for the enumeration {choice} with the value "
                                    f"{to_unsigned(held.value, held.width):#x} ({8 * held.width}-bit), not "
                                    f"{to_unsigned(value, width):#x} ({8 * width}-bit) (remove that equate first with "
                                    "Remove Equate...)", held=name)
        if held.type_id:
            return Binding(held.type_id, held=name)
        if held.nowhere:
            return Binding(held=name)
        return Binding(conflict=f"the record holds {name} for an enumeration named {choice} whose type id is not "
                                f"known ({why or 'none of its displays was read'})", held=name)
    tying = [equate for equate in named if not equate.nowhere] if importing else []
    if tying:
        names = tuple(equate.name for equate in tying)
        ids = {equate.type_id for equate in tying}
        if len(ids) == 1 and "" not in ids:
            return Binding(next(iter(ids)), names=names)
        what = f"an enumeration named {choice} whose type id is not known" if "" in ids else \
            f"several enumerations named {choice}"
        return Binding(conflict=f"the record holds {_listed(names)} for {what}, so it was not imported again for "
                                f"{name} ({Binding(names=names).remedy()})", names=names)
    return Binding()


def bound_enumeration(binding: Binding, name: str, choice: str, known_status: str, known_id: str,
                      bound_status: str = UNREADABLE) -> Tuple[str, str]:
    """``(type id, conflict)``: the enumeration ``name`` is applied through (the chosen enumeration is named
    ``choice``), as the record ties it (see :func:`record_binding`), and why nothing may be applied (one of the two
    is ``""``), written from where the binding comes from (:class:`Binding`): the recorded names it is tied to, and
    what removing them would allow.

    ``known_status`` and ``known_id`` are the lookup of the chosen enumeration by its name (:data:`.reads.FOUND`,
    :data:`.reads.ABSENT` or :data:`.reads.UNREADABLE`), ``bound_status`` the lookup of the tied type id (FOUND only
    for an enumeration).  Without a binding the choice is used as the view holds it (``""`` when the command makes
    it).  With one, the enumeration the name finds must have the tied type id; when no type has the name any more
    (it was renamed) the tied enumeration is used as the view holds it, by its type id, and nothing is created or
    imported; when that one is gone or cannot be read either, nothing is applied.
    """
    if binding.conflict:
        return "", binding.conflict
    if not binding.type_id:
        return (known_id if known_status == FOUND else ""), ""
    holder = binding.holder(name)
    tied = f"the enumeration the record holds {holder} for (named {choice} when it was recorded)"
    for_name = "" if binding.held else f", so {name} was not applied through it"
    if known_status == FOUND:
        if known_id == binding.type_id:
            return known_id, ""
        return "", (f"the record holds {holder} for another enumeration named {choice}{for_name} "
                    f"({binding.remedy()})")
    if known_status == ABSENT:
        if bound_status == FOUND:
            return binding.type_id, ""
        if bound_status == ABSENT:
            return "", f"{tied} is no longer in the view{for_name} ({binding.remedy()})"
    return "", f"{tied} could not be read{for_name}"


# --------------------------------------------------------------------------- the enumeration of a format-1 equate

#: How the displays read at the sites of an equate whose type id is not known bind it (see :func:`equate_binding`).
BOUND, NOWHERE = "bound", "nowhere"


@dataclass(frozen=True)
class SeenDisplay:
    """One display read at a site of an equate, in one function the listing of the site's address gave.

    ``holds`` tells whether that function decides the site (as :func:`site_state` takes it: None when that could not
    be told), ``display`` is ``(display type, type id)`` as read (None when it could not be read), ``standing``
    how the enumeration of an enumeration display stands to the equate's name at the site's value and the equate's
    width (:data:`SHOWS`, :data:`LACKS`, :data:`ALIASED`, :data:`OTHER_WIDTH`; None when it could not be read),
    ``named`` whether that enumeration holds a member of the equate's name at all, whatever its value (None when it
    could not be read), and ``gone`` whether no enumeration has the type id the display shows any more (no type has it,
    which two reads agree on, or the type with it is no enumeration now)."""

    holds: Optional[bool]
    display: Optional[Tuple[int, str]]
    standing: Optional[str] = None
    named: Optional[bool] = None
    gone: bool = False


@dataclass(frozen=True)
class SeenSite:
    """What was read at one site of an equate: each function the listing of its address gave (``displays``), whether
    that listing was read (``listed``) and confirmed whole (``complete``, see :func:`site_state`), and whether the
    site is one of a format-1 record (``legacy``: it names no function)."""

    displays: Tuple[SeenDisplay, ...]
    complete: Optional[bool]
    listed: bool = True
    legacy: bool = True


@dataclass(frozen=True)
class EquateBinding:
    """What the displays at an equate's sites say of the enumeration it shows through: :data:`BOUND` (``type_id``),
    :data:`NOWHERE` or :data:`UNKNOWN`, with ``why`` and whether that is a read that failed (``retry``: a later
    command may tell) rather than what the view holds."""

    status: str
    type_id: str = ""
    why: str = ""
    retry: bool = False


#: Why the enumeration of a format-1 equate cannot be told from an enumeration display that does not show its name: the
#: enumeration may be the equate's own, edited since, or another one the user chose (only its contents tell them apart).
NAMED_OTHER_VALUE = "an enumeration one of its operands shows holds its name with another value"
UNNAMED = "an enumeration one of its operands shows does not hold its name"


def _shows_equate(seen: SeenDisplay, enumeration: int) -> Tuple[Optional[bool], str, bool]:
    """Whether one display shows the equate (True, False, or None when that cannot be told), why not when it cannot
    be told, and whether that is a read that failed.  A display that is no enumeration display does not show it, nor
    does one whose enumeration is gone; one whose enumeration holds the name alone for the value shows it; any other
    enumeration display cannot be told (its enumeration may be the equate's own, edited since, or another one the user
    chose: its contents alone do not tell them apart), which running the command again does not change."""
    if seen.display is None:
        return None, "the display of one of its operands could not be read", True
    if seen.display[0] != enumeration or not seen.display[1]:
        return False, "", False
    if seen.standing == SHOWS:
        return True, "", False
    if seen.standing is None:
        return None, "an enumeration one of its operands shows could not be read", True
    if seen.standing == LACKS:
        if seen.gone:
            return False, "", False
        return None, NAMED_OTHER_VALUE if seen.named else UNNAMED, False
    return None, ("an enumeration one of its operands shows holds its value under another name too, or its name at "
                  "another width"), False


def equate_binding(sites: Sequence[SeenSite], enumeration: int = ENUMERATION_DISPLAY) -> EquateBinding:
    """The enumeration an equate whose type id is not known shows through (a format-1 record names its enumeration
    only), decided from the displays read at its sites: the one decision of such an equate.

    Of every display that decides a site (see :func:`site_state`), one that is no enumeration display does not show
    the equate whatever its type id, and neither does an enumeration display whose enumeration is gone; one whose
    enumeration holds the name alone for the site's value shows it, and confirms that enumeration's type id (the
    equate's own enumeration, also after a rename: a type the user defined under the recorded name since is never
    taken for it).  :data:`BOUND` to that type id when every deciding display was read, on listings confirmed whole,
    and the displays that show the equate all show one enumeration; :data:`NOWHERE` when every one was read and none
    shows it (the equate shows nowhere, whatever its type id, and is gone like any gone equate); :data:`UNKNOWN`
    otherwise: a display, an enumeration or a listing could not be read or confirmed, a function that may decide a
    site could not be told to, an enumeration a display shows does not show the name alone for the value (it may be
    the equate's own, edited since, or another one the user chose), or two enumerations show the name.
    """
    shown: Dict[str, None] = {}
    reasons: Dict[str, bool] = {}
    for site in sites:
        if not site.listed:
            reasons["the functions holding one of its operands could not be listed"] = True
            continue
        if site.complete is not True:
            reasons["the functions at the address of one of its operands could not be confirmed as all the functions "
                    "there"] = True
        entries = site.displays
        deciding = [index for index, seen in enumerate(entries) if seen.holds is True]
        uncertain = [index for index, seen in enumerate(entries) if seen.holds is None]
        if site.legacy and entries and not deciding and not uncertain:
            deciding = list(range(len(entries)))
        for index in deciding + uncertain:
            answer, why, retry = _shows_equate(entries[index], enumeration)
            if answer is None:
                reasons[why] = reasons.get(why, False) or retry
            elif answer and index in uncertain:
                reasons["a function that may hold one of its operands, but could not be told to, shows it"] = True
            elif answer:
                shown[entries[index].display[1]] = None  # type: ignore[index]
    if len(shown) > 1:
        return EquateBinding(UNKNOWN, why=f"its operands show the name through {len(shown)} enumerations, so which "
                                          "one it was recorded with cannot be told", retry=False)
    if reasons:
        return EquateBinding(UNKNOWN, why="; ".join(reasons), retry=any(reasons.values()))
    if shown:
        return EquateBinding(BOUND, next(iter(shown)))
    return EquateBinding(NOWHERE)


# --------------------------------------------------------------------------- the one unit of a count over the record

#: The unit of every count over the record: an operand of one function, whatever raw values its displays key on.
OPERAND = ("operand", "operands")


def site_operands(site: Site, functions: Optional[Sequence[Tuple[Optional[int], Optional[str]]]],
                  complete: Optional[bool]) -> Tuple[Tuple[OperandKey, ...], bool]:
    """The operands one recorded site is a display of (``(function start, address, operand, architecture)`` each),
    and whether they are known: the one resolver of the unit of every count over the record.

    A site of the current format names its function: it is that function's operand.  A site of a format-1 record
    names none: it stands for the operand of every function of its architecture that contains its address (of every
    function there when none has it, as :func:`site_state` decides it), each one operand, from ``functions``, the
    ``(start, architecture name)`` of each function the listing of its address gave (None for one not read), when
    the basic blocks confirmed that listing whole (``complete``); with no function there it is the one operand it
    names.  When the listing could not be read or confirmed, or a start or an architecture there could not be read,
    its operands are not known: ``((its own key,), False)``."""
    own = operand_of(site)
    if site.function is not None:
        return (own,), True
    if functions is None or complete is not True or any(start is None or arch is None for start, arch in functions):
        return (own,), False
    matching = [(start, arch) for start, arch in functions if arch == site.arch]
    chosen = matching or list(functions)
    if not chosen:
        return (own,), True
    return tuple(dict.fromkeys((start, site.address, site.operand, arch)  # type: ignore[misc]
                               for start, arch in chosen)), True


#: Why a count of operands is a lower bound when a site of a format-1 record could not be resolved into them.
OPERANDS_UNKNOWN = ("which functions hold an operand of a site of an earlier version could not be read as a whole "
                    "list, so it is counted once")


def operand_count(resolved: Iterable[Tuple[Tuple[OperandKey, ...], bool]]) -> Tuple[Count, Tuple[OperandKey, ...]]:
    """How many operands sites are displays of (each ``(operands, known)`` of :func:`site_operands`), each once, and
    the operands counted, in order.

    A site whose operands are not known counts once (as the one operand it names) only when no operand counted
    otherwise has its address and operand index (it may be that one), and the count is then a lower bound: it
    never counts more operands than there are.  The count carries its unit, :data:`OPERAND`."""
    known: Dict[OperandKey, None] = {}
    unknown: List[OperandKey] = []
    for keys, resolved_known in resolved:
        if resolved_known:
            known.update(dict.fromkeys(keys))
        else:
            unknown.extend(keys)
    places: Set[Tuple[int, int]] = {(address, operand) for _start, address, operand, _arch in known}
    tally = Tally()
    tally.add(len(known))
    counted = dict(known)
    for key in dict.fromkeys(unknown):
        tally.unknown(OPERANDS_UNKNOWN)
        if (key[1], key[2]) not in places:
            places.add((key[1], key[2]))
            counted[key] = None
            tally.add()
    return tally.count.of(*OPERAND), tuple(counted)
