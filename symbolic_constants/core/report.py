"""Markdown reports (and plain-text twins for headless use) of every command.

Text that comes from the binary, a header or the view (names, file names)
is escaped with :func:`md_escape`, so it renders inert.  Addresses become
``binaryninja://?expr=`` links that navigate in the report view.

Every number a report prints that depends on what could be read, on a limit
or on a scan is a :class:`~.counts.Count`, and :func:`render` is the one place
that writes one: ``N`` when it is exact, ``at least N`` when it is a lower
bound, ``not counted`` when it was not taken.  A fixed limit of the plugin is
written by :func:`limit`, and a list a report cuts is cut by :func:`capped`,
which always says how many items it leaves out.  A report never states an
unknown as a fact: when the stored record or a name source could not be read,
it says so instead of saying that there is nothing.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from typing import List, Mapping, Optional, Sequence, Tuple

from .counts import Count, count_of, exactly, not_counted
from .defines import DefineSet, skip_unit
from .enumplan import EnumChange, EnumPlan
from .policy import OPERAND, operand_count, site_operands
from .rank import Candidate, display_name
from .state import Equate, State
from .values import format_value

__all__ = [
    "LINK_PREFIX",
    "MAX_DECOMPOSITIONS",
    "MAX_LISTED",
    "MAX_TABLE_ROWS",
    "ApplyOutcome",
    "apply_report",
    "apply_text",
    "capped",
    "equates_table",
    "equates_text",
    "import_report",
    "import_text",
    "limit",
    "link",
    "lookup_report",
    "lookup_text",
    "md_code",
    "md_escape",
    "mixed_family_note",
    "remove_report",
    "remove_title",
    "render",
    "undecomposed_note",
]

LINK_PREFIX = "binaryninja://?expr="
#: Most rows of one list in a report.
MAX_LISTED = 200
#: Addresses linked per equate in the Equates table (those of its first recorded operands, each address once).
FIRST_SITES = 5
#: Most equates the Markdown Equates table lists (its plain-text twin lists every one).
MAX_TABLE_ROWS = MAX_LISTED * 10
#: Most flag decompositions a lookup lists (one per flag family at most; the rest are counted, never dropped silently).
MAX_DECOMPOSITIONS = 8
_MD_SPECIAL = frozenset("\\`*_{}[]()#+-.!|<>~&")
#: Why the operands of a scan that stopped at its limit are not counted.
_STOPPED = "the scan stopped at its limit of matching operands"

#: ``(address, operand index, start of the function whose display it is)`` of one operand of an outcome.
Where = Tuple[int, int, Optional[int]]


def render(count: Count, noun: str = "", plural: str = "", *, bare: bool = False) -> str:
    """The one place that writes a count: ``N``, ``at least N`` (a lower bound) or ``not counted``.

    With ``noun`` the count names what it counts (``1 operand``, ``at least 2 operands``; ``plural`` defaults
    to the noun with an ``s``).  A count that carries its unit (:attr:`~.counts.Count.unit`) is written only with
    that noun: another one raises ``ValueError``, so a count of operands never reads as one of sites.  ``bare``
    writes the number alone after that check (a table cell under a column whose header names the noun).
    """
    if not isinstance(count, Count):
        raise TypeError(f"render needs a Count, not {type(count).__name__}")
    if count.unit and noun:
        if noun != count.unit[0] or (plural and plural != count.unit[1]):
            raise ValueError(f"a count of {count.unit[1]} cannot be written as {plural or noun + 's'}")
        plural = count.unit[1]
    if bare:
        noun = plural = ""
    word = "" if not noun else " " + (noun if count.value == 1 else (plural or noun + "s"))
    if count.value is None:
        return f"{(plural or noun + 's') + ' ' if noun else ''}not counted"
    return f"{'at least ' if count.lower_bound else ''}{count.value}{word}"


def limit(value: int) -> str:
    """The one place that writes a fixed limit of the plugin (a cap, never a count), with thousands separators."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"limit needs an int, not {type(value).__name__}")
    return f"{value:,}"


def capped(items: Sequence[str], most: int, noun: str, plural: str = "", total: Optional[Count] = None
           ) -> Tuple[List[str], str]:
    """The first ``most`` of ``items`` and, when some are left out, the line that says how many (else ``""``):
    ``and N more <nouns>``.  Every list a report cuts is cut here, in both renderings.

    ``total`` is how many things the list stands for (the items given, when not given): a list that is itself a cut
    of more (the first examples of a header's conflicts, say) says how many the others are, and when ``total`` is a
    lower bound, so is the number left out (``and at least N more``), even when every item given is shown.
    """
    whole = exactly(len(items)) if total is None else total
    if not isinstance(whole, Count):
        raise TypeError(f"the total of a list is a Count, not {type(whole).__name__}")
    shown = list(items[:max(0, most)])
    left = whole.less(len(shown))
    return shown, (_more(left, noun, plural) if left.value is None or left.value > 0 or left.lower_bound else "")


def _more(left: Count, noun: str, plural: str = "") -> str:
    """``and N more <nouns>`` for the ``left`` items a list leaves out (``and at least N more`` for a lower bound)."""
    nouns = plural or noun + "s"
    if left.value is None:
        return f"and more {nouns} ({render(left)})"
    return f"and {render(left)} more {noun if left.value == 1 else nouns}"


def md_escape(text: object) -> str:
    """``text`` as inert Markdown on one line."""
    out = []
    for char in str(text):
        if char in _MD_SPECIAL:
            out.append("\\" + char)
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def md_code(text: object, table: bool = False) -> str:
    """``text`` as an inline code span (backticks and control characters neutralized; ``|`` escaped in tables)."""
    body = _plain(text).replace("`", "'")
    if table:
        body = body.replace("|", "\\|")
    return f"`{body}`"


def _plain(text: object) -> str:
    return "".join(c if ord(c) >= 0x20 and ord(c) != 0x7F else f"\\x{ord(c):02x}" for c in str(text))


def link(address: int) -> str:
    """``[0x401000](binaryninja://?expr=0x401000)``."""
    return f"[{address:#x}]({LINK_PREFIX}{address:#x})"


def _md_items(lines: Sequence[str], noun: str, note: str = "") -> List[str]:
    """``lines`` as a Markdown bullet list of at most :data:`MAX_LISTED` items, saying how many it leaves out."""
    shown, more = capped(lines, MAX_LISTED, noun)
    out = [f"- {line}" for line in shown]
    if more:
        out.append(f"- {more}{note}")
    return out


@dataclass(frozen=True)
class ApplyOutcome:
    """What one Name Constant command did.

    ``applied``, ``already`` and ``kept`` list the operands by ``(address, operand, function start)``: Binary
    Ninja keeps one display per function, so an operand that two functions hold is counted in each.  The counts a
    report prints are the :class:`~.counts.Count` properties, built in one place from the reasons that make
    them lower bounds: ``scope_reasons`` say what the scan that found the targets could not read (then operands
    there were not found, so the already showing and the kept counts are lower bounds), ``already_reasons`` why
    an operand that was kept may show the name (the already showing count is a lower bound).
    ``not_displayable`` is the count of the constants at the cursor's line that are not operands, when the
    command took it (not counted otherwise).  When the scan stopped at its limit (``truncated``) nothing was
    changed and the operands already showing the name and kept were not counted.  ``kept_for`` holds, for each
    problem kind of a kept operand (``core.policy.PROBLEM_KINDS``), the operands kept for it: every one of them is in
    ``kept`` (see ``core.policy.tally_operands``), and the problem line of the kind counts them.
    """

    name: str
    value: int
    width: int
    family: str
    source: str
    scope: str
    enum_types: Tuple[str, ...] = ()
    changed_types: Tuple[str, ...] = ()
    applied: Tuple[Where, ...] = ()
    already: Tuple[Where, ...] = ()
    kept: Tuple[Where, ...] = ()
    not_displayable: Count = not_counted("the command does not count them")
    truncated: bool = False
    errors: Tuple[str, ...] = ()
    already_reasons: Tuple[str, ...] = ()
    scope_reasons: Tuple[str, ...] = ()
    kept_for: Tuple[Tuple[str, Tuple[Where, ...]], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.not_displayable, Count):
            raise TypeError("not_displayable is a Count")
        kept = set(self.kept)
        if any(not set(where) <= kept for _kind, where in self.kept_for):
            raise ValueError("a problem kind counts only kept operands")

    @property
    def changed(self) -> bool:
        return bool(self.applied)

    @property
    def applied_count(self) -> Count:
        return exactly(len(self.applied))

    @property
    def already_count(self) -> Count:
        if self.truncated:
            return not_counted(_STOPPED)
        return count_of(len(self.already), self.scope_reasons + self.already_reasons)

    @property
    def kept_count(self) -> Count:
        if self.truncated:
            return not_counted(_STOPPED)
        return count_of(len(self.kept), self.scope_reasons)

    @property
    def not_displayable_count(self) -> Count:
        return self.not_displayable

    @property
    def already_text(self) -> str:
        """The number of operands already showing the name (see :func:`render`)."""
        return render(self.already_count)

    @property
    def not_displayable_text(self) -> str:
        """The number of constants at the cursor's line that are not displayable (see :func:`render`)."""
        return render(self.not_displayable_count)

    def with_scope(self, reasons: Sequence[str], problem: str = "") -> "ApplyOutcome":
        """This outcome of a scan that could not read everything in its scope: ``reasons`` make the already
        showing and the kept counts lower bounds, and ``problem`` is listed."""
        errors = self.errors + ((problem,) if problem else ())
        return replace(self, errors=errors, scope_reasons=self.scope_reasons + tuple(reasons))


def _where_md(sites: Sequence[Where]) -> str:
    """The operands as links; an operand two functions hold names the function."""
    shared = Counter((address, operand) for address, operand, _function in sites)
    parts = []
    for address, operand, function in sites:
        text = f"{link(address)} operand {operand}"
        if shared[(address, operand)] > 1 and function is not None:
            text += f" (function {link(function)})"
        parts.append(text)
    shown, more = capped(parts, MAX_LISTED, "operand")
    return ", ".join(shown + ([more] if more else []))


#: The label of the row that counts the constants at the cursor's line that no display can reach.
NOT_DISPLAYABLE_ROW = "Constants at the cursor's line that are not operands of an instruction (not displayable)"
KEPT_ROW = ("Kept unchanged because another display was set (tick Replace existing constant displays to change "
            "them) or for a reason under Problems")


def apply_report(outcome: ApplyOutcome, title: str) -> str:
    lines = [f"# {md_escape(title)}", ""]
    value = format_value(outcome.value, outcome.width)
    lines.append(f"**{md_escape(outcome.name)}** = `{value}` (family {md_escape(outcome.family)}, "
                 f"{md_escape(outcome.source)}), scope: {md_escape(outcome.scope)}.")
    lines.append("")
    if outcome.truncated:
        lines += ["The scan stopped at its limit of matching operands, so nothing was changed and the matching "
                  "operands were not counted. Narrow the scope (this function or a selection) and run the command "
                  "again.", ""]
    rows = [("Operands now showing the name", outcome.applied_count),
            ("Already showing it", outcome.already_count),
            (KEPT_ROW, outcome.kept_count),
            (NOT_DISPLAYABLE_ROW, outcome.not_displayable_count)]
    lines += ["| What | Count |", "|---|---|"] + [f"| {label} | {render(count)} |" for label, count in rows
                                                  if count.counted] + [""]
    if outcome.not_displayable_count.lower_bound:
        lines += ["The High Level IL at this line was read only up to its limits, or a part of it could not be read "
                  "(see Limitations in the README), so there can be more constants that are not displayable.", ""]
    if outcome.enum_types:
        lines.append("Enumerations: " + ", ".join(md_code(name) for name in outcome.enum_types) + ".")
        lines.append("")
    if outcome.changed_types:
        lines.append("Created or extended: " + ", ".join(md_code(n) for n in outcome.changed_types) + ".")
        lines.append("")
    if outcome.applied:
        lines += ["## Applied", "", _where_md(outcome.applied), ""]
    if outcome.kept:
        lines += ["## Kept", "", _where_md(outcome.kept), ""]
    if outcome.errors:
        lines += ["## Problems", ""] + _md_items([md_escape(error) for error in outcome.errors], "problem",
                                                 " (the plain-text report lists them)")
        lines.append("")
    return "\n".join(lines)


def apply_text(outcome: ApplyOutcome) -> str:
    head = f"{_plain(outcome.name)} = {format_value(outcome.value, outcome.width)} ({_plain(outcome.family)}, " \
           f"{outcome.source}), scope {outcome.scope}: "
    counted = outcome.not_displayable_count.counted
    loose = f"{outcome.not_displayable_text} not displayable at the cursor's line"
    if outcome.truncated:
        parts = [head + ("the scan stopped at its limit, so nothing was changed and the matching operands were not "
                         "counted; narrow the scope")] + ([loose] if counted else [])
    else:
        parts = [head + (f"{render(outcome.applied_count)} applied, {outcome.already_text} already shown, "
                         f"{render(outcome.kept_count)} kept (another display, or a problem that follows)" +
                         (f", {loose}" if counted else ""))]
    if outcome.changed_types:
        parts.append("enumerations created or extended: " + ", ".join(outcome.changed_types))
    parts += [_plain(error) for error in outcome.errors]
    return "; ".join(parts) + "."


def _first_addresses(equate: Equate) -> List[int]:
    """The addresses of the first :data:`FIRST_SITES` operands of ``equate`` (each address once)."""
    return list(dict.fromkeys(address for _function, address, _operand, _arch in equate.operands))[:FIRST_SITES]


def _shown(live: Mapping[str, Count], key: str) -> str:
    """The Still shown count of the equate ``key``, a count of operands (``?`` when it was not checked)."""
    count = live.get(key)
    return "?" if count is None else render(count, OPERAND[0], OPERAND[1], bare=True)


def _recorded(equate: Equate, recorded: Optional[Mapping[str, Count]]) -> Count:
    """How many operands ``equate`` was applied to: as the caller counted them over the view (``recorded``), else from
    the record alone through the same resolver (``core.policy.site_operands``), which cannot tell the operands of a
    site of a format-1 record without a listing of the functions there, so it counts that site once, as a lower
    bound."""
    given = (recorded or {}).get(equate.key)
    if given is not None:
        return given
    return operand_count([site_operands(site, None, None) for site in equate.sites])[0]


def _enum_text(equate_key: str, recorded: str, renamed: Mapping[str, str]) -> str:
    """The enumeration of an equate as it is named now, and as it was recorded when it was renamed since."""
    current = renamed.get(equate_key)
    return recorded if current is None else f"{current} (recorded as {recorded})"


def equates_table(state: State, live: Mapping[str, Count], title: str, unreadable: Optional[str] = None,
                  notes: Sequence[str] = (), renamed: Optional[Mapping[str, str]] = None,
                  recorded: Optional[Mapping[str, Count]] = None) -> str:
    """Every equate with its value, family, enumeration, recorded operands and the operands still showing it.

    At most :data:`MAX_TABLE_ROWS` rows are listed (by name); the table then
    says how many equates it leaves out.  Every count is of operands, the one
    unit of every count over the record (``core.policy.site_operands``): one
    operand of one function, counted once however many displays of it the
    record holds, and a site of a format-1 record once for each function it
    stands for.  ``recorded`` maps an equate key to the
    :class:`~.counts.Count` of its operands as the caller counted them over the
    view (see :func:`_recorded` for one not given), ``live`` to the count of
    them that show its name now (a lower bound when some of them could not be
    told).  ``unreadable`` says why the stored record could not be read: then
    the table never says that no equate is recorded.  ``notes`` say what else
    makes counts lower bounds.  ``renamed`` maps an equate key to the name its
    enumeration has now, when it was renamed since it was recorded (the table
    shows both).
    """
    renamed = renamed or {}
    lines = [f"# {md_escape(title)}", ""]
    if unreadable:
        lines += [f"The stored equates cannot be read: {md_escape(unreadable)}", ""]
    if not state.equates:
        if not unreadable:
            lines.append("No equates are recorded for this view. Use Name Constant... on an operand to add one.")
        return "\n".join(lines) + "\n"
    lines += [f"| Name | Value | Family | Enumeration | Recorded {OPERAND[1]} | Still shown | First addresses |",
              "|---|---|---|---|---|---|---|"]
    ordered = sorted(state.equates, key=lambda e: (e.name, e.enum_type))
    rows = []
    for equate in ordered:
        first = ", ".join(link(address) for address in _first_addresses(equate))
        enum_cell = md_code(equate.enum_type, True) if equate.key not in renamed else \
            f"{md_code(renamed[equate.key], True)} (recorded as {md_code(equate.enum_type, True)})"
        rows.append(f"| {md_escape(equate.name)} | `{format_value(equate.value, equate.width)}` | "
                    f"{md_escape(equate.family)} | {enum_cell} | "
                    f"{render(_recorded(equate, recorded), *OPERAND, bare=True)} | {_shown(live, equate.key)} | "
                    f"{first or '-'} |")
    shown, more = capped(rows, MAX_TABLE_ROWS, "equate")
    lines += shown
    if more:
        lines.append(f"| {more}, not listed | | | | | | |")
    lines += ["", "Still shown counts the recorded operands that show the enumeration now while the enumeration holds "
              "the name for that value under no other name, so the operand shows the name (an Undo can remove a "
              "display while the record stays). Remove Equate... restores the previous display."]
    if any(count.lower_bound for count in live.values()) or \
            any(_recorded(equate, recorded).lower_bound for equate in state.equates):
        lines += ["", "A count that reads \"at least\" has recorded operands whose display Binary Ninja could not "
                  "give (or which functions hold them, or the architecture of such a function), whose enumeration's "
                  "type id could not be told (a record of an earlier version names its enumeration only), or whose "
                  "enumeration could not be read, now holds the value under another name too (the display shows one "
                  "of them) or holds the name at another width now, so they may show the name too. A Recorded "
                  "operands count that reads \"at least\" has a site of such a record whose functions could not be "
                  "listed in full: it stands for the operand of every function there, so it counts once."]
    for note in notes:
        lines += ["", md_escape(note)]
    return "\n".join(lines) + "\n"


def equates_text(state: State, live: Mapping[str, Count], unreadable: Optional[str] = None,
                 notes: Sequence[str] = (), renamed: Optional[Mapping[str, str]] = None,
                 recorded: Optional[Mapping[str, Count]] = None) -> str:
    """The plain-text twin of :func:`equates_table` (every equate, one per line)."""
    renamed = renamed or {}
    lines = [f"The stored equates cannot be read: {_plain(unreadable)}"] if unreadable else []
    if not state.equates:
        if not unreadable:
            lines.append("No equates are recorded for this view.")
        return "\n".join(lines + [_plain(note) for note in notes])
    lines += [f"{_plain(e.name)} = {format_value(e.value, e.width)} [{_plain(e.family)}; "
              f"{_plain(_enum_text(e.key, e.enum_type, renamed))}] "
              f"{render(_recorded(e, recorded), *OPERAND)}, {_shown(live, e.key)} still shown"
              for e in sorted(state.equates, key=lambda e: (e.name, e.enum_type))]
    return "\n".join(lines + [_plain(note) for note in notes])


def _decomposition_lines(decompositions: Sequence[Candidate], markdown: bool) -> List[str]:
    """One line per flag decomposition (at most :data:`MAX_DECOMPOSITIONS`, the rest counted): always *a*
    decomposition, never *the* one (a greedy cover may miss another exact cover of overlapping masks)."""
    if markdown:
        rows = [f"- a decomposition: {md_code(display_name(c))} ({md_escape(c.family.name)}; {md_escape(c.source)})"
                for c in decompositions]
    else:
        rows = [f"a decomposition: {_plain(display_name(c))} [{_plain(c.family.name)}; {c.source}]"
                for c in decompositions]
    shown, more = capped(rows, MAX_DECOMPOSITIONS, "decomposition")
    return shown + ([more] if more else [])


def undecomposed_note(family: str, members: int, most: int) -> str:
    """Why the flag family ``family`` was not decomposed: it has more than ``most`` members (see
    :func:`.rank.composite_candidates`)."""
    return f"The flag family {family} has {limit(members)} members, over the limit of {limit(most)}: not decomposed."


def mixed_family_note(family: str, reason: str) -> str:
    """Why the bundled flag family ``family``, whose members cover the value, was not decomposed (see
    :data:`.rank.NOT_DECOMPOSED`)."""
    return f"The flag family {family} is not decomposed: {reason}."


def lookup_report(value: int, width: int, found: Sequence[Candidate], title: str, total: int,
                  notes: Sequence[str] = (), decompositions: Sequence[Candidate] = (),
                  undecomposed: Sequence[str] = ()) -> str:
    """The names of a value (``found``, in rank order) out of ``total`` names the searched sources hold.

    ``notes`` say what could not be searched; with any of them the counts are lower bounds and the report
    does not say that no name has the value.  ``decompositions`` (composite candidates, one per flag family, see
    :func:`.rank.composite_candidates`) are listed after the names as information only: nothing is applied.
    ``undecomposed`` names the flag families that were not decomposed (see :func:`undecomposed_note`).
    """
    lines = [f"# {md_escape(title)}", "", f"Names of `{format_value(value, width)}` ({8 * width}-bit), in rank order."]
    lines.append("")
    if not found:
        lines.append("No known name has this value." if not notes else
                     "No name of this value was found in what could be searched (see the notes below).")
    else:
        lines += ["| Name | Value | Family | Source |", "|---|---|---|---|"]
        lines += [f"| {md_escape(display_name(c))} | `{format_value(c.value, width)}` | {md_escape(c.family.name)} | "
                  f"{md_escape(c.source)} |" for c in found]
        if total > len(found):
            lines += ["", f"{render(count_of(total - len(found), notes))} more names are not listed (setting Names "
                          "listed)."]
    if decompositions:
        lines += ["", "Flag decompositions of the value (information only; each is a decomposition the bundled flag "
                      "family allows, not necessarily the only one):", ""]
        lines += _decomposition_lines(decompositions, True)
    for note in list(undecomposed) + list(notes):
        lines += ["", md_escape(note)]
    return "\n".join(lines) + "\n"


def lookup_text(value: int, width: int, found: Sequence[Candidate], total: Optional[int] = None,
                notes: Sequence[str] = (), decompositions: Sequence[Candidate] = (),
                undecomposed: Sequence[str] = ()) -> str:
    """The plain-text twin of :func:`lookup_report`."""
    head = f"{format_value(value, width)}: "
    if not found:
        head += "no known name" if not notes else "no name was found in what could be searched"
    else:
        head += ", ".join(f"{_plain(display_name(c))} [{_plain(c.family.name)}; {c.source}]" for c in found)
    parts = [head]
    if total is not None and total > len(found):
        parts.append(f"{render(count_of(total - len(found), notes))} more names are not listed (setting Names listed)")
    parts += _decomposition_lines(decompositions, False)
    parts += [_plain(note) for note in list(undecomposed) + list(notes)]
    return "; ".join(parts)


def _import_rows(plans: Sequence[EnumPlan], changes: Mapping[str, EnumChange]
                 ) -> List[Tuple[str, Count, Count, bool]]:
    """``(enumeration, members, added, new)`` of each enumeration of an import, from what its change did as read
    back (:class:`~.enumplan.EnumChange`); an enumeration the import planned no change for holds the members it was
    planned with."""
    rows = []
    for plan in plans:
        change = changes.get(plan.type_name)
        if change is not None:
            rows.append((plan.type_name, exactly(change.members), exactly(len(change.added)), change.created))
        else:
            rows.append((plan.type_name, exactly(plan.existing), exactly(0), False))
    return rows


def _import_counts(define_set: DefineSet, changes: Mapping[str, EnumChange]) -> Tuple[Count, Count, Count]:
    """The counts of an import's summary line: the header's constants and families (each a lower bound for the
    reasons :attr:`~.defines.DefineSet.unread` records) and the enumerations the change created or extended."""
    return (define_set.constants_count, define_set.families_count,
            exactly(sum(1 for change in changes.values() if change.changed)))


def _skipped_rows(define_set: DefineSet) -> List[Tuple[str, str]]:
    """``(reason, count)`` of every skip reason of an import, each count in the unit its reason counts (lines,
    comments or definitions: one unit is never taken for another, see ``core.defines.SKIP_REASONS``)."""
    return [(reason, render(exactly(count), *skip_unit(reason))) for reason, count in define_set.skipped.items()]


def _nothing_found(define_set: DefineSet) -> Tuple[str, str]:
    """``(Markdown, plain text)`` of an import that found no integer constant to import, decided from the count of
    them alone (:attr:`~.defines.DefineSet.constants_count`): no integer ``#define`` was found only when that count
    is exact; otherwise what was skipped for a limit of this plugin may hold some, and the count says "at least"."""
    count = define_set.constants_count
    if count.is_exact:
        return "No integer #define was found; nothing was changed.", "no integer #define found; nothing was changed"
    text = (f"{render(count, 'integer constant')} found: what was skipped for a limit of this plugin (see the skipped "
            "lines and definitions) may hold integer #define lines; nothing was changed")
    return text[0].upper() + text[1:] + ".", text


def _conflicts(define_set: DefineSet) -> Count:
    """The number of names defined again with another value (see :attr:`~.defines.DefineSet.conflicts_count`)."""
    return define_set.conflicts_count


def _conflict_list(define_set: DefineSet, names: Sequence[str]) -> str:
    """``: A, B, and N more names`` for the conflicts of an import (``""`` when none is named), cut by
    :func:`capped` against every name that was defined again (a lower bound when some could not be told)."""
    shown, more = capped(list(names), MAX_LISTED, "name", total=_conflicts(define_set))
    return (": " + ", ".join(shown + ([more] if more else []))) if shown else ""


def import_report(define_set: DefineSet, plans: Sequence[EnumPlan], file_name: str, title: str,
                  problems: Sequence[str] = (), changes: Optional[Mapping[str, EnumChange]] = None) -> str:
    """The report of an import; ``changes`` maps each enumeration the import changed, or planned to change, to what
    the change did as read back (``bn_adapter.define_enums``): what was created or extended, and the members it
    holds and gained, come from there alone, never from the plan."""
    changes = changes or {}
    lines = [f"# {md_escape(title)}", "", f"Header: {md_code(file_name)} ({render(exactly(define_set.lines), 'line')}, "
             f"{render(define_set.definitions_count, 'macro definition')})."]
    lines.append("")
    if define_set.empty:
        lines.append(_nothing_found(define_set)[0])
    else:
        constants, families, changed = _import_counts(define_set, changes)
        lines.append(f"{render(constants, 'integer constant')} in {render(families, 'family', 'families')}; "
                     f"{render(changed, 'enumeration')} created or extended.")
        lines += ["", "| Enumeration | Members | Added | New |", "|---|---|---|---|"]
        rows = [f"| {md_code(type_name, True)} | {render(members)} | {render(added)} | {'yes' if new else 'no'} |"
                for type_name, members, added, new in _import_rows(plans, changes)]
        shown, more = capped(rows, MAX_LISTED, "enumeration")
        lines += shown
        if more:
            lines.append(f"| {more} | | | |")
        passed = [md_escape(f"{plan.type_name}: {'; '.join(plan.skipped)}") for plan in plans if plan.skipped]
        if passed:
            lines += ["", "## Names passed over", ""] + _md_items(passed, "enumeration")
    if define_set.skipped:
        lines += ["", "## Skipped", "", "| Reason | Count |", "|---|---|"]
        rows = [f"| {md_escape(reason)} | {count} |" for reason, count in _skipped_rows(define_set)]
        shown, more = capped(rows, MAX_LISTED, "reason")
        lines += shown + ([f"| {more} | |"] if more else [])
    if define_set.unresolved_examples:
        examples = [f"{md_escape(name)} ({md_escape(reason)})" for name, reason in define_set.unresolved_examples]
        shown, more = capped(examples, MAX_LISTED, "definition", total=exactly(define_set.unresolved_total))
        lines += ["", "Examples: " + ", ".join(shown + ([more] if more else [])) + "."]
    if define_set.conflicts or define_set.conflicts_unknown:
        listed = _conflict_list(define_set, [md_escape(n) for n in define_set.conflict_examples])
        lines += ["", f"{render(_conflicts(define_set), 'name')} {'was' if define_set.conflicts == 1 else 'were'} "
                  "defined again with another value (for example in another #if branch); the first definition was "
                  f"kept{listed}."]
    if problems:
        lines += ["", "## Problems", ""] + _md_items([md_escape(problem) for problem in problems], "problem",
                                                     " (the plain-text report lists them)")
    return "\n".join(lines) + "\n"


def import_text(define_set: DefineSet, plans: Sequence[EnumPlan], file_name: str, problems: Sequence[str] = (),
                changes: Optional[Mapping[str, EnumChange]] = None) -> str:
    """The plain-text twin of :func:`import_report`."""
    skipped = ", ".join(f"{reason}: {count}" for reason, count in _skipped_rows(define_set))
    if define_set.empty:
        return "; ".join([f"{_plain(file_name)}: {_nothing_found(define_set)[1]}"] +
                         ([f"skipped {skipped}"] if skipped else []) + [_plain(problem) for problem in problems]) + "."
    constants, families, changed = _import_counts(define_set, changes or {})
    text = (f"{_plain(file_name)}: {render(constants, 'constant')} in {render(families, 'family', 'families')}, "
            f"{render(changed, 'enumeration')} created or extended" + (f"; skipped {skipped}" if skipped else ""))
    parts = [text]
    if define_set.conflicts or define_set.conflicts_unknown:
        parts.append(f"{render(_conflicts(define_set), 'name')} defined again with another value (the first "
                     "definition was kept)" + _conflict_list(define_set, [_plain(n) for n in
                                                                           define_set.conflict_examples]))
    return "; ".join(parts + [_plain(problem) for problem in problems]) + "."


def remove_title(menu: str, name: str, removed: bool) -> str:
    """The title of the Remove Equate report, from its outcome alone: the equate was removed, or it stays recorded."""
    return f"{menu}: removed {name}" if removed else f"{menu}: {name} stays recorded"


def remove_report(name: str, restored: Count, left: Count, menu: str, unknown: Count = exactly(0),
                  why: Sequence[str] = (), removed: bool = True, retry: bool = False) -> Tuple[str, str, str]:
    """Title, Markdown and plain text of Remove Equate, each from its outcome alone.

    Every count is of operands, the one unit of every count over the record (``core.policy.OPERAND``; a count that
    carries another unit is refused by :func:`render`): ``restored`` operands got their previous display back,
    ``left`` no longer showed the name (a lower bound when some could not be told), and for ``unknown`` operands
    whether they still show it could not be told, for the reasons ``why``, so they stay recorded (see
    ``bn_adapter.remove_equate_sites``).  ``removed`` tells whether the equate left the record: the title
    (:func:`remove_title`) and the first words of the text say so, or that it stays recorded.  ``retry`` tells
    whether one of the reasons is a read that failed, so running the command again may tell: only then does the text
    advise it (what the view holds, such as two enumerations that show the name, a retry does not change).
    """
    one_left = left.value == 1
    done = (f"restored the previous display at {render(restored, *OPERAND)}; {render(left, *OPERAND)} no "
            f"longer showed it and {'was left as it is' if one_left else 'were left as they are'}.")
    if removed:
        text = f"Removed the equate {name}: {done}"
    else:
        text = f"The equate {name} stays recorded: {done}"
        if unknown.value:
            one = unknown.value == 1
            reason = "; ".join(why) if why else (f"{'its' if one else 'their'} display or the functions holding "
                                                 f"{'it' if one else 'them'} could not be read")
            text += (f" Whether {render(unknown, *OPERAND)} still {'shows' if one else 'show'} it could not be told "
                     f"({reason}), so {'it stays' if one else 'they stay'} recorded")
            text += f"; run Remove Equate... again to retry {'it' if one else 'them'}." if retry else "."
        elif why:
            text += f" ({'; '.join(why)})."
    title = remove_title(menu, name, removed)
    return title, f"# {md_escape(title)}\n\n{md_escape(text)}\n", _plain(text)
