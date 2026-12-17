"""Markdown reports (and plain-text twins for headless use) of every command.

Text that comes from the binary, a header or the view (names, file names)
is escaped with :func:`md_escape`, so it renders inert.  Addresses become
``binaryninja://?expr=`` links that navigate in the report view.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Optional, Sequence, Tuple

from .defines import DefineSet
from .enumplan import EnumPlan
from .rank import Candidate, display_name
from .state import State
from .values import format_value

__all__ = [
    "LINK_PREFIX",
    "MAX_LISTED",
    "ApplyOutcome",
    "apply_report",
    "apply_text",
    "equates_table",
    "equates_text",
    "import_report",
    "import_text",
    "link",
    "lookup_report",
    "lookup_text",
    "md_code",
    "md_escape",
    "remove_report",
]

LINK_PREFIX = "binaryninja://?expr="
#: Most rows of one list in a report.
MAX_LISTED = 200
#: Sites linked per equate in the Equates table.
FIRST_SITES = 5
_MD_SPECIAL = frozenset("\\`*_{}[]()#+-.!|<>~&")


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


@dataclass(frozen=True)
class ApplyOutcome:
    """What one Name Constant command did."""

    name: str
    value: int
    width: int
    family: str
    source: str
    scope: str
    enum_types: Tuple[str, ...] = ()
    changed_types: Tuple[str, ...] = ()
    applied: Tuple[Tuple[int, int], ...] = ()
    already: Tuple[Tuple[int, int], ...] = ()
    kept: Tuple[Tuple[int, int], ...] = ()
    not_displayable: int = 0
    truncated: bool = False
    errors: Tuple[str, ...] = ()

    @property
    def changed(self) -> bool:
        return bool(self.applied)


def _sites_md(sites: Sequence[Tuple[int, int]]) -> str:
    shown = ", ".join(f"{link(address)} operand {operand}" for address, operand in sites[:MAX_LISTED])
    more = len(sites) - MAX_LISTED
    return shown + (f", and {more} more" if more > 0 else "")


def apply_report(outcome: ApplyOutcome, title: str) -> str:
    lines = [f"# {md_escape(title)}", ""]
    value = format_value(outcome.value, outcome.width)
    lines.append(f"**{md_escape(outcome.name)}** = `{value}` (family {md_escape(outcome.family)}, "
                 f"{md_escape(outcome.source)}), scope: {md_escape(outcome.scope)}.")
    lines.append("")
    if outcome.truncated:
        lines += ["The scan stopped at its limit of matching operands, so nothing was changed. Narrow the scope "
                  "(this function or a selection) and run the command again.", ""]
    rows = [("Operands now showing the name", len(outcome.applied)),
            ("Already showing it", len(outcome.already)),
            ("Kept because another display was set (tick Replace existing constant displays to change them)",
             len(outcome.kept)),
            ("Constants that are not operands of an instruction (not displayable)", outcome.not_displayable)]
    lines += ["| What | Count |", "|---|---|"] + [f"| {label} | {count} |" for label, count in rows] + [""]
    if outcome.enum_types:
        lines.append("Enumerations: " + ", ".join(md_code(name) for name in outcome.enum_types) + ".")
        lines.append("")
    if outcome.changed_types:
        lines.append("Created or extended: " + ", ".join(md_code(n) for n in outcome.changed_types) + ".")
        lines.append("")
    if outcome.applied:
        lines += ["## Applied", "", _sites_md(outcome.applied), ""]
    if outcome.kept:
        lines += ["## Kept", "", _sites_md(outcome.kept), ""]
    if outcome.errors:
        lines += ["## Problems", ""] + [f"- {md_escape(error)}" for error in outcome.errors[:MAX_LISTED]] + [""]
    return "\n".join(lines)


def apply_text(outcome: ApplyOutcome) -> str:
    parts = [f"{_plain(outcome.name)} = {format_value(outcome.value, outcome.width)} ({_plain(outcome.family)}, "
             f"{outcome.source}), scope {outcome.scope}: {len(outcome.applied)} applied, {len(outcome.already)} "
             f"already shown, {len(outcome.kept)} kept (another display), {outcome.not_displayable} not displayable"]
    if outcome.truncated:
        parts.append("the scan stopped at its limit; nothing was changed, narrow the scope")
    if outcome.changed_types:
        parts.append("enumerations created or extended: " + ", ".join(outcome.changed_types))
    parts += [_plain(error) for error in outcome.errors[:MAX_LISTED]]
    return "; ".join(parts) + "."


def equates_table(state: State, live: Mapping[str, int], title: str, unreadable: Optional[str] = None) -> str:
    """Every equate with its value, family, enumeration, recorded sites and the sites still showing it."""
    lines = [f"# {md_escape(title)}", ""]
    if unreadable:
        lines += [f"The stored equates cannot be read: {md_escape(unreadable)}", ""]
    if not state.equates:
        lines.append("No equates are recorded for this view. Use Name Constant... on an operand to add one.")
        return "\n".join(lines) + "\n"
    lines += ["| Name | Value | Family | Enumeration | Recorded sites | Still shown | First sites |",
              "|---|---|---|---|---|---|---|"]
    for equate in sorted(state.equates, key=lambda e: (e.name, e.enum_type))[:MAX_LISTED * 10]:
        first = ", ".join(link(site.address) for site in equate.sites[:FIRST_SITES])
        shown = live.get(equate.key)
        lines.append(f"| {md_escape(equate.name)} | `{format_value(equate.value, equate.width)}` | "
                     f"{md_escape(equate.family)} | {md_code(equate.enum_type, True)} | {len(equate.sites)} | "
                     f"{'?' if shown is None else shown} | {first or '-'} |")
    lines += ["", "Still shown counts the recorded sites whose operand shows the enumeration now (an Undo can "
              "remove a display while the record stays). Remove Equate... restores the previous display."]
    return "\n".join(lines) + "\n"


def equates_text(state: State, live: Mapping[str, int]) -> str:
    if not state.equates:
        return "No equates are recorded for this view."
    rows = [f"{_plain(e.name)} = {format_value(e.value, e.width)} [{_plain(e.family)}; {_plain(e.enum_type)}] "
            f"{len(e.sites)} sites, {live.get(e.key, '?')} still shown"
            for e in sorted(state.equates, key=lambda e: (e.name, e.enum_type))]
    return "\n".join(rows)


def lookup_report(value: int, width: int, found: Sequence[Candidate], title: str, total: int,
                  notes: Sequence[str] = ()) -> str:
    lines = [f"# {md_escape(title)}", "", f"Names of `{format_value(value, width)}` ({8 * width}-bit), in rank order."]
    lines.append("")
    if not found:
        lines.append("No known name has this value.")
    else:
        lines += ["| Name | Value | Family | Source |", "|---|---|---|---|"]
        lines += [f"| {md_escape(display_name(c))} | `{format_value(c.value, width)}` | {md_escape(c.family.name)} | "
                  f"{md_escape(c.source)} |" for c in found]
        if total > len(found):
            lines += ["", f"{total - len(found)} more names are not listed (setting Names listed)."]
    for note in notes:
        lines += ["", md_escape(note)]
    return "\n".join(lines) + "\n"


def lookup_text(value: int, width: int, found: Sequence[Candidate]) -> str:
    if not found:
        return f"{format_value(value, width)}: no known name"
    return f"{format_value(value, width)}: " + ", ".join(
        f"{_plain(display_name(c))} [{_plain(c.family.name)}; {c.source}]" for c in found)


def import_report(define_set: DefineSet, plans: Sequence[EnumPlan], file_name: str, title: str) -> str:
    lines = [f"# {md_escape(title)}", "", f"Header: {md_code(file_name)} ({define_set.lines} lines, "
             f"{define_set.definitions} macro definitions)."]
    lines.append("")
    if define_set.empty:
        lines.append("No integer #define was found; nothing was changed.")
    else:
        changed = [plan for plan in plans if plan.changes]
        lines.append(f"{len(define_set.constants)} integer constants in {len(define_set.families)} families; "
                     f"{len(changed)} enumerations created or extended.")
        lines += ["", "| Enumeration | Members | Added | New |", "|---|---|---|---|"]
        for plan in plans[:MAX_LISTED]:
            lines.append(f"| {md_code(plan.type_name, True)} | {len(plan.members)} | {len(plan.added)} | "
                         f"{'yes' if plan.create else 'no'} |")
        if len(plans) > MAX_LISTED:
            lines.append(f"| and {len(plans) - MAX_LISTED} more | | | |")
    if define_set.skipped:
        lines += ["", "## Skipped", "", "| Reason | Count |", "|---|---|"]
        lines += [f"| {md_escape(reason)} | {count} |" for reason, count in define_set.skipped.items()]
    if define_set.unresolved_examples:
        lines += ["", "Examples: " + ", ".join(f"{md_escape(name)} ({md_escape(reason)})"
                                              for name, reason in define_set.unresolved_examples) + "."]
    if define_set.conflicts:
        lines += ["", f"{define_set.conflicts} names were defined again with another value (for example in "
                  "another #if branch); the first definition was kept"
                  + (": " + ", ".join(md_escape(n) for n in define_set.conflict_examples) if
                     define_set.conflict_examples else "") + "."]
    return "\n".join(lines) + "\n"


def import_text(define_set: DefineSet, plans: Sequence[EnumPlan], file_name: str) -> str:
    if define_set.empty:
        return f"{_plain(file_name)}: no integer #define found; nothing was changed."
    skipped = ", ".join(f"{reason}: {count}" for reason, count in define_set.skipped.items())
    return (f"{_plain(file_name)}: {len(define_set.constants)} constants in {len(define_set.families)} families, "
            f"{sum(1 for p in plans if p.changes)} enumerations created or extended"
            + (f"; skipped {skipped}" if skipped else "") + ".")


def remove_report(name: str, restored: int, skipped: int, title: str) -> Tuple[str, str]:
    """Markdown and plain text of Remove Equate."""
    text = (f"Removed the equate {name}: restored the previous display at {restored} operands; {skipped} recorded "
            "sites no longer showed it and were left as they are.")
    return f"# {md_escape(title)}\n\n{md_escape(text)}\n", _plain(text)
