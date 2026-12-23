"""Plugin registration (commands, settings) and the command implementations.

Every command runs as a cancellable background task, one at a time per
view; the prompts are asked from the task.  The changes one command makes
to the view's types and displays (enumerations, operand displays) are one
undo step; the stored equates are no part of it (Binary Ninja's undo does
not revert a view's metadata), so a command that fails writes them back as
they were before its other changes are reverted, and keeps those changes
with them when they cannot be written back (see ``bn_adapter.undo_group``).
Each task reads the facts of the view it depends on once (the stored
equates, the view's platform, architecture and address size, each
function's start and architecture) and carries them; it collects what Binary
Ninja could not give while it runs (see ``bn_adapter.collecting``) and logs
it before it shows its report or a message, so no failed read is silent; the
counts its report prints are exact, say "at least", or are left out with the
reason (a scan that stopped at its limit counts no operand).

The failure path never raises: a task does no work that can fail once Binary
Ninja lists it in the status bar until it runs, its handlers report through
``bn_adapter.show_message`` and ``bn_adapter.log`` (which never raise), and
an exception is described by ``core.reads.describe_error`` (which never
raises either).
"""

from __future__ import annotations

import functools
import json
import threading
import traceback
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.config import SETTINGS, SETTINGS_GROUP, SETTINGS_TITLE, Options, key
from .core.corpus import Family, is_identifier
from .core.counts import Count, count_of, exactly
from .core.defines import UNDECIDED, parse_defines, skip_unit
from .core.enumplan import plan_import
from .core.errors import AnalysisCancelled, LimitError, ParseError
from .core.policy import OPERAND
from .core import rank as rank_mod
from .core.rank import Candidate, candidates, composite_candidates, label, safe_label
from .core.reads import describe_error
from .core.report import (MAX_DECOMPOSITIONS, MAX_LISTED, ApplyOutcome, apply_report, apply_text, capped,
                          equates_table, equates_text, import_report, import_text, limit, lookup_report, lookup_text,
                          mixed_family_note, remove_report, render, undecomposed_note)
from .core.sites import MAX_VALUES, count_same_value, distinct_values, match_sites, same_value
from .core import state as state_mod
from .core.state import State, StateTooLarge
from .core.values import format_value, narrowest_width, parse_int_text, to_unsigned

__all__ = ["COMMANDS", "MENU", "SETTINGS", "ImportTask", "LookupTask", "NameTask", "RemoveTask", "SelectionTask",
           "TableTask", "register"]

MENU = "Symbolic Constants"
TITLE = "Symbolic Constants"
TYPE_A_NAME = "Type a name..."
MAX_NAME_PROMPTS = 5
SCOPE_OPERAND = "This operand"
SCOPE_FUNCTION = "Every matching operand in this function"
SCOPE_PROGRAM = "Every matching operand in the program"
SCOPE_SELECTION = "Every matching operand in the selection"
OVERWRITE_PROMPT = "Replace existing constant displays"
HEADER_FILTER = "C headers (*.h *.hpp *.hh *.inc);;All files (*)"
USER_FAMILY = Family("user:USER", "USER", "Names you typed", "any", False, "user")
STATE_TOO_LARGE = "The stored equates would exceed their size limit"
#: Why the not displayable count of the cursor's line is a lower bound.
_IL_CAPPED = "the High Level IL at the line was read only up to its limits, or a part of it could not be read"

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()


def _register_settings() -> None:
    settings = bn.Settings()  # bn: settings-registry
    settings.register_group(SETTINGS_GROUP, SETTINGS_TITLE)  # bn: settings-group
    for name, props in SETTINGS:
        # bn: settings-register
        if settings.register_setting(key(name), json.dumps(props)) is False and not settings.contains(key(name)):
            adapter.log("warn", f"setting {key(name)} could not be registered; its default is used")


def _message_of(exc: BaseException) -> str:
    """The message a refusal of this plugin carries (it is written for the user); any other exception described."""
    message = exc.args[0] if isinstance(exc, adapter.CommandRefused) and exc.args else None
    return message if isinstance(message, str) and message else describe_error(exc)


def _file_name(bv: Any) -> str:
    """The view's file name for titles and messages (``view`` when it has none or it cannot be read)."""
    with adapter.Probe("the file name of the view") as probe:
        probe.value = bv.file.filename  # bn: file-name
    name = probe.read(lambda value: value is None or isinstance(value, str), "is no file name")
    given = (name.value or "view") if name.is_found else "view"
    return given.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _view_key(bv: Any) -> object:
    """The key of the per-view guard: the view's session, or (when that cannot be read) the view object."""
    with adapter.Probe("the session of the view", "could not be read, so the view is told apart by its object") \
            as probe:
        probe.value = bv.file.session_id  # bn: session-id
    session = probe.read(lambda value: isinstance(value, int) and not isinstance(value, bool), "is no session id")
    return ("session", session.value) if session.is_found else ("object", id(bv))


def _finish(task: Any) -> None:
    """End a task that will never run, so its entry leaves Binary Ninja's list of running tasks."""
    with adapter.guard("could not finish a task"):
        task.finish()  # bn: task-finish


def _launch(bv: Any, task: Any) -> Optional["_Task"]:
    """Start a task unless another task of this plugin is running on ``bv``.

    ``task`` is a callable that builds the task (preferred) or a task.  A
    Binary Ninja background task joins the status bar when it is built, so
    the task is built only once the view is known to be free (and does no
    work that can fail after that until it runs); a task that is passed in
    ready-made, or that fails to start, is finished so no entry with a dead
    Cancel button is left behind.
    """
    with adapter.collecting():
        view = _view_key(bv)
    with _RUNNING_LOCK:
        busy = view in _RUNNING
        if not busy:
            _RUNNING.add(view)
    if busy:
        if isinstance(task, _Task):
            _finish(task)
        adapter.show_message(f"{MENU} is already running on {_file_name(bv)}. Wait for it to finish (or cancel it in "
                             "the status bar) and try again.", "warn")
        return None
    built: Optional[_Task] = None
    try:
        built = task if isinstance(task, _Task) else task()
        built.guard = view
        built.start()  # bn: task-start
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(view)
        if built is not None:
            _finish(built)
        raise
    return built


class _Task(bn.BackgroundTaskThread):  # bn: task-base
    """A cancellable background task that reports failures and releases the per-view guard.

    The settings are read before Binary Ninja's task is begun (``super().__init__`` lists it in the status bar),
    and nothing that can fail is done after that until the task runs; the settings it could not use are said
    when it runs.
    """

    label_text = "working"

    def __init__(self, bv: Any, options: Optional[Options] = None) -> None:
        chosen = options or adapter.read_options(bv)
        super().__init__(f"{MENU}: {self.label_text}", True)  # bn: task-begin
        self.bv = bv
        self.options = chosen
        self.guard: Optional[object] = None
        self.completed = False
        self.outcome: Optional[ApplyOutcome] = None
        self._failures: Optional[adapter.FailureLog] = None
        self._view: Optional[adapter.ViewInfo] = None

    def _progress(self, text: str) -> None:
        with adapter.guard("the progress of the task could not be shown"):
            self.progress = f"{MENU}: {text}"  # bn: task-progress

    def _cancelled(self) -> bool:
        """Whether the user cancelled the task; when that cannot be read the task goes on (and it is logged)."""
        with adapter.Probe("whether the task was cancelled") as probe:
            probe.value = bool(self.cancelled)  # bn: task-cancelled
        answer = probe.read()
        return bool(answer.value) if answer.is_found else False

    def _info(self) -> adapter.ViewInfo:
        """The view's platform, architecture and address size, read once for the command."""
        if self._view is None:
            self._view = adapter.view_info(self.bv)
        return self._view

    def run(self) -> None:
        with adapter.collecting() as failures:
            self._failures = failures
            try:
                for problem in self.options.problems:  # each command says which settings it could not use
                    adapter.log("warn", problem)
                self._run()
            except AnalysisCancelled:
                adapter.log("warn", "cancelled; nothing was changed")
            except adapter.CommandRefused as exc:
                self._say(_message_of(exc), "error")
            except Exception:
                self._failed()
            finally:
                self._failures = None
                if self.guard is not None:
                    with _RUNNING_LOCK:
                        _RUNNING.discard(self.guard)

    def _failed(self) -> None:
        """The generic failure handler: it logs the failure and (in the UI) says so, and never raises itself."""
        with adapter.Probe("the details of a failure") as probe:
            probe.value = traceback.format_exc()
        details = probe.read()
        adapter.log("error", f"{type(self).__name__} failed:\n{details.value if details.is_found else details.error}")
        if adapter.ui_enabled():
            adapter.show_message("The command failed; the details are in the log.", "error")

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _flush(self) -> None:
        """Log what could not be read so far, before something is shown to the user (with the counts so far; the end
        of the command logs the command's counts, see ``bn_adapter.FailureLog``)."""
        if self._failures is not None:
            self._failures.flush(final=False)

    def _say(self, text: str, level: str = "info") -> None:
        self._flush()
        adapter.show_message(text, level)

    def _show(self, title: str, markdown: str, plaintext: str) -> None:
        self._flush()
        adapter.show_report(self.bv, title, markdown, plaintext)

    def _report(self, title: str, markdown: str, plaintext: str) -> None:
        self._flush()
        if self.options.show_report:
            adapter.show_report(self.bv, title, markdown, plaintext)
        else:
            adapter.log("info", plaintext)

    def _state(self) -> Optional[State]:
        """The stored equates, read once, for a command that may change them (None, with a message, when they or
        the image base cannot be read)."""
        loaded = adapter.load_record(self.bv)
        if not loaded.is_found:
            self._say(loaded.error, "error")
            return None
        return loaded.value

    def _too_large(self, exc: StateTooLarge) -> None:
        """Say that a change was refused because the stored equates would pass a cap (it was reverted)."""
        self._say(f"{STATE_TOO_LARGE} ({describe_error(exc)}); nothing was changed.", "error")

    # -- choosing a name

    def _candidates(self, state: State, value: int, width: int, hints: Sequence[str]
                    ) -> Tuple[adapter.Sources, Tuple[Candidate, ...]]:
        info = self._info()
        sources = adapter.name_sources(self.bv, self.options, info, state, self._cancelled, self._progress)
        found = candidates(sources.corpus, value, width, sources.os, info.arch_tags, state.recent, hints,
                           sources.include_other_os, self.options.max_candidates)
        for note in sources.notes:
            adapter.log("info", note)
        return sources, found

    def _choose_name(self, value: int, width: int, found: Sequence[Candidate]) -> Optional[Candidate]:
        labels = [TYPE_A_NAME] + [label(c, width) for c in found]
        prompt = safe_label(f"Name for {format_value(value, width)}")
        index = bn.get_large_choice_input(prompt, TITLE, labels)  # bn: name-choice
        if index is None:
            return None
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(labels):
            raise ParseError(f"invalid choice {index!r}")
        if index > 0:
            return found[index - 1]
        for _ in range(MAX_NAME_PROMPTS):
            text = bn.get_text_line_input("Name (a C identifier)", TITLE)  # bn: name-typed
            if text is None:
                return None
            name = (text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)).strip()
            if not is_identifier(name):
                self._say(f"{name[:80]!r} is not a C identifier (letters, digits and _, not starting with a digit); "
                          "type another name.", "warn")
                continue
            known = next((c for c in found if c.name == name), None)
            if known is not None:
                return known
            return Candidate(name, to_unsigned(value, width), USER_FAMILY, "user")
        return None

    def _scope(self, scopes: Sequence[str]) -> Optional[Tuple[str, bool]]:
        scope_field = bn.ChoiceField("Apply to", list(scopes), 0)  # bn: scope-field
        overwrite_field = bn.CheckboxField(OVERWRITE_PROMPT, self.options.overwrite)  # bn: replace-field
        if not bn.get_form_input([scope_field, overwrite_field], TITLE):  # bn: scope-form
            return None
        index = scope_field.result  # bn: scope-result
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(scopes):
            raise ParseError(f"invalid scope {index!r}")
        return scopes[index], bool(overwrite_field.result)  # bn: replace-result

    def _apply(self, candidate: Candidate, targets: Sequence[adapter.FuncSite], sources: adapter.Sources,
               overwrite: bool, state: State, scope: str, width: int, truncated: bool,
               not_displayable: Optional[Count] = None, gaps: Optional[adapter.ScanGaps] = None) -> None:
        """Apply and report.

        ``gaps`` (of every read that found ``targets``) adds a problem line when
        not empty, and then the counts of operands already showing the name and
        kept are lower bounds (operands there were not found).  A scan that
        stopped at its limit (``truncated``) changes nothing and counts no
        operand, but its not displayable count and its problems are still
        reported.  ``not_displayable`` is the count of the constants at the
        cursor's line that are not operands (not counted when not given).
        """
        title = f"{MENU}: {candidate.name}"
        counted: Dict[str, Count] = {} if not_displayable is None else {"not_displayable": not_displayable}
        if truncated:
            problem = gaps.problem() if gaps else ""
            outcome = ApplyOutcome(candidate.name, candidate.value, width, candidate.family.name, candidate.source,
                                   scope, truncated=True, errors=(problem,) if problem else (),
                                   scope_reasons=gaps.reasons() if gaps else (), **counted)
        else:
            self._progress("applying")
            try:
                outcome, _state = adapter.apply_equate(self.bv, candidate, targets, sources.refs, overwrite, state,
                                                       scope, width, self._progress, self._cancelled, gaps=gaps,
                                                       names=sources.type_names, **counted)
            except StateTooLarge as exc:
                self._too_large(exc)
                return
        self.outcome = outcome
        if not outcome.applied and not outcome.already and not outcome.truncated:
            self._say(apply_text(outcome), "warn")
        self._report(title, apply_report(outcome, title), apply_text(outcome))
        self.completed = True


class NameTask(_Task):
    """Name Constant...: name one integer operand at an address (and, if asked, every matching one)."""

    label_text = "naming a constant"

    def __init__(self, bv: Any, address: int, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.address = address

    def _choose_site(self, found: List[adapter.FuncSite]) -> Optional[adapter.FuncSite]:
        if len(found) == 1:
            return found[0]
        labels = []
        for item in found:
            site = item.site
            where = "memory operand" if site.memory else "operand"
            origin = "" if item.origin == "disassembly" else f" (HLIL, at {site.address:#x})"
            labels.append(safe_label(f"{site.text or format_value(site.value, site.width)} = "
                                     f"{format_value(site.value, site.width)}, {where} {site.operand}{origin}: "
                                     f"{item.line.strip()}"))
        index = bn.get_choice_input("Constant", TITLE, labels)  # bn: site-choice
        if index is None:
            return None
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(found):
            raise ParseError(f"invalid choice {index!r}")
        return found[index]

    def _run(self) -> None:
        state = self._state()
        if state is None:
            return
        info = self._info()
        gaps = adapter.ScanGaps()  # what every read of the scope's operands could not read
        loose = adapter.LooseConstants()  # every operand-less IL constant read, by (value, width)
        found, folded = adapter.sites_at(self.bv, self.address, loose, info, gaps)
        if not found:
            extra = (" The constant at this line was folded by analysis and is no operand of an instruction, so it "
                     "cannot be displayed as a name.") if folded else ""
            if loose.unread:
                extra += (" Binary Ninja could not give a part of the code there (see the log), so an operand there "
                          "may not have been found.")
            elif loose.cut:
                extra += (" The High Level IL there was read only up to its limits, so an operand of it may not have "
                          "been found.")
            self._say(f"No integer operand at {self.address:#x}. Place the cursor on an instruction with a constant "
                      f"operand.{extra}", "warn")
            return
        if loose.unread:
            adapter.log("warn", f"Binary Ninja could not give a part of the code at {self.address:#x}, so an operand "
                                "there may be missing from the list")
        elif loose.cut:
            adapter.log("warn", f"the High Level IL at {self.address:#x} was read only up to its limits, so an operand "
                                "of it may be missing from the list")
        chosen = self._choose_site(found)
        if chosen is None:
            return
        site = chosen.site
        # the IL constants at this line that hold the chosen value but are no operand (others are not counted);
        # a lower bound when the scan of the IL stopped at one of its caps or could not read a part of the IL
        not_displayable = count_of(count_same_value(loose.counts, site.value, site.width),
                                   (_IL_CAPPED,) if loose.capped else ())
        hints = adapter.call_hints(self.bv, chosen.function, self.address, site.value, site.width, info,
                                   chosen.code.expressions if chosen.code is not None else None)
        sources, found_names = self._candidates(state, site.value, site.width, hints)
        candidate = self._choose_name(site.value, site.width, found_names)
        if candidate is None:
            return
        decision = self._scope((SCOPE_OPERAND, SCOPE_FUNCTION, SCOPE_PROGRAM))
        if decision is None:
            return
        scope, overwrite = decision
        truncated = False
        if scope == SCOPE_OPERAND:
            targets = [item for item in found if (item.site.address, item.site.operand, item.site.value) ==
                       (site.address, site.operand, site.value)]
            # a twin of another width holds the chosen value, but the name must name it at its own width too
            # (a 4-byte 0xffffffff holds the 1-byte 0xff, which a name for 255 does not name)
            targets += [item for item in _twins(found, chosen, targets)
                        if match_sites([item.site], candidate.value, include_memory=True)]
        else:
            # a function list Binary Ninja could not give in full is a gap too: the counts are then lower bounds
            functions = [chosen.facts] if scope == SCOPE_FUNCTION else adapter.all_functions(self.bv, gaps)
            targets, truncated = adapter.scan_functions(self.bv, functions, candidate.value, None, self._progress,
                                                        self._cancelled, gaps=gaps, info=info)
            # the IL operands at the cursor and the memory operand chosen (the disassembly scan leaves both out); the
            # same operand found twice counts once (apply_equate tells targets apart by function and operand)
            extras = [item for item in found if scope == SCOPE_PROGRAM or item.facts is chosen.facts]
            targets += [item for item in extras if match_sites([item.site], candidate.value,
                                                               include_memory=item is chosen)]
        self._apply(candidate, targets, sources, overwrite, state, scope, site.width, truncated, not_displayable,
                    gaps)


def _twins(found: Sequence[adapter.FuncSite], chosen: adapter.FuncSite,
           targets: Sequence[adapter.FuncSite]) -> List[adapter.FuncSite]:
    """The same constant as seen by the other kind of line (disassembly or HLIL) at the same address.

    They are added only when the chosen line holds that value in one operand, so the pairing is never
    ambiguous; then the name shows both in the disassembly and in the IL views.  Two operands of different
    widths hold the same value only when the wider one is the zero or the sign extension of the narrower one
    (:func:`.core.sites.same_value`), never because their low bytes are equal.  A twin is paired within its
    function, which is told apart by what was read of it (its start and architecture); one whose function could
    not be told apart is not paired (it could not be recorded either).
    """
    site = chosen.site
    same_line = [item for item in found if item.origin == chosen.origin and item.site.address == site.address and
                 same_value(item.site, site) and item.site.operand != site.operand]
    if same_line:
        return []
    twins = [item for item in found if item.origin != chosen.origin and item.site.address == site.address and
             same_value(item.site, site) and not any(item is target for target in targets) and
             item.facts.identity is not None]
    per_function: Dict[Any, int] = {}
    for item in twins:
        per_function[item.facts.identity] = per_function.get(item.facts.identity, 0) + 1
    return [item for item in twins if per_function[item.facts.identity] == 1]


class SelectionTask(_Task):
    """Name Constant in Selection...: choose one of the selection's values and name its operands."""

    label_text = "naming a constant in the selection"

    def __init__(self, bv: Any, start: int, length: int, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.start_address = start
        self.length = length

    def _in_range(self, address: int) -> bool:
        return self.start_address <= address < self.start_address + self.length

    def _run(self) -> None:
        state = self._state()
        if state is None:
            return
        info = self._info()
        # the view's functions are listed once and each one read once (start and architecture) for the command;
        # functions that could not be checked against the selection (the function list or their address ranges
        # could not be read) stay a gap of every scan of the selection, so its counts are lower bounds
        listing = adapter.ScanGaps()
        everything = [adapter.function_facts(function) for function in adapter.all_functions(self.bv, listing)]
        range_gaps = adapter.ScanGaps(listing=listing.listing)
        functions = adapter.functions_in_range(self.bv, self.start_address, self.length, self._cancelled, range_gaps,
                                               everything)
        gaps = range_gaps.merged(adapter.ScanGaps())
        sites, truncated = adapter.scan_functions(self.bv, functions, None, self._in_range, self._progress,
                                                  self._cancelled, gaps=gaps, info=info)
        values = distinct_values([item.site for item in sites], MAX_VALUES + 1)
        more_values = len(values) > MAX_VALUES
        values = values[:MAX_VALUES]
        if not values:
            extra = f" ({gaps.what()})" if gaps else ""
            self._say(f"No integer operand in the selection {self.start_address:#x} to "
                      f"{self.start_address + self.length:#x}{extra}.", "warn")
            return
        if truncated:
            adapter.log("warn", "the selection has more operands than are listed; the operand counts are lower bounds, "
                                "narrow it for a complete list")
        if gaps:
            adapter.log("warn", f"in the selection {gaps.what()}, so the operand counts are lower bounds")
        if more_values:
            adapter.log("warn", f"the selection holds more than {MAX_VALUES} values; the {MAX_VALUES} most frequent "
                                "are listed")
        reasons = (["the scan stopped at its limit"] if truncated else []) + list(gaps.reasons())
        labels = [safe_label(f"{format_value(value, width)} ({8 * width}-bit, "
                             f"{render(count_of(count, reasons), 'operand', 'operands')})")
                  for value, width, count in values]
        index = 0
        if len(values) > 1:
            index = bn.get_large_choice_input("Value", TITLE, labels)  # bn: value-choice
            if index is None:
                return
            if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(values):
                raise ParseError(f"invalid choice {index!r}")
        value, width, _count = values[index]
        sources, found_names = self._candidates(state, value, width, ())
        candidate = self._choose_name(value, width, found_names)
        if candidate is None:
            return
        decision = self._scope((SCOPE_SELECTION, SCOPE_PROGRAM))
        if decision is None:
            return
        scope, overwrite = decision
        if scope == SCOPE_SELECTION:
            if truncated:  # the first scan stopped at its cap: look again, for the chosen value only
                gaps = range_gaps.merged(adapter.ScanGaps())
                targets, truncated = adapter.scan_functions(self.bv, functions, candidate.value, self._in_range,
                                                            self._progress, self._cancelled, gaps=gaps, info=info)
            else:
                targets = [item for item in sites if not item.site.memory and
                           match_sites([item.site], candidate.value)]
        else:
            gaps = adapter.ScanGaps(listing=listing.listing)
            targets, truncated = adapter.scan_functions(self.bv, everything, candidate.value, None, self._progress,
                                                        self._cancelled, gaps=gaps, info=info)
        self._apply(candidate, targets, sources, overwrite, state, scope, width, truncated, gaps=gaps)


class LookupTask(_Task):
    """Look Up Value...: list the known names of a value (at most Names listed of them); changes nothing."""

    label_text = "looking up a value"

    def __init__(self, bv: Any, value: int, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.value = value
        self.found: Tuple[Candidate, ...] = ()
        self.decompositions: Tuple[Candidate, ...] = ()

    def _run(self) -> None:
        state = adapter.load_state(self.bv, strict=False)  # for ranking only
        # A negative value is searched at 64 bits: that also finds its 32-bit names (a sign-extended 64-bit
        # value matches every 32-bit name of its low half) and the 64-bit ones such as MAP_FAILED for -1.
        width = 8 if self.value < 0 else narrowest_width(self.value)
        sources, self.found = self._candidates(state, self.value, width, ())
        title = f"{MENU}: {format_value(self.value, width)}"
        total = len(candidates(sources.corpus, self.value, width, sources.os, self._info().arch_tags,
                               state.recent, (), sources.include_other_os, 1 << 30))
        # Information only (OFFER_COMPOSITES stays off: nothing here is applied to an operand).
        oversized: List[Tuple[str, int]] = []
        mixed: List[Tuple[str, str]] = []
        self.decompositions = composite_candidates(sources.corpus, self.value, width, sources.os,
                                                   self._info().arch_tags, state.recent, (), oversized, mixed)
        undecomposed = [undecomposed_note(name, members, rank_mod.MAX_FLAG_MEMBERS) for name, members in oversized]
        for note in undecomposed:
            adapter.log("warn", note)
        undecomposed += [mixed_family_note(name, reason) for name, reason in mixed]
        if len(self.decompositions) > MAX_DECOMPOSITIONS:
            cut = self.decompositions[MAX_DECOMPOSITIONS:]
            adapter.log("warn", f"the report lists {MAX_DECOMPOSITIONS} flag decompositions and leaves out "
                                f"{len(cut)} more, of the families " + ", ".join(c.family.name for c in cut))
        self._show(title, lookup_report(self.value, width, self.found, title, total, sources.notes,
                                        self.decompositions, undecomposed),
                   lookup_text(self.value, width, self.found, total, sources.notes, self.decompositions,
                               undecomposed))
        self.completed = True


#: Why every Still shown count of the Equates table is a lower bound when where the operands are now is not known.
_NOT_PLACED = "where the recorded operands are now is not known"


class TableTask(_Task):
    """Show Equates Table: every recorded name, how many operands it was applied to and how many still show it."""

    label_text = "checking the equates"

    def __init__(self, bv: Any, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        #: Per equate key, the recorded operands that still show the name (a lower bound when some could not be told).
        self.live: Dict[str, int] = {}
        #: Per equate key, the recorded operands whose display or enumeration could not be read, so whether they show
        #: the name is unknown (their Still shown is a lower bound; every operand when the equate's type id could not
        #: be told or where the operands are now is not known).
        self.unknown: Dict[str, int] = {}

    def _run(self) -> None:
        record = adapter.read_record(self.bv)  # one read: the table never says two things of one record
        unreadable: Optional[str] = None
        if record.stored.is_unreadable:
            unreadable = f"Binary Ninja could not give them ({record.stored.error}); run Show Equates Table again"
        elif record.corrupt:
            unreadable = (f"{record.problem} (Remove Equate... offers to discard them, keeping a copy under "
                          f"{adapter.STATE_BACKUP_KEY})")
        state = record.state if record.state is not None else State()
        shown: Dict[str, Count] = {}
        recorded: Dict[str, Count] = {}
        live: Dict[str, int] = {}
        unknown: Dict[str, int] = {}
        notes: List[str] = []
        renamed: Dict[str, str] = {}
        if state.equates:
            placed = record.placed()
            if not placed.is_found:  # where the operands are now is not known: none of them can be told
                notes.append(f"The recorded operands could not be checked: {placed.error}.")
                for equate in state.equates:
                    shown[equate.key] = count_of(0, (_NOT_PLACED,)).of(*OPERAND)
                    live[equate.key], unknown[equate.key] = 0, len(equate.operands)
            else:
                statuses: List[adapter.EquateStatus] = []
                checked = 0  # sites checked so far: the 256-site cancellation check spans every equate
                for index, equate in enumerate(placed.value.equates):
                    if self._cancelled():
                        raise AnalysisCancelled("cancelled while checking the equates")
                    self._progress(f"checking equate {index + 1} of {len(placed.value.equates)}")
                    status = adapter.equate_status(self.bv, equate, self._cancelled, checked)
                    checked += len(equate.sites)
                    statuses.append(status)
                    shown[equate.key], recorded[equate.key] = status.shown, status.recorded
                    live[equate.key], unknown[equate.key] = status.shown.value or 0, status.unknown
                # each equate as its displays tell it (a format-1 record's bound to its enumeration's type id)
                state = replace(placed.value, equates=tuple(status.equate for status in statuses))
                renamed = adapter.current_names(self.bv, state)
        title = f"{MENU}: equates of {_file_name(self.bv)}"
        self._show(title, equates_table(state, shown, title, unreadable, notes, renamed, recorded),
                   equates_text(state, shown, unreadable, notes, renamed, recorded))
        self.live = live
        self.unknown = unknown
        self.completed = True


class RemoveTask(_Task):
    """Remove Equate...: restore the previous display where the chosen name is still shown."""

    label_text = "removing an equate"

    def __init__(self, bv: Any, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.restored = 0

    def _run(self) -> None:
        record = adapter.read_record(self.bv)  # one read: what is offered and what is changed are the same record
        if record.stored.is_unreadable:  # not known to be corrupt: never offered for discarding
            self._say(f"The stored equates could not be read ({record.stored.error}), so nothing was changed; run "
                      "Remove Equate... again.", "error")
            return
        if record.corrupt:
            self._offer_discard(record)
            return
        placed = record.placed()
        if not placed.is_found:
            self._say(f"The stored equates could not be used: {placed.error}; nothing was changed.", "error")
            return
        # the record as stored: the chosen equate is bound to its enumeration from the one read of its sites that
        # decides the removal (``bn_adapter.remove_equate_sites``), so no display is read twice
        state = placed.value
        if not state.equates:
            self._say(f"No equates are recorded for {_file_name(self.bv)}.")
            return
        ordered = sorted(state.equates, key=lambda e: (e.name, e.enum_type))
        labels = []
        checked = 0  # sites counted so far: the 256-site cancellation check spans every equate
        for equate in ordered:
            operands = adapter.recorded_operands(self.bv, equate, self._cancelled, checked)
            checked += len(equate.sites)
            labels.append(safe_label(f"{equate.name} = {format_value(equate.value, equate.width)} [{equate.enum_type}] "
                                     f"({render(operands, OPERAND[0])})"))
        index = bn.get_large_choice_input("Remove the equate", TITLE, labels)  # bn: equate-choice
        if index is None:
            return
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(ordered):
            raise ParseError(f"invalid choice {index!r}")
        equate = ordered[index]
        try:
            removal = adapter.remove_equate_sites(self.bv, state, equate.key, self._cancelled)
        except StateTooLarge as exc:  # a rebase can lengthen the addresses of the record
            self._too_large(exc)
            return
        # the counts go through as they were counted (whether one reads "at least" is decided by render alone), and
        # the title and the advice come from the outcome: whether the equate left the record, and whether a read failed
        title, markdown, text = remove_report(equate.name, removal.restored, removal.left, MENU, removal.unknown,
                                              removal.why, removal.removed, removal.retry)
        self._report(title, markdown, text)
        self.restored = removal.restored.value or 0
        self.completed = True

    def _offer_discard(self, record: adapter.Record) -> None:
        """Offer to discard a stored record that was read and cannot be parsed; only that very text is discarded."""
        text = (f"The stored equates cannot be read ({record.problem}). Discard them? A copy is kept under "
                f"{adapter.STATE_BACKUP_KEY}.")
        if not adapter.ui_enabled():
            self._flush()
            adapter.log("error", text + " Run this command in the user interface to discard them.")
            return
        self._flush()
        agreed = False
        with adapter.guard("the question whether to discard the stored equates could not be asked, so they were "
                           "kept", "error"):
            answer = bn.show_message_box(TITLE, text, bn.MessageBoxButtonSet.YesNoButtonSet,  # bn: discard-question
                                         bn.MessageBoxIcon.QuestionIcon)
            agreed = answer == bn.MessageBoxButtonResult.YesButton  # bn: discard-answer
        if not agreed:
            return
        if adapter.discard_unreadable_state(self.bv, record.stored.value):
            adapter.log("info", f"discarded the unreadable stored equates; a copy is kept under "
                                f"{adapter.STATE_BACKUP_KEY}")
        else:
            self._say("The stored equates changed since they were found unreadable, so nothing was discarded; run "
                      "Remove Equate... again.", "warn")
            return
        self.completed = True


class ImportTask(_Task):
    """Import #define Constants from Header...: turn a header's integer macros into enumerations."""

    label_text = "importing #define constants"

    def __init__(self, bv: Any, path: Optional[str] = None, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.path = path
        self.plans: Tuple = ()

    def _run(self) -> None:
        state = self._state()
        if state is None:
            return
        # bn: header-file
        path = self.path or bn.get_open_filename_input("Header with #define constants", HEADER_FILTER)
        if not path:
            return
        path = str(path)
        # bn: header-prefixes
        filter_text = bn.get_text_line_input("Only names starting with (comma-separated, empty for all)", TITLE)
        if filter_text is None:
            return
        text = filter_text.decode("utf-8", "replace") if isinstance(filter_text, bytes) else str(filter_text)
        prefixes = tuple(part.strip() for part in text.split(",") if part.strip())
        header = adapter.read_header(path)
        if not header.is_found:
            self._say(header.error, "error")
            return
        # the casts and character constants of a header are evaluated for the view's data model and plain char:
        # when the view does not decide them (or they could not be read), every possibility is tried and a
        # definition whose value differs between them is skipped, so no value is written from a guess
        info = self._info()
        models, signs = info.data_models(), info.char_signedness()
        self._progress("reading the header")
        stem = Path(path).stem or "IMPORT"
        try:
            define_set = parse_defines(header.value, models, prefixes, self._cancelled, stem=stem, char_signed=signs)
        except LimitError as exc:
            self._say(f"{Path(path).name}: {describe_error(exc)}", "error")
            return
        name = Path(path).name
        title = f"{MENU}: {name}"
        problems = _skipped_problems(define_set, info)
        for reason, count in define_set.capped:  # a limit skipped lines or definitions that may be integer constants
            adapter.log("warn", f"{name}: {render(exactly(count), *skip_unit(reason))} skipped as {reason!r}, so the "
                                "header may hold more integer constants than were imported")
        if define_set.empty:
            self._report(title, import_report(define_set, (), name, title, problems),
                         import_text(define_set, (), name, problems))
            self.completed = True
            return
        self._progress("planning the enumerations")
        recorded = {equate.enum_type for equate in state.equates}
        try:
            plans = plan_import(adapter.type_lookup(self.bv, recorded), define_set, 4, self._cancelled)
        except ParseError as exc:  # LimitError included: no free enumeration name, for example
            self._say(describe_error(exc), "error")
            return
        if self._cancelled():
            raise AnalysisCancelled("cancelled before the enumerations were defined")
        try:
            with adapter.undo_group(self.bv):
                defined = adapter.define_enums(self.bv, plans, self._progress, self._cancelled, recorded)
                stored = adapter.save_state(self.bv, state.with_headers(plan.type_name for plan in plans))
        except StateTooLarge as exc:
            self._too_large(exc)
            return
        self.plans = plans
        problems += _dropped_headers(stored.headers_dropped)
        # what was created or extended, and the members added, are what define_enums read back, not the plan
        self._report(title, import_report(define_set, plans, name, title, problems, defined),
                     import_text(define_set, plans, name, problems, defined))
        self.completed = True


def _dropped_headers(dropped: Sequence[str]) -> List[str]:
    """The problem line (also logged as a warning) of the header enumeration names the stored equates dropped at
    their cap (``core.state.CAP_POLICY``): those enumerations rank as the view's from now on."""
    if not dropped:
        return []
    shown, more = capped(list(dropped), MAX_LISTED, "name")
    text = (f"{render(exactly(len(dropped)), 'enumeration name')} of earlier imports "
            f"{'was' if len(dropped) == 1 else 'were'} dropped from the stored equates' list of imported header "
            f"enumerations, which holds at most {limit(state_mod.MAX_HEADERS)} (the newest), so "
            f"{'it ranks' if len(dropped) == 1 else 'they rank'} as an enumeration of the view: "
            + ", ".join(shown + ([more] if more else [])))
    adapter.log("warn", text)
    return [text]


def _skipped_problems(define_set: Any, info: adapter.ViewInfo) -> List[str]:
    """The problem line of an import for the definitions it skipped because their value depends on what the view
    does not decide (its data model or the signedness of plain ``char``): from the skip count itself (none is said
    when none was skipped), a lower bound for the reasons the header's record of what it could not read gives
    (``DefineSet.undecided_count``), with why, telling what the view lacks apart from what could not be read."""
    if not define_set.skipped.get(UNDECIDED, 0):
        return []
    count = define_set.undecided_count
    undecided = [what for what, read in (("its data model", info.data_model()),
                                         ("the signedness of plain char", info.char_signed())) if not read.is_found]
    why = "; ".join(info.undecided()) or "no reason given"
    one = count.value == 1
    return [f"{render(count, 'definition')} {'was' if one else 'were'} skipped because "
            f"{'its value depends' if one else 'their values depend'} on what the view does not decide "
            f"({' and '.join(undecided) or 'the data model or plain char'}: {why})"]


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:  # the command-level failure handler: it says so and never raises itself
            with adapter.Probe("the details of a failure") as probe:
                probe.value = traceback.format_exc()
            details = probe.read()
            adapter.log("error", f"{action.__name__} failed: {describe_error(exc)}\n"
                                 f"{details.value if details.is_found else details.error}")
            if adapter.ui_enabled():
                adapter.show_message(f"The command could not be run ({describe_error(exc)}); the details are in the "
                                     "log.", "error")
        return None  # Binary Ninja ignores what an action returns
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(check(*args))
        except Exception:  # a validity check that fails only hides the command
            return False
    return wrapper


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def name_constant(bv: Any, address: Any) -> Optional[NameTask]:
    """Command: name an integer operand of the instruction at ``address``."""
    if bv is None or not _is_int(address):
        raise ValueError("Name Constant needs a view and an address")
    return _launch(bv, lambda: NameTask(bv, int(address)))  # type: ignore[return-value]


def name_in_selection(bv: Any, start: Any, length: Any) -> Optional[SelectionTask]:
    """Command: name one of the values of the selected instructions."""
    if bv is None or not _is_int(start) or not _is_int(length) or length <= 0:
        raise ValueError("Name Constant in Selection needs a view and a selection")
    return _launch(bv, lambda: SelectionTask(bv, int(start), int(length)))  # type: ignore[return-value]


def look_up_value(bv: Any) -> Optional[LookupTask]:
    """Command: list the known names of a value typed by the user (at most Names listed of them)."""
    text = bn.get_text_line_input("Value (decimal, 0x hex, negative; C suffixes are fine)", TITLE)  # bn: lookup-value
    if text is None:
        return None
    raw = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)
    try:
        value = parse_int_text(raw)
    except ParseError as exc:
        adapter.show_message(f"Not a value: {describe_error(exc)}", "warn")
        return None
    return _launch(bv, lambda: LookupTask(bv, value))  # type: ignore[return-value]


def show_equates_table(bv: Any) -> Optional[TableTask]:
    """Command: the Equates table of this view."""
    return _launch(bv, lambda: TableTask(bv))  # type: ignore[return-value]


def remove_equate_command(bv: Any) -> Optional[RemoveTask]:
    """Command: remove an equate and restore the previous displays."""
    return _launch(bv, lambda: RemoveTask(bv))  # type: ignore[return-value]


def import_header(bv: Any) -> Optional[ImportTask]:
    """Command: import the integer #define constants of a C header as enumerations."""
    return _launch(bv, lambda: ImportTask(bv))  # type: ignore[return-value]


def _has_view(bv: Any) -> bool:
    return bv is not None


def _has_address(bv: Any, address: Any) -> bool:
    return bv is not None and _is_int(address)


def _has_range(bv: Any, start: Any, length: Any) -> bool:
    return bv is not None and _is_int(start) and _is_int(length) and length > 0


COMMANDS = (
    ("register_for_address", "Name Constant...", "Show an integer operand as a #define or enum name",
     name_constant, _has_address),
    ("register_for_range", "Name Constant in Selection...", "Name one of the constants of the selected code",
     name_in_selection, _has_range),
    ("register", "Look Up Value...", "List the known names of a value (changes nothing)", look_up_value, _has_view),
    ("register", "Show Equates Table", "List the names applied to constants in this view", show_equates_table,
     _has_view),
    ("register", "Remove Equate...", "Remove a name and restore the previous displays", remove_equate_command,
     _has_view),
    ("register", "Import #define Constants from Header...", "Turn the integer #define lines of a C header into "
     "enumerations", import_header, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing.

    A setting or command that cannot be registered is logged, and the others
    are still registered (a command that failed is not offered; the settings
    keep their defaults).
    """
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    with adapter.guard("the settings could not be registered; their defaults are used"):
        _register_settings()
    for method, name, description, action, check in COMMANDS:
        with adapter.guard(f"the command {MENU} > {name} could not be registered", "error"):
            registrar = getattr(bn.PluginCommand, method)  # bn: command-register
            registrar(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
