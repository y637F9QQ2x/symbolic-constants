"""Plugin registration (commands, settings) and the command implementations.

Every command runs as a cancellable background task, one at a time per
view; the prompts are asked from the task.  All changes of one command
(enumerations, operand displays, the stored equates) are one undo step.
"""

from __future__ import annotations

import functools
import json
import threading
import traceback
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.config import SETTINGS, SETTINGS_GROUP, SETTINGS_TITLE, Options, key
from .core.corpus import Family, is_identifier
from .core.defines import parse_defines
from .core.enumplan import plan_import
from .core.errors import AnalysisCancelled, LimitError, ParseError
from .core.rank import Candidate, candidates, label, safe_label
from .core.report import (ApplyOutcome, apply_report, apply_text, equates_table, equates_text, import_report,
                          import_text, lookup_report, lookup_text, remove_report)
from .core.sites import distinct_values, match_sites, same_value
from .core.state import State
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

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, SETTINGS_TITLE)
    for name, props in SETTINGS:
        if settings.register_setting(key(name), json.dumps(props)) is False and not settings.contains(key(name)):
            adapter.log("warn", f"setting {key(name)} could not be registered; its default is used")


def _file_name(bv: Any) -> str:
    raw = str(getattr(getattr(bv, "file", None), "filename", "") or "view")
    return raw.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _view_key(bv: Any) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) and not isinstance(session, bool) else ("object", id(bv))


def _finish(task: Any) -> None:
    """End a task that will never run, so its entry leaves Binary Ninja's list of running tasks."""
    try:
        task.finish()
    except Exception as exc:  # the task is gone either way
        adapter.log("debug", f"could not finish a task: {exc}")


def _launch(bv: Any, task: Any) -> Optional["_Task"]:
    """Start a task unless another task of this plugin is running on ``bv``.

    ``task`` is a callable that builds the task (preferred) or a task.  A
    Binary Ninja background task joins the status bar when it is built, so
    the task is built only once the view is known to be free; a task that is
    passed in ready-made, or that fails to start, is finished so no entry
    with a dead Cancel button is left behind.
    """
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
        built.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(view)
        if built is not None:
            _finish(built)
        raise
    return built


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    label_text = "working"

    def __init__(self, bv: Any, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: {self.label_text}", True)
        self.bv = bv
        self.options = options or adapter.read_options(bv)
        self.guard: Optional[object] = None
        self.completed = False
        self.outcome: Optional[ApplyOutcome] = None

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self._run()
        except AnalysisCancelled:
            adapter.log("warn", "cancelled; nothing was changed")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message("The command failed; the details are in the log.", "error")
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _report(self, title: str, markdown: str, plaintext: str) -> None:
        if self.options.show_report:
            adapter.show_report(self.bv, title, markdown, plaintext)
        else:
            adapter.log("info", plaintext)

    def _state(self) -> Optional[State]:
        """The stored equates, read strictly (None, with a message, when they cannot be read)."""
        try:
            return adapter.load_state(self.bv, strict=True)
        except RuntimeError as exc:
            adapter.show_message(str(exc), "error")
            return None

    # -- choosing a name

    def _candidates(self, state: State, value: int, width: int, hints: Sequence[str]
                    ) -> Tuple[adapter.Sources, Tuple[Candidate, ...]]:
        info = adapter.view_info(self.bv)
        sources = adapter.name_sources(self.bv, self.options, info, state, self._cancelled, self._progress)
        found = candidates(sources.corpus, value, width, sources.os, info.arch_tags, state.recent, hints,
                           sources.include_other_os, self.options.max_candidates)
        for note in sources.notes:
            adapter.log("info", note)
        return sources, found

    def _choose_name(self, value: int, width: int, found: Sequence[Candidate]) -> Optional[Candidate]:
        labels = [TYPE_A_NAME] + [label(c, width) for c in found]
        prompt = safe_label(f"Name for {format_value(value, width)}")
        index = bn.get_large_choice_input(prompt, TITLE, labels)
        if index is None:
            return None
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(labels):
            raise ParseError(f"invalid choice {index!r}")
        if index > 0:
            return found[index - 1]
        for _ in range(MAX_NAME_PROMPTS):
            text = bn.get_text_line_input("Name (a C identifier)", TITLE)
            if text is None:
                return None
            name = (text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)).strip()
            if not is_identifier(name):
                adapter.show_message(f"{name[:80]!r} is not a C identifier (letters, digits and _, not starting with "
                                     "a digit); type another name.", "warn")
                continue
            known = next((c for c in found if c.name == name), None)
            if known is not None:
                return known
            return Candidate(name, to_unsigned(value, width), USER_FAMILY, "user")
        return None

    def _scope(self, scopes: Sequence[str]) -> Optional[Tuple[str, bool]]:
        scope_field = bn.ChoiceField("Apply to", list(scopes), 0)
        overwrite_field = bn.CheckboxField(OVERWRITE_PROMPT, self.options.overwrite)
        if not bn.get_form_input([scope_field, overwrite_field], TITLE):
            return None
        index = scope_field.result
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(scopes):
            raise ParseError(f"invalid scope {index!r}")
        return scopes[index], bool(overwrite_field.result)

    def _apply(self, candidate: Candidate, targets: Sequence[adapter.FuncSite], sources: adapter.Sources,
               overwrite: bool, state: State, scope: str, width: int, truncated: bool,
               not_displayable: int = 0) -> None:
        title = f"{MENU}: {candidate.name}"
        if truncated:
            outcome = ApplyOutcome(candidate.name, candidate.value, width, candidate.family.name, candidate.source,
                                   scope, truncated=True)
        else:
            self._progress("applying")
            outcome, _state = adapter.apply_equate(self.bv, candidate, targets, sources.refs, overwrite, state, scope,
                                                   width, self._progress, self._cancelled, not_displayable)
        self.outcome = outcome
        if not outcome.applied and not outcome.already and not outcome.truncated:
            adapter.show_message(apply_text(outcome), "warn")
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
        index = bn.get_choice_input("Constant", TITLE, labels)
        if index is None:
            return None
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(found):
            raise ParseError(f"invalid choice {index!r}")
        return found[index]

    def _run(self) -> None:
        state = self._state()
        if state is None:
            return
        found, not_displayable = adapter.sites_at(self.bv, self.address)
        if not found:
            extra = (" The constant at this line was folded by analysis and is no operand of an instruction, so it "
                     "cannot be displayed as a name.") if not_displayable else ""
            adapter.show_message(f"No integer operand at {self.address:#x}. Place the cursor on an instruction with "
                                 f"a constant operand.{extra}", "warn")
            return
        chosen = self._choose_site(found)
        if chosen is None:
            return
        site = chosen.site
        hints = adapter.call_hints(self.bv, chosen.function, self.address, site.value, site.width)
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
            targets += _twins(found, chosen, targets)
        else:
            functions = [chosen.function] if scope == SCOPE_FUNCTION else adapter.all_functions(self.bv)
            targets, truncated = adapter.scan_functions(self.bv, functions, candidate.value, None, self._progress,
                                                        self._cancelled)
            keys = {item.key for item in targets}
            targets += [item for item in found if item.key not in keys and match_sites([item.site], candidate.value,
                                                                                         include_memory=item is chosen)]
        self._apply(candidate, targets, sources, overwrite, state, scope, site.width, truncated, not_displayable)


def _twins(found: Sequence[adapter.FuncSite], chosen: adapter.FuncSite,
           targets: Sequence[adapter.FuncSite]) -> List[adapter.FuncSite]:
    """The same constant as seen by the other kind of line (disassembly or HLIL) at the same address.

    They are added only when the chosen line holds that value in one operand, so the pairing is never
    ambiguous; then the name shows both in the disassembly and in the IL views.
    """
    site = chosen.site
    same_line = [item for item in found if item.origin == chosen.origin and item.site.address == site.address and
                 same_value(item.site, site) and item.site.operand != site.operand]
    if same_line:
        return []
    twins = [item for item in found if item.origin != chosen.origin and item.site.address == site.address and
             same_value(item.site, site) and item not in targets]
    per_function: Dict[int, int] = {}
    for item in twins:
        per_function[item.key[0]] = per_function.get(item.key[0], 0) + 1
    return [item for item in twins if per_function[item.key[0]] == 1]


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
        functions = adapter.functions_in_range(self.bv, self.start_address, self.length, self._cancelled)
        sites, truncated = adapter.scan_functions(self.bv, functions, None, self._in_range, self._progress,
                                                  self._cancelled)
        values = distinct_values([item.site for item in sites])
        if not values:
            adapter.show_message(f"No integer operand in the selection {self.start_address:#x} to "
                                 f"{self.start_address + self.length:#x}.", "warn")
            return
        if truncated:
            adapter.log("warn", "the selection has more operands than are listed; narrow it for a complete list")
        labels = [safe_label(f"{format_value(value, width)} ({8 * width}-bit, {count} operands)")
                  for value, width, count in values]
        index = 0
        if len(values) > 1:
            index = bn.get_large_choice_input("Value", TITLE, labels)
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
                targets, truncated = adapter.scan_functions(self.bv, functions, candidate.value, self._in_range,
                                                            self._progress, self._cancelled)
            else:
                targets = [item for item in sites if not item.site.memory and
                           match_sites([item.site], candidate.value)]
        else:
            targets, truncated = adapter.scan_functions(self.bv, adapter.all_functions(self.bv), candidate.value,
                                                        None, self._progress, self._cancelled)
        self._apply(candidate, targets, sources, overwrite, state, scope, width, truncated)


class LookupTask(_Task):
    """Look Up Value...: list every name of a value; changes nothing."""

    label_text = "looking up a value"

    def __init__(self, bv: Any, value: int, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.value = value
        self.found: Tuple[Candidate, ...] = ()

    def _run(self) -> None:
        state = adapter.load_state(self.bv, strict=False)
        width = narrowest_width(self.value)
        sources, self.found = self._candidates(state, self.value, width, ())
        title = f"{MENU}: {format_value(self.value, width)}"
        total = len(candidates(sources.corpus, self.value, width, sources.os, adapter.view_info(self.bv).arch_tags,
                               state.recent, (), sources.include_other_os, 1 << 30))
        adapter.show_report(self.bv, title, lookup_report(self.value, width, self.found, title, total, sources.notes),
                            lookup_text(self.value, width, self.found))
        self.completed = True


class TableTask(_Task):
    """Show Equates Table: every recorded name and how many of its operands still show it."""

    label_text = "checking the equates"

    def __init__(self, bv: Any, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.live: Dict[str, int] = {}

    def _run(self) -> None:
        unreadable = adapter.stored_state_unreadable(self.bv)
        state = adapter.load_state(self.bv, strict=False)
        live: Dict[str, int] = {}
        for index, equate in enumerate(state.equates):
            self._progress(f"checking equate {index + 1} of {len(state.equates)}")
            live[equate.key] = adapter.live_count(self.bv, equate, self._cancelled)
        title = f"{MENU}: equates of {_file_name(self.bv)}"
        adapter.show_report(self.bv, title, equates_table(state, live, title, unreadable), equates_text(state, live))
        self.live = live
        self.completed = True


class RemoveTask(_Task):
    """Remove Equate...: restore the previous display where the chosen name is still shown."""

    label_text = "removing an equate"

    def __init__(self, bv: Any, options: Optional[Options] = None) -> None:
        super().__init__(bv, options)
        self.restored = 0

    def _run(self) -> None:
        reason = adapter.stored_state_unreadable(self.bv)
        if reason is not None:
            self._offer_discard(reason)
            return
        state = adapter.load_state(self.bv, strict=True)
        if not state.equates:
            adapter.show_message(f"No equates are recorded for {_file_name(self.bv)}.")
            return
        ordered = sorted(state.equates, key=lambda e: (e.name, e.enum_type))
        labels = [safe_label(f"{e.name} = {format_value(e.value, e.width)} [{e.enum_type}] ({len(e.sites)} sites)")
                  for e in ordered]
        index = bn.get_large_choice_input("Remove the equate", TITLE, labels)
        if index is None:
            return
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(ordered):
            raise ParseError(f"invalid choice {index!r}")
        equate = ordered[index]
        restored, left, _state = adapter.remove_equate(self.bv, state, equate.key, self._cancelled)
        title = f"{MENU}: removed {equate.name}"
        markdown, text = remove_report(equate.name, restored, left, title)
        self._report(title, markdown, text)
        self.restored = restored
        self.completed = True

    def _offer_discard(self, reason: str) -> None:
        text = (f"The stored equates cannot be read ({reason}). Discard them? A copy is kept under "
                f"{adapter.STATE_BACKUP_KEY}.")
        if not adapter.ui_enabled():
            adapter.log("error", text + " Run this command in the user interface to discard them.")
            return
        answer = bn.show_message_box(TITLE, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
        if answer != bn.MessageBoxButtonResult.YesButton:
            return
        if adapter.discard_unreadable_state(self.bv):
            adapter.log("info", f"discarded the unreadable stored equates; a copy is kept under "
                                f"{adapter.STATE_BACKUP_KEY}")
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
        path = self.path or bn.get_open_filename_input("Header with #define constants", HEADER_FILTER)
        if not path:
            return
        path = str(path)
        filter_text = bn.get_text_line_input("Only names starting with (comma-separated, empty for all)", TITLE)
        if filter_text is None:
            return
        text = filter_text.decode("utf-8", "replace") if isinstance(filter_text, bytes) else str(filter_text)
        prefixes = tuple(part.strip() for part in text.split(",") if part.strip())
        try:
            raw = adapter.read_header(path)
        except ValueError as exc:
            adapter.show_message(str(exc), "error")
            return
        info = adapter.view_info(self.bv)
        self._progress("reading the header")
        stem = Path(path).stem or "IMPORT"
        try:
            define_set = parse_defines(raw, info.data_model, prefixes, self._cancelled, stem=stem)
        except LimitError as exc:
            adapter.show_message(f"{Path(path).name}: {exc}", "error")
            return
        name = Path(path).name
        title = f"{MENU}: {name}"
        if define_set.empty:
            self._report(title, import_report(define_set, (), name, title), import_text(define_set, (), name))
            self.completed = True
            return
        try:
            plans = plan_import(adapter.type_lookup(self.bv), define_set, 4)
        except LimitError as exc:
            adapter.show_message(str(exc), "error")
            return
        with adapter.undo_group(self.bv):
            adapter.define_enums(self.bv, plans, self._progress)
            new_state = state.with_headers(plan.type_name for plan in plans)
            adapter.save_state(self.bv, new_state)
        self.plans = plans
        self._report(title, import_report(define_set, plans, name, title), import_text(define_set, plans, name))
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(str(exc), "error")
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(check(*args))
        except Exception:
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
    """Command: list every known name of a value typed by the user."""
    text = bn.get_text_line_input("Value (decimal, 0x hex, negative; C suffixes are fine)", TITLE)
    if text is None:
        return None
    raw = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)
    try:
        value = parse_int_text(raw)
    except ParseError as exc:
        adapter.show_message(f"Not a value: {exc}", "warn")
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
    ("register", "Look Up Value...", "List every known name of a value (changes nothing)", look_up_value, _has_view),
    ("register", "Show Equates Table", "List the names applied to constants in this view", show_equates_table,
     _has_view),
    ("register", "Remove Equate...", "Remove a name and restore the previous displays", remove_equate_command,
     _has_view),
    ("register", "Import #define Constants from Header...", "Turn the integer #define lines of a C header into "
     "enumerations", import_header, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
