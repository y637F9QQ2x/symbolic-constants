"""Binary Ninja glue: name sources, operand sites, displays, enumerations, per-view state and reports.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.

Reads.  Every read of Binary Ninja's data is made inside a :class:`Probe`, a
``with`` block around the read, and each fact is read once per command and
carried as a :class:`~.core.reads.Read`: a function's start and architecture
(:class:`FunctionFacts`, read the first time the command meets the function,
whichever object Binary Ninja hands out for it while Binary Ninja can hash
the function, and used for every display read and write of it; objects it
cannot hash are told apart by its equality where they are counted, see
:func:`_targets`), the functions containing an address (kept for the first
:data:`MAX_COMMAND_ADDRESSES` addresses; each decision rests on one listing
either way), the expressions of the code at the cursor (:class:`ExprFacts`),
the view's platform, architecture and address size (:class:`ViewInfo`), and
how the chosen enumeration of a Name Constant stands to the name (read once
per command: after the operands of its width, or earlier when an operand of
another width shows it; see :class:`_Enumerations`).  An exception there, or
an answer the API never gives (``None`` for an image base, an empty
architecture name, an enumeration display without its type id, a pair with
an empty part), makes the read :data:`~.core.reads.UNREADABLE`, never a value
that could be a real answer, and is noted for the log of the running command
(:func:`collecting`), so no failed read is silent.  The probe is the one place
of this module that catches what a read raises.

Absence is an answer, never an exception type: ``None``, an empty list, an
enumeration without members or the default of ``get_metadata`` say that there
is nothing.  An absence that would free a name for a new type, or drop or
overwrite recorded data, is confirmed by a second, independent read
(:func:`lookup_type` asks for a type by name and by id, and the view's type
listing must agree before a name is taken for a free one; the stored record
is absent only when the view's whole metadata agrees, see :func:`_stored`; a
recorded site leaves the record only when its display was read, or when the
functions containing its address and the basic blocks there agree that no
function holds it, every block's function read and known not to hold it).

Counts.  Every count a report prints is a :class:`~.core.counts.Count`: what
was counted is tied to the reads that produced it (a scan that could not read
something, an operand whose state could not be told, a listing that broke
off), the count is then a lower bound, and only :func:`~.core.report.render`
writes it.

Changes.  Every change of the view (displays, enumerations, type-library
imports, the stored record) is decided by :mod:`.core.policy` from answers
that were read, never from an unknown, and is made inside one undo group per
command (:func:`undo_group`; Binary Ninja's undo does not revert the stored
record, so the group writes back the one a failed command replaced, see
:class:`_RecordWrite`): a change that raises reverts the whole command, and so
does a change that cannot be made safely (:class:`CommandRefused`).  The group
journals every change of the view it makes, and a failed command is rolled
back as one ordered, checked unit (:meth:`_UndoState.roll_back`): the stored
documents are put back first, then Binary Ninja reverts the rest, and the
revert is read back against the journal; when a document cannot be put back,
the view's changes are kept with it, and the refusal says which changes stay.
Every change is read back once it is made: a display by the one display
writer (:func:`_write_display`), an enumeration (its type id, and its members,
which must be exactly the members it held when it was changed followed by the
new ones) by :func:`define_enums`, an imported type by
:func:`import_library_enum` and the stored record by :func:`save_state`; one
that does not read back as made refuses the command, and so does a record
that changed while the command ran (:func:`save_state` replaces the record
only while it is the one the change was computed from).  An enumeration is
extended by appending the new members to a copy of it as the view holds it
when the change is made, after it is checked again on a fresh read whose
member list the copy confirms (:func:`define_enums`), never by defining it
again from members read earlier.  Changes that are no part of the view's
data (a progress text, a message box, the session's type-library index, a
registration) go through :func:`guard`: a failure there is logged and the
command goes on.

Failures.  The failure path never raises: :func:`log` never raises,
:func:`show_message` and :func:`show_report` fall back to the log, and
:func:`~.core.reads.describe_error` describes any exception.

The adapter keeps no unbounded cache: the bundled corpus is kept once it was
read (a failed read is not kept, so the next command tries again), the
type-library index of a view lives in ``bv.session_data`` (only an index read
in full is kept) and is replaced, not grown, and what one command read of its
functions is dropped when the command ends (at most :data:`MAX_COMMAND_ADDRESSES`
addresses are kept).
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import itertools
import threading
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Collection, Dict, FrozenSet, Iterator, List, Mapping, Optional, Sequence, Set, \
    Tuple, Union

import binaryninja as bn

from .core import corpus as corpus_mod
from .core import state as state_mod
from .core.config import SETTINGS, Options, key, options_from_values
from .core.context import arch_tag, char_signedness, data_models, families_for_call, platform_os
from .core.corpus import Corpus, Family
from .core.counts import Count, Tally, count_of, exactly, not_counted
from .core.defines import MAX_FILE, sanitize_family
from .core.enumplan import EnumChange, EnumPlan, TypeInfo, aliased_values, fits_into, plan_family_enum, stem_of
from .core.errors import AnalysisCancelled, ParseError
from .core.policy import (ALIASED, ALREADY, APPLIED, BOUND, CHANGE, GONE, KEPT, KEPT_UNREADABLE, KEPT_UNRECORDABLE,
                          LACKS, NOWHERE, OPERAND, OTHER_WIDTH, PENDING, SHOWN, SHOWS, UNKNOWN, EnumFacts,
                          EquateBinding, OperandRead, SeenDisplay, SeenSite, bound_enumeration, changed_as_planned,
                          confirmed_slot, enum_slot, equate_binding, legacy_split, operand_count, operand_verdict,
                          ours_among, previous_display, problem_kind, record_binding, shows_alone, site_operands,
                          site_state, tally_operands)
from .core.policy import DISPLAY_UNREAD, LONG_TYPE_ID, NOT_SPLIT, OPERANDS_UNKNOWN, OURS_UNKNOWN, SHOWN_UNKNOWN
from .core.rank import Candidate
from .core.reads import ABSENT, FOUND, UNREADABLE, Read, absent, describe_error, describe_value, found, unreadable
from .core.report import ApplyOutcome, render
from .core.sites import (
    MAX_SITES,
    TOKEN_BEGIN_MEMORY,
    TOKEN_CODE_RELATIVE,
    TOKEN_END_MEMORY,
    TOKEN_INTEGER,
    TOKEN_POSSIBLE_ADDRESS,
    TOKEN_SEPARATOR,
    TOKEN_TEXT,
    MAX_TOKEN_TEXT,
    MAX_TOKENS,
    OperandSite,
    Token,
    integer_operands,
    render as render_tokens,
    scan,
    split_il_line,
)
from .core.state import Equate, OperandKey, RecordConflict, Site, SiteKey, State, operand_of
from .core.values import VALID_WIDTHS, matches, to_unsigned
from .core.values import member_value as stored_member_value

__all__ = [
    "ABSENT", "ALREADY", "CHANGE", "FOUND", "KEPT", "KEPT_UNREADABLE", "KEPT_UNRECORDABLE", "LOGGER_NAME", "PENDING",
    "STATE_BACKUP_KEY", "STATE_KEY", "TYPELIB_CACHE_KEY", "TYPELIB_NOTES_KEY", "UNREADABLE", "CommandRefused",
    "DefinedEnum", "EnumChanged", "ExprFacts", "FailureLog", "FuncSite", "FunctionFacts", "Guard", "LooseConstants",
    "Probe", "Record", "Removal", "ScanGaps", "Sources", "TypeNames", "TypeRead", "ViewInfo", "all_functions",
    "apply_equate", "bundled_corpus", "call_hints", "cap_note", "collecting", "current_names", "define_enums",
    "discard_unreadable_state", "function_facts", "functions_containing", "functions_in_range", "guard",
    "image_base", "live_status", "load_record", "load_state", "log", "log_safely", "lookup_type", "name_sources",
    "read_display", "read_header", "read_options", "read_record", "remove_equate_sites", "resolve_type_ids",
    "save_state", "scan_functions", "show_message", "show_report", "sites_at", "type_lookup", "typelib_source",
    "ui_enabled", "undo_group", "view_enum_source", "view_info",
]

LOGGER_NAME = "Symbolic Constants"
STATE_KEY = "symbolic_constants.state"
STATE_BACKUP_KEY = STATE_KEY + ".corrupt"
TYPELIB_CACHE_KEY = "symbolic_constants.typelib_index"
#: ``(library names, notes)`` of the cached index: what it could not search (see :func:`typelib_source`).
TYPELIB_NOTES_KEY = TYPELIB_CACHE_KEY + ".notes"
DATA_FILE = Path(__file__).resolve().parent / "data" / "constants.json.gz"
#: The bundled file is about 60 KiB; anything much larger is not ours.
MAX_DATA_FILE = 1024 * 1024
MAX_HLILS = 16
MAX_LLILS = 16
MAX_LINES_PER_HLIL = 64
MAX_CALL_NODES = 256
#: Parents of an HLIL expression that are read (to find one that another expression read covers, and calls).
MAX_PARENT_DEPTH = 64
#: Parents of an expression that are searched for a call (call hints).
CALL_PARENTS = 4
_POLL_EVERY = 256
#: Enumerations :func:`define_enums` builds between two cancellation checks.
_POLL_PLANS = 64
#: Most addresses whose functions one command keeps (one more address is read again when it is needed again).
MAX_COMMAND_ADDRESSES = 4096

_CALLS = (bn.HighLevelILOperation.HLIL_CALL, bn.HighLevelILOperation.HLIL_TAILCALL)  # bn: hlil-calls
_CALLEE_OPS = (bn.HighLevelILOperation.HLIL_CONST_PTR, bn.HighLevelILOperation.HLIL_IMPORT)  # bn: hlil-callees
_CONSTANTS = (bn.HighLevelILOperation.HLIL_CONST, bn.HighLevelILOperation.HLIL_CONST_PTR)  # bn: hlil-constants
_ENUM_DISPLAY = bn.IntegerDisplayType.EnumerationDisplayType  # bn: display-enum
_DEFAULT_DISPLAY = bn.IntegerDisplayType.DefaultIntegerDisplayType  # bn: display-default
_ENUM = int(_ENUM_DISPLAY)
_TT = bn.InstructionTextTokenType  # bn: token-types
_TOKEN_KINDS = {
    int(_TT.IntegerToken): TOKEN_INTEGER,
    int(_TT.PossibleAddressToken): TOKEN_POSSIBLE_ADDRESS,
    int(_TT.CodeRelativeAddressToken): TOKEN_CODE_RELATIVE,
    int(_TT.OperandSeparatorToken): TOKEN_SEPARATOR,
    int(_TT.BeginMemoryOperandToken): TOKEN_BEGIN_MEMORY,
    int(_TT.EndMemoryOperandToken): TOKEN_END_MEMORY,
}

_BUNDLED: Dict[str, Any] = {"corpus": None}
_BUNDLED_LOCK = threading.Lock()
_WARNED: Set[str] = set()
_WARNED_LOCK = threading.Lock()
_COLLECTING = threading.local()
_UNSET = object()
_END = object()


class _Nothing:
    """What ``get_metadata`` gives back when nothing is stored (its default): absence as an answer."""

    def __repr__(self) -> str:
        return "<nothing stored>"


_NOTHING = _Nothing()

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]

#: How :func:`apply_equate` counts one target operand (decided by :func:`.core.policy.operand_verdict`).
_OperandRead = OperandRead
_operand_verdict = functools.partial(operand_verdict, enumeration=_ENUM, default=int(_DEFAULT_DISPLAY))


# --------------------------------------------------------------------------- logging and failed reads


#: The writer of each level the plugin writes, looked up only when a line of that level is written.
# bn: log-writers
_LOG_WRITERS: Dict[str, Callable[[], Any]] = {
    "info": lambda: bn.log_info, "warn": lambda: bn.log_warn, "error": lambda: bn.log_error,
}


def log(level: str, message: str) -> None:
    """Write ``message`` to Binary Ninja's log (only the writer of ``level`` is looked up).  It never raises: every
    failure handler reports through it, and when even the log fails there is nowhere left to say it."""
    try:
        writer = _LOG_WRITERS.get(level, _LOG_WRITERS["info"])()
        writer(message, LOGGER_NAME)
    except Exception:  # the log itself is broken: no other channel could carry the line
        pass


#: The former name of :func:`log` (which never raises).
log_safely = log


def _log_once(tag: str, level: str, message: str) -> None:
    with _WARNED_LOCK:
        if tag in _WARNED:
            return
        if len(_WARNED) < 256:
            _WARNED.add(tag)
    log(level, message)


class FailureLog:
    """What could not be read or done while one command ran, grouped by what it was, with how often in the command.

    The log is flushed by the command before it shows its report or a
    message (``final`` False: each kind not logged yet, or that happened
    again since, is logged with how many times it happened so far, and says
    "so far") and when it ends (each kind with its count in the command:
    one never logged before says how many times when more than once, one
    logged before is logged again only when it happened again since, with
    the command's count).  So every count the log prints is the command's,
    or says that it is a count so far.  At most :attr:`MAX_SOURCES` kinds
    are kept apart; the others are counted together.
    """

    MAX_SOURCES = 64

    def __init__(self) -> None:
        #: line -> [times in the command, error, level, the times it was logged with (0: never)]
        self._failures: Dict[str, List[Any]] = {}
        self._more = [0, 0]  # failures of other kinds in the command, and how many of them were logged

    def add(self, line: str, error: str, level: str = "warn") -> None:
        entry = self._failures.get(line)
        if entry is not None:
            entry[0] += 1
        elif len(self._failures) < self.MAX_SOURCES:
            self._failures[line] = [1, error, level, 0]
        else:
            self._more[0] += 1

    def __len__(self) -> int:
        return len(self._failures) + self._more[0]

    @staticmethod
    def _times(times: int, logged: int, final: bool) -> str:
        """How often a kind failed, as a log line says it (see the class documentation)."""
        if not final:
            return f" ({render(exactly(times), 'time')} so far)"
        if not logged:
            return "" if times == 1 else f" ({render(exactly(times), 'time')})"
        return f" ({render(exactly(times), 'time')} in this command)"

    def flush(self, final: bool = True) -> None:
        """Log every kind of failure that was not logged yet, or happened again since it was (see the class
        documentation): ``final`` at the end of the command, with the command's counts."""
        for line, entry in self._failures.items():
            times, error, level, logged = entry
            if times != logged:
                log(level, f"{line}{self._times(times, logged, final)}: {error}")
                entry[3] = times
        more, logged_more = self._more
        if more != logged_more:
            so_far = "" if final else " so far"
            log("warn", f"{render(exactly(more), 'more read or change', 'more reads or changes')} of other kinds "
                        f"could not be made{so_far}")
            self._more[1] = more


def _failure_logs() -> List[FailureLog]:
    stack = getattr(_COLLECTING, "stack", None)
    if stack is None:
        stack = []
        _COLLECTING.stack = stack
    return stack


class _Command:
    """What one running command read of its functions, each once: the facts of every function (by Binary Ninja's
    own hash and equality of a function, which tell two objects it handed out for one function apart from two
    functions), the functions containing an address (at most :data:`MAX_COMMAND_ADDRESSES` addresses) and the
    identities (start and architecture) that two functions of the command share, which tell neither apart."""

    __slots__ = ("functions", "containing", "identities", "shared")

    def __init__(self) -> None:
        self.functions: Dict[Any, "FunctionFacts"] = {}
        self.containing: Dict[int, Read] = {}
        #: identity -> the first facts read with it
        self.identities: Dict[Tuple[int, str], "FunctionFacts"] = {}
        #: identities two functions of the command share (Binary Ninja keeps one function per platform at a start)
        self.shared: Set[Tuple[int, str]] = set()


def _commands() -> List[_Command]:
    stack = getattr(_COLLECTING, "commands", None)
    if stack is None:
        stack = []
        _COLLECTING.commands = stack
    return stack


def _command() -> Optional[_Command]:
    """What the running command of this thread read so far (None outside a command)."""
    stack = _commands()
    return stack[-1] if stack else None


@contextmanager
def collecting() -> Iterator[FailureLog]:
    """One command: collect the reads that fail in this thread while the block runs (whatever is left is logged at
    its end) and keep what it read of its functions, so each function is read once (see :func:`function_facts`)."""
    failures = FailureLog()
    stack = _failure_logs()
    stack.append(failures)
    commands = _commands()
    command = _Command()
    commands.append(command)
    try:
        yield failures
    finally:
        if failures in stack:
            stack.remove(failures)
        if command in commands:
            commands.remove(command)
        failures.flush()


def _note_failure(line: str, error: str, level: str = "warn") -> None:
    """Note a failed read (or side change) for the running command; outside one it is logged at once."""
    stack = _failure_logs()
    if stack:
        stack[-1].add(line, error, level)
    else:
        log(level, f"{line}: {error}")


class Probe:
    """One read of Binary Ninja's data: ``with Probe(what) as probe: probe.value = <the read>``.

    An exception inside the block, other than a cancellation, ends the block
    and makes :meth:`read` answer :data:`UNREADABLE` (whatever its type: an
    exception is never taken for an answer), and the failure is noted as
    ``"<what> <verb>"`` for the command's log.  :meth:`read` also turns an
    answer that ``check`` refuses (one the API never gives) into
    :data:`UNREADABLE`.  This is the one place of the module that catches
    what a read raises.
    """

    __slots__ = ("what", "verb", "value", "_error")

    def __init__(self, what: str, verb: str = "could not be read") -> None:
        self.what = what
        self.verb = verb
        self.value: Any = _UNSET
        self._error: Optional[str] = None

    def __enter__(self) -> "Probe":
        return self

    def __exit__(self, kind: Any, error: Any, _trace: Any) -> bool:
        if error is None or isinstance(error, AnalysisCancelled) or not isinstance(error, Exception):
            return False
        self._error = describe_error(error)
        _note_failure(f"{self.what} {self.verb}", self._error)
        return True

    def read(self, check: Optional[Callable[[Any], bool]] = None, why: str = "is no answer Binary Ninja gives"
             ) -> Read:
        if self._error is not None:
            return unreadable(self.what, self._error)
        if self.value is _UNSET:
            raise RuntimeError(f"the read of {self.what} gave no value")  # a mistake of this module, not a read
        if check is not None:
            with Probe(f"{self.what} (its check)") as judged:
                judged.value = bool(check(self.value))
            verdict = judged.read()
            if not (verdict.is_found and verdict.value):
                reason = f"{describe_value(self.value)} {why}"
                _note_failure(f"{self.what} {self.verb}", reason)
                return unreadable(self.what, reason)
        return found(self.value, self.what)


def _shown_value(value: Any) -> str:
    return describe_value(value)


class Guard:
    """A change that is no part of the view's data: ``with guard(message):`` around it.

    A failure is noted as ``"<message>: <error>"`` for the command's log (at
    ``level``) and the command goes on; ``failed`` tells whether it happened.
    """

    __slots__ = ("message", "level", "failed")

    def __init__(self, message: str, level: str = "warn") -> None:
        self.message = message
        self.level = level
        self.failed = False

    def __enter__(self) -> "Guard":
        return self

    def __exit__(self, kind: Any, error: Any, _trace: Any) -> bool:
        if error is None or isinstance(error, AnalysisCancelled) or not isinstance(error, Exception):
            return False
        self.failed = True
        _note_failure(self.message, describe_error(error), self.level)
        return True


def guard(message: str, level: str = "warn") -> Guard:
    """A guard for a change that is no part of the view's data (see :class:`Guard`)."""
    return Guard(message, level)


class CommandRefused(Exception):
    """A change that cannot be made safely; raised inside the command's undo group, so every change is reverted,
    and the message says why (it ends with "nothing was changed").

    ``why`` is what happened, without what it led to: when the stored equates written before the refusal cannot be
    put back as they were, :func:`undo_group` says so after it instead of "nothing was changed".
    """

    def __init__(self, message: str, why: str = "") -> None:
        super().__init__(message)
        self.why = why or message


class EnumChanged(CommandRefused):
    """The enumeration a plan extends (or the free name it defines) is not as it was when it was planned, so it is
    not changed: raised before anything of the plan is defined."""

    def __init__(self, type_name: str, why: str) -> None:
        super().__init__(f"the enumeration {type_name} changed while the command ran ({why}), so it was not "
                         "changed; nothing was changed", f"the enumeration {type_name} changed while the command ran "
                                                         f"({why})")
        self.type_name = type_name
        self.reason = why


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_address(value: Any) -> bool:
    return _is_int(value) and 0 <= value < (1 << 64)


def _call_of(owner: Any, name: str) -> Any:
    """``owner.name`` when the API has that call, else None: a Binary Ninja without the call is an answer; the
    attribute is looked up without running anything, and only then read (a read that raises is unreadable)."""
    if inspect.getattr_static(owner, name, None) is None:
        return None
    return getattr(owner, name)  # bn: call-of


# --------------------------------------------------------------------------- user interface and settings


def ui_enabled() -> bool:
    """Whether the user interface runs; when that cannot be read, text goes to the log as when headless."""
    with Probe("whether the user interface runs") as probe:
        probe.value = bool(bn.core_ui_enabled())  # bn: ui-enabled
    answer = probe.read()
    return bool(answer.value) if answer.is_found else False


def show_message(text: str, level: str = "info") -> None:
    """Log ``text``; in the UI also show it in a message box.  It never raises (the reporter of every failure)."""
    log(level, text)
    if ui_enabled():
        icon_names = {"error": "ErrorIcon", "warn": "WarningIcon"}
        with guard("a message box could not be shown (its text is in the log)"):
            icon = getattr(bn.MessageBoxIcon, icon_names.get(level, "InformationIcon"))  # bn: message-icon
            bn.show_message_box(LOGGER_NAME, text, bn.MessageBoxButtonSet.OKButtonSet, icon)  # bn: message-box


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """The Markdown report in the UI; the plain text in the log when headless (or when the report cannot be shown).
    It never raises."""
    if ui_enabled() and bv is not None:
        with guard("the report could not be shown, so it follows in the log", "error") as showing:
            bv.show_markdown_report(title, markdown, plaintext)  # bn: report-show
        if not showing.failed:
            return
    log("info", f"{title}\n{plaintext}")


def read_options(bv: Any = None) -> Options:
    """The settings, validated.  It never raises.

    A setting that cannot be read takes its default (the read says so, as
    every failed read does); one that holds a value it may not hold takes its
    default too, is logged once, and is listed in
    :attr:`.core.config.Options.problems`, so each command says so again.
    """
    values: Dict[str, Any] = {}
    with Probe("the settings", "could not be read, so their defaults are used") as probe:
        probe.value = bn.Settings()  # bn: settings-open
    opened = probe.read()
    if not opened.is_found:
        return Options()
    settings = opened.value
    getters = {"string": "get_string", "boolean": "get_bool", "number": "get_integer"}
    for name, properties in SETTINGS:
        full = key(name)
        with Probe(f"the setting {full}", "could not be read, so its default is used") as probe:
            stored = settings.contains(full)  # bn: settings-contains
            # bn: settings-get
            probe.value = (getattr(settings, getters[properties["type"]])(full, bv),) if stored else ()
        read = probe.read()
        if read.is_found and read.value:
            values[name] = read.value[0]
    options, warnings = options_from_values(values)
    for warning in warnings:
        _log_once(f"setting:{warning}", "warn", warning)
    return replace(options, problems=tuple(f"a setting could not be used as stored: {warning}" for warning in warnings))


# --------------------------------------------------------------------------- view facts


def _arch_tags(name: Optional[str], os: str) -> Mapping[str, Optional[str]]:
    return MappingProxyType({family_os: arch_tag(name, family_os) for family_os in ("windows", "linux", "mac")} |
                            {"any": arch_tag(name, os)})


@dataclass(frozen=True)
class ViewInfo:
    """The view's platform name, architecture name and address size, as read once per command.

    ``platform`` and ``arch`` are :data:`ABSENT` for a view without a platform or an architecture (a raw view),
    :data:`UNREADABLE` when Binary Ninja could not give them (or gave a platform or architecture without a
    name).  The properties ``os``, ``arch_tag`` and ``arch_tags`` are the ranking context of the name sources:
    an unknown platform or architecture gives no operating system (``unknown``) and no architecture tags there,
    and the name sources say so in a note (see :func:`name_sources`).  What a header's values depend on is
    decided only from what was read: :meth:`data_models` and :meth:`char_signedness` give every possibility
    (one when it is decided), and :meth:`data_model` and :meth:`char_signed` are found only then.
    """

    platform: Read
    arch: Read
    address_size: Read

    @property
    def os(self) -> str:
        return platform_os(self.platform.value) if self.platform.is_found else "unknown"

    @property
    def known_os(self) -> Optional[str]:
        """The operating system when the platform was read; None when the view's platform is not known."""
        return platform_os(self.platform.value) if self.platform.is_found else None

    @property
    def arch_tag(self) -> Optional[str]:
        return arch_tag(self.arch.value, self.os) if self.arch.is_found else None

    @property
    def arch_tags(self) -> Mapping[str, Optional[str]]:
        """The tag every operating system of the bundled data uses for this architecture (Linux says ``x86_64``
        where Windows says ``x64``), so a search across sets keeps per-architecture values."""
        return _arch_tags(self.arch.value if self.arch.is_found else None, self.os)

    def data_models(self) -> Tuple[str, ...]:
        """Every data model the view may have (one when the address size, and for 64-bit code the platform, was
        read)."""
        return data_models(self.known_os, self.address_size.value if self.address_size.is_found else None)

    def char_signedness(self) -> Tuple[bool, ...]:
        """Every signedness plain ``char`` may have for the view (one when it is decided)."""
        return char_signedness(self.known_os, self.arch.value if self.arch.is_found else None)

    def _undecided(self) -> str:
        return "; ".join(self.undecided()) or "no reason given"

    def undecided(self) -> Tuple[str, ...]:
        """What of the view is not known, for a report: what it does not have (a raw view has no platform and no
        architecture, which is an answer) and what Binary Ninja could not give (a failed read), told apart."""
        parts = []
        for read, thing in ((self.platform, "platform"), (self.arch, "architecture"),
                            (self.address_size, "address size")):
            if read.is_absent:
                parts.append(f"the view has no {thing}")
            elif read.is_unreadable:
                parts.append(read.describe())
        return tuple(parts)

    def data_model(self) -> Read:
        """``ILP32``, ``LP64`` or ``LLP64`` when it is decided by what was read; unreadable otherwise."""
        models = self.data_models()
        if len(models) == 1:
            return found(models[0], "the data model of the view")
        return unreadable("the data model of the view", f"it cannot be decided: {self._undecided()}")

    def char_signed(self) -> Read:
        """Whether plain ``char`` is signed for the view (see :func:`.core.context.char_signed`), when decided."""
        signs = self.char_signedness()
        if len(signs) == 1:
            return found(signs[0], "the signedness of plain char")
        return unreadable("the signedness of plain char", f"it cannot be decided: {self._undecided()}")


def _named(held: Read, what: str) -> Read:
    """The name of an object the view may not have (a platform, an architecture), from the read of the object:
    :data:`ABSENT` when the view has none, unreadable when the object or its name cannot be read, or the name is
    no text (an object without a name is no answer Binary Ninja gives, never "none")."""
    if not held.is_found:
        return held
    if held.value is None:
        return absent(what)
    with Probe(f"the name of {what}") as probe:
        probe.value = held.value.name  # bn: named-name
    named = probe.read(_is_text, "is no name")
    return found(named.value, what) if named.is_found else unreadable(what, named.error)


def view_info(bv: Any) -> ViewInfo:
    """The view's platform, architecture and address size (read once per command; see :class:`ViewInfo`)."""
    with Probe("the platform of the view") as probe:
        probe.value = bv.platform  # bn: view-platform
    platform_read = _named(probe.read(), "the platform of the view")
    with Probe("the architecture of the view") as probe:
        probe.value = bv.arch  # bn: view-arch
    arch_read = _named(probe.read(), "the architecture of the view")
    with Probe("the address size of the view") as probe:
        probe.value = bv.address_size  # bn: view-address-size
    size_read = probe.read(lambda size: _is_int(size) and size in VALID_WIDTHS, "is no address size")
    return ViewInfo(platform_read, arch_read, size_read)


def image_base(bv: Any) -> Read:
    """The image base of the view (an int of 64 bits); unreadable, never None or a stand-in, when not given."""
    with Probe("the image base of the view") as probe:
        probe.value = bv.image_base  # bn: image-base
    return probe.read(_is_address, "is no address")


# --------------------------------------------------------------------------- functions, read once


@dataclass(frozen=True, eq=False)
class FunctionFacts:
    """One function as read once: the object Binary Ninja gave, its start, its Architecture and that
    architecture's name.

    Binary Ninja hands out a new object for a function whenever it lists functions, so a function is told apart
    by what was read of it (``identity``: its start and architecture name), never by the object; while either
    could not be read, its operands cannot be told apart from another function's, nor recorded.  Two functions of
    one command with the same start and architecture (Binary Ninja keeps one function per platform at a start,
    each with its own displays) cannot be told apart either: ``shared`` holds the identities the running command
    found shared, and ``identity`` is None for them from then on.  Every display of the function is read and set
    with the Architecture read here.  ``kept`` is True when the running command keeps these facts as the one read
    of the function (see :func:`function_facts`): no other facts of the command stand for the same function then,
    while facts that are not kept may stand for a function read again.
    """

    function: Any
    start: Read
    arch: Read
    arch_name: Read
    kept: bool = False
    shared: Optional[Set[Tuple[int, str]]] = None

    @property
    def read_identity(self) -> Optional[Tuple[int, str]]:
        """Its start and architecture name as read (None when either could not be), whether or not another function
        has them too."""
        if self.start.is_found and self.arch_name.is_found and self.arch.is_found:
            return self.start.value, self.arch_name.value
        return None

    @property
    def identity(self) -> Optional[Tuple[int, str]]:
        """Its start and architecture name, when they tell it apart: None when either could not be read, or another
        function of the command has them too."""
        identity = self.read_identity
        if identity is None or (self.shared is not None and identity in self.shared):
            return None
        return identity

    def where(self) -> str:
        """The start for a log line (``?`` when it could not be read)."""
        return f"{self.start.value:#x}" if self.start.is_found else "?"


def _read_function(function: Any) -> FunctionFacts:
    """Read ``function``'s start and architecture (the one place that reads them, see :func:`function_facts`)."""
    with Probe("the start of a function") as probe:
        probe.value = function.start  # bn: function-start
    start = probe.read(_is_address, "is no address")
    with Probe("the architecture of a function") as probe:
        probe.value = function.arch  # bn: function-arch
    architecture = probe.read(lambda value: value is not None, "is no architecture")
    if architecture.is_found:
        with Probe("the name of the architecture of a function") as probe:
            probe.value = architecture.value.name  # bn: function-arch-name
        arch_name = probe.read(lambda name: _is_text(name) and len(name) <= state_mod.MAX_TEXT,
                               "is no architecture name")
    else:
        arch_name = unreadable("the name of the architecture of a function", architecture.error)
    return FunctionFacts(function, start, architecture, arch_name)


def function_facts(function: Any) -> FunctionFacts:
    """``function``'s start and architecture, read once per command (see :class:`FunctionFacts`).

    Binary Ninja hands out a new object for a function whenever it lists functions, so the running command keeps the
    facts of every function it read under the object it first met (see :func:`collecting`) and finds them again for
    another object of the same function by Binary Ninja's own hash and equality of a function: the cursor's
    functions, a scan of the program and the functions of a recorded site share one read, so one command never
    decides on two reads of one function.  When that lookup fails (Binary Ninja's hash of a function reads its
    start, architecture and platform, so it fails with them), or outside a command, the function is read now and
    its facts are not kept (:attr:`FunctionFacts.kept` is False: another read may stand for the same function).
    """
    if isinstance(function, FunctionFacts):
        return function
    command = _command()
    if command is None:
        return _read_function(function)
    with Probe("whether the command read a function before") as probe:
        probe.value = command.functions.get(function)  # bn: function-known
    known = probe.read()
    if known.is_found and known.value is not None:
        return known.value
    facts = replace(_read_function(function), shared=command.shared)
    if known.is_found:  # the lookup works for this object: keep its facts, so the function is read once
        kept = replace(facts, kept=True)
        with guard("a function could not be kept for the command, so it may be read again"):
            command.functions[function] = kept  # bn: function-keep
            facts = kept
    _note_identity(command, facts)
    return facts


def _note_identity(command: _Command, facts: FunctionFacts) -> None:
    """Note the identity of a function the command read: when another function of the command has the same start and
    architecture, neither can be told apart from the other (see :attr:`FunctionFacts.identity`).  Two facts the
    command keeps are two functions (it keeps one per function); otherwise Binary Ninja's equality of a function
    tells (see :func:`_same_function`), and when it cannot, the identity is taken as shared."""
    identity = facts.read_identity
    if identity is None or identity in command.shared:
        return
    first = command.identities.setdefault(identity, facts)
    if first is not facts and _same_function(first, facts) is not True:
        command.shared.add(identity)
        _note_failure("two functions of the view could not be told apart",
                      f"both start at {identity[0]:#x} with the architecture {identity[1]}, so their operands are "
                      "left unchanged and not recorded")


# --------------------------------------------------------------------------- name sources


def bundled_corpus(path: Optional[Path] = None) -> Read:
    """The bundled corpus (read once and kept; a failed read is not kept, so the next command reads again)."""
    with _BUNDLED_LOCK:
        if path is None and _BUNDLED["corpus"] is not None:
            return found(_BUNDLED["corpus"], "the bundled constants")
        target = path or DATA_FILE
        with Probe("the bundled constants", "could not be loaded") as probe:
            with open(target, "rb") as handle:  # bn: bundled-open
                raw = handle.read(MAX_DATA_FILE + 1)
            if len(raw) > MAX_DATA_FILE:
                raise ParseError(f"{target.name} is larger than {MAX_DATA_FILE} bytes")
            probe.value = corpus_mod.load_bundled(raw)
        read = probe.read()
        if path is None and read.is_found:
            _BUNDLED["corpus"] = read.value
        return read


def reset_bundled_cache() -> None:
    with _BUNDLED_LOCK:
        _BUNDLED["corpus"] = None


@dataclass(frozen=True)
class EnumRef:
    """Where a view or type-library family comes from: its type name, width, library and name components.

    ``path`` holds the components of the type's qualified name (``("ns",
    "Mode")`` for ``ns::Mode``): Binary Ninja does not split a string on
    ``::``, so a namespaced type is only found through its components.
    ``aliased`` holds the values (unsigned at ``width`` bytes) that members
    of two or more different names hold, taken from the enumeration's whole
    member list (see :func:`.core.enumplan.aliased_values`), so also from
    members whose names the corpus leaves out; the enumeration is never used
    to show a name of one of these values (see :func:`_enum_for`).
    """

    type_name: str
    width: int
    library: str = ""
    path: Tuple[str, ...] = ()
    aliased: FrozenSet[int] = frozenset()

    def __post_init__(self) -> None:
        if not self.path:
            object.__setattr__(self, "path", (self.type_name,))
        object.__setattr__(self, "aliased", frozenset(self.aliased))


@dataclass
class TypeNames:
    """The name of every type of the view as one listing gave them, read once per command.

    ``complete`` is True only when the listing was read in full: no name is confirmed free from a listing that
    could not be.  ``read`` tells whether the listing was read at all yet.
    """

    names: Set[str] = field(default_factory=set)
    complete: bool = False
    read: bool = False


@dataclass
class Sources:
    """The merged corpus of one command, the origin of its view and library families, and how to rank.

    ``notes`` say what could not be searched (a source that could not be
    read, a family left out, or a limit): with any of them, a list of names
    is not all there are.  ``type_names`` is the listing of the view's types
    that the view's enumerations were read from (a new type name is confirmed
    free against it).
    """

    corpus: Corpus
    refs: Dict[str, EnumRef] = field(default_factory=dict)
    os: Optional[str] = None
    include_other_os: bool = False
    notes: List[str] = field(default_factory=list)
    type_names: TypeNames = field(default_factory=TypeNames)


def cap_note(subject: str) -> str:
    """The note for a report when ``subject`` (``The view holds``, ``The type libraries hold``) passes the caps."""
    return (f"{subject} more enumerations than are searched (at most {corpus_mod.MAX_SOURCE_FAMILIES:,} enumerations "
            f"and {corpus_mod.MAX_SOURCE_CONSTANTS:,} members), so names of the rest are not listed.")


def _unread_note(count: Count, where: str) -> str:
    """The note for ``count`` enumerations of ``where`` that could not be read (a lower bound when the listing that
    was walked broke off)."""
    return (f"{render(count, 'enumeration')} of {where} could not be read, so "
            f"{'its' if count.value == 1 else 'their'} names are not listed.")


def _dropped_note(count: Count, where: str) -> str:
    """The note for ``count`` enumerations of ``where`` that were left out of the index (another one has its id)."""
    return (f"{render(count, 'enumeration')} of {where} could not be indexed (another one has the same name "
            f"there), so {'its' if count.value == 1 else 'their'} names are not listed.")


def _long_names_note(count: Count, where: str) -> str:
    """The note for ``count`` members of the enumerations of ``where`` whose names pass the length limit of a name."""
    one = count.value == 1
    return (f"{render(count, 'member')} of the enumerations of {where} {'has' if one else 'have'} a name longer than "
            f"{corpus_mod.MAX_NAME} characters, which this plugin does not offer, so {'it is' if one else 'they are'} "
            "not listed.")


#: The kinds of counted note, each with the function that writes it from its count and its subject.
_UNREAD, _DROPPED, _LONG_NAMES = "unread", "dropped", "long names"
_COUNTED_NOTES: Mapping[str, Callable[[Count, str], str]] = MappingProxyType({
    _UNREAD: _unread_note, _DROPPED: _dropped_note, _LONG_NAMES: _long_names_note})


class _Notes:
    """The notes one read of a name source makes, each said once.

    A counted note (how many enumerations or members of a source could not
    be read, indexed or listed) is kept by its kind and subject and summed
    over every part of the source that counted it (:meth:`count`), so it is
    written once, with the count of the whole source, when the notes are
    written (:meth:`render`); a note of the names a limit of this plugin left
    out is then logged as a warning, once.  Other notes are said as they are,
    each once.
    """

    def __init__(self) -> None:
        self._entries: List[Union[str, Tuple[str, str]]] = []
        self._counts: Dict[Tuple[str, str], Count] = {}

    def add(self, text: str) -> None:
        if text not in self._entries:
            self._entries.append(text)

    def count(self, kind: str, where: str, count: Count) -> None:
        """``count`` more of ``kind`` of ``where`` (added to what was counted of it before)."""
        key = (kind, where)
        if key in self._counts:
            self._counts[key] = self._counts[key] + count
        else:
            self._counts[key] = count
            self._entries.append(key)

    def render(self) -> List[str]:
        """Every note, in the order they were first given; each counted one with its whole count."""
        out: List[str] = []
        for entry in self._entries:
            if isinstance(entry, str):
                out.append(entry)
                continue
            kind, where = entry
            text = _COUNTED_NOTES[kind](self._counts[entry], where)
            if kind == _LONG_NAMES:  # a limit of this plugin: the log warns too, once
                log("warn", text)
            out.append(text)
        return out


class _Unread:
    """The enumerations of one source of names whose member lists one walk over it did not read, recorded once, by
    why (an enumeration passed over because another one has its name there, one whose name or record could not be
    read, the rest past a cap, the rest of a listing that broke off, a part the index refused): the one source of the
    lower-bound reasons of every count over the members of the source (see :func:`_say_dropped`), so no such count
    reads as exact while a member list of the source was not read."""

    __slots__ = ("_reasons",)

    def __init__(self) -> None:
        self._reasons: List[str] = []

    def add(self, why: str) -> None:
        """A member list of the source (or the rest of them) was not read, for ``why``."""
        if why not in self._reasons:
            self._reasons.append(why)

    @property
    def reasons(self) -> Tuple[str, ...]:
        return tuple(self._reasons)


def _say_dropped(dropped: corpus_mod.Dropped, where: str, notes: _Notes, unread: _Unread) -> None:
    """Count what :func:`.core.corpus.from_records` left out of the names of ``where`` in ``notes``: each count a lower
    bound for the reasons ``unread`` records (a member list of the source that was not read may hold more); the names
    a limit of this plugin left out are warned about in the log when the notes are written."""
    if dropped.families:
        notes.count(_DROPPED, where, count_of(len(dropped.families), unread.reasons))
    if dropped.long_names:
        notes.count(_LONG_NAMES, where, count_of(dropped.long_names, unread.reasons))


def _poll(cancelled: Cancelled, count: int, what: str) -> None:
    if cancelled is not None and count % _POLL_EVERY == 0 and cancelled():
        raise AnalysisCancelled(f"cancelled while {what}")


def _is_enum(type_obj: Any) -> bool:
    return isinstance(type_obj, bn.EnumerationType)  # bn: is-enum


def _components(name: Any) -> Tuple[str, ...]:
    """The components of a type name: a ``QualifiedName``, a sequence of parts, or one string (one component).

    Called inside the caller's probe: a name whose components cannot be read raises there (it is never taken for
    its text), and so does a name without components or with an empty one (every type name Binary Ninja gives
    has them).
    """
    if isinstance(name, bn.QualifiedName):  # bn: qualified-check
        parts = name.name  # bn: qualified-parts
        if not isinstance(parts, (list, tuple)) or not all(isinstance(part, str) for part in parts):
            raise ParseError("the components of a type name are no texts")
    elif isinstance(name, (list, tuple)) and all(isinstance(part, str) for part in name):
        parts = name
    elif isinstance(name, str):
        parts = (name,)
    else:
        raise ParseError(f"{describe_value(name)} is no type name")
    if not parts or not all(parts):
        raise ParseError("a type name without its components is no name Binary Ninja gives")
    return tuple(parts)


def _qualified(path: Sequence[str]) -> Any:
    """A ``QualifiedName`` with exactly the components ``path`` (a string is never split on ``::``)."""
    return bn.QualifiedName(list(path))  # bn: qualified-make


def _type_paths(name: Any) -> List[Tuple[str, ...]]:
    """Name components to try for a type name.

    A stored name (a ``str``) is tried as one component, then split on
    ``::`` (a namespaced type); name components the caller already has (a
    tuple or a list) are tried exactly as they are.
    """
    if isinstance(name, str):
        paths = [(name,)]
        if "::" in name:
            split = tuple(name.split("::"))
            if all(split):
                paths.append(split)
        return paths
    return [tuple(name)]


def _name_of(name: Any, what: str) -> Read:
    """The name components of a type of ``what`` (unreadable when they cannot be read or are empty)."""
    with Probe(f"the name of a type of {what}") as probe:
        probe.value = _components(name)
    return probe.read(lambda path: bool(path) and all(path), "is no type name")


def _family_id(prefix: str, type_name: str) -> str:
    """The family id of an enumeration: ``<prefix>:<type name>``, and when that is longer than a family id may be,
    its start and a digest of the whole, so two names that only differ past the cut never share an id."""
    text = f"{prefix}:{type_name}"
    if len(text) <= corpus_mod.MAX_FAMILY_ID:
        return text
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return text[:corpus_mod.MAX_FAMILY_ID - len(digest) - 1] + "#" + digest


# --------------------------------------------------------------------------- type lookups


@dataclass(frozen=True)
class TypeRead:
    """The answer of one type lookup (see :func:`lookup_type`).

    ``status`` is :data:`FOUND` (``path`` holds the name components, and
    ``type_obj`` the type or ``type_id`` its type id), :data:`ABSENT`
    (Binary Ninja answered, two ways, that there is no such type: the name is
    free, and an equate of it shows nowhere) or :data:`UNREADABLE` (Binary
    Ninja raised, or its two ways of asking disagree, so whether the type is
    there is unknown; ``error`` says why).  An unreadable answer is never
    taken for an absent one: no caller takes the name for a free one, drops a
    record or counts exactly because of it.
    """

    status: str
    path: Tuple[str, ...] = ()
    type_obj: Any = None
    type_id: str = ""
    error: str = ""


def _ask_by_name(bv: Any, path: Tuple[str, ...], want: str) -> Read:
    """One question about the type named ``path``: its type (``"type"``) or its type id (``"id"``)."""
    with Probe(f"the type {'::'.join(path)}", "could not be looked up") as probe:
        qualified = _qualified(path)
        probe.value = bv.get_type_id(qualified) if want == "id" else bv.get_type_by_name(qualified)  # bn: type-by-name
    if want == "id":
        return probe.read(lambda answer: isinstance(answer, str), "is no type id")
    return probe.read()


def _ask_by_id(bv: Any, type_id: str, want: str) -> Read:
    """One question about the type with the id ``type_id``: its name components (``"name"``, ``()`` for none) or
    the type (``"type_by_id"``, None for none)."""
    if want == "name":
        with Probe(f"the name of the type with the id {type_id}") as probe:
            named = bv.get_type_name_by_id(type_id)  # bn: type-name-by-id
            probe.value = () if named is None else _components(named)
        return probe.read()
    with Probe(f"the type with the id {type_id}") as probe:
        probe.value = bv.get_type_by_id(type_id)  # bn: type-by-id
    return probe.read()


def lookup_type(bv: Any, key: Any, want: str = "type") -> TypeRead:
    """What the view holds under a type name, or under a type id: found, absent or unreadable.

    This is the one place where a type lookup is told apart: every caller reads types, type ids and type names
    through it.  ``want`` is ``"type"`` (``bv.get_type_by_name``, ``type_obj`` is set) or ``"id"``
    (``bv.get_type_id``, ``type_id`` is set) for a type name ``key``, and ``"name"``
    (``bv.get_type_name_by_id``, ``path`` is set) or ``"type_by_id"`` (``bv.get_type_by_id``, ``type_obj`` is
    set) for a type id ``key``.  For a type name the paths of :func:`_type_paths` are tried in order and the
    first one found answers; a lookup that raises before one is found makes the answer :data:`UNREADABLE` (a
    later path could be another type).  An empty answer (None, an empty type id or name) is :data:`ABSENT` only
    when the other question agrees (the type id of a name, or the name of a type id, is empty too); when they
    disagree the answer is :data:`UNREADABLE`.
    """
    if want in ("name", "type_by_id"):
        type_id = key if isinstance(key, str) else ""
        if not type_id:
            return TypeRead(ABSENT)
        other = "type_by_id" if want == "name" else "name"
        first = _ask_by_id(bv, type_id, want)
        if not first.is_found:
            return TypeRead(UNREADABLE, type_id=type_id, error=first.error)
        if want == "name" and first.value and "".join(first.value):
            return TypeRead(FOUND, tuple(first.value), type_id=type_id)
        if want == "type_by_id" and first.value is not None:
            return TypeRead(FOUND, type_obj=first.value, type_id=type_id)
        second = _ask_by_id(bv, type_id, other)
        if not second.is_found:
            return TypeRead(UNREADABLE, type_id=type_id, error=f"whether it is there could not be confirmed: "
                                                                f"{second.error}")
        there = bool(second.value and "".join(second.value)) if other == "name" else second.value is not None
        if there:
            return _disagreement(f"the type with the id {type_id}", TypeRead(UNREADABLE, type_id=type_id, error=(
                "Binary Ninja gives a type for the id but no name for it" if want == "name" else
                "Binary Ninja gives a name for the id but no type for it")))
        return TypeRead(ABSENT, type_id=type_id)
    paths = _type_paths(key)
    for path in paths:
        read = _ask_by_name(bv, path, want)
        if not read.is_found:
            return TypeRead(UNREADABLE, path, error=read.error)
        if want == "id" and read.value:
            return TypeRead(FOUND, path, type_id=read.value)
        if want != "id" and read.value is not None:
            return TypeRead(FOUND, path, type_obj=read.value)
    other = "type" if want == "id" else "id"
    for path in paths:
        read = _ask_by_name(bv, path, other)
        if not read.is_found:
            return TypeRead(UNREADABLE, path, error=f"whether it is there could not be confirmed: {read.error}")
        if (other == "id" and read.value) or (other == "type" and read.value is not None):
            return _disagreement(f"the type {'::'.join(path)}", TypeRead(UNREADABLE, path, error=(
                "Binary Ninja gives a type id but no type for it" if want == "type" else
                "Binary Ninja gives a type but no type id for it")))
    return TypeRead(ABSENT)


def _disagreement(what: str, answer: TypeRead) -> TypeRead:
    """``answer`` (unreadable: Binary Ninja's two ways of asking disagree), noted for the command's log as every
    failed read is."""
    _note_failure(f"{what} could not be looked up", answer.error)
    return answer


def _member_pairs(listed: Any) -> List[Tuple[str, Optional[int]]]:
    """``(name, value)`` of the members Binary Ninja listed for an enumeration or a copy of one (read on behalf of the
    caller's probe): a member without a name, or a value that is no int, is no answer Binary Ninja gives
    (:class:`ParseError`).  An empty list is an enumeration without members (C++ debug information holds them, such
    as ``std::byte``): a found answer, never a failure."""
    members: List[Tuple[str, Optional[int]]] = []
    for member in listed:
        value = member.value  # bn: member-value
        name = member.name  # bn: member-name
        if not _is_text(name):
            raise ParseError("an enumeration member has no name")
        if value is not None and not _is_int(value):
            raise ParseError(f"the member {name[:64]} has no integer value")
        members.append((name, value))
    return members


def _raw_members(type_obj: Any) -> List[Tuple[str, Optional[int]]]:
    """``(name, value)`` of an enumeration's members (value None for an auto-numbered member), as Binary Ninja gives
    them: the one reader of a type's members, for the search index and for the rules of a change alike (see
    :func:`_member_pairs`; an enumeration without members gives an empty list)."""
    return _member_pairs(type_obj.members)  # bn: enum-members


def _enum_members(type_obj: Any, width: int) -> List[Tuple[str, int]]:
    """The members of a ``width``-byte enumeration with the values the corpus keeps (for searching only).

    An auto-numbered member (Binary Ninja reports its value as None) gets
    the value C gives it: one more than the member before, 0 for the first.
    Every value is reduced to ``width`` bytes with :func:`.core.values.member_value`.
    These values are for matching names to operands; an enumeration is never
    defined again from them (see :func:`define_enums`).
    """
    members: List[Tuple[str, int]] = []
    previous = -1
    for name, value in _raw_members(type_obj):
        if value is None:
            value = previous + 1
        previous = value
        members.append((name, stored_member_value(value, width) if width in VALID_WIDTHS else value))
    return members


def _family_name(type_name: str) -> str:
    """The family a view or library enumeration ranks as.

    It is the stem of a ``<FAMILY>_DEFINES_<bits>`` name, or the type name
    itself, always made a C identifier of at most 64 characters, so a hostile
    type name (``ns::FOO_DEFINES_32``, a very long one) cannot spoil the index.
    """
    stem = stem_of(type_name)
    return sanitize_family(stem if stem else type_name)


def _enum_record(type_obj: Any, what: str) -> Read:
    """``(width, members)`` of one enumeration (members with the values the corpus keeps).

    Binary Ninja raises for an enumeration of a width other than 1, 2, 4 or
    8 bytes; such a type is unreadable and skipped, never the whole source.
    An enumeration without members is read (it holds no name), not skipped.
    """
    with Probe(f"{what}: an enumeration that", "cannot be read is skipped") as probe:
        width = type_obj.width  # bn: enum-width
        if not _is_int(width):
            raise ParseError(f"its width is {describe_value(width)}")
        probe.value = (width, _enum_members(type_obj, width))
    return probe.read()


def _aliases(width: int, members: Sequence[Tuple[str, int]]) -> FrozenSet[int]:
    """The aliased values of an enumeration from its whole member list (see :attr:`EnumRef.aliased`).

    It is computed before :func:`.core.corpus.from_records` leaves out the
    members whose names are no C identifier of at most 128 characters, so
    such a member still makes its value an alias.  An enumeration of a width
    other than 1, 2, 4 or 8 bytes has none: no operand has that width, so it
    is never used for one.
    """
    return aliased_values(members, width) if width in VALID_WIDTHS else frozenset()


def _view_types(bv: Any) -> Iterator[Tuple[Any, Any]]:
    """``(name, type)`` of every type of the view, produced one at a time.

    Binary Ninja's ``bv.types`` yields ``(name, type)`` pairs lazily when
    iterated (``items()`` builds every type first).  Anything else, or a pair
    with an empty part, is no answer Binary Ninja gives (:class:`ParseError`,
    the caller's probe fails).
    """
    mapping = bv.types  # bn: view-types
    for entry in mapping:  # bn: view-types-iterate
        if not isinstance(entry, tuple) or len(entry) != 2 or entry[0] is None or entry[1] is None:
            raise ParseError("the view listed a type without its name or its type")
        yield entry[0], entry[1]


def view_enum_source(bv: Any, headers: Sequence[str] = (), cancelled: Cancelled = None,
                     notes: Optional[List[str]] = None, type_names: Optional[TypeNames] = None
                     ) -> Tuple[Corpus, Dict[str, EnumRef]]:
    """The enumerations already in the view (imported-header ones rank as header sources).

    The :class:`EnumRef` of each family carries the aliased values of the
    whole enumeration (:attr:`EnumRef.aliased`), also those of members that
    the corpus leaves out.  What could not be searched goes into ``notes``
    (when given): the view's types that could not be listed (those listed
    before are kept), enumerations that could not be read or indexed (each
    is skipped alone), and the rest past the caps of
    :func:`.core.corpus.from_records` (:func:`cap_note`); so a report does not
    take the names it lists for all of them.  Every enumeration whose member
    list the walk did not read is recorded once (:class:`_Unread`), and every
    count over the members of the source is a lower bound for those reasons.
    ``type_names`` (when given) receives the name of every type listed,
    whether or not it is indexed.
    """
    records = []
    refs: Dict[str, EnumRef] = {}
    members_seen = 0
    unread = Tally()  # enumerations Binary Ninja could not read
    dropped = Tally()  # enumerations that could not be indexed
    members_unread = _Unread()  # every member list of the view's enumerations this walk did not read, and why
    found_notes = _Notes()  # the view's and the imported headers' enumerations are one source: each note said once
    listed = 0
    complete = True
    broke_off = False
    full = False
    types = _view_types(bv)
    while True:
        _poll(cancelled, listed, "reading the view's types")
        with Probe("the view's types", "could not be read in full, so the rest is not searched") as probe:
            probe.value = next(types, _END)
        entry = probe.read()
        if not entry.is_found:
            complete = False
            broke_off = True
            members_unread.add("the listing of the view's types broke off, so the rest of them was not read")
            break
        if entry.value is _END:
            break
        listed += 1
        name, type_obj = entry.value
        path = _name_of(name, "the view")
        if path.is_found and type_names is not None:
            type_names.names.add("::".join(path.value))
        elif not path.is_found:
            if type_names is not None:
                complete = False  # a type whose name cannot be read: no name is confirmed free from this listing
            if _is_enum(type_obj):
                unread.add()
                members_unread.add("an enumeration of the view whose name could not be read was not read")
            continue
        if not _is_enum(type_obj) or full:
            continue
        type_name = "::".join(path.value)
        source = "header" if type_name in headers else "view"
        family = Family(_family_id(source, type_name), _family_name(type_name), f"enum {type_name}"[:256], "any",
                        False, source)
        if family.id in refs:  # another type whose name reads the same (one component holding "::"): said, not lost
            dropped.add()
            members_unread.add("an enumeration of the view that could not be indexed (another one has the same name "
                               "there) was not read")
            continue
        record = _enum_record(type_obj, "the view's enumerations")
        if not record.is_found:
            unread.add()
            members_unread.add("an enumeration of the view that could not be read was not counted")
            continue
        width, members = record.value
        if len(records) >= corpus_mod.MAX_SOURCE_FAMILIES or \
                members_seen + len(members) > corpus_mod.MAX_SOURCE_CONSTANTS:
            _log_once("view-cap", "warn", "the view has more enumerations than are searched")
            full = True  # the rest is listed (for the names of the view's types) but not indexed
            members_unread.add("the view holds more enumerations than are searched, so the rest of them was not read")
            continue
        members_seen += len(members)
        records.append((source, family, members))
        refs[family.id] = EnumRef(type_name, width, "", path.value, _aliases(width, members))
    if type_names is not None:
        type_names.read = True
        type_names.complete = complete
    # a listing that broke off, or a cap that stopped the reading, left enumerations unread and uncounted: every
    # count of enumerations over them is a lower bound
    rest = tuple(reason for reason, cut in (
        ("the listing of the view's types broke off, so the rest of them was not read", broke_off),
        ("the view holds more enumerations than are searched, so the rest of them was not read", full)) if cut)
    for reason in rest:
        unread.unknown(reason)
        dropped.unknown(reason)
    if full:
        found_notes.add(cap_note("The view holds"))
    if broke_off:
        found_notes.add("The view's enumerations could not be read, so their names are not listed." if not listed
                        else "The view's enumerations could not all be read, so some of their names are not listed.")
    if unread.value:
        found_notes.count(_UNREAD, "the view", unread.count)
    if dropped.value:
        found_notes.count(_DROPPED, "the view", dropped.count)
    parts = []
    left_outs = []
    for source in ("view", "header"):
        chosen = [(family, members) for src, family, members in records if src == source]
        if chosen:
            left_out = corpus_mod.Dropped()
            try:
                built, _skipped = corpus_mod.from_records(source, chosen, dropped=left_out)
            except ParseError as exc:  # a record the corpus refuses: these names are not searched, and said so
                log("warn", f"some enumerations of the view could not be indexed, so they are not searched: {exc}")
                found_notes.add("Some enumerations of the view could not be indexed, so their names are not listed.")
                members_unread.add("some enumerations of the view could not be indexed, so their members were not "
                                   "counted")
                continue
            left_outs.append(left_out)
            parts.append(built)
    for left_out in left_outs:  # every count over the members of the source, once every unread one is known
        _say_dropped(left_out, "the view", found_notes, members_unread)
    said = found_notes.render()
    if notes is not None:
        notes.extend(said)
    return (corpus_mod.merge(*parts) if parts else corpus_mod.empty()), refs


def list_type_names(bv: Any, names: TypeNames, cancelled: Cancelled = None) -> TypeNames:
    """``names`` filled with the name of every type of the view, once (it is kept for the rest of the command)."""
    if names.read:
        return names
    complete = True
    types = _view_types(bv)
    count = 0
    while True:
        _poll(cancelled, count, "listing the view's types")
        count += 1
        with Probe("the view's types", "could not be read in full") as probe:
            probe.value = next(types, _END)
        entry = probe.read()
        if not entry.is_found:
            complete = False
            break
        if entry.value is _END:
            break
        path = _name_of(entry.value[0], "the view")
        if not path.is_found:
            complete = False
            continue
        names.names.add("::".join(path.value))
    names.read = True
    names.complete = complete
    return names


def _usable_index(cached: Any, names: Tuple[str, ...]) -> bool:
    """Whether ``cached`` is a type-library index of this module for the libraries ``names``."""
    return (isinstance(cached, tuple) and len(cached) == 3 and cached[0] == names and
            isinstance(cached[1], Corpus) and isinstance(cached[2], dict) and
            all(isinstance(ref, EnumRef) for ref in cached[2].values()))


def typelib_source(bv: Any, cancelled: Cancelled = None, progress: Progress = None,
                   notes: Optional[List[str]] = None) -> Tuple[Corpus, Dict[str, EnumRef]]:
    """The enumerations of the view's type libraries, indexed once per session and set of libraries.

    The index stops (with one log line) before it would pass the family or
    member caps of :func:`.core.corpus.from_records`, so a view with many
    libraries is searched in part rather than not at all; then
    :func:`cap_note` goes into ``notes`` (when given), and so does a note
    when the libraries, or some of them, or some of their enumerations,
    cannot be read or indexed.  Only an index that read every library is kept
    for the session (with its notes, also when it stopped at a cap); one with
    a library or an enumeration that could not be read is not kept, so the
    next command reads them again.  The :class:`EnumRef` of each family
    carries the aliased values of the whole enumeration
    (:attr:`EnumRef.aliased`).  A cached index that is not of this shape (one
    an earlier load of the plugin left in the session, for example) is built
    again.
    """
    with Probe("the type libraries of the view", "could not be read, so they are not searched") as probe:
        listed_libraries = bv.type_libraries  # bn: type-libraries
        if listed_libraries is None:
            raise ParseError("None is no list of type libraries")
        probe.value = list(listed_libraries)
    listed = probe.read()
    if not listed.is_found:
        if notes is not None:
            notes.append("The type libraries could not be read, so their names are not listed.")
        return corpus_mod.empty(), {}
    libraries = listed.value
    library_names: List[Read] = []
    for library in libraries:
        with Probe("the name of a type library") as probe:
            probe.value = library.name  # bn: library-name
        library_names.append(probe.read(_is_text, "is no library name"))
    names = tuple(sorted(read.value for read in library_names)) if all(r.is_found for r in library_names) else None
    with Probe("the session data of the view") as probe:
        probe.value = bv.session_data  # bn: session-data
    session_read = probe.read()
    session = session_read.value if session_read.is_found and isinstance(session_read.value, dict) else None
    if session is not None and names is not None:
        with Probe("the type-library index kept for the session") as probe:
            probe.value = (session.get(TYPELIB_CACHE_KEY), session.get(TYPELIB_NOTES_KEY))  # bn: session-get
        cached = probe.read()
        if cached.is_found and _usable_index(cached.value[0], names):
            stored = cached.value[1]
            if notes is not None and isinstance(stored, tuple) and len(stored) == 2 and stored[0] == names:
                notes.extend(str(note) for note in stored[1])
            return cached.value[0][1], cached.value[0][2]
    records = []
    refs: Dict[str, EnumRef] = {}
    count = 0
    members_seen = 0
    full = False
    unread = 0  # libraries that could not be read (in whole or in part)
    unread_enums = Tally()  # enumerations of the libraries that could not be read
    dropped = Tally()  # enumerations that could not be indexed
    members_unread = _Unread()  # every member list of the libraries' enumerations this walk did not read, and why
    stopped = "the type libraries hold more enumerations than are searched, so the rest of them was not read"
    for position, (library, name_read) in enumerate(zip(libraries, library_names)):
        if full:
            break
        if progress is not None:
            progress(f"indexing type library {position + 1} of {len(libraries)}")
        if not name_read.is_found:
            unread += 1
            members_unread.add("a type library could not be read, so its enumerations were not counted")
            continue
        lib_name = name_read.value
        with Probe(f"the types of the type library {lib_name}", "could not be read, so it is not searched") as probe:
            named_types = library.named_types  # bn: library-types
            if named_types is None:
                raise ParseError("None is no mapping of types")
            probe.value = [(qualified, type_obj) for qualified, type_obj in named_types.items()]
        named = probe.read()
        if not named.is_found:
            unread += 1
            members_unread.add("a type library could not be read, so its enumerations were not counted")
            continue
        for qualified, type_obj in named.value:
            _poll(cancelled, count, "indexing type libraries")
            count += 1
            if not _is_enum(type_obj):
                continue
            path = _name_of(qualified, f"the type library {lib_name}")
            if not path.is_found:
                unread_enums.add()
                members_unread.add("an enumeration of the type libraries whose name could not be read was not read")
                continue
            type_name = "::".join(path.value)
            family = Family(_family_id(f"typelib:{lib_name}", type_name), _family_name(type_name),
                            f"enum {type_name} ({lib_name})"[:256], "any", False, "typelib")
            if family.id in refs:  # two libraries of one name, or two names that read the same: said, not lost
                dropped.add()
                members_unread.add("an enumeration of the type libraries that could not be indexed (another one has "
                                   "the same name there) was not read")
                continue
            record = _enum_record(type_obj, f"type library {lib_name}")
            if not record.is_found:
                unread_enums.add()
                members_unread.add("an enumeration of the type libraries that could not be read was not counted")
                continue
            width, members = record.value
            if len(records) >= corpus_mod.MAX_SOURCE_FAMILIES or \
                    members_seen + len(members) > corpus_mod.MAX_SOURCE_CONSTANTS:
                full = True
                members_unread.add(stopped)
                _log_once("typelib-cap", "warn", "the type libraries hold more enumerations than are searched; "
                                                 "the rest is not searched")
                break
            members_seen += len(members)
            records.append((family, members))
            refs[family.id] = EnumRef(type_name, width, lib_name, path.value, _aliases(width, members))
    # a library that could not be read holds enumerations that were not counted, and a cap that stopped the reading
    # left the rest of the libraries unread: the counts of enumerations over them are lower bounds then
    rest = tuple(reason for reason, cut in (
        ("a type library could not be read, so its enumerations were not counted", bool(unread)),
        (stopped, full)) if cut)
    for reason in rest:
        unread_enums.unknown(reason)
        dropped.unknown(reason)
    collected = _Notes()
    indexed = True
    left_out = corpus_mod.Dropped()
    try:
        built, _skipped = corpus_mod.from_records("typelib", records, dropped=left_out)
    except ParseError as exc:  # a record the corpus refuses: nothing of the libraries is searched, and said so
        log("warn", f"the type library enumerations could not be indexed, so they are not searched: {exc}")
        built, refs, indexed = corpus_mod.empty(), {}, False
        collected.add("The type libraries' enumerations could not be indexed, so their names are not listed.")
    if full:
        collected.add(cap_note("The type libraries hold"))
    if unread:  # the libraries a cap left unread were not tried: the count is a lower bound then
        collected.add(f"{render(count_of(unread, (stopped,) if full else ()), 'type library', 'type libraries')} "
                      "could not be read (in whole or in part), so names there may not be listed.")
    if unread_enums.value:
        collected.count(_UNREAD, "the type libraries", unread_enums.count)
    if dropped.value:
        collected.count(_DROPPED, "the type libraries", dropped.count)
    if indexed:
        _say_dropped(left_out, "the type libraries", collected, members_unread)
    found_notes = collected.render()
    if session is not None and names is not None and indexed and not unread and not unread_enums.value:
        with guard("the type-library index could not be kept for the session"):
            session[TYPELIB_NOTES_KEY] = (names, tuple(found_notes))  # bn: session-notes-keep
            # bn: session-index-keep
            session[TYPELIB_CACHE_KEY] = (names, built, refs)  # replaces the previous index
    if notes is not None:
        notes.extend(found_notes)
    return built, refs


def name_sources(bv: Any, options: Options, info: ViewInfo, state: State, cancelled: Cancelled = None,
                 progress: Progress = None) -> Sources:
    """Everything one command searches, merged, with the ranking context of the settings.

    ``notes`` say what could not be searched: bundled constants that could not
    be loaded, a platform or architecture of the view that could not be read
    (no bundled set, or no architecture-dependent values, are searched then),
    and what the view's and the type libraries' enumerations leave out.
    """
    parts = []
    notes: List[str] = []
    os = info.os if options.bundled_sets in ("auto", "all", "none") else options.bundled_sets
    if options.bundled_sets != "none":
        bundled = bundled_corpus()
        if bundled.is_found:
            parts.append(bundled.value)
        else:
            notes.append(f"The bundled constants could not be loaded ({bundled.error}), so their names are not "
                         "listed.")
        if options.bundled_sets == "auto" and info.platform.is_unreadable:
            notes.append("The platform of the view could not be read, so no bundled constants are searched; set "
                         "Bundled constant sets to all, windows or linux to search them.")
        elif options.bundled_sets == "auto" and info.os not in ("windows", "linux"):
            notes.append(f"No bundled constants are searched for the platform "
                         f"{info.platform.value if info.platform.is_found else 'unknown'}; set Bundled constant sets "
                         "to all, windows or linux to search them.")
        elif not info.arch.is_found:
            notes.append("The architecture of the view could not be read, so bundled names whose value depends on "
                         "the architecture are not listed.")
    if progress is not None:
        progress("reading the view's enumerations")
    type_names = TypeNames()
    view_corpus, refs = view_enum_source(bv, state.headers, cancelled, notes, type_names)
    parts.append(view_corpus)
    if options.type_libraries:
        lib_corpus, lib_refs = typelib_source(bv, cancelled, progress, notes)
        parts.append(lib_corpus)
        refs = dict(refs)
        refs.update(lib_refs)
    merged = corpus_mod.merge(*parts) if parts else corpus_mod.empty()
    return Sources(merged, refs, os, options.bundled_sets == "all", notes, type_names)


# --------------------------------------------------------------------------- operands


def _token(raw: Any) -> Read:
    """One instruction text token as a :class:`.core.sites.Token` (unreadable when a field is not what Binary
    Ninja gives: a kind number and text, an integer value of 64 bits, a size, operand index and address)."""
    with Probe("a token of a line of code") as probe:
        kind = _TOKEN_KINDS.get(int(raw.type), TOKEN_TEXT)  # bn: token-type
        # bn: token-fields
        text, value, size, operand, address = raw.text, raw.value, raw.size, raw.operand, raw.address
        if not isinstance(text, str):
            raise ParseError("the token has no text")
        if not all(_is_int(number) for number in (value, size, operand, address)):
            raise ParseError("a field of the token is no integer")
        if not 0 <= operand <= 0xFFFFFFFF:
            raise ParseError(f"the operand index {operand} is out of range")
        probe.value = Token(kind, text[:MAX_TOKEN_TEXT], value, size, operand, address)
    return probe.read()


def _tokens_and_cut(raw_tokens: Any) -> Tuple[List[Token], bool, bool]:
    """``(tokens, cut, unread)``: the tokens of a line up to the first one that cannot be read, and up to the first
    :data:`.core.sites.MAX_TOKENS`: the one reader of a line's tokens.

    A disassembly operand's index is the number of separator tokens before it, and whether it is a memory operand
    the brackets before it, so a token that cannot be read makes every later operand's identity unknown: the tokens
    from the first one that cannot be read on are left out (``unread`` is True; no operand at or after it is offered,
    changed or counted, and the line is a gap of the scan).  ``cut`` is True when the line has more tokens than are
    read (the operands of the tokens read keep their identity), ``unread`` also when the line gave no token at all
    (every line of code Binary Ninja renders has one).
    """
    if raw_tokens is None:
        return [], False, True
    raws = list(itertools.islice(iter(raw_tokens), MAX_TOKENS + 1))
    out = []
    for raw in raws[:MAX_TOKENS]:
        token = _token(raw)
        if not token.is_found:
            return out, False, True
        out.append(token.value)
    return out, len(raws) > MAX_TOKENS, not raws


@dataclass(frozen=True, eq=False)
class ExprFacts:
    """One HLIL expression at the cursor as read once: its index (it tells expressions apart), its address (for
    ordering only; one that cannot be read orders last) and the parents above it as far as they were read.

    ``parents`` holds ``(node, its index)`` from the expression's parent up; ``top`` is True when the walk reached
    the top of the function, None when it stopped (a parent or its index could not be read, or the limit
    :data:`MAX_PARENT_DEPTH`).
    """

    expr: Any
    index: Read
    place: int
    parents: Tuple[Tuple[Any, Read], ...] = ()
    top: Optional[bool] = None


@dataclass(frozen=True, eq=False)
class CursorCode:
    """What :func:`sites_at` read of one function at the cursor: the function and its HLIL expressions there."""

    facts: FunctionFacts
    expressions: Tuple[ExprFacts, ...] = ()


@dataclass(frozen=True, eq=False)
class FuncSite:
    """An operand site in one function, with the line it was found on.

    ``facts`` is the function as read once (:class:`FunctionFacts`); ``code`` what :func:`sites_at` read of it at
    the cursor (None for a site a scan found).  Two sites are the same operand when their ``key`` is the same;
    a site whose function could not be told apart has no key.
    """

    facts: FunctionFacts
    site: OperandSite
    line: str
    origin: str  # "disassembly" or "hlil"
    code: Optional[CursorCode] = None

    @property
    def function(self) -> Any:
        return self.facts.function

    @property
    def key(self) -> Optional[Tuple[int, str, int, int, int]]:
        """``(function start, architecture, address, operand, value)``; None when the function could not be told
        apart (its start or architecture could not be read)."""
        identity = self.facts.identity
        if identity is None:
            return None
        return identity + (self.site.address, self.site.operand, self.site.value)

    def __eq__(self, other: object) -> bool:
        """The same operand of the same function found on the same kind of line (by what was read of the function,
        never by the object Binary Ninja handed out); a site whose function could not be told apart equals only
        itself."""
        if not isinstance(other, FuncSite):
            return NotImplemented
        if self is other:
            return True
        key = self.key
        return key is not None and key == other.key and (self.site, self.line, self.origin) == (
            other.site, other.line, other.origin)

    def __hash__(self) -> int:
        key = self.key
        return hash((key, self.site, self.origin)) if key is not None else id(self)


def _disassembly(bv: Any, facts: FunctionFacts, address: int, address_size: Optional[int]
                 ) -> Tuple[List[OperandSite], str, bool]:
    """``(integer operands, text, complete)`` of the instruction at ``address`` in the function of ``facts``.

    ``complete`` is False when the line could not be read, or only in part
    (the function's architecture could not be read, Binary Ninja raised, gave
    no text or no length for an address the function holds, a token could not
    be read, the line has more than :data:`.core.sites.MAX_TOKENS` tokens, or
    the width of an operand depends on an address size that could not be
    read): the operands it gives may then miss some.
    """
    if not facts.arch.is_found:
        return [], "", False
    with Probe(f"the disassembly at {address:#x}") as probe:
        arch = facts.arch.value
        data = bv.read(address, int(arch.max_instr_length))  # bn: disassembly-read
        result = arch.get_instruction_text(data, address)  # bn: disassembly-text
        if not result:
            raise ParseError("no text for an instruction a function holds")
        raw_tokens, length = result
        if not _is_int(length) or length <= 0:
            raise ParseError(f"{describe_value(length)} is no instruction length")
        tokens, cut, unread = _tokens_and_cut(raw_tokens)
        probe.value = (list(integer_operands(address, tokens, 4, address_size)), render_tokens(tokens),
                       not cut and not unread)
    read = probe.read()
    return read.value if read.is_found else ([], "", False)


def _expr_index(expr: Any) -> Read:
    with Probe("the index of a High Level IL expression") as probe:
        probe.value = expr.expr_index  # bn: expr-index
    return probe.read(_is_int, "is no expression index")


def _expr_order(expr: Any) -> Tuple[Read, int]:
    """``(expression index, address)`` of an HLIL expression: its index as read (it tells expressions apart) and
    its address for ordering only (one that cannot be read orders last)."""
    index = _expr_index(expr)
    with Probe("the address of a High Level IL expression") as probe:
        probe.value = expr.address  # bn: expr-address
    address = probe.read(_is_address, "is no address")
    return index, (address.value if address.is_found else 1 << 64)


def _parent_chain(expr: Any, depth: Optional[int] = None) -> Tuple[Tuple[Tuple[Any, Read], ...], Optional[bool]]:
    """The parents of ``expr`` up to ``depth`` of them (:data:`MAX_PARENT_DEPTH` when not given), each with its
    index, and whether the top was reached."""
    chain: List[Tuple[Any, Read]] = []
    node = expr
    for _ in range(MAX_PARENT_DEPTH if depth is None else depth):
        with Probe("the parent of a High Level IL expression") as probe:
            probe.value = node.parent  # bn: expr-parent
        parent = probe.read()
        if not parent.is_found:
            return tuple(chain), None
        node = parent.value
        if node is None:
            return tuple(chain), True
        index = _expr_index(node)
        chain.append((node, index))
        if not index.is_found:
            return tuple(chain), None
    return tuple(chain), None


def _hlils_and_cut(function: Any, address: int) -> Tuple[List[ExprFacts], bool, bool]:
    """``(expressions, cut, unread)``: the HLIL expressions of every LLIL instruction at ``address``, each read once.

    An instruction can lift to several LLIL instructions
    (``Function.get_llils_at``), and ``LowLevelILInstruction.hlils`` is a set
    in Binary Ninja, so the expressions are merged (by expression index) and
    sorted before the :data:`MAX_HLILS` cap is applied: the chooser lists them
    in a stable order.  An expression whose index cannot be read cannot be
    told apart from another one, so it is kept as it came (see
    :func:`_nested`, which leaves its constants uncounted).  The parents of
    every kept expression are read once (:class:`ExprFacts`).  ``cut`` tells
    whether a cap left something out (more than :data:`MAX_LLILS` LLIL
    instructions, more than ``4 * MAX_HLILS`` expressions of one of them, or
    more than :data:`MAX_HLILS` in all); ``unread`` whether Binary Ninja could
    not give the LLIL or the HLIL of one of them.
    """
    with Probe(f"the Low Level IL at {address:#x}") as probe:
        llils = function.get_llils_at(address)  # bn: llils-at
        if llils is None:
            raise ParseError("None is no list of Low Level IL instructions")
        probe.value = list(itertools.islice(iter(llils), MAX_LLILS + 1))
    llils_read = probe.read()
    if not llils_read.is_found:
        return [], False, True
    cut = len(llils_read.value) > MAX_LLILS
    unread = False
    ordered: List[Tuple[Tuple[int, int], Any, Read]] = []
    seen: Set[int] = set()
    for llil in llils_read.value[:MAX_LLILS]:
        with Probe(f"the High Level IL at {address:#x}") as probe:
            hlils = llil.hlils  # bn: llil-hlils
            if hlils is None:
                raise ParseError("None is no set of High Level IL expressions")
            probe.value = list(itertools.islice(iter(hlils), MAX_HLILS * 4 + 1))
        expressions = probe.read()
        if not expressions.is_found:
            unread = True
            continue
        listed = expressions.value
        if len(listed) > MAX_HLILS * 4:
            cut = True
            del listed[MAX_HLILS * 4:]
        for expr in listed:
            index, place = _expr_order(expr)
            if index.is_found:
                if index.value in seen:
                    continue
                seen.add(index.value)
            ordered.append(((index.value if index.is_found else 1 << 64, place), expr, index))
    ordered.sort(key=lambda item: item[0])
    kept = []
    for (_index, place), expr, index in ordered[:MAX_HLILS]:
        parents, top = _parent_chain(expr)
        kept.append(ExprFacts(expr, index, place, parents, top))
    return kept, cut or len(ordered) > MAX_HLILS, unread


def _nested(expressions: Sequence[ExprFacts]) -> List[Optional[bool]]:
    """For each of ``expressions``: whether another of them contains it (True), none does (False), or unknown (None).

    An LLIL instruction can map to an HLIL expression and to the statement
    that holds it, and the lines of the statement repeat the text of the
    expression, so a constant in it would be read twice.  The parents read
    for each expression (:class:`ExprFacts`) are searched for the index of
    another one.  When an expression's index or a parent (or a parent's
    index) could not be read, or the walk stopped at its limit, the answer is
    unknown.
    """
    indexes = {facts.index.value for facts in expressions if facts.index.is_found}
    answers: List[Optional[bool]] = []
    for facts in expressions:
        if not facts.index.is_found:
            answers.append(None)
            continue
        answer: Optional[bool] = None
        for _node, index in facts.parents:
            if not index.is_found:
                break
            if index.value in indexes:
                answer = True
                break
        else:
            answer = False if facts.top else None
        answers.append(answer)
    return answers


@dataclass
class LooseConstants:
    """The loose constants of the HLIL that :func:`sites_at` read, and what of the code there it could not read.

    A loose constant is an integer or possible-address token of an HLIL line
    that is not offered as an operand site: it has no operand index or no
    instruction address (see :func:`.core.sites.split_il_line`), so no
    display can reach it.  Every numeric token the scan reads is either
    offered as a site or counted here, never neither, and one in an HLIL
    expression that another expression read contains is counted once, with
    that one (see :func:`_nested`).  ``counts`` maps
    ``(value as an unsigned 64-bit number, width)`` to how many loose
    constants had it; count the ones of a value with
    :func:`.core.sites.count_same_value`.

    ``capped`` is True when the counts are lower bounds: the scan stopped at
    one of its work caps (:data:`MAX_LLILS` LLIL instructions, ``4 *
    MAX_HLILS`` HLIL expressions of one of them, :data:`MAX_HLILS` HLIL
    statements, :data:`MAX_LINES_PER_HLIL` lines of a statement,
    :data:`.core.sites.MAX_TOKENS` tokens of a line) or could not read a
    part of the code.  ``unread`` is True when Binary Ninja could not give a
    part of the code at the address (the functions containing it, the
    disassembly of one of them there, its IL, a line or a token), ``cut``
    when a cap left a part of it out: either way an operand there may be
    missing from the sites :func:`sites_at` returns.
    """

    counts: Counter[Tuple[int, int]] = field(default_factory=Counter)
    capped: bool = False
    unread: bool = False
    cut: bool = False


@dataclass(frozen=True)
class Listing:
    """The functions containing an address as one read gave them, each read once (:func:`function_facts`), and
    whether a second, independent read confirmed that they are all there are (``complete``: True when the basic
    blocks there belong to exactly the functions listed, False when a block belongs to a function the listing
    lacks, None when that could not be told; ``why`` says why it is not True)."""

    functions: Tuple[FunctionFacts, ...]
    complete: Optional[bool]
    why: str = ""


def functions_containing(bv: Any, address: int) -> Read:
    """The functions containing ``address`` (a :class:`Listing`; unreadable when Binary Ninja could not give them),
    read once per command: the cursor's code, a recorded site and a site of a format-1 record at that address decide
    on one listing, and it counts as all the functions there only when the basic blocks there agree
    (:attr:`Listing.complete`, see :func:`_listing_complete`)."""
    command = _command()
    if command is not None and address in command.containing:
        return command.containing[address]
    with Probe(f"the functions containing {address:#x}") as probe:
        functions = bv.get_functions_containing(address)  # bn: functions-containing
        if functions is None:
            raise ParseError("None is no list of functions")
        probe.value = list(functions)
    listed = probe.read()
    if listed.is_found:
        facts = tuple(function_facts(function) for function in listed.value)
        complete, why = _listing_complete(bv, address, facts)
        listed = found(Listing(facts, complete, why), listed.source)
    if command is not None and len(command.containing) < MAX_COMMAND_ADDRESSES:
        command.containing[address] = listed
    return listed


def _listing_complete(bv: Any, address: int, listed: Sequence[FunctionFacts]) -> Tuple[Optional[bool], str]:
    """Whether the basic blocks at ``address`` (another call of Binary Ninja's core than the listing of the functions
    there) belong to exactly the functions ``listed``, and why not: the one helper that confirms a listing whole,
    so an absence in it may drop a recorded site or split one of a format-1 record.  True when they do; False when
    a block belongs to a function the listing lacks; None when that cannot be told: a function, or a block's
    function, cannot be told apart, a block belongs to no function (code some function holds there), the blocks
    cannot be read, or a listed function has no block there.  When the two reads disagree, that is noted for the
    command's log as a failed read is."""
    identities = set()
    for facts in listed:
        if facts.identity is None:
            return None, "a function there could not be told apart from the others"
        identities.add(facts.identity)
    # the command keeps one read per function (see function_facts): a block whose function it keeps under another
    # read than every listed one belongs to a function the listing lacks, whatever its identity says
    kept = {id(facts) for facts in listed} if all(facts.kept for facts in listed) else None
    with Probe(f"the basic blocks at {address:#x}") as probe:
        blocks = bv.get_basic_blocks_at(address)  # bn: basic-blocks
        if blocks is None:
            raise ParseError("None is no list of basic blocks")
        probe.value = list(blocks)
    found_blocks = probe.read()
    if not found_blocks.is_found:
        return None, f"the basic blocks there could not be read ({found_blocks.error})"
    owners = set()
    for block in found_blocks.value:
        with Probe(f"the function of a basic block at {address:#x}") as probe:
            probe.value = block.function  # bn: block-function
        owner = probe.read()
        if not owner.is_found:
            return None, f"the function of a basic block there could not be read ({owner.error})"
        if owner.value is None:
            return None, _disagree(address, "a basic block there belongs to no function")
        facts = function_facts(owner.value)
        if kept is not None and facts.kept and id(facts) not in kept:
            return False, _disagree(address, "a basic block there belongs to a function the listing lacks")
        if facts.identity is None:
            return None, "the function of a basic block there could not be told apart from the others"
        owners.add(facts.identity)
    if owners - identities:
        return False, _disagree(address, "a basic block there belongs to a function the listing lacks")
    if identities - owners:
        return None, _disagree(address, "a function the listing holds has no basic block there")
    return True, ""


def _disagree(address: int, why: str) -> str:
    """``why`` the listing of the functions at ``address`` and the basic blocks there disagree, noted for the
    command's log as every failed read is (see :func:`_disagreement`)."""
    _note_failure(f"the functions containing {address:#x} could not be listed in full", why)
    return why


def sites_at(bv: Any, address: int, loose: Optional[LooseConstants] = None, info: Optional[ViewInfo] = None,
             gaps: Optional["ScanGaps"] = None) -> Tuple[List[FuncSite], int]:
    """The integer operands at ``address`` in every function containing it, and the IL constants not displayable.

    Disassembly operands come first, then constants of the HLIL statement
    (which may belong to an earlier instruction, such as the ``mov`` that
    loaded a call argument), deduplicated.  The second item counts the loose
    constants of the HLIL that the scan read (see :class:`LooseConstants`:
    the integer and possible-address tokens that are not offered as operand
    sites, whatever their value): :func:`.core.sites.split_il_line` sorts
    each numeric token of a line into exactly one of the two, and the
    constants of an expression another one read contains are counted with
    that one only (:func:`_nested`).  The scan is
    bounded: it reads at most :data:`MAX_HLILS` HLIL statements (of at most
    :data:`MAX_LLILS` LLIL instructions), the first
    :data:`MAX_LINES_PER_HLIL` lines of each and the first
    :data:`.core.sites.MAX_TOKENS` tokens of a line, so it counts at most
    16 x 64 x 512 constants for each function containing ``address``.  The
    count is a lower bound when a cap cut the scan or a part of the code
    could not be read (see :class:`LooseConstants`); it is exact otherwise.
    When ``loose`` is given, every one of them is counted in ``loose.counts``
    under ``(value as an unsigned 64-bit number, width)``, and ``loose``
    says what could not be read or was cut.  ``gaps`` (when given) is told
    when the functions containing ``address`` could not be listed, or the
    basic blocks there did not confirm the listing whole (see
    :func:`functions_containing`), and how many of them could be read there
    only in part: operands there may be missing from the sites, so counts
    over them are lower bounds.  ``info``
    is the view's facts as the command read them (read here when not given).
    An HLIL statement Binary Ninja gives no lines for could not be read
    (every statement has a text).
    """
    info = info if info is not None else view_info(bv)
    address_size = info.address_size.value if info.address_size.is_found else None
    found_sites: List[FuncSite] = []
    seen: Set[Tuple[int, int, int, int]] = set()
    not_displayable = 0
    capped = unread = cut = False
    listed = functions_containing(bv, address)
    if not listed.is_found or listed.value.complete is not True:  # a function there may be missing from the listing
        capped = unread = True
        if gaps is not None:
            gaps.cursor_listing = True
    for facts in (listed.value.functions if listed.is_found else ()):
        sites, line, complete = _disassembly(bv, facts, address, address_size)
        here_unread = not complete  # Binary Ninja could not give a part of this function's code at the address
        here_cut = False  # a cap left a part of it out
        expressions, hlil_cut, hlil_unread = _hlils_and_cut(facts.function, address)
        code = CursorCode(facts, tuple(expressions))
        for site in sites:
            marker = (id(facts), site.address, site.operand, site.value)  # one function's facts within this call
            if marker not in seen:
                seen.add(marker)
                found_sites.append(FuncSite(facts, site, line, "disassembly", code))
        capped = capped or hlil_cut or hlil_unread
        here_cut = here_cut or hlil_cut
        here_unread = here_unread or hlil_unread
        for hlil, nested in zip(expressions, _nested(expressions)):
            # the loose constants of an expression another one read contains are counted there, once; when that
            # cannot be told they are not counted, and the count is a lower bound (its sites are offered either way)
            counted = nested is False
            capped = capped or nested is None
            with Probe("the lines of a High Level IL statement") as probe:
                lines = hlil.expr.lines  # bn: statement-lines
                if lines is None:
                    raise ParseError("None is no list of lines")
                probe.value = list(itertools.islice(iter(lines), MAX_LINES_PER_HLIL + 1))
            lines_read = probe.read(bool, "is no text of a statement")
            if not lines_read.is_found:  # the statement's constants and sites are unknown
                capped = here_unread = True
                continue
            text_lines = lines_read.value
            if len(text_lines) > MAX_LINES_PER_HLIL:
                capped = here_cut = True
                del text_lines[MAX_LINES_PER_HLIL:]
            for text_line in text_lines:
                with Probe("the tokens of a line of High Level IL") as probe:
                    probe.value = _tokens_and_cut(text_line.tokens)  # bn: line-tokens
                read = probe.read()
                if not read.is_found:  # the line's constants and sites are unknown
                    capped = here_unread = True
                    continue
                tokens, line_cut, line_unread = read.value
                capped = capped or line_cut or line_unread
                here_cut = here_cut or line_cut
                here_unread = here_unread or line_unread
                try:
                    split = split_il_line(tokens, 4, address_size)
                    line_text = render_tokens(tokens)
                except ParseError:  # the line's constants are unknown: the count is a lower bound
                    capped = here_unread = True
                    continue
                if counted:
                    not_displayable += len(split.loose)
                    if loose is not None:
                        loose.counts.update(split.loose)
                for site in split.sites:
                    marker = (id(facts), site.address, site.operand, site.value)
                    if marker not in seen:
                        seen.add(marker)
                        found_sites.append(FuncSite(facts, site, line_text, "hlil", code))
        unread = unread or here_unread
        cut = cut or here_cut
        if (here_unread or here_cut) and gaps is not None:
            gaps.cursor += 1
            gaps.partial = gaps.partial | {(facts.identity, address)}
    if loose is not None:
        loose.capped = loose.capped or capped
        loose.unread = loose.unread or unread
        loose.cut = loose.cut or cut
    return found_sites, not_displayable


def _callee_name(bv: Any, dest: Any) -> str:
    """The short name of a call's destination (ranking only: "" when there is none or it cannot be read)."""
    with Probe("the destination of a call (call hints)") as probe:
        if dest.operation not in _CALLEE_OPS:  # bn: callee-operation
            probe.value = ""
        else:
            symbol = bv.get_symbol_at(int(dest.constant))  # bn: callee-symbol
            probe.value = str(symbol.short_name) if symbol is not None else ""  # bn: callee-name
    name = probe.read()
    return name.value if name.is_found else ""


def _calls_in(root: Any, parents: Optional[Sequence[Tuple[Any, Read]]] = None) -> List[Any]:
    """Call expressions in ``root``, its operands (bounded) and up to four of its parents (ranking only).

    ``parents`` are the parents read for ``root`` before (see :class:`ExprFacts`); they are read here when not
    given.  A call is listed once: calls are told apart by the expression index read for them (a parent's), else by
    the object, never by Binary Ninja's equality or hash of an expression (they read its function and index outside
    any read of this module, and the plugin compares no object of Binary Ninja outside one).
    """
    calls: List[Any] = []
    listed: Set[Any] = set()

    def add(node: Any, index: Optional[Read] = None) -> None:
        marker = ("index", index.value) if index is not None and index.is_found else ("object", id(node))
        if marker not in listed:
            listed.add(marker)
            calls.append(node)

    pending = [(root, 0)]
    visited = 0
    while pending and visited < MAX_CALL_NODES:
        node, depth = pending.pop()
        visited += 1
        with Probe("a High Level IL expression (call hints)") as probe:
            is_call = node.operation in _CALLS  # bn: call-operation
            # bn: call-operands
            operands = [operand for operand in node.operands if isinstance(operand, bn.HighLevelILInstruction)] \
                if depth < 4 else []
            probe.value = (is_call, operands)
        read = probe.read()
        if not read.is_found:
            continue
        if read.value[0]:
            add(node)
        pending.extend((operand, depth + 1) for operand in read.value[1])
    chain = list(parents[:CALL_PARENTS]) if parents is not None else list(_parent_chain(root, CALL_PARENTS)[0])
    for node, index in chain:
        with Probe("a parent of a High Level IL expression (call hints)") as probe:
            probe.value = node.operation in _CALLS  # bn: parent-operation
        read = probe.read()
        if read.is_found and read.value:
            add(node, index)
    return calls


def call_hints(bv: Any, function: Any, address: int, value: int, width: int, info: Optional[ViewInfo] = None,
               expressions: Optional[Sequence[ExprFacts]] = None) -> Tuple[str, ...]:
    """Families the calls at ``address`` expect for an argument that equals ``value`` (ranking only).

    ``expressions`` are the HLIL expressions :func:`sites_at` read there (read here when not given); ``info`` the
    view's facts as the command read them.
    """
    families: List[str] = []
    os = (info if info is not None else view_info(bv)).os
    exprs = expressions if expressions is not None else _hlils_and_cut(function, address)[0]
    for expression in exprs:
        for call in _calls_in(expression.expr, expression.parents):
            with Probe("the arguments of a call (call hints)") as probe:
                dest = call.dest  # bn: call-dest
                probe.value = (dest, list(call.params))  # bn: call-params
            read = probe.read()
            if not read.is_found:
                continue
            dest, params = read.value
            name = _callee_name(bv, dest)
            if not name:
                continue
            for index, param in enumerate(params[:16]):
                with Probe("an argument of a call (call hints)") as probe:
                    # bn: param-constant
                    probe.value = param.operation in _CONSTANTS and matches(int(param.constant), value, width)
                hit = probe.read()
                if not hit.is_found or not hit.value:
                    continue
                for family in families_for_call(name, index, os):
                    if family not in families:
                        families.append(family)
    return tuple(families)


# --------------------------------------------------------------------------- displays and enumerations


def _display_answer(answer: Tuple[Any, Any]) -> bool:
    """Whether ``(display type, type id)`` is an answer Binary Ninja gives: a display type number, and for an
    enumeration display the type id of its enumeration (Binary Ninja reads the two separately, so one can come
    back without the other)."""
    display, type_id = answer
    if not _is_int(display) or not 0 <= display <= 0xFF:
        return False
    if type_id is not None and not isinstance(type_id, str):
        return False
    return display != _ENUM or bool(type_id)


def read_display(function: Any, arch: Any, address: int, value: int, operand: int) -> Read:
    """``(display type, enumeration type id)`` of an operand of ``function`` with the Architecture ``arch`` read for
    it, as read (an unreadable or partial display is unknown, not the default one: no change is made from it).
    The type id of any other display than an enumeration is given as ``""``."""
    with Probe(f"the display of the operand at {address:#x}") as probe:
        display, type_id = function.get_int_display_type_and_typeid(address, value, operand, arch)  # bn: display-read
        probe.value = (int(display) if display is not None else None, type_id)
    read = probe.read(_display_answer, "is no display Binary Ninja gives")
    return read.map(lambda answer: (answer[0], str(answer[1]) if answer[0] == _ENUM else ""))


@dataclass(frozen=True)
class _DisplayChange:
    """A display the open undo group set (its journal entry, see :class:`_UndoState`): where (the function's object and
    the Architecture read for it, the address, the raw value and the operand index), the display it had before and
    the one set, and which record describes each: the display it had is still described by the record as the command
    writes it (``before_kept``: no site of it is dropped), the one set by the record as it was before the command
    (``after_kept``: it shows no name the record would have to hold)."""

    function: Any
    arch: Any
    address: int
    value: int
    operand: int
    before: Tuple[int, str]
    after: Tuple[int, str]
    before_kept: bool
    after_kept: bool


#: How a display change is journaled (see :class:`_DisplayChange`): the display the operand had, whether the record the
#: command writes still describes it, and whether the record before the command describes the one set.
Journaled = Optional[Tuple[Tuple[int, str], bool, bool]]


def _write_display(function: Any, arch: Any, address: int, value: int, operand: int, journaled: Journaled,
                   display: int, type_id: str) -> None:
    """Set the display of an operand of ``function`` and read it back, both with the Architecture read for the
    function: the one writer of displays (a name is shown with it and a previous display put back with it).

    The display type is passed as its number (Binary Ninja takes any) and an enumeration display with the type id of
    its enumeration.  Inside an undo group the change is journaled first (``journaled``: the display it had and which
    record describes each display, see :class:`_DisplayChange`), so a failed command can read its revert back; a
    rollback that sets a display back passes None.  A display that does not read back as written (Binary Ninja
    ignored the change, or the read-back fails) raises :class:`CommandRefused`, so the command's undo group reverts
    every change: no display is counted, recorded or dropped from the record on a change that was not made.
    """
    wanted = (int(display), type_id if int(display) == _ENUM else "")
    group = _journal()
    if group is not None and journaled is not None:
        before, before_kept, after_kept = journaled
        group.displays.append(_DisplayChange(function, arch, address, value, operand, before, wanted, before_kept,
                                             after_kept))
    function.set_int_display_type(address, value, operand, display, arch=arch,  # bn: display-write
                                  enum_display_typeid=type_id or None)
    back = read_display(function, arch, address, value, operand)
    if not back.is_found or back.value != wanted:
        got = f"it could not be read back ({back.error})" if not back.is_found else \
            f"it reads back as {describe_value(back.value)}"
        why = f"the display of the operand at {address:#x} was set to {describe_value(wanted)}, but {got}"
        raise CommandRefused(f"{why}, so every change was undone; nothing was changed", why)


def set_enum_display(function: Any, arch: Any, address: int, value: int, operand: int, type_id: str,
                     before: Tuple[int, str] = (0, "")) -> None:
    """Show the enumeration with the type id ``type_id`` at an operand that had the display ``before`` (see
    :func:`_write_display`): the record the command writes holds the operand for it, the one before may not."""
    _write_display(function, arch, address, value, operand, (before, True, False), _ENUM, type_id)


def restore_display(function: Any, arch: Any, site: Site, shown: Tuple[int, str] = (0, ""),
                    stays: bool = False) -> None:
    """Put back the display ``site`` had before (its display type number as recorded: Binary Ninja takes any; see
    :func:`_write_display`) where the operand showed ``shown``; ``stays`` tells whether the record the command writes
    still holds the site (it was not told for every function), so it still describes that display."""
    _write_display(function, arch, site.address, site.value, site.operand, (shown, stays, True),
                   site.prev_display, site.prev_typeid)


def _extensible(type_obj: Any) -> Read:
    """``type_obj`` as :func:`.core.policy.enum_slot` judges it: its :class:`~.core.policy.EnumFacts` as read.

    Another type is :class:`~.core.policy.EnumFacts` with ``is_enum`` False;
    an enumeration whose width, signedness or members cannot be read is
    unreadable (one without members is read, and the policy alone decides
    what that means).  The members are given exactly as Binary Ninja gives
    them (never reduced); they decide whether the enumeration may take new
    members, and an extension appends to a copy of it as the view holds it
    (see :func:`define_enums`).
    """
    if not _is_enum(type_obj):
        return found(EnumFacts(False), "a type of the view")
    with Probe("an enumeration of the view") as probe:
        width = type_obj.width  # bn: enum-facts-width
        signed = bool(type_obj.signed)  # bn: enum-facts-signed
        if not _is_int(width):
            raise ParseError(f"its width is {describe_value(width)}")
        probe.value = EnumFacts(True, width, signed, tuple(_raw_members(type_obj)))
    return probe.read()


def type_lookup(bv: Any, recorded: Collection[str] = (), names: Optional[TypeNames] = None
                ) -> Callable[[str], Optional[TypeInfo]]:
    """What the view holds under a type name, for :func:`.core.enumplan.plan_family_enum` and ``plan_import``.

    The answer follows :func:`.core.policy.enum_slot`.  None (the name is free) only when :func:`lookup_type`
    says there is no such type (by name and by type id), the view's listing of its types (``names``, read once
    per command; read here when it was not yet) was read in full and does not hold the name, and no recorded
    equate names it (``recorded`` holds the enumeration names of the recorded equates).  A name Binary Ninja
    cannot look up, whose answers disagree, that the listing cannot confirm, or whose enumeration cannot be read
    is skipped (``TypeInfo(False)``, never replaced); so is another type, and an enumeration that may not be
    extended (see :func:`.core.policy.enum_slot`): the family goes to the next ``..._<n>`` suffix.
    """
    recorded_names = frozenset(recorded)
    listing = names if names is not None else TypeNames()

    def lookup(name: str) -> Optional[TypeInfo]:
        found_type = lookup_type(bv, (name,), "type")
        if found_type.status == UNREADABLE:
            _note_failure(f"the type {name} could not be looked up, so it is left unchanged and another name is used",
                          found_type.error)
            return enum_slot(unreadable(name, found_type.error), name)
        if found_type.status == ABSENT:
            if name in recorded_names:
                return enum_slot(absent(name), name, True)
            listed = list_type_names(bv, listing)
            if not listed.complete:
                return enum_slot(unreadable(name, "whether it is free could not be confirmed: the view's types could "
                                                  "not all be listed"), name)
            if name in listed.names:
                why = "the view lists a type of that name, but it cannot be looked up"
                _note_failure(f"the type {name} is left unchanged and another name is used", why)
                return enum_slot(unreadable(name, why), name)
            return enum_slot(absent(name), name)
        return enum_slot(_extensible(found_type.type_obj), name)

    return lookup


#: What :func:`define_enums` returns for each enumeration it changed (or was planned to change), as read back.
DefinedEnum = EnumChange


@dataclass(frozen=True)
class _Stage:
    """What :func:`_staged` decided on its fresh read of an enumeration right before the change.

    ``type_obj`` is the type to define (None when the enumeration holds every planned member already, so nothing is
    defined), ``expected`` the members the enumeration must hold once the change is made, in order (the members it
    held as read, each with the value it stores, then the new ones), and ``adding`` the new ones.
    """

    plan: EnumPlan
    type_obj: Any
    expected: Tuple[Tuple[str, int], ...]
    adding: Tuple[Tuple[str, int], ...]


def _builder_facts(builder: Any, plan: EnumPlan) -> Read:
    """The copy of an enumeration that an extension appends to, as :func:`.core.policy.enum_slot` judges it: its
    width, its signedness and its members, each read from the copy itself (an independent read of every fact the
    rule decides on: Binary Ninja reads a copy's facts through other calls than a type's), as
    :class:`~.core.policy.EnumFacts`; unreadable when one of them cannot be read."""
    with Probe(f"the copy of the enumeration {plan.type_name}", "could not be read") as probe:
        width = builder.width  # bn: builder-width
        signed = bool(builder.signed)  # bn: builder-signed
        if not _is_int(width):
            raise ParseError(f"its width is {describe_value(width)}")
        probe.value = EnumFacts(True, width, signed, tuple(_member_pairs(builder.members)))  # bn: builder-members
    return probe.read()


def _staged(bv: Any, plan: EnumPlan, recorded: Collection[str]) -> _Stage:
    """The type to define for ``plan``, decided on a fresh read of the view right before the change.

    A new enumeration is made only while its name is still free (and named by no recorded equate); an extended
    one only while it still is an enumeration :func:`.core.policy.enum_slot` lets be extended and it still can
    take the members (:func:`.core.enumplan.fits_into`).  A member the plan adds that the enumeration holds by now
    (with its value: the user added it while the command ran) is not added again, and a member the user added that
    the plan does not hold stays.  The new members are appended to a copy of the enumeration as the view holds it
    now (``mutable_copy`` and ``append``), so the values of its members stay exactly as Binary Ninja stores them,
    also those it gives converted.  Every fact the rule decides on (its width, its signedness and its members) is
    taken from two independent reads that must agree, the type and that copy (:func:`.core.policy.confirmed_slot`),
    so one read may refuse an extension but never permit one.  :class:`EnumChanged` otherwise, before anything of
    the plan is defined.
    """
    width = plan.width
    current = lookup_type(bv, (plan.type_name,), "type")
    if plan.create:
        if current.status != ABSENT or plan.type_name in recorded:
            raise EnumChanged(plan.type_name, "the name is no longer free" if current.status == FOUND else
                              current.error or "a recorded equate names it")
        adding = tuple((name, to_unsigned(value, width)) for name, value in plan.added)
        with Probe(f"the enumeration {plan.type_name} to define", "could not be built") as probe:
            probe.value = bn.Type.enumeration(None, list(plan.added), plan.width, False)  # bn: enum-create
        built = probe.read(lambda type_obj: type_obj is not None, "is no type")
        if not built.is_found:
            raise EnumChanged(plan.type_name, built.error)
        return _Stage(plan, built.value, adding, adding)
    if current.status != FOUND:
        raise EnumChanged(plan.type_name, "it is no longer in the view" if current.status == ABSENT else
                          current.error)
    facts = _extensible(current.type_obj)
    info = enum_slot(facts, plan.type_name)
    if info is None or not info.is_enum:
        raise EnumChanged(plan.type_name, info.reason if info is not None else "it is no longer in the view")
    if not fits_into(info, width, plan.added, plan.allow_aliases):
        raise EnumChanged(plan.type_name, "it can no longer take the names without changing a name it shows")
    held = tuple((name, to_unsigned(value, width)) for name, value in info.members)
    present = {name for name, _value in held}
    adding = tuple((name, to_unsigned(value, width)) for name, value in plan.added if name not in present)
    if not adding:
        return _Stage(plan, None, held, ())
    with Probe(f"the enumeration {plan.type_name} to extend", "could not be copied") as probe:
        probe.value = current.type_obj.mutable_copy()  # bn: enum-copy
    copied = probe.read(lambda builder: builder is not None, "is no copy of an enumeration")
    if not copied.is_found:
        raise EnumChanged(plan.type_name, copied.error)
    agreed = confirmed_slot(facts, _builder_facts(copied.value, plan), plan.type_name)
    if agreed != info or agreed is None or not agreed.is_enum:
        raise EnumChanged(plan.type_name, (agreed.reason if agreed is not None and agreed.reason else "") or
                          "a copy of it does not hold the members it was read with")
    with Probe(f"the enumeration {plan.type_name} to extend", "could not be extended") as probe:
        builder = copied.value
        for name, value in adding:
            builder.append(name, value)  # bn: enum-append
        probe.value = builder.immutable_copy()  # bn: enum-build
    built = probe.read(lambda type_obj: type_obj is not None, "is no type")
    if not built.is_found:
        raise EnumChanged(plan.type_name, built.error)
    return _Stage(plan, built.value, held + adding, adding)


def define_enums(bv: Any, plans: Sequence[EnumPlan], progress: Progress = None, cancelled: Cancelled = None,
                 recorded: Collection[str] = (), shows: Optional[Tuple[str, int, int]] = None
                 ) -> Dict[str, EnumChange]:
    """Define or extend the enumerations of ``plans`` that change; returns type name -> what the change did
    (:class:`~.core.enumplan.EnumChange`: the type id and member count read back, whether it was created, and the
    members appended, none when the enumeration held them already).

    Each enumeration is checked again on a fresh read right before the change and built on the core side
    (see :func:`_staged`: a new one from the plan's members, an extended one by appending them to a copy of the
    enumeration as the view holds it), never defined again from members read earlier; :class:`EnumChanged` when
    one is no longer as planned, before anything is defined.  ``cancelled`` is asked every :data:`_POLL_PLANS`
    enumerations while they are built and defined, and Binary Ninja's batch call is told to stop (its progress
    callback returns False); a cancelled call raises :class:`AnalysisCancelled`, so the caller's undo group
    reverts whatever was defined.  Each enumeration is read back once afterwards, its type id by its name
    (:func:`lookup_type`) and the enumeration by that type id, and must be exactly what the change made
    (:func:`.core.policy.changed_as_planned`: the members it held on the fresh read, unchanged and in order, then
    the new ones; no member lost, changed or slipped in); with ``shows`` (``(name, value, width)``, for Name
    Constant) it must also show that name alone for the value (:func:`.core.policy.shows_alone`).  Otherwise
    :class:`CommandRefused` is raised, so the command's undo group reverts every change.  The caller makes these
    changes inside its undo group.
    """
    def stop() -> bool:
        return cancelled is not None and bool(cancelled())

    changed = [plan for plan in plans if plan.changes]
    staged: List[_Stage] = []
    for count, plan in enumerate(changed):
        if count % _POLL_PLANS == 0 and stop():
            raise AnalysisCancelled("cancelled while building the enumerations")
        staged.append(_staged(bv, plan, recorded))
    types = [(stage.plan.type_name, stage.type_obj) for stage in staged if stage.type_obj is not None]
    group = _journal()
    if group is not None:  # journaled first, with what the view held under each name, so a revert can be read back
        group.types.extend(_TypeChange((stage.plan.type_name,), "defined" if stage.plan.create else "extended",
                                       stage.plan.width, stage.expected[:len(stage.expected) - len(stage.adding)])
                           for stage in staged if stage.type_obj is not None)
    with Probe("the plural call to define types") as probe:
        probe.value = _call_of(bv, "define_user_types")
    plural = probe.read()
    if len(types) > 1 and plural.is_found and callable(plural.value):
        def report(done: int, total: int) -> bool:
            if progress is not None:
                progress(f"defining enumerations ({done} of {total})")
            return not stop()
        plural.value(types, report)
    else:
        for count, (name, type_obj) in enumerate(types):
            if count and count % _POLL_PLANS == 0 and stop():
                raise AnalysisCancelled("cancelled while defining the enumerations")
            bv.define_user_type(name, type_obj)  # bn: define-type
    if stop():
        raise AnalysisCancelled("cancelled while defining the enumerations")
    result: Dict[str, EnumChange] = {}
    for stage in staged:
        plan = stage.plan
        read_back = lookup_type(bv, (plan.type_name,), "id")
        if read_back.status != FOUND:
            why = read_back.error if read_back.status == UNREADABLE else "Binary Ninja does not list it"
            cause = f"{plan.type_name} was defined, but its type id could not be read back ({why})"
            raise CommandRefused(f"{cause}, so every change was undone; nothing was changed", cause)
        members = _confirmed(bv, stage, read_back.type_id, shows)
        result[plan.type_name] = EnumChange(read_back.type_id, members, plan.create, stage.adding)
    return result


def _confirmed(bv: Any, stage: _Stage, type_id: str, shows: Optional[Tuple[str, int, int]]) -> int:
    """How many members the enumeration of ``stage`` holds, as read back by its type id right after the change;
    :class:`CommandRefused` when it cannot be read or is not exactly what the change made (see
    :func:`define_enums`)."""
    plan = stage.plan
    found_type = lookup_type(bv, type_id, "type_by_id")
    current = _extensible(found_type.type_obj) if found_type.status == FOUND else None
    if current is None or not current.is_found:
        why = (current.error if current is not None else found_type.error if found_type.status == UNREADABLE else
               "Binary Ninja gives no type for its type id")
        cause = f"{plan.type_name} was defined, but it could not be read back ({why})"
        raise CommandRefused(f"{cause}, so every change was undone; nothing was changed", cause)
    facts = current.value
    why = changed_as_planned(facts, stage.expected, plan.width)
    if not why and shows is not None:
        name, value, width = shows
        standing = shows_alone(facts.width, facts.members, name, value, width)
        why = "" if standing == SHOWS else _not_shown_why(standing, name, width)
    if why:
        cause = f"{plan.type_name} was defined, but read back it is not what was defined ({why})"
        raise CommandRefused(f"{cause}, so every change was undone; nothing was changed", cause)
    return len(facts.members)


def import_library_enum(bv: Any, ref: EnumRef
                        ) -> Optional[Tuple[Tuple[str, ...], int, Tuple[Tuple[str, int], ...], str]]:
    """Import a type-library enumeration into the view: ``(name components in the view, width, members, type id)``.

    None when nothing was imported (the library is not among the view's, its name could not be built, or
    Binary Ninja imported nothing, as a lookup by name and by id confirms).  The type is imported by its name
    components (a namespaced type is not found through a ``::`` string).  :func:`_materialize` calls this only
    when the view holds no type of that name, so the import keeps the name and never redefines a type.  The
    imported type is read back (:func:`lookup_type`, its members and its type id); when it is not there, is no
    enumeration or cannot be read, or an import that answered nothing cannot be confirmed to have imported
    nothing, :class:`CommandRefused` is raised: the command's undo group reverts the import with every other
    change, and the report says why.  A call that raises reverts the command the same way.
    """
    with Probe("the type libraries of the view", "could not be read, so nothing is imported") as probe:
        probe.value = next((lib for lib in bv.type_libraries if str(lib.name) == ref.library), None)  # bn: import-lib
    held = probe.read()
    if not held.is_found or held.value is None:
        return None
    with Probe(f"the name {ref.type_name} to import", "could not be built, so nothing is imported") as probe:
        probe.value = _qualified(ref.path)
    qualified = probe.read()
    if not qualified.is_found:
        return None
    group = _journal()
    if group is not None:  # journaled first (the view held no type of the name), so a revert can be read back
        group.types.append(_TypeChange(tuple(ref.path), "imported"))
    imported = bv.import_library_type(qualified.value, held.value)  # bn: import-type
    if imported is None:
        there = lookup_type(bv, tuple(ref.path), "type")
        if there.status == ABSENT:
            log("warn", f"{ref.type_name} could not be imported from {ref.library} (Binary Ninja imported nothing)")
            return None
        cause = (f"{ref.type_name} was imported from {ref.library}, but Binary Ninja gave no answer for the import "
                 "and the view may hold it now")
        raise CommandRefused(f"{cause}, so the import was undone; nothing was changed", cause)
    with Probe(f"the name {ref.type_name} has once imported") as probe:
        probe.value = _components(imported.name)  # bn: imported-name
    named = probe.read(lambda path: bool(path) and all(path), "is no type name")
    path = tuple(named.value) if named.is_found else tuple(ref.path)
    found_type = lookup_type(bv, path, "type")
    if found_type.status != FOUND or not _is_enum(found_type.type_obj):
        why = found_type.error if found_type.status == UNREADABLE else "it is not there as an enumeration"
        cause = f"{ref.type_name} was imported from {ref.library}, but it could not be read back ({why})"
        raise CommandRefused(f"{cause}, so the import was undone; nothing was changed", cause)
    record = _enum_record(found_type.type_obj, f"the enumeration {ref.type_name}")
    if not record.is_found:
        cause = f"{ref.type_name} was imported from {ref.library}, but its members could not be read ({record.error})"
        raise CommandRefused(f"{cause}, so the import was undone; nothing was changed", cause)
    found_id = lookup_type(bv, path, "id")
    if found_id.status != FOUND:
        why = found_id.error if found_id.status == UNREADABLE else "Binary Ninja does not list it"
        cause = f"{ref.type_name} was imported from {ref.library}, but its type id could not be read back ({why})"
        raise CommandRefused(f"{cause}, so the import was undone; nothing was changed", cause)
    return path, record.value[0], tuple(record.value[1]), found_id.type_id


# --------------------------------------------------------------------------- undo and the stored documents


def _stored_what(key_: str) -> str:
    """The stored document under ``key_`` as a report names it."""
    return "the stored equates" if key_ == STATE_KEY else f"the stored copy of the equates ({key_})"


def _stored(bv: Any, key_: str = STATE_KEY) -> Read:
    """The stored document under ``key_`` (the record by default) as read: found, absent or unreadable.

    Unreadable when ``get_metadata`` raises (whatever the exception) or answers None (which it never gives for a
    stored document).  Its own answer that nothing is stored (the default it is given) drops the record when a
    command then writes over it, so it counts only when an independent read agrees: the view's whole metadata
    (another call of Binary Ninja's core) holds no such key.  When that read fails, or holds the key, whether a
    record is stored is not known, and the answer is unreadable: nothing is written over it.
    """
    what = _stored_what(key_)
    with Probe(what) as probe:
        probe.value = bv.get_metadata(key_, _NOTHING)  # bn: metadata-get
    read = probe.read(lambda document: document is not None, "is no stored document")
    if not read.is_found or read.value is not _NOTHING:
        return read
    with Probe("the metadata of the view") as probe:
        every = bv.metadata  # bn: metadata-all
        if not isinstance(every, dict):
            raise ParseError(f"{describe_value(every)} is no mapping of the view's metadata")
        probe.value = key_ in every
    listed = probe.read()
    if not listed.is_found:
        return unreadable(what, f"whether anything is stored could not be confirmed ({listed.error})")
    if listed.value:
        why = "Binary Ninja answers that nothing is stored under the key, but lists it in the view's metadata"
        _note_failure(f"{what} could not be read", why)
        return unreadable(what, why)
    return absent(what)


def _not_as_written(bv: Any, text: Any, key_: str) -> str:
    """Why the document under ``key_`` does not read back as ``text`` (None: nothing stored), ``""`` when it does."""
    back = _stored(bv, key_)
    return "" if _reads_as(back, text) else _why_not(back, text)


def _confirm_stored(bv: Any, text: Any, key_: str = STATE_KEY) -> None:
    """Read a stored document back right after it was written (``text``) or removed (None): :class:`CommandRefused`
    when it does not read back as written (Binary Ninja ignored the change, or the read-back fails)."""
    got = _not_as_written(bv, text, key_)
    if got:
        why = f"{_stored_what(key_)} {'were removed' if text is None else 'were written'}, but {got}"
        raise CommandRefused(f"{why}, so every change was undone; nothing was changed", why)


def _put(bv: Any, key_: str, text: Any) -> None:
    """Store ``text`` under ``key_``, or remove what is stored there when ``text`` is None: the one call site of each
    write of the view's metadata."""
    if text is None:
        bv.remove_metadata(key_)  # bn: metadata-remove
    else:
        bv.store_metadata(key_, text)  # bn: metadata-store


#: What the stored equates hold once a failed command put its documents back (see :meth:`_RecordWrite.put_back`): the
#: record as it was before the command, the one the command wrote, or one that could not be told.
_BEFORE, _WRITTEN, _UNTOLD = "before", "written", "untold"


def _reads_as(back: Read, text: Any) -> bool:
    """Whether a read of a stored document (``back``) is ``text`` (None: nothing stored)."""
    return back.is_absent if text is None else back.is_found and back.value == text


def _why_not(back: Read, text: Any) -> str:
    """Why a read of a stored document (``back``) is not ``text`` (None: nothing stored)."""
    return (f"it could not be read back ({back.error})" if back.is_unreadable else
            "it is still stored" if text is None else
            "nothing is stored" if back.is_absent else "another document is stored")


@dataclass(frozen=True)
class _PutBack:
    """What putting back the documents of a failed command did: whether every one is as it was (``complete``), the
    documents left as the command wrote them (``kept``: their keys, the first written first), why the first of them
    could not be put back, and what the stored equates hold now (:data:`_BEFORE`, :data:`_WRITTEN` or
    :data:`_UNTOLD`)."""

    complete: bool
    kept: Tuple[str, ...] = ()
    problem: str = ""
    record: str = _BEFORE


class _RecordWrite:
    """The stored documents one command writes, each with the document it replaced, so they can be put back.

    Binary Ninja's undo reverts the types and the displays a command changed, never the view's metadata (its core
    keeps no undo action for it), so the stored equates are no part of a command's undo step: when the command fails
    once it wrote them, :meth:`put_back` stores again the documents it replaced (or removes one where none was
    stored), the last written first, each read back.  Every write of the stored documents goes through
    :meth:`write`.
    """

    __slots__ = ("bv", "replaced", "written")

    def __init__(self, bv: Any) -> None:
        self.bv = bv
        #: key -> the document stored there before the first write of the command (None: nothing was stored), in the
        #: order of the first writes.
        self.replaced: Dict[str, Any] = {}
        #: key -> the document the command wrote there last (None: it removed it).
        self.written: Dict[str, Any] = {}

    def write(self, key_: str, text: Any, replaced: Any) -> None:
        """Store ``text`` under ``key_`` (remove it when None), which replaces ``replaced`` (the document read there
        before, None when none is stored), and read it back (:class:`CommandRefused` when it does not read back as
        written).  The document is remembered before the call, so a write that raises is put back too."""
        self.replaced.setdefault(key_, replaced)
        self.written[key_] = text
        _put(self.bv, key_, text)
        _confirm_stored(self.bv, text, key_)

    def put_back(self) -> _PutBack:
        """Put back the documents this writer replaced, the last written first, each written and read back, and stop at
        the first one that cannot be put back so: it and every document written before it are left as the command wrote
        them, since each may be the only copy of what failed (the copy of an unreadable record is)."""
        keys = list(self.replaced)
        for index in range(len(keys) - 1, -1, -1):
            key_ = keys[index]
            text = self.replaced[key_]
            with Probe(f"{_stored_what(key_)}, to put them back as they were,", "could not be written") as probe:
                _put(self.bv, key_, text)
                probe.value = True
            written = probe.read()
            back = _stored(self.bv, key_)
            if _reads_as(back, text):
                continue
            got = written.error if not written.is_found else _why_not(back, text)
            record_at = keys.index(STATE_KEY) if STATE_KEY in keys else -1
            if record_at < 0 or record_at > index:
                record = _BEFORE  # the record was put back (or never written)
            elif record_at < index:
                record = _WRITTEN  # written before the document that could not be put back: left as written
            else:
                record = _WRITTEN if _reads_as(back, self.written[key_]) else _UNTOLD
            return _PutBack(False, tuple(keys[:index + 1]),
                            f"{_stored_what(key_)} could not be put back as they were ({got})", record)
        return _PutBack(True)

    def write_again(self, key_: str) -> str:
        """Store again the document the command wrote under ``key_``, and read it back: ``""`` when it reads back so,
        otherwise why not."""
        text = self.written.get(key_)
        with Probe(f"{_stored_what(key_)}, to store them as the command wrote them,", "could not be written") as probe:
            _put(self.bv, key_, text)
            probe.value = True
        written = probe.read()
        back = _stored(self.bv, key_)
        if _reads_as(back, text):
            return ""
        return written.error if not written.is_found else _why_not(back, text)


def _happened(exc: BaseException) -> str:
    """What ended a command, without what it led to (see :attr:`CommandRefused.why`)."""
    if isinstance(exc, CommandRefused):
        return exc.why
    if isinstance(exc, AnalysisCancelled):
        return "the command was cancelled"
    return f"the command failed ({describe_error(exc)})"


def _documents(keys: Sequence[str]) -> str:
    """The stored documents ``keys`` as a message names them."""
    names = [_stored_what(key_) for key_ in keys]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _put_back_after(writer: _RecordWrite, exc: BaseException) -> Optional[CommandRefused]:
    """Put back the documents ``writer`` replaced once ``exc`` ended a write outside an undo group (no change of the
    view goes with it): None when every one was put back (or none was written), so what ``exc`` says stands;
    otherwise the refusal that says which stay as written."""
    put = writer.put_back()
    if put.complete:
        return None
    why = f"{_happened(exc)}, and {put.problem}, so {_documents(put.kept)} stay as the command wrote them"
    return CommandRefused(f"{why}; run Show Equates Table to see what they hold now", why)


@dataclass(frozen=True)
class _TypeChange:
    """A type the open undo group changed (its journal entry): its name components, how (``defined``, ``extended``
    or ``imported``) and, for one extended, its width and the members it held before (with the values it stores,
    at its width)."""

    name: Tuple[str, ...]
    kind: str
    width: int = 0
    members: Tuple[Tuple[str, int], ...] = ()


def _describes(change: _DisplayChange, value: Tuple[int, str], record: str) -> bool:
    """Whether the stored equates of ``record`` (:data:`_BEFORE`, :data:`_WRITTEN`; :data:`_UNTOLD` when it may be
    either) describe the display ``value`` of the operand of ``change``: the one it had before is described by the
    record as it was, the one set by the record the command wrote, and each by the other one too as ``change`` says."""
    before = value == change.before and (record == _BEFORE or change.before_kept)
    after = value == change.after and (record == _WRITTEN or change.after_kept)
    return before or after


def _settling(change: _DisplayChange, record: str) -> Optional[Tuple[int, str]]:
    """The display to set at the operand of ``change`` so that the stored equates of ``record`` describe it (None
    when none is described whichever record is stored)."""
    if record == _BEFORE:
        return change.before
    if record == _WRITTEN:
        return change.after
    return change.before if change.before_kept else change.after if change.after_kept else None


class _UndoState:
    """One open undo group of a command: the stored documents it wrote (:attr:`record`) and the journal of every change
    of the view it made, each display set through :func:`_write_display` with the display it had (:attr:`displays`)
    and each type defined, extended or imported with what the view held under its name (:attr:`types`), so a
    command that fails is rolled back as one ordered, checked unit (:meth:`roll_back`)."""

    __slots__ = ("bv", "reverted", "record", "displays", "types", "rolling_back")

    def __init__(self, bv: Any) -> None:
        self.bv = bv
        self.reverted = False
        self.record = _RecordWrite(bv)
        self.displays: List[_DisplayChange] = []
        self.types: List[_TypeChange] = []
        self.rolling_back = False

    def roll_back(self, exc: BaseException, token: str, commit: Callable[[str], Any],
                  revert: Callable[[str], Any]) -> Optional[CommandRefused]:
        """Undo the command ``exc`` ended, as one ordered, checked unit, and say what stays.

        The stored documents are put back first, the last written first (:meth:`_RecordWrite.put_back`).  When every
        one is put back, Binary Ninja reverts the view; when one cannot be, it and the documents written before it stay
        as written, and the view's changes are kept (committed) so that the view and the record agree.  Then the revert
        (or the commit) is read back against the journal, whether Binary Ninja's call returned, raised or did nothing:
        each display the command set is read, and one that the record now stored does not describe is set to one it
        does (:func:`_write_display`, read back); when one cannot be, the record that describes the displays still set
        is stored again.  Each type change is read back too.  None when everything is as it was before the command and
        Binary Ninja's revert worked (what ``exc`` says stands, and it may say that nothing was changed); when the
        revert failed but everything read back as before, a :class:`CommandRefused` that says so; otherwise one that
        says which changes stay and never that nothing was changed.
        """
        self.rolling_back = True
        self.reverted = True
        why = _happened(exc)
        put = self.record.put_back()
        record = _BEFORE if put.complete else put.record
        if record == _WRITTEN:  # the documents stay as written: so do the view's changes
            with Probe("the changes of the command, to keep them with the stored equates,",
                       "could not be committed") as probe:
                commit(token)
                probe.value = True
        else:
            with Probe("the changes of the command, to undo them,", "could not be undone") as probe:
                revert(token)
                probe.value = True
        undone = probe.read()
        stays, unsettled, written_fits = self._settle(record)
        if unsettled and record == _BEFORE and STATE_KEY in self.record.written and written_fits:
            again = self.record.write_again(STATE_KEY)  # the record the command wrote describes the displays still set
            if not again:
                record = _WRITTEN
                stays, unsettled, _fits = self._settle(record)
            else:
                put = replace(put, problem=put.problem or f"the stored equates could not be stored as the command wrote "
                                                          f"them to record the displays still set ({again})")
        types_left = self._types_left(record)
        if put.complete and record == _BEFORE and not stays and not unsettled and not types_left:
            if undone.is_found:
                return None
            # every change read back as undone, though Binary Ninja's own revert failed: said, never left to a
            # generic failure
            text = (f"{why}; Binary Ninja could not undo the changes as one step ({undone.error}), so each one was set "
                    "back and read back")
            return CommandRefused(f"{text}; nothing was changed", text)
        return self._refusal(why, put, record, stays, unsettled, types_left, undone)

    def _settle(self, record: str) -> Tuple[List[_DisplayChange], List[_DisplayChange], bool]:
        """Read every display the group set back (each display once, its last change), and set each one the stored
        equates of ``record`` do not describe to one they do (:func:`_settling`, through :func:`_write_display`, read
        back): the displays that stay as the command set them, those that could not be read or set so, and whether the
        record the command wrote describes every display as it is now."""
        stays: List[_DisplayChange] = []
        unsettled: List[_DisplayChange] = []
        written_fits = True
        seen: Set[Tuple[int, int, int, int]] = set()
        for change in reversed(self.displays):
            marker = (id(change.function), change.address, change.value, change.operand)
            if marker in seen:
                continue
            seen.add(marker)
            current = read_display(change.function, change.arch, change.address, change.value, change.operand)
            value = current.value if current.is_found else None
            if value is None or not _describes(change, value, record):
                target = _settling(change, record)
                if target is not None:
                    with Probe(f"the display of the operand at {change.address:#x}, to set it as the stored equates "
                               "describe it,", "could not be set") as probe:
                        _write_display(change.function, change.arch, change.address, change.value, change.operand,
                                       None, target[0], target[1])
                        probe.value = True
                    value = target if probe.read().is_found else None
            if value is None or not _describes(change, value, record):
                unsettled.append(change)
            elif value == change.after and value != change.before:
                stays.append(change)
            written_fits = written_fits and value is not None and _describes(change, value, _WRITTEN)
        return stays, unsettled, written_fits

    def _types_left(self, record: str) -> List[str]:
        """What stays of each type change: for a record put back (:data:`_BEFORE`), the changes the revert does not
        read back as undone (a type defined or imported anew is gone, one extended holds its members as before);
        otherwise every change (the view's changes stay)."""
        left: List[str] = []
        for change in self.types:
            name = "::".join(change.name)
            if record != _BEFORE:
                left.append(f"the enumeration {name} stays {change.kind}")
                continue
            found_type = lookup_type(self.bv, change.name, "type")
            if found_type.status == UNREADABLE:
                left.append(f"whether the enumeration {name} that the command {change.kind} was undone could not be "
                            "read")
                continue
            if change.kind != "extended":
                if found_type.status == ABSENT:
                    continue
            elif found_type.status == FOUND:
                facts = _extensible(found_type.type_obj)
                if facts.is_found and facts.value.is_enum and facts.value.width == change.width and \
                        tuple((member, to_unsigned(value, change.width) if _is_int(value) else value)
                              for member, value in facts.value.members) == change.members:
                    continue
            left.append(f"the enumeration {name} stays {change.kind}")
        return left

    def _refusal(self, why: str, put: _PutBack, record: str, stays: Sequence[_DisplayChange],
                 unsettled: Sequence[_DisplayChange], types_left: Sequence[str], undone: Read) -> CommandRefused:
        """The refusal of a command whose changes could not all be undone, saying which stay."""
        parts: List[str] = []
        if stays:
            parts.append(f"the display of {render(exactly(len(stays)), 'operand')} stays as the command set it "
                         f"({_displays_where(stays)})")
        if unsettled:
            parts.append(f"the display of {render(exactly(len(unsettled)), 'operand')} could not be read or set as the "
                         f"stored equates describe it ({_displays_where(unsettled)})")
        parts += types_left
        if record == _BEFORE and put.complete:
            documents = ""
        elif record == _BEFORE:
            documents = f"{put.problem}, so {_documents(put.kept)} stay as the command wrote them"
        elif record == _WRITTEN:
            documents = (f"{put.problem}, so {_documents(put.kept or (STATE_KEY,))} stay as the command wrote them, and "
                         "so do the changes of the view, so that they agree" if put.problem else
                         "the stored equates stay as the command wrote them, and so do the changes of the view it "
                         "records, so that they agree")
        else:
            documents = f"{put.problem}, and what the stored equates hold now could not be read"
        if not undone.is_found:
            parts.append(f"Binary Ninja could not {'undo' if record != _WRITTEN else 'keep'} the changes as one step "
                         f"({undone.error})")
        stay = "; ".join(parts) if parts else "nothing else"
        if record == _BEFORE and put.complete:
            text = f"{why}, so the changes of the command were undone, except: {stay}"
        else:
            text = f"{why}; {documents}; what stays: {stay}"
        return CommandRefused(f"{text}; run Show Equates Table to see what the stored equates hold now", text)


def _displays_where(changes: Sequence[_DisplayChange]) -> str:
    """Where the displays of ``changes`` are, for a message: the first five, and how many more."""
    shown = [f"{change.address:#x} operand {change.operand}" for change in changes[:5]]
    more = len(changes) - len(shown)
    return ", ".join(shown) + (f" and {render(exactly(more))} more" if more else "")


def _undo_groups() -> List[_UndoState]:
    stack = getattr(_COLLECTING, "groups", None)
    if stack is None:
        stack = []
        _COLLECTING.groups = stack
    return stack


def _open_group(bv: Any) -> Optional[_UndoState]:
    """The innermost undo group this thread has open for ``bv`` (None when there is none)."""
    return next((group for group in reversed(_undo_groups()) if group.bv is bv), None)


def _journal() -> Optional[_UndoState]:
    """The innermost undo group this thread has open, which journals every change of the view made in it (None
    outside one, and while it rolls back: what a rollback sets is no change of the command)."""
    groups = _undo_groups()
    if not groups or groups[-1].rolling_back:
        return None
    return groups[-1]


@contextmanager
def undo_group(bv: Any) -> Iterator[_UndoState]:
    """One undo step: Binary Ninja's begin, commit and revert calls around the changes of a command.

    When the view does not have the three calls, or they cannot be read, or the undo step cannot be begun, no change
    is made: :class:`CommandRefused` is raised before anything is changed, since a failure could not be reverted.
    Every change of the view made inside is journaled (:class:`_UndoState`), and every stored document written
    through :attr:`_UndoState.record` (which :func:`save_state` and :func:`discard_unreadable_state` use) is
    remembered with the one it replaced.  When an exception leaves the group (a refusal, a failed read-back, a
    cancellation, a write that raises), or the undo step cannot be committed, the command is rolled back as one
    ordered, checked unit (:meth:`_UndoState.roll_back`: the documents put back first, then the view reverted and the
    revert read back), and when a change stays, a :class:`CommandRefused` that says which replaces the exception.
    """
    state = _UndoState(bv)
    with Probe("the undo calls of the view", "could not be read, so nothing is changed") as probe:
        probe.value = tuple(_call_of(bv, name) for name in ("begin_undo_actions", "commit_undo_actions",
                                                            "revert_undo_actions"))
    calls = probe.read()
    if not calls.is_found:
        cause = f"Binary Ninja's undo calls could not be read ({calls.error}), so a failure could not be reverted"
        raise CommandRefused(f"{cause}; nothing was changed", cause)
    begin, commit, revert = calls.value
    if not (callable(begin) and callable(commit) and callable(revert)):
        cause = "Binary Ninja gives no way to undo a change of this view, so a failure could not be reverted"
        raise CommandRefused(f"{cause}; nothing was changed", cause)
    with Probe("the undo step of the command", "could not be begun, so nothing is changed") as probe:
        probe.value = begin(False)
    token = probe.read(lambda value: isinstance(value, str) and bool(value), "is no undo step")
    if not token.is_found:
        cause = f"Binary Ninja could not begin an undo step ({token.error}), so a failure could not be reverted"
        raise CommandRefused(f"{cause}; nothing was changed", cause)
    groups = _undo_groups()
    groups.append(state)
    try:
        try:
            yield state
        except Exception as exc:
            refusal = state.roll_back(exc, token.value, commit, revert)
            if refusal is not None:
                raise refusal from exc
            raise
        with Probe("the undo step of the command", "could not be committed") as probe:
            commit(token.value)
            probe.value = True
        committed = probe.read()
        if not committed.is_found:
            why = f"Binary Ninja could not make the changes of the command one undo step ({committed.error})"
            failure = CommandRefused(f"{why}, so every change was undone; nothing was changed", why)
            raise state.roll_back(failure, token.value, commit, revert) or failure
    finally:
        if state in groups:
            groups.remove(state)


def _write_stored(bv: Any, key_: str, text: Any, replaced: Any) -> None:
    """Write a stored document through the open undo group of ``bv`` (see :class:`_RecordWrite`); outside one, the
    write puts back what it replaced itself when it fails."""
    group = _open_group(bv)
    if group is not None:
        group.record.write(key_, text, replaced)
        return
    writer = _RecordWrite(bv)
    try:
        writer.write(key_, text, replaced)
    except Exception as exc:
        replacement = _put_back_after(writer, exc)
        if replacement is not None:
            raise replacement from exc
        raise


@dataclass(frozen=True)
class Record:
    """The stored equates as one read of the view gave them (see :func:`read_record`).

    ``stored`` is the stored document (:data:`ABSENT` when none is
    recorded, :data:`UNREADABLE` when it could not be read).  ``state`` is
    the record it holds, at the base it was stored with (an empty one when
    none is recorded), or None when it could not be read or parsed;
    ``problem`` says why a read document cannot be parsed (it is corrupt).
    ``base`` is the view's image base as read.
    """

    stored: Read
    state: Optional[State]
    problem: str
    base: Read

    @property
    def corrupt(self) -> bool:
        return self.stored.is_found and self.state is None

    def placed(self) -> Read:
        """The record at the view's image base: unreadable when it is not known (the record or the base could
        not be read) or the sites cannot be moved there."""
        if self.state is None:
            return unreadable("the stored equates", self.problem or self.stored.error)
        if not self.base.is_found:
            return unreadable("the stored equates", f"the image base of the view could not be read ({self.base.error})"
                                                    ", so where the recorded sites are now is not known")
        try:
            return found(self.state.at_base(self.base.value), "the stored equates")
        except ParseError as exc:  # a site would move outside the address space
            return unreadable("the stored equates", f"they cannot be moved to the image base: {exc}")


def read_record(bv: Any) -> Record:
    """The stored equates, read once (the document and the image base) and parsed (see :class:`Record`)."""
    stored = _stored(bv)
    base = image_base(bv)
    state: Optional[State] = None
    problem = ""
    if stored.is_found:
        try:
            state = State.from_json(stored.value)
        except ParseError as exc:
            problem = str(exc)
    elif stored.is_absent:
        state = State()
    return Record(stored, state, problem, base)


def resolve_type_ids(bv: Any, state: State, cancelled: Cancelled = None) -> State:
    """``state`` with every equate that has no type id yet (one of a format-1 record, which names its enumeration
    only) decided from the displays read at its sites (:func:`bind_equate`, never from the type that has the
    recorded name now): bound to the type id of the one enumeration that shows its name there, marked as shown
    nowhere (:attr:`.core.state.Equate.nowhere`) when every display that decides its sites was read and none shows
    it, or left unknown with why (:attr:`.core.state.Equate.untold`)."""
    ids: Dict[str, str] = {}
    nowhere: Set[str] = set()
    untold: Dict[str, str] = {}
    checked = 0  # sites read so far: the cancellation check every 256 sites spans every equate
    for equate in state.equates:
        if not equate.type_id:
            sights: List[SiteSight] = []
            for site in equate.sites:
                checked += 1
                _poll(cancelled, checked, "reading the recorded displays")
                sights.append(_sight(bv, site))
            binding = bind_equate(bv, equate, sights)
            if binding.status == BOUND and len(binding.type_id) <= state_mod.MAX_TEXT:
                ids[equate.key] = binding.type_id
            elif binding.status == NOWHERE:
                nowhere.add(equate.key)
            else:
                untold[equate.key] = binding.why or "its type id could not be told"
    if not ids and not nowhere and not untold:
        return state
    return state.with_type_ids(ids, nowhere, untold)


def bind_equate(bv: Any, equate: Equate, sights: Sequence["SiteSight"],
                states: Optional[Dict[str, Read]] = None) -> EquateBinding:
    """How the displays read at the sites of ``equate`` (``sights``, one per site, see :func:`_sight`) bind it, by
    :func:`.core.policy.equate_binding`: each enumeration a display shows is read once, by its type id (kept in
    ``states``, which the caller may pass to decide on the same reads), and how it stands to the equate's name at the
    site's value, and whether it holds a member of that name at all, is what decides (a type no longer there holds
    none)."""
    if equate.type_id:
        return EquateBinding(BOUND, equate.type_id)
    states = {} if states is None else states  # each enumeration a display shows is read once, by its type id
    seen: List[SeenSite] = []
    for sight in sights:
        site = sight.site
        value = to_unsigned(site.value, equate.width) if equate.width in VALID_WIDTHS else site.value
        displays: List[SeenDisplay] = []
        for _facts, holds, display in sight.displays:
            standing: Optional[str] = None
            named: Optional[bool] = None
            gone = False
            if display.is_found and display.value[0] == _ENUM and display.value[1]:
                type_id = display.value[1]
                if type_id not in states:
                    states[type_id] = _enum_state(bv, type_id)
                state = states[type_id]
                read = _standing_of(state, equate.name, value, equate.width)
                standing = (LACKS if read.is_absent or read.value == ANOTHER_TYPE else
                            read.value if read.is_found else None)
                gone = state.is_absent or (state.is_found and state.value == ANOTHER_TYPE)
                if gone:
                    named = False  # no enumeration has the id now: it holds no member
                elif state.is_found:
                    named = any(held == equate.name for held, _held_value in state.value[1])
            displays.append(SeenDisplay(holds, display.value if display.is_found else None, standing, named, gone))
        listing = sight.listing.value if sight.listing.is_found else None
        seen.append(SeenSite(tuple(displays), listing.complete if listing is not None else None,
                             sight.listing.is_found, site.function is None))
    return equate_binding(seen, _ENUM)


def current_names(bv: Any, state: State) -> Dict[str, str]:
    """Equate key -> the name the enumeration of the equate has now, for every equate whose enumeration was renamed
    since it was recorded (read by the type id the record holds; a rename keeps it).  The names are for reports
    only: an equate is tied to its enumeration by the type id.  One whose name cannot be read is left out (the
    report shows the recorded name)."""
    renamed: Dict[str, str] = {}
    for equate in state.equates:
        if equate.type_id:
            named = lookup_type(bv, equate.type_id, "name")
            if named.status == FOUND and "::".join(named.path) != equate.enum_type:
                renamed[equate.key] = "::".join(named.path)
    return renamed


def load_record(bv: Any) -> Read:
    """The stored state at the current image base, for a command that may change it: found, or unreadable with a
    message that says why nothing will be changed (the stored state cannot be read or parsed, or the image base
    cannot be read, so where the recorded sites are would not be known).  Equates without a type id have it
    looked up (:func:`resolve_type_ids`)."""
    record = read_record(bv)
    if record.stored.is_unreadable:
        return unreadable("the stored equates", f"could not read the stored equates, so nothing was changed: "
                                                f"{record.stored.error}")
    if record.state is None:
        return unreadable("the stored equates", (
            f"the stored equates cannot be read ({record.problem}), so nothing was changed; if a newer version of this "
            f"plugin wrote them, update it, otherwise Remove Equate... offers to discard them (a copy is kept under "
            f"{STATE_BACKUP_KEY})"))
    placed = record.placed()
    if not placed.is_found:
        return unreadable("the stored equates", f"{placed.error}; nothing was changed")
    return found(resolve_type_ids(bv, placed.value), "the stored equates")


def load_state(bv: Any, strict: bool) -> State:
    """The stored state at the current image base.

    ``strict`` (before a change) raises :class:`CommandRefused` when the stored state cannot be read or parsed,
    or the image base cannot be read (where the recorded sites are would not be known), so it is never
    overwritten (see :func:`load_record`); otherwise (for ranking only) such a state is logged and the record
    as stored, or an empty one, is returned.
    """
    if strict:
        loaded = load_record(bv)
        if not loaded.is_found:  # the message says why and what it led to; the cause alone is what happened
            raise CommandRefused(loaded.error, "the stored equates could not be loaded")
        return loaded.value
    record = read_record(bv)
    if record.state is None:
        log("warn", f"the stored equates could not be read, so recently used families and imported headers do not "
                    f"rank: {record.problem or record.stored.error}")
        return State().at_base(record.base.value) if record.base.is_found else State()
    placed = record.placed()
    return placed.value if placed.is_found else record.state


def discard_unreadable_state(bv: Any, expected: Optional[str] = None) -> bool:
    """Remove a stored state that cannot be parsed, keeping a copy under :data:`STATE_BACKUP_KEY`.

    Only a document that was read and is corrupt is removed, and when
    ``expected`` (the text judged corrupt before the user agreed) is given,
    only while the stored text is still exactly that one; a document that
    could not be read is never removed.  What is stored under the copy's key
    is read first (it is put back when the discard fails; when it cannot be
    read, nothing is discarded: :class:`CommandRefused`).  The copy and the
    removal are made in one undo group through its record writer, and each is
    read back (:func:`_confirm_stored`): when one does not read back as made,
    both documents are put back as they were (:class:`CommandRefused`, see
    :func:`undo_group`).
    """
    record = read_record(bv)
    if not record.corrupt or (expected is not None and record.stored.value != expected):
        return False
    copy = _stored(bv, STATE_BACKUP_KEY)
    if copy.is_unreadable:
        cause = (f"{_stored_what(STATE_BACKUP_KEY)} could not be read ({copy.error}), so it could not be put back if "
                 "the discard failed")
        raise CommandRefused(f"{cause}; nothing was changed", cause)
    with undo_group(bv) as group:
        group.record.write(STATE_BACKUP_KEY, record.stored.value, copy.value if copy.is_found else None)
        group.record.write(STATE_KEY, None, record.stored.value)
    return True


def save_state(bv: Any, state: State) -> State:
    """Store ``state`` at the view's image base (remove the record when it is empty), while the stored record is
    still the one ``state`` was computed from.

    The stored record is read again first and compared with the one ``state``
    comes from (:attr:`.core.state.State.origin`: the text it was read from,
    None when none was stored): when it changed (another command or a script
    wrote it) or cannot be read (also when the answer that none is stored is
    not confirmed, see :func:`_stored`), :class:`CommandRefused` is raised and
    nothing is stored.  A state whose text :func:`load_state` would refuse as
    too long raises :class:`~.core.state.StateTooLarge` before anything is
    stored, and an image base that cannot be read raises
    :class:`CommandRefused` (the sites would be stored where they are not).
    The record is written through the record writer of the open undo group
    (:class:`_RecordWrite`), which remembers the record it replaces, and read
    back once it is written or removed (:func:`_confirm_stored`): one that
    does not read back as written raises :class:`CommandRefused`, and the
    record it replaced is put back (Binary Ninja's undo does not revert it)
    with every other change of the command reverted.  Returns the state as
    stored (at the image base, remembering the stored text).
    """
    current = _stored(bv)
    if current.is_unreadable:
        cause = f"the stored equates could not be read again before they were written ({current.error})"
        raise CommandRefused(f"{cause}, so nothing was changed", cause)
    if (current.is_absent and state.origin is not None) or (current.is_found and current.value != state.origin):
        cause = "the stored equates changed while the command ran (another command or a script wrote them)"
        raise CommandRefused(f"{cause}, so nothing was changed; run the command again", cause)
    replaced = current.value if current.is_found else None
    if not state:
        if current.is_found:
            _write_stored(bv, STATE_KEY, None, replaced)
        return replace(state, origin=None)
    base = image_base(bv)
    if not base.is_found:
        cause = f"the image base of the view could not be read ({base.error}), so the equates could not be recorded"
        raise CommandRefused(f"{cause}; nothing was changed", cause)
    placed = state.at_base(base.value)
    text = placed.stored_json()
    _write_stored(bv, STATE_KEY, text, replaced)
    return replace(placed, origin=text)


# --------------------------------------------------------------------------- scans


@dataclass
class ScanGaps:
    """What the reads that found the operands of a scope could not read, so operands there may be missing.

    Every source of target operands writes into it: :func:`all_functions` (``listing``: the view's functions
    could not all be listed), :func:`scan_functions` and :func:`functions_in_range` (``functions``: functions
    whose instructions or address ranges could not be read, left out whole; ``lines``: lines read only in
    part or not usable, each counted once), :func:`sites_at` (``cursor_listing``: the functions containing the
    cursor's address could not be listed, or not confirmed whole; ``cursor``: functions whose code there could be
    read only in part) and :func:`apply_equate` (``unidentified``: operands of functions that could not be told
    apart, since their start or architecture could not be read or another function has the same ones, which
    cannot be recorded).  While none of them is set the scope was read
    in full, so its counts are exact unless the scan was truncated; otherwise :meth:`reasons` make them lower
    bounds and :meth:`problem` is listed in the report.  Each of its own counts is a lower bound too when the
    walk it was counted over did not finish (see :meth:`counts`): ``stopped`` says that :func:`scan_functions`
    stopped at its limit of matching operands, so the functions after it were not read (it is no gap itself: the
    scan's own outcome says it stopped).
    """

    functions: int = 0
    lines: int = 0
    listing: bool = False
    cursor: int = 0
    cursor_listing: bool = False
    unidentified: Count = field(default_factory=lambda: exactly(0))
    stopped: bool = False
    #: some of the ``unidentified`` operands are of functions that share their start and architecture with another
    shared: bool = False
    #: ``(function identity, address)`` of the code at the cursor that could be read only in part: an operand there
    #: may have a display (its IL token's) that was not found
    partial: FrozenSet[Tuple[Any, int]] = frozenset()

    def __bool__(self) -> bool:
        return bool(self.functions or self.lines or self.listing or self.cursor or self.cursor_listing or
                    self.unidentified.value or self.unidentified.lower_bound)

    def counts(self) -> Tuple[Count, Count, Count]:
        """The counts of functions, lines and cursor functions that could not be read in full: each a lower bound
        when the walk it was counted over did not finish (the function list broke off, or the scan stopped at its
        limit, so the functions after it were not read either and their lines not counted; a function left out
        whole holds lines too)."""
        walk = tuple(reason for reason, cut in (
            ("the list of functions broke off, so the functions it left out were not read either", self.listing),
            ("the scan stopped at its limit, so the functions after it were not read", self.stopped)) if cut)
        lines = walk + (("a function that could not be read holds lines that were not counted",)
                        if self.functions else ())
        return count_of(self.functions, walk), count_of(self.lines, lines), exactly(self.cursor)

    def reasons(self) -> Tuple[str, ...]:
        """What was not read, one text per kind (empty when nothing was left out); every count through render."""
        functions, lines, cursor = self.counts()
        parts = []
        if self.listing:
            parts.append("the list of functions could not be read in full")
        if self.functions:
            parts.append(f"{render(functions, 'function')} could not be read")
        if self.lines:
            parts.append(f"{render(lines, 'instruction line')} could be read only in part")
        if self.cursor_listing:
            parts.append("the functions containing the cursor's address could not be listed in full")
        if self.cursor:
            parts.append(f"the code at the cursor's address could be read only in part in "
                         f"{render(cursor, 'function')}")
        if self.unidentified.value or self.unidentified.lower_bound:
            parts.append(f"{render(self.unidentified, 'operand')} of functions whose start or architecture "
                         f"could not be read{' or is shared with another function' if self.shared else ''} could "
                         "not be told apart or recorded")
        return tuple(parts)

    def what(self) -> str:
        """What was not read, as text (empty when nothing was left out)."""
        parts = list(self.reasons())
        if len(parts) < 2:
            return "".join(parts)
        return ", ".join(parts[:-1]) + " and " + parts[-1]

    def problem(self) -> str:
        """One problem line for a report (empty when nothing was left out)."""
        return f"{self.what()}, so matching operands there were not found and not changed" if self else ""

    def merged(self, other: "ScanGaps") -> "ScanGaps":
        """These gaps and ``other``'s together (the gaps of two reads of one scope)."""
        return ScanGaps(self.functions + other.functions, self.lines + other.lines, self.listing or other.listing,
                        self.cursor + other.cursor, self.cursor_listing or other.cursor_listing,
                        self.unidentified + other.unidentified, self.stopped or other.stopped,
                        self.shared or other.shared, self.partial | other.partial)


def _function_lines(function: Any) -> Iterator[Tuple[int, List[Token], bool]]:
    """``(address, tokens, partial)`` of every instruction line of ``function`` (read on behalf of the caller's
    probe).

    ``partial`` is True for a line read only in part (more tokens than are
    read, a token that cannot be read, or no token at all); :func:`.core.sites.scan`
    counts each line within range once.  An instruction whose address is no
    int, or whose pair has a part missing, is no answer Binary Ninja gives:
    it raises, so the caller leaves the function out whole.
    """
    for entry in function.instructions:  # bn: function-instructions
        raw_tokens, address = entry
        if not _is_int(address):
            raise ParseError(f"an instruction address is {describe_value(address)}")
        tokens, cut, unread = _tokens_and_cut(raw_tokens)
        yield address, tokens, cut or unread


def scan_functions(bv: Any, functions: Sequence[Any], value: Optional[int],
                   in_range: Optional[Callable[[int], bool]] = None, progress: Progress = None,
                   cancelled: Cancelled = None, max_sites: int = MAX_SITES,
                   gaps: Optional[ScanGaps] = None, info: Optional[ViewInfo] = None) -> Tuple[List[FuncSite], bool]:
    """Integer operands that ``value`` names (all when None) in ``functions``; True when the cap stopped it.

    ``functions`` are functions or :class:`FunctionFacts` (a function is read once per command: see
    :func:`function_facts`).  ``gaps`` (when given) is told what could not be read (see :class:`ScanGaps`): a
    function whose instructions Binary Ninja cannot give (or gives none of: every function has one) is left out
    whole and counted, and a line is read up to its first :data:`.core.sites.MAX_TOKENS` tokens, without the ones
    it cannot read; so is a line whose operand widths depend on an address size that could not be read.  ``info``
    is the view's facts as the command read them.
    """
    info = info if info is not None else view_info(bv)
    address_size = info.address_size.value if info.address_size.is_found else None
    found_sites: List[FuncSite] = []
    for index, function in enumerate(functions):
        if cancelled is not None and cancelled():
            raise AnalysisCancelled("cancelled while scanning functions")
        if progress is not None:
            progress(f"scanning function {index + 1} of {len(functions)}")
        facts = function_facts(function)
        with Probe(f"the instructions of the function at {facts.where()}",
                   "could not be read, so it is left out") as probe:
            scanned = scan(_function_lines(facts.function), value, in_range, max_sites - len(found_sites),
                           cancelled, 4, address_size)
            if not scanned.seen:  # every function has an instruction: none is an answer Binary Ninja never gives
                raise ParseError("Binary Ninja gave no instruction of the function")
            probe.value = scanned
        result = probe.read()
        if not result.is_found:
            if gaps is not None:
                gaps.functions += 1
            continue
        if gaps is not None:
            gaps.lines += result.value.skipped
        found_sites.extend(FuncSite(facts, site, "", "disassembly") for site in result.value.sites)
        if result.value.truncated:  # the functions after this one are not read: the gaps' counts are lower bounds
            if gaps is not None:
                gaps.stopped = True
            return found_sites, True
    return found_sites, False


def all_functions(bv: Any, gaps: Optional[ScanGaps] = None) -> List[Any]:
    """Every function of the view.

    When Binary Ninja cannot list them, or stops part way, the functions
    listed so far are returned and ``gaps.listing`` is set (when ``gaps`` is
    given), so the caller's counts become lower bounds and its report says so.
    """
    listed: List[Any] = []
    with Probe("the functions of the view", "could not all be listed") as probe:
        functions = bv.functions  # bn: view-functions
        if functions is None:
            raise ParseError("None is no list of functions")
        for function in functions:
            listed.append(function)
        probe.value = True
    if not probe.read().is_found and gaps is not None:
        gaps.listing = True
    return listed


def functions_in_range(bv: Any, start: int, length: int, cancelled: Cancelled = None,
                       gaps: Optional[ScanGaps] = None, functions: Optional[Sequence[Any]] = None
                       ) -> List[FunctionFacts]:
    """The functions with code in ``[start, start + length)``, as :class:`FunctionFacts`.

    ``functions`` are the view's functions as the command listed them (listed here when not given, see
    :func:`all_functions`).  ``gaps`` (when given) is told what could not be read: a failure to list the
    functions, and each function whose address ranges Binary Ninja cannot give (``gaps.functions``; whether it
    has code in the range is unknown, so it is left out and counted; every function has at least one range, so
    none is unknown too).
    """
    end = start + max(0, length)
    listed = functions if functions is not None else all_functions(bv, gaps)
    found_functions: List[FunctionFacts] = []
    for count, function in enumerate(listed):
        _poll(cancelled, count, "finding the functions of the selection")
        facts = function_facts(function)
        with Probe(f"the address ranges of the function at {facts.where()}") as probe:
            ranges = list(facts.function.address_ranges)  # bn: function-ranges
            if not ranges:
                raise ParseError("a function has no address range")
            probe.value = any(r.start < end and r.end > start for r in ranges)  # bn: range-bounds
        inside = probe.read()
        if not inside.is_found:
            if gaps is not None:
                gaps.functions += 1
            continue
        if inside.value:
            found_functions.append(facts)
    return found_functions


# --------------------------------------------------------------------------- applying and removing


def _our_types(state: State) -> Set[str]:
    return {equate.enum_type for equate in state.equates}


def _family_of(candidate: Candidate) -> str:
    return candidate.family.name


EnumTarget = Union[None, Tuple[str, ...], EnumRef]


def _enum_for(bv: Any, candidate: Candidate, refs: Dict[str, EnumRef], width: int, member_value: int,
              errors: List[str], recorded: Collection[str] = (), names: Optional[TypeNames] = None
              ) -> Tuple[Optional[EnumPlan], EnumTarget]:
    """Which enumeration shows ``candidate`` for ``width``-byte operands of ``member_value``; changes nothing.

    Returns ``(plan, None)`` for a family enumeration to define or extend,
    ``(None, name components)`` for an enumeration already in the view, or
    ``(None, ref)`` for a type-library enumeration to import (its width and
    members are known from the index, so the decision needs no import).  An
    enumeration of the view, a header or a type library is used only when
    no other of its members has the value: ``member_value`` is not in
    :attr:`EnumRef.aliased`, which the index took from the whole member list
    (a member whose name the corpus leaves out still counts).  Binary Ninja's
    enumeration display shows one member per value, so otherwise the family
    enumeration is planned, through :func:`type_lookup` (see
    :func:`.core.enumplan.plan_family_enum`: an enumeration of the view is
    never given a new name for a value one of its members holds; ``recorded``
    are the enumeration names of the recorded equates, which are never taken
    for free, and ``names`` the view's listing of its types, against which a
    free name is confirmed).  Whether the chosen enumeration shows the name is
    read once in the command (:class:`_Enumerations`), and decides everything
    of that width (see :func:`apply_equate`).
    """
    ref = refs.get(candidate.family.id)
    if ref is not None and candidate.source in ("view", "header", "typelib") and ref.width == width and \
            to_unsigned(candidate.value, width) == member_value and member_value not in ref.aliased:
        return None, (ref if candidate.source == "typelib" else ref.path)
    plan = plan_family_enum(type_lookup(bv, recorded, names), _family_of(candidate), width,
                            [(candidate.name, member_value)])
    return plan, None


def _choice_name(plan: Optional[EnumPlan], target: EnumTarget) -> str:
    """The type name of the chosen enumeration as it is before any change."""
    if plan is not None:
        return plan.type_name
    if isinstance(target, EnumRef):
        return "::".join(target.path)
    return "::".join(target) if target else ""


def _known_type_id(bv: Any, plan: Optional[EnumPlan], target: EnumTarget) -> TypeRead:
    """The type id the chosen enumeration has before anything is changed (see :func:`lookup_type`).

    :data:`ABSENT` when it does not exist yet (a family enumeration the plan
    creates, or a type-library one the view does not hold); :data:`UNREADABLE`
    when Binary Ninja cannot say, and then nothing is made at that width (each
    operand is still counted by what its own display shows).
    """
    if plan is not None:
        return TypeRead(ABSENT) if plan.create else lookup_type(bv, (plan.type_name,), "id")
    path = target.path if isinstance(target, EnumRef) else target
    return lookup_type(bv, tuple(path), "id") if path else TypeRead(ABSENT)


def _enum_of(found_type: TypeRead, what: str) -> Read:
    """``(width, members)`` of the enumeration a type lookup gave: :data:`ABSENT` when there is no such type (as
    :func:`lookup_type` confirmed) or it is another type, :data:`UNREADABLE` when it, or its members, could not be
    read."""
    if found_type.status == UNREADABLE:
        return unreadable(what, found_type.error)
    if found_type.status == ABSENT or not _is_enum(found_type.type_obj):
        return absent(what)
    return _enum_record(found_type.type_obj, what)


def _enum_by_id(bv: Any, type_id: str) -> Read:
    """``(width, members)`` of the enumeration with the type id ``type_id`` as it is now (a display points to its
    enumeration by type id, which a rename keeps): :data:`ABSENT` when no type has the id (confirmed by name and by
    type) or it is another type now, :data:`UNREADABLE` when it, or its members, could not be read."""
    return _enum_of(lookup_type(bv, type_id, "type_by_id"), f"the enumeration with the id {type_id}")


#: How a type stands to a name when the type with the id is no enumeration now (it shows no member of it).
ANOTHER_TYPE = "another type"


def _enum_state(bv: Any, type_id: str) -> Read:
    """The enumeration with the type id ``type_id`` as it is now: ``(width, members)`` (members as a tuple, with the
    values the corpus keeps); :data:`ANOTHER_TYPE` when the type with the id is no enumeration now; absent when no
    type has the id (confirmed by name and by type), unreadable when it, or its members, could not be read."""
    found_type = lookup_type(bv, type_id, "type_by_id")
    what = f"the enumeration with the id {type_id}"
    if found_type.status == FOUND and not _is_enum(found_type.type_obj):
        return found(ANOTHER_TYPE, what)
    current = _enum_of(found_type, what)
    return current.map(lambda record: (record[0], tuple(record[1])))


def _standing_of(state: Read, name: str, value: int, width: int) -> Read:
    """How an enumeration, as one read of it gave it (:func:`_enum_state`), stands to ``name`` for the ``width``-byte
    ``value`` (:data:`~.core.policy.SHOWS`, :data:`~.core.policy.LACKS`, :data:`~.core.policy.ALIASED` or
    :data:`~.core.policy.OTHER_WIDTH`, see :func:`.core.policy.shows_alone`, or :data:`ANOTHER_TYPE`); absent or
    unreadable as the read was."""
    if not state.is_found or state.value == ANOTHER_TYPE:
        return state
    found_width, members = state.value
    return found(shows_alone(found_width, members, name, value, width), state.source)


def _shows_by_id(bv: Any, type_id: str, name: str, value: int, width: int) -> Read:
    """How the enumeration with the type id ``type_id``, as it is now, stands to ``name`` for the ``width``-byte
    ``value`` (see :func:`_standing_of`); absent when no type has the id, unreadable when it cannot be read."""
    return _standing_of(_enum_state(bv, type_id), name, value, width)


def _standing(bv: Any, type_id: str, name: str, value: int, width: int) -> Read:
    """How the chosen enumeration of a Name Constant (``type_id``, ``""`` when it does not exist yet) stands to
    ``name`` for the ``width``-byte ``value`` (see :class:`_Enumerations`, which reads it once per command)."""
    if not type_id:
        return absent("the chosen enumeration")
    return _shows_by_id(bv, type_id, name, value, width)


class _Enumerations:
    """The enumerations one Name Constant decides on, each kept as the read it was decided on (by type id).

    Each enumeration is read once, the first time the command needs it: the chosen enumeration of an operand width
    once the operands of that width are read (:meth:`standing`), unless an operand read earlier (of another width)
    shows it, and every other enumeration when an operand's display shows it.  That one read decides every verdict
    and every use of it.  An enumeration the command made or changed is read again once it is (the read the final
    verdicts decide on, :meth:`changed`).  Once every display is set, each enumeration an operand is counted as
    showing the name through is read back (:meth:`confirm`): it must be exactly as it was read when it was decided
    on, and show the name alone, or the command is refused and every change reverted.
    """

    def __init__(self, bv: Any) -> None:
        self.bv = bv
        self._reads: Dict[str, Read] = {}

    def state(self, type_id: str) -> Read:
        if type_id not in self._reads:
            self._reads[type_id] = _enum_state(self.bv, type_id)
        return self._reads[type_id]

    def standing(self, type_id: str, name: str, value: int, width: int) -> Read:
        if not type_id:
            return absent("the chosen enumeration")
        return _standing_of(self.state(type_id), name, value, width)

    def changed(self, type_id: str) -> None:
        """``type_id`` was made or changed by the command: it is decided on as it is read now."""
        self._reads[type_id] = _enum_state(self.bv, type_id)

    def confirm(self, type_id: str, type_name: str, candidate: Candidate, member_value: int, width: int) -> None:
        """Read the enumeration back once every display is set: :class:`CommandRefused` when it is no longer as it
        was decided on, or does not show the name alone (the user may have edited it while the command ran)."""
        fresh = _enum_state(self.bv, type_id)
        decided = self._reads.get(type_id)
        after = _standing_of(fresh, candidate.name, member_value, width)
        if decided is not None and (fresh.status, fresh.value) == (decided.status, decided.value) and \
                _tri(after) is True:
            return
        if not type_name:  # an enumeration the command found an operand showing: named if its name can be read
            named = lookup_type(self.bv, type_id, "name")
            type_name = "::".join(named.path) if named.status == FOUND else ""
        subject = f"the enumeration {type_name}" if type_name else f"the enumeration with the type id {type_id}"
        if after.is_unreadable:
            why = f"{subject} could not be read"
        elif after.is_absent or after.value == ANOTHER_TYPE:
            why = f"{subject} is no longer in the view"
        elif _tri(after) is not True:
            why = f"{subject} {_not_shown_why(after.value, candidate.name, width) or f'does not show {candidate.name}'}"
        else:
            why = f"{subject} is not as it was when the command decided on it"
        cause = f"{why} once the displays were set (it changed while the command ran)"
        raise CommandRefused(f"{cause}, so every change was undone; nothing was changed", cause)


def _tri(read: Read) -> Optional[bool]:
    """A read of how an enumeration stands to a name as an answer of "does it show the name": True when it shows
    it alone, False when it lacks it or is gone, None when that cannot be told (unreadable, another member holds
    the value too, or it holds the name at another width than the operand, so what the display shows is not
    known)."""
    if read.is_absent:
        return False
    if not read.is_found or read.value in (ALIASED, OTHER_WIDTH):
        return None
    return read.value == SHOWS


def _not_shown_why(standing: str, name: str, width: int) -> str:
    """Why an enumeration whose standing to ``name`` is ``standing`` (see :func:`.core.policy.shows_alone`) does not
    show it alone for a ``width``-byte operand (``""`` when it does)."""
    if standing in (LACKS, OTHER_WIDTH):
        return f"does not hold {name} as a {8 * width}-bit value"
    if standing == ALIASED:
        return f"holds the value of {name} under another name too, so it could show that name"
    return ""


def _standing_problem(type_name: str, where: str, standing: Read, candidate: Candidate, width: int) -> str:
    """Why the enumeration ``type_name`` (``where`` it is: ``in the view``) does not show ``candidate`` alone, from
    the read of its standing (see :class:`_Enumerations`); ``""`` when it does."""
    if standing.is_unreadable:  # the log says why
        return f"the enumeration {type_name} could not be read"
    if standing.is_absent or standing.value == ANOTHER_TYPE:
        return f"the enumeration {type_name} is no longer in the view"
    why = _not_shown_why(standing.value, candidate.name, width)
    return f"{type_name} {where} {why}" if why else ""


def _not_shown(type_name: str, where: str, current: Tuple[int, Sequence[Tuple[str, int]]], candidate: Candidate,
               width: int, member_value: int) -> str:
    """Why an enumeration, as it is in the view now, does not show ``candidate`` alone for ``width``-byte
    ``member_value`` (:func:`.core.policy.shows_alone`), or ``""`` when it does.  ``where`` tells where the type is
    (``in the view``, ``as imported from <library>``)."""
    why = _not_shown_why(shows_alone(current[0], current[1], candidate.name, member_value, width), candidate.name,
                         width)
    return f"{type_name} {where} {why}" if why else ""


def _view_enum_problem(type_name: str, read: Read) -> str:
    if read.is_absent:
        return f"the enumeration {type_name} is no longer in the view; nothing was applied for it"
    return f"the enumeration {type_name} could not be read; nothing was applied for it"


def _materialize(bv: Any, candidate: Candidate, plan: Optional[EnumPlan], target: EnumTarget, known: TypeRead,
                 standing: Read, width: int, member_value: int, errors: List[str], progress: Progress,
                 recorded: Collection[str] = ()) -> Optional[Tuple[str, str, bool]]:
    """Define, extend or import the chosen enumeration: ``(type name, type id, whether it was created, extended or
    imported)``, from what the change did as read back (an extension that found the member there already changed
    nothing).

    None when nothing was changed and the enumeration cannot be used (a problem line says why).  ``known`` is
    the chosen enumeration's type id as read before the operands were (see :func:`_known_type_id`; never
    unreadable here), and ``standing`` how it stands to the name, on the one read of it the command makes
    (:meth:`_Enumerations.standing`): every branch decides on that one answer.  A family enumeration reused as it
    is is used only while it shows the name alone; one to extend only while it does not hold the value under
    another name or at another width; it is defined or extended by :func:`define_enums` (checked again on a fresh
    read, the new member appended to a copy of it as the view holds it; one that is no longer as planned raises
    :class:`EnumChanged`, before anything is defined, and a read-back that does not confirm the change, or does
    not show the name alone, raises :class:`CommandRefused`).  An enumeration of the view, a header or a type
    library the view holds is used only while it shows the name alone.  A type-library enumeration is imported
    only when the view holds no type of its name (``known`` :data:`ABSENT`): one the view holds already (imported
    before, and perhaps edited since) is used as the view holds it, so an import never redefines a type the
    view's displays may show.  An import that could not be read back, or does not show the name alone, raises
    :class:`CommandRefused` (see :func:`import_library_enum`).
    """
    if plan is not None:
        if not plan.changes:  # reused as it is: only while it shows the name alone, on the one read of the width
            why = _standing_problem(plan.type_name, "in the view", standing, candidate, width)
            if why:
                errors.append(f"{why}; nothing was applied for it")
                return None
            return plan.type_name, known.type_id, False
        if not plan.create and (not standing.is_found or standing.value not in (LACKS, SHOWS)):
            errors.append(f"{_standing_problem(plan.type_name, 'in the view', standing, candidate, width)}; nothing "
                          "was applied for it")
            return None
        defined = define_enums(bv, [plan], progress, recorded=recorded, shows=(candidate.name, member_value, width))
        change = defined[plan.type_name]
        return plan.type_name, change.type_id, change.changed
    if isinstance(target, EnumRef) and known.status == ABSENT:
        got = import_library_enum(bv, target)
        if got is None:
            errors.append(f"{target.type_name} could not be imported from {target.library}; nothing was applied "
                          "for it")
            return None
        path, imported_width, members, type_id = got
        type_name = "::".join(path)
        why = _not_shown(type_name, f"as imported from {target.library}", (imported_width, list(members)), candidate,
                         width, member_value)
        if why:  # the import does not do what it was made for: it is undone with every change of the command
            raise CommandRefused(f"{why}, so the import was undone; nothing was changed", why)
        return type_name, type_id, True
    path = tuple(target.path) if isinstance(target, EnumRef) else tuple(target) if target else ()
    type_name = "::".join(path)
    if known.status != FOUND:
        errors.append(_view_enum_problem(type_name, absent(type_name)))
        return None
    why = _standing_problem(type_name, "in the view", standing, candidate, width)
    if why and isinstance(target, EnumRef) and standing.is_found and standing.value == ANOTHER_TYPE:
        why = f"the view holds another type named {type_name}, so it was not imported from {target.library}"
    if why:
        errors.append(f"{why}; nothing was applied for it")
        return None
    return type_name, known.type_id, False


def _unrecordable(type_name: str, type_id: str) -> str:
    """Why the record cannot hold an equate of the enumeration ``type_name`` whose type id is ``type_id`` (``""``
    when it can): a name or a type id longer than :data:`.core.state.MAX_TEXT` (Binary Ninja builds both from the
    full qualified name of a PDB, DWARF or demangled type)."""
    if len(type_name) > state_mod.MAX_TEXT:
        return f"the enumeration name is longer than {state_mod.MAX_TEXT} characters and cannot be recorded"
    if len(type_id) > state_mod.MAX_TEXT:
        return (f"the type id of the enumeration {type_name} is longer than {state_mod.MAX_TEXT} characters and "
                "cannot be recorded")
    return ""


def _operands(count: int) -> Tuple[str, str, str]:
    """``(N operands, verb s/no s, it was/they were)`` for ``count`` operands, the count through render."""
    one = count == 1
    return render(exactly(count), "operand"), ("shows" if one else "show"), ("it was" if one else "they were")


def _type_id_too_long(count: int) -> str:
    """The problem line for ``count`` operands whose current enumeration display the record cannot hold."""
    operands, shows, left = _operands(count)
    return (f"{operands} {shows} an enumeration whose type id is longer than {state_mod.MAX_TEXT} characters, which "
            f"the record cannot hold; {left} left unchanged")


def _display_unreadable(count: int) -> str:
    """The problem line for ``count`` operands whose current display Binary Ninja could not give."""
    operands, _shows, left = _operands(count)
    return f"the current display of {operands} could not be read, so {left} left unchanged"


def _shown_unknown(count: int) -> str:
    """The problem line for ``count`` operands of which whether they show the name already could not be told."""
    operands, _shows, left = _operands(count)
    one = count == 1
    return (f"whether {operands} already {'shows' if one else 'show'} the name could not be told "
            f"({'its enumeration' if one else 'their enumerations'} could not be read, "
            f"{'holds' if one else 'hold'} the value under another name too, or {'holds' if one else 'hold'} the "
            f"name at another width), so {left} left unchanged")


def _ours_unknown(count: int) -> str:
    """The problem line for ``count`` operands the record holds under an equate whose enumeration's type id is not
    known, so whether their display is one this plugin set could not be told (:func:`.core.policy.is_ours`)."""
    operands, _shows, left = _operands(count)
    return (f"whether the display of {operands} is one this plugin set could not be told (the record holds "
            f"{'it' if count == 1 else 'them'} under an equate of an older record that names its enumeration only, and "
            f"the displays of its operands do not tell the type id of that enumeration), so {left} left unchanged")


def _unsplit(count: int) -> str:
    """The problem line for ``count`` operands that a site of a format-1 record of the name stands for, which could
    not be written as one site per function (see :func:`.core.policy.legacy_split`)."""
    operands, _shows, left = _operands(count)
    one = count == 1
    return (f"the record of an earlier version holds the name for {operands} without {'its' if one else 'their'} "
            "function, and the functions at that address could not be read as a whole list to record "
            f"{'it' if one else 'them'} per function, so {left} left unchanged")


#: The problem line of each kind of kept operand (:data:`.core.policy.PROBLEM_KINDS`), from the number of operands kept
#: for it (:func:`.core.policy.tally_operands`: kept operands only).
_PROBLEM_LINES: Mapping[str, Callable[[int], str]] = MappingProxyType({
    LONG_TYPE_ID: _type_id_too_long, DISPLAY_UNREAD: _display_unreadable, OURS_UNKNOWN: _ours_unknown,
    SHOWN_UNKNOWN: _shown_unknown, NOT_SPLIT: _unsplit})


def _unidentified(count: Count, shared: bool = False) -> str:
    """The problem line for ``count`` operands of functions that could not be told apart: their start or
    architecture could not be read (or, with ``shared``, another function has the same ones) (a lower bound when
    such an operand may be one that was also found through another read of its function, see :func:`_targets`)."""
    one = count.value == 1
    return (f"the start or the architecture of the function of {render(count, 'operand')} could not be read"
            f"{', or another function has the same ones' if shared else ''}, so the record could not hold "
            f"{'it' if one else 'them'} and {'it' if one else 'they'} could not be told apart from the other "
            f"operands; {'it was' if one else 'they were'} left unchanged and {'is' if one else 'are'} not counted")


def _recorded_sites(state: State) -> Dict[SiteKey, List[Tuple[str, Site]]]:
    """Every recorded site by its key, with the key of the equate that holds it: one display can be held by sites of
    several equates (an operand keeps its site under every name it was given, see :func:`apply_equate`), and the one
    whose enumeration the display shows is the one that set it."""
    index: Dict[SiteKey, List[Tuple[str, Site]]] = {}
    for equate in state.equates:
        for recorded in equate.sites:
            index.setdefault(recorded.key, []).append((equate.key, recorded))
    return index


class _OperandReader:
    """Reads what :func:`.core.policy.operand_verdict` needs about the target operands of one width and value.

    The record's sites and the type ids of its equates are indexed once per command, and how another
    enumeration a display shows stands to the name is read once per enumeration, value and width.
    """

    def __init__(self, bv: Any, state: State, candidate: Candidate, enumerations: "_Enumerations") -> None:
        self.bv = bv
        self.candidate = candidate
        self.enumerations = enumerations
        self.ours = _our_types(state)
        self.recorded = _recorded_sites(state)
        #: Equate key -> the type id of its enumeration: ``""`` for one that shows nowhere (no display is its, see
        #: :attr:`.core.state.Equate.nowhere`), None for one whose type id is not known.
        self.type_ids: Dict[str, Optional[str]] = {
            equate.key: equate.type_id if equate.type_id or equate.nowhere else None for equate in state.equates}
        #: The type ids of the enumerations of the recorded equates (the plugin may extend them without Replace).
        self.held_ids = frozenset(type_id for type_id in self.type_ids.values() if type_id)
        self._shows: Dict[Tuple[str, int, int], Optional[bool]] = {}

    def holders(self, item: FuncSite) -> List[Tuple[Tuple[str, Site], Optional[str]]]:
        """The recorded sites that hold the display of ``item`` (those of its function first, then those of a
        format-1 record), each with the type id of its equate's enumeration (``""`` for one that shows nowhere, None
        when it is not known)."""
        site, facts = item.site, item.facts
        start, arch_name = facts.start.value, facts.arch_name.value
        found_sites = self.recorded.get((start, site.address, site.operand, site.value, arch_name), []) + \
            self.recorded.get((None, site.address, site.operand, site.value, arch_name), [])
        return [(holder, self.type_ids.get(holder[0])) for holder in found_sites]

    def read(self, item: FuncSite, known_id: str, width: int, member_value: int) -> OperandRead:
        return _read_operand(self, item, known_id, width, member_value)


def _read_operand(reader: _OperandReader, item: FuncSite, known_id: str, width: int, member_value: int
                  ) -> OperandRead:
    """The :class:`~.core.policy.OperandRead` of one target (its function was read: start and architecture).

    The display of the chosen enumeration (``known_id``) needs no more: its
    verdict depends on the chosen enumeration only.  Whether a display is one
    this plugin set is decided from the record alone
    (:func:`.core.policy.ours_among`: a site of the record holds the operand,
    with its function and architecture, under an equate whose enumeration has
    the display's type id; a site of the function itself first, else one of a
    format-1 record); whether another enumeration display shows the name
    already is read from that enumeration, by its type id, as it is.
    """
    site, facts = item.site, item.facts
    display = read_display(facts.function, facts.arch.value, site.address, site.value, site.operand)
    if not display.is_found:
        return OperandRead(None, None, None, True)
    kind, current = display.value
    ours: Optional[bool] = False
    recorded: Optional[Tuple[str, Site]] = None
    shows_name: Optional[bool] = False
    if kind == _ENUM and current and current != known_id:  # the chosen enumeration's verdict needs neither
        ours, recorded = ours_among(display.value, reader.holders(item), _ENUM)
        cache = (current, width, member_value)
        if cache not in reader._shows:  # the enumeration is read once per command (see _Enumerations)
            reader._shows[cache] = _tri(reader.enumerations.standing(current, reader.candidate.name, member_value,
                                                                     width))
        shows_name = reader._shows[cache]
    return OperandRead(display.value, ours, recorded, True, shows_name)


#: The most reads of functions that are compared with each other for one operand (see :func:`_distinct`).
_MAX_COMPARED = 64


def _same_function(first: FunctionFacts, second: FunctionFacts) -> Optional[bool]:
    """Whether two reads of functions stand for one function: two the command keeps never do (it keeps one read per
    function), and otherwise Binary Ninja's equality of a function tells (it compares the objects' handles and needs
    neither the start nor the architecture, unlike its hash); None when that could not be told."""
    if first is second:
        return True
    if first.kept and second.kept:
        return False
    with Probe("whether two objects of functions are one function") as probe:
        probe.value = bool(first.function == second.function)  # bn: function-same
    same = probe.read()
    return same.value if same.is_found else None


def _distinct(read: Sequence[FunctionFacts]) -> Tuple[int, bool]:
    """How many functions the reads ``read`` (each of a function an operand was found in) stand for, and whether
    some of them could not be told apart: the reads the command keeps are one function each, and each other read is
    compared with the functions found so far (:func:`_same_function`; at most :data:`_MAX_COMPARED` of them are
    compared, the others are not told apart).  The number is exact while nothing was untold, and a lower bound
    otherwise (a read that could not be told apart is not counted as another function)."""
    found_functions: List[FunctionFacts] = [facts for facts in read if facts.kept]
    untold = False
    for position, facts in enumerate(item for item in read if not item.kept):
        if position >= _MAX_COMPARED:
            untold = True
            break
        unknown = False
        for other in found_functions:
            same = _same_function(facts, other)
            if same:
                break
            unknown = unknown or same is None
        else:
            if unknown:
                untold = True
            else:
                found_functions.append(facts)
    return max(len(found_functions), 1 if read else 0), untold


def _targets(targets: Sequence[FuncSite]) -> Tuple[List[FuncSite], Count, bool]:
    """The targets whose function was told apart, each display once (by :attr:`FuncSite.key`), how many operands
    were left out because their function could not be told apart, and whether one of those functions shares its
    start and architecture with another function (see :attr:`FunctionFacts.identity`).

    Such operands are counted by their address and operand index, once for each function the command found them in
    (:func:`_distinct`: two objects Binary Ninja handed out for one function count once, by its equality of a
    function; when that cannot be told, the count is a lower bound).  An operand at the address and operand index of
    an operand of a function that was told apart may be that very operand, found through another read of its
    function, so it is not counted and the count is a lower bound instead: the operands it counts were left
    unchanged and are in no other count.
    """
    kept: List[FuncSite] = []
    keys: Set[Tuple[int, str, int, int, int]] = set()
    unidentified: Dict[Tuple[int, int], Dict[int, FunctionFacts]] = {}
    shared = False
    for target in targets:
        target_key = target.key
        if target_key is None:
            unidentified.setdefault((target.site.address, target.site.operand), {})[id(target.facts)] = target.facts
            shared = shared or target.facts.read_identity is not None
            continue
        if target_key not in keys:
            keys.add(target_key)
            kept.append(target)
    reached = {(key_[2], key_[3]) for key_ in keys}
    count = Tally()
    for place, read in unidentified.items():
        if place in reached:
            count.unknown("an operand of a function that could not be told apart may be one that was counted")
            continue
        functions, untold = _distinct(list(read.values()))
        count.add(functions)
        if untold:
            count.unknown("whether two objects Binary Ninja handed out are one function could not be told")
    return kept, count.count, shared


def _legacy_parts(bv: Any, site: Site) -> Optional[List[Site]]:
    """A site of a format-1 record (no function) written as one site per function it stands for (see
    :func:`.core.policy.legacy_split`): every function of its architecture at its address, from a listing the
    basic blocks there confirm whole, each with the site's previous display; None when it cannot be written so."""
    listed = functions_containing(bv, site.address)
    if not listed.is_found:
        return None
    listing = listed.value
    entries = [((facts.arch_name.value == site.arch) if facts.arch_name.is_found else None,
                facts.identity is not None) for facts in listing.functions]
    chosen = legacy_split(entries, listing.complete)
    if chosen is None:
        return None
    return [replace(site, function=listing.functions[index].start.value) for index in chosen]


def _bound_status(state: Read) -> str:
    """The status of the enumeration a binding of the record names (see :func:`.core.policy.bound_enumeration`), from
    the one read of it the command makes (:meth:`_Enumerations.state`): found only for an enumeration."""
    if state.is_found:
        return ABSENT if state.value == ANOTHER_TYPE else FOUND
    return state.status




def apply_equate(bv: Any, candidate: Candidate, targets: Sequence[FuncSite], refs: Dict[str, EnumRef],
                 overwrite: bool, state: State, scope: str, operand_width: int, progress: Progress = None,
                 cancelled: Cancelled = None, not_displayable: Count = not_counted("the command does not count them"),
                 gaps: Optional[ScanGaps] = None, names: Optional[TypeNames] = None) -> Tuple[ApplyOutcome, State]:
    """Show ``candidate`` at every target operand, in one undo step, and record it (state written last).

    ``not_displayable`` (a :class:`~.core.counts.Count`, see :class:`LooseConstants`) only goes into the
    outcome.  ``gaps`` say what the reads that found ``targets`` could not read: the already showing and the kept
    counts are then lower bounds, and the report says why.  ``names`` is the view's listing of its types (a new
    family enumeration name is confirmed free against it).

    A target is one display of one operand in one function (Binary Ninja
    keeps a display per function, keyed on the raw value of a token):
    targets of the same function, address, operand and value are one, and a
    target whose function could not be told apart (its start or architecture
    could not be read, or another function has the same ones) cannot be
    recorded, so it is left out of every count (said in a problem line, and
    the scope's counts are lower bounds; see :func:`_targets`).  The counts
    are of operands, each one function's operand at an address and operand
    index whatever raw values its displays key on (the disassembly and the
    IL of one operand can carry two): an operand is applied when one of its
    displays was set, already showing the name only when every one of them
    shows it, and kept otherwise (:func:`.core.policy.operand_outcome`).
    Targets are grouped by their width and their value at that width (a
    4-byte immediate whose token holds the sign-extended
    ``0xffffffff80000002`` is the 4-byte value ``0x80000002``, as
    :func:`.core.values.matches` sees it); the raw token value is what the
    display is set for, because Binary Ninja keys displays on it.

    For each group the record decides first which enumeration the name is
    tied to (:func:`.core.policy.record_binding`: an equate recorded under
    the name and the chosen enumeration name keeps its value, width and type
    id; a type-library enumeration whose name the record holds is not
    imported again): when the view's type of that name has another type id,
    or the equate's value or width is another one, nothing is applied at
    that width; when no type has the name any more (the enumeration was
    renamed), the enumeration of the recorded type id is used as the view
    holds it, and nothing is created or imported (see
    :func:`.core.policy.bound_enumeration`).  Then every operand is read,
    then how the chosen enumeration stands to the name, once in the command
    (:class:`_Enumerations`; an operand of an earlier group that shows it had
    it read then): that one answer decides every operand's verdict
    (:func:`.core.policy.operand_verdict`) and whether the enumeration may be
    used or changed (:func:`_materialize`).  A display is set only when the
    operand's display, whether that display is one this plugin set, and
    whether it shows the name already were all read, never on an unknown.
    An enumeration is defined, extended or imported only when an operand is
    to change, or shows the chosen enumeration while that does not show the
    name yet and may be changed (Replace existing constant displays is on,
    or the enumeration is one of a recorded equate), so keeping every
    display leaves no new type.  When nothing can be made at a width, a
    problem line says so and every operand there is still counted by the
    same verdict, as already showing the name or kept.  Then every operand
    gets its final verdict from the same function, given the type id the
    enumeration has once it is made.  Every display set is read back
    (:func:`_write_display`), and once the displays of a width are set the
    enumeration must still show the name alone
    (:meth:`_Enumerations.confirm`); the record must take the new sites
    without rewriting an equate (``core.state.RecordConflict``); otherwise
    every change is reverted (:class:`CommandRefused`).

    An enumeration of the view, a header or a type library that holds the
    value under another name too is not used (``refs`` say which values,
    see :func:`_enum_for`), and one that does not hold the name with that
    value alone on the read of its width is reported and not used.  A family
    enumeration is extended only as :func:`.core.policy.enum_slot` and
    :func:`.core.enumplan.plan_family_enum` allow, by appending the new
    member to a copy of it as the view holds it, so no name an operand shows
    now changes.  An operand kept because something about it could not be
    read may show the name, so the already showing count is then a lower
    bound.  An enumeration whose name or type id the stored state cannot hold
    (longer than :data:`.core.state.MAX_TEXT`) is reported and not used (one
    the command itself defined or imported undoes the command), and so is an
    operand whose current display the record cannot hold as the one to
    restore.

    The record keeps every site it held: Binary Ninja's undo reverts the
    displays a command set but not the record, so a site is never taken out
    because of a change the command made.  An operand the record holds under
    another equate keeps that site (it no longer shows that equate's
    enumeration, which a later read tells) and is recorded under this one
    too, in its function; the display it had before that equate carries over
    only while its display is that equate's enumeration
    (:func:`.core.policy.previous_display`), and the display it has is kept
    to put back otherwise.  A site of a format-1 record of this very equate
    (it stands for every function at its address) is first written as one
    site per function it stands for (:func:`_legacy_parts`), so the record
    holds each display once; an operand for which that cannot be done (the
    functions there could not be read as a whole list) is left unchanged and
    counted in a problem line.  :class:`~.core.state.StateTooLarge` when the
    record would pass its caps, and :class:`CommandRefused` when a change
    cannot be made safely; every change is reverted then, and the record put
    back (see :func:`undo_group`).
    """
    scope_gaps = ScanGaps() if gaps is None else gaps.merged(ScanGaps())
    chosen_targets, unidentified, shared = _targets(targets)
    scope_gaps.unidentified = scope_gaps.unidentified + unidentified
    scope_gaps.shared = scope_gaps.shared or shared
    groups: Dict[Tuple[int, int], List[FuncSite]] = {}
    for target in chosen_targets:
        width = target.site.width
        groups.setdefault((width, to_unsigned(target.site.value, width)), []).append(target)
    enumerations = _Enumerations(bv)
    reader = _OperandReader(bv, state, candidate, enumerations)
    recorded_names = frozenset(reader.ours)
    source = candidate.source if candidate.source in corpus_mod.SOURCES else "user"
    #: every operand (its function, address and operand index): where the report names it, the final verdict of each
    #: of its displays and why one of them was left as it was
    operands: Dict[Tuple[Any, int, int], Tuple[Tuple[int, int, Optional[int]], List[str], Set[str]]] = {}
    #: the parts of each site of a format-1 record of the chosen name that stands for a target, read once
    splits: Dict[SiteKey, Optional[List[Site]]] = {}
    errors: List[str] = []
    enum_types: List[str] = []
    changed_types: List[str] = []
    new_state = state
    polled = 0
    #: the enumerations an operand is counted as showing the name through, ``(type id, width, value) -> name`` (``""``
    #: for one the command found an operand showing): each is read back once every display is set (the user may have
    #: edited one while the command ran)
    shown_through: Dict[Tuple[str, int, int], str] = {}
    applied_any = False
    with undo_group(bv):
        for (width, member_value), members in sorted(groups.items()):
            plan: Optional[EnumPlan] = None
            target_type: EnumTarget = None
            choice = ""
            refusal = ""  # why nothing is made at this width; every operand is still counted by its verdict
            try:
                plan, target_type = _enum_for(bv, candidate, refs, width, member_value, errors, recorded_names, names)
            except ParseError as exc:  # every family enumeration name is taken or unusable (LimitError)
                refusal = f"{exc}; nothing was applied for it"
            else:
                choice = _choice_name(plan, target_type)
            known = _known_type_id(bv, plan, target_type) if choice else TypeRead(ABSENT)
            if known.status == UNREADABLE:  # which operands show it is not known: nothing is made at this width
                if isinstance(target_type, EnumRef):  # a type-library enumeration: whether the view holds it
                    refusal = (f"whether the view holds {choice} already could not be read, so it was not imported "
                               f"from {target_type.library}; nothing was applied for it")
                else:
                    refusal = (f"the type id of the enumeration {choice} could not be read, so it could not be used; "
                               "nothing was applied for it")
            known_id = known.type_id if known.status == FOUND else ""
            # the enumeration the record ties the name to, decided before anything is made (its identity never
            # changes, and a type-library enumeration whose name the record holds is not imported again)
            held = state.equate(f"{candidate.name}@{choice}") if choice else None
            importing = isinstance(target_type, EnumRef) and known.status == ABSENT
            named = [equate for equate in state.equates if equate.enum_type == choice] if importing else []
            binding = record_binding(candidate.name, choice, member_value, width, held, named, importing,
                                     held.untold if held is not None else "")
            by_id = False  # the enumeration the record ties the name to is used by its type id (it was renamed)
            if not refusal and choice:
                bound_status = _bound_status(enumerations.state(binding.type_id)) \
                    if binding.type_id and known.status == ABSENT else UNREADABLE
                bound_id, conflict = bound_enumeration(binding, candidate.name, choice, known.status, known_id,
                                                       bound_status)
                if conflict:
                    refusal = f"{conflict}; nothing was applied for it"
                elif bound_id and bound_id != known_id:
                    known_id, by_id = bound_id, True
            if refusal:
                errors.append(refusal)
            # a site of a format-1 record of this equate that stands for a target is written per function first
            legacy_sites = {site.key: site for site in held.sites if site.function is None} if held is not None \
                else {}
            reads: List[OperandRead] = []
            for item in members:
                polled += 1
                _poll(cancelled, polled, "applying the name")
                read = reader.read(item, known_id, width, member_value)
                legacy = legacy_sites.get((None, item.site.address, item.site.operand, item.site.value,
                                           item.facts.arch_name.value))
                if legacy is not None:
                    if legacy.key not in splits:
                        splits[legacy.key] = _legacy_parts(bv, legacy)
                    if splits[legacy.key] is None:
                        read = replace(read, unsplit=True)
                reads.append(read)
            # how the chosen enumeration stands to the name: read once in the command (here, after the operands,
            # unless an operand of an earlier width showed it) and decides everything
            standing = enumerations.standing(known_id, candidate.name, member_value, width)
            shows_known = functools.partial(_tri, standing)
            first = [_operand_verdict(read, known_id, shows_known, overwrite) for read in reads]
            settled = ""
            type_name = choice
            ours_to_extend = bool(known_id) and known_id in reader.held_ids  # an enumeration of a recorded equate
            if not refusal and (CHANGE in first or (PENDING in first and (overwrite or ours_to_extend))):
                cannot_record = _unrecordable(choice, known_id)
                if cannot_record:  # checked before anything is defined or imported
                    errors.append(f"{cannot_record}; nothing was applied for it")
                elif by_id:  # used as the view holds it, by its type id: nothing is created or imported
                    named_now = lookup_type(bv, known_id, "name")
                    type_name = "::".join(named_now.path) if named_now.status == FOUND else choice
                    why = _standing_problem(type_name, "in the view", standing, candidate, width)
                    if why:
                        errors.append(f"{why}; nothing was applied for it")
                    else:
                        settled = known_id
                else:
                    try:
                        made = _materialize(bv, candidate, plan, target_type, known, standing, width, member_value,
                                            errors, progress, recorded_names)
                    except EnumChanged as exc:  # nothing of it was defined: nothing is applied at this width
                        made = None
                        errors.append(f"{exc.type_name} changed while the command ran ({exc.reason}); nothing was "
                                      "applied for it")
                    if made is not None:
                        type_name, type_id, changed = made
                        cannot_record = _unrecordable(type_name, type_id)  # an imported type can be named otherwise
                        if cannot_record and changed:  # a change the record could not name: undone with the command
                            raise CommandRefused(f"{cannot_record}, so every change was undone; nothing was changed",
                                                 cannot_record)
                        if changed:
                            changed_types.append(type_name)
                            enumerations.changed(type_id)
                        if cannot_record:
                            errors.append(f"{cannot_record}; nothing was applied for it")
                        else:
                            settled = type_id
                    if settled and binding.type_id and settled != binding.type_id:  # the rule, checked once made
                        why = (f"{type_name} was used for {candidate.name}, but the record holds the name for the "
                               f"enumeration with the type id {binding.type_id}")
                        raise CommandRefused(f"{why}, so every change was undone; nothing was changed", why)
            # the equate is recorded under the enumeration name the record ties it to, else the one it was made as
            record_name = choice if binding.type_id else type_name
            if settled and record_name != choice and state.equate(f"{candidate.name}@{record_name}") is not None:
                why = (f"{choice} was imported as {record_name}, for which the record holds {candidate.name} already, "
                       "so the record could not be checked before the change")
                raise CommandRefused(f"{why}; every change was undone; nothing was changed", why)
            chosen_ids = {type_id for type_id in (known_id, settled) if type_id}
            equate = (Equate(candidate.name, member_value, candidate.family.name, record_name, width, source, (),
                             settled) if settled else None)
            recorded: List[Site] = []
            shown_here = False
            set_here = False
            # every display counted exactly once, by the same verdict, now that the enumeration is settled
            for item, read in zip(members, reads):
                verdict = _operand_verdict(read, known_id, shows_known, overwrite, settled)
                where = (item.site.address, item.site.operand, item.facts.start.value)
                entry = operands.setdefault((item.facts.identity, item.site.address, item.site.operand),
                                            (where, [], set()))
                if verdict == ALREADY:
                    entry[1].append(ALREADY)
                    shown_here = shown_here or (read.display is not None and read.display[1] in chosen_ids)
                    if read.display is not None:
                        through = read.display[1]
                        shown_through.setdefault((through, width, member_value),
                                                 type_name if through in chosen_ids else "")
                    continue
                if verdict != CHANGE or equate is None:
                    entry[1].append(KEPT if verdict == CHANGE else verdict)
                    kind = problem_kind(verdict, read)
                    if kind:
                        entry[2].add(kind)
                    continue
                polled += 1
                _poll(cancelled, polled, "applying the name")
                site, facts = item.site, item.facts
                previous = previous_display(read, int(_DEFAULT_DISPLAY))
                now = Site(site.address, site.operand, site.value, facts.arch_name.value, previous[0], previous[1],
                           facts.start.value)
                set_enum_display(facts.function, facts.arch.value, site.address, site.value, site.operand, settled,
                                 read.display if read.display is not None else (int(_DEFAULT_DISPLAY), ""))
                entry[1].append(APPLIED)
                shown_here = set_here = applied_any = True
                recorded.append(now)
            if set_here:  # the displays read back as set: the enumeration they show is confirmed once all are set
                shown_through.setdefault((settled, width, member_value), type_name)
            if settled or shown_here:
                enum_types.append(type_name)
            if recorded and equate is not None:
                if held is not None and held.nowhere:  # it showed nowhere: it takes the type id it is applied through
                    new_state = new_state.with_type_ids({held.key: settled})
                new_state = _recorded_with(new_state, equate, recorded, legacy_sites, splits)
        # what the report says operands show is read back now that every display is set
        for (type_id, width, member_value), label in shown_through.items():
            enumerations.confirm(type_id, label, candidate, member_value, width)
        if applied_any:
            new_state = save_state(bv, new_state.touch_family(candidate.family.name))
    # every operand counted once, from the outcome of its displays alone (a problem kind counts kept operands only);
    # an operand whose code was read only in part may have a display that was not found (its IL token's), so it never
    # counts as already showing the name
    tally = tally_operands((where, verdicts, kept_for, (identity, address) in scope_gaps.partial)
                           for (identity, address, _operand), (where, verdicts, kept_for) in operands.items())
    if scope_gaps.unidentified.value or scope_gaps.unidentified.lower_bound:
        errors.append(_unidentified(scope_gaps.unidentified, scope_gaps.shared))
    errors += [_PROBLEM_LINES[kind](len(where)) for kind, where in tally.problems]
    outcome = ApplyOutcome(candidate.name, candidate.value, operand_width, candidate.family.name, candidate.source,
                           scope, tuple(enum_types), tuple(changed_types), tally.applied, tally.already,  # type: ignore
                           tally.kept, not_displayable, False, tuple(errors), tally.already_reasons,  # type: ignore
                           kept_for=tally.problems)  # type: ignore[arg-type]
    if scope_gaps:
        gap_problem = ScanGaps(scope_gaps.functions, scope_gaps.lines, scope_gaps.listing, scope_gaps.cursor,
                               scope_gaps.cursor_listing, stopped=scope_gaps.stopped).problem()
        outcome = outcome.with_scope(scope_gaps.reasons(), gap_problem)
    return outcome, (new_state if applied_any else state)


def _recorded_with(state: State, equate: Equate, sites: Sequence[Site], legacy_sites: Mapping[SiteKey, Site],
                   splits: Mapping[SiteKey, Optional[List[Site]]]) -> State:
    """``state`` with ``sites`` recorded for ``equate`` (:meth:`.core.state.State.with_applied`), after each site of a
    format-1 record of the equate that stands for one of them was written as one site per function it stands for
    (the record holds each display once).  :class:`CommandRefused` when the record cannot take them without
    rewriting the equate (:class:`~.core.state.RecordConflict`): every change of the command is undone."""
    try:
        for legacy_key in dict.fromkeys(site.legacy_key for site in sites):
            if legacy_key in legacy_sites:
                parts = splits.get(legacy_key)
                if parts is None:  # such an operand is kept (UNSPLIT): no site of it reaches here
                    raise RecordConflict(f"a site of {equate.key[:160]} of an earlier version could not be written per "
                                         "function")
                state = state.with_split(equate.key, legacy_key, parts)
        return state.with_applied(equate, sites)
    except RecordConflict as exc:
        why = f"the record could not take the new sites ({exc})"
        raise CommandRefused(f"{why}, so every change was undone; nothing was changed", why) from exc


@dataclass(frozen=True)
class SiteSight:
    """What one read of a recorded site gave: the functions containing its address (``listing``: a :class:`Listing`,
    or unreadable), and for each of them whether it decides the site (:func:`_holds`) and its display there as read
    (``absent`` for a function that does not decide a site of the current format: its display is not read)."""

    site: Site
    listing: Read
    displays: Tuple[Tuple[FunctionFacts, Optional[bool], Read], ...] = ()


def _sight(bv: Any, site: Site) -> SiteSight:
    """Read where ``site`` stands, once: the functions containing its address (see :func:`functions_containing`)
    and the display of each one that may decide it, with the architecture read for that function."""
    listed = functions_containing(bv, site.address)
    if not listed.is_found:
        return SiteSight(site, listed)
    legacy = site.function is None
    seen: List[Tuple[FunctionFacts, Optional[bool], Read]] = []
    for facts in listed.value.functions:
        holds = _holds(facts, site)
        if holds is False and not legacy:
            seen.append((facts, holds, absent("a display another function holds")))
        elif not facts.arch.is_found:
            seen.append((facts, holds, unreadable("the display of a recorded operand", facts.arch.error)))
        else:
            seen.append((facts, holds, read_display(facts.function, facts.arch.value, site.address, site.value,
                                                    site.operand)))
    return SiteSight(site, listed, tuple(seen))


def _listed_functions(sight: SiteSight) -> Tuple[Optional[List[Tuple[Optional[int], Optional[str]]]], Optional[bool]]:
    """``(functions, complete)`` of the listing of ``sight``, as :func:`.core.policy.site_operands` takes them."""
    if not sight.listing.is_found:
        return None, None
    return ([(facts.start.value if facts.start.is_found else None,
              facts.arch_name.value if facts.arch_name.is_found else None) for facts in sight.listing.value.functions],
            sight.listing.value.complete)


@dataclass(frozen=True)
class SiteReading:
    """Where one recorded site stands (see :func:`.core.policy.site_state`): its ``state``, the functions (as read,
    :class:`FunctionFacts`) whose display is the equate's enumeration (those Remove Equate restores), whether
    something about it could not be told, why (for a report) and whether that is a read that failed (``retry``:
    running the command again may tell); with what the operand resolver needs (:func:`_site_keys`): each function
    listed with its entry ``(decides the site, its display is the enumeration)``, and whether the listing was read
    and confirmed whole."""

    state: str
    showing: Tuple[FunctionFacts, ...]
    unknown: bool
    why: str = ""
    retry: bool = False
    entries: Tuple[Tuple[FunctionFacts, Tuple[Optional[bool], Optional[bool]]], ...] = ()
    complete: Optional[bool] = None
    listed: bool = False


def _holds(facts: FunctionFacts, site: Site) -> Optional[bool]:
    """Whether the function of ``facts`` is the one that holds ``site``'s display: for a site of a format-1 record
    one of the site's architecture, otherwise the one with the site's start and architecture (None: that could
    not be told, also when another function has the same start and architecture)."""
    arch = (facts.arch_name.value == site.arch) if facts.arch_name.is_found else None
    if site.function is None:
        return arch
    start = (facts.start.value == site.function) if facts.start.is_found else None
    if start is False or arch is False:
        return False
    if start is None or arch is None or facts.identity is None:
        return None
    return True


def _site_reading(sight: SiteSight, type_id: str) -> SiteReading:
    """Where the site of ``sight`` stands for the enumeration with the type id ``type_id`` (``""`` for an equate that
    shows nowhere, see :func:`.core.policy.equate_binding`): the display of each function that may hold the site, as
    read, compared with that type id.  A site no function holds is gone only when the listing of the functions there
    is confirmed whole by the basic blocks (see :func:`functions_containing`); one whose listing is not confirmed
    stays unknown."""
    site = sight.site
    if not sight.listing.is_found:
        return SiteReading(UNKNOWN, (), True, "the functions holding it could not be listed", True)
    listing = sight.listing.value
    entries: List[Tuple[Optional[bool], Optional[bool]]] = []
    legacy = site.function is None
    why: List[str] = []
    for facts, holds, display in sight.displays:
        if holds is None:
            why.append("which functions hold it could not be told")
        if holds is False and not legacy:
            entries.append((False, False))
            continue
        if not display.is_found:
            why.append("its display could not be read" if facts.arch.is_found else
                       "the architecture of a function holding it could not be read")
            entries.append((holds, None))
            continue
        entries.append((holds, bool(type_id) and display.value == (_ENUM, type_id)))
    if listing.complete is not True:
        why.append(f"the functions at its address could not be confirmed as all the functions there ({listing.why})")
    state, showing, unknown = site_state(entries, listing.complete, legacy)
    reason = "; ".join(dict.fromkeys(why)) if unknown else ""
    return SiteReading(state, tuple(listing.functions[index] for index in showing), unknown,
                       reason or ("it could not be told" if unknown else ""), unknown,
                       tuple(zip((facts for facts, _holds_it, _display in sight.displays), entries)),
                       listing.complete, True)


def _function_key(facts: FunctionFacts, site: Site) -> OperandKey:
    """The operand of ``site`` in the function of ``facts`` (as :func:`.core.policy.site_operands` keys it)."""
    if site.function is not None:
        return operand_of(site)
    return (facts.start.value if facts.start.is_found else None, site.address, site.operand,
            facts.arch_name.value if facts.arch_name.is_found else site.arch)


#: What one display of an operand says (see :func:`_site_keys`): True when it is the equate's enumeration, False when
#: it was read and is not, None when that could not be told.
Answers = Tuple[Optional[bool], ...]


def _site_keys(site: Site, reading: SiteReading) -> Tuple[Tuple[OperandKey, ...], bool, Dict[OperandKey, Answers]]:
    """The operands ``site`` is a display of (the one resolver, :func:`.core.policy.site_operands`), whether they are
    known, and for each of them what its displays there say (:data:`Answers`), from ``reading``: a site of a format-1
    record answers for each function it stands for.  A site that stays recorded although one of its displays is the
    enumeration (it is unknown, see :func:`.core.policy.site_state`) answers both, so its operands count as showing
    it and as not told."""
    functions = [(facts.start.value if facts.start.is_found else None,
                  facts.arch_name.value if facts.arch_name.is_found else None) for facts, _entry in reading.entries]
    keys, known = site_operands(site, functions if reading.listed else None, reading.complete)
    if site.function is not None or not known:
        whole: Answers = ((True,) if reading.state == SHOWN else (False,) if reading.state == GONE else ()) + \
            ((None,) if reading.unknown else ())
        return keys, known, {operand_key: whole for operand_key in keys}
    answers: Dict[OperandKey, Answers] = {}
    for facts, (_holds_it, shows) in reading.entries:
        operand_key = _function_key(facts, site)
        if operand_key in keys:
            answers[operand_key] = answers.get(operand_key, ()) + (shows,)
    return keys, known, {operand_key: answers.get(operand_key, (None,)) for operand_key in keys}


def _untold_beyond_one(reading: SiteReading) -> bool:
    """Whether a site whose operands are not known (counted once, see :func:`.core.policy.operand_count`) may stand
    for more than one operand whose state could not be told: the functions at its address were not listed, or not
    confirmed as all there are (a function not listed may hold it), or more than one function listed there could not
    be told (which functions hold it, or its display there, could not be read)."""
    if not reading.listed or reading.complete is not True:
        return True
    return sum(1 for _facts, (holds, shows) in reading.entries if holds is None or shows is None) > 1


def _operand_answers(equate: Equate, readings: Sequence[SiteReading],
                     judged: Callable[[Site], Optional[bool]]) -> Tuple[Count, Dict[OperandKey, Answers]]:
    """Every operand the sites of ``equate`` are displays of, counted once (:func:`.core.policy.operand_count`: the
    one unit of every count over the record), with what each of its displays says (:data:`Answers`; one that is the
    enumeration says what ``judged`` of its site says: True, False, or None when that cannot be told).  A site whose
    operands are not known (a format-1 record's, on a listing that could not be confirmed) answers for the one operand
    it counts as.  When it is not counted as one of its own, it may be any operand counted at its address and operand
    index: when something about it could not be told (it stays recorded), each of those gains an answer that cannot
    be told; otherwise it adds no answer (which operand it is cannot be told, and the count of operands, a lower
    bound then, makes every count taken from it one too)."""
    resolved: List[Tuple[Tuple[OperandKey, ...], bool]] = []
    answers: Dict[OperandKey, Answers] = {}
    loose: List[Tuple[OperandKey, Answers]] = []
    for site, reading in zip(equate.sites, readings):
        keys, known, answered = _site_keys(site, reading)
        resolved.append((keys, known))
        for operand_key, said in answered.items():
            said = tuple(judged(site) if answer else answer for answer in said)
            if known:
                answers[operand_key] = answers.get(operand_key, ()) + said
            else:
                loose.append((operand_key, said))
    count, counted = operand_count(resolved)
    merged: Dict[OperandKey, Answers] = {operand_key: answers.get(operand_key, ()) for operand_key in counted}
    for operand_key, said in loose:
        if operand_key in merged and operand_key not in answers:  # counted as the one operand it names
            merged[operand_key] += said
            continue
        if None not in said:
            continue
        for other in merged:  # not counted as itself: it may be any operand counted at its place
            if other[1:3] == operand_key[1:3]:
                merged[other] += (None,)
    return count, merged


#: Why a count of the operands that still show a name is a lower bound.
_SHOWN_UNKNOWN = "the state of some recorded operands could not be told"


@dataclass(frozen=True)
class EquateStatus:
    """What the Equates table says of one equate, from one read of its sites (:func:`equate_status`): the equate as
    decided (a format-1 record's bound to its enumeration's type id when its displays tell it), how many operands it
    was applied to and how many still show its name (each a :class:`~.core.counts.Count` of operands), how many of
    them could not be told, and why its type id could not be told (``""`` when it was)."""

    equate: Equate
    recorded: Count
    shown: Count
    unknown: int = 0
    untold: str = ""


def equate_status(bv: Any, equate: Equate, cancelled: Cancelled = None, start: int = 0) -> EquateStatus:
    """Where every recorded operand of ``equate`` stands, from one read of each site (:func:`_sight`): the equate
    bound as its displays tell it (:func:`bind_equate`), its operands (:func:`_operand_answers`, the one unit of
    every count over the record) and those that still show its name.  An operand shows the name when one of its
    displays is the equate's enumeration and that enumeration, as the view holds it now, displays the equate's name
    for that display's own value (:func:`.core.policy.shows_alone`, at the equate's width): comparing type ids alone
    would count an operand whose enumeration has since gained another member of that value, which Binary Ninja may
    show instead.  An operand is unknown when which functions hold it, its display or its architecture could not be
    read (or the listing is not confirmed), when its display is the enumeration but which member it shows cannot be
    told, or when the equate's type id could not be told (a format-1 record whose displays do not tell it): the
    count of those that show it is then a lower bound.  An equate that shows nowhere, or whose enumeration is gone,
    shows on none (an exact 0).  ``start`` is the number of sites the caller checked before this equate, so the
    cancellation check every 256 sites spans a scan of many small equates too."""
    sights: List[SiteSight] = []
    for index, site in enumerate(equate.sites):
        _poll(cancelled, start + index + 1, "checking the equates")
        sights.append(_sight(bv, site))
    states: Dict[str, Read] = {}  # the enumerations read for the equate, each once, by its type id
    binding = bind_equate(bv, equate, sights, states)
    if binding.status == BOUND and binding.type_id != equate.type_id:
        equate = replace(equate, type_id=binding.type_id, nowhere=False, untold="")
    elif binding.status == NOWHERE:
        equate = replace(equate, nowhere=True, untold="")
    readings = [_site_reading(sight, equate.type_id) for sight in sights]

    def judged(site: Site) -> Optional[bool]:
        # each site is judged at its own value, on one read of the enumeration (made only when an operand shows it)
        if equate.type_id not in states:
            states[equate.type_id] = _enum_state(bv, equate.type_id)
        return _tri(_standing_of(states[equate.type_id], equate.name, to_unsigned(site.value, equate.width),
                                 equate.width))

    recorded, answers = _operand_answers(equate, readings, judged)
    if binding.status == UNKNOWN:  # whether any operand shows it cannot be told: every one is unknown
        answers = {operand_key: (None,) for operand_key in answers}
    shown = Tally()
    unknown = 0
    for said in answers.values():
        if True in said:  # one display of it shows the name: the operand shows it
            shown.add()
        elif None in said:
            unknown += 1
            shown.unknown(_SHOWN_UNKNOWN)
    for reason in recorded.reasons:
        shown.unknown(reason)
    return EquateStatus(equate, recorded, shown.count.of(*OPERAND), unknown,
                        binding.why if binding.status == UNKNOWN else "")


def live_status(bv: Any, equate: Equate, cancelled: Cancelled = None, start: int = 0) -> Tuple[int, int]:
    """``(shown, unknown)``: recorded operands of ``equate`` that still show its name, and those that could not be
    told (see :func:`equate_status`); ``shown`` is exact when ``unknown`` is 0 (and every operand is known) and a
    lower bound otherwise."""
    status = equate_status(bv, equate, cancelled, start)
    return status.shown.value or 0, status.unknown


def recorded_operands(bv: Any, equate: Equate, cancelled: Cancelled = None, start: int = 0) -> Count:
    """How many operands ``equate`` was applied to, in the one unit of every count over the record
    (:func:`.core.policy.site_operands`): a site of a format-1 record counts once for each function of its
    architecture at its address, from a listing the basic blocks confirm (a lower bound when they do not).  Only the
    listings of such sites are read (a site of the current format names its function), once per command (see
    :func:`functions_containing`).  ``start`` is the number of sites the caller counted before this equate, so the
    cancellation check every 256 sites spans many small equates too."""
    resolved = []
    for index, site in enumerate(equate.sites):
        _poll(cancelled, start + index + 1, "counting the recorded operands")
        if site.function is not None:
            resolved.append(site_operands(site, None, None))
            continue
        resolved.append(site_operands(site, *_listed_functions(SiteSight(site, functions_containing(bv, site.address)))))
    return operand_count(resolved)[0]


@dataclass(frozen=True)
class Removal:
    """What Remove Equate did (see :func:`remove_equate_sites`), each number a :class:`~.core.counts.Count` of
    operands (it carries that unit, :data:`.core.policy.OPERAND`).

    ``restored`` operands were given their previous display back; ``left`` recorded operands no longer showed the
    equate's enumeration (taken out of the record; a lower bound when some operands could not be told, since those
    may not show it either); for ``unknown`` operands whether they still show it could not be told (a display of
    theirs could not be, also when another one was restored), for the reasons ``why``, so they stay recorded;
    ``retry`` tells whether one of those reasons is a read that failed (running the command again may tell) rather
    than what the view holds; ``removed`` whether the equate left the record (exactly when no operand is unknown);
    ``state`` is the record as stored.
    """

    restored: Count
    left: Count
    unknown: Count
    why: Tuple[str, ...]
    state: State
    retry: bool = False
    removed: bool = True


def remove_equate_sites(bv: Any, state: State, key_: str, cancelled: Cancelled = None) -> Removal:
    """Restore the previous display where the equate's enumeration is still shown (see :class:`Removal`).

    Every site is read once (:func:`_sight`) and decided first, in the function that holds it, against the type id
    of the equate's enumeration (one of a format-1 record is bound from those very reads, :func:`bind_equate`: one
    that shows nowhere has every site gone), and only then is any display restored, so restoring one site never
    makes another one read as no longer showing it.  The display is restored (and read back, see
    :func:`_write_display`) in every function whose display is the enumeration, never in one that could not be told
    apart, and once: a display two sites stand for (one of a format-1 record beside one of the function) is given
    the previous display the site of that function keeps.  A site leaves the record only when every display that
    decides it was read, on a listing of the functions there confirmed whole, so a site stays recorded (as unknown)
    when one function's display could not be read even though another function's was restored.  The counts are of
    operands, the one unit of every count over the record (:func:`_operand_answers`): an operand is restored when
    one of its displays was, unknown when one of its displays could not be told, and no longer showed it when every
    display of it was read and none showed it; each unknown operand makes that last count a lower bound.  When the
    type id of a format-1 record's equate cannot be told from its displays, whether any site shows it is unknown,
    so nothing is changed, every operand counts as unknown and the equate stays recorded with all its sites.  The
    equate leaves the record when no site is unknown.
    """
    equate = state.equate(key_)
    nothing = exactly(0).of(*OPERAND)
    if equate is None:
        return Removal(nothing, nothing, nothing, (), state)
    sights: List[SiteSight] = []
    for index, site in enumerate(equate.sites):  # every site is read before any display is restored
        _poll(cancelled, index + 1, "removing the equate")
        sights.append(_sight(bv, site))
    binding = bind_equate(bv, equate, sights)
    if binding.status == UNKNOWN:  # never drop a record because its enumeration could not be told: it stays
        why = f"the type id of its enumeration {equate.enum_type} could not be told ({binding.why})"
        recorded = operand_count([site_operands(sight.site, *_listed_functions(sight)) for sight in sights])[0]
        one = recorded.value == 1
        log("warn", f"the type id of the enumeration {equate.enum_type} of {equate.name} could not be told "
                    f"({binding.why}), so its {render(recorded, 'operand')} {'was' if one else 'were'} left as "
                    f"{'it is' if one else 'they are'} and {'stays' if one else 'stay'} recorded")
        left = Tally()
        left.unknown(why)
        return Removal(nothing, left.count.of(*OPERAND), recorded, (why,), state, binding.retry, False)
    type_id = binding.type_id if binding.status == BOUND else ""
    readings = [_site_reading(sight, type_id) for sight in sights]
    restores: Dict[Tuple[Any, int, int, int], Tuple[FunctionFacts, Site, bool]] = {}
    for site, reading in zip(equate.sites, readings):
        for facts in reading.showing:
            display = (facts.identity or id(facts), site.address, site.value, site.operand)
            earlier = restores.get(display)
            if earlier is None or (earlier[1].function is None and site.function is not None):
                restores[display] = (facts, site, reading.unknown)
    kept = [site for site, reading in zip(equate.sites, readings) if reading.unknown]
    with undo_group(bv):
        for facts, site, stays in restores.values():
            restore_display(facts.function, facts.arch.value, site, (_ENUM, type_id), stays)
        new_state = save_state(bv, state.with_sites(key_, kept))
    # an operand is one function's operand at one address, whatever raw values its displays key on
    restored = {(facts.identity or id(facts), site.address, site.operand) for facts, site, _stays in restores.values()}
    recorded, answers = _operand_answers(equate, readings, lambda _site: True)
    left = Tally()
    unknown = Tally()
    reasons: List[str] = []
    for said in answers.values():
        if None in said:  # a display of it could not be told: it stays recorded (also when another was restored)
            unknown.add()
        elif True not in said:  # every display of it was read and none showed the enumeration
            left.add()
    for reading in readings:
        if reading.unknown and reading.why not in reasons:
            reasons.append(reading.why)
            left.unknown(reading.why)
    for reason in recorded.reasons:  # a site whose operands are not known counts once: it may stand for more
        left.unknown(reason)
    for site, reading in zip(equate.sites, readings):
        if reading.unknown and not _site_keys(site, reading)[1] and _untold_beyond_one(reading):
            unknown.unknown(OPERANDS_UNKNOWN)  # it stays recorded, and may stand for more untold operands than once
    return Removal(exactly(len(restored)).of(*OPERAND), left.count.of(*OPERAND), unknown.count.of(*OPERAND),
                   tuple(reasons), new_state, any(reading.unknown and reading.retry for reading in readings),
                   new_state.equate(key_) is None)


# --------------------------------------------------------------------------- headers


def read_header(path: str) -> Read:
    """The bytes of a header file (at most 16 MiB): found, or unreadable with why (it could not be read, whatever
    the exception, or it is larger than that)."""
    with Probe(f"the header {path}") as probe:
        with open(path, "rb") as handle:  # bn: header-open
            probe.value = handle.read(MAX_FILE + 1)
    content = probe.read(lambda data: isinstance(data, bytes), "is no content of a file")
    if not content.is_found:
        return unreadable(path, f"could not read {path}: {content.error}")
    if len(content.value) > MAX_FILE:
        return unreadable(path, f"{path} is larger than {MAX_FILE // (1024 * 1024)} MiB; split it or pass a smaller "
                                "header")
    return content
