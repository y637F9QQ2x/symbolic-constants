"""Fault injection over every Binary Ninja API the commands use: one API raises or answers empty per run.

Discovery runs every command entry point (the actions ``register()`` hands to ``PluginCommand``, ``register()``
itself and the import of the package) on small fixtures while the fake API records each attribute and method
that the plugin's own code reads; an access from the fake's own code is not counted.  :data:`APIS` describes
every recorded name, and a test fails when the plugin uses one it does not describe (or :data:`APIS` describes
one it no longer uses), so a new, uninstrumented call fails the suite.  :data:`INVENTORY` lists the plugin's
Binary Ninja call sites by the anchor that marks each one in the source, and a test checks that discovery reached
every one of them at the marked statement (:data:`FAULT_PROBES` adds the few that only a fault reaches).

Each case of the matrix runs one command on one fixture with exactly one of those APIs faulted (:class:`Fault`):

- for the whole run it raises (``RuntimeError``; ``OSError`` for a file read, as a file read does), answers
  empty (None, an empty list, string or mapping), or, for an answer of several parts (a pair, or an iteration of
  pairs, ``Api.parts``), answers with one part empty and the others as they are;
- for the whole run it raises a :class:`Hostile` exception (a ``KeyError``, ``ValueError``, ``TypeError``,
  ``AttributeError``, ``MemoryError`` and ``OSError`` at once, whose text cannot be made) while the log, the
  message box and the report fail the same way, so a handler that singles out one exception type, and the
  failure path itself, are exercised;
- for the whole run it answers a list with its first entry left out (``partial-list``, an API that lists the
  functions or the basic blocks at an address, ``Api.listing``): a listing another read contradicts;
- at its n-th access only (``Fault.nth``, for every n up to :data:`NTH_MAX` of an API the scenario uses more
  than once, and for every access of a field of a token, :data:`EVERY_ACCESS`, whose position decides the
  identity of every operand after it) it raises or answers empty while every other access answers: a fact read
  twice could get two answers, and a call site reached only after an earlier access of the same API is faulted
  too.

Where two functions share an address, a scenario also faults one function only (``Fault.scope``).  Calls that
only a fault reaches (the second read that confirms an absence, a revert, a task that is finished because it
could not start) are faulted together with the fault that reaches them (:data:`FAULT_PROBES`), and a few cases
fault two APIs at once (:data:`PAIRS`).  The undo step of a command is three calls of the view (begin, commit and
revert, each looked up when the step begins), and each of them may raise or be ignored like every write of the
view's data.  Every point after the first change of a command at which it can be refused (each access of a read of
the view's data, which raises, and each write, which raises or is ignored) is a refusal case
(:data:`REFUSAL_CASES`): it runs with each write of its failure path faulted too, in every mode (Binary Ninja's revert
and commit for the whole run, and each later write of a stored document or of a display at its own access).  A
fault-free run of the same scenario, the oracle, gives the true counts where the view cannot; a few scenarios are run
fault-free only, against the truth of their fixture (``Scenario.faulted``).  Every case asserts:

I1  no exception escapes the command (the registered action, ``register()`` or a task's ``run()``), a raising
    read of the view's data does not end the command through the generic failure handler, the view is not left
    marked as running and every background task built is finished (or its finishing was attempted);
I2  a fault is never silent: a raising read of the view's data always, and any other fault whenever the outcome
    differs from the oracle's, shows in the report, a message or the log as something that could not be read or
    done, or as "at least" on a count (a warning logged once per session does not count: the same failure in a
    later command would show none); and a failed read cached for the session does not make a later command
    differ silently;
I3  no equate record or recorded site is lost: a site leaves the record only when its operand no longer shows
    the equate's enumeration (by its type id, in the function that holds the display) or the run named it anew;
    every operand the run makes show its name is recorded once, in its function, with its architecture, under
    exactly one equate, with the display it had before (or the one the equate it moved from kept for it, when
    it showed that equate's enumeration); Remove Equate puts back that display in each function; and a command says
    that nothing was changed only when it changed nothing, naming no change that stays;
I4  a user type that existed before the run (or that the user changed while it ran) is at most extended (its
    members kept exactly as stored, in order; no new member with a value one of them holds), no member is
    written with another value than the oracle writes, and with Replace existing constant displays off no
    display is replaced unless the record holds the operand under the enumeration it shows;
I5  no name is reported as applied or as already shown unless the operand displays it after the run, and no
    display is set for an operand that no token of the code has (a display keyed on a wrong operand index shows
    nothing);
I6  every count printed as exact equals the true count, and one printed as "at least" is no more than it, taken
    from the view where it can be (the operands of the record, each one function's operand whatever raw values its
    displays key on, a site of a format-1 record standing for the operand of every function at its address; the
    names shown; the operands of the scope; the names the view's enumerations hold; the true contents of a header)
    and from the oracle otherwise; a count the command did not take is not printed; a list shown as complete counts
    as an exact count of its items; the problem lines of Name Constant count kept operands only; the title of
    Remove Equate says what its text says; a kind of failure is logged with the command's count once (a count logged
    before the end says "so far"), and a counted note is said once per subject.

I3 also holds the record to its own rules: a recorded equate keeps its value, width and type id (a type id it
gains is the one its sites' displays show), no command other than Remove Equate takes a site out of the record
(Binary Ninja's undo reverts the displays a command changed, never the record, so an undo would bring the display
back unrecorded), one display is held by at most one site of an equate, and a command whose changes were undone
leaves every stored document as it was, or says it could not put them back.

An empty answer that the real API gives when there is nothing (no function there, no IL, no such type, see
``Api.absent``), and a prompt the user cancels, are no failure: such a case is held to I1, I3, I4 and I5 only,
unless the plugin asked the same question another way in the same run and got another answer
(``Api.counterpart``): then the empty answer is a contradiction the plugin must take for unknown.  A run in the
hostile mode cannot say anything (the log fails too) and is held to I1, I3, I4 and I5.  A violation that the
oracle shows as well is reported once, by the fault-free test of its scenario.

The hooks change no behaviour of the fake API: they are installed on its classes for one run at a time and pass
every access through unless it comes from the plugin's code and is the one faulted.  Fixtures are small, each
case runs one command, and the matrix holds only the APIs a scenario actually reads or calls.
"""

from __future__ import annotations

import ast
import collections.abc
import enum
import gzip
import io
import json
import os
import re
import sys
import types
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

import binaryninja as bn
import pytest

from symbolic_constants import bn_adapter as adapter
from symbolic_constants import plugin
from symbolic_constants.core.config import key
from symbolic_constants.core.corpus import is_identifier
from symbolic_constants.core.errors import ParseError
from symbolic_constants.core.report import NOT_DISPLAYABLE_ROW
from symbolic_constants.core.state import Equate, Site, SiteKey, State
from symbolic_constants.core.values import parse_int_text

from views import OP, TT, add_function, call, hlil_call, mnemonic, mov, push, token

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = os.path.normcase(os.path.dirname(os.path.abspath(adapter.__file__)))
MENU = plugin.MENU
STATE_KEY = adapter.STATE_KEY
BACKUP_KEY = adapter.STATE_BACKUP_KEY
ENUM_DISPLAY = int(bn.IntegerDisplayType.EnumerationDisplayType)
RAISE = "raise"
EMPTY = "empty"
#: Raise a :class:`Hostile` exception, while the log and the user interface fail too.
HOSTILE = "raise-any"
#: Answer with one part (of a pair, or of every pair of an iteration) empty.
PARTS = ("empty-part0", "empty-part1")
#: Answer None where the API's own "nothing" is another value (``get_metadata`` answers the default it is given):
#: an answer it never gives, which is never taken for "nothing".
NONE = "none"
#: A write that Binary Ninja ignores: no exception, and no effect.
IGNORED = "ignored"
#: Answer with a member list (or an enumeration or a copy of one) that lacks its first member, or that holds it
#: with another value: the answer of another enumeration, or a copy that lost or changed a member on the way.
PARTIAL = ("partial-drop", "partial-value")
#: Answer a list (of the functions or the basic blocks at an address) with its first entry left out: an answer that
#: lacks a function, which the other listing of the address contradicts.
PARTIAL_LIST = "partial-list"
#: The most accesses of one API a scenario has faulted one at a time (``Fault.nth``).
NTH_MAX = 8
#: The APIs every access of which is faulted on its own, whatever their number: the fields of a token, since a token
#: that cannot be read changes the identity (the operand index, whether it is a memory operand) of every operand after
#: it on its line.
EVERY_ACCESS = frozenset({"InstructionTextToken.type", "InstructionTextToken.text", "InstructionTextToken.value",
                          "InstructionTextToken.size", "InstructionTextToken.operand", "InstructionTextToken.address"})
#: The log and the report (they fail too in the hostile mode; the message box is a prompt as well, so it answers).
FAILURE_PATH = frozenset({"bn.log_info", "bn.log_warn", "bn.log_error", "BinaryView.show_markdown_report"})
_MISSING = object()

# --------------------------------------------------------------------------- the fault controller


class _Unprintable(Exception):
    """An exception whose text cannot be made (``str`` and ``repr`` raise)."""

    def __str__(self) -> str:
        raise RuntimeError("this exception has no text")

    def __repr__(self) -> str:
        raise RuntimeError("this exception has no representation")


class Hostile(_Unprintable, KeyError, ValueError, TypeError, AttributeError, MemoryError):
    """What a fault raises in the hostile mode: every exception type a handler might single out at once (a
    ``KeyError`` taken for absence, an ``AttributeError`` swallowed by an attribute lookup), without a text."""


class HostileFile(_Unprintable, KeyError, ValueError, TypeError, MemoryError, OSError):
    """:class:`Hostile` for a file read, an ``OSError`` too (Python cannot make one exception both an
    ``AttributeError`` and an ``OSError``)."""


class Fault(NamedTuple):
    """One API that raises or answers empty: for a whole run, or only at its ``nth`` access (counted over every
    access of the run), or (``scope`` set) only on the object tagged so."""

    api: str
    mode: str
    scope: str = ""
    nth: int = 0


class _Control:
    """The faults of the current run, how often the first one was hit, and what the plugin used.

    ``recorded`` holds ``(api, function, caller)`` for every access, and ``lines`` ``(api, file, line)``: the call
    sites, for the inventory tests; ``used`` the APIs whose value was read or which were called (the matrix holds
    only those); ``counts`` how often each API was accessed (the n-th access faults count them); ``sequence`` every
    access in order, as ``(api, its access number)``, and ``first_hit`` the position there of the first access the
    first fault hit (the refusal cases fault what comes after it); ``lied`` whether an empty or partial answer
    replaced another one.
    """

    def __init__(self) -> None:
        self.active = False
        self.faults: Tuple[Fault, ...] = ()
        self.hits = 0
        self.lied = False
        self.recorded: Set[Tuple[str, str, str]] = set()
        self.lines: Set[Tuple[str, str, int]] = set()
        self.scoped: Set[Tuple[str, str]] = set()
        self.used: Set[str] = set()
        self.counts: Dict[str, int] = {}
        self.sequence: List[Tuple[str, int]] = []
        self.first_hit: Optional[int] = None

    @property
    def fault(self) -> Optional[Fault]:
        return self.faults[0] if self.faults else None

    def reset(self, fault: Optional[Fault], also: Sequence[Fault] = ()) -> None:
        self.active = False
        self.faults = ((fault,) if fault is not None else ()) + tuple(also)
        self.hits = 0
        self.lied = False
        self.recorded = set()
        self.lines = set()
        self.scoped = set()
        self.used = set()
        self.counts = {}
        self.sequence = []
        self.first_hit = None

    def count(self, api: str) -> None:
        """One more access of ``api``, at the end of :attr:`sequence`."""
        self.counts[api] = self.counts.get(api, 0) + 1
        self.sequence.append((api, self.counts[api]))


CONTROL = _Control()
_PLUGIN_CODE: Dict[Any, bool] = {}


def _is_plugin(code: Any) -> bool:
    """Whether ``code`` belongs to the plugin's package (any name it was imported under)."""
    known = _PLUGIN_CODE.get(code)
    if known is None:
        known = os.path.normcase(os.path.abspath(code.co_filename)).startswith(PACKAGE_DIR + os.sep)
        _PLUGIN_CODE[code] = known
    return known


def _function_of(frame: Any) -> Tuple[str, Any]:
    """``module.function`` of a frame; a comprehension or a lambda counts as the function that runs it."""
    hops = 0
    while frame is not None and frame.f_code.co_name.startswith("<") and frame.f_code.co_name != "<module>" and \
            hops < 4:
        frame = frame.f_back
        hops += 1
    if frame is None:
        return "?", None
    module = str(frame.f_globals.get("__name__", "?")).rsplit(".", 1)[-1]
    return f"{module}.{frame.f_code.co_name}", frame


def _observe(api: str, frame: Any, count: bool = True) -> None:
    """Record that the plugin used ``api``: from which function, called by which function of the plugin, and on
    which line of which file (the call site); ``count`` it as an access (a class is accessed when it is constructed,
    not when it is named)."""
    here, own = _function_of(frame)
    caller = "?"
    above = own.f_back if own is not None else None
    while above is not None and not _is_plugin(above.f_code):
        above = above.f_back
    if above is not None:
        caller = _function_of(above)[0]
    CONTROL.recorded.add((api, here, caller))
    CONTROL.lines.add((api, os.path.basename(frame.f_code.co_filename), frame.f_lineno))
    if count:
        CONTROL.count(api)


def _fault_for(api: str, obj: Any) -> Optional[Fault]:
    """The fault of this access of ``api`` (on ``obj``), if any; :func:`_observe` counted the access first, and the
    scope ``obj`` is tagged with is noted (only the scopes an API was used on are faulted on their own)."""
    scope = getattr(obj, "_fi_scope", "") if obj is not None else ""
    if scope:
        CONTROL.scoped.add((api, scope))
    for fault in CONTROL.faults:
        if fault.api != api:
            continue
        if fault.scope and getattr(obj, "_fi_scope", "") != fault.scope:
            continue
        if fault.nth and CONTROL.counts.get(api, 0) != fault.nth:
            continue
        return fault
    primary = CONTROL.fault
    if primary is not None and primary.mode == HOSTILE and api in FAILURE_PATH:
        return Fault(api, HOSTILE)  # the failure path fails the same way (not a hit of the fault)
    return None


def _hit(api: str) -> None:
    """Count a hit when ``api`` is the API of the run's first fault (and note where in the sequence the first one
    was)."""
    if CONTROL.fault is not None and CONTROL.fault.api == api:
        CONTROL.hits += 1
        if CONTROL.first_hit is None:
            CONTROL.first_hit = len(CONTROL.sequence) - 1


def _raise(api: str, mode: str = RAISE) -> None:
    _hit(api)
    if mode == HOSTILE:
        raise (HostileFile if api.startswith("open@") else Hostile)(f"fault injected: {api}")
    if api.startswith("open@"):
        raise OSError(f"fault injected: {api}")
    raise RuntimeError(f"fault injected: {api}")


def _raises(fault: Fault) -> bool:
    return fault.mode in (RAISE, HOSTILE)


def _converted(value: Any) -> Any:
    """The empty answer of the same kind as ``value``: an empty string, list or mapping, False, or None."""
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return ""
    if isinstance(value, (bytes, bytearray)):
        return b""
    if isinstance(value, collections.abc.Mapping):
        return {}
    if isinstance(value, (list, tuple, set, frozenset, collections.abc.Iterator)):
        return []
    return None


def _is_empty(value: Any) -> bool:
    """Whether ``value`` is itself an empty answer (so an empty answer in its place says nothing else)."""
    if value is None or value is False:
        return True
    if isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset)):
        return not value
    return False


def _empty(api: str, compute: Optional[Callable[[], Any]]) -> Any:
    """The empty answer of ``api``; ``compute`` gives the real one, so a counterpart can tell whether the empty
    answer replaced one that was not empty (:attr:`_Control.lied`)."""
    spec = APIS.get(api)
    real: Any = _MISSING
    if compute is not None and spec is not None and spec.counterpart:
        real = compute()
        CONTROL.lied = CONTROL.lied or not _is_empty(real)
    if spec is not None and spec.empty is not CONVERT:
        if spec.empty is EMPTY_ITERATOR:
            return iter(())
        return type(spec.empty)() if isinstance(spec.empty, (list, dict)) else spec.empty
    if compute is None:
        return None
    return _converted(compute() if real is _MISSING else real)


def _partial(value: Any, index: int) -> Any:
    """``value`` (a pair, or an iteration of pairs) with part ``index`` of each pair empty and the rest as it is."""
    def one(item: Any) -> Any:
        if isinstance(item, tuple) and index < len(item):
            parts = list(item)
            parts[index] = _converted(parts[index])
            return tuple(parts)
        return item

    if isinstance(value, tuple):
        return one(value)
    if isinstance(value, list):
        return [one(item) for item in value]
    if isinstance(value, collections.abc.Iterator):
        return (one(item) for item in value)
    return value


def _changed_members(members: List[Tuple[Any, Any]], mode: str) -> List[Tuple[Any, Any]]:
    """``(name, value)`` members with the first left out (``partial-drop``) or holding another value."""
    if not members:
        return members
    if mode == PARTIAL[0]:
        return members[1:]
    name, value = members[0]
    return [(name, (value or 0) ^ 0x10)] + list(members[1:])


def _partial_members(value: Any, mode: str) -> Any:
    """The answer of mode ``mode`` (one of :data:`PARTIAL`) in place of ``value``: a member list, or an enumeration
    or a copy of one (a new object holding the changed members as stored); anything else as it is.  An answer that
    differs from the real one marks the run (:attr:`_Control.lied`), so a counterpart read can contradict it."""
    if isinstance(value, list) and all(isinstance(item, bn.EnumerationMember) for item in value):
        members = [(member.name, member.value) for member in value]
        changed = _changed_members(members, mode)
        CONTROL.lied = CONTROL.lied or changed != members
        return [bn.EnumerationMember(name, member_value) for name, member_value in changed]
    if isinstance(value, (bn.EnumerationType, bn.EnumerationBuilder)):
        stored = list(value.__dict__["_members"])
        changed = _changed_members(stored, mode)
        CONTROL.lied = CONTROL.lied or changed != stored
        copy = type(value).__new__(type(value))
        copy.__dict__.update(value.__dict__)
        copy.__dict__["_members"] = changed
        return copy
    return value


def _partial_list(value: Any) -> Any:
    """``value`` (a list, or an iteration) with its first entry left out; the run is marked when that changed it."""
    items = list(value) if value is not None else []
    CONTROL.lied = CONTROL.lied or bool(items)
    return items[1:]


def _answer(api: str, fault: Fault, compute: Callable[[], Any]) -> Any:
    """What a faulted access answers in a mode that does not raise (``compute`` gives the real answer)."""
    _hit(api)
    if fault.mode == PARTIAL_LIST:
        return _partial_list(compute())
    if fault.mode in PARTS:
        return _partial(compute(), PARTS.index(fault.mode))
    if fault.mode in PARTIAL:
        return _partial_members(compute(), fault.mode)
    if fault.mode in (NONE, IGNORED):
        return None
    return _empty(api, compute)


def _faulty(api: str, fault: Fault, method: Optional[Callable[..., Any]] = None) -> Callable[..., Any]:
    def faulty(*args: Any, **kwargs: Any) -> Any:
        CONTROL.used.add(api)
        if _raises(fault):
            _raise(api, fault.mode)
        spec = APIS.get(api)
        if fault.mode in (NONE, IGNORED):  # None, or a write that is ignored: nothing happens
            _hit(api)
            if fault.mode == IGNORED and spec is not None and spec.ignored is not None and method is not None:
                return spec.ignored(method.__self__, *args, **kwargs)  # its answer, without its effect
            return None
        if fault.mode in PARTIAL and method is not None:
            _hit(api)
            return _partial_members(method(*args, **kwargs), fault.mode)
        if fault.mode == PARTIAL_LIST and method is not None:
            _hit(api)
            return _partial_list(method(*args, **kwargs))
        if fault.mode == EMPTY and spec is not None and spec.empty is CALLER_DEFAULT:
            _hit(api)  # the API's own "nothing": the default the caller gave
            default = args[1] if len(args) > 1 else kwargs.get("default")
            if method is not None and spec.counterpart:
                CONTROL.lied = CONTROL.lied or method(*args, **kwargs) is not default
            return default
        if method is None or (fault.mode not in PARTS and not (spec is not None and spec.counterpart)):
            _hit(api)
            return _empty(api, None)
        return _answer(api, fault, lambda: method(*args, **kwargs))

    faulty.__name__ = api
    return faulty


def _recording(api: str, function: Callable[..., Any]) -> Callable[..., Any]:
    """``function`` as it is, noting that the plugin called ``api`` (a method only read is not used)."""

    def recorded(*args: Any, **kwargs: Any) -> Any:
        CONTROL.used.add(api)
        return function(*args, **kwargs)

    return recorded


# --------------------------------------------------------------------------- hooks on the fake API

_KINDS: Dict[Tuple[type, str], bool] = {}
_NAMES: Dict[Tuple[type, str], Optional[str]] = {}
#: The fake API's names of a background task (the plugin's own task classes add the rest).
_TASK_API = frozenset({"progress", "cancelled", "can_cancel", "finished", "started", "start", "finish", "cancel",
                       "join"})
_METHOD_TYPES = ("method_descriptor", "wrapper_descriptor", "builtin_function_or_method", "classmethod_descriptor")


def _is_method(cls: type, name: str) -> bool:
    """Whether ``name`` is a method of ``cls`` (a property or an instance attribute is not)."""
    found = _KINDS.get((cls, name))
    if found is None:
        found = False
        for klass in cls.__mro__:
            if name in klass.__dict__:
                member = klass.__dict__[name]
                found = isinstance(member, (types.FunctionType, staticmethod, classmethod)) or \
                    type(member).__name__ in _METHOD_TYPES
                break
        _KINDS[(cls, name)] = found
    return found


def _api_name(cls: type, name: str) -> Optional[str]:
    """``<fake class>.<name>``, or None for a name the plugin's own subclass of a fake class adds."""
    marker = (cls, name)
    if marker in _NAMES:
        return _NAMES[marker]
    fake = next((klass for klass in cls.__mro__ if klass.__module__ == bn.__name__), None)
    plugin_class = _is_plugin_class(cls)
    result = None
    if fake is not None and (not plugin_class or name in _TASK_API):
        result = f"{fake.__name__}.{name}"
    _NAMES[marker] = result
    return result


def _is_plugin_class(cls: type) -> bool:
    module = sys.modules.get(cls.__module__)
    path = getattr(module, "__file__", None) or ""
    return bool(path) and os.path.normcase(os.path.abspath(path)).startswith(PACKAGE_DIR + os.sep)


def _getattribute_hook(original: Callable[[Any, str], Any]) -> Callable[[Any, str], Any]:
    def __getattribute__(self: Any, name: str) -> Any:
        if not CONTROL.active or name[:1] == "_":
            return original(self, name)
        frame = sys._getframe(1)
        if not _is_plugin(frame.f_code):
            return original(self, name)
        cls = type(self)
        api = _api_name(cls, name)
        if api is None:
            return original(self, name)
        _observe(api, frame)
        fault = _fault_for(api, self)
        if fault is None:
            value = original(self, name)
            if _is_method(cls, name):
                return _recording(api, value)
            CONTROL.used.add(api)
            return value
        CONTROL.used.add(api)
        if api == "BackgroundTaskThread.finish":  # finishing was attempted, though it fails
            self.__dict__["_fi_finish_tried"] = True
        spec = APIS.get(api)
        absent = fault.mode == EMPTY and spec is not None and spec.at_access
        if _is_method(cls, name) and not absent:
            return _faulty(api, fault, original(self, name))
        if _raises(fault):
            _raise(api, fault.mode)
        return _answer(api, fault, lambda: original(self, name))

    return __getattribute__


def _coupled_fault(apis: Sequence[str], obj: Any) -> Optional[Fault]:
    """A fault of the whole run that raises on one of ``apis`` (for ``obj``, when it is scoped): what a call that
    reads them raises too (Binary Ninja's hash of a function reads its start and architecture)."""
    for fault in CONTROL.faults:
        if fault.api in apis and _raises(fault) and not fault.nth and \
                (not fault.scope or getattr(obj, "_fi_scope", "") == fault.scope):
            return fault
    return None


def _dunder_hook(api: str, original: Callable[..., Any], only: Optional[str] = None,
                 reads: Sequence[str] = ()) -> Callable[..., Any]:
    """A hook for a method Python calls implicitly (iteration, item assignment, attribute assignment, __init__,
    hashing); ``reads`` are the APIs the method reads itself, whose raising faults it raises too."""

    def hook(self: Any, *args: Any, **kwargs: Any) -> Any:
        if CONTROL.active and (only is None or (args and args[0] == only)):
            frame = sys._getframe(1)
            if _is_plugin(frame.f_code):
                _observe(api, frame)
                CONTROL.used.add(api)
                fault = _fault_for(api, self) or _coupled_fault(reads, self)
                if fault is not None:
                    if _raises(fault):
                        _raise(api, fault.mode)
                    if fault.mode in PARTS:
                        return _answer(api, fault, lambda: original(self, *args, **kwargs))
                    _hit(api)
                    if fault.mode == IGNORED:  # a write that is ignored: nothing happens
                        return None
                    return _empty(api, None)
        return original(self, *args, **kwargs)

    return hook


def _fake_classes() -> List[type]:
    found: List[type] = []
    for value in vars(bn).values():
        if isinstance(value, type) and value.__module__ == bn.__name__ and not issubclass(value, enum.Enum) and \
                value not in found:
            found.append(value)
    return found


def _hooked_classes() -> List[type]:
    """The fake classes whose attribute reads are hooked: those without a fake base, and those with their own
    ``__getattribute__`` (a hook on a base covers its subclasses)."""
    classes = _fake_classes()
    return [cls for cls in classes if not any(base in classes for base in cls.__mro__[1:]) or
            "__getattribute__" in cls.__dict__]


HOOKED = _hooked_classes()


class _BnModule(types.ModuleType):
    """Stands for ``binaryninja`` in the plugin's modules: records ``bn.<name>`` and faults the chosen one."""

    def __init__(self, real: types.ModuleType) -> None:
        super().__init__(real.__name__)
        object.__setattr__(self, "_fi_real", real)

    def __getattr__(self, name: str) -> Any:
        value = getattr(object.__getattribute__(self, "_fi_real"), name)
        if not CONTROL.active or name[:1] == "_":
            return value
        frame = sys._getframe(1)
        if not _is_plugin(frame.f_code):
            return value
        api = f"bn.{name}"
        if name in _CLASS_PROXIES:
            _observe(api, frame)
            CONTROL.used.add(api)
            return _ClassProxy(name, value)
        spec = APIS.get(api)
        if isinstance(value, type) and spec is not None and spec.modes:
            _observe(api, frame, count=False)
            return _class_fault(api, value)
        _observe(api, frame)
        fault = _fault_for(api, None)
        if fault is not None and callable(value):
            return _faulty(api, fault, value)
        if isinstance(value, (types.FunctionType, types.BuiltinFunctionType)):
            return _recording(api, value)
        CONTROL.used.add(api)  # a class or a constant: used where it is named
        return value


class _ClassProxy:
    """``bn.Type`` and ``bn.PluginCommand``: records the class attributes the plugin uses."""

    def __init__(self, owner: str, cls: type) -> None:
        self._fi_owner = owner
        self._fi_cls = cls

    def __getattr__(self, attr: str) -> Any:
        value = getattr(self._fi_cls, attr)
        if not CONTROL.active or attr[:1] == "_":
            return value
        frame = sys._getframe(1)
        if not _is_plugin(frame.f_code):
            return value
        api = f"{self._fi_owner}.{attr}"
        _observe(api, frame)
        CONTROL.used.add(api)
        fault = _fault_for(api, None)
        if fault is not None and callable(value):
            return _faulty(api, fault, value)
        return value

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._fi_cls(*args, **kwargs)


_CLASS_PROXIES = frozenset({"Type", "PluginCommand"})


def _class_fault(api: str, cls: type) -> type:
    """``cls`` as the plugin sees it while ``api`` may be faulted: ``isinstance`` and ``issubclass`` answer as for
    ``cls``, and each construction is one access of ``api`` (counted, and faulted when it is the faulted one)."""

    class _Faultable(type):
        def __instancecheck__(cls_, obj: Any) -> bool:
            return isinstance(obj, cls)

        def __subclasscheck__(cls_, sub: type) -> bool:
            return issubclass(sub, cls)

        def __call__(cls_, *args: Any, **kwargs: Any) -> Any:
            frame = sys._getframe(1)
            if CONTROL.active and _is_plugin(frame.f_code):
                CONTROL.used.add(api)
                CONTROL.count(api)
                fault = _fault_for(api, None)
                if fault is not None:
                    if _raises(fault):
                        _raise(api, fault.mode)
                    _hit(api)
                    return _empty(api, None)
            return cls(*args, **kwargs)

    return _Faultable(cls.__name__, (), {})


def _open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
    """``open`` in the adapter: the bundled data and the headers of the fixtures are served from memory."""
    if CONTROL.active:
        frame = sys._getframe(1)
        if _is_plugin(frame.f_code):
            api = f"open@{frame.f_code.co_name}"
            _observe(api, frame)
            CONTROL.used.add(api)
            fault = _fault_for(api, None)
            if fault is not None:
                if _raises(fault):
                    _raise(api, fault.mode)
                _hit(api)
                return io.BytesIO(b"")
            if api == "open@bundled_corpus":
                return io.BytesIO(SMALL_CORPUS)
            if api == "open@read_header":
                served = HEADERS.get(os.path.basename(str(file)))
                if served is None:
                    raise FileNotFoundError(str(file))
                return io.BytesIO(served)
    return open(file, mode, *args, **kwargs)


# --------------------------------------------------------------------------- the API table

#: ``Api.empty`` default: the empty answer of the same kind as the real one (see :func:`_converted`).
CONVERT = object()
#: The empty answer of an iteration: an iterator over nothing.
EMPTY_ITERATOR = object()
#: The empty answer of ``get_metadata``: the default the caller gave (its own answer that nothing is stored).
CALLER_DEFAULT = object()
BOTH = (RAISE, EMPTY)
RAISES = (RAISE,)


@dataclass(frozen=True)
class Api:
    """How one API is faulted.

    ``modes`` are the faults it takes (none: a name bound once, at import, never at run time).  ``empty`` is its
    empty answer (a method: what the call returns; an attribute: its value), ``at_access`` makes the empty answer
    an absent API (the attribute itself is None).  ``cancel``: the empty answer is the user's own choice (a prompt
    cancelled), which needs no message.  ``reader``: a read of the view's data, whose failure must not end the
    command through the generic failure handler (I1) and must always be said (I2); writes, prompts, logging and
    the task machinery may end it, and need a message only when the outcome differs.  ``ranking``: a read that
    only orders the names offered (call hints, the order of IL expressions); its failure needs a message only when
    the outcome differs.  ``absent``: the empty answer is one the real API gives when there is nothing (no
    function there, no IL, no such type, an auto-numbered member), so a run that acts on it does what it should
    for a view without that thing; such a case is held to I1, I3, I4 and I5 only (the fault-free run is no truth
    for it), unless the plugin asked ``counterpart``, the API that answers the same question another way, in the
    same run while the empty answer replaced one that was not empty: then the two answers contradict each other,
    and the plugin must take the question for unknown (the case is held to every invariant).  ``agrees``: the APIs
    whose empty answer says the same as this one's (no function holds an address, and no basic block is there), so
    two of them faulted together tell one untruth that no second read can see through, and that pair is no case.
    ``parts``: the answer is a pair (or an iteration of pairs), and each part is also emptied on its own.
    ``partial``: the answer is a member list (or an enumeration or a copy of one), also answered with a member
    left out or holding another value (:data:`PARTIAL`); ``partial_answer`` makes such an answer one the API
    gives (the members of another enumeration), held like an absent one unless ``counterpart`` contradicts it.
    ``ignored``: what a write that answers something answers when Binary Ninja ignores it (:data:`IGNORED`),
    called with the object and the call's arguments: the answer of the write, without its effect (None: the
    write answers nothing).  ``listing``: the answer is a listing of what is at an address, also answered with
    its first entry left out (:data:`PARTIAL_LIST`): an answer the API gives (fewer functions there), held like
    an absent one unless ``counterpart`` contradicts it.
    """

    modes: Tuple[str, ...]
    empty: Any = CONVERT
    at_access: bool = False
    cancel: bool = False
    reader: bool = True
    ranking: bool = False
    absent: bool = False
    note: str = ""
    parts: int = 0
    counterpart: str = ""
    agrees: Tuple[str, ...] = ()
    partial: bool = False
    partial_answer: bool = False
    ignored: Optional[Callable[..., Any]] = None
    listing: bool = False


def _ui(note: str = "", empty: Any = None) -> Api:
    return Api(BOTH, empty, cancel=True, reader=False, note=note)


def _writer(note: str = "") -> Api:
    """A call that registers or shows something (no data of the view): it may raise."""
    return Api(RAISES, reader=False, note=note)


def _data_writer(note: str = "") -> Api:
    """A write of the view's data: it may raise, or Binary Ninja may ignore it (no exception, no effect)."""
    return Api(RAISES + (IGNORED,), reader=False, note=note)


def _ignored_import(view: Any, name: Any, lib: Any = None) -> Any:
    """What ``import_library_type`` answers when Binary Ninja ignores the import: the reference to the library's
    type, as an import answers it, while the view holds no such type."""
    for library in ([lib] if lib is not None else view._libraries):
        found = library.named_types.get(bn.QualifiedName(name))
        if found is not None:
            return bn.NamedTypeReferenceType(bn.QualifiedName(name), found.width)
    return None


def _static(note: str = "bound once") -> Api:
    return Api((), reader=False, note=note)


APIS: Dict[str, Api] = {
    # binaryninja module: constants bound at import or used as types, logging, UI, constructors
    "bn.HighLevelILOperation": _static("bound at import (L145)"),
    "bn.IntegerDisplayType": _static("bound at import (L148)"),
    "bn.InstructionTextTokenType": _static("bound at import (L151)"),
    "bn.BackgroundTaskThread": _static("base class of the tasks, bound at import"),
    "bn.EnumerationType": _static("isinstance check"),
    "bn.HighLevelILInstruction": _static("isinstance check"),
    "bn.MessageBoxIcon": _static("enumeration constant"),
    "bn.MessageBoxButtonSet": _static("enumeration constant"),
    "bn.MessageBoxButtonResult": _static("enumeration constant"),
    "bn.PluginCommand": _static("class; its methods are recorded as PluginCommand.*"),
    "bn.Type": _static("class; its methods are recorded as Type.*"),
    "bn.log_info": Api(RAISES, reader=False),
    "bn.log_warn": Api(RAISES, reader=False),
    "bn.log_error": Api(RAISES, reader=False),
    "bn.core_ui_enabled": Api(BOTH, False, reader=False, absent=True, note="empty: headless"),
    "bn.show_message_box": _ui("message box; empty: no button pressed"),
    "bn.Settings": Api(RAISES),
    "bn.QualifiedName": Api(RAISES),
    "bn.ChoiceField": Api(RAISES, reader=False),
    "bn.CheckboxField": Api(RAISES, reader=False),
    "bn.get_large_choice_input": _ui(),
    "bn.get_choice_input": _ui(),
    "bn.get_text_line_input": _ui(),
    "bn.get_form_input": _ui(empty=False),
    "bn.get_open_filename_input": _ui(),
    "Type.enumeration": Api(BOTH, note="builds a new enumeration; empty: None, which it never answers"),
    "PluginCommand.register": _writer(),
    "PluginCommand.register_for_address": _writer(),
    "PluginCommand.register_for_range": _writer(),
    # settings
    "Settings.contains": Api(BOTH, False, absent=True, note="empty: the setting is not registered"),
    "Settings.get_string": Api(BOTH, "", note="empty: a stored value the setting does not allow"),
    "Settings.get_bool": Api(BOTH, None, note="empty: a stored value the setting does not allow"),
    "Settings.get_integer": Api(BOTH, None, note="empty: a stored value the setting does not allow"),
    "Settings.register_group": Api(BOTH, False, reader=False, absent=True),
    "Settings.register_setting": Api(BOTH, False, reader=False, absent=True),
    "ChoiceField.result": _ui(),
    "CheckboxField.result": _ui(),
    # the tasks
    "BackgroundTaskThread.__init__": Api(RAISES, reader=False),
    "BackgroundTaskThread.start": Api(RAISES, reader=False),
    "BackgroundTaskThread.finish": Api(RAISES, reader=False),
    "BackgroundTaskThread.cancelled": Api(BOTH, False, reader=False, absent=True),
    "BackgroundTaskThread.progress=": Api(RAISES, reader=False),
    # the view
    "BinaryView.platform": Api(BOTH, absent=True, note="empty: a view without a platform"),
    "BinaryView.arch": Api(BOTH, absent=True, note="empty: a raw view without an architecture"),
    "BinaryView.address_size": Api(BOTH),
    "BinaryView.image_base": Api(BOTH),
    "BinaryView.file": Api(BOTH),
    "BinaryView.read": Api(BOTH, b"", absent=True, note="empty: no bytes there"),
    "BinaryView.functions": Api(BOTH, absent=True),
    "BinaryView.get_functions_containing": Api(BOTH, [], absent=True, counterpart="BinaryView.get_basic_blocks_at",
                                               agrees=("BinaryView.get_basic_blocks_at",), listing=True),
    "BinaryView.get_basic_blocks_at": Api(BOTH, [], absent=True, counterpart="BinaryView.get_functions_containing",
                                          agrees=("BinaryView.get_functions_containing",), listing=True,
                                          note="confirms the listing of the functions at an address whole"),
    # a block is code some function holds: a block of no function never agrees that no function holds the address
    "BasicBlock.function": Api(BOTH, None, absent=True, counterpart="BinaryView.get_functions_containing",
                               note="empty: a block of no function"),
    "BinaryView.get_symbol_at": Api(BOTH, None, ranking=True, absent=True),
    "BinaryView.types": Api(BOTH, absent=True),
    "BinaryView.type_libraries": Api(BOTH, absent=True),
    "BinaryView.session_data": Api(BOTH, absent=True),
    "BinaryView.get_type_by_name": Api(BOTH, None, absent=True, counterpart="BinaryView.get_type_id",
                                       agrees=("BinaryView.get_type_id",)),
    "BinaryView.get_type_id": Api(BOTH, "", absent=True, counterpart="BinaryView.get_type_by_name",
                                  agrees=("BinaryView.get_type_by_name",)),
    "BinaryView.get_type_by_id": Api(BOTH, None, absent=True, counterpart="BinaryView.get_type_name_by_id",
                                     agrees=("BinaryView.get_type_name_by_id",)),
    "BinaryView.get_type_name_by_id": Api(BOTH, None, absent=True, counterpart="BinaryView.get_type_by_id",
                                          agrees=("BinaryView.get_type_by_id",)),
    "BinaryView.define_user_type": _data_writer(),
    "BinaryView.define_user_types": _data_writer(),
    "BinaryView.import_library_type": Api(BOTH + (IGNORED,), None, reader=False, absent=True, ignored=_ignored_import,
                                          note="a write; empty: nothing was imported; ignored: it answers the type "
                                               "but the view does not hold it"),
    # its own "nothing": the default it is given; None is an answer it never gives for a stored document
    "BinaryView.get_metadata": Api(BOTH + (NONE,), CALLER_DEFAULT, absent=True, counterpart="BinaryView.metadata",
                                   agrees=("BinaryView.metadata",),
                                   note="empty: the caller's default (nothing stored); none: None"),
    "BinaryView.metadata": Api(BOTH, absent=True, counterpart="BinaryView.get_metadata",
                               agrees=("BinaryView.get_metadata",),
                               note="every stored key; empty: nothing stored (confirms get_metadata's absence)"),
    "BinaryView.store_metadata": _data_writer(),
    "BinaryView.remove_metadata": _data_writer(),
    # the undo step of a command: three calls of the view, each looked up once when the step begins (empty: a Binary
    # Ninja without the call), each may raise, and each may be ignored (Binary Ninja answers and does nothing)
    "BinaryView.begin_undo_actions": Api(BOTH + (IGNORED,), None, at_access=True, reader=False, absent=True,
                                         ignored=lambda _view, *_args, **_kwargs: "undo-ignored",
                                         note="ignored: it answers a step but begins none"),
    "BinaryView.commit_undo_actions": Api(BOTH + (IGNORED,), None, at_access=True, reader=False, absent=True),
    "BinaryView.revert_undo_actions": Api(BOTH + (IGNORED,), None, at_access=True, reader=False, absent=True,
                                          note="ignored: the view keeps every change of the command"),
    "BinaryView.show_markdown_report": _writer("shows a report"),
    "FileMetadata.filename": Api(BOTH, absent=True),
    "FileMetadata.session_id": Api(BOTH),
    "TypeMapping.__iter__": Api(BOTH, EMPTY_ITERATOR, absent=True, parts=2, note="pairs: (name, type)"),
    "_SessionData.get": Api(BOTH, None, absent=True),
    "_SessionData.__setitem__": _data_writer("session cache"),
    "TypeLibrary.name": Api(BOTH),
    "TypeLibrary.named_types": Api(BOTH, absent=True),
    # types
    # an empty member list is an enumeration without members (C++ debug information holds them): an answer it gives;
    # so is a partial one (another enumeration's), unless the copy's own member list contradicts it
    "EnumerationType.members": Api(BOTH, absent=True, partial=True, partial_answer=True,
                                   counterpart="EnumerationBuilder.members",
                                   note="empty: an enumeration without members"),
    "EnumerationType.width": Api(BOTH),
    # empty: unsigned, an answer an unsigned enumeration gives; the copy's own read of it contradicts a wrong one
    "EnumerationType.signed": Api(BOTH, absent=True, counterpart="EnumerationBuilder.signed"),
    "EnumerationType.mutable_copy": Api(BOTH, partial=True, note="the copy the new members are appended to"),
    "EnumerationBuilder.members": Api(BOTH, partial=True, counterpart="EnumerationType.members",
                                      note="the copy's own member list, an independent read of the members"),
    "EnumerationBuilder.width": Api(BOTH, note="the copy's own width, an independent read of the type's"),
    "EnumerationBuilder.signed": Api(BOTH, absent=True, counterpart="EnumerationType.signed",
                                     note="the copy's own signedness, an independent read of the type's"),
    "EnumerationBuilder.append": Api(RAISES + (IGNORED,), note="appends a member on the core side"),
    "EnumerationBuilder.immutable_copy": Api(BOTH, partial=True, note="the extended enumeration; empty: None"),
    "EnumerationMember.name": Api(BOTH),
    "EnumerationMember.value": Api(BOTH, absent=True, note="empty: an auto-numbered member"),
    "NamedTypeReferenceType.name": Api(BOTH, absent=True),
    "QualifiedName.name": Api(BOTH),
    # functions and code
    "Function.start": Api(BOTH),
    "Function.arch": Api(BOTH),
    "Function.instructions": Api(BOTH, parts=2, note="pairs: (tokens, address); every function has one"),
    "Function.address_ranges": Api(BOTH),
    "Function.get_llils_at": Api(BOTH, [], absent=True),
    "Function.get_int_display_type_and_typeid": Api(BOTH, None, parts=2, note="a pair: (display type, type id)"),
    "Function.set_int_display_type": _data_writer(),
    # Binary Ninja's own hash and equality of a function (by its handle): two objects of one function are found
    # again; empty: another function (a hash that tells nothing, or two objects that are not the same function)
    "Function.__hash__": Api(BOTH, 0, absent=True, note="keeps what a command read of a function"),
    "Function.__eq__": Api(BOTH, False, absent=True, note="keeps what a command read of a function"),
    "AddressRange.start": Api(BOTH),
    "AddressRange.end": Api(BOTH),
    "Architecture.name": Api(BOTH),
    "Architecture.max_instr_length": Api(BOTH),
    "Architecture.get_instruction_text": Api(BOTH, None, parts=2, note="empty: no text for an address a function "
                                                                       "holds; a pair: (tokens, length)"),
    "Platform.name": Api(BOTH),
    "InstructionTextToken.type": Api(BOTH),
    "InstructionTextToken.text": Api(BOTH, absent=True),
    "InstructionTextToken.value": Api(BOTH),
    "InstructionTextToken.size": Api(BOTH),
    "InstructionTextToken.operand": Api(BOTH),
    "InstructionTextToken.address": Api(BOTH),
    "DisassemblyTextLine.tokens": Api(BOTH, note="every line Binary Ninja renders has a token"),
    "LowLevelILInstruction.hlils": Api(BOTH, absent=True),
    "HighLevelILInstruction.expr_index": Api(BOTH),
    "HighLevelILInstruction.address": Api(BOTH, ranking=True, note="orders the expressions"),
    "HighLevelILInstruction.parent": Api(BOTH, absent=True, note="empty: a top-level expression"),
    "HighLevelILInstruction.lines": Api(BOTH),
    "HighLevelILInstruction.operation": Api(BOTH, ranking=True, absent=True, note="call hints"),
    "HighLevelILInstruction.operands": Api(BOTH, ranking=True, absent=True, note="call hints"),
    "HighLevelILInstruction.constant": Api(BOTH, ranking=True, absent=True, note="call hints"),
    "HighLevelILInstruction.dest": Api(BOTH, ranking=True, absent=True, note="call hints"),
    "HighLevelILInstruction.params": Api(BOTH, ranking=True, absent=True, note="call hints"),
    "CoreSymbol.short_name": Api(BOTH, ranking=True, absent=True, note="call hints"),
    # files
    "open@bundled_corpus": Api(RAISES, note="the bundled data file; raises OSError"),
    "open@read_header": Api(RAISES, note="the header file; raises OSError"),
}

# --------------------------------------------------------------------------- the inventory of call sites

#: A call-site anchor of the plugin's source: ``# bn: <name>`` at the end of the line that makes the call (the anchor
#: is the statement that holds that line), or alone on the line before the statement that makes it.
_ANCHOR = re.compile(r"#\s*bn:\s*([a-z0-9][a-z0-9-]*)\s*$")
#: The plugin's modules that call Binary Ninja, by the file name the call sites are recorded with.
SOURCES = {os.path.basename(module.__file__): module.__file__ for module in (adapter, plugin)}


def _statements(source: str) -> List[ast.stmt]:
    return [node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.stmt)]


def _span(statement: ast.stmt) -> Tuple[int, int]:
    """The lines of ``statement`` an anchor marks: a simple statement whole, a compound one (a ``with``, a loop, a
    class...) by its header alone, so an anchor never covers the body below it."""
    body = getattr(statement, "body", None)
    if isinstance(body, list) and body and isinstance(body[0], ast.stmt):
        return statement.lineno, max(statement.lineno, body[0].lineno - 1)
    return statement.lineno, statement.end_lineno


def anchors() -> Dict[str, Tuple[str, int, int]]:
    """``name -> (file, first line, last line)`` of the statement each anchor of the plugin's source marks."""
    found: Dict[str, Tuple[str, int, int]] = {}
    for name, path in SOURCES.items():
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        statements = _statements(source)
        for number, line in enumerate(source.splitlines(), 1):
            match = _ANCHOR.search(line)
            if match is None:
                continue
            if line[:match.start()].strip():  # at the end of a line of code: the innermost statement holding it
                holding = [node for node in statements if node.lineno <= number <= node.end_lineno]
                statement = min(holding, key=lambda node: (node.end_lineno - node.lineno, -node.lineno))
            else:  # alone on its line: the statement that starts next
                following = [node for node in statements if node.lineno > number]
                first = min(node.lineno for node in following)
                statement = min((node for node in following if node.lineno == first),
                                key=lambda node: node.end_lineno - node.lineno)
            assert match.group(1) not in found, f"the anchor {match.group(1)} marks two call sites"
            found[match.group(1)] = (name,) + _span(statement)
    return found


#: ``(anchor, APIs)`` of every call site of Binary Ninja in the plugin's source: each one is marked in the source
#: (see :data:`_ANCHOR`), discovery (the fault-free runs and :data:`FAULT_PROBES`) must reach each API there, and
#: every call site discovery reaches must be one of these, so a call site that is added, or that no run executes
#: (in a function that runs, or not), fails the inventory tests.
INVENTORY: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("hlil-calls", ("bn.HighLevelILOperation",)),
    ("hlil-callees", ("bn.HighLevelILOperation",)),
    ("hlil-constants", ("bn.HighLevelILOperation",)),
    ("display-enum", ("bn.IntegerDisplayType",)),
    ("display-default", ("bn.IntegerDisplayType",)),
    ("token-types", ("bn.InstructionTextTokenType",)),
    ("log-writers", ("bn.log_error", "bn.log_info", "bn.log_warn")),
    ("call-of", ("BinaryView.begin_undo_actions", "BinaryView.commit_undo_actions", "BinaryView.define_user_types",
                 "BinaryView.revert_undo_actions")),
    ("ui-enabled", ("bn.core_ui_enabled",)),
    ("message-icon", ("bn.MessageBoxIcon",)),
    ("message-box", ("bn.MessageBoxButtonSet", "bn.show_message_box")),
    ("report-show", ("BinaryView.show_markdown_report",)),
    ("settings-open", ("bn.Settings",)),
    ("settings-contains", ("Settings.contains",)),
    ("settings-get", ("Settings.get_bool", "Settings.get_integer", "Settings.get_string")),
    ("named-name", ("Architecture.name", "Platform.name")),
    ("view-platform", ("BinaryView.platform",)),
    ("view-arch", ("BinaryView.arch",)),
    ("view-address-size", ("BinaryView.address_size",)),
    ("image-base", ("BinaryView.image_base",)),
    ("function-start", ("Function.start",)),
    ("function-arch", ("Function.arch",)),
    ("function-arch-name", ("Architecture.name",)),
    ("function-known", ("Function.__eq__", "Function.__hash__")),
    ("function-keep", ("Function.__eq__", "Function.__hash__")),
    ("function-same", ("Function.__eq__",)),
    ("bundled-open", ("open@bundled_corpus",)),
    ("is-enum", ("bn.EnumerationType",)),
    ("qualified-check", ("bn.QualifiedName",)),
    ("qualified-parts", ("QualifiedName.name",)),
    ("qualified-make", ("bn.QualifiedName",)),
    ("type-by-name", ("BinaryView.get_type_by_name", "BinaryView.get_type_id")),
    ("type-name-by-id", ("BinaryView.get_type_name_by_id",)),
    ("type-by-id", ("BinaryView.get_type_by_id",)),
    ("member-value", ("EnumerationMember.value",)),
    ("member-name", ("EnumerationMember.name",)),
    ("enum-members", ("EnumerationType.members",)),
    ("enum-width", ("EnumerationType.width",)),
    ("view-types", ("BinaryView.types",)),
    ("view-types-iterate", ("TypeMapping.__iter__",)),
    ("type-libraries", ("BinaryView.type_libraries",)),
    ("library-name", ("TypeLibrary.name",)),
    ("session-data", ("BinaryView.session_data",)),
    ("session-get", ("_SessionData.get",)),
    ("library-types", ("TypeLibrary.named_types",)),
    ("session-notes-keep", ("_SessionData.__setitem__",)),
    ("session-index-keep", ("_SessionData.__setitem__",)),
    ("token-type", ("InstructionTextToken.type",)),
    ("token-fields", ("InstructionTextToken.address", "InstructionTextToken.operand", "InstructionTextToken.size",
                      "InstructionTextToken.text", "InstructionTextToken.value")),
    ("disassembly-read", ("Architecture.max_instr_length", "BinaryView.read")),
    ("disassembly-text", ("Architecture.get_instruction_text",)),
    ("expr-index", ("HighLevelILInstruction.expr_index",)),
    ("expr-address", ("HighLevelILInstruction.address",)),
    ("expr-parent", ("HighLevelILInstruction.parent",)),
    ("llils-at", ("Function.get_llils_at",)),
    ("llil-hlils", ("LowLevelILInstruction.hlils",)),
    ("functions-containing", ("BinaryView.get_functions_containing",)),
    ("statement-lines", ("HighLevelILInstruction.lines",)),
    ("line-tokens", ("DisassemblyTextLine.tokens",)),
    ("callee-operation", ("HighLevelILInstruction.operation",)),
    ("callee-symbol", ("BinaryView.get_symbol_at", "HighLevelILInstruction.constant")),
    ("callee-name", ("CoreSymbol.short_name",)),
    ("call-operation", ("HighLevelILInstruction.operation",)),
    ("call-operands", ("HighLevelILInstruction.operands", "bn.HighLevelILInstruction")),
    ("parent-operation", ("HighLevelILInstruction.operation",)),
    ("call-dest", ("HighLevelILInstruction.dest",)),
    ("call-params", ("HighLevelILInstruction.params",)),
    ("param-constant", ("HighLevelILInstruction.constant", "HighLevelILInstruction.operation")),
    ("display-read", ("Function.get_int_display_type_and_typeid",)),
    ("display-write", ("Function.set_int_display_type",)),
    ("enum-facts-width", ("EnumerationType.width",)),
    ("enum-facts-signed", ("EnumerationType.signed",)),
    ("builder-width", ("EnumerationBuilder.width",)),
    ("builder-signed", ("EnumerationBuilder.signed",)),
    ("builder-members", ("EnumerationBuilder.members",)),
    ("enum-create", ("Type.enumeration", "bn.Type")),
    ("enum-copy", ("EnumerationType.mutable_copy",)),
    ("enum-append", ("EnumerationBuilder.append",)),
    ("enum-build", ("EnumerationBuilder.immutable_copy",)),
    ("define-type", ("BinaryView.define_user_type",)),
    ("import-lib", ("BinaryView.type_libraries", "TypeLibrary.name")),
    ("import-type", ("BinaryView.import_library_type",)),
    ("imported-name", ("NamedTypeReferenceType.name",)),
    ("metadata-get", ("BinaryView.get_metadata",)),
    ("metadata-all", ("BinaryView.metadata",)),
    ("metadata-remove", ("BinaryView.remove_metadata",)),
    ("metadata-store", ("BinaryView.store_metadata",)),
    ("function-instructions", ("Function.instructions",)),
    ("view-functions", ("BinaryView.functions",)),
    ("function-ranges", ("Function.address_ranges",)),
    ("range-bounds", ("AddressRange.end", "AddressRange.start")),
    ("basic-blocks", ("BinaryView.get_basic_blocks_at",)),
    ("block-function", ("BasicBlock.function",)),
    ("header-open", ("open@read_header",)),
    ("settings-registry", ("bn.Settings",)),
    ("settings-group", ("Settings.register_group",)),
    ("settings-register", ("Settings.contains", "Settings.register_setting")),
    ("file-name", ("BinaryView.file", "FileMetadata.filename")),
    ("session-id", ("BinaryView.file", "FileMetadata.session_id")),
    ("task-finish", ("BackgroundTaskThread.finish",)),
    ("task-start", ("BackgroundTaskThread.start",)),
    ("task-base", ("bn.BackgroundTaskThread",)),
    ("task-begin", ("BackgroundTaskThread.__init__",)),
    ("task-progress", ("BackgroundTaskThread.progress=",)),
    ("task-cancelled", ("BackgroundTaskThread.cancelled",)),
    ("name-choice", ("bn.get_large_choice_input",)),
    ("name-typed", ("bn.get_text_line_input",)),
    ("scope-field", ("bn.ChoiceField",)),
    ("replace-field", ("bn.CheckboxField",)),
    ("scope-form", ("bn.get_form_input",)),
    ("scope-result", ("ChoiceField.result",)),
    ("replace-result", ("CheckboxField.result",)),
    ("site-choice", ("bn.get_choice_input",)),
    ("value-choice", ("bn.get_large_choice_input",)),
    ("equate-choice", ("bn.get_large_choice_input",)),
    ("discard-question", ("bn.MessageBoxButtonSet", "bn.MessageBoxIcon", "bn.show_message_box")),
    ("discard-answer", ("bn.MessageBoxButtonResult",)),
    ("header-file", ("bn.get_open_filename_input",)),
    ("header-prefixes", ("bn.get_text_line_input",)),
    ("lookup-value", ("bn.get_text_line_input",)),
    ("command-register", ("PluginCommand.register", "PluginCommand.register_for_address",
                          "PluginCommand.register_for_range", "bn.PluginCommand")),
)

#: The facts read in one place only (``api -> the functions allowed to read it``): each is read once per command
#: there and carried as a Read, so a later use never reads it again (and never gets another answer).
SINGLE_READERS: Dict[str, FrozenSet[str]] = {
    "Function.start": frozenset({"bn_adapter._read_function"}),
    "Function.arch": frozenset({"bn_adapter._read_function"}),
    "Architecture.name": frozenset({"bn_adapter._read_function", "bn_adapter._named"}),
    "Platform.name": frozenset({"bn_adapter._named"}),
    "HighLevelILInstruction.expr_index": frozenset({"bn_adapter._expr_index"}),
    "HighLevelILInstruction.parent": frozenset({"bn_adapter._parent_chain"}),
    "BinaryView.get_type_id": frozenset({"bn_adapter._ask_by_name"}),
    "BinaryView.get_type_by_name": frozenset({"bn_adapter._ask_by_name"}),
    "BinaryView.get_type_by_id": frozenset({"bn_adapter._ask_by_id"}),
    "BinaryView.get_type_name_by_id": frozenset({"bn_adapter._ask_by_id"}),
    "BinaryView.get_metadata": frozenset({"bn_adapter._stored"}),
    "BinaryView.metadata": frozenset({"bn_adapter._stored"}),
    "BinaryView.get_functions_containing": frozenset({"bn_adapter.functions_containing"}),
    "BinaryView.image_base": frozenset({"bn_adapter.image_base"}),
    "BinaryView.platform": frozenset({"bn_adapter.view_info"}),
    "BinaryView.arch": frozenset({"bn_adapter.view_info"}),
    "BinaryView.address_size": frozenset({"bn_adapter.view_info"}),
}

# --------------------------------------------------------------------------- fixtures

REBASE = 0x100000
IMAGE_BASE = 0x400000
A = 0x401000
B = 0x402000
#: An address no function holds (its function was undefined since a site there was recorded).
GONE = 0x403000
HKLM = 0x80000002
ROOT_KEY = 0x80000000
HKCU = 0x80000001
SIGNED = int(bn.IntegerDisplayType.SignedDecimalDisplayType)
HEX = int(bn.IntegerDisplayType.UnsignedHexadecimalDisplayType)
#: A stored setting outside what it may hold (Names listed below its minimum of 20): the plugin takes the limit,
#: says so in each command, and must not fail on the way.
OUT_OF_RANGE = (("maxCandidates", 10),)


def _a(index: int) -> int:
    return A + 5 * index


def _enum(members: Sequence[Tuple[str, int]], width: int = 4) -> Any:
    return bn.Type.enumeration(None, list(members), width)


def _view(platform: str = "windows-x86_64", arch: str = "x86_64", size: int = 8, cls: type = bn.BinaryView,
          start: int = IMAGE_BASE) -> Any:
    architecture = bn.Architecture(arch, size)
    return cls(b"\x90" * 0x4000, start=start, arch=architecture, platform=bn.Platform(platform, architecture),
               filename="sample.exe")


class LegacyUndoView(bn.BinaryView):
    """A view of a Binary Ninja without ``undoable_transaction``: the begin, commit and revert calls are used."""

    undoable_transaction = None


def _record(bv: Any, equates: Sequence[Tuple[Equate, Sequence[Site]]], base: int, version: int = 2) -> None:
    """Store a record of ``equates`` written at image ``base`` (sites and their functions are given at the view's
    base); ``version`` 1 writes it as the first format did (no type id, sites without their function)."""
    state = State()
    delta = bv.__dict__["image_base"] - base
    for equate, sites in equates:
        state = state.with_applied(equate, [Site(s.address - delta, s.operand, s.value, s.arch, s.prev_display,
                                                 s.prev_typeid, None if s.function is None else s.function - delta)
                                            for s in sites])
    document = json.loads(State(base=base, equates=state.equates).to_json())
    if version == 1:
        document["version"] = 1
        for equate in document["equates"]:
            del equate["type_id"]
            equate["sites"] = [site[:6] for site in equate["sites"]]
    bv.store_metadata(STATE_KEY, json.dumps(document))


def build_windows(view_class: type = bn.BinaryView, record: Any = True) -> Any:
    """A 64-bit Windows view: function A (0x401000) and B (0x402000), enumerations and a recorded equate.

    A0 ``mov ecx, HKLM`` (default display); A1 ``mov edx, HKLM`` shows HKEY_DEFINES_32 by hand, which holds no
    member of that value yet; A2 ``call`` whose HLIL statement (shared by two LLIL instructions) passes HKLM (from
    A0), 1 and a loose HKLM; A3 ``push 5``; A4 ``mov esi, 5`` shows KIND (KIND_FIVE).  B0 ``mov r8d, HKLM``; B1
    ``mov eax, HKEY_CLASSES_ROOT`` shows HKEY_DEFINES_32 and is the one site of the recorded equate
    HKEY_CLASSES_ROOT, whose record was written before the view was rebased by 0x100000 (``record`` "v1": in the
    first format, which names the enumeration only).  HKEY_DEFINES_32 also holds HKEY_NEG, stored as -1 sign-
    extended to 64 bits (Binary Ninja reads it back as 0xffffffff), so defining it again from what was read would
    store another value.  The view also holds MY_DEFINES_32 (MY_OLD = 7) and a type library with WAIT_KIND
    (WK_FIVE = 5).
    """
    bv = _view(cls=view_class)
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_CLASSES_ROOT", ROOT_KEY), ("HKEY_NEG", -1)]))
    bv.define_user_type("KIND", _enum([("KIND_FIVE", 5)]))
    bv.define_user_type("MY_DEFINES_32", _enum([("MY_OLD", 7)]))
    bv.add_type_library(bn.TypeLibrary("advapi32.dll", {"WAIT_KIND": _enum([("WK_FIVE", 5)])}))
    first = add_function(bv, A, [mov("ecx", HKLM), mov("edx", HKLM), call(0x405000), push(5), mov("esi", 5)])
    second = add_function(bv, B, [mov("r8d", HKLM), mov("eax", ROOT_KEY)])
    first._fi_scope, second._fi_scope = "A", "B"
    hlil_call(first, _a(2), "RegOpenKeyExW", 0x405000,
              [(HKLM, 4, 1, _a(0)), (1, 4, 2, _a(2)), (HKLM, 4, 0xFFFFFFFF, 0)], bv)
    statement = first.llil_at[_a(2)].hlils[0]
    first.more_llils[_a(2)] = [bn.LowLevelILInstruction(_a(2), [statement])]
    hkey, kind = bv.get_type_id("HKEY_DEFINES_32"), bv.get_type_id("KIND")
    first.set_int_display_type(_a(1), HKLM, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    first.set_int_display_type(_a(4), 5, 1, ENUM_DISPLAY, enum_display_typeid=kind)
    second.set_int_display_type(B + 5, ROOT_KEY, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    if record:
        equate = Equate("HKEY_CLASSES_ROOT", ROOT_KEY, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), hkey)
        _record(bv, [(equate, [Site(B + 5, 1, ROOT_KEY, "x86_64", 0, "", B)])], IMAGE_BASE - REBASE,
                1 if record == "v1" else 2)
    bv.mutations.clear()
    return bv


def build_renamed() -> Any:
    """The Windows view after the user renamed HKEY_DEFINES_32 to HKEY_ROOTS: Binary Ninja keeps its type id, so
    every display that showed it still shows it, while the record names it as it was named."""
    bv = build_windows()
    bv.rename_type("HKEY_DEFINES_32", "HKEY_ROOTS")
    bv.mutations.clear()
    return bv


def build_cached() -> Any:
    """The Windows view after an earlier command of the session indexed its type libraries (the cached index)."""
    bv = build_windows()
    adapter.typelib_source(bv)
    return bv


def build_corrupt() -> Any:
    bv = build_windows(record=False)
    bv.store_metadata(STATE_KEY, "{broken")
    return bv


def _two_functions(bv: Any) -> Tuple[Any, Any]:
    """f1 from 0x401000 and f2 from 0x400ff0 both hold ``mov ecx, HKLM`` at 0x401000 (Binary Ninja keeps one display
    per function there)."""
    first = add_function(bv, A, [mov("ecx", HKLM)])
    second = bv.add_fake_function(A - 0x10, None, [(A - 0x10, mnemonic("nop"), 0x10), (A, mov("ecx", HKLM), 5)])
    first._fi_scope, second._fi_scope = "f1", "f2"
    return first, second


def build_shared() -> Any:
    """Two functions contain 0x401000 (f2 from 0x400ff0); both show the recorded equate HKEY_LOCAL_MACHINE there,
    each recorded in its function."""
    bv = _view()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    first, second = _two_functions(bv)
    hkey = bv.get_type_id("HKEY_DEFINES_32")
    for function in (first, second):
        function.set_int_display_type(A, HKLM, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    equate = Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), hkey)
    _record(bv, [(equate, [Site(A, 1, HKLM, "x86_64", 0, "", A), Site(A, 1, HKLM, "x86_64", 0, "", A - 0x10)])],
            IMAGE_BASE)
    bv.mutations.clear()
    return bv


def build_overlap() -> Any:
    """Two functions contain 0x401000 with different displays there: f1 signed decimal, f2 the default."""
    bv = _view()
    first, _second = _two_functions(bv)
    first.set_int_display_type(A, HKLM, 1, SIGNED)
    bv.mutations.clear()
    return bv


def build_overlap_named() -> Any:
    """:func:`build_overlap` after HKEY_LOCAL_MACHINE was named there in both functions: each recorded site keeps
    the display its function had (signed decimal in f1, the default in f2)."""
    bv = _view()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    first, second = _two_functions(bv)
    hkey = bv.get_type_id("HKEY_DEFINES_32")
    for function in (first, second):
        function.set_int_display_type(A, HKLM, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    equate = Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), hkey)
    _record(bv, [(equate, [Site(A, 1, HKLM, "x86_64", SIGNED, "", A),
                           Site(A, 1, HKLM, "x86_64", 0, "", A - 0x10)])], IMAGE_BASE)
    bv.mutations.clear()
    return bv


def build_owners() -> Any:
    """Displays of enumerations that recorded equates use, set by the plugin or by the user.

    A0 ``mov ecx, 5`` shows CCC_DEFINES_32 (CCC_FIVE), selected by the user, while the record holds A0 under
    AAA_FIVE (whose enumeration is AAA_DEFINES_32); A1 ``mov edx, 5`` shows CCC_DEFINES_32 by hand and is not
    recorded; A2 ``mov eax, 6`` shows CCC_DEFINES_32 for the recorded equate CCC_SIX; A3 ``mov esi, 5`` shows
    AAA_DEFINES_32 for AAA_FIVE, which recorded the hexadecimal display it had before.
    """
    bv = _view()
    bv.define_user_type("AAA_DEFINES_32", _enum([("AAA_FIVE", 5)]))
    bv.define_user_type("CCC_DEFINES_32", _enum([("CCC_SIX", 6), ("CCC_FIVE", 5)]))
    func = add_function(bv, A, [mov("ecx", 5), mov("edx", 5), mov("eax", 6), mov("esi", 5)])
    func._fi_scope = "A"
    aaa, ccc = bv.get_type_id("AAA_DEFINES_32"), bv.get_type_id("CCC_DEFINES_32")
    for index, value, type_id in ((0, 5, ccc), (1, 5, ccc), (2, 6, ccc), (3, 5, aaa)):
        func.set_int_display_type(_a(index), value, 1, ENUM_DISPLAY, enum_display_typeid=type_id)
    _record(bv, [(Equate("AAA_FIVE", 5, "AAA", "AAA_DEFINES_32", 4, "user", (), aaa),
                  [Site(_a(0), 1, 5, "x86_64", 0, "", A), Site(_a(3), 1, 5, "x86_64", HEX, "", A)]),
                 (Equate("CCC_SIX", 6, "CCC", "CCC_DEFINES_32", 4, "user", (), ccc),
                  [Site(_a(2), 1, 6, "x86_64", 0, "", A)])], IMAGE_BASE)
    bv.mutations.clear()
    return bv


def build_long_names() -> Any:
    """Two enumerations of the view whose names only differ past their first 300 characters."""
    bv = _view()
    bv.define_user_type("N" * 300 + "_A", _enum([("ONLY_A", 0x1234)]))
    bv.define_user_type("N" * 300 + "_B", _enum([("ONLY_B", 0x5678)]))
    bv.mutations.clear()
    return bv


def build_arm32() -> Any:
    """A 32-bit Linux ARM view (ILP32, plain char unsigned) for the header import."""
    return _view("linux-armv7", "armv7", 4, start=0x10000)


def build_raw() -> Any:
    """A raw view: no platform and no architecture (Binary Ninja gives None for both)."""
    bv = bn.BinaryView(b"\x90" * 0x100, start=0x1000, filename="raw.bin")
    bv.arch = None
    bv.platform = None
    return bv


def _user_edit(bv: Any) -> None:
    """The user adds HKEY_CURRENT_USER to HKEY_DEFINES_32 (in the Types view) while the command reads operands."""
    current = bv.user_types[bn.QualifiedName("HKEY_DEFINES_32")]
    bv.define_user_type("HKEY_DEFINES_32", bn.EnumerationType(list(current.__dict__["_members"]) +
                                                              [("HKEY_CURRENT_USER", HKCU)], 4, False))


def _appended(name: str, member: str, value: int, width: int = 4) -> Callable[[Any], None]:
    """An edit of the user: ``member`` = ``value`` appended to the enumeration ``name`` (in the Types view)."""
    def edit(bv: Any) -> None:
        current = bv.user_types[bn.QualifiedName(name)]
        bv.define_user_type(name, bn.EnumerationType(list(current.__dict__["_members"]) + [(member, value)], width,
                                                     False))

    return edit


def build_nested() -> Any:
    """A0 ``mov ecx, HKLM`` loads the argument of the call at A1: its Low Level IL maps to that constant of the High
    Level IL, an expression inside the call, which lies inside its statement (``hlils`` gives such inner
    expressions), so the parents of the expression read at A0 are read and searched for the call."""
    bv = _view()
    func = add_function(bv, A, [mov("ecx", HKLM), call(0x405000)])
    func._fi_scope = "A"
    call_expr = hlil_call(func, _a(1), "RegOpenKeyExW", 0x405000, [(HKLM, 4, 1, _a(0))], bv)
    (constant,) = call_expr.params
    constant._lines = [bn.DisassemblyTextLine([token(TT.IntegerToken, hex(HKLM), HKLM, 4, 1, _a(0))], _a(0))]
    func.llil_at[_a(0)] = bn.LowLevelILInstruction(_a(0), [constant])
    bv.mutations.clear()
    return bv


def build_stale() -> Any:
    """HKEY_LOCAL_MACHINE was named at A0 (it still shows it), at B0 (the user reset its display since) and at GONE,
    an address no function holds any more (its function was undefined since), each recorded in its function."""
    bv = _view()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    first = add_function(bv, A, [mov("ecx", HKLM)])
    second = add_function(bv, B, [mov("edx", HKLM)])
    first._fi_scope, second._fi_scope = "A", "B"
    hkey = bv.get_type_id("HKEY_DEFINES_32")
    first.set_int_display_type(A, HKLM, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    equate = Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), hkey)
    _record(bv, [(equate, [Site(A, 1, HKLM, "x86_64", 0, "", A), Site(B, 1, HKLM, "x86_64", 0, "", B),
                           Site(GONE, 1, HKLM, "x86_64", 0, "", GONE)])], IMAGE_BASE)
    bv.mutations.clear()
    return bv


def build_legacy_shared() -> Any:
    """:func:`build_shared` as an earlier version recorded it: one site of the first format (no function) stands for
    the displays of both functions at 0x401000, which both show HKEY_DEFINES_32."""
    bv = _view()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    first, second = _two_functions(bv)
    hkey = bv.get_type_id("HKEY_DEFINES_32")
    for function in (first, second):
        function.set_int_display_type(A, HKLM, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    equate = Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), hkey)
    _record(bv, [(equate, [Site(A, 1, HKLM, "x86_64", 0, "", None)])], IMAGE_BASE, version=1)
    bv.mutations.clear()
    return bv


def build_conflict() -> Any:
    """The record holds HKEY_LOCAL_MACHINE@HKEY_DEFINES_32 for the enumeration the user renamed to HKEY_OLD since (its
    type id), while a new HKEY_DEFINES_32 holds the name too: A0 shows the new one (the chosen enumeration), A1 shows
    HKEY_OLD (another enumeration that shows the name), A2 has the default display; the recorded site is B0."""
    bv = _view()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    old = bv.get_type_id("HKEY_DEFINES_32")
    bv.rename_type("HKEY_DEFINES_32", "HKEY_OLD")
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    new = bv.get_type_id("HKEY_DEFINES_32")
    first = add_function(bv, A, [mov("ecx", HKLM), mov("edx", HKLM), mov("eax", HKLM)])
    second = add_function(bv, B, [mov("r8d", HKLM)])
    first._fi_scope, second._fi_scope = "A", "B"
    first.set_int_display_type(_a(0), HKLM, 1, ENUM_DISPLAY, enum_display_typeid=new)
    first.set_int_display_type(_a(1), HKLM, 1, ENUM_DISPLAY, enum_display_typeid=old)
    second.set_int_display_type(B, HKLM, 1, ENUM_DISPLAY, enum_display_typeid=old)
    equate = Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), old)
    _record(bv, [(equate, [Site(B, 1, HKLM, "x86_64", 0, "", B)])], IMAGE_BASE)
    bv.mutations.clear()
    return bv


def build_reuse() -> Any:
    """:func:`build_windows` after a first Name Constant of HKEY_LOCAL_MACHINE: HKEY_DEFINES_32 holds it, and HKEY is
    a recently used family, so the bundled name ranks first and its family enumeration is reused as it is."""
    bv = build_windows()
    _appended("HKEY_DEFINES_32", "HKEY_LOCAL_MACHINE", HKLM)(bv)
    document = json.loads(bv.__dict__["_metadata"][STATE_KEY])
    document["recent"] = ["HKEY"]
    bv.store_metadata(STATE_KEY, json.dumps(document))
    bv.mutations.clear()
    return bv


#: The long names of enumeration members: C identifiers longer than the 128 characters this plugin offers.
LONG_MEMBER = "LONG_" + "X" * 140
LONG_LIBRARY_MEMBER = "LIB_" + "Y" * 130


def build_long_members() -> Any:
    """A view enumeration that holds a name longer than 128 characters for 0x1234 (and another that holds a short one
    for it), and a type library whose enumeration holds a long name for 0x4321 only."""
    bv = _view()
    bv.define_user_type("LONG_KIND", _enum([(LONG_MEMBER, 0x1234)]))
    bv.define_user_type("SHORT_KIND", _enum([("SHORT_ONE", 0x1234), ("SHORT_TWO", 0x9999)]))
    bv.add_type_library(bn.TypeLibrary("lib.dll", {"LIB_KIND": _enum([(LONG_LIBRARY_MEMBER, 0x4321)])}))
    bv.mutations.clear()
    return bv


def build_empty_enums() -> Any:
    """:func:`build_windows` without a record, with the enumerations without members that C++ debug information holds:
    ``std::align_val_t`` in the view and ``std::byte`` in a type library."""
    bv = build_windows(record=False)
    bv.define_user_type("align_val_t", bn.Type.enumeration(None, [], 8))
    bv.add_type_library(bn.TypeLibrary("msvcp140.dll", {"byte": bn.Type.enumeration(None, [], 1)}))
    bv.mutations.clear()
    return bv


def build_double_call() -> Any:
    """A0 ``mov ecx, HKLM`` loads the argument of ``RegCloseKey(RegOpenKeyExW(HKLM))``: the Low Level IL at A0 maps
    to that constant, inside the inner call, inside the outer call (``CloseHandle(CreateFileW(...))`` is the everyday
    shape), so the call hints meet two calls among the parents of the expression."""
    bv = _view()
    func = add_function(bv, A, [mov("ecx", HKLM), call(0x405000), call(0x406000)])
    func._fi_scope = "A"
    bv.add_symbol(0x405000, "RegOpenKeyExW")
    bv.add_symbol(0x406000, "RegCloseKey")
    il = types.SimpleNamespace(name="the High Level IL of the function at 0x401000")
    constant = bn.HighLevelILInstruction(OP.HLIL_CONST, (), address=_a(0), size=4, constant=HKLM, function=il)
    constant._lines = [bn.DisassemblyTextLine([token(TT.IntegerToken, hex(HKLM), HKLM, 4, 1, _a(0))], _a(0))]
    inner_dest = bn.HighLevelILInstruction(OP.HLIL_CONST_PTR, (), size=8, constant=0x405000, function=il)
    inner = bn.HighLevelILInstruction(OP.HLIL_CALL, (inner_dest, [constant]), address=_a(1), function=il)
    outer_dest = bn.HighLevelILInstruction(OP.HLIL_CONST_PTR, (), size=8, constant=0x406000, function=il)
    bn.HighLevelILInstruction(OP.HLIL_CALL, (outer_dest, [inner]), address=_a(2), function=il)
    func.llil_at[_a(0)] = bn.LowLevelILInstruction(_a(0), [constant])
    bv.mutations.clear()
    return bv


#: The raw value the IL token of ``mov ecx, HKLM`` carries in the twin fixtures: sign-extended to 64 bits.
HKLM_SX = 0xFFFFFFFF80000002


def build_twin(shown: bool = False) -> Any:
    """A0 ``mov ecx, HKLM`` loads the argument of the call at A1, and its Low Level IL maps to that call too: the
    HLIL token of the argument carries the operand's address and operand index (1) but the sign-extended raw value,
    so one operand of one function has two displays (Binary Ninja keys a display on the raw value).  ``shown``: the
    disassembly display already shows HKEY_DEFINES_32, which holds the name; the IL one is the default."""
    bv = _view()
    func = add_function(bv, A, [mov("ecx", HKLM), call(0x405000)])
    func._fi_scope = "A"
    hlil_call(func, _a(1), "RegOpenKeyExW", 0x405000, [(HKLM_SX, 4, 1, _a(0))], bv)
    func.llil_at[_a(0)] = func.llil_at[_a(1)]
    if shown:
        bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
        func.set_int_display_type(_a(0), HKLM, 1, ENUM_DISPLAY, enum_display_typeid=bv.get_type_id("HKEY_DEFINES_32"))
    bv.mutations.clear()
    return bv


def build_twin_recorded() -> Any:
    """:func:`build_twin` after HKEY_LOCAL_MACHINE was named at both displays of the operand: the record holds one
    site per raw value, both of one operand of one function."""
    bv = build_twin()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    hkey = bv.get_type_id("HKEY_DEFINES_32")
    func = next(function for function in bv.functions if function.start == A)
    func._fi_scope = "A"
    for value in (HKLM, HKLM_SX):
        func.set_int_display_type(_a(0), value, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    equate = Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), hkey)
    _record(bv, [(equate, [Site(_a(0), 1, HKLM, "x86_64", 0, "", A), Site(_a(0), 1, HKLM_SX, "x86_64", 0, "", A)])],
            IMAGE_BASE)
    bv.mutations.clear()
    return bv


def build_legacy_hex() -> Any:
    """:func:`build_legacy_shared` after the user set hexadecimal at f1's operand: the site of the first format still
    stands for both displays, and f2's still shows the enumeration."""
    bv = build_legacy_shared()
    first = next(function for function in bv.functions if function.start == A)
    first.set_int_display_type(A, HKLM, 1, HEX)
    bv.mutations.clear()
    return bv


def build_legacy_double() -> Any:
    """A record that holds one display under two sites of one equate, as a build of this plugin could write before
    it kept each display under one site: a site of the first format (both functions at 0x401000, the default to put
    back) and one of f1 (hexadecimal to put back); both functions show the enumeration."""
    bv = _view()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    first, second = _two_functions(bv)
    hkey = bv.get_type_id("HKEY_DEFINES_32")
    for function in (first, second):
        function.set_int_display_type(A, HKLM, 1, ENUM_DISPLAY, enum_display_typeid=hkey)
    equate = Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), hkey)
    document = json.loads(State(base=IMAGE_BASE, equates=(equate,)).to_json())
    document["equates"][0]["sites"] = [Site(A, 1, HKLM, "x86_64", 0, "", None).to_list(),
                                       Site(A, 1, HKLM, "x86_64", HEX, "", A).to_list()]
    bv.store_metadata(STATE_KEY, json.dumps(document))
    bv.mutations.clear()
    return bv


def build_typelib_renamed() -> Any:
    """``CryptCreateHash(h, CALG_MD5)`` in A and in B (the argument is loaded by the ``mov`` before each call).
    ALG_ID of advapi32.dll was imported when CALG_MD5 was named at A (the record holds CALG_MD5@ALG_ID with its type
    id and A's site), and the user renamed it MyAlg since: Binary Ninja keeps its type id, so A still shows
    CALG_MD5, and the view holds no type named ALG_ID."""
    bv = _view()
    library = bn.TypeLibrary("advapi32.dll", {"ALG_ID": _enum([("CALG_MD5", 0x8003), ("CALG_SHA1", 0x8004)])})
    bv.add_type_library(library)
    first = add_function(bv, A, [mov("edx", 0x8003), call(0x405000)])
    second = add_function(bv, B, [mov("edx", 0x8003), call(0x405000)])
    first._fi_scope, second._fi_scope = "A", "B"
    for function, start in ((first, A), (second, B)):
        hlil_call(function, start + 5, "CryptCreateHash", 0x405000, [(0, 8, 0xFFFFFFFF, 0), (0x8003, 4, 1, start)],
                  bv)
    bv.import_library_type("ALG_ID", library)
    alg = bv.get_type_id("ALG_ID")
    first.set_int_display_type(A, 0x8003, 1, ENUM_DISPLAY, enum_display_typeid=alg)
    _record(bv, [(Equate("CALG_MD5", 0x8003, "ALG_ID", "ALG_ID", 4, "typelib", (), alg),
                  [Site(A, 1, 0x8003, "x86_64", 0, "", A)])], IMAGE_BASE)
    bv.rename_type("ALG_ID", "MyAlg")
    bv.mutations.clear()
    return bv


def build_value_edited(recorded_value: int = 5) -> Any:
    """KIND_FIVE was named at A0 ``mov ecx, 5`` through the view's KIND (the record holds KIND_FIVE@KIND), and the
    user edited KIND since so that KIND_FIVE is 6: A0 shows KIND, but no member of it has 5, so it shows no name; B0
    is ``mov ecx, 6``.  ``recorded_value`` is the value the record holds for the equate (6: as a build of this plugin
    could write it, rewritten while its site kept the value 5)."""
    bv = _view()
    bv.define_user_type("KIND", _enum([("KIND_FIVE", 5), ("KIND_ONE", 1)]))
    first = add_function(bv, A, [mov("ecx", 5)])
    second = add_function(bv, B, [mov("ecx", 6)])
    first._fi_scope, second._fi_scope = "A", "B"
    kind = bv.get_type_id("KIND")
    first.set_int_display_type(A, 5, 1, ENUM_DISPLAY, enum_display_typeid=kind)
    equate = Equate("KIND_FIVE", 5, "KIND", "KIND", 4, "view", (), kind)
    document = json.loads(State(base=IMAGE_BASE).with_applied(equate, [Site(A, 1, 5, "x86_64", 0, "", A)]).to_json())
    document["equates"][0]["value"] = recorded_value
    bv.store_metadata(STATE_KEY, json.dumps(document))
    bv.define_user_type("KIND", _enum([("KIND_FIVE", 6), ("KIND_ONE", 1)]))  # the same type id: the user edited it
    bv.mutations.clear()
    return bv


def build_v1_rebound() -> Any:
    """A record of the first format (as 1.0.0 wrote it) of HKEY_LOCAL_MACHINE@HKEY_DEFINES_32 at A0, whose display is
    that enumeration; the user renamed it HKEY_ROOTS since and defined another HKEY_DEFINES_32 without the name: the
    type of the recorded name is another one now, and no recorded site shows it."""
    bv = _view()
    bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    func = add_function(bv, A, [mov("ecx", HKLM)])
    func._fi_scope = "A"
    first_id = bv.get_type_id("HKEY_DEFINES_32")
    func.set_int_display_type(A, HKLM, 1, ENUM_DISPLAY, enum_display_typeid=first_id)
    _record(bv, [(Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), first_id),
                  [Site(A, 1, HKLM, "x86_64", 0, "", None)])], IMAGE_BASE, version=1)
    bv.rename_type("HKEY_DEFINES_32", "HKEY_ROOTS")
    bv.define_user_type("HKEY_DEFINES_32", _enum([("SOMETHING_ELSE", 1)]))
    bv.mutations.clear()
    return bv


def _v1_hklm(define: bool = True) -> Any:
    """A record of the first format (as 1.0.0 wrote it) of HKEY_LOCAL_MACHINE@HKEY_DEFINES_32 at A0 ``mov ecx, HKLM``,
    whose display is the default now: the user set it back, or an Undo of the 1.0.0 command reverted it (that undo never
    reverted the record).  ``define``: the view still holds HKEY_DEFINES_32 with the name (an Undo of the command that
    created it removed it).  A1 ``mov edx, HKLM`` was never named."""
    bv = _view()
    if define:
        bv.define_user_type("HKEY_DEFINES_32", _enum([("HKEY_LOCAL_MACHINE", HKLM)]))
    func = add_function(bv, A, [mov("ecx", HKLM), mov("edx", HKLM)])
    func._fi_scope = "A"
    _record(bv, [(Equate("HKEY_LOCAL_MACHINE", HKLM, "HKEY", "HKEY_DEFINES_32", 4, "bundled"),
                  [Site(A, 1, HKLM, "x86_64", 0, "", None)])], IMAGE_BASE, version=1)
    bv.mutations.clear()
    return bv


def build_v1_default() -> Any:
    """:func:`_v1_hklm`: the operand of the format-1 equate shows the default display, the enumeration holds the
    name."""
    return _v1_hklm(True)


def build_v1_undone() -> Any:
    """:func:`_v1_hklm` after an Undo of the 1.0.0 command that created HKEY_DEFINES_32: no type has that name."""
    return _v1_hklm(False)


def build_v1_typelib_undone() -> Any:
    """my.dll's LIB_E {LIB_A = 5, LIB_B = 6} was imported when 1.0.0 named LIB_A at A0 ``mov ecx, 5`` (the record
    holds LIB_A@LIB_E in the first format), and an Undo of that command reverted the import and the display: the view
    holds no LIB_E, A0 shows the default.  A1 ``mov edx, 6``."""
    bv = _view()
    bv.add_type_library(bn.TypeLibrary("my.dll", {"LIB_E": _enum([("LIB_A", 5), ("LIB_B", 6)])}))
    func = add_function(bv, A, [mov("ecx", 5), mov("edx", 6)])
    func._fi_scope = "A"
    _record(bv, [(Equate("LIB_A", 5, "LIB_E", "LIB_E", 4, "typelib"), [Site(A, 1, 5, "x86_64", 0, "", None)])],
            IMAGE_BASE, version=1)
    bv.mutations.clear()
    return bv


def build_v1_renamed() -> Any:
    """:func:`build_windows` with its record in the first format, after the user renamed HKEY_DEFINES_32 to MY_KEYS:
    B1 still shows it (by its type id), which holds HKEY_CLASSES_ROOT alone for its value."""
    bv = build_windows(record="v1")
    bv.rename_type("HKEY_DEFINES_32", "MY_KEYS")
    bv.mutations.clear()
    return bv


def build_signed() -> Any:
    """Family enumeration names that may not be extended: a signed MY_DEFINES_32 (MY_OLD = 7), an 8-byte
    NET_DEFINES_32 (another width than its name says) and a signed HKEY_DEFINES_32 (HKEY_CLASSES_ROOT): an import or
    a Name Constant uses the next free name, and leaves them as they are.  A0 ``mov ecx, HKLM``."""
    bv = _view()
    bv.define_user_type("MY_DEFINES_32", bn.Type.enumeration(None, [("MY_OLD", 7)], 4, True))
    bv.define_user_type("NET_DEFINES_32", _enum([("NET_ZERO", 0)], 8))
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", ROOT_KEY)], 4, True))
    func = add_function(bv, A, [mov("ecx", HKLM)])
    func._fi_scope = "A"
    bv.mutations.clear()
    return bv


#: Two members whose names are longer than the 128 characters this plugin offers, in two enumerations whose names read
#: the same (see :func:`build_long_collision`).
LONG_COLLIDING = ("LA_" + "A" * 140, "LB_" + "B" * 140)


def build_long_collision() -> Any:
    """Two enumerations of the view whose names read the same, ``ns::E`` (one name of one component that holds
    "::", one of two components), each with a member whose name is longer than this plugin offers: the second one
    is not indexed (another one has its name there), so its member list is not read."""
    bv = _view()
    bv.define_user_type(bn.QualifiedName("ns::E"), _enum([(LONG_COLLIDING[0], 0x1234), ("SHORT_A", 0x1235)]))
    bv.define_user_type(bn.QualifiedName(["ns", "E"]), _enum([(LONG_COLLIDING[1], 0x5678)]))
    bv.mutations.clear()
    return bv


def build_plain() -> Any:
    """A 64-bit Windows view without functions, types or record (the headers of :data:`HEADER_TRUTH`)."""
    bv = _view()
    bv.mutations.clear()
    return bv


def build_platforms() -> Any:
    """Two functions start at 0x401000 with one architecture (Binary Ninja keeps one function per platform at a
    start, each with its own displays): both hold ``mov ecx, HKLM``."""
    bv = _view()
    first = add_function(bv, A, [mov("ecx", HKLM)])
    second = bv.add_fake_function(A, None, [(A, mov("ecx", HKLM), 5)],
                                  platform=bn.Platform("windows-kernel-x86_64", bv.arch))
    first._fi_scope, second._fi_scope = "f1", "f2"
    bv.mutations.clear()
    return bv


#: Two members of the view's enumerations whose names are longer than the 128 characters this plugin offers: one of
#: an enumeration of the view, one of an enumeration an earlier import made (the record lists it among the headers).
LONG_VIEW_MEMBER = "VIEW_" + "A" * 140
LONG_HEADER_MEMBER = "HDR_" + "B" * 140


def build_long_view_and_header() -> Any:
    bv = _view()
    bv.define_user_type("VIEW_KIND", _enum([(LONG_VIEW_MEMBER, 0x1234)]))
    bv.define_user_type("HDR_DEFINES_32", _enum([("HDR_SHORT", 0x1234), (LONG_HEADER_MEMBER, 0x7777)]))
    bv.store_metadata(STATE_KEY, State(base=IMAGE_BASE, headers=("HDR_DEFINES_32",)).to_json())
    bv.mutations.clear()
    return bv


HEADERS = {
    "fixture.h": b"#define MY_NEW 8\n#define NET_ONE 1\n#define NET_TWO 2\n",
    "wide.h": b"#define WIDE_ALL (~0UL)\n#define WIDE_MINUS ((long)-1)\n#define DELIM_CAST ((char)0xff)\n",
    "raw.h": b"#define RAW_ONE 1\n#define RAW_TWO 2\n#define RAW_CHAR ((char)0xff)\n#define RAW_LONG (~0UL)\n",
    "long.h": b"#define FOO_" + b"L" * 200 + b" 1\n#define FOO_SHORT 2\n",
    # a comment line longer than a line may be (it is read: its code is short), then one integer and one unresolved
    # definition
    "comment-long.h": b"// " + b"x" * (70 * 1024) + b"\n#define AAA_ONE 1\n#define AAA_BAD FOO\n",
    # a line of code longer than a line may be, then one integer and one unresolved definition
    "code-long.h": b"int x = " + b"1" * (70 * 1024) + b";\n#define AAA_ONE 1\n#define AAA_BAD FOO\n",
    # a definition inside a comment whose first line is too long: it is no definition
    "lex-comment.h": b"/* " + b"x" * (70 * 1024) + b"\n#define AAA_FAKE 1\n*/\n#define AAA_REAL 2\n",
    # a definition continued over a line too long to be read: the line after it is a part of its body
    "lex-continued.h": b"#define AAA_W \\\n" + b" " * (70 * 1024) + b"\\\n#define AAA_V 3\n#define AAA_REAL 2\n",
    # a comment that ends at the end of a line too long to be read: the definition after it is one
    "lex-comment-end.h": b"/* start\n" + b"x" * (70 * 1024) + b" */\n#define AAA_REAL 1\n",
    # a long comment after the first definition of a name: the earliest definition wins
    "lex-redefine.h": b"#define AAA_A 1 /* " + b"x" * (70 * 1024) + b" */\n#define AAA_A 2\n",
    # a redefinition in a line too long to be read: whether it gives another value is not known
    "lex-conflicts.h": b"#define AAA_A 1\n#define AAA_A 2\n#define AAA_B 1\n#define AAA_B (" + b"0+" * (40 * 1024) +
                       b"2)\n",
    # a header in UTF-16 without a byte order mark, and one in UTF-32 with one
    "u16-nobom.h": "#define AAA_ONE 1\n#define AAA_TWO 2\n".encode("utf-16-le"),
    "u32-bom.h": b"\xff\xfe\x00\x00" + "#define AAA_ONE 1\n#define AAA_TWO 2\n".encode("utf-32-le"),
    # a NUL byte (no character of C source text), and a byte no character set has in a comment
    "nul.h": b"#define AAA_N 1\x00\n#define AAA_OK 2\n",
    "cp-comment.h": b"#define CP_ONE 1 /* \x81 */\n#define CP_TWO 2\n",
    # an unterminated comment at the end of a header with one integer and one unresolved definition
    "comment-open.h": b"#define CC_ONE 1\n#define CC_BAD FOO\n/* never closed\n",
    # the one integer #define of the header has a name longer than the 128 characters this plugin takes
    "name-only.h": b"#define LONG_" + b"N" * 130 + b" 1\n",
    # the one integer #define of the header has a body longer than the 8 KiB this plugin evaluates
    "body-only.h": b"#define BIG_SUM " + b"1+" * 5000 + b"1\n",
    # a UTF-16 header cut in the middle of its last character: "12" lost a byte
    "u16-cut.h": b"\xff\xfe" + "#define TRUNC_TWELVE 12".encode("utf-16-le")[:-1],
}


@dataclass(frozen=True)
class HeaderTruth:
    """What a header of :data:`HEADERS` truly holds, independent of the plugin: ``integers`` integer ``#define``
    lines (an import may say "at least" fewer, never more, and never that there is none when there are), ``skipped``
    definitions that are not imported for a reason that is not quiet (lines and comments are no definitions),
    ``units`` the unit each skip reason the import meets counts, ``never`` the members no import may write with
    another value than the one the header means (a value read from a damaged line), ``absent`` the names the header
    never defines (written in a comment, or a part of another definition's body), ``unmet`` skip reasons the import
    never meets, and ``conflicts`` the names it defines again with another value (None: not checked)."""

    integers: int
    skipped: int
    units: Tuple[Tuple[str, str], ...] = ()
    never: Tuple[Tuple[str, int], ...] = ()
    absent: Tuple[str, ...] = ()
    unmet: Tuple[str, ...] = ()
    conflicts: Optional[int] = None


HEADER_TRUTH: Dict[str, HeaderTruth] = {
    "comment-long.h": HeaderTruth(1, 1, (("unknown identifier", "definition"),), unmet=("line too long",)),
    "code-long.h": HeaderTruth(1, 1, (("line too long", "line"), ("unknown identifier", "definition"))),
    "lex-comment.h": HeaderTruth(1, 0, absent=("AAA_FAKE",), unmet=("line too long",), conflicts=0),
    "lex-continued.h": HeaderTruth(1, 1, (("line too long", "line"),), absent=("AAA_V",)),
    "lex-comment-end.h": HeaderTruth(1, 0, unmet=("line too long", "unterminated comment"), conflicts=0),
    "lex-redefine.h": HeaderTruth(1, 0, never=(("AAA_A", 1),), unmet=("line too long",), conflicts=1),
    "lex-conflicts.h": HeaderTruth(2, 0, (("line too long", "line"),), never=(("AAA_A", 1), ("AAA_B", 1)),
                                   conflicts=2),
    "u16-nobom.h": HeaderTruth(2, 0, unmet=("holds bytes that could not be decoded",)),
    "u32-bom.h": HeaderTruth(2, 0, unmet=("holds bytes that could not be decoded",)),
    "nul.h": HeaderTruth(2, 0, (("holds bytes that could not be decoded", "line"),), never=(("AAA_N", 1),)),
    "cp-comment.h": HeaderTruth(2, 0, (("holds bytes that could not be decoded", "line"),)),
    "comment-open.h": HeaderTruth(1, 1, (("unterminated comment", "comment"), ("unknown identifier", "definition"))),
    "name-only.h": HeaderTruth(1, 1, (("name too long", "definition"),)),
    "body-only.h": HeaderTruth(1, 1, (("expression too long", "definition"),)),
    "u16-cut.h": HeaderTruth(1, 0, (("holds bytes that could not be decoded", "line"),), (("TRUNC_TWELVE", 12),)),
}

#: The values of the fixtures: the bundled data is cut down to the constants of these (and their families).
_FIXTURE_VALUES = (HKLM, ROOT_KEY, HKCU, 1, 2, 5, 6, 7, 8, 0xFF)


def _small_corpus() -> bytes:
    """The bundled document with only the constants of :data:`_FIXTURE_VALUES`, so each run reads it quickly."""
    with open(adapter.DATA_FILE, "rb") as handle:
        document = json.loads(gzip.decompress(handle.read()).decode("utf-8"))
    keep = set()
    for value in _FIXTURE_VALUES:
        keep.add(value)
        if value >> 31 & 1:
            keep.add(value | 0xFFFFFFFF00000000)
    families = []
    for family in document["families"]:
        members = [member for member in family["members"] if member[1] & 0xFFFFFFFFFFFFFFFF in keep]
        if members:
            families.append(dict(family, members=members))
    document["families"] = families
    return gzip.compress(json.dumps(document, sort_keys=True).encode("utf-8"), mtime=0)


SMALL_CORPUS = _small_corpus()

# --------------------------------------------------------------------------- scenarios


@dataclass
class Script:
    """The answers of the prompts of one scenario (each answer is found by the prompt's text)."""

    name: str = ""
    source: str = ""
    site_label: str = ""
    #: The value the user means to name (None: any): a user offered another value cancels.
    value: Optional[int] = None
    value_label: str = ""
    scope: int = 0
    overwrite: bool = False
    equate: str = ""
    lookup: str = ""
    header: str = ""
    discard: bool = True


#: Where a user's edit of the view happens while the command runs (``Setup.edit_at``): at the first display read
#: (while the operands are read), right before the chosen enumeration is used or changed (after the operands were
#: read), or right before the enumerations are written (after an import planned them).
EDIT_POINTS = ("display", "materialize", "define")


@dataclass
class Setup:
    """A scenario's view, arguments, prompt answers, stored settings and patches; ``edit`` changes the view the
    way a user could while the command runs, once, at ``edit_at`` (one of :data:`EDIT_POINTS`)."""

    bv: Any
    args: Tuple[Any, ...] = ()
    script: Script = field(default_factory=Script)
    settings: Tuple[Tuple[str, Any], ...] = ()
    patches: Tuple[Tuple[Any, str, Any], ...] = ()
    edit: Optional[Callable[[Any], None]] = None
    edit_at: str = "display"


@dataclass(frozen=True)
class Scenario:
    """One command on one fixture.  ``faulted``: the matrix faults the APIs it uses (False: only its fault-free run
    is checked, against the truth of its fixture, for a fixture whose API use another scenario's matrix covers)."""

    id: str
    kind: str
    command: str
    build: Callable[[], Setup]
    scopes: Tuple[str, ...] = ()
    faulted: bool = True


def _name(address: int, name: str, source: str = "", scope: int = 0, overwrite: bool = False,
          site: str = "", view: Callable[[], Any] = build_windows,
          patches: Tuple[Tuple[Any, str, Any], ...] = (), settings: Tuple[Tuple[str, Any], ...] = (),
          edit: Optional[Callable[[Any], None]] = None, value: Optional[int] = None,
          edit_at: str = "display") -> Callable[[], Setup]:
    return lambda: Setup(view(), (address,), Script(name=name, source=source, scope=scope, overwrite=overwrite,
                                                    site_label=site, value=value), settings, patches, edit, edit_at)


def _remove(view: Callable[[], Any], equate: str, settings: Tuple[Tuple[str, Any], ...] = ()) -> Callable[[], Setup]:
    return lambda: Setup(view(), (), Script(equate=equate), settings)


def _import(view: Callable[[], Any], header: str, settings: Tuple[Tuple[str, Any], ...] = (),
            edit: Optional[Callable[[Any], None]] = None) -> Callable[[], Setup]:
    return lambda: Setup(view(), (), Script(header=f"headers/{header}"), settings, (), edit, "define")


def _lookup(view: Callable[[], Any], value: str, settings: Tuple[Tuple[str, Any], ...] = ()) -> Callable[[], Setup]:
    return lambda: Setup(view(), (), Script(lookup=value), settings)


def _renamed_reset() -> Any:
    """A record of the first format whose enumeration the user renamed since (so its type id cannot be taken from
    the name it records), and whose one operand the user reset to the default display: it no longer shows it."""
    bv = build_windows(record="v1")
    bv.rename_type("HKEY_DEFINES_32", "HKEY_ROOTS")
    second = next(function for function in bv.functions if function.start == B)
    second.set_int_display_type(B + 5, ROOT_KEY, 1, 0)
    bv.mutations.clear()
    return bv


def _truncating() -> Tuple[Tuple[Any, str, Any], ...]:
    """The scans stop at the first matching operand (as they do at their limit of 100,000 in a large program)."""
    real = adapter.scan_functions

    def scan_functions(*args: Any, **kwargs: Any) -> Any:
        kwargs["max_sites"] = 0
        return real(*args, **kwargs)

    return ((adapter, "scan_functions", scan_functions),)


NAME, SELECTION, LOOKUP, TABLE, REMOVE, IMPORT = ("Name Constant...", "Name Constant in Selection...",
                                                  "Look Up Value...", "Show Equates Table", "Remove Equate...",
                                                  "Import #define Constants from Header...")
SCENARIOS: Tuple[Scenario, ...] = (
    Scenario("W-name-operand", "apply", NAME, _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 0,
                                                    settings=OUT_OF_RANGE)),
    Scenario("W-name-function", "apply", NAME, _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 1)),
    Scenario("W-name-program", "apply", NAME, _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 2)),
    Scenario("W-name-call", "apply", NAME, _name(_a(2), "HKEY_LOCAL_MACHINE", "bundled", 0, site="operand 1 (HLIL",
                                                 value=HKLM)),
    Scenario("W-name-typed", "apply", NAME, _name(_a(3), "MY_FIVE", "", 0)),
    Scenario("W-name-typelib", "apply", NAME, _name(_a(3), "WK_FIVE", "typelib", 0, settings=OUT_OF_RANGE)),
    Scenario("W-name-view-enum", "apply", NAME, _name(_a(4), "KIND_FIVE", "view", 1)),
    Scenario("W-name-takeover", "apply", NAME, _name(B + 5, "MY_ROOT", "", 0, overwrite=True)),
    Scenario("W-selection", "apply", SELECTION,
             lambda: Setup(build_windows(), (A, 25), Script(name="HKEY_LOCAL_MACHINE", source="bundled",
                                                            value_label="0x80000002 (32-bit", scope=0))),
    Scenario("W-selection-program", "apply", SELECTION,
             lambda: Setup(build_windows(), (A, 25), Script(name="HKEY_LOCAL_MACHINE", source="bundled",
                                                            value_label="0x80000002 (32-bit", scope=1))),
    Scenario("W-lookup", "lookup", LOOKUP, lambda: Setup(build_windows(), (), Script(lookup="5"),
                                                         settings=OUT_OF_RANGE)),
    Scenario("W-lookup-cached", "lookup", LOOKUP, lambda: Setup(build_cached(), (), Script(lookup="5"),
                                                                settings=(("maxCandidates", 20),))),
    Scenario("W-table", "table", TABLE, lambda: Setup(build_windows())),
    Scenario("W-remove", "remove", REMOVE, _remove(build_windows, "HKEY_CLASSES_ROOT", OUT_OF_RANGE)),
    Scenario("W-import", "import", IMPORT, _import(build_windows, "fixture.h", OUT_OF_RANGE)),
    Scenario("W-import-wide", "import", IMPORT, _import(build_windows, "wide.h")),
    Scenario("C-table", "table", TABLE, lambda: Setup(build_corrupt())),
    Scenario("C-remove", "remove", REMOVE, lambda: Setup(build_corrupt(), (), Script(discard=True))),
    Scenario("U-name-function", "apply", NAME,
             _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 1, view=lambda: build_windows(LegacyUndoView),
                   settings=OUT_OF_RANGE)),
    Scenario("U-remove", "remove", REMOVE, _remove(lambda: build_windows(LegacyUndoView), "HKEY_CLASSES_ROOT",
                                                   OUT_OF_RANGE)),
    Scenario("V-table", "table", TABLE, lambda: Setup(build_windows(record="v1"))),
    Scenario("V-remove", "remove", REMOVE, _remove(lambda: build_windows(record="v1"), "HKEY_CLASSES_ROOT")),
    Scenario("V-name-takeover", "apply", NAME, _name(B + 5, "MY_ROOT", "", 0, overwrite=True,
                                                     view=lambda: build_windows(record="v1"))),
    Scenario("R-table", "table", TABLE, lambda: Setup(build_renamed())),
    Scenario("R-remove", "remove", REMOVE, _remove(build_renamed, "HKEY_CLASSES_ROOT")),
    Scenario("E-name-function", "apply", NAME, _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 1, edit=_user_edit)),
    Scenario("S-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_shared),
             scopes=("f2",)),
    Scenario("S-name-function", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 1, view=build_shared),
             scopes=("f2",)),
    Scenario("S-name-program", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 2, view=build_shared),
             scopes=("f2",)),
    Scenario("S-remove", "remove", REMOVE, _remove(build_shared, "HKEY_LOCAL_MACHINE", OUT_OF_RANGE),
             scopes=("f2",)),
    Scenario("S-table", "table", TABLE, lambda: Setup(build_shared()), scopes=("f2",)),
    Scenario("O-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, overwrite=True,
                                                    view=build_overlap), scopes=("f2",)),
    Scenario("O-remove", "remove", REMOVE, _remove(build_overlap_named, "HKEY_LOCAL_MACHINE"), scopes=("f2",)),
    Scenario("O-table", "table", TABLE, lambda: Setup(build_overlap_named()), scopes=("f2",)),
    Scenario("D-name-function", "apply", NAME, _name(_a(0), "BBB_FIVE", "", 1, view=build_owners,
                                                     settings=OUT_OF_RANGE)),
    Scenario("D-name-replace", "apply", NAME, _name(_a(0), "BBB_FIVE", "", 1, overwrite=True, view=build_owners)),
    Scenario("T-name-program", "apply", NAME,
             _name(_a(2), "HKEY_LOCAL_MACHINE", "bundled", 2, site="operand 1 (HLIL", patches=_truncating(),
                   value=HKLM), scopes=("A",)),
    Scenario("L-import", "import", IMPORT, _import(build_arm32, "wide.h")),
    Scenario("L-lookup-long", "lookup", LOOKUP,
             lambda: Setup(build_long_names(), (), Script(lookup="0x5678"), settings=(("bundledSets", "none"),))),
    Scenario("N-import", "import", IMPORT, _import(build_raw, "raw.h")),
    # a raw view and a header of plain integers: nothing depends on what the view lacks, so nothing is skipped
    Scenario("N-import-plain", "import", IMPORT, _import(build_raw, "fixture.h")),
    # the parents of an inner High Level IL expression read at the cursor (a constant inside a call)
    Scenario("H-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_nested),
             scopes=("A",)),
    # a selection whose scan stops at its limit: the chosen value is looked up again
    Scenario("T-selection", "apply", SELECTION,
             lambda: Setup(build_windows(), (A, 25), Script(name="HKEY_LOCAL_MACHINE", source="bundled",
                                                            value_label="0x80000002 (32-bit", scope=0),
                           patches=_truncating())),
    # sites of the current format whose display the user reset, or whose function is gone
    Scenario("G-remove", "remove", REMOVE, _remove(build_stale, "HKEY_LOCAL_MACHINE"), scopes=("B",)),
    Scenario("G-table", "table", TABLE, lambda: Setup(build_stale()), scopes=("B",)),
    # a site of the first format at an address two functions share
    Scenario("LS-name-operand", "apply", NAME, _name(A, "MY_HKLM", "", 0, view=build_legacy_shared),
             scopes=("f1", "f2")),
    Scenario("LS-name-function", "apply", NAME, _name(A, "MY_HKLM", "", 1, view=build_legacy_shared),
             scopes=("f1", "f2")),
    Scenario("LS-name-program", "apply", NAME, _name(A, "MY_HKLM", "", 2, view=build_legacy_shared),
             scopes=("f1", "f2")),
    Scenario("LS-remove", "remove", REMOVE, _remove(build_legacy_shared, "HKEY_LOCAL_MACHINE"), scopes=("f1", "f2")),
    Scenario("LS-table", "table", TABLE, lambda: Setup(build_legacy_shared()), scopes=("f1", "f2")),
    # a record that holds the name for another enumeration of the chosen one's name: nothing is made, and every
    # operand is still counted (through the chosen enumeration, through another one, or kept)
    Scenario("K-name-function", "apply", NAME, _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 1,
                                                     view=build_conflict), scopes=("A",)),
    Scenario("K-name-operand", "apply", NAME, _name(_a(2), "HKEY_LOCAL_MACHINE", "bundled", 0,
                                                    view=build_conflict)),
    # a family enumeration reused as it is; and with an alias the user adds while the operands are read
    Scenario("Q-name-function", "apply", NAME, _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 1, view=build_reuse)),
    Scenario("Q-name-operand-alias", "apply", NAME,
             _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_reuse,
                   edit=_appended("HKEY_DEFINES_32", "HKEY_ALIAS_OF_HKLM", HKLM))),
    Scenario("Q-name-function-alias", "apply", NAME,
             _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 1, view=build_reuse,
                   edit=_appended("HKEY_DEFINES_32", "HKEY_ALIAS_OF_HKLM", HKLM))),
    # an enumeration of the view that gains an alias after the operands were read, right before it is used
    Scenario("P-name-view-alias", "apply", NAME,
             _name(_a(4), "KIND_FIVE", "view", 1, edit=_appended("KIND", "KIND_ALIAS_OF_FIVE", 5),
                   edit_at="materialize")),
    # the user adds the very member the command planned, while it runs (Name Constant, and an import)
    Scenario("E-name-same", "apply", NAME,
             _name(_a(0), "HKEY_LOCAL_MACHINE", "bundled", 1,
                   edit=_appended("HKEY_DEFINES_32", "HKEY_LOCAL_MACHINE", HKLM))),
    Scenario("E-import-same", "import", IMPORT, _import(build_windows, "fixture.h",
                                                        edit=_appended("MY_DEFINES_32", "MY_NEW", 8))),
    Scenario("E-import-user", "import", IMPORT, _import(build_windows, "fixture.h",
                                                        edit=_appended("MY_DEFINES_32", "MY_USER", 9))),
    # a record of the first format whose enumeration was renamed and whose operand was reset since
    Scenario("VR-remove", "remove", REMOVE, _remove(_renamed_reset, "HKEY_CLASSES_ROOT")),
    # names longer than the limit of a name: in the view, in a type library, and in a header
    Scenario("M-lookup-long", "lookup", LOOKUP, _lookup(build_long_members, "0x1234", (("bundledSets", "none"),))),
    Scenario("M-lookup-long-lib", "lookup", LOOKUP,
             _lookup(build_long_members, "0x4321", (("bundledSets", "none"),))),
    Scenario("M-import-long", "import", IMPORT, _import(build_windows, "long.h")),
    # enumerations without members (C++ debug information holds them): no failure, nothing left unsaid
    Scenario("Z-lookup-empty", "lookup", LOOKUP, _lookup(build_empty_enums, "5")),
    # the constant at the cursor is an argument of a call inside another call: the hints meet two calls
    Scenario("X-name-double-call", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_double_call),
             scopes=("A",)),
    # one operand, two displays (the disassembly's raw value and the IL token's sign-extended one)
    Scenario("TW-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_twin,
                                                     value=HKLM)),
    Scenario("TW-name-function", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 1, view=build_twin,
                                                      value=HKLM)),
    Scenario("TW-name-program", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 2, view=build_twin,
                                                     value=HKLM)),
    Scenario("TW-name-half", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0,
                                                  view=lambda: build_twin(shown=True), value=HKLM)),
    Scenario("TW-table", "table", TABLE, lambda: Setup(build_twin_recorded())),
    Scenario("TW-remove", "remove", REMOVE, _remove(build_twin_recorded, "HKEY_LOCAL_MACHINE")),
    # the same name applied again where a site of the first format stands for both functions: it is written per
    # function first (f1 shows hexadecimal the user set, f2 the enumeration); and a record that holds one display
    # under two sites of one equate
    Scenario("LF-name-replace", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, overwrite=True,
                                                     view=build_legacy_hex), scopes=("f1", "f2")),
    Scenario("LF-remove", "remove", REMOVE, _remove(build_legacy_double, "HKEY_LOCAL_MACHINE"), scopes=("f1", "f2")),
    Scenario("LF-table", "table", TABLE, lambda: Setup(build_legacy_double()), scopes=("f1", "f2")),
    # a recorded type-library enumeration the user renamed: the same name applied again is tied to it by type id
    Scenario("TL-name-operand", "apply", NAME, _name(B + 5, "CALG_MD5", "typelib", 0, view=build_typelib_renamed,
                                                     value=0x8003), scopes=("A", "B")),
    Scenario("TL-name-other", "apply", NAME, _name(B + 5, "CALG_MD5", "typelib", 1, view=build_typelib_renamed,
                                                   value=0x8003)),
    Scenario("TL-table", "table", TABLE, lambda: Setup(build_typelib_renamed())),
    Scenario("TL-remove", "remove", REMOVE, _remove(build_typelib_renamed, "CALG_MD5")),
    # a recorded equate whose enumeration the user edited to another value: its identity never changes
    Scenario("VV-name-operand", "apply", NAME, _name(B, "KIND_FIVE", "view", 0, view=build_value_edited)),
    Scenario("VV-table", "table", TABLE, lambda: Setup(build_value_edited(6))),
    Scenario("VV-remove", "remove", REMOVE, _remove(lambda: build_value_edited(6), "KIND_FIVE")),
    # a record of the first format whose enumeration was renamed while another type took its name
    Scenario("V1-table", "table", TABLE, lambda: Setup(build_v1_rebound())),
    Scenario("V1-remove", "remove", REMOVE, _remove(build_v1_rebound, "HKEY_LOCAL_MACHINE")),
    Scenario("V1-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, overwrite=True,
                                                     view=build_v1_rebound)),
    # two functions at one start with one architecture (one per platform)
    Scenario("PL-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_platforms),
             scopes=("f1", "f2")),
    Scenario("PL-name-program", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 2, view=build_platforms)),
    # headers whose skipped lines, comments and definitions each count in their own unit, whose only integer #define
    # a limit of this plugin skipped, and one cut in the middle of a UTF-16 character
    Scenario("HU-import-comment-long", "import", IMPORT, _import(build_windows, "comment-long.h")),
    Scenario("HU-import-comment-open", "import", IMPORT, _import(build_windows, "comment-open.h")),
    Scenario("HU-import-name-only", "import", IMPORT, _import(build_windows, "name-only.h")),
    Scenario("HU-import-body-only", "import", IMPORT, _import(build_windows, "body-only.h")),
    Scenario("HU-import-u16-cut", "import", IMPORT, _import(build_windows, "u16-cut.h")),
    # the lexical state of a header across lines too long to be read, wide headers without a byte order mark, and
    # bytes that are no C source text (what each truly holds: HEADER_TRUTH)
    *(Scenario(f"HU-import-{name[:-2]}", "import", IMPORT, _import(build_plain, name), faulted=False)
      for name in ("code-long.h", "lex-comment.h", "lex-continued.h", "lex-comment-end.h", "lex-redefine.h",
                   "lex-conflicts.h", "u16-nobom.h", "u32-bom.h", "nul.h", "cp-comment.h")),
    # members with names longer than the limit in the view's enumerations and in an imported header's
    Scenario("LV-lookup-long", "lookup", LOOKUP, _lookup(build_long_view_and_header, "0x1234",
                                                         (("bundledSets", "none"),))),
    # and in two enumerations whose names read the same: the member list of the second one is not read
    Scenario("LC-lookup-long", "lookup", LOOKUP, _lookup(build_long_collision, "0x1234", (("bundledSets", "none"),))),
    # family enumeration names that may not be extended (signed, or of another width than the name says)
    Scenario("SG-import", "import", IMPORT, _import(build_signed, "fixture.h")),
    Scenario("SG-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_signed)),
    # records of the first format that 1.0.0 wrote, in the states its users meet: the operand set back to the default
    # display (by the user, or by an Undo of the command, which never reverted the record), the enumeration the
    # command created undone too, a type-library import undone, and the enumeration renamed
    Scenario("V1D-name-replace", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 1, overwrite=True,
                                                      view=build_v1_default)),
    Scenario("V1D-remove", "remove", REMOVE, _remove(build_v1_default, "HKEY_LOCAL_MACHINE")),
    Scenario("V1D-table", "table", TABLE, lambda: Setup(build_v1_default())),
    Scenario("V1U-name-operand", "apply", NAME, _name(A, "HKEY_LOCAL_MACHINE", "bundled", 0, view=build_v1_undone)),
    Scenario("V1U-remove", "remove", REMOVE, _remove(build_v1_undone, "HKEY_LOCAL_MACHINE")),
    Scenario("V1T-name-other", "apply", NAME, _name(_a(1), "LIB_B", "typelib", 0, view=build_v1_typelib_undone,
                                                    value=6)),
    Scenario("V1T-name-same", "apply", NAME, _name(A, "LIB_A", "typelib", 0, view=build_v1_typelib_undone, value=5)),
    Scenario("V1T-remove", "remove", REMOVE, _remove(build_v1_typelib_undone, "LIB_A")),
    Scenario("V1R-name-takeover", "apply", NAME, _name(B + 5, "MY_ROOT", "", 0, overwrite=True, view=build_v1_renamed)),
    Scenario("V1R-table", "table", TABLE, lambda: Setup(build_v1_renamed())),
    Scenario("register", "register", "", lambda: Setup(None)),
)
SCENARIO = {scenario.id: scenario for scenario in SCENARIOS}

# --------------------------------------------------------------------------- one run


class _Forever(list):
    """A queue of scripted answers that never runs out (the fake pops one answer per prompt)."""

    def pop(self, index: int = -1) -> Any:
        return self[0]


def _install_script(script: Script) -> None:
    def large(prompt: str, _title: str, choices: List[str]) -> Optional[int]:
        if prompt.startswith("Name for"):
            if script.value is not None and int(prompt.rsplit(" ", 1)[-1], 16) != script.value:
                return None  # another value than the one the user means to name
            want = f"{script.name} = "
            for index, choice in enumerate(choices):
                if choice.startswith(want) and (not script.source or choice.endswith(f"; {script.source}]")):
                    return index
            return 0  # not offered: the name is typed
        if prompt == "Value":  # a user who does not find the value cancels
            return next((i for i, choice in enumerate(choices) if choice.startswith(script.value_label)), None)
        if prompt == "Remove the equate":
            return next((i for i, choice in enumerate(choices) if choice.startswith(f"{script.equate} = ")), 0)
        return None

    def text(prompt: str, _title: str) -> Optional[str]:
        if prompt.startswith("Name"):
            return script.name
        if prompt.startswith("Value"):
            return script.lookup
        if prompt.startswith("Only names"):
            return ""
        return None

    def choice(_prompt: str, _title: str, choices: List[str]) -> Optional[int]:
        if not script.site_label:
            return 0
        # a user who does not find the operand cancels (rather than naming another one with the same name)
        return next((i for i, label in enumerate(choices) if script.site_label in label), None)

    def box(_title: str, text_shown: str) -> Any:
        if "Discard them?" in text_shown:
            return bn.MessageBoxButtonResult.YesButton if script.discard else bn.MessageBoxButtonResult.NoButton
        return bn.MessageBoxButtonResult.OKButton

    bn.RESPONSES.update({
        "get_large_choice_input": _Forever([large]),
        "get_text_line_input": _Forever([text]),
        "get_choice_input": _Forever([choice]),
        "get_form_input": _Forever([[script.scope, script.overwrite]]),
        "get_open_filename_input": _Forever([lambda _prompt, _ext: script.header]),
        "show_message_box": _Forever([box]),
    })


@dataclass(frozen=True)
class World:
    """What the view holds: user and imported types, type ids, displays, metadata, commands and settings."""

    types: Dict[str, tuple]
    library: Dict[str, tuple]
    ids: Dict[str, str]
    displays: Dict[tuple, Tuple[int, str]]
    metadata: Dict[str, Any]
    commands: Tuple[str, ...]
    settings: Tuple[str, ...]
    base: Optional[int]
    #: How many times an undo group of the view was reverted.
    reverted: int = 0
    #: The display key of every operand a line of the view's code holds (``(start, architecture, address, raw value,
    #: operand index)``): a disassembly operand's index is the number of separators before it, an IL token carries
    #: its own address and operand index.  A display is only ever set for one of these.
    operands: FrozenSet[tuple] = frozenset()
    #: How many members of the view's enumerations (its own and the imported ones, every type whatever its name: two
    #: names may read the same) have a name that is a C identifier longer than the 128 characters this plugin offers.
    long_members: int = 0


def _numeric(token_obj: Any) -> bool:
    return int(token_obj.__dict__["type"]) in (int(TT.IntegerToken), int(TT.PossibleAddressToken))


def _il_nodes(node: Any) -> Iterator[Any]:
    """An HLIL expression and every expression among its operands (the fake's own state, read without hooks)."""
    pending, seen = [node], set()
    while pending:
        current = pending.pop()
        if id(current) in seen or not isinstance(current, bn.HighLevelILInstruction):
            continue
        seen.add(id(current))
        yield current
        for operand in current.__dict__["_operands"]:
            pending.extend(operand if isinstance(operand, list) else [operand])


def _operand_keys(bv: Any) -> FrozenSet[tuple]:
    """The display keys of every operand of the view's code (see :attr:`World.operands`)."""
    keys = set()
    for entry in bv.__dict__["_functions"].values():
        if not isinstance(entry, bn.FunctionState):
            continue
        values = entry.__dict__
        arch = values["_arch"] or values["_view"].__dict__["arch"]
        start, name = values["display_start"], arch.__dict__["name"]
        for address, tokens, _length in values["_lines"]:
            separators = 0
            for token_obj in tokens:
                kind = int(token_obj.__dict__["type"])
                if kind == int(TT.OperandSeparatorToken):
                    separators += 1
                elif _numeric(token_obj):
                    keys.add((start, name, address, token_obj.__dict__["value"], separators))
        llils = list(values["llil_at"].values()) + [llil for more in values["more_llils"].values() for llil in more]
        for llil in llils:
            for hlil in llil.__dict__["_hlils"]:
                for node in _il_nodes(hlil):
                    for line in node.__dict__["_lines"]:
                        for token_obj in line.__dict__["tokens"]:
                            fields = token_obj.__dict__
                            if _numeric(token_obj) and fields["operand"] != 0xFFFFFFFF and fields["address"]:
                                keys.add((start, name, fields["address"], fields["value"], fields["operand"]))
    return frozenset(keys)


def _spec(type_obj: Any) -> tuple:
    values = type_obj.__dict__
    if isinstance(type_obj, bn.EnumerationType):
        return ("enum", values["_width"], bool(values["signed"]), tuple(values["_members"]))
    return (type(type_obj).__name__, values.get("_width"), values.get("text"))


def snapshot(bv: Any) -> World:
    commands = tuple(entry["name"] for entry in bn.PluginCommand.registered)
    settings = tuple(sorted(bn.Settings._schema))
    if bv is None:
        return World({}, {}, {}, {}, {}, commands, settings, None)
    values = bv.__dict__
    displays = {k: (int(v[0]), str(v[1])) for k, v in values["_displays"].items()}
    long_members = sum(1 for table in (values["user_types"], values["_library_types"]) for type_obj in table.values()
                       if isinstance(type_obj, bn.EnumerationType) for name, _value in type_obj.__dict__["_members"]
                       if is_identifier(name, 1 << 20) and len(name) > 128)
    return World({str(n): _spec(t) for n, t in values["user_types"].items()},
                 {str(n): _spec(t) for n, t in values["_library_types"].items()},
                 {str(n): str(i) for n, i in values["_type_ids"].items()}, displays,
                 json.loads(json.dumps(values["_metadata"])), commands, settings, values["image_base"],
                 values["reverted"], _operand_keys(bv), long_members)


class Observer:
    """What one run showed and did, collected around the plugin's own functions (which run unchanged)."""

    def __init__(self) -> None:
        self.reports: List[Tuple[str, str, str]] = []
        self.messages: List[Tuple[str, str]] = []
        self.echo: Set[int] = set()
        self.once: Set[int] = set()
        self.applies: List[Dict[str, Any]] = []
        self.not_displayable: List[int] = []
        self.loose: List[Any] = []
        self.run_escaped: List[str] = []
        self.tasks: List[Any] = []
        self.escaped: Optional[str] = None
        #: Every time a generic failure handler (a task's ``_failed`` or the command's ``_safe``) ran.
        self.failed: List[str] = []
        #: The view right after the user's edit of :attr:`Setup.edit` (None when the scenario has none).
        self.mid: Optional[World] = None
        #: ``(address, operand, value)`` of the operand Name Constant chose (None when it chose none).
        self.chosen: Optional[Tuple[int, int, int]] = None


def _function_key(function: Any) -> Tuple[int, str]:
    """``(start, architecture name)`` of a function as the view files its displays (its start; another function at
    the same start, of another platform, has its own key), read from the fake's own state (no hook sees it)."""
    values = function.__dict__.get("_core", function).__dict__
    arch = values.get("_arch") or values["_view"].__dict__["arch"]
    return values.get("display_start", values["_start"]), arch.__dict__["name"]


def _observers(obs: Observer, bv: Any = None, edit: Optional[Callable[[Any], None]] = None,
               edit_at: str = "display") -> List[Tuple[Any, str, Any]]:
    show_message, show_report, log_once = adapter.show_message, adapter.show_report, adapter._log_once
    apply_equate, sites_at, count_same_value, run = adapter.apply_equate, adapter.sites_at, \
        plugin.count_same_value, plugin._Task.run
    read_display, real_traceback = adapter.read_display, plugin.traceback
    materialize, define_enums = adapter._materialize, adapter.define_enums

    def edited(point: str) -> None:
        """The user's edit, once, at its point of the run (the view right after it is the one the run is held to)."""
        if edit is not None and edit_at == point and obs.mid is None:
            edit(bv)
            obs.mid = snapshot(bv)

    def marked(target: Set[int], function: Callable[..., Any]) -> Callable[..., Any]:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            start = len(bn.LOG)
            try:
                return function(*args, **kwargs)
            finally:
                target.update(range(start, len(bn.LOG)))
        return wrapper

    def message(text: str, level: str = "info") -> None:
        obs.messages.append((str(text), level))
        marked(obs.echo, show_message)(text, level)

    def report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
        obs.reports.append((str(title), str(markdown), str(plaintext)))
        marked(obs.echo, show_report)(bv, title, markdown, plaintext)

    def apply(bv: Any, candidate: Any, targets: Sequence[Any], *args: Any, **kwargs: Any) -> Any:
        keys = []
        for item in targets:
            start, arch = _function_key(item.function)
            keys.append((start, arch, item.site.address, item.site.value, item.site.operand))
        overwrite = args[1] if len(args) > 1 else kwargs.get("overwrite")
        scope = args[3] if len(args) > 3 else kwargs.get("scope")
        entry = {"name": candidate.name, "value": candidate.value, "scope": scope, "overwrite": overwrite,
                 "targets": keys, "outcome": None}
        obs.applies.append(entry)
        result = apply_equate(bv, candidate, targets, *args, **kwargs)
        entry["outcome"] = result[0]
        return result

    def sites(bv: Any, address: int, loose: Any = None, *args: Any, **kwargs: Any) -> Any:
        obs.loose.append(loose)
        return sites_at(bv, address, loose, *args, **kwargs)

    def count(*args: Any, **kwargs: Any) -> int:
        result = count_same_value(*args, **kwargs)
        obs.not_displayable.append(result)
        return result

    def task_run(self: Any) -> None:
        obs.tasks.append(self)
        try:
            run(self)
        except BaseException as exc:
            obs.run_escaped.append(f"{type(exc).__name__}: {_text_of(exc)}")
            raise

    def display(*args: Any, **kwargs: Any) -> Any:
        edited("display")  # while the command reads the operands
        return read_display(*args, **kwargs)

    def materializing(*args: Any, **kwargs: Any) -> Any:
        edited("materialize")  # after the operands were read, right before the chosen enumeration is used
        return materialize(*args, **kwargs)

    def defining(*args: Any, **kwargs: Any) -> Any:
        edited("define")  # right before the enumerations are written
        return define_enums(*args, **kwargs)

    def format_exc(*args: Any, **kwargs: Any) -> str:  # what both generic failure handlers call
        kind = sys.exc_info()[0]
        obs.failed.append(kind.__name__ if kind is not None else "?")
        return real_traceback.format_exc(*args, **kwargs)

    choose_site = plugin.NameTask._choose_site

    def choose(self: Any, found: Any) -> Any:
        item = choose_site(self, found)
        if item is not None:
            obs.chosen = (item.site.address, item.site.operand, item.site.value)
        return item

    return [(adapter, "show_message", message), (adapter, "show_report", report),
            (adapter, "_log_once", marked(obs.once, log_once)), (adapter, "apply_equate", apply),
            (adapter, "sites_at", sites), (plugin, "count_same_value", count), (plugin._Task, "run", task_run),
            (adapter, "read_display", display), (plugin.NameTask, "_choose_site", choose),
            (plugin, "traceback", types.SimpleNamespace(format_exc=format_exc)),
            (adapter, "_materialize", materializing), (adapter, "define_enums", defining)]


def _text_of(exc: BaseException) -> str:
    """The text of an exception for a violation (a hostile one has none)."""
    try:
        return str(exc)
    except Exception:  # the hostile exception of a fault: named by its type
        return f"<{type(exc).__name__}>"


@contextmanager
def instrumented(fault: Optional[Fault], obs: Observer, patches: Sequence[Tuple[Any, str, Any]] = (),
                 also: Sequence[Fault] = (), bv: Any = None, edit: Optional[Callable[[Any], None]] = None,
                 edit_at: str = "display") -> Iterator[None]:
    """Hooks on the fake API, ``bn`` and ``open`` in the plugin's modules, and the observers, for one run."""
    CONTROL.reset(fault, also)
    undo: List[Callable[[], None]] = []

    def put(owner: Any, name: str, value: Any) -> None:
        old = vars(owner).get(name, _MISSING)
        setattr(owner, name, value)
        undo.append(lambda: delattr(owner, name) if old is _MISSING else setattr(owner, name, old))

    try:
        for cls in HOOKED:
            put(cls, "__getattribute__", _getattribute_hook(cls.__dict__.get("__getattribute__",
                                                                             object.__getattribute__)))
        put(bn.TypeMapping, "__iter__", _dunder_hook("TypeMapping.__iter__", bn.TypeMapping.__dict__["__iter__"]))
        put(bn.TypeMapping, "__getitem__", _dunder_hook("TypeMapping.__getitem__",
                                                        bn.TypeMapping.__dict__["__getitem__"]))
        put(bn._SessionData, "__setitem__", _dunder_hook("_SessionData.__setitem__", dict.__setitem__))
        # Binary Ninja's hash of a function reads its start and architecture: a fault of either faults the hash too
        put(bn.Function, "__hash__", _dunder_hook("Function.__hash__", bn.Function.__dict__["__hash__"],
                                                  reads=("Function.start", "Function.arch")))
        put(bn.Function, "__eq__", _dunder_hook("Function.__eq__", bn.Function.__dict__["__eq__"]))
        # Binary Ninja's equality and hash of an IL expression read its function and index: the plugin compares no IL
        # object (any use is recorded, and fails the test of the described APIs)
        put(bn.HighLevelILInstruction, "__eq__", _dunder_hook("HighLevelILInstruction.__eq__",
                                                              bn.HighLevelILInstruction.__dict__["__eq__"],
                                                              reads=("HighLevelILInstruction.expr_index",)))
        put(bn.HighLevelILInstruction, "__hash__", _dunder_hook("HighLevelILInstruction.__hash__",
                                                                bn.HighLevelILInstruction.__dict__["__hash__"],
                                                                reads=("HighLevelILInstruction.expr_index",)))
        put(bn.BackgroundTask, "__setattr__", _dunder_hook("BackgroundTaskThread.progress=",
                                                           bn.BackgroundTask.__dict__["__setattr__"], "progress"))
        put(bn.BackgroundTaskThread, "__init__", _dunder_hook("BackgroundTaskThread.__init__",
                                                              bn.BackgroundTaskThread.__dict__["__init__"]))
        proxy = _BnModule(bn)
        put(adapter, "bn", proxy)
        put(plugin, "bn", proxy)
        put(adapter, "open", _open)
        for owner, name, value in patches:
            put(owner, name, value)
        for owner, name, value in _observers(obs, bv, edit, edit_at):
            put(owner, name, value)
        CONTROL.active = True
        yield
    finally:
        CONTROL.active = False
        for restore in reversed(undo):
            restore()


@dataclass
class Run:
    """One run of a scenario: what escaped, what it showed and logged, the view before and after."""

    scenario: Scenario
    fault: Optional[Fault]
    obs: Observer
    log: List[Tuple[str, str]]
    once: List[Tuple[str, str]]
    prompts: List[Tuple[str, tuple]]
    before: World
    after: World
    hits: int
    recorded: Set[Tuple[str, str, str]]
    used: Set[str]
    bundled: Any
    typelib_cache: Optional[Tuple[int, Tuple[str, ...]]]
    script: Script
    running: bool = False
    unfinished: int = 0
    also: Tuple[Fault, ...] = ()
    counts: Dict[str, int] = field(default_factory=dict)
    lied: bool = False
    #: ``(api, file, line)`` of every call site the run reached.
    lines: Set[Tuple[str, str, int]] = field(default_factory=set)
    #: ``(api, scope)`` of every API the run used on an object tagged with a scope.
    scoped: Set[Tuple[str, str]] = field(default_factory=set)
    #: Every access of the run in order, as ``(api, its access number)``, and the position there of the first access
    #: the first fault hit (None: it was never hit).
    sequence: Tuple[Tuple[str, int], ...] = ()
    first_hit: Optional[int] = None

    @property
    def aborted(self) -> List[str]:
        """The exceptions that ended the command in a generic failure handler (a task's ``run()`` or ``_safe``)."""
        return list(self.obs.failed)

    @property
    def hostile(self) -> bool:
        return self.fault is not None and self.fault.mode == HOSTILE

    @property
    def types_before(self) -> World:
        """The view the user left for the command: before the run, or after the user's edit while it ran (unless
        the command's undo group was reverted, which reverts what was done while it was open, the edit too)."""
        if self.obs.mid is not None and self.after.reverted == self.before.reverted:
            return self.obs.mid
        return self.before


def _set_setting(name: str, value: Any) -> None:
    settings = bn.Settings()
    if isinstance(value, bool):
        settings.set_bool(key(name), value)
    elif isinstance(value, int):
        settings.set_integer(key(name), value)
    else:
        settings.set_string(key(name), value)


def run_scenario(scenario: Scenario, fault: Optional[Fault] = None, bundled: Any = None,
                 also: Sequence[Fault] = ()) -> Run:
    """Run ``scenario`` once with ``fault`` (None: the oracle) and the further faults ``also``; every module-level
    cache starts empty.

    ``bundled`` is a bundled corpus an earlier command of the session left in the cache.
    """
    saved = (plugin._REGISTERED, set(plugin._RUNNING), dict(adapter._BUNDLED), set(adapter._WARNED),
             bn.BackgroundTaskThread.cancel_after)
    bn.reset()
    plugin._RUNNING.clear()
    adapter._WARNED.clear()
    adapter._BUNDLED["corpus"] = bundled
    bn.BackgroundTaskThread.cancel_after = None
    plugin._REGISTERED = False
    try:
        bn.STATE["ui"] = True
        setup = scenario.build()
        if scenario.command:
            plugin.register()
            for name, value in setup.settings:
                _set_setting(name, value)
            _install_script(setup.script)
            action = next(entry["action"] for entry in bn.PluginCommand.registered
                          if entry["name"] == f"{MENU}\\{scenario.command}")
        before = snapshot(setup.bv)
        log_start, prompt_start = len(bn.LOG), len(bn.PROMPTS)
        obs = Observer()
        with instrumented(fault, obs, setup.patches, also, setup.bv, setup.edit, setup.edit_at):
            try:
                if scenario.command:
                    action(setup.bv, *setup.args)
                else:
                    plugin.register()
            except Exception as exc:  # an exception that escaped the command (I1)
                obs.escaped = f"{type(exc).__name__}: {_text_of(exc)}"
            counts, lied, lines, scoped = dict(CONTROL.counts), CONTROL.lied, set(CONTROL.lines), set(CONTROL.scoped)
            sequence, first_hit = tuple(CONTROL.sequence), CONTROL.first_hit
        after = snapshot(setup.bv)
        log, once = [], []
        for index, (level, text, _logger) in enumerate(bn.LOG[log_start:], log_start):
            if level == "debug" or index in obs.echo:
                continue
            (once if index in obs.once else log).append((level, text))
        corpus = adapter._BUNDLED["corpus"]
        running = bool(plugin._RUNNING)
        # a task whose finishing failed in Binary Ninja itself (a fault) was still tried: it is no leak
        unfinished = sum(1 for task in bn.TASKS if not task.__dict__.get("finished") and
                         not task.__dict__.get("_fi_finish_tried"))
        session = setup.bv.__dict__["_session"] if setup.bv is not None else {}
        cached = session.get(adapter.TYPELIB_CACHE_KEY)
        notes = session.get(adapter.TYPELIB_NOTES_KEY)
        typelib = (len(cached[1].families), tuple(notes[1]) if notes else ()) if cached else None
        return Run(scenario, fault, obs, log, once, list(bn.PROMPTS[prompt_start:]), before, after, CONTROL.hits,
                   set(CONTROL.recorded), set(CONTROL.used), corpus, typelib, setup.script, running,
                   unfinished, tuple(also), counts, lied, lines, scoped, sequence, first_hit)
    finally:
        CONTROL.reset(None)
        (plugin._REGISTERED, running, bundled_cache, warned, bn.BackgroundTaskThread.cancel_after) = saved
        plugin._RUNNING.clear()
        plugin._RUNNING.update(running)
        adapter._BUNDLED.clear()
        adapter._BUNDLED.update(bundled_cache)
        adapter._WARNED.clear()
        adapter._WARNED.update(warned)
        bn.reset()


# --------------------------------------------------------------------------- discovery


def _discover_import() -> Tuple[Set[Tuple[str, str, str]], Set[Tuple[str, str, int]]]:
    """The ``binaryninja`` names the package binds when it is imported (the entry point registers it too), with
    their call sites."""
    name = f"fault_import_{uuid.uuid4().hex}"
    saved_bn = sys.modules["binaryninja"]
    saved = (plugin._REGISTERED, set(plugin._RUNNING))
    bn.reset()
    CONTROL.reset(None)
    sys.modules["binaryninja"] = _BnModule(saved_bn)
    try:
        import importlib.util

        spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "__init__.py"),
                                                      submodule_search_locations=[ROOT])
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        CONTROL.active = True
        spec.loader.exec_module(module)
        return set(CONTROL.recorded), set(CONTROL.lines)
    finally:
        CONTROL.reset(None)
        sys.modules["binaryninja"] = saved_bn
        for loaded in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[loaded]
        plugin._REGISTERED, running = saved
        plugin._RUNNING.clear()
        plugin._RUNNING.update(running)
        bn.reset()


#: Call sites only a fault reaches: ``(scenario, fault)`` runs that discovery adds to the fault-free ones.  The APIs
#: such a run uses that the fault-free run does not are faulted together with its fault (see :func:`_matrix`).
FAULT_PROBES: Tuple[Tuple[str, Fault], ...] = (
    ("W-name-operand", Fault("BackgroundTaskThread.start", RAISE)),  # plugin._finish
    ("W-name-program", Fault("Function.instructions", RAISE)),  # a function left out of the scan
    ("U-name-function", Fault("Function.set_int_display_type", RAISE)),  # undo_group: revert_undo_actions
    ("register", Fault("Settings.register_setting", EMPTY)),  # plugin._register_settings: Settings.contains
    ("W-table", Fault("BinaryView.get_type_by_id", EMPTY)),  # lookup_type: the name of the id confirms it
    ("W-remove", Fault("BinaryView.get_functions_containing", EMPTY)),  # _confirmed_absent: the basic blocks
    ("C-remove", Fault("BinaryView.store_metadata", RAISE)),  # a discard that fails half way
    # no function's start can be read, so neither can its hash: two objects of one function are compared (_distinct)
    ("W-name-program", Fault("Function.start", RAISE)),
)

#: Cases that fault two APIs at once: ``(scenario, faults)`` (the first is the one whose hits are counted).
PAIRS: Tuple[Tuple[str, Tuple[Fault, ...]], ...] = (
    # two agreeing answers that a name is free do not redefine a type the view's listing still holds
    ("W-import", (Fault("BinaryView.get_type_by_name", EMPTY), Fault("BinaryView.get_type_id", EMPTY))),
    # the failure path itself fails while a refusal or a failure is reported
    ("U-name-function", (Fault("BinaryView.begin_undo_actions", EMPTY), Fault("bn.log_error", RAISE))),
    ("W-name-typelib", (Fault("BinaryView.get_type_by_name", EMPTY), Fault("bn.log_error", RAISE))),
    ("W-name-operand", (Fault("bn.log_warn", RAISE), Fault("BinaryView.get_metadata", RAISE))),
    ("W-name-operand", (Fault("BackgroundTaskThread.start", HOSTILE), Fault("BackgroundTaskThread.finish", HOSTILE))),
    ("W-lookup", (Fault("bn.get_text_line_input", HOSTILE), Fault("bn.core_ui_enabled", HOSTILE))),
    # a basic block of no function contradicts an empty list of the functions there (code some function holds)
    ("W-remove", (Fault("BasicBlock.function", EMPTY), Fault("BinaryView.get_functions_containing", EMPTY))),
)


class Case(NamedTuple):
    """One case of the matrix: ``fault`` (the API whose hits are counted) and the further faults ``also``."""

    scenario: str
    api: str
    mode: str
    scope: str = ""
    nth: int = 0
    also: Tuple[Fault, ...] = ()

    @property
    def fault(self) -> Fault:
        return Fault(self.api, self.mode, self.scope, self.nth)


_DISCOVERY: Dict[str, Set[Tuple[str, str, str]]] = {}
_LINES: Dict[str, Set[Tuple[str, str, int]]] = {}
_SCOPED: Dict[str, Set[Tuple[str, str]]] = {}
_USED: Dict[str, Set[str]] = {}
_COUNTS: Dict[str, Dict[str, int]] = {}
_SEQUENCES: Dict[str, Tuple[Tuple[str, int], ...]] = {}
_PROBED: Dict[Tuple[str, Fault], Run] = {}


def discovery() -> Dict[str, Set[Tuple[str, str, str]]]:
    """``scenario id -> (api, function, caller)`` recorded in a fault-free run of every scenario (cached)."""
    if not _DISCOVERY:
        for scenario in SCENARIOS:
            run = run_scenario(scenario)
            _DISCOVERY[scenario.id] = run.recorded
            _LINES[scenario.id] = run.lines
            _SCOPED[scenario.id] = run.scoped
            _USED[scenario.id] = run.used
            _COUNTS[scenario.id] = run.counts
            _SEQUENCES[scenario.id] = run.sequence
        _DISCOVERY["import"], _LINES["import"] = _discover_import()
    return _DISCOVERY


def discovered_lines() -> Set[Tuple[str, str, int]]:
    """``(api, file, line)`` of every call site the fault-free runs and the probes reached."""
    discovery()
    found = set().union(*_LINES.values())
    for scenario_id, fault in FAULT_PROBES:
        found |= probe_run(scenario_id, fault).lines
    return found


def used_apis(scenario_id: str) -> Set[str]:
    """The APIs a fault-free run of the scenario reads or calls (a method only looked up is not used)."""
    discovery()
    return _USED[scenario_id]


def access_counts(scenario_id: str) -> Dict[str, int]:
    """How often a fault-free run of the scenario accesses each API."""
    discovery()
    return _COUNTS[scenario_id]


def probe_run(scenario_id: str, fault: Fault) -> Run:
    key_ = (scenario_id, fault)
    if key_ not in _PROBED:
        _PROBED[key_] = run_scenario(SCENARIO[scenario_id], fault)
    return _PROBED[key_]


def probe_records() -> Set[Tuple[str, str, str]]:
    found: Set[Tuple[str, str, str]] = set()
    for scenario_id, fault in FAULT_PROBES:
        found |= probe_run(scenario_id, fault).recorded
    return found


def _modes(spec: Api) -> Tuple[str, ...]:
    """The whole-run modes of an API: those it takes, the hostile one with a raise, its parts emptied, and its
    member list partial."""
    modes = list(spec.modes)
    if RAISE in spec.modes:
        modes.append(HOSTILE)
    if EMPTY in spec.modes and spec.parts:
        modes.extend(PARTS[:spec.parts])
    if spec.partial:
        modes.extend(PARTIAL)
    if spec.listing:
        modes.append(PARTIAL_LIST)
    return tuple(modes)


def _matrix() -> List[Case]:
    """Every case faulted for a whole run: the APIs each scenario uses, in every mode they take (and on one
    function only, where two functions share an address); the APIs only a fault reaches, together with that fault
    (:data:`FAULT_PROBES`); and :data:`PAIRS`."""
    cases: List[Case] = []
    for scenario in SCENARIOS:
        if not scenario.faulted:
            continue
        for api in sorted(used_apis(scenario.id)):
            spec = APIS.get(api)
            if spec is None:
                continue  # test_every_api_the_plugin_uses_is_described fails instead
            for mode in _modes(spec):
                cases.append(Case(scenario.id, api, mode))
                if mode in (RAISE, EMPTY):  # on one function alone, where the scenario uses the API on it
                    cases += [Case(scenario.id, api, mode, scope) for scope in scenario.scopes
                              if (api, scope) in _SCOPED[scenario.id]]
    for scenario_id, probe in FAULT_PROBES:
        reached = probe_run(scenario_id, probe).used - used_apis(scenario_id) - {probe.api}
        for api in sorted(reached):
            spec = APIS.get(api)
            if spec is None:
                continue
            # an empty answer of the read that confirms the probe's empty answer, when it says the same thing
            # (``Api.agrees``), agrees with it: two faults that tell the same untruth defeat any second read, so that
            # pair is not a case; one that does not say the same (a basic block of no function: code is there)
            # contradicts it, and is a case
            agreeing = probe.mode == EMPTY and (probe.api in spec.agrees or api in APIS[probe.api].agrees)
            cases += [Case(scenario_id, api, mode, also=(probe,)) for mode in _modes(spec)
                      if not (agreeing and mode != RAISE and mode != HOSTILE)]
    for scenario_id, faults in PAIRS:
        first = faults[0]
        cases.append(Case(scenario_id, first.api, first.mode, first.scope, first.nth, tuple(faults[1:])))
    return cases


def _nth_matrix() -> List[Case]:
    """``(scenario, api, mode)`` of every API a scenario accesses more than once: each access up to
    :data:`NTH_MAX` (every access of an API of :data:`EVERY_ACCESS`) is faulted on its own (``Case.nth`` is the last
    one; :func:`test_one_access_faulted` runs them all)."""
    cases: List[Case] = []
    for scenario in SCENARIOS:
        if not scenario.faulted:
            continue
        for api, count in sorted(access_counts(scenario.id).items()):
            spec = APIS.get(api)
            if spec is None or count < 2 or api not in used_apis(scenario.id):
                continue
            modes = tuple(spec.modes) + (PARTIAL if spec.partial else ()) + ((PARTIAL_LIST,) if spec.listing else ())
            cases += [Case(scenario.id, api, mode, nth=count if api in EVERY_ACCESS else min(count, NTH_MAX))
                      for mode in modes]
    return cases


#: The writes of the view's data: the first one a command makes is its first change.
DATA_WRITES = frozenset({"Function.set_int_display_type", "BinaryView.define_user_type", "BinaryView.define_user_types",
                         "BinaryView.store_metadata", "BinaryView.remove_metadata", "BinaryView.import_library_type"})
#: The writes a refused command makes on its way back (its failure path): the put back of each stored document, and a
#: display set back to what the stored record describes, each faulted at its own access.
FAILURE_PATH_WRITES = frozenset({"BinaryView.store_metadata", "BinaryView.remove_metadata",
                                 "Function.set_int_display_type"})
#: Binary Ninja's revert and commit of the undo step: looked up when the step begins, called only once it ends (the
#: revert, and the commit that keeps the changes a record that stays as written describes, only on the failure path),
#: so each is faulted for the whole run.
UNDO_CALLS = ("BinaryView.revert_undo_actions", "BinaryView.commit_undo_actions")
#: The modes of a write of the failure path: it raises, or Binary Ninja ignores it.
WRITE_MODES = (RAISE, IGNORED)


def _refusal_points(scenario_id: str) -> List[Fault]:
    """Every point after the first change of the fault-free run of a scenario at which the command can be refused:
    each access of a read of the view's data (it raises: a read-back that fails) and each write (it raises, or Binary
    Ninja ignores it), at most :data:`NTH_MAX` accesses of each API."""
    discovery()
    sequence = _SEQUENCES[scenario_id]
    used = used_apis(scenario_id)
    first = next((index for index, (api, _nth) in enumerate(sequence) if api in DATA_WRITES and api in used), None)
    if first is None:
        return []
    points: List[Fault] = []
    taken: Dict[str, int] = {}
    for api, nth in sequence[first:]:
        spec = APIS.get(api)
        # a call only looked up (``_call_of``) is no point: an access is faulted where the call is made
        if spec is None or api not in used or taken.get(api, 0) >= NTH_MAX:
            continue
        if api in DATA_WRITES:
            modes = tuple(mode for mode in WRITE_MODES if mode in spec.modes)
        else:
            modes = (RAISE,) if spec.reader and RAISE in spec.modes else ()
        if modes:
            taken[api] = taken.get(api, 0) + 1
            points += [Fault(api, mode, nth=nth) for mode in modes]
    return points


def _refusal_matrix() -> List[Case]:
    """``(scenario, refusal point)`` of every scenario that changes the view (see :func:`_refusal_points`)."""
    return [Case(scenario.id, point.api, point.mode, nth=point.nth) for scenario in SCENARIOS
            if scenario.faulted and scenario.kind in ("apply", "remove", "import")
            for point in _refusal_points(scenario.id)]


def failure_path(refused: Run) -> List[Fault]:
    """The writes of the failure path of a refused run, each in every mode: Binary Ninja's revert and commit of the
    undo step for the whole run, and each access of a write of :data:`FAILURE_PATH_WRITES` after the refusal."""
    faults = [Fault(api, mode) for api in UNDO_CALLS for mode in WRITE_MODES]
    if refused.first_hit is None:
        return faults
    seen: Set[Tuple[str, int]] = set()
    for api, nth in refused.sequence[refused.first_hit + 1:]:
        if api in FAILURE_PATH_WRITES and (api, nth) not in seen:
            seen.add((api, nth))
            faults += [Fault(api, mode, nth=nth) for mode in WRITE_MODES]
    return faults


_ORACLES: Dict[str, Run] = {}


def oracle(scenario: Scenario) -> Run:
    if scenario.id not in _ORACLES:
        _ORACLES[scenario.id] = run_scenario(scenario)
    return _ORACLES[scenario.id]


# --------------------------------------------------------------------------- what the runs printed

_MARKERS = ("could not", "cannot", "not searched", "not listed", "at least", "lower bound", "failed", "not found",
            "no longer in the view", "has no type id", "nothing was applied", "not imported", "unreadable",
            "is unknown", "not be told", "does not hold", "under another name too",
            "no bundled constants are searched", "more enumerations than are searched", "longer than",
            "stays recorded", "read only up to its limits", "read only in part", "nothing was changed", "not counted",
            "undone", "was skipped", "were skipped")


def _plain(text: str) -> str:
    """Markdown with its escapes removed."""
    return re.sub(r"\\(.)", r"\1", text)


#: Wording that contains a marker but says nothing failed (a constant folded by analysis is no operand).
_NOT_PROBLEMS = ("so it cannot be displayed as a name",)


def _signals(lines: Sequence[str]) -> Set[str]:
    """The lines that say something could not be read or done, or that a count is a lower bound."""
    found = set()
    for line in lines:
        lowered = _plain(line).lower()
        for wording in _NOT_PROBLEMS:
            lowered = lowered.replace(wording, "")
        if any(marker in lowered for marker in _MARKERS):
            found.add(re.sub(r"0x[0-9a-f]+", "0x?", lowered))
    return found


def _renderings(run: Run) -> Dict[str, List[str]]:
    """The lines a user sees: in the user interface (Markdown reports) and headless (their plain-text twins)."""
    common = [text for text, _level in run.obs.messages] + [text for _level, text in run.log]
    return {"ui": [line for _t, markdown, _p in run.obs.reports for line in markdown.splitlines()] + common,
            "headless": [line for _t, _m, plaintext in run.obs.reports for line in plaintext.split("; ")] + common}


def _count(text: str) -> Tuple[int, bool]:
    """``(N, exact)`` of ``N`` or ``at least N``."""
    text = text.strip()
    if text.startswith("at least "):
        return int(text[len("at least "):]), False
    return int(text), True


@dataclass
class Printed:
    """The numbers one rendering printed, with whether each is exact."""

    numbers: Dict[str, Tuple[int, bool]] = field(default_factory=dict)
    lists: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    flags: Set[str] = field(default_factory=set)


_APPLY_TEXT = re.compile(r": (\d+) applied, ((?:at least )?\d+) already shown, ((?:at least )?\d+) kept \(another "
                         r"display, or a problem that follows\)(.*)$", re.S)
_LOOSE_TEXT = re.compile(r"((?:at least )?\d+) not displayable at the cursor's line")


def _apply_printed(run: Run) -> Dict[str, Printed]:
    out: Dict[str, Printed] = {}
    for title, markdown, plaintext in run.obs.reports:
        if not title.startswith(f"{MENU}: ") or "| Operands now showing the name |" not in markdown:
            continue
        text = Printed()
        match = _APPLY_TEXT.search(plaintext)
        if match:
            text.numbers["applied"] = (int(match.group(1)), True)
            text.numbers["already"] = _count(match.group(2))
            text.numbers["kept"] = _count(match.group(3))
        loose = _LOOSE_TEXT.search(plaintext)
        if loose:
            text.numbers["not displayable"] = _count(loose.group(1))
        created = re.search(r"enumerations created or extended: ([^;]+?)(?:;|\.$)", plaintext)
        text.lists["created"] = tuple(n.strip() for n in created.group(1).split(",")) if created else ()
        if "the scan stopped at its limit" in plaintext:
            text.flags.add("truncated")
        md = Printed()
        rows = dict(re.findall(r"^\| (.+?) \| (.+?) \|$", markdown, re.M))
        for label, name in (("Operands now showing the name", "applied"), ("Already showing it", "already"),
                            (NOT_DISPLAYABLE_ROW, "not displayable")):
            if label in rows:
                md.numbers[name] = _count(rows[label])
        kept = next((v for k, v in rows.items() if k.startswith("Kept unchanged")), None)
        if kept is not None:
            md.numbers["kept"] = _count(kept)
        created = re.search(r"^Created or extended: (.+)\.$", markdown, re.M)
        md.lists["created"] = tuple(re.findall(r"`([^`]*)`", created.group(1))) if created else ()
        if "The scan stopped at its limit" in markdown:
            md.flags.add("truncated")
        out = {"ui": md, "headless": text}
    return out


def _messages(run: Run, prefix: str) -> List[str]:
    return [text for text, _level in run.obs.messages if text.startswith(prefix)]


def _labels(run: Run, prompt: str) -> Optional[List[str]]:
    found = [args[2] for name, args in run.prompts if name == "get_large_choice_input" and args[0] == prompt]
    return list(found[0]) if found else None


def _value_labels(run: Run) -> Dict[str, Tuple[int, bool]]:
    out = {}
    for label in _labels(run, "Value") or ():
        match = re.match(r"^(\S+) \((\d+)-bit, ((?:at least )?\d+) operands?\)$", label)
        if match:
            out[f"{match.group(1)}/{match.group(2)}"] = _count(match.group(3))
    return out


def _lookup_printed(run: Run) -> Dict[str, Printed]:
    out: Dict[str, Printed] = {}
    for title, markdown, plaintext in run.obs.reports:
        md, text = Printed(), Printed()
        rows = [line for line in markdown.splitlines() if line.startswith("| ") and not line.startswith("| Name |")]
        md.numbers["listed"] = (len(rows), True)
        more = re.search(r"^((?:at least )?\d+) more names are not listed", markdown, re.M)
        if more:
            md.numbers["more"] = _count(more.group(1))
        if "No known name has this value." in markdown:
            md.flags.add("none")
        if plaintext.endswith(": no known name"):
            text.flags.add("none")
        else:
            text.numbers["listed"] = (len(plaintext.split(": ", 1)[1].split("], ")), True)
        if _signals(markdown.splitlines()):
            md.flags.add("noted")
        if _signals([plaintext]):
            text.flags.add("noted")
        out = {"ui": md, "headless": text}
    return out


def _table_printed(run: Run) -> Dict[str, Printed]:
    out: Dict[str, Printed] = {}
    for _title, markdown, plaintext in run.obs.reports:
        md, text = Printed(), Printed()
        for line in markdown.splitlines():
            cells = [cell.strip() for cell in line.strip("|").split(" | ")]
            if len(cells) == 7 and cells[0] != "Name" and not cells[0].startswith("---"):
                name = _plain(cells[0])
                md.numbers[f"operands/{name}"] = _count(cells[4])
                if cells[5] != "?":
                    md.numbers[f"shown/{name}"] = _count(cells[5])
        if "No equates are recorded for this view." in markdown:
            md.flags.add("none")
        if "The stored equates cannot be read" in markdown:
            md.flags.add("unreadable")
        for line in plaintext.splitlines():
            match = re.match(r"^(\S+) = .*?\] ((?:at least )?\d+) operands?, ((?:at least )?\d+|\?) still shown$",
                             line)
            if match:
                text.numbers[f"operands/{match.group(1)}"] = _count(match.group(2))
                if match.group(3) != "?":
                    text.numbers[f"shown/{match.group(1)}"] = _count(match.group(3))
        if plaintext.startswith("No equates are recorded"):
            text.flags.add("none")
        out = {"ui": md, "headless": text}
    return out


def _remove_printed(run: Run) -> Dict[str, Printed]:
    out: Dict[str, Printed] = {}
    for title, markdown, plaintext in run.obs.reports:
        for rendering, source in (("ui", _plain(markdown)), ("headless", plaintext)):
            printed = Printed()
            match = re.search(r"restored the previous display at ((?:at least )?\d+) operands?; ((?:at least )?\d+) "
                              r"operands? no longer showed it", source)
            if match:
                printed.numbers["restored"] = _count(match.group(1))
                printed.numbers["left"] = _count(match.group(2))
            unknown = re.search(r"Whether ((?:at least )?\d+) operands? still shows? it could not be told", source)
            printed.numbers["unknown"] = _count(unknown.group(1)) if unknown else (0, True)
            if "Removed the equate" in source:
                printed.flags.add("removed")
            if "stays recorded" in source:
                printed.flags.add("kept")
            if title.startswith(f"{MENU}: removed "):
                printed.flags.add("title removed")
            if title.endswith(" stays recorded"):
                printed.flags.add("title kept")
            out[rendering] = printed
    return out


def _import_printed(run: Run) -> Dict[str, Printed]:
    out: Dict[str, Printed] = {}
    for _title, markdown, plaintext in run.obs.reports:
        md, text = Printed(), Printed()
        header = re.search(r"\((\d+) lines?, ((?:at least )?\d+) macro definitions?\)", markdown)
        if header:
            md.numbers["lines"] = (int(header.group(1)), True)
            md.numbers["definitions"] = _count(header.group(2))
        found = re.search(r"((?:at least )?\d+) integer constants? in ((?:at least )?\d+) famil(?:y|ies); (\d+) "
                          r"enumerations? created or extended", markdown)
        if found:
            md.numbers["constants"] = _count(found.group(1))
            md.numbers["families"] = _count(found.group(2))
            md.numbers["changed"] = (int(found.group(3)), True)
        md.lists["rows"] = tuple(re.findall(r"^\| `([^`]+)` \| (\d+) \| (\d+) \| (yes|no) \|$", markdown, re.M))
        again = re.search(r"^((?:at least )?\d+) names? (?:was|were) defined again", _plain(markdown), re.M)
        if again:
            md.numbers["conflicts"] = _count(again.group(1))
        if "No integer #define was found" in markdown:
            md.flags.add("none")
        nothing = re.search(r"^((?:at least )?\d+) integer constants? found", _plain(markdown), re.M | re.I)
        if nothing:
            md.numbers["constants"] = _count(nothing.group(1).lower())
        examples = re.search(r"^Examples: (.*)\.$", _plain(markdown), re.M)
        if examples:
            listed = len(re.findall(r" \([^()]*\)(?:, |$)", examples.group(1)))
            more = re.search(r"and ((?:at least )?\d+) more definitions?$", examples.group(1))
            count, exact = _count(more.group(1)) if more else (0, True)
            md.numbers["examples"] = (listed + count, exact)
        skipped_rows = re.findall(r"^\| (.+?) \| (\d+ \w+) \|$", _plain(markdown).split("## Skipped")[-1], re.M) \
            if "## Skipped" in markdown else []
        md.lists["skipped rows"] = tuple((reason, count) for reason, count in skipped_rows if reason != "Reason")
        found = re.search(r": ((?:at least )?\d+) constants? in ((?:at least )?\d+) famil(?:y|ies), (\d+) "
                          r"enumerations? created or extended", plaintext)
        if found:
            text.numbers["constants"] = _count(found.group(1))
            text.numbers["families"] = _count(found.group(2))
            text.numbers["changed"] = (int(found.group(3)), True)
        skipped = re.search(r"; skipped (.+?)(?:; |\.$)", plaintext)
        text.lists["skipped"] = tuple(skipped.group(1).split(", ")) if skipped else ()
        text.lists["skipped rows"] = tuple(tuple(entry.rsplit(": ", 1)) for entry in text.lists["skipped"]
                                           if ": " in entry)
        nothing = re.search(r": ((?:at least )?\d+) integer constants? found", plaintext)
        if nothing:
            text.numbers["constants"] = _count(nothing.group(1))
        again = re.search(r"; ((?:at least )?\d+) names? defined again with another value", plaintext)
        if again:
            text.numbers["conflicts"] = _count(again.group(1))
        # every other part that says something was skipped (a problem line), whatever its wording
        text.lists["problems"] = tuple(part for part in plaintext.rstrip(".").split("; ")[1:]
                                       if "skipped" in part and not part.startswith("skipped "))
        if "no integer #define found" in plaintext:
            text.flags.add("none")
        out = {"ui": md, "headless": text}
    return out


# --------------------------------------------------------------------------- the truth, from the view


def _id_names(world: World) -> Dict[str, str]:
    return {type_id: name for name, type_id in world.ids.items()}


def _type(world: World, name: str) -> Optional[tuple]:
    return world.types.get(name) or world.library.get(name)


def _holders(spec: tuple, value: int) -> List[str]:
    """The members of an enumeration that hold ``value`` at its width (auto-numbered ones as C numbers them)."""
    width, members = spec[1], spec[3]
    mask = (1 << (8 * width)) - 1
    found, previous = [], -1
    for name, member_value in members:
        if member_value is None:
            member_value = previous + 1
        previous = member_value
        if member_value & mask == value & mask:
            found.append(name)
    return found


def shows(world: World, display_key: tuple, name: str) -> bool:
    """Whether the operand of ``display_key`` displays ``name``: an enumeration holding it alone for the value."""
    entry = world.displays.get(display_key)
    if entry is None or entry[0] != ENUM_DISPLAY:
        return False
    spec = _type(world, _id_names(world).get(entry[1], ""))
    if spec is None or spec[0] != "enum" or spec[1] not in (1, 2, 4, 8):
        return False
    return set(_holders(spec, display_key[3])) == {name}


def record_of(world: World) -> Optional[State]:
    """The stored record at the view's true image base; None when it does not parse."""
    raw = world.metadata.get(STATE_KEY)
    if raw is None:
        return State()
    try:
        return State.from_json(raw).at_base(world.base)
    except ParseError:
        return None


def _enum_id(world: World, equate: Equate) -> str:
    """The type id of the enumeration that shows ``equate``: the one the record holds, else (a record of the first
    format, which names its enumeration only) the one an enumeration display of its sites shows that holds its name
    alone for the site's value (a rename keeps a type id; a type that has the recorded name now is never taken for
    it), else the one of such a display whose enumeration holds its name with another value (its own, edited since,
    perhaps), else none: no display shows it, and it shows nowhere (``""``)."""
    if equate.type_id:
        return equate.type_id
    names = _id_names(world)
    alone: Set[str] = set()
    named: Set[str] = set()
    for site in equate.sites:
        for key_, display in world.displays.items():
            if display[0] != ENUM_DISPLAY or not _holds(site, key_):
                continue
            if shows(world, key_, equate.name):
                alone.add(display[1])
            spec = _type(world, names.get(display[1], ""))
            if spec is not None and spec[0] == "enum" and any(name == equate.name for name, _value in spec[3]):
                named.add(display[1])
    return min(alone) if alone else min(named) if named else ""


def _start_of(key: tuple) -> int:
    """The start of the function a display key is of (the fake files the displays of a second function at a start,
    of another platform, under that start plus a multiple of 2**64)."""
    return key[0] & ((1 << 64) - 1)


def _holds(site: Site, key: tuple) -> bool:
    """Whether ``site`` is the operand of the display ``key`` (in the function that holds it; a site of a record of
    the first format, in any function of its architecture)."""
    _start, arch, address, value, operand = key
    return (site.arch, site.address, site.value, site.operand) == (arch, address, value, operand) and \
        site.function in (None, _start_of(key))


def _site_shows(world: World, site: Site, type_id: str) -> List[tuple]:
    """The display keys of ``site``'s operand whose display is the enumeration ``type_id``."""
    return [k for k, display in world.displays.items() if display == (ENUM_DISPLAY, type_id) and _holds(site, k)]


def _operands_of(world: World, site: Site) -> Set[tuple]:
    """The operands ``site`` is a display of, as the view holds them (``(function start, architecture, address,
    operand index)`` each, the raw value aside): its own for a site of the current format; for a site of a format-1
    record, the operand of every function of its architecture whose code holds that operand (of every function there
    when none has that architecture), or the one operand it names when no function holds it."""
    if site.function is not None:
        return {(site.function, site.arch, site.address, site.operand)}
    keys = [k for k in world.operands if k[2] == site.address and k[4] == site.operand]
    matching = [k for k in keys if k[1] == site.arch] or keys
    return {(_start_of(k), k[1], k[2], k[4]) for k in matching} or {(None, site.arch, site.address, site.operand)}


def _by_operand(world: World, equate: Equate) -> Dict[tuple, List[Site]]:
    """The recorded sites of ``equate`` by the operand they are displays of, as the view holds them (one operand can
    have two displays, for two raw values; a site of a format-1 record stands for the operand of every function at
    its address, see :func:`_operands_of`): the truth of every count over the record."""
    found: Dict[tuple, List[Site]] = {}
    for site in equate.sites:
        for operand in _operands_of(world, site):
            found.setdefault(operand, []).append(site)
    return found


def _in(operand: tuple, key: tuple) -> bool:
    """Whether the display ``key`` is one of ``operand`` (of :func:`_operands_of`)."""
    return operand[0] is None or (_start_of(key), key[1], key[2], key[4]) == operand


def _true_shown(world: World, equate: Equate) -> int:
    """How many recorded operands of ``equate`` show its name: a display of one of its sites shows its enumeration
    (by type id, in the function that holds it) and the enumeration holds the name alone for that display's value."""
    type_id = _enum_id(world, equate)
    return sum(1 for operand, sites in _by_operand(world, equate).items()
               if any(shows(world, k, equate.name) for site in sites for k in _site_shows(world, site, type_id)
                      if _in(operand, k)))


def _view_names(world: World, value: int) -> Set[str]:
    """The names the view's enumerations hold for ``value``, at the width of each enumeration that can hold it: every
    member whose name is a C identifier, of any length (one longer than the names this plugin offers is still a
    name of the value, so a list without it is not all there are unless something says so)."""
    names: Set[str] = set()
    for spec in world.types.values():
        if spec[0] == "enum" and spec[1] in (1, 2, 4, 8) and 0 <= value < 1 << (8 * spec[1]):
            names.update(name for name in _holders(spec, value) if is_identifier(name, 1 << 20))
    return names


def _operand(key: tuple) -> tuple:
    """The operand a display key is a display of: ``(start, architecture, address, operand index)`` (the raw value
    the display keys on aside: the disassembly and the IL of one operand can carry two)."""
    return key[0], key[1], key[2], key[4]


def _covered(world: World, site: Site) -> List[tuple]:
    """The display keys of the view's operands that ``site`` stands for: its own, or for a site of a format-1 record
    the one of every function of its architecture whose code holds that operand."""
    return sorted(k for k in world.operands if _holds(site, k))


def _changed(run: Run) -> Set[tuple]:
    keys = set(run.before.displays) | set(run.after.displays)
    return {k for k in keys if run.before.displays.get(k) != run.after.displays.get(k)}


def _changed_types(run: Run) -> Set[str]:
    names = {n for n, spec in run.after.types.items() if run.types_before.types.get(n) != spec}
    return names | {n for n in run.after.library if n not in run.before.library}


def _ours(world: World, record: State, key: tuple, display: Tuple[int, str]) -> bool:
    """Whether ``display`` of the operand of ``key`` is one this plugin set: the record holds the operand under an
    equate whose enumeration is the one the display shows."""
    return display[0] == ENUM_DISPLAY and any(display[1] == _enum_id(world, equate) and _holds(site, key)
                                              for equate in record.equates for site in equate.sites)


def _holding(record: State, key: tuple) -> List[Tuple[Equate, Site]]:
    """The sites of ``record`` that hold the display ``key``: those recorded in its function when there are any (a
    site of the current format), else those of the first format (no function: every function at the address)."""
    holders = [(equate, site) for equate in record.equates for site in equate.sites if _holds(site, key)]
    exact = [(equate, site) for equate, site in holders if site.function is not None]
    return exact or holders


def _previous(run: Run, record: State, key: tuple) -> Tuple[int, str]:
    """The display the record should keep for the operand of ``key`` once the run named it: the display the equate
    that held the operand kept for it, when the operand showed that equate's enumeration; else the one it had."""
    display = run.before.displays.get(key, (0, ""))
    for equate, site in _holding(record, key):
        if display == (ENUM_DISPLAY, _enum_id(run.before, equate)):
            return site.prev_display, site.prev_typeid
    return display


# --------------------------------------------------------------------------- the invariants


class Violation(NamedTuple):
    invariant: str
    detail: str


def _was_hit(run: Run) -> bool:
    return run.fault is not None and run.hits > 0


def _outputs(run: Run) -> tuple:
    """What a run showed, independent of where (user interface or log), with chooser lists as sets and without
    the report titles (which only name the file)."""
    choices = tuple((name, args[0], tuple(sorted(args[2]))) for name, args in run.prompts
                    if name in ("get_large_choice_input", "get_choice_input") and len(args) > 2)
    reports = tuple((markdown.split("\n", 1)[-1] if markdown.startswith("# ") else markdown, plaintext)
                    for _title, markdown, plaintext in run.obs.reports)
    return (reports, tuple(run.obs.messages), choices)


def _faults(run: Run) -> Tuple[Fault, ...]:
    return ((run.fault,) if run.fault is not None else ()) + run.also


def _legit(fault: Fault, run: Run) -> bool:
    """Whether ``fault`` is an answer the real API gives (an empty one, a partial member list of another
    enumeration, or a prompt the user cancelled) that no other answer of the same run contradicts (see
    ``Api.counterpart``; a counterpart faulted too agrees with it)."""
    spec = APIS.get(fault.api)
    if spec is None:
        return False
    if fault.mode == EMPTY and spec.cancel:
        return True
    given = (fault.mode == EMPTY and spec.absent) or (fault.mode in PARTIAL and spec.partial_answer) or \
        (fault.mode == PARTIAL_LIST and spec.listing)
    counterpart = spec.counterpart
    contradicted = bool(counterpart) and run.lied and counterpart in run.used and \
        all(other.api != counterpart for other in _faults(run))
    return given and not contradicted


def _legit_empty(run: Run) -> bool:
    """Whether the run's (first) fault is a legitimate empty answer: the case is held to I1, I3, I4 and I5."""
    return run.fault is not None and _legit(run.fault, run)


def _truthless(run: Run) -> bool:
    """Whether the fault-free run is no truth for this run: one of its faults is a legitimate empty answer."""
    return _legit_empty(run) or any(_legit(fault, run) for fault in run.also)


def _world_digest(world: World) -> tuple:
    return (world.types, world.library, world.displays, world.metadata, world.commands, world.settings)


def _only_the_user_edit_kept(run: Run, base: Run) -> bool:
    """Whether the run differs from the fault-free one only in the edit the user made while it ran: the fault-free
    run's undo step was reverted, which reverts that edit too (as an undo of the step reverts every change made while
    it was open), while the run's was not (Binary Ninja ignored the revert, or began no step), and the run left the
    types and displays as the user's edit left them and the record and the rest as the fault-free run did."""
    mid = run.obs.mid
    return mid is not None and base.after.reverted > base.before.reverted and \
        run.after.reverted == run.before.reverted and _world_digest(run.after)[:3] == _world_digest(mid)[:3] and \
        _world_digest(run.after)[3:] == _world_digest(base.after)[3:]


def check_i1(run: Run) -> List[Violation]:
    found = []
    if run.obs.escaped:
        found.append(Violation("I1", f"escaped the command: {run.obs.escaped}"))
    for text in run.obs.run_escaped:
        found.append(Violation("I1", f"escaped a task's run(): {text}"))
    if run.running:
        found.append(Violation("I1", "the view stays marked as running: every later command on it is refused"))
    if run.unfinished:
        found.append(Violation("I1", f"{run.unfinished} background task(s) were never finished"))
    spec = APIS.get(run.fault.api) if run.fault else None
    # a write that raises may end the command there (see Api.reader): with one among the run's faults, the abort is
    # not the failed read's
    raising_write = any(_raises(fault) and fault.api in APIS and not APIS[fault.api].reader for fault in run.also)
    if _was_hit(run) and run.fault.mode in (RAISE, HOSTILE) and spec is not None and spec.reader and run.aborted and \
            not raising_write:
        found.append(Violation("I1", f"a failed read ended the command in the generic failure handler "
                                     f"({run.aborted[0]})"))
    return found


def check_i2(run: Run, base: Run, next_run: Optional[Run] = None) -> List[Violation]:
    """I2: a raising read of the view's data is always said; any other fault whenever the outcome differs."""
    spec = APIS.get(run.fault.api) if run.fault else None
    if not _was_hit(run) or spec is None or (run.fault.mode == EMPTY and spec.cancel):
        return []
    if run.obs.escaped or run.obs.run_escaped:  # Binary Ninja prints an escaped exception (I1 reports it)
        return []
    found = []
    differs = []
    if _world_digest(run.after) != _world_digest(base.after) and not _only_the_user_edit_kept(run, base):
        differs.append("the view or the record differs from the fault-free run")
    if _outputs(run) != _outputs(base):
        differs.append("the report or messages differ from the fault-free run")
    if run.fault.mode == RAISE and spec.reader and not spec.ranking and not differs:
        differs.append("a read failed")
    if differs:
        mine, theirs = _renderings(run), _renderings(base)
        for rendering in ("ui", "headless"):
            if not _signals(mine[rendering]) - _signals(theirs[rendering]):
                found.append(Violation("I2", f"silent ({rendering}): {' and '.join(differs)}, and nothing says "
                                             "that something could not be read"))
    if run.typelib_cache is not None and base.typelib_cache is not None and \
            run.typelib_cache[0] < base.typelib_cache[0] and not run.typelib_cache[1]:
        found.append(Violation("I2", f"a type-library index of {run.typelib_cache[0]} enumerations (the fault-free "
                                     f"run indexes {base.typelib_cache[0]}) was cached for the session with no "
                                     "note, so later commands search it in part and say nothing"))
    if next_run is not None and (_world_digest(next_run.after) != _world_digest(base.after) or
                                 _outputs(next_run) != _outputs(base)):
        if not _signals(_renderings(next_run)["headless"]) - _signals(_renderings(base)["headless"]):
            found.append(Violation("I2", "the failed read was cached for the session: the next command, with no "
                                         "fault, differs from the fault-free run and says nothing"))
    return found


def _named_anew(run: Run) -> Set[tuple]:
    """The displays the run changed to show the name it applied."""
    name = _name_of(run)
    return {k for k in _changed(run) if shows(run.after, k, name)} if run.scenario.kind == "apply" else set()


def _taken_over(run: Run, site: Site, type_id: str = "") -> bool:
    """Whether the run named the operand of ``site`` anew.

    A site of the current format is one display: the run named it anew when that display shows the name the run
    applied now.  A site of the first format stands for the display of every function at its address: the run took
    it over only when every one of those displays that showed the equate's enumeration (``type_id``) before the run
    shows the name now (and one did)."""
    renamed = _named_anew(run)
    if site.function is not None:
        return any(_holds(site, k) for k in renamed)
    showed = _site_shows(run.before, site, type_id)
    return bool(showed) and all(k in renamed for k in showed)


def check_i3(run: Run, base: Run) -> List[Violation]:
    """I3: a recorded site leaves the record only when its operand no longer shows the equate's enumeration (or
    the run named it anew); every operand the run made show its name is recorded as it should be; Remove Equate puts
    back the display the record kept, in each function; and "nothing was changed" is said only when it is true."""
    before, after = record_of(run.before), record_of(run.after)
    found = _restored_after_refusal(run) + _nothing_changed_is_true(run)
    if before is None:  # unreadable before: only a discard the user agreed to may remove it, with a copy kept
        raw = run.before.metadata.get(STATE_KEY)
        if run.after.metadata.get(STATE_KEY) != raw and run.after.metadata.get(BACKUP_KEY) != raw:
            found.append(Violation("I3", "the unreadable record was removed or changed without keeping a copy"))
        return found
    if after is None:
        return [Violation("I3", "the record cannot be read after the run")]
    chosen = _chosen_equate(run) if run.scenario.kind == "remove" else ""
    for equate in before.equates:
        kept = after.equate(equate.key)
        kept_sites = kept.sites if kept is not None else ()
        kept_keys = {s.key for s in kept_sites}
        type_id = _enum_id(run.before, equate)
        for site in equate.sites:
            if site.key in kept_keys:
                continue
            # every display the site stands for that still shows the equate's enumeration stays recorded under the
            # equate (a site of the first format may be written as one site per function)
            still = [k for k in _site_shows(run.after, site, type_id) if not any(_holds(s, k) for s in kept_sites)]
            if still:
                found.append(Violation("I3", f"site {site.address:#x} of {equate.name} left the record while its "
                                             "operand still shows the equate's enumeration (in the function at "
                                             f"{still[0][0]:#x})"))
                continue
            if equate.key == chosen:  # Remove Equate takes out the sites it restored or read as gone
                continue
            # any other command never takes a site out of the record (Binary Ninja's undo reverts the displays a
            # command changed, never the record): a site of the first format may only be written again as one site
            # per function of its architecture whose code holds its operand
            uncovered = [k for k in _covered(run.before, site) if not any(
                s.function == _start_of(k) and _holds(s, k) for s in kept_sites)] if site.function is None else [None]
            if uncovered:
                where = f" for the function at {uncovered[0][0]:#x}" if uncovered[0] is not None else ""
                found.append(Violation("I3", f"site {site.address:#x} of {equate.name} was lost from the record{where}"
                                             " (an undo of the command would bring its display back unrecorded)"))
    found += _one_site_per_display(after, before)
    found += _identities_kept(run, before, after)
    if run.scenario.kind == "apply":
        found += _applied_recorded(run, before, after)
    if run.scenario.kind == "remove" and chosen:
        found += _restored_as_recorded(run, before.equate(chosen))
    return found


#: What a command says when it could not put the stored documents back as they were after a refusal.
_NOT_PUT_BACK = "could not be put back"
#: What a message says that names a change that stays (after a refusal whose changes could not all be undone).
_STAYS = ("what stays", "except:", "stays as the command", "stay as the command", "stays extended", "stays defined",
          "stays imported")


def _nothing_changed_is_true(run: Run) -> List[Violation]:
    """A command says that nothing was changed only when it changed nothing: the types, the displays and the stored
    documents are as they were (as the user's edit left them, when the user edited the view while it ran and the
    command's undo step was not reverted), and the message names no change that stays."""
    said = [line for rendering in _renderings(run).values() for line in rendering
            if "nothing was changed" in _plain(line).lower()]
    if not said:
        return []
    found = []
    for line in said:
        if any(words in _plain(line).lower() for words in _STAYS):
            found.append(Violation("I3", f"{_plain(line)[:100]!r}: says that nothing was changed and that a change "
                                         "stays"))
    reference = run.types_before
    changed = [what for what, now, then in (
        ("types", run.after.types, reference.types), ("imported types", run.after.library, reference.library),
        ("displays", run.after.displays, reference.displays),
        ("stored equates", run.after.metadata.get(STATE_KEY), run.before.metadata.get(STATE_KEY)),
        ("stored copy", run.after.metadata.get(BACKUP_KEY), run.before.metadata.get(BACKUP_KEY))) if now != then]
    if changed:
        found.append(Violation("I3", f"says that nothing was changed, but the {changed[0]} changed: "
                                     f"{_plain(said[0])[:100]!r}"))
    return found


def _restored_after_refusal(run: Run) -> List[Violation]:
    """A command whose changes were undone (its undo group reverted: Binary Ninja's undo reverts types and displays,
    never the stored metadata) leaves every stored document of the plugin exactly as it was before it, or says that
    it could not put them back."""
    if run.after.reverted <= run.before.reverted:
        return []
    said = any(_NOT_PUT_BACK in _plain(line) for rendering in _renderings(run).values() for line in rendering)
    found = []
    for key_ in (STATE_KEY, BACKUP_KEY):
        if run.after.metadata.get(key_) != run.before.metadata.get(key_) and not said:
            found.append(Violation("I3", f"the command's changes were undone, but the stored {key_} is not as it was "
                                         "before the command, and nothing says it could not be put back"))
    return found


def _double_held(record: State) -> Set[Tuple[str, SiteKey]]:
    """``(equate key, site key)`` of every site of one function whose display a site of a format-1 record of the same
    equate holds too."""
    found = set()
    for equate in record.equates:
        legacy = {site.legacy_key for site in equate.sites if site.function is None}
        found |= {(equate.key, site.key) for site in equate.sites if site.function is not None and
                  site.legacy_key in legacy}
    return found


def _one_site_per_display(record: State, before: Optional[State] = None) -> List[Violation]:
    """Each display is held by at most one site of an equate: a site of a format-1 record (it stands for every
    function at its address) never stands beside a site of one function for the same operand and value (a record
    that held such sites before the run may keep them where the run could not tell them)."""
    earlier = _double_held(before) if before is not None else set()
    return [Violation("I3", f"{key} holds the display at {site_key[1]:#x} in the function at {site_key[0]:#x} twice "
                            "(and as a site of the first format)")
            for key, site_key in sorted(_double_held(record) - earlier)]


def _identities_kept(run: Run, before: State, after: State) -> List[Violation]:
    """A recorded equate keeps its identity: its value and width, and the type id of its enumeration; one that had
    none (a record of the first format) gains only the one its sites' displays show (:func:`_enum_id`), before the
    run or once the run named one of its operands anew (an equate that showed nowhere takes the enumeration it is
    applied through)."""
    found = []
    for equate in before.equates:
        kept = after.equate(equate.key)
        if kept is None:
            continue
        mask = (1 << (8 * equate.width)) - 1
        if kept.width != equate.width or kept.value & mask != equate.value & mask:
            found.append(Violation("I3", f"the record rewrote {equate.key}: {equate.value:#x} ({8 * equate.width}-bit) "
                                         f"became {kept.value:#x} ({8 * kept.width}-bit)"))
        if equate.type_id and kept.type_id != equate.type_id:
            found.append(Violation("I3", f"the record rebound {equate.key} from the enumeration with the type id "
                                         f"{equate.type_id} to {kept.type_id or 'none'}"))
        shown_after = {display[1] for site in kept.sites for key_, display in run.after.displays.items()
                       if display[0] == ENUM_DISPLAY and _holds(site, key_) and shows(run.after, key_, kept.name)}
        if not equate.type_id and kept.type_id and kept.type_id != _enum_id(run.before, equate) and \
                kept.type_id not in shown_after:
            found.append(Violation("I3", f"{equate.key} of a record of the first format took the type id "
                                         f"{kept.type_id}, which none of its sites shows"))
    return found


def _chosen_equate(run: Run) -> str:
    before = record_of(run.before)
    if before is None:
        return ""
    return next((e.key for e in before.equates if e.name == run.script.equate), "")


def _applied_recorded(run: Run, before: State, after: State) -> List[Violation]:
    """Every operand this run made show its name is recorded once, in its function, with its architecture, under
    exactly one equate, with the display to put back (see :func:`_previous`)."""
    name = _name_of(run)
    found = []
    for k in sorted(_changed(run)):
        if not shows(run.after, k, name):
            continue
        start, arch, address, value, operand = k
        display = run.after.displays.get(k)
        # the record may hold the operand under every name it was given (a site never leaves because of a change an
        # undo can revert), but only the equate whose enumeration the display shows claims the display
        holders = [(e, s) for e, s in _holding(after, k) if display == (ENUM_DISPLAY, _enum_id(run.after, e))]
        if not holders:
            found.append(Violation("I3", f"the operand {address:#x} operand {operand} of the function at {start:#x} "
                                         f"now shows {name} but is not recorded"))
            continue
        if len({e.key for e, _s in holders}) > 1 or holders[0][0].name != name:
            found.append(Violation("I3", f"the operand {address:#x} operand {operand} is claimed by "
                                         f"{len({e.key for e, _s in holders})} equates: "
                                         f"{sorted({e.key for e, _s in holders})}"))
        expected = _previous(run, before, k)
        for _equate, site in holders:
            if site.function != _start_of(k):
                found.append(Violation("I3", f"the operand {address:#x} is recorded without the function that "
                                             f"holds its display ({start:#x})"))
            if (site.prev_display, site.prev_typeid) != expected:
                found.append(Violation("I3", f"the record keeps {(site.prev_display, site.prev_typeid)} as the "
                                             f"display to put back at {address:#x} (function {start:#x}); the operand "
                                             f"had {expected}"))
    return found


def _restored_as_recorded(run: Run, equate: Optional[Equate]) -> List[Violation]:
    """Every display Remove Equate changed back is the one the record kept for the operand in that function."""
    if equate is None:
        return []
    found = []
    type_id = _enum_id(run.before, equate)
    for k in sorted(_changed(run)):
        if run.before.displays.get(k) != (ENUM_DISPLAY, type_id):
            continue
        sites = [site for site in equate.sites if _holds(site, k)]
        now = run.after.displays.get(k, (0, ""))
        expected = {(site.prev_display, site.prev_typeid) for site in sites}
        if expected and now not in expected:
            found.append(Violation("I3", f"the display at {k[2]:#x} in the function at {k[0]:#x} was put back as "
                                         f"{now}; the record kept {sorted(expected)} for it"))
    return found


def check_i4(run: Run, base: Run) -> List[Violation]:
    """I4: a type that existed before (or that the user changed while the command ran) is at most extended, its
    members kept exactly as stored; every member written has the value the fault-free run writes; and with Replace
    off no display is replaced unless the record holds the operand under the enumeration it shows."""
    found = []
    reference = run.types_before
    for table in ("types", "library"):
        before, after = getattr(reference, table), getattr(run.after, table)
        for name, spec in before.items():
            now = after.get(name)
            if now is None:
                found.append(Violation("I4", f"the type {name} that existed before is gone"))
            elif now != spec and not _extends(spec, now):
                found.append(Violation("I4", f"the type {name} was redefined: {_members(spec)} became "
                                             f"{_members(now)}"))
            elif now != spec:
                for member, value in now[3][len(spec[3]):]:
                    holders = [held for held, held_value in spec[3] if held_value is not None and value is not None
                               and (held_value ^ value) & ((1 << (8 * now[1])) - 1) == 0]
                    if holders:
                        found.append(Violation("I4", f"{name} gained {member}, a value {holders[0]} holds, so "
                                                     "operands showing it may show another name"))
    written = _written(run)
    expected = _written(base)
    for member, value in sorted(written.items()):
        if member in expected and expected[member] != value:
            found.append(Violation("I4", f"the member {member} was written as {value:#x}; the fault-free run writes "
                                         f"{expected[member]:#x}"))
    applies = run.obs.applies
    if run.scenario.kind == "apply" and applies and applies[-1]["overwrite"] is False:
        record = record_of(run.before) or State()
        for k in sorted(_changed(run)):
            display = run.before.displays.get(k)
            if display is not None and display[0] != 0 and not _ours(run.before, record, k, display):
                found.append(Violation("I4", f"the display {display} at {k[2]:#x} (function {k[0]:#x}) was replaced "
                                             "with Replace existing constant displays off, though the record does "
                                             "not hold the operand under the enumeration it showed"))
    return found


def _extends(old: tuple, new: tuple) -> bool:
    """Whether ``new`` is the enumeration ``old`` with members appended (same width and signedness)."""
    return old[0] == new[0] == "enum" and old[1:3] == new[1:3] and tuple(new[3][:len(old[3])]) == tuple(old[3])


def _members(spec: Optional[tuple]) -> str:
    if spec is None:
        return "nothing"
    if spec[0] != "enum":
        return f"a {spec[0]}"
    return "{" + ", ".join(f"{n}={v if v is None else hex(v)}" for n, v in spec[3]) + "}"


def _written(run: Run) -> Dict[str, int]:
    """member name -> value (unsigned at its enumeration's width) of every member the run added or changed."""
    out: Dict[str, int] = {}
    for name in _changed_types(run):
        spec = _type(run.after, name)
        old = _type(run.types_before, name)
        if spec is None or spec[0] != "enum":
            continue
        mask = (1 << (8 * spec[1])) - 1
        previous = set(old[3]) if old and old[0] == "enum" else set()
        for member, value in spec[3]:
            if (member, value) not in previous and value is not None:
                out[member] = value & mask
    return out


def _name_of(run: Run) -> str:
    return run.script.name


def _same_scope(run: Run, base: Run) -> bool:
    """Whether the run applied the same name to the same scope as the fault-free run (so its operands are the
    truth of the run's scope)."""
    if not run.obs.applies or not base.obs.applies:
        return False
    mine, theirs = run.obs.applies[-1], base.obs.applies[-1]
    return (mine["name"], mine["value"], mine["scope"]) == (theirs["name"], theirs["value"], theirs["scope"]) and \
        run.obs.chosen == base.obs.chosen


def check_apply(run: Run, base: Run) -> List[Violation]:
    found = []
    name = _name_of(run)
    changed = _changed(run)
    applied_keys = {k for k in changed if shows(run.after, k, name)}
    for k in sorted(changed - applied_keys):
        found.append(Violation("I5", f"the display of {k[2]:#x} operand {k[4]} was changed but does not show "
                                     f"{name}"))
    for k in sorted(applied_keys - run.before.operands):  # a display no token of the code has shows nothing
        found.append(Violation("I5", f"the display of {k[2]:#x} operand {k[4]} (value {k[3]:#x}) in the function at "
                                     f"{k[0]:#x} was set, but no operand of the code there has it"))
    applied_keys &= run.before.operands
    applied_true = {_operand(k) for k in applied_keys}
    outcome = run.obs.applies[-1]["outcome"] if run.obs.applies else None
    if outcome is not None:
        for address, operand, start in outcome.applied:
            if not any(k[2] == address and k[4] == operand and start in (None, _start_of(k)) for k in applied_keys):
                found.append(Violation("I5", f"{name} is reported as applied at {address:#x} operand {operand}, "
                                             "which does not show it"))
    comparable = _same_scope(run, base)
    scope_keys = set(base.obs.applies[-1]["targets"]) if comparable else set()
    # the operands of the scope (each once, whatever raw values its displays key on): applied when one of its displays
    # was set to show the name, already showing it when none was and every one of them shows it, kept otherwise
    scope: Dict[tuple, Set[tuple]] = {}
    for k in scope_keys:
        scope.setdefault(_operand(k), set()).add(k)
    already_true = {op for op, keys in scope.items() if op not in applied_true and
                    all(k not in changed and shows(run.after, k, name) for k in keys)}
    truth_nd = base.obs.not_displayable[-1] if base.obs.not_displayable else None
    nd_exact = bool(base.obs.loose) and base.obs.loose[-1] is not None and not base.obs.loose[-1].capped
    for rendering, printed in _apply_printed(run).items():
        numbers = printed.numbers
        if "truncated" in printed.flags:  # the scan found more matching operands than its limit and changed none
            for label in ("already", "kept"):
                if label in numbers and numbers[label][1]:
                    found.append(Violation("I6", f"{rendering}: '{label}' printed as exactly {numbers[label][0]}, "
                                                 "but the scan stopped at its limit, so the operands were not "
                                                 "counted"))
        if "applied" in numbers and numbers["applied"][0] != len(applied_true):
            found.append(Violation("I6", f"{rendering}: {numbers['applied'][0]} applied, but {len(applied_true)} "
                                         f"operands were changed to show {name}"))
        if comparable and "already" in numbers and "truncated" not in printed.flags:
            count, exact = numbers["already"]
            if exact and count != len(already_true):
                found.append(Violation("I6", f"{rendering}: 'already shown' printed as exactly {count}; "
                                             f"{len(already_true)} operands in scope show {name} and were left as "
                                             "they are"))
            elif count > len(already_true):
                found.append(Violation("I5", f"{rendering}: {count} operands are reported as already showing {name},"
                                             f" but only {len(already_true)} do"))
        if comparable and {"applied", "already", "kept"} <= set(numbers) and "truncated" not in printed.flags:
            # every operand of the scope is applied, already showing or kept, exactly once: kept is the rest
            counted = numbers["applied"][0] + numbers["already"][0] + numbers["kept"][0]
            kept_exact = numbers["kept"][1]
            if (kept_exact and counted != len(scope)) or counted > len(scope):
                found.append(Violation("I6", f"{rendering}: {numbers['applied'][0]} applied, "
                                             f"{'' if numbers['already'][1] else 'at least '}{numbers['already'][0]} "
                                             f"already shown and {'' if kept_exact else 'at least '}"
                                             f"{numbers['kept'][0]} kept, but the scope holds {len(scope)} operands"))
        if "not displayable" in numbers:
            count, exact = numbers["not displayable"]
            if not run.obs.loose:
                found.append(Violation("I6", f"{rendering}: 'not displayable' printed as {count}, a count the command "
                                             "never took (it read no line of the cursor's code)"))
            elif truth_nd is not None and nd_exact and ((exact and count != truth_nd) or count > truth_nd):
                found.append(Violation("I6", f"{rendering}: 'not displayable' printed as "
                                             f"{'exactly ' if exact else 'at least '}{count}; the true count is "
                                             f"{truth_nd}"))
        if "created" in printed.lists:
            listed = set(printed.lists["created"])
            actual = _changed_types(run)
            if listed != actual:
                found.append(Violation("I6", f"{rendering}: 'created or extended' lists {sorted(listed)}, but the "
                                             f"run created or changed {sorted(actual)}"))
    found += _no_operand(run, base)
    found += _selection_labels(run, base)
    found += _unidentified_counted(run)
    found += _problems_kept(run)
    return found


def _problems_kept(run: Run) -> List[Violation]:
    """The problem lines of the operands left unchanged count kept operands only: each operand a problem kind holds
    is in the kept row, its line says how many it holds, and none of them had a display set to show the name (an
    operand applied, or already showing the name, is in no problem line, whatever happened to another display of
    it)."""
    outcome = run.obs.applies[-1]["outcome"] if run.obs.applies else None
    if outcome is None:
        return []
    found = []
    kept = set(outcome.kept)
    name = _name_of(run)
    shown_now = {(k[2], k[4], _start_of(k)) for k in _changed(run) if shows(run.after, k, name)}
    for kind, where in outcome.kept_for:
        line = adapter._PROBLEM_LINES[kind](len(where))
        if not set(where) <= kept:
            found.append(Violation("I6", f"the problem line {line[:70]!r} counts operands that are not in the kept "
                                         "row"))
        if line not in outcome.errors:
            found.append(Violation("I6", f"{len(where)} operands are kept for {kind!r}, but no problem line says so"))
        for address, operand, start in where:
            if any(address == a and operand == o and start in (None, f) for a, o, f in shown_now):
                found.append(Violation("I6", f"the operand {address:#x} operand {operand} is counted under Problems as "
                                             f"left unchanged ({kind}), but the run set its display to show {name}"))
    return found


_UNIDENTIFIED = re.compile(r"the start or the architecture of the function of ((?:at least )?\d+) operands? could "
                           r"not be read")


def _unidentified_counted(run: Run) -> List[Violation]:
    """The operands of the scope that no count holds (those whose function could not be told apart) are counted in
    one problem line, as distinct operands: exactly the operands of the scope (by the view's truth) that the outcome
    lists nowhere, or at least some of them; and when there are such operands, that line says so."""
    outcome = run.obs.applies[-1]["outcome"] if run.obs.applies else None
    if outcome is None:
        return []
    listed = {(address, operand, start) for address, operand, start in
              outcome.applied + outcome.already + outcome.kept}
    nowhere = {_operand(key) for key in run.obs.applies[-1]["targets"]
               if (key[2], key[4], _start_of(key)) not in listed}
    found = []
    said = [_UNIDENTIFIED.search(error) for error in outcome.errors]
    for match in filter(None, said):
        count, exact = _count(match.group(1))
        if (exact and count != len(nowhere)) or count > len(nowhere):
            found.append(Violation("I6", f"{'' if exact else 'at least '}{count} operands are said to belong to "
                                         f"functions that could not be told apart; {len(nowhere)} operands of the "
                                         "scope are in no count"))
    if nowhere and not any(said):
        found.append(Violation("I6", f"{len(nowhere)} operands of the scope are in no count, and no problem says why"))
    return found


def _no_operand(run: Run, base: Run) -> List[Violation]:
    found = []
    oracle_found = bool(base.obs.applies) or bool(base.obs.reports)
    for prefix in ("No integer operand at", "No integer operand in the selection"):
        for text in _messages(run, prefix):
            qualified = bool(_signals([text]))
            if oracle_found and not qualified:
                found.append(Violation("I6", f"'{text.split('.')[0]}' is stated as a fact, but the fault-free run "
                                             "found the operand"))
    return found


def _selection_labels(run: Run, base: Run) -> List[Violation]:
    found = []
    truth = _value_labels(base)
    for value, (count, exact) in _value_labels(run).items():
        true = truth.get(value)
        if true is None or not true[1]:
            continue
        if (exact and count != true[0]) or count > true[0]:
            found.append(Violation("I6", f"the value {value} is listed with {'' if exact else 'at least '}{count} "
                                         f"operands; the selection holds {true[0]}"))
    return found


def check_lookup(run: Run, base: Run) -> List[Violation]:
    found = []
    held = _view_names(run.before, parse_int_text(run.script.lookup)) if run.script.lookup else set()
    for rendering, printed in _lookup_printed(run).items():
        listed = printed.numbers.get("listed", (0, True))[0] + printed.numbers.get("more", (0, True))[0]
        if held and "noted" not in printed.flags and ("none" in printed.flags or listed < len(held)):
            found.append(Violation("I6", f"{rendering}: the view's enumerations hold {sorted(held)} for the value, "
                                         f"but {listed} names are listed as all there are"))
    truth = _lookup_printed(base).get("ui")
    if truth is None:
        return found
    total = truth.numbers.get("listed", (0, True))[0] + truth.numbers.get("more", (0, True))[0]
    for rendering, printed in _lookup_printed(run).items():
        if "none" in printed.flags and total:
            found.append(Violation("I6", f"{rendering}: 'no known name' is stated as a fact; {total} names hold the "
                                         "value"))
        if "more" in printed.numbers:
            shown = printed.numbers["listed"][0] + printed.numbers["more"][0]
            if printed.numbers["more"][1] and shown != total:
                found.append(Violation("I6", f"{rendering}: {printed.numbers['listed'][0]} names listed and "
                                             f"{printed.numbers['more'][0]} more make {shown}; {total} names hold the "
                                             "value"))
        elif "none" not in printed.flags and "noted" not in printed.flags and \
                printed.numbers.get("listed", (0, True))[0] < total:
            found.append(Violation("I6", f"{rendering}: {printed.numbers['listed'][0]} names are listed as all the "
                                         f"names of the value, and the report does not say the list is partial; "
                                         f"{total} names hold it"))
    return found + _long_name_notes(run)


_LONG_NOTE = re.compile(r"((?:at least )?\d+) members? of the enumerations of (the view|the type libraries) "
                        r"(?:has|have) a name longer than")


def _long_name_notes(run: Run) -> List[Violation]:
    """The note of the members whose names are longer than the plugin takes is said once per source in each report,
    with the count of the whole source (the view's own enumerations and the imported headers' are one source)."""
    truth = run.before.long_members
    found = []
    for title, markdown, plaintext in run.obs.reports:
        for rendering, text in (("ui", _plain(markdown)), ("headless", plaintext)):
            notes = _LONG_NOTE.findall(text)
            for subject in {where for _count_text, where in notes}:
                counts = [count_text for count_text, where in notes if where == subject]
                if len(counts) > 1:
                    found.append(Violation("I6", f"{rendering}: the note of the long names of {subject} is said "
                                                 f"{len(counts)} times, each with a part of the count: {counts}"))
                count, exact = _count(counts[0])
                if subject == "the view" and ((exact and count != truth) or count > truth):
                    found.append(Violation("I6", f"{rendering}: {counts[0]} long-named members of the view's "
                                                 f"enumerations are noted; it holds {truth}"))
    return found


def check_table(run: Run, base: Run) -> List[Violation]:
    found = []
    record = record_of(run.before)
    for rendering, printed in _table_printed(run).items():
        if "none" in printed.flags and (record is None or record.equates):
            what = "the record cannot be parsed" if record is None else f"{len(record.equates)} equates are recorded"
            found.append(Violation("I6", f"{rendering}: 'No equates are recorded' is stated as a fact; {what}"))
        for label, (count, exact) in printed.numbers.items():
            kind, name = label.split("/", 1)
            equate = next((e for e in record.equates if e.name == name), None) if record is not None else None
            if equate is None:
                continue
            operands = len(_by_operand(run.before, equate))
            if kind == "operands" and ((exact and count != operands) or count > operands):
                found.append(Violation("I6", f"{rendering}: {name} is listed with {'' if exact else 'at least '}"
                                             f"{count} recorded operands; the record holds {operands}"))
            if kind == "shown":
                true = _true_shown(run.before, equate)
                if (exact and count != true) or count > true:
                    found.append(Violation("I6", f"{rendering}: {name} 'still shown' printed as "
                                                 f"{'' if exact else 'at least '}{count}; {true} operands show it"))
    return found


def check_remove(run: Run, base: Run) -> List[Violation]:
    found = []
    record = record_of(run.before)
    chosen = _chosen_equate(run)
    equate = record.equate(chosen) if record is not None and chosen else None
    after = record_of(run.after)
    if equate is not None:
        type_id = _enum_id(run.before, equate)
        restored = {_operand(k) for k in _changed(run) if run.before.displays.get(k) == (ENUM_DISPLAY, type_id)}
        operands = _by_operand(run.before, equate)
        left_true = sum(1 for operand, sites in operands.items()
                        if not any(_in(operand, k) for site in sites for k in _site_shows(run.before, site, type_id)))
        for rendering, printed in _remove_printed(run).items():
            if "restored" in printed.numbers and (printed.numbers["restored"][0] != len(restored) or
                                                  not printed.numbers["restored"][1]):
                found.append(Violation("I6", f"{rendering}: 'restored at {printed.numbers['restored'][0]} operands', "
                                             f"but the run restored the displays of {len(restored)} operands"))
            if "left" in printed.numbers:  # exact or "at least": render decided it, from the count itself
                count, exact = printed.numbers["left"]
                if (exact and count != left_true) or count > left_true:
                    found.append(Violation("I6", f"{rendering}: {'' if exact else 'at least '}{count} operands "
                                                 f"are said to no longer show it; {left_true} do not"))
            count, exact = printed.numbers["unknown"]
            if count > len(operands) or (count and after is not None and after.equate(chosen) is None):
                found.append(Violation("I6", f"{rendering}: {'' if exact else 'at least '}{count} operands are said to "
                                             f"stay recorded untold; the record holds {len(operands)} operands, and "
                                             f"{'still holds' if after is not None and after.equate(chosen) else 'no longer holds'}"
                                             " the equate"))
            if "removed" in printed.flags and after is not None and after.equate(chosen) is not None:
                found.append(Violation("I6", f"{rendering}: says the equate was removed, but it is still recorded"))
            if "kept" in printed.flags and after is not None and after.equate(chosen) is None:
                found.append(Violation("I6", f"{rendering}: says the equate stays recorded, but it is gone"))
            # the title says what the text says (the outcome decides both)
            if ("title removed" in printed.flags) != ("removed" in printed.flags) or \
                    ("title kept" in printed.flags) != ("kept" in printed.flags):
                found.append(Violation("I6", f"{rendering}: the title says {sorted(printed.flags)} of the outcome"))
    for text in _messages(run, "No equates are recorded"):
        if record is None or record.equates:
            found.append(Violation("I6", f"'{text}' is stated as a fact, but the record holds equates or cannot be "
                                         "parsed"))
    return found


def check_import(run: Run, base: Run) -> List[Violation]:
    found = []
    truth = _import_printed(base).get("ui")
    changed = _changed_types(run)
    for rendering, printed in _import_printed(run).items():
        for label in ("lines", "definitions", "constants", "families"):
            if truth is not None and label in printed.numbers and label in truth.numbers and \
                    printed.numbers[label][1] and printed.numbers[label] != truth.numbers[label]:
                found.append(Violation("I6", f"{rendering}: {label} printed as {printed.numbers[label][0]}; the "
                                             f"header holds {truth.numbers[label][0]}"))
        if "changed" in printed.numbers and printed.numbers["changed"][0] != len(changed):
            found.append(Violation("I6", f"{rendering}: {printed.numbers['changed'][0]} enumerations created or "
                                         f"extended, but the run created or changed {len(changed)}"))
        for type_name, members, added, new in printed.lists.get("rows", ()):
            spec = run.after.types.get(type_name)
            if spec is None or spec[0] != "enum" or len(spec[3]) != int(members):
                found.append(Violation("I6", f"{rendering}: {type_name} is listed with {members} members; the view "
                                             f"holds {_members(spec)}"))
            # the view the run wrote to (after a user's edit while it ran, see Run.types_before) says what it did
            earlier = run.types_before.types.get(type_name)
            if (new == "yes") != (earlier is None):
                found.append(Violation("I6", f"{rendering}: {type_name} is listed as {'new' if new == 'yes' else 'not new'}"))
            gained = len(spec[3]) - (len(earlier[3]) if earlier is not None and earlier[0] == "enum" else 0) \
                if spec is not None and spec[0] == "enum" else 0
            if int(added) != gained:
                found.append(Violation("I6", f"{rendering}: {type_name} is listed with {added} members added; the "
                                             f"run added {gained}"))
        # a skip is claimed only where one happened: every problem that says definitions were skipped is backed by
        # the skip count of its reason
        undecided = [entry for entry in printed.lists.get("skipped", ()) if "data model or plain char" in entry]
        for problem in printed.lists.get("problems", ()):
            if not undecided or re.search(r": 0\b", undecided[0]):
                found.append(Violation("I6", f"{rendering}: '{problem[:60]}...' claims a skip, but none is counted"))
        if "none" in printed.flags and truth is not None and truth.numbers.get("constants", (0, True))[0]:
            found.append(Violation("I6", f"{rendering}: 'no integer #define' is stated as a fact"))
    return found + _header_truth(run)


_UNIT_WORDS = {"line": ("line", "lines"), "comment": ("comment", "comments"),
               "definition": ("definition", "definitions")}


def _header_truth(run: Run) -> List[Violation]:
    """The import of a header of :data:`HEADER_TRUTH` against what the header truly holds (the plugin's own count is
    no truth there: the fault-free run states the same)."""
    truth = HEADER_TRUTH.get(os.path.basename(run.script.header or ""))
    if truth is None:
        return []
    found = []
    renderings = _renderings(run)
    for rendering, printed in _import_printed(run).items():
        if "none" in printed.flags and truth.integers:
            found.append(Violation("I6", f"{rendering}: 'no integer #define' is stated as a fact; the header holds "
                                         f"{truth.integers}"))
        if "constants" in printed.numbers:
            count, exact = printed.numbers["constants"]
            if (exact and count != truth.integers) or count > truth.integers:
                found.append(Violation("I6", f"{rendering}: {'' if exact else 'at least '}{count} integer constants; "
                                             f"the header holds {truth.integers}"))
        if "examples" in printed.numbers:
            count, exact = printed.numbers["examples"]
            if (exact and count != truth.skipped) or count > truth.skipped:
                found.append(Violation("I6", f"{rendering}: the examples stand for {'' if exact else 'at least '}"
                                             f"{count} skipped definitions; the header skips {truth.skipped}"))
        for reason, count_text in printed.lists.get("skipped rows", ()):
            unit = dict(truth.units).get(reason)
            if unit is not None and count_text.split(" ")[-1] not in _UNIT_WORDS[unit]:
                found.append(Violation("I6", f"{rendering}: the skip reason {reason!r} is counted as "
                                             f"{count_text!r}; it counts {unit}s"))
    for text in renderings["headless"]:  # what the log and the messages say of a reason counts its own unit
        for reason, unit in truth.units:
            for word in ("definition", "line", "comment"):
                if word != unit and re.search(rf"\d+ {word}s? skipped as '{re.escape(reason)}'", text):
                    found.append(Violation("I6", f"{text[:80]!r} counts {reason!r} in {word}s; it counts {unit}s"))
    for rendering, printed in _import_printed(run).items():
        for reason, count_text in printed.lists.get("skipped rows", ()):
            if reason in truth.unmet:
                found.append(Violation("I6", f"{rendering}: {count_text} skipped as {reason!r}, which the header "
                                             "never meets"))
        if truth.conflicts is not None and "conflicts" in printed.numbers:
            count, exact = printed.numbers["conflicts"]
            if (exact and count != truth.conflicts) or count > truth.conflicts:
                found.append(Violation("I6", f"{rendering}: {'' if exact else 'at least '}{count} names defined again; "
                                             f"the header defines {truth.conflicts} again"))
    for name, spec in run.after.types.items():
        written = [member for member, _value in spec[3] if member in truth.absent] if spec[0] == "enum" else []
        if written:
            found.append(Violation("I4", f"{written[0]} was written into {name}, though the header never defines it "
                                         "(it is in a comment, or a part of another definition)"))
    for member, value in truth.never:
        for name, spec in run.after.types.items():
            if spec[0] == "enum" and any(held == member and held_value is not None and
                                         held_value & ((1 << (8 * spec[1])) - 1) != value for held, held_value in
                                         spec[3]):
                found.append(Violation("I4", f"{member} was written into {name} with another value than the header's "
                                             f"{value:#x} (read from a line that could not be decoded)"))
    return found


_KIND_CHECKS: Dict[str, Callable[[Run, Run], List[Violation]]] = {
    "apply": check_apply, "lookup": check_lookup, "table": check_table, "remove": check_remove,
    "import": check_import, "register": lambda _run, _base: [],
}


def check(run: Run, base: Run, next_run: Optional[Run] = None) -> List[Violation]:
    """Every invariant violation of ``run`` against the fault-free ``base`` (``next_run``: the command after it).

    A run whose fault is an empty answer the real API gives (``Api.absent``, not contradicted by another answer of
    the run) or a prompt the user cancelled is held to I1, I3, I4 and I5 only: the fault-free run is no truth for
    it (I6), and there is no failure to say (I2).  A run in the hostile mode cannot say anything (the log fails
    too), so it is not held to I2.
    """
    found = check_i1(run) + check_i3(run, base) + check_i4(run, base) + _KIND_CHECKS[run.scenario.kind](run, base) + \
        _counts_logged_once(run)
    if _truthless(run):
        found = [violation for violation in found if violation.invariant != "I6"]
    # nothing to say, or (a fault of several, or the hostile mode) no channel left to say it: the log or the report
    # fails while another fault changes the outcome
    silenced = run.hostile or (bool(run.also) and any(fault.api in FAILURE_PATH for fault in _faults(run)))
    if _legit_empty(run) or silenced:
        return found
    return found + check_i2(run, base, next_run)


#: A line of the log of a kind of failure: what failed, how often (when more than once, or so far) and why.
_FAILURE_LINE = re.compile(r"^(?P<what>.*?)(?: \((?P<times>\d+) times?(?P<tail> so far| in this command)?\))?: "
                           r"(?P<error>.*)$", re.S)


def _counts_logged_once(run: Run) -> List[Violation]:
    """A kind of failure is logged with the command's count once: a line logged before the command ends says "so
    far", so no two lines of one kind each read as the count of the command."""
    final: Dict[Tuple[str, str], int] = {}
    for level, text in run.log:
        if level not in ("warn", "error"):
            continue
        match = _FAILURE_LINE.match(text)
        if match is None or match.group("tail") == " so far":
            continue
        key_ = (match.group("what"), match.group("error"))
        final[key_] = final.get(key_, 0) + 1
    return [Violation("I6", f"the log says how often {what!r} failed {times} times, each as the count of the command")
            for (what, _error), times in sorted(final.items()) if times > 1]


_BASELINES: Dict[str, List[Violation]] = {}


def baseline(scenario: Scenario) -> List[Violation]:
    """The violations of the fault-free run itself (defects that need no fault)."""
    if scenario.id not in _BASELINES:
        base = oracle(scenario)
        _BASELINES[scenario.id] = check_i1(base) + check_i3(base, base) + check_i4(base, base) + \
            _KIND_CHECKS[scenario.kind](base, base) + _counts_logged_once(base)
    return _BASELINES[scenario.id]


def run_case(case: Case) -> Tuple[Run, List[Violation]]:
    """Run one case and check it; when the run left a smaller bundled corpus in the session cache than the
    fault-free run, the next command of the session (with no fault) is run and checked too.  A violation the
    fault-free run has as well is not the fault's: :func:`test_the_fault_free_run_keeps_every_invariant` reports it.
    """
    scenario = SCENARIO[case.scenario]
    base = oracle(scenario)
    run = run_scenario(scenario, case.fault, also=case.also)
    next_run = None
    if run.bundled is not None and base.bundled is not None and len(run.bundled) < len(base.bundled):
        next_run = run_scenario(scenario, None, bundled=run.bundled)
    known = set(baseline(scenario))
    violations = [violation for violation in check(run, base, next_run) if violation not in known]
    if run.hits == 0:
        violations.append(Violation("harness", f"the fault on {case.api} was never hit"))
    return run, violations


# --------------------------------------------------------------------------- tests

CASES = _matrix()
NTH_CASES = _nth_matrix()
REFUSAL_CASES = _refusal_matrix()


def _case_id(case: Case) -> str:
    extra = "".join(f"+{fault.api}/{fault.mode}" for fault in case.also)
    return f"{case.scenario}/{case.api}{'@' + case.scope if case.scope else ''}{extra}/{case.mode}"


def _fail(violations: Sequence[Violation]) -> None:
    if violations:
        pytest.fail("\n".join(f"{v.invariant}: {v.detail}" for v in violations), pytrace=False)


def test_every_api_the_plugin_uses_is_described():
    """A call the plugin makes that :data:`APIS` does not describe (a new, uninstrumented one) fails here."""
    used = {api for records in discovery().values() for api, _here, _caller in records} | \
        {api for api, _here, _caller in probe_records()}
    assert sorted(used - set(APIS)) == []
    assert sorted(set(APIS) - used) == [], "described but no longer used"


def test_every_anchor_marks_one_call_site_of_the_inventory():
    found = anchors()
    names = [name for name, _apis in INVENTORY]
    assert len(names) == len(set(names))
    assert sorted(set(names) - set(found)) == [], "inventoried, but not marked in the source"
    assert sorted(set(found) - set(names)) == [], "marked in the source, but not inventoried"


def test_discovery_executes_every_call_site_of_the_inventory():
    """Each API of each call site of the inventory is reached at that very statement by a fault-free run or a probe:
    a call site no run executes fails here, also one inside a function that does run."""
    lines, spans = discovered_lines(), anchors()
    missing = [(name, api) for name, apis in INVENTORY for api in apis
               if not any(found_api == api and found_file == spans[name][0] and
                          spans[name][1] <= found_line <= spans[name][2]
                          for found_api, found_file, found_line in lines)]
    assert missing == []


def test_every_call_site_discovery_reaches_is_in_the_inventory():
    """A call of Binary Ninja that discovery reaches outside every anchored statement (or one the anchor there does
    not list) is a call site the inventory does not hold: a new one fails here until it is marked and listed."""
    spans, listed = anchors(), dict(INVENTORY)
    strays = sorted({(api, file, line) for api, file, line in discovered_lines()
                     if not any(file == where and first <= line <= last and api in listed.get(name, ())
                                for name, (where, first, last) in spans.items())})
    assert strays == []


def _source_reads(path: str) -> List[Tuple[int, str]]:
    """``(line, text)`` of every read of a Binary Ninja object (an attribute chain or an item, see
    ``test_engineering_rules``), and every name of ``binaryninja``, in the source at ``path``."""
    from test_engineering_rules import BN_OBJECTS, _root

    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    found: List[Tuple[int, str]] = []

    def walk(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Attribute) and _root(child) in BN_OBJECTS | {"bn"}:
                found.append((child.lineno, ast.unparse(child)))
                continue  # the chain is judged as a whole
            if isinstance(child, ast.Subscript) and isinstance(child.value, ast.Name) and \
                    child.value.id in BN_OBJECTS:
                found.append((child.lineno, ast.unparse(child)))
            walk(child)

    walk(tree)
    return found


@pytest.mark.parametrize("name", sorted(SOURCES))
def test_every_read_of_binary_ninja_in_the_source_is_anchored(name):
    """The static net under the inventory: every read of a Binary Ninja object in the plugin's source lies in an
    anchored statement, so a call site that no run reaches cannot stay out of the inventory either."""
    spans = [(first, last) for where, first, last in anchors().values() if where == name]
    loose = [(line, text) for line, text in _source_reads(SOURCES[name])
             if not any(first <= line <= last for first, last in spans)]
    assert loose == []


def test_each_fact_is_read_in_one_place():
    """A function's start and architecture, the view's facts, the record and every type lookup are read by one
    function each, and the result is carried: a second read elsewhere could get another answer, and would be
    reached only after the first (so a fault of the whole run would never reach it)."""
    records = set().union(*discovery().values()) | probe_records()
    strays = sorted((api, here) for api, here, _caller in records
                    if api in SINGLE_READERS and here not in SINGLE_READERS[api])
    assert strays == []


def test_the_matrix_holds_every_faultable_api_of_every_scenario():
    assert len(CASES) == len(set(CASES)) and CASES and NTH_CASES
    faulted_imports: Set[str] = set()
    for scenario in SCENARIOS:
        used = {api for api in used_apis(scenario.id) if APIS[api].modes}
        if not scenario.faulted:  # checked against the truth of its fixture; its API use is faulted elsewhere
            assert not any(case.scenario == scenario.id for case in CASES + NTH_CASES + REFUSAL_CASES), scenario.id
            continue
        if scenario.kind == "import":
            faulted_imports |= used
        assert used == {case.api for case in CASES if case.scenario == scenario.id and not case.also}, scenario.id
        modes = {case.mode for case in CASES if case.scenario == scenario.id}
        assert not used or HOSTILE in modes or not any(RAISE in APIS[api].modes for api in used), scenario.id
    for scenario in SCENARIOS:
        if not scenario.faulted:
            assert scenario.kind == "import" and \
                {api for api in used_apis(scenario.id) if APIS[api].modes} <= faulted_imports, scenario.id
    # every scenario that changes the view is refused at every point after its first change, with its failure path
    changing = {scenario.id for scenario in SCENARIOS
                if scenario.faulted and scenario.kind in ("apply", "remove", "import")}
    refused = {case.scenario for case in REFUSAL_CASES}
    assert {"W-remove", "C-remove", "U-name-function", "W-import", "LS-remove", "V1D-remove"} <= refused
    assert all(not _refusal_points(scenario_id) for scenario_id in changing - refused)
    assert {case.api for case in REFUSAL_CASES} >= {"BinaryView.get_metadata", "BinaryView.metadata",
                                                    "Function.get_int_display_type_and_typeid",
                                                    "BinaryView.store_metadata", "Function.set_int_display_type"}
    assert {case.mode for case in REFUSAL_CASES} == {RAISE, IGNORED}
    # the calls only a fault reaches are faulted together with the fault that reaches them
    reached = {case.api for case in CASES if case.also}
    assert {"BinaryView.revert_undo_actions", "BackgroundTaskThread.finish"} <= reached
    assert "BinaryView.get_type_name_by_id" in {case.api for case in CASES}
    # every listing of the functions at an address is confirmed by the basic blocks there, so both are faulted
    # wherever a command lists them
    for scenario_id in ("W-remove", "W-name-operand", "LS-table"):
        assert {"BinaryView.get_basic_blocks_at", "BasicBlock.function", "BinaryView.get_functions_containing"} <= \
            {case.api for case in CASES if case.scenario == scenario_id and not case.also}
    # a basic block of no function contradicts an empty list of the functions there: that pair is a case; a list
    # of no basic block agrees with it, and is none
    probe = Fault("BinaryView.get_functions_containing", EMPTY)
    assert Case("W-remove", "BasicBlock.function", EMPTY, also=(probe,)) in CASES
    assert Case("W-remove", "BinaryView.get_basic_blocks_at", EMPTY, also=(probe,)) not in CASES
    # every answer an API can give is faulted: its own "nothing", None where that is never its answer, a write that
    # is ignored, and a member list with a member left out or changed, for the whole run and at one access
    modes = {case.mode for case in CASES}
    assert {NONE, IGNORED} | set(PARTIAL) <= modes and set(PARTIAL) | {IGNORED} <= {case.mode for case in NTH_CASES}
    # every write of the view's data may be ignored (no exception, no effect), and is faulted so wherever it is used
    writes = {"Function.set_int_display_type", "BinaryView.define_user_type", "BinaryView.define_user_types",
              "BinaryView.store_metadata", "BinaryView.remove_metadata", "BinaryView.import_library_type",
              "EnumerationBuilder.append", "BinaryView.begin_undo_actions", "BinaryView.commit_undo_actions",
              "BinaryView.revert_undo_actions"}
    ignorable = {api for api, spec in APIS.items() if IGNORED in spec.modes}
    assert writes <= ignorable
    assert {case.api for case in CASES if case.mode == IGNORED} == ignorable & {case.api for case in CASES}
    assert {case.api for case in CASES if case.mode == IGNORED} >= writes
    assert {case.api for case in CASES if case.mode in PARTIAL} >= {
        "EnumerationType.members", "EnumerationType.mutable_copy", "EnumerationBuilder.immutable_copy",
        "EnumerationBuilder.members"}


def test_an_access_fault_hits_that_access_only():
    assert access_counts("W-name-program")["Function.start"] >= 2
    run = run_scenario(SCENARIO["W-name-program"], Fault("Function.start", RAISE, nth=2))
    assert run.hits == 1 and run.counts["Function.start"] >= 2
    whole = run_scenario(SCENARIO["W-name-program"], Fault("Function.start", RAISE))
    assert whole.hits == whole.counts["Function.start"] >= 2


def test_the_hostile_exception_is_every_type_a_handler_could_single_out():
    error, file_error = Hostile("x"), HostileFile("x")
    assert all(isinstance(error, kind) for kind in (KeyError, ValueError, TypeError, AttributeError, MemoryError))
    assert all(isinstance(file_error, kind) for kind in (KeyError, ValueError, TypeError, MemoryError, OSError))
    with pytest.raises(RuntimeError):
        str(error)
    assert adapter.describe_error(error) == "Hostile" and adapter.describe_value(error) == "<Hostile>"


def test_a_raw_view_imports_every_definition_that_depends_on_nothing_it_lacks():
    """A raw view has no platform and no architecture (an answer, no failure): a definition whose value depends on
    the data model or on plain char is skipped with the reason, every other one is imported, and nothing says that
    something could not be read."""
    base = oracle(SCENARIO["N-import"])
    assert base.after.types.get("RAW_DEFINES_32") == ("enum", 4, False, (("RAW_ONE", 1), ("RAW_TWO", 2)))
    (_title, markdown, _plaintext), = base.obs.reports
    assert "RAW_CHAR" not in str(base.after.types) and "RAW_LONG" not in str(base.after.types)
    assert "2 definitions were skipped because their values depend on what the view does not decide" in \
        _plain(markdown) and "could not be read" not in _plain(markdown)
    plain = oracle(SCENARIO["N-import-plain"])
    (_title, markdown, plaintext), = plain.obs.reports
    assert "skipped" not in markdown and "skipped" not in plaintext and "does not decide" not in plaintext


def test_an_enumeration_without_members_is_no_failure():
    """C++ debug information holds enumerations without members (``std::byte``, ``std::align_val_t``): Binary Ninja
    gives an empty member list for them, an answer, so the view's and the type libraries' indexes read them with no
    note and no warning, and the type-library index is kept for the session."""
    base = oracle(SCENARIO["Z-lookup-empty"])
    lines = [line for rendering in _renderings(base).values() for line in rendering]
    assert base.obs.reports and not [line for line in lines if "could not be read" in line or "not listed" in line]
    assert not [text for level, text in base.log if level == "warn"]
    assert base.typelib_cache is not None and base.typelib_cache[1] == ()


def test_a_name_longer_than_the_limit_is_never_dropped_silently():
    """A member name longer than the names this plugin offers is a limit of the plugin: it is not listed, and the
    report says so in a note (so no list is taken for all the names of the value) and the log warns."""
    for scenario_id in ("M-lookup-long", "M-lookup-long-lib"):
        base = oracle(SCENARIO[scenario_id])
        (_title, markdown, plaintext), = base.obs.reports
        assert "longer than 128 characters" in _plain(markdown) and "longer than 128 characters" in plaintext
        assert "No known name has this value." not in markdown and not plaintext.endswith(": no known name")
        assert any(level == "warn" and "longer than 128 characters" in text for level, text in base.log)
    header = oracle(SCENARIO["M-import-long"])
    (_title, markdown, plaintext), = header.obs.reports
    assert "at least 1 integer constant in at least 1 family" in _plain(markdown)
    assert any(level == "warn" and "name too long" in text for level, text in header.log)


@pytest.mark.parametrize("scenario", [s.id for s in SCENARIOS])
def test_the_fault_free_run_keeps_every_invariant(scenario):
    base = oracle(SCENARIO[scenario])
    assert base.obs.reports or base.obs.messages or base.log or scenario == "register"
    _fail(baseline(SCENARIO[scenario]))


@pytest.mark.parametrize("case", CASES, ids=_case_id)
def test_one_api_faulted_for_a_whole_command(case):
    _fail(run_case(case)[1])


@pytest.mark.parametrize("case", REFUSAL_CASES, ids=_case_id)
def test_a_refusal_after_a_change_with_each_write_of_its_failure_path_faulted(case):
    """A command refused after its first change (a read-back that fails, a write that raises or that Binary Ninja
    ignores) takes the failure path: the stored documents are put back, Binary Ninja's undo step is reverted (or, when
    a document cannot be put back, committed), and the displays are read back and set as the stored record describes
    them.  Each write of that path is faulted too, in every mode, at its own access (the revert and the commit for
    the whole run): every invariant holds with both faults, so no write of the way back can lose a record or a site,
    leave a display the record does not describe, or make the command say that nothing was changed."""
    refused = run_scenario(SCENARIO[case.scenario], case.fault)
    violations = []
    for extra in failure_path(refused):
        _run, found = run_case(case._replace(also=(extra,)))
        where = f"{extra.api}/{extra.mode}" + (f"@{extra.nth}" if extra.nth else "")
        violations += [Violation(v.invariant, f"with {where}: {v.detail}") for v in found]
    _fail(violations)


@pytest.mark.parametrize("case", NTH_CASES, ids=_case_id)
def test_one_access_faulted(case):
    """Each access of an API the scenario uses more than once, up to :data:`NTH_MAX`, faulted on its own."""
    violations = []
    for nth in range(1, case.nth + 1):
        _run, found = run_case(case._replace(nth=nth))
        violations += [Violation(v.invariant, f"access {nth}: {v.detail}") for v in found]
    _fail(violations)
