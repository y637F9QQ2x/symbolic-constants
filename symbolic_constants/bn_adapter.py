"""Binary Ninja glue: name sources, operand sites, displays, enumerations, per-view state and reports.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.
Every call that can fail on a Personal license or an unusual view (type
libraries, IL, display queries) is wrapped: a failure drops that source or
site with one log line and never ends a command.  The adapter keeps no
unbounded cache: the bundled corpus is loaded once, and the type-library
index of a view lives in ``bv.session_data`` and is replaced, not grown.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

import binaryninja as bn

from .core import corpus as corpus_mod
from .core.config import SETTINGS, Options, key, options_from_values
from .core.context import arch_tag, data_model, families_for_call, platform_os
from .core.corpus import Corpus, Family
from .core.defines import MAX_FILE, sanitize_family
from .core.enumplan import EnumPlan, TypeInfo, plan_family_enum, stem_of
from .core.errors import AnalysisCancelled, ParseError
from .core.rank import Candidate
from .core.report import ApplyOutcome
from .core.sites import (
    IL_NO_OPERAND,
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
    render,
    scan,
)
from .core.state import Equate, Site, State
from .core.values import VALID_WIDTHS, matches, to_unsigned
from .core.values import member_value as stored_member_value

__all__ = [
    "LOGGER_NAME", "STATE_BACKUP_KEY", "STATE_KEY", "TYPELIB_CACHE_KEY", "FuncSite", "Sources", "ViewInfo",
    "apply_equate", "bundled_corpus", "call_hints", "discard_unreadable_state", "functions_in_range", "image_base",
    "load_state", "log", "name_sources", "read_header", "read_options", "remove_equate", "save_state",
    "scan_functions", "show_message", "show_report", "sites_at", "stored_state_unreadable", "ui_enabled",
    "view_info",
]

LOGGER_NAME = "Symbolic Constants"
STATE_KEY = "symbolic_constants.state"
STATE_BACKUP_KEY = STATE_KEY + ".corrupt"
TYPELIB_CACHE_KEY = "symbolic_constants.typelib_index"
DATA_FILE = Path(__file__).resolve().parent / "data" / "constants.json.gz"
#: The bundled file is about 60 KiB; anything much larger is not ours.
MAX_DATA_FILE = 1024 * 1024
MAX_HLILS = 16
MAX_LLILS = 16
MAX_LINES_PER_HLIL = 64
MAX_CALL_NODES = 256
_POLL_EVERY = 256

_CALLS = (bn.HighLevelILOperation.HLIL_CALL, bn.HighLevelILOperation.HLIL_TAILCALL)
_CALLEE_OPS = (bn.HighLevelILOperation.HLIL_CONST_PTR, bn.HighLevelILOperation.HLIL_IMPORT)
_CONSTANTS = (bn.HighLevelILOperation.HLIL_CONST, bn.HighLevelILOperation.HLIL_CONST_PTR)
_ENUM_DISPLAY = bn.IntegerDisplayType.EnumerationDisplayType
_DEFAULT_DISPLAY = bn.IntegerDisplayType.DefaultIntegerDisplayType
_TT = bn.InstructionTextTokenType
_TOKEN_KINDS = {
    int(_TT.IntegerToken): TOKEN_INTEGER,
    int(_TT.PossibleAddressToken): TOKEN_POSSIBLE_ADDRESS,
    int(_TT.CodeRelativeAddressToken): TOKEN_CODE_RELATIVE,
    int(_TT.OperandSeparatorToken): TOKEN_SEPARATOR,
    int(_TT.BeginMemoryOperandToken): TOKEN_BEGIN_MEMORY,
    int(_TT.EndMemoryOperandToken): TOKEN_END_MEMORY,
}

_BUNDLED: Dict[str, Any] = {"corpus": None, "error": None}
_BUNDLED_LOCK = threading.Lock()
_WARNED: Set[str] = set()
_WARNED_LOCK = threading.Lock()

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]


# --------------------------------------------------------------------------- logging, UI, settings


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}.get(level,
                                                                                                       bn.log_info)
    writer(message, LOGGER_NAME)


def _log_once(tag: str, level: str, message: str) -> None:
    with _WARNED_LOCK:
        if tag in _WARNED:
            return
        if len(_WARNED) < 256:
            _WARNED.add(tag)
    log(level, message)


def ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:  # a UI probe must never break a command
        return False


def show_message(text: str, level: str = "info") -> None:
    """Log ``text``; in the UI also show it in a message box."""
    log(level, text)
    if ui_enabled():
        icon = {"error": bn.MessageBoxIcon.ErrorIcon, "warn": bn.MessageBoxIcon.WarningIcon}.get(
            level, bn.MessageBoxIcon.InformationIcon)
        bn.show_message_box(LOGGER_NAME, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """The Markdown report in the UI; the plain text in the log when headless."""
    if ui_enabled() and bv is not None:
        bv.show_markdown_report(title, markdown, plaintext)
    else:
        log("info", f"{title}\n{plaintext}")


def read_options(bv: Any = None) -> Options:
    """The settings, validated; bad values are logged once and replaced by their defaults."""
    values: Dict[str, Any] = {}
    try:
        settings = bn.Settings()
    except Exception:  # settings backend unavailable
        return Options()
    getters = {"string": "get_string", "boolean": "get_bool", "number": "get_integer"}
    for name, properties in SETTINGS:
        try:
            if settings.contains(key(name)):
                values[name] = getattr(settings, getters[properties["type"]])(key(name), bv)
        except Exception:  # an API difference: the default is used
            continue
    options, warnings = options_from_values(values)
    for warning in warnings:
        _log_once(f"setting:{warning}", "warn", warning)
    return options


# --------------------------------------------------------------------------- view facts


@dataclass(frozen=True)
class ViewInfo:
    """The view's operating system, data model and architecture tags.

    ``arch_tag`` is the tag for the view's own operating system;
    ``arch_tags`` maps every operating system of the bundled data to the tag
    its families use for this architecture (Linux says ``x86_64`` where
    Windows says ``x64``), so a search across sets keeps per-architecture
    values.
    """

    os: str
    arch_tag: Optional[str]
    data_model: str
    address_size: int
    platform_name: str
    arch_name: str
    arch_tags: Mapping[str, Optional[str]] = field(default_factory=lambda: MappingProxyType({}))


def view_info(bv: Any) -> ViewInfo:
    try:
        platform_name = str(bv.platform.name)
    except Exception:
        platform_name = ""
    try:
        arch_name = str(bv.arch.name)
    except Exception:
        arch_name = ""
    try:
        size = int(bv.address_size)
    except Exception:
        size = 8
    if size not in (1, 2, 4, 8):
        size = 8
    os = platform_os(platform_name)
    tags = MappingProxyType({family_os: arch_tag(arch_name, family_os) for family_os in ("windows", "linux", "mac")} |
                            {"any": arch_tag(arch_name, os)})
    return ViewInfo(os, arch_tag(arch_name, os), data_model(os, size), size, platform_name, arch_name, tags)


def image_base(bv: Any) -> Optional[int]:
    try:
        base = bv.image_base
    except Exception:
        return None
    if isinstance(base, bool) or not isinstance(base, int) or not 0 <= base < (1 << 64):
        return None
    return base


# --------------------------------------------------------------------------- name sources


def bundled_corpus(path: Optional[Path] = None) -> Corpus:
    """The bundled corpus (loaded once; an empty corpus, logged once, when the file is unusable)."""
    with _BUNDLED_LOCK:
        if path is None and _BUNDLED["corpus"] is not None:
            return _BUNDLED["corpus"]
        target = path or DATA_FILE
        try:
            with open(target, "rb") as handle:
                raw = handle.read(MAX_DATA_FILE + 1)
            if len(raw) > MAX_DATA_FILE:
                raise ParseError(f"{target.name} is larger than {MAX_DATA_FILE} bytes")
            loaded = corpus_mod.load_bundled(raw)
        except (OSError, ParseError) as exc:
            log("error", f"the bundled constants could not be loaded ({exc}); only the view's enumerations are "
                         "searched")
            loaded = corpus_mod.empty()
        if path is None:
            _BUNDLED["corpus"] = loaded
        return loaded


def reset_bundled_cache() -> None:
    with _BUNDLED_LOCK:
        _BUNDLED["corpus"] = None


@dataclass(frozen=True)
class EnumRef:
    """Where a view or type-library family comes from: its type name, width, library and name components.

    ``path`` holds the components of the type's qualified name (``("ns",
    "Mode")`` for ``ns::Mode``): Binary Ninja does not split a string on
    ``::``, so a namespaced type is only found through its components.
    """

    type_name: str
    width: int
    library: str = ""
    path: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.path:
            object.__setattr__(self, "path", (self.type_name,))


@dataclass
class Sources:
    """The merged corpus of one command, the origin of its view and library families, and how to rank."""

    corpus: Corpus
    refs: Dict[str, EnumRef] = field(default_factory=dict)
    os: Optional[str] = None
    include_other_os: bool = False
    notes: List[str] = field(default_factory=list)


def _poll(cancelled: Cancelled, count: int, what: str) -> None:
    if cancelled is not None and count % _POLL_EVERY == 0 and cancelled():
        raise AnalysisCancelled(f"cancelled while {what}")


def _is_enum(type_obj: Any) -> bool:
    return isinstance(type_obj, bn.EnumerationType)


def _components(name: Any) -> Tuple[str, ...]:
    """The components of a type name: a ``QualifiedName``, a sequence of parts, or one string (one component)."""
    parts = getattr(name, "name", None)
    if isinstance(parts, (list, tuple)) and parts and all(isinstance(part, str) for part in parts):
        return tuple(parts)
    if isinstance(name, (list, tuple)) and name and all(isinstance(part, str) for part in name):
        return tuple(name)
    return (str(name),)


def _qualified(path: Sequence[str]) -> Any:
    """A ``QualifiedName`` with exactly the components ``path`` (a string is never split on ``::``)."""
    return bn.QualifiedName(list(path))


def _type_paths(name: Any) -> List[Tuple[str, ...]]:
    """Name components to try for a stored type name: as given, then split on ``::`` (a namespaced type)."""
    path = _components(name)
    paths = [path]
    if len(path) == 1 and "::" in path[0]:
        split = tuple(path[0].split("::"))
        if all(split):
            paths.append(split)
    return paths


def _type_id(bv: Any, name: Any) -> str:
    """The type id of the type called ``name`` (see :func:`_type_paths`), or ``""``."""
    for path in _type_paths(name):
        try:
            found = str(bv.get_type_id(_qualified(path)) or "")
        except Exception:
            continue
        if found:
            return found
    return ""


def _raw_members(type_obj: Any) -> List[Tuple[str, Optional[int]]]:
    """``(name, value)`` of an enumeration's members; the value is None for an auto-numbered member."""
    members: List[Tuple[str, Optional[int]]] = []
    for member in type_obj.members:
        value = member.value
        members.append((str(member.name), value if isinstance(value, int) and not isinstance(value, bool) else None))
    return members


def _enum_members(type_obj: Any, width: int) -> List[Tuple[str, int]]:
    """The members of a ``width``-byte enumeration with the values the corpus keeps.

    An auto-numbered member (Binary Ninja reports its value as None) gets
    the value C gives it: one more than the member before, 0 for the first.
    Every value is reduced to ``width`` bytes with :func:`.core.values.member_value`.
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


def _enum_record(type_obj: Any, what: str) -> Optional[Tuple[int, List[Tuple[str, int]]]]:
    """``(width, members)`` of one enumeration, or None (logged once) when Binary Ninja cannot read it.

    Binary Ninja raises for an enumeration of a width other than 1, 2, 4 or
    8 bytes; such a type is skipped, never the whole source.
    """
    try:
        width = int(type_obj.width)
        return width, _enum_members(type_obj, width)
    except Exception as exc:
        _log_once(f"enum:{exc}", "warn", f"{what}: an enumeration that cannot be read is skipped ({exc})")
        return None


def _view_types(bv: Any) -> Iterator[Tuple[Any, Any]]:
    """``(name, type)`` of every type of the view, produced one at a time where the API allows it.

    Binary Ninja's ``bv.types`` yields ``(name, type)`` pairs lazily when
    iterated (``items()`` builds every type first); a plain mapping yields
    names, whose types are then looked up.
    """
    mapping = bv.types
    for entry in mapping:
        if isinstance(entry, tuple) and len(entry) == 2:
            yield entry[0], entry[1]
        else:
            yield entry, mapping[entry]


def view_enum_source(bv: Any, headers: Sequence[str] = (), cancelled: Cancelled = None
                     ) -> Tuple[Corpus, Dict[str, EnumRef]]:
    """The enumerations already in the view (imported-header ones rank as header sources)."""
    records = []
    refs: Dict[str, EnumRef] = {}
    members_seen = 0
    try:
        for count, (name, type_obj) in enumerate(_view_types(bv)):
            _poll(cancelled, count, "reading the view's types")
            if not _is_enum(type_obj):
                continue
            path = _components(name)
            type_name = "::".join(path)
            source = "header" if type_name in headers else "view"
            family = Family(f"{source}:{type_name}"[:256], _family_name(type_name), f"enum {type_name}"[:256], "any",
                            False, source)
            if family.id in refs:  # two names that only differ past the id length
                continue
            record = _enum_record(type_obj, "the view's enumerations")
            if record is None:
                continue
            width, members = record
            if len(records) >= corpus_mod.MAX_SOURCE_FAMILIES or \
                    members_seen + len(members) > corpus_mod.MAX_SOURCE_CONSTANTS:
                _log_once("view-cap", "warn", "the view has more enumerations than are searched")
                break
            members_seen += len(members)
            records.append((source, family, members))
            refs[family.id] = EnumRef(type_name, width, "", path)
    except AnalysisCancelled:
        raise
    except Exception as exc:
        _log_once(f"view-types:{exc}", "warn", f"the view's enumerations are not searched: {exc}")
        return corpus_mod.empty(), {}
    parts = []
    for source in ("view", "header"):
        chosen = [(family, members) for src, family, members in records if src == source]
        if chosen:
            try:
                built, _skipped = corpus_mod.from_records(source, chosen)
            except ParseError as exc:
                log("warn", f"some enumerations of the view are not searched: {exc}")
                continue
            parts.append(built)
    return (corpus_mod.merge(*parts) if parts else corpus_mod.empty()), refs


def typelib_source(bv: Any, cancelled: Cancelled = None, progress: Progress = None
                   ) -> Tuple[Corpus, Dict[str, EnumRef]]:
    """The enumerations of the view's type libraries, indexed once per session and set of libraries.

    The index stops (with one log line) before it would pass the family or
    member caps of :func:`.core.corpus.from_records`, so a view with many
    libraries is searched in part rather than not at all.
    """
    try:
        libraries = list(bv.type_libraries)
        names = tuple(sorted(str(lib.name) for lib in libraries))
    except Exception as exc:
        _log_once(f"typelibs:{exc}", "warn", f"type libraries are not searched: {exc}")
        return corpus_mod.empty(), {}
    session = getattr(bv, "session_data", None)
    if isinstance(session, dict):
        cached = session.get(TYPELIB_CACHE_KEY)
        if isinstance(cached, tuple) and len(cached) == 3 and cached[0] == names:
            return cached[1], cached[2]
    records = []
    refs: Dict[str, EnumRef] = {}
    count = 0
    members_seen = 0
    full = False
    for position, library in enumerate(libraries):
        if full:
            break
        if progress is not None:
            progress(f"indexing type library {position + 1} of {len(libraries)}")
        try:
            lib_name = str(library.name)
            for qualified, type_obj in library.named_types.items():
                _poll(cancelled, count, "indexing type libraries")
                count += 1
                if not _is_enum(type_obj):
                    continue
                path = _components(qualified)
                type_name = "::".join(path)
                family = Family(f"typelib:{lib_name}:{type_name}"[:256], _family_name(type_name),
                                f"enum {type_name} ({lib_name})"[:256], "any", False, "typelib")
                if family.id in refs:
                    continue
                record = _enum_record(type_obj, f"type library {lib_name}")
                if record is None:
                    continue
                width, members = record
                if len(records) >= corpus_mod.MAX_SOURCE_FAMILIES or \
                        members_seen + len(members) > corpus_mod.MAX_SOURCE_CONSTANTS:
                    full = True
                    _log_once("typelib-cap", "warn", "the type libraries hold more enumerations than are searched; "
                                                     "the rest is not searched")
                    break
                members_seen += len(members)
                records.append((family, members))
                refs[family.id] = EnumRef(type_name, width, lib_name, path)
        except AnalysisCancelled:
            raise
        except Exception as exc:  # license-gated headless API, or an unreadable library
            _log_once(f"typelib:{exc}", "warn", f"a type library is not searched: {exc}")
            continue
    try:
        built, _skipped = corpus_mod.from_records("typelib", records)
    except ParseError as exc:
        log("warn", f"the type library enumerations are not searched: {exc}")
        built, refs = corpus_mod.empty(), {}
    if isinstance(session, dict):
        try:
            session[TYPELIB_CACHE_KEY] = (names, built, refs)  # replaces the previous index
        except Exception:
            pass
    return built, refs


def name_sources(bv: Any, options: Options, info: ViewInfo, state: State, cancelled: Cancelled = None,
                 progress: Progress = None) -> Sources:
    """Everything one command searches, merged, with the ranking context of the settings."""
    parts = []
    notes: List[str] = []
    os = info.os if options.bundled_sets in ("auto", "all", "none") else options.bundled_sets
    if options.bundled_sets != "none":
        bundled = bundled_corpus()
        parts.append(bundled)
        if options.bundled_sets == "auto" and info.os not in ("windows", "linux"):
            notes.append(f"No bundled constants are searched for the platform {info.platform_name or 'unknown'}; "
                         "set Bundled constant sets to all, windows or linux to search them.")
    if progress is not None:
        progress("reading the view's enumerations")
    view_corpus, refs = view_enum_source(bv, state.headers, cancelled)
    parts.append(view_corpus)
    if options.type_libraries:
        lib_corpus, lib_refs = typelib_source(bv, cancelled, progress)
        parts.append(lib_corpus)
        refs = dict(refs)
        refs.update(lib_refs)
    merged = corpus_mod.merge(*parts) if parts else corpus_mod.empty()
    return Sources(merged, refs, os, options.bundled_sets == "all", notes)


# --------------------------------------------------------------------------- operands


def _token(raw: Any) -> Optional[Token]:
    try:
        kind = _TOKEN_KINDS.get(int(raw.type), TOKEN_TEXT)
        value = int(getattr(raw, "value", 0) or 0)
        if not -(1 << 63) <= value < (1 << 64):
            value &= (1 << 64) - 1
        size = int(getattr(raw, "size", 0) or 0)
        operand = int(getattr(raw, "operand", IL_NO_OPERAND))
        address = int(getattr(raw, "address", 0) or 0)
        return Token(kind, str(raw.text)[:MAX_TOKEN_TEXT], value, size if 0 <= size < (1 << 64) else 0,
                     operand if 0 <= operand <= 0xFFFFFFFF else IL_NO_OPERAND, address if 0 <= address < (1 << 64) else 0)
    except (ParseError, TypeError, ValueError, AttributeError):
        return None


def tokens_of(raw_tokens: Any) -> List[Token]:
    out = []
    for raw in list(raw_tokens or [])[:MAX_TOKENS]:
        token = _token(raw)
        if token is not None:
            out.append(token)
    return out


@dataclass(frozen=True)
class FuncSite:
    """An operand site in one function, with the line it was found on."""

    function: Any
    site: OperandSite
    line: str
    origin: str  # "disassembly" or "hlil"

    @property
    def key(self) -> Tuple[int, int, int, int]:
        return (int(self.function.start), self.site.address, self.site.operand, self.site.value)


def _disassembly(bv: Any, function: Any, address: int, address_size: int) -> Tuple[List[OperandSite], str]:
    try:
        arch = function.arch
        data = bv.read(address, int(arch.max_instr_length))
        result = arch.get_instruction_text(data, address)
    except Exception as exc:
        log("debug", f"no disassembly at {address:#x}: {exc}")
        return [], ""
    if not result:
        return [], ""
    tokens = tokens_of(result[0])
    try:
        return list(integer_operands(address, tokens, 4, address_size)), render(tokens)
    except ParseError:
        return [], ""


def _expr_order(expr: Any) -> Tuple[int, int]:
    """A stable order for HLIL expressions: by expression index, then address (missing ones last)."""
    order = []
    for name in ("expr_index", "address"):
        try:
            value = int(getattr(expr, name))
        except Exception:
            value = 1 << 64
        order.append(value)
    return order[0], order[1]


def _hlils(function: Any, address: int) -> List[Any]:
    """The HLIL expressions of every LLIL instruction at ``address``, deduplicated and in expression order.

    An instruction can lift to several LLIL instructions
    (``Function.get_llils_at``), and ``LowLevelILInstruction.hlils`` is a set
    in Binary Ninja, so the expressions are merged and sorted before the
    :data:`MAX_HLILS` cap is applied: the chooser lists them in a stable order.
    """
    try:
        llils = list(function.get_llils_at(address) or [])[:MAX_LLILS]
    except Exception as exc:
        log("debug", f"no LLIL at {address:#x}: {exc}")
        return []
    found: List[Any] = []
    seen: Set[Tuple[int, int]] = set()
    for llil in llils:
        try:
            expressions = list(llil.hlils)[:MAX_HLILS * 4]
        except Exception as exc:
            log("debug", f"no HLIL at {address:#x}: {exc}")
            continue
        for expr in expressions:
            key = _expr_order(expr)
            if key in seen and key[0] != 1 << 64:
                continue
            seen.add(key)
            found.append(expr)
    found.sort(key=_expr_order)
    return found[:MAX_HLILS]


def sites_at(bv: Any, address: int) -> Tuple[List[FuncSite], int]:
    """The integer operands at ``address`` in every function containing it, and the IL constants not displayable.

    Disassembly operands come first, then constants of the HLIL statement
    (which may belong to an earlier instruction, such as the ``mov`` that
    loaded a call argument), deduplicated.
    """
    info_size = view_info(bv).address_size
    found: List[FuncSite] = []
    seen: Set[Tuple[int, int, int, int]] = set()
    not_displayable = 0
    try:
        functions = list(bv.get_functions_containing(address) or [])
    except Exception:
        functions = []
    for function in functions:
        sites, line = _disassembly(bv, function, address, info_size)
        for site in sites:
            item = FuncSite(function, site, line, "disassembly")
            if item.key not in seen:
                seen.add(item.key)
                found.append(item)
        for hlil in _hlils(function, address):
            try:
                lines = list(hlil.lines)[:MAX_LINES_PER_HLIL]
            except Exception:
                continue
            for text_line in lines:
                try:
                    tokens = tokens_of(text_line.tokens)
                except Exception:
                    continue
                for token in tokens:
                    if token.kind == TOKEN_INTEGER and token.operand == IL_NO_OPERAND:
                        not_displayable += 1
                try:
                    il_sites = integer_operands(address, tokens, 4, info_size, il=True)
                    line_text = render(tokens)
                except ParseError:
                    continue
                for site in il_sites:
                    item = FuncSite(function, site, line_text, "hlil")
                    if item.key not in seen:
                        seen.add(item.key)
                        found.append(item)
    return found, not_displayable


def _callee_name(bv: Any, dest: Any) -> str:
    try:
        if dest.operation not in _CALLEE_OPS:
            return ""
        symbol = bv.get_symbol_at(int(dest.constant))
        return str(symbol.short_name) if symbol is not None else ""
    except Exception:
        return ""


def _calls_in(root: Any) -> List[Any]:
    """Call expressions in ``root``, its operands (bounded) and up to four parents."""
    calls: List[Any] = []
    pending = [(root, 0)]
    visited = 0
    while pending and visited < MAX_CALL_NODES:
        node, depth = pending.pop()
        visited += 1
        try:
            if node.operation in _CALLS:
                calls.append(node)
            if depth < 4:
                for operand in node.operands:
                    if isinstance(operand, bn.HighLevelILInstruction):
                        pending.append((operand, depth + 1))
        except Exception:
            continue
    node = root
    for _ in range(4):
        try:
            node = node.parent
        except Exception:
            break
        if node is None:
            break
        try:
            if node.operation in _CALLS and node not in calls:
                calls.append(node)
        except Exception:
            break
    return calls


def call_hints(bv: Any, function: Any, address: int, value: int, width: int) -> Tuple[str, ...]:
    """Families the calls at ``address`` expect for an argument that equals ``value`` (ranking only)."""
    families: List[str] = []
    os = view_info(bv).os
    for hlil in _hlils(function, address):
        for call in _calls_in(hlil):
            try:
                name = _callee_name(bv, call.dest)
                params = list(call.params)
            except Exception:
                continue
            if not name:
                continue
            for index, param in enumerate(params[:16]):
                try:
                    if param.operation not in _CONSTANTS or not matches(int(param.constant), value, width):
                        continue
                except Exception:
                    continue
                for family in families_for_call(name, index, os):
                    if family not in families:
                        families.append(family)
    return tuple(families)


# --------------------------------------------------------------------------- displays and enumerations


def get_display(function: Any, address: int, value: int, operand: int) -> Tuple[int, str]:
    """``(display type, enumeration type id)`` of an operand (default display when unreadable)."""
    try:
        display, type_id = function.get_int_display_type_and_typeid(address, value, operand, function.arch)
        return int(display), str(type_id or "")
    except Exception:
        return int(_DEFAULT_DISPLAY), ""


def set_enum_display(function: Any, address: int, value: int, operand: int, type_id: str) -> None:
    function.set_int_display_type(address, value, operand, _ENUM_DISPLAY, arch=function.arch,
                                  enum_display_typeid=type_id)


def restore_display(function: Any, site: Site) -> None:
    try:
        display: Any = bn.IntegerDisplayType(site.prev_display)
    except ValueError:  # a display type of a newer Binary Ninja: pass the number through
        display = site.prev_display
    function.set_int_display_type(site.address, site.value, site.operand, display, arch=function.arch,
                                  enum_display_typeid=site.prev_typeid or None)


def type_lookup(bv: Any) -> Callable[[str], Optional[TypeInfo]]:
    """What the view holds under a type name, for :func:`.core.enumplan.plan_family_enum`.

    An enumeration with an auto-numbered member is reported as another type,
    so it is never extended: redefining it with explicit values only would
    change the user's enumeration.
    """

    def lookup(name: str) -> Optional[TypeInfo]:
        try:
            found = bv.get_type_by_name(name)
        except Exception:
            return None
        if found is None:
            return None
        if not _is_enum(found):
            return TypeInfo(False)
        try:
            width = int(found.width)
            if any(value is None for _name, value in _raw_members(found)):
                return TypeInfo(False)
            return TypeInfo(True, width, tuple(_enum_members(found, width)))
        except Exception:
            return TypeInfo(False)

    return lookup


def define_enums(bv: Any, plans: Sequence[EnumPlan], progress: Progress = None) -> Dict[str, str]:
    """Define or extend the enumerations of ``plans``; returns type name -> type id."""
    changed = [plan for plan in plans if plan.changes]
    types = [(plan.type_name, bn.Type.enumeration(None, list(plan.members), plan.width, False)) for plan in changed]
    if len(types) > 1 and hasattr(bv, "define_user_types"):
        def report(done: int, total: int) -> bool:
            if progress is not None:
                progress(f"defining enumerations ({done} of {total})")
            return True
        bv.define_user_types(types, report)
    else:
        for name, type_obj in types:
            bv.define_user_type(name, type_obj)
    return {plan.type_name: _type_id(bv, (plan.type_name,)) for plan in plans}


def import_library_enum(bv: Any, ref: EnumRef
                        ) -> Optional[Tuple[Tuple[str, ...], int, Tuple[Tuple[str, int], ...]]]:
    """Import a type-library enumeration into the view: ``(name components in the view, width, members)`` or None.

    The type is imported by its name components (a namespaced type is not
    found through a ``::`` string), and the name Binary Ninja gives it in the
    view (it can differ after a name clash) is the one returned.
    """
    library = None
    try:
        library = next((lib for lib in bv.type_libraries if str(lib.name) == ref.library), None)
        imported = bv.import_library_type(_qualified(ref.path), library)
    except Exception as exc:
        log("warn", f"could not import {ref.type_name} from {ref.library}: {exc}")
        return None
    if imported is None:
        log("warn", f"{ref.type_name} could not be imported from {ref.library}")
        return None
    reference = getattr(imported, "name", None)
    path = _components(reference) if reference else ref.path
    try:
        found = bv.get_type_by_name(_qualified(path))
    except Exception:
        found = None
    if found is None or not _is_enum(found):
        return None
    record = _enum_record(found, f"the enumeration {ref.type_name}")
    if record is None:
        return None
    return path, record[0], tuple(record[1])


# --------------------------------------------------------------------------- undo


class _UndoState:
    reverted = False


@contextmanager
def undo_group(bv: Any) -> Iterator[_UndoState]:
    """One undo step; an exception inside reverts every change made in it."""
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        raise
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


# --------------------------------------------------------------------------- per-view state


def _stored(bv: Any) -> Optional[Any]:
    """The stored state document, or None when there is none (other query failures propagate)."""
    try:
        return bv.query_metadata(STATE_KEY)
    except KeyError:
        return None


def load_state(bv: Any, strict: bool) -> State:
    """The stored state at the current image base.

    ``strict`` (before a change) raises ``RuntimeError`` when the stored state
    cannot be read or parsed, so it is never overwritten; otherwise such a
    state is logged and an empty one returned.
    """
    base = image_base(bv)
    try:
        raw = _stored(bv)
    except Exception as exc:
        if strict:
            raise RuntimeError(f"could not read the stored equates, so nothing was changed: {exc}") from exc
        log("warn", f"could not read the stored equates: {exc}")
        return State().at_base(base)
    if raw is None:
        return State().at_base(base)
    try:
        return State.from_json(raw).at_base(base)
    except ParseError as exc:
        if strict:
            raise RuntimeError(
                f"the stored equates cannot be read ({exc}), so nothing was changed; if a newer version of this "
                f"plugin wrote them, update it, otherwise Remove Equate... offers to discard them (a copy is kept "
                f"under {STATE_BACKUP_KEY})") from exc
        log("warn", f"ignoring unreadable stored equates: {exc}")
        return State().at_base(base)


def stored_state_unreadable(bv: Any) -> Optional[str]:
    """Why the stored state cannot be parsed, or None when there is none or it parses."""
    try:
        raw = _stored(bv)
    except Exception as exc:
        return f"the metadata cannot be queried: {exc}"
    if raw is None:
        return None
    try:
        State.from_json(raw).at_base(image_base(bv))
    except ParseError as exc:
        return str(exc)
    return None


def discard_unreadable_state(bv: Any) -> bool:
    """Remove a stored state that cannot be parsed, keeping a copy under :data:`STATE_BACKUP_KEY`."""
    raw = _stored(bv)
    if raw is None or stored_state_unreadable(bv) is None:
        return False
    bv.store_metadata(STATE_BACKUP_KEY, raw)
    bv.remove_metadata(STATE_KEY)
    return True


def save_state(bv: Any, state: State) -> None:
    if state:
        bv.store_metadata(STATE_KEY, state.at_base(image_base(bv)).to_json())
    else:
        try:
            bv.remove_metadata(STATE_KEY)
        except KeyError:
            pass


# --------------------------------------------------------------------------- scans


def _function_lines(function: Any) -> Iterator[Tuple[int, List[Token]]]:
    for raw_tokens, address in function.instructions:
        yield int(address), tokens_of(raw_tokens)


def scan_functions(bv: Any, functions: Sequence[Any], value: Optional[int],
                   in_range: Optional[Callable[[int], bool]] = None, progress: Progress = None,
                   cancelled: Cancelled = None, max_sites: int = MAX_SITES) -> Tuple[List[FuncSite], bool]:
    """Integer operands that ``value`` names (all when None) in ``functions``; True when the cap stopped it."""
    size = view_info(bv).address_size
    found: List[FuncSite] = []
    for index, function in enumerate(functions):
        if cancelled is not None and cancelled():
            raise AnalysisCancelled("cancelled while scanning functions")
        if progress is not None:
            progress(f"scanning function {index + 1} of {len(functions)}")
        try:
            result = scan(_function_lines(function), value, in_range, max_sites - len(found), cancelled, 4, size)
        except AnalysisCancelled:
            raise
        except Exception as exc:
            log("debug", f"could not scan the function at {getattr(function, 'start', 0):#x}: {exc}")
            continue
        found.extend(FuncSite(function, site, "", "disassembly") for site in result.sites)
        if result.truncated:
            return found, True
    return found, False


def all_functions(bv: Any) -> List[Any]:
    try:
        return list(bv.functions)
    except Exception:
        return []


def functions_in_range(bv: Any, start: int, length: int, cancelled: Cancelled = None) -> List[Any]:
    """Functions with code in ``[start, start + length)``."""
    end = start + max(0, length)
    found = []
    for count, function in enumerate(all_functions(bv)):
        _poll(cancelled, count, "finding the functions of the selection")
        try:
            if any(r.start < end and r.end > start for r in function.address_ranges):
                found.append(function)
        except Exception:
            continue
    return found


# --------------------------------------------------------------------------- applying and removing


def _arch_name(function: Any) -> str:
    try:
        return str(function.arch.name)[:256]
    except Exception:
        return ""


def _our_types(state: State) -> Set[str]:
    return {equate.enum_type for equate in state.equates}


def _family_of(candidate: Candidate) -> str:
    return candidate.family.name


EnumTarget = Union[None, Tuple[str, ...], EnumRef]


def _enum_for(bv: Any, candidate: Candidate, refs: Dict[str, EnumRef], width: int, member_value: int,
              errors: List[str]) -> Tuple[Optional[EnumPlan], EnumTarget]:
    """Which enumeration shows ``candidate`` for ``width``-byte operands of ``member_value``; changes nothing.

    Returns ``(plan, None)`` for a family enumeration to define or extend,
    ``(None, name components)`` for an enumeration already in the view, or
    ``(None, ref)`` for a type-library enumeration to import (its width and
    member are known from the index, so the decision needs no import).
    """
    ref = refs.get(candidate.family.id)
    if ref is not None and candidate.source in ("view", "header", "typelib") and ref.width == width and \
            to_unsigned(candidate.value, width) == member_value:
        return None, (ref if candidate.source == "typelib" else ref.path)
    plan = plan_family_enum(type_lookup(bv), _family_of(candidate), width, [(candidate.name, member_value)])
    return plan, None


def _choice_name(plan: Optional[EnumPlan], target: EnumTarget) -> str:
    """The type name of the chosen enumeration as it is before any change."""
    if plan is not None:
        return plan.type_name
    if isinstance(target, EnumRef):
        return "::".join(target.path)
    return "::".join(target) if target else ""


def _known_type_id(bv: Any, plan: Optional[EnumPlan], target: EnumTarget) -> str:
    """The type id the chosen enumeration has before anything is changed (``""`` when it does not exist yet)."""
    if plan is not None:
        return "" if plan.create else _type_id(bv, (plan.type_name,))
    if isinstance(target, EnumRef):
        return _type_id(bv, target.path)
    return _type_id(bv, target) if target else ""


def _materialize(bv: Any, candidate: Candidate, plan: Optional[EnumPlan], target: EnumTarget, width: int,
                 member_value: int, errors: List[str], progress: Progress) -> Optional[Tuple[str, str, bool]]:
    """Define, extend or import the chosen enumeration: ``(type name, type id, created or extended)`` or None."""
    changed = False
    if plan is not None:
        type_name = plan.type_name
        type_id = define_enums(bv, [plan], progress)[type_name]
        changed = plan.changes
    elif isinstance(target, EnumRef):
        imported = import_library_enum(bv, target)
        if imported is None:
            errors.append(f"{target.type_name} could not be imported from {target.library}; nothing was applied for "
                          "it")
            return None
        path, imported_width, members = imported
        type_name = "::".join(path)
        if imported_width != width or (candidate.name, member_value) not in [(n, to_unsigned(v, width))
                                                                             for n, v in members]:
            errors.append(f"{type_name} as imported from {target.library} does not hold {candidate.name} as a "
                          f"{8 * width}-bit value; nothing was applied for it")
            return None
        type_id = _type_id(bv, path)
    else:
        path = target if target else ()
        type_name = "::".join(path)
        type_id = _type_id(bv, path)
    if not type_id:
        errors.append(f"the enumeration {type_name} has no type id; nothing was applied for it")
        return None
    return type_name, type_id, changed


def _recorded_sites(state: State) -> Dict[Tuple[int, int, int, str], Tuple[str, Site]]:
    """Every recorded site by its key, with the key of the equate that holds it (the first one, if several)."""
    index: Dict[Tuple[int, int, int, str], Tuple[str, Site]] = {}
    for equate in state.equates:
        for recorded in equate.sites:
            index.setdefault(recorded.key, (equate.key, recorded))
    return index


def apply_equate(bv: Any, candidate: Candidate, targets: Sequence[FuncSite], refs: Dict[str, EnumRef],
                 overwrite: bool, state: State, scope: str, operand_width: int, progress: Progress = None,
                 cancelled: Cancelled = None, not_displayable: int = 0) -> Tuple[ApplyOutcome, State]:
    """Show ``candidate`` at every target operand, in one undo step, and record it (state written last).

    Targets are grouped by their width and their value at that width (a
    4-byte immediate whose token holds the sign-extended ``0xffffffff80000002``
    is the 4-byte value ``0x80000002``, as :func:`.core.values.matches` sees it);
    the raw token value is what the display is set for, because Binary Ninja
    keys displays on it.  The operands that will change are worked out first:
    an enumeration is defined, extended or imported only for a width where
    at least one operand changes, so keeping every display leaves no new type.
    """
    groups: Dict[Tuple[int, int], List[FuncSite]] = {}
    for target in targets:
        width = target.site.width
        groups.setdefault((width, to_unsigned(target.site.value, width)), []).append(target)
    ours = _our_types(state)
    recorded_sites = _recorded_sites(state)
    taken: Dict[str, Set[Tuple[int, int, int, str]]] = {}
    applied: List[Tuple[int, int]] = []
    already: List[Tuple[int, int]] = []
    kept: List[Tuple[int, int]] = []
    errors: List[str] = []
    enum_types: List[str] = []
    changed_types: List[str] = []
    new_state = state
    polled = 0
    with undo_group(bv):
        for (width, member_value), members in sorted(groups.items()):
            plan, target_type = _enum_for(bv, candidate, refs, width, member_value, errors)
            known_id = _known_type_id(bv, plan, target_type)
            to_change: List[Tuple[FuncSite, Tuple[int, str], bool]] = []
            already_here = len(already)
            for item in members:
                polled += 1
                _poll(cancelled, polled, "applying the name")
                site, function = item.site, item.function
                display, current = get_display(function, site.address, site.value, site.operand)
                where = (site.address, site.operand)
                if known_id and display == int(_ENUM_DISPLAY) and current == known_id:
                    already.append(where)
                    continue
                ours_now = display == int(_ENUM_DISPLAY) and _type_name_of(bv, current) in ours
                if display != int(_DEFAULT_DISPLAY) and not overwrite and not ours_now:
                    kept.append(where)
                    continue
                to_change.append((item, (display, current), ours_now))
            if not to_change:
                if len(already) > already_here:  # the enumeration is in use here, unchanged
                    enum_types.append(_choice_name(plan, target_type))
                continue  # nothing changes at this width: no enumeration is created, extended or imported
            made = _materialize(bv, candidate, plan, target_type, width, member_value, errors, progress)
            if made is None:
                continue
            type_name, type_id, changed = made
            if changed:
                changed_types.append(type_name)
            enum_types.append(type_name)
            equate = Equate(candidate.name, member_value, candidate.family.name, type_name, width,
                            candidate.source if candidate.source in corpus_mod.SOURCES else "user")
            recorded: List[Site] = []
            for item, previous, ours_now in to_change:
                polled += 1
                _poll(cancelled, polled, "applying the name")
                site, function = item.site, item.function
                where = (site.address, site.operand)
                if previous == (int(_ENUM_DISPLAY), type_id):
                    already.append(where)
                    continue
                arch = _arch_name(function)
                if ours_now:
                    entry = recorded_sites.get((site.address, site.operand, site.value, arch))
                    if entry is not None and entry[0] != equate.key:
                        # taken over from another of our equates: its first previous display carries over
                        previous = (entry[1].prev_display, entry[1].prev_typeid)
                        taken.setdefault(entry[0], set()).add(entry[1].key)
                set_enum_display(function, site.address, site.value, site.operand, type_id)
                applied.append(where)
                recorded.append(Site(site.address, site.operand, site.value, arch, previous[0], previous[1]))
            if recorded:
                new_state = new_state.with_applied(equate, recorded)
        if taken:
            new_state = new_state.without_sites(taken)
        if applied:
            new_state = new_state.touch_family(candidate.family.name).at_base(image_base(bv))
            save_state(bv, new_state)
    outcome = ApplyOutcome(candidate.name, candidate.value, operand_width, candidate.family.name, candidate.source,
                           scope, tuple(enum_types), tuple(changed_types), tuple(applied), tuple(already), tuple(kept),
                           not_displayable, False, tuple(errors))
    return outcome, (new_state if applied else state)


def _type_name_of(bv: Any, type_id: str) -> str:
    if not type_id:
        return ""
    try:
        found = bv.get_type_name_by_id(type_id)
        return "::".join(_components(found)) if found is not None else ""
    except Exception:
        return ""


def live_count(bv: Any, equate: Equate, cancelled: Cancelled = None) -> int:
    """How many recorded sites of ``equate`` still show its enumeration."""
    type_id = _type_id(bv, equate.enum_type)
    if not type_id:
        return 0
    count = 0
    for index, site in enumerate(equate.sites):
        _poll(cancelled, index + 1, "checking the equates")
        for function in _functions_for(bv, site):
            display, current = get_display(function, site.address, site.value, site.operand)
            if display == int(_ENUM_DISPLAY) and current == type_id:
                count += 1
                break
    return count


def _functions_for(bv: Any, site: Site) -> List[Any]:
    try:
        functions = list(bv.get_functions_containing(site.address) or [])
    except Exception:
        return []
    matching = [f for f in functions if _arch_name(f) == site.arch]
    return matching or functions


def remove_equate(bv: Any, state: State, key_: str, cancelled: Cancelled = None) -> Tuple[int, int, State]:
    """Restore the previous display where the equate's enumeration is still shown; ``(restored, left, state)``."""
    equate = state.equate(key_)
    if equate is None:
        return 0, 0, state
    restored = left = 0
    with undo_group(bv):
        type_id = _type_id(bv, equate.enum_type)
        for index, site in enumerate(equate.sites):
            _poll(cancelled, index + 1, "removing the equate")
            done = False
            for function in _functions_for(bv, site):
                display, current = get_display(function, site.address, site.value, site.operand)
                if type_id and display == int(_ENUM_DISPLAY) and current == type_id:
                    restore_display(function, site)
                    done = True
            if done:
                restored += 1
            else:
                left += 1
        new_state = state.without(key_)
        save_state(bv, new_state)
    return restored, left, new_state


# --------------------------------------------------------------------------- headers


def read_header(path: str) -> bytes:
    """The bytes of a header file (at most 16 MiB); ``ValueError`` with a message otherwise."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE + 1)
    except OSError as exc:
        raise ValueError(f"could not read {path}: {exc}") from None
    if len(raw) > MAX_FILE:
        raise ValueError(f"{path} is larger than {MAX_FILE // (1024 * 1024)} MiB; split it or pass a smaller header")
    return raw
