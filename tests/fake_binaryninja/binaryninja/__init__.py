"""Offline stand-in for the parts of the Binary Ninja Python API used by this plugin (tests only).

Signatures follow the real API (checked against Binary Ninja 6.0's Python
sources by ``tests/test_api_conformance.py`` when an installation is present)
so that wrong argument lists fail here as they would in the product.
Module-level lists record what the plugin did; ``reset()`` clears every piece
of shared state between tests.

The view keeps integer display overrides per function, architecture,
address, value and operand, user types with stable type ids (a rename keeps
the id), imported type library types and metadata; ``revert_undo_actions``
reverts the types and the displays changed since ``begin_undo_actions``, as
Binary Ninja does, and leaves the stored metadata as it is (Binary Ninja's
core keeps no undo action for metadata); ``undoable_transaction`` is made of
those calls, as Binary Ninja 6.0's is.

As in Binary Ninja, the view hands out a new ``Function`` object each time
it lists functions (``bv.functions``, ``get_functions_containing``, a basic
block's ``function``); two of them are equal when they wrap the same
function (by handle), never because they are the same object.  An
enumeration keeps the member values it was given and converts them to its
width and signedness when they are read (``convert_integer``); a copy made
with ``mutable_copy`` and ``append`` keeps the stored values of the members
it had.
"""

from __future__ import annotations

import collections.abc
import enum
import itertools
import json
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

FAKE = True

# --------------------------------------------------------------------------- enums (names and values of the public API)


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class IntegerDisplayType(enum.IntEnum):
    DefaultIntegerDisplayType = 0
    BinaryDisplayType = 1
    SignedOctalDisplayType = 2
    UnsignedOctalDisplayType = 3
    SignedDecimalDisplayType = 4
    UnsignedDecimalDisplayType = 5
    SignedHexadecimalDisplayType = 6
    UnsignedHexadecimalDisplayType = 7
    CharacterConstantDisplayType = 8
    PointerDisplayType = 9
    FloatDisplayType = 10
    DoubleDisplayType = 11
    EnumerationDisplayType = 12
    InvertedCharacterConstantDisplayType = 13
    UnsignedComplementDecimalDisplayType = 14
    UnsignedComplementHexadecimalDisplayType = 15


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    BeginMemoryOperandToken = 6
    EndMemoryOperandToken = 7
    FloatingPointToken = 8
    AnnotationToken = 9
    CodeRelativeAddressToken = 10
    ArgumentNameToken = 11
    OperationToken = 36
    KeywordToken = 19
    TypeNameToken = 20
    BraceToken = 39
    CodeSymbolToken = 64
    DataSymbolToken = 65
    LocalVariableToken = 66
    ImportToken = 67


class HighLevelILOperation(enum.IntEnum):
    HLIL_NOP = 0
    HLIL_BLOCK = 1
    HLIL_ASSIGN = 17
    HLIL_VAR = 21
    HLIL_CONST = 30
    HLIL_CONST_PTR = 32
    HLIL_IMPORT = 35
    HLIL_SX = 63
    HLIL_ZX = 64
    HLIL_CALL = 66
    HLIL_TAILCALL = 81


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}
#: Every background task built, in order (Binary Ninja lists a task in the status bar from its construction).
TASKS: List["BackgroundTask"] = []
_EXPR_INDEX = itertools.count(1)


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    """The next scripted answer; a callable answer is called with the prompt's arguments."""
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    if not queue:
        return default
    value = queue.pop(0)
    return value(*args) if callable(value) else value


def reset() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    TASKS.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key or key in self._schema:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        if "enum" in props and props.get("default") not in props["enum"]:
            raise ValueError(f"setting {key} has a default outside its enum")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")

    def raw_set(self, key: str, value: Any) -> None:
        """Test helper: store any value (as a corrupt settings file could)."""
        self._values[(key, None)] = value


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    """Like Binary Ninja's: the task is begun (listed in the status bar) as soon as it is built, see ``TASKS``."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]
        TASKS.append(self)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away.

    ``cancel_after`` (test setup, class attribute) makes ``cancelled`` turn
    true after that many reads, to exercise cancellation at any point.
    """

    cancel_after: Optional[int] = None

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False
        self._reads = 0

    def __getattribute__(self, name: str) -> Any:
        if name == "cancelled":
            limit = type(self).cancel_after
            if limit is not None:
                reads = object.__getattribute__(self, "_reads") + 1
                object.__setattr__(self, "_reads", reads)
                if reads > limit:
                    return True
        return object.__getattribute__(self, name)

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def _charmap(choices: Sequence[Any]) -> None:
    for choice in choices:
        str(choice).encode("charmap")  # what the real API does with every choice


class TextLineField:
    def __init__(self, prompt: str, default: Optional[str] = None) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Optional[str] = None


class ChoiceField:
    def __init__(self, prompt: str, choices: List[str], default: Optional[int] = None) -> None:
        self.prompt = prompt
        self.choices = choices
        self.default = default
        self.result: Optional[int] = None


class CheckboxField:
    def __init__(self, prompt: str, default: Optional[bool]) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Optional[bool] = None


def get_form_input(fields: List[Any], title: str) -> bool:
    for item in fields:
        if isinstance(item, ChoiceField):
            _charmap(item.choices)
    PROMPTS.append(("get_form_input", (title, [getattr(item, "prompt", item) for item in fields],
                                       [getattr(item, "choices", None) for item in fields],
                                       [getattr(item, "default", None) for item in fields])))
    queue = RESPONSES.get("get_form_input")
    answer = queue.pop(0) if queue else None
    if answer is None:
        return False
    inputs = [item for item in fields if not (isinstance(item, str) or item is None)]
    for item, value in zip(inputs, answer):
        item.result = value
    return True


def get_text_line_input(prompt: str, title: str) -> Optional[str]:
    return _answer("get_text_line_input", (prompt, title))


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    _charmap(choices)
    return _answer("get_choice_input", (prompt, title, list(choices)))


def get_large_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    _charmap(choices)
    return _answer("get_large_choice_input", (prompt, title, list(choices)))


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("get_open_filename_input", (prompt, ext))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    ok = buttons == MessageBoxButtonSet.OKButtonSet
    default = MessageBoxButtonResult.OKButton if ok else MessageBoxButtonResult.NoButton
    return _answer("show_message_box", (title, text), default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


# --------------------------------------------------------------------------- types


class QualifiedName:
    """Like ``types.QualifiedName``: a list of components; a string is ONE component (never split on ``::``).

    Hashes like its string form and compares equal to it, as the real class
    does, but the view's type lookups go by components, so ``"ns::Mode"`` does
    not find the type named ``["ns", "Mode"]``.
    """

    def __init__(self, name: Any = None, join: str = "::") -> None:
        if isinstance(name, QualifiedName):
            self.name = list(name.name)
        elif isinstance(name, (list, tuple)):
            self.name = [str(n) for n in name]
        else:
            self.name = [] if name is None else [str(name)]
        self.join = join

    def __str__(self) -> str:
        return self.join.join(self.name)

    def __repr__(self) -> str:
        return repr(str(self))

    def __len__(self) -> int:
        return len(self.name)

    def __iter__(self) -> Iterator[str]:
        return iter(self.name)

    def __getitem__(self, key: Any) -> Any:
        return self.name[key]

    def __hash__(self) -> int:
        return hash(str(self))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, QualifiedName):
            return self.name == other.name
        if isinstance(other, str):
            return str(self) == other
        if isinstance(other, list):
            return self.name == other
        return NotImplemented


class EnumerationMember:
    def __init__(self, name: str, value: Optional[int] = None) -> None:
        self.name = name
        self.value = value

    def __repr__(self) -> str:
        return f"<{self.name} = {self.value!r}>"


class Type:
    """Base of the stand-in types; ``width`` in bytes."""

    def __init__(self, width: int = 0, text: str = "") -> None:
        self._width = width
        self.text = text

    @property
    def width(self) -> int:
        return self._width

    def immutable_copy(self) -> "Type":
        return self

    def __str__(self) -> str:
        return self.text

    @staticmethod
    def int(width: int, sign: bool = True, alternate_name: str = "") -> "IntegerType":
        return IntegerType(width, sign, alternate_name or f"{'' if sign else 'u'}int{8 * width}_t")

    @staticmethod
    def enumeration(arch: Any = None, members: Any = None, width: Optional[int] = None,
                    sign: bool = False) -> "EnumerationType":
        return EnumerationType.create(members if members is not None else [], width, arch, sign)

    @staticmethod
    def structure_type(width: int, name: str = "") -> "StructureType":
        """Test helper: a structure of ``width`` bytes."""
        return StructureType(width, name)


class IntegerType(Type):
    def __init__(self, width: int, signed: bool = True, text: str = "") -> None:
        super().__init__(width, text)
        self.signed = signed


class StructureType(Type):
    def __init__(self, width: int, name: str = "") -> None:
        super().__init__(width, f"struct {name}")


def _parse_members(members: Any) -> List[Tuple[str, Optional[int]]]:
    """Members as Binary Ninja's ``_add_members`` takes them: each stored as a uint64 (None: auto-numbered)."""
    parsed: List[Tuple[str, Optional[int]]] = []
    for member in members:
        if isinstance(member, tuple):
            name, value = member
        elif isinstance(member, EnumerationMember):
            name, value = member.name, member.value
        elif isinstance(member, str):
            name, value = member, None
        else:
            raise ValueError(f"Member type {member} not supported")
        if value is not None:
            if isinstance(value, bool) or not isinstance(value, int) or not -(1 << 63) <= value < (1 << 64):
                raise OverflowError(f"enumeration value {value!r} does not fit a uint64")
            value &= (1 << 64) - 1
        parsed.append((str(name), value))
    return parsed


def _converted_members(stored: Sequence[Tuple[str, Optional[int]]], width: int,
                       signed: bool) -> List[EnumerationMember]:
    """As Binary Ninja reads them: values converted to the width (``convert_integer``), None for auto-numbered."""
    if width not in (1, 2, 4, 8):
        raise ValueError("Width must be 1, 2, 4, or 8 bytes")
    result = []
    bits = 8 * width
    for name, value in stored:
        if value is None:
            result.append(EnumerationMember(name, None))
            continue
        value &= (1 << bits) - 1
        if signed and value >> (bits - 1):
            value -= 1 << bits
        result.append(EnumerationMember(name, value))
    return result


class EnumerationType(IntegerType):
    def __init__(self, members: List[Tuple[str, Optional[int]]], width: int, signed: bool) -> None:
        super().__init__(width, signed, "enum")
        self._members = list(members)

    @classmethod
    def create(cls, members: Any, width: Optional[int] = None, arch: Any = None,
               sign: bool = False, platform: Any = None, confidence: int = 255) -> "EnumerationType":
        if width is not None:
            final = width
        elif arch is not None:
            final = arch.address_size
        else:
            raise ValueError("One of the following parameters must not be None: (arch, width)")
        if width == 0:
            raise ValueError("enumeration width must not be 0")
        return cls(_parse_members(members), final, bool(sign))

    @property
    def members(self) -> List[EnumerationMember]:
        """As Binary Ninja's: values converted to the width (``convert_integer``), None for auto-numbered ones."""
        return _converted_members(self._members, self.width, self.signed)

    def mutable_copy(self) -> "EnumerationBuilder":
        """A builder holding this enumeration's members as stored (the core copies them, never converted)."""
        return EnumerationBuilder(list(self._members), self._width, self.signed)


class EnumerationBuilder:
    """Like ``types.EnumerationBuilder``: ``append`` adds a member on the core side, ``immutable_copy`` builds
    the enumeration with every member value as stored."""

    def __init__(self, members: List[Tuple[str, Optional[int]]], width: int, signed: bool) -> None:
        self._members = list(members)
        self._width = width
        self.signed = signed

    @property
    def width(self) -> int:
        return self._width

    @property
    def members(self) -> List[EnumerationMember]:
        return _converted_members(self._members, self._width, self.signed)

    def append(self, name: str, value: Optional[int] = None) -> "EnumerationBuilder":
        self._members.extend(_parse_members([EnumerationMember(name, value)]))
        return self

    def immutable_copy(self) -> EnumerationType:
        return EnumerationType(list(self._members), self._width, self.signed)

    def mutable_copy(self) -> "EnumerationBuilder":
        return self


class NamedTypeReferenceType(Type):
    def __init__(self, name: Any, width: int = 0) -> None:
        super().__init__(width, str(name))
        self._name = QualifiedName(name)

    @property
    def name(self) -> QualifiedName:
        return self._name


class TypeLibrary:
    """A type library: ``name`` and ``named_types``; ``license_error`` (test setup) makes the latter raise."""

    def __init__(self, name: str, named_types: Optional[Dict[Any, Type]] = None, license_error: bool = False) -> None:
        self._name = name
        self._types = {QualifiedName(k): v for k, v in (named_types or {}).items()}
        self.license_error = license_error

    @property
    def name(self) -> Optional[str]:
        return self._name

    @property
    def named_types(self) -> Dict[QualifiedName, Type]:
        if self.license_error:
            raise RuntimeError("License is not valid. Please supply a valid license.")
        return dict(self._types)


# --------------------------------------------------------------------------- tokens, IL, architecture


class InstructionTextToken:
    def __init__(self, type: Any, text: str, value: int = 0, size: int = 0, operand: int = 0xffffffff,
                 context: int = 0, address: int = 0, confidence: int = 255, typeNames: Optional[List[str]] = None,
                 width: int = 0, il_expr_index: int = 0xffffffffffffffff) -> None:
        self.type = type
        self.text = text
        self.value = value
        self.size = size
        self.operand = operand
        self.context = context
        self.address = address
        self.confidence = confidence
        self.typeNames = typeNames or []
        self.width = width or len(text)
        self.il_expr_index = il_expr_index

    def __str__(self) -> str:
        return self.text


class DisassemblyTextLine:
    def __init__(self, tokens: List[InstructionTextToken], address: Optional[int] = None, il_instr: Any = None,
                 color: Any = None, tags: Any = None, type_info: Any = None) -> None:
        self.tokens = tokens
        self.address = address
        self.il_instruction = il_instr

    def __str__(self) -> str:
        return "".join(t.text for t in self.tokens)


class HighLevelILInstruction:
    """An HLIL expression: ``operation``, ``operands`` (instructions and values), ``lines`` and ``parent``.

    Equality and hashing are Binary Ninja's: by the IL function and the expression index (they read both, so they
    can fail as those reads can; the plugin compares no IL object, and the fault tests record any use of them).
    """

    def __init__(self, operation: HighLevelILOperation, operands: Sequence[Any] = (), address: int = 0,
                 size: int = 0, constant: Optional[int] = None, lines: Sequence[DisassemblyTextLine] = (),
                 function: Any = None) -> None:
        self.operation = operation
        self._operands = list(operands)
        self.address = address
        self.expr_index = next(_EXPR_INDEX)
        self.size = size
        self._constant = constant
        self._lines = list(lines)
        self._function = function
        self._parent: Optional[HighLevelILInstruction] = None
        for operand in self._operands:
            if isinstance(operand, HighLevelILInstruction):
                operand._parent = self
            if isinstance(operand, list):
                for item in operand:
                    if isinstance(item, HighLevelILInstruction):
                        item._parent = self

    @property
    def operands(self) -> List[Any]:
        return list(self._operands)

    @property
    def function(self) -> Any:
        """The High Level IL function of the expression (a stand-in; None when a test built it without one)."""
        return self._function

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HighLevelILInstruction):
            return NotImplemented
        return self.function == other.function and self.expr_index == other.expr_index

    def __hash__(self) -> int:
        return hash((self.function, self.expr_index))

    @property
    def parent(self) -> Optional["HighLevelILInstruction"]:
        return self._parent

    @property
    def lines(self) -> List[DisassemblyTextLine]:
        return list(self._lines)

    @property
    def constant(self) -> int:
        if self._constant is None:
            raise AttributeError("constant")
        return self._constant

    @property
    def dest(self) -> "HighLevelILInstruction":
        if self.operation not in (HighLevelILOperation.HLIL_CALL, HighLevelILOperation.HLIL_TAILCALL,
                                  HighLevelILOperation.HLIL_ASSIGN):
            raise AttributeError("dest")
        return self._operands[0]

    @property
    def params(self) -> List["HighLevelILInstruction"]:
        if self.operation not in (HighLevelILOperation.HLIL_CALL, HighLevelILOperation.HLIL_TAILCALL):
            raise AttributeError("params")
        return list(self._operands[1])


class LowLevelILInstruction:
    def __init__(self, address: int, hlils: Sequence[HighLevelILInstruction] = ()) -> None:
        self.address = address
        self._hlils = list(hlils)

    @property
    def hlils(self) -> List[HighLevelILInstruction]:
        """A set in Binary Ninja (``list(set(...))``): the order is arbitrary, here the reverse of creation."""
        return list(reversed(self._hlils))


class Architecture:
    """``listing`` (test setup) maps an address to ``(tokens, length)``, what ``get_instruction_text`` returns."""

    max_instr_length = 16

    def __init__(self, name: str = "x86_64", address_size: int = 8, max_instr_length: int = 16) -> None:
        self.name = name
        self.address_size = address_size
        self.default_int_size = 4
        self.max_instr_length = max_instr_length
        self.listing: Dict[int, Tuple[List[InstructionTextToken], int]] = {}

    def get_instruction_text(self, data: bytes, addr: int) -> Optional[Tuple[List[InstructionTextToken], int]]:
        if not isinstance(data, bytes) or len(data) > self.max_instr_length:
            raise ValueError("get_instruction_text needs at most max_instr_length bytes")
        return self.listing.get(addr)

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"

    def __hash__(self) -> int:
        """By the name (Binary Ninja hashes the handle, one per architecture): a function's hash reads it, and a hash
        that changed from one view of a test to the next would change how often Python's dictionaries compare two
        functions of one start (so the n-th access of their equality would be another one)."""
        return hash(object.__getattribute__(self, "name"))


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None) -> None:
        self.name = name
        self.arch = arch


class AddressRange:
    def __init__(self, start: int, end: int) -> None:
        self.start = start
        self.end = end


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str) -> None:
        self.type = sym_type
        self.address = addr
        self.short_name = short_name
        self.full_name = short_name
        self.raw_name = short_name

    @property
    def name(self) -> str:
        return self.raw_name


class Symbol(CoreSymbol):
    pass


class FileMetadata:
    _next_session = [1]

    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self._session_id = FileMetadata._next_session[0]
        FileMetadata._next_session[0] += 1

    @property
    def session_id(self) -> int:
        return self._session_id


class FunctionState:
    """What one function of the view holds (the "core" function): every ``Function`` wrapper of it shares it.

    ``lines`` are ``(address, tokens, length)``; LLIL with HLIL per address (test setup).
    """

    def __init__(self, view: "BinaryView", start: int, arch: Optional[Architecture] = None,
                 lines: Sequence[Tuple[int, List[InstructionTextToken], int]] = (), platform: Any = None) -> None:
        self._view = view
        self._start = start
        self._arch = arch
        self._platform = platform
        #: What the view files this function's displays under with the architecture (its start; Binary Ninja keeps
        #: one function per platform at a start, each with its own displays, so a second one gets another key).
        self.display_start: int = start
        self._lines = list(lines)
        self.llil_at: Dict[int, LowLevelILInstruction] = {}
        #: Further LLIL instructions an address lifts to (test setup); ``get_llils_at`` lists them after ``llil_at``.
        self.more_llils: Dict[int, List[LowLevelILInstruction]] = {}
        self.llil_error: Optional[Exception] = None
        self.display_error: Optional[Exception] = None


class Function:
    """A wrapper of one function, as Binary Ninja's: the view makes a new one whenever it lists functions.

    Two wrappers of one function are equal (Binary Ninja compares their handles) and hash alike: by the start and
    the architecture, read through the properties as Binary Ninja's hash reads ``self.start``, ``self.arch`` and
    ``self.platform`` (so a function whose start or architecture cannot be read cannot be hashed either); test code
    reads and sets the function's state (``llil_at``, ``display_error``...) through any wrapper.
    """

    def __init__(self, view: Any = None, handle: Any = None) -> None:
        object.__setattr__(self, "_core", handle)

    def __getattr__(self, name: str) -> Any:  # the function's state, through any wrapper
        return getattr(object.__getattribute__(self, "_core"), name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(object.__getattribute__(self, "_core"), name, value)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Function):
            return NotImplemented
        return object.__getattribute__(self, "_core") is object.__getattribute__(other, "_core")

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        return result if result is NotImplemented else not result

    def __hash__(self) -> int:
        return hash((self.start, self.arch))

    @property
    def view(self) -> "BinaryView":
        return self._core._view

    @property
    def start(self) -> int:
        return self._core._start

    @property
    def arch(self) -> Architecture:
        core = self._core
        return core._arch if core._arch is not None else core._view.arch

    @property
    def address_ranges(self) -> List[AddressRange]:
        core = self._core
        if not core._lines:
            return [AddressRange(core._start, core._start + 1)]
        end = max(address + length for address, _tokens, length in core._lines)
        return [AddressRange(min(core._start, core._lines[0][0]), end)]

    @property
    def instructions(self) -> Iterator[Tuple[List[InstructionTextToken], int]]:
        for address, tokens, _length in self._core._lines:
            yield tokens, address

    def contains(self, addr: int) -> bool:
        return any(r.start <= addr < r.end for r in self.address_ranges)

    def get_llil_at(self, addr: int, arch: Optional[Architecture] = None) -> Optional[LowLevelILInstruction]:
        core = self._core
        if core.llil_error is not None:
            raise core.llil_error
        return core.llil_at.get(addr)

    def get_llils_at(self, addr: int, arch: Optional[Architecture] = None) -> List[LowLevelILInstruction]:
        core = self._core
        if core.llil_error is not None:
            raise core.llil_error
        first = [core.llil_at[addr]] if addr in core.llil_at else []
        return first + list(core.more_llils.get(addr, []))

    def _display_key(self, instr_addr: int, value: int, operand: int, arch: Optional[Architecture]) -> tuple:
        arch = arch if arch is not None else self.arch
        return (self._core.display_start, arch.name, instr_addr, value, operand)

    def get_int_display_type_and_typeid(self, instr_addr: int, value: int, operand: int,
                                        arch: Optional[Architecture] = None) -> Tuple[IntegerDisplayType, str]:
        core = self._core
        if core.display_error is not None:
            raise core.display_error
        found = core._view._displays.get(self._display_key(instr_addr, value, operand, arch))
        if found is None:
            return IntegerDisplayType.DefaultIntegerDisplayType, ""
        return found

    def set_int_display_type(self, instr_addr: int, value: int, operand: int, display_type: IntegerDisplayType,
                             arch: Optional[Architecture] = None, enum_display_typeid: Optional[str] = None) -> None:
        view = self._core._view
        if isinstance(display_type, str):
            display_type = IntegerDisplayType[display_type]
        if not isinstance(display_type, int) or not 0 <= int(display_type) <= 0xFF:
            raise TypeError("display_type must be an IntegerDisplayType")  # the core takes any enum number
        if not 0 <= value < (1 << 64) or not 0 <= operand <= 0xFFFFFFFF:
            raise OverflowError("value and operand must fit the core's unsigned types")
        key = self._display_key(instr_addr, value, operand, arch)
        if display_type == IntegerDisplayType.EnumerationDisplayType:
            found = view.get_type_by_id(enum_display_typeid or "")
            if not isinstance(found, EnumerationType):
                raise ValueError(f"enum_display_typeid {enum_display_typeid!r} is not an enumeration type id")
        view.mutations.append(("display", key, int(display_type), enum_display_typeid))
        if display_type == IntegerDisplayType.DefaultIntegerDisplayType:
            view._displays.pop(key, None)
        else:
            view._displays[key] = (display_type, enum_display_typeid or "")

    def __repr__(self) -> str:
        return f"<func: {self._core._start:#x}>"


class BasicBlock:
    """A basic block of one function at an address (only what the plugin reads: ``function`` and ``start``)."""

    def __init__(self, handle: Any, view: Any = None) -> None:
        self._function = handle
        self._view = view

    @property
    def function(self) -> Optional[Function]:
        return self._function

    @property
    def start(self) -> int:
        return self._function.start


# --------------------------------------------------------------------------- binary view


_METADATA_TYPES = (str, bytes, int, float, bool, list, tuple, dict)


def _check_metadata(value: Any, depth: int = 0) -> None:
    if depth > 64:
        raise ValueError("metadata nests too deeply")
    if value is None or not isinstance(value, _METADATA_TYPES):
        raise ValueError(f"{type(value).__name__} cannot be stored as metadata")
    if isinstance(value, int) and not isinstance(value, bool) and not -(1 << 63) <= value < (1 << 64):
        raise ValueError("integer metadata must fit in 64 bits")
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_metadata(item, depth + 1)
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata dictionary keys must be strings")
            _check_metadata(item, depth + 1)


class TypeMapping(collections.abc.Mapping):
    """``bv.types``: name -> type of every type the view holds (user and imported library types)."""

    def __init__(self, view: "BinaryView") -> None:
        self._view = view

    def _all(self) -> Dict[QualifiedName, Type]:
        if self._view.types_error is not None:
            raise self._view.types_error
        merged = dict(self._view._library_types)
        merged.update(self._view.user_types)
        return merged

    def __getitem__(self, key: Any) -> Type:
        return self._all()[QualifiedName(key)]

    def __iter__(self) -> Iterator[Any]:  # type: ignore[override]
        """As Binary Ninja's: iterating yields ``(name, type)`` pairs, one at a time."""
        for name, type_obj in self._all().items():
            yield name, type_obj

    def __len__(self) -> int:
        return len(self._all())

    def keys(self):  # type: ignore[override]
        return self._all().keys()

    def values(self):  # type: ignore[override]
        return self._all().values()

    def items(self):  # type: ignore[override]
        return self._all().items()


def _function_order(key: Any) -> tuple:
    """The order the view lists its functions in: by start (a second function at a start after the first)."""
    return (key[0], 1, str(key[1])) if isinstance(key, tuple) else (key, 0, "")


class _SessionData(dict):
    """``bv.session_data`` (a dict subclass in Binary Ninja too)."""


class BinaryView:
    """A view with functions, types, type libraries, displays and metadata (the subset the plugin uses)."""

    def __init__(self, data: bytes = b"", *, start: int = 0x1000, arch: Optional[Architecture] = None,
                 platform: Optional[Platform] = None, filename: str = "sample.bin") -> None:
        self._data = bytearray(data)
        self._start = start
        self.arch = arch if arch is not None else Architecture()
        self.platform = platform
        self.file = FileMetadata(filename)
        self.image_base = start
        #: start -> the function's state (or a test's stand-in object, handed out as it is)
        self._functions: Dict[int, Any] = {}
        self._symbols: Dict[int, CoreSymbol] = {}
        self._metadata: Dict[str, Any] = {}
        self.user_types: Dict[QualifiedName, Type] = {}
        self._library_types: Dict[QualifiedName, Type] = {}
        self._type_ids: Dict[QualifiedName, str] = {}
        self._next_type_id = [1]
        self._libraries: List[TypeLibrary] = []
        self._displays: Dict[tuple, Tuple[IntegerDisplayType, str]] = {}
        self._session = _SessionData()
        self._snapshots: List[tuple] = []
        self.undo_groups = 0
        self.reverted = 0
        self.mutations: List[tuple] = []
        self.metadata_error: Optional[Exception] = None
        self.types_error: Optional[Exception] = None
        self.libraries_error: Optional[Exception] = None
        self.import_none = False

    # -- snapshots for undo: as in Binary Ninja's core, an undo step holds the types and the integer displays, never
    # the stored metadata (the core registers no undo action for metadata), so a revert leaves the metadata as it is
    def _snapshot(self) -> tuple:
        return (dict(self.user_types), dict(self._library_types), dict(self._type_ids), dict(self._displays))

    def _restore(self, snap: tuple) -> None:
        self.user_types, self._library_types, self._type_ids, self._displays = snap
        self.reverted += 1

    @property
    def session_data(self) -> Dict[str, Any]:
        return self._session

    # -- geometry
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def address_size(self) -> int:
        return self.arch.address_size if self.arch is not None else 8

    def read(self, addr: int, length: int) -> bytes:
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo and addr >= self._start else b""

    # -- functions and symbols
    def _wrap(self, entry: Any) -> Any:
        """A new wrapper of a function (a test's stand-in object is handed out as it is)."""
        return Function(self, entry) if isinstance(entry, FunctionState) else entry

    @property
    def functions(self) -> List[Function]:
        return [self._wrap(self._functions[a]) for a in sorted(self._functions, key=_function_order)]

    def add_fake_function(self, start: int, arch: Optional[Architecture] = None,
                          lines: Sequence[Tuple[int, List[InstructionTextToken], int]] = (),
                          platform: Any = None) -> Function:
        """Test helper (not part of the real API): a function found by analysis (a wrapper of it is returned).

        With ``platform``, the function is one more at a start that holds a function already (Binary Ninja keeps
        one function per platform at a start): it gets its own displays.
        """
        state = FunctionState(self, start, arch, lines, platform)
        if platform is None:
            self._functions[start] = state
        else:
            state.display_start = start + (len(self._functions) + 1) * (1 << 64)
            self._functions[(start, getattr(platform, "name", str(platform)))] = state
        return Function(self, state)

    def get_functions_containing(self, addr: int, plat: Optional[Platform] = None) -> List[Function]:
        return [f for f in self.functions if f.contains(addr)]

    def get_basic_blocks_at(self, addr: int) -> List[BasicBlock]:
        """One basic block for each function that holds ``addr`` (each with a new wrapper of its function)."""
        return [BasicBlock(f, self) for f in self.functions if f.contains(addr)]

    def add_symbol(self, addr: int, name: str) -> None:
        """Test helper: a symbol at ``addr``."""
        self._symbols[addr] = CoreSymbol(SymbolType.ImportedFunctionSymbol, addr, name)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        return self._symbols.get(addr)

    # -- types
    @property
    def types(self) -> TypeMapping:
        return TypeMapping(self)

    @property
    def type_libraries(self) -> List[TypeLibrary]:
        if self.libraries_error is not None:
            raise self.libraries_error
        return list(self._libraries)

    def add_type_library(self, lib: TypeLibrary) -> None:
        self._libraries.append(lib)

    def _new_id(self, name: QualifiedName) -> str:
        if name not in self._type_ids:
            self._type_ids[QualifiedName(name)] = f"fake-type-{self._next_type_id[0]:04d}"
            self._next_type_id[0] += 1
        return self._type_ids[name]

    def define_user_type(self, name: Any, type_obj: Any) -> None:
        if name is None:
            raise ValueError("name can only be None if named type is derived from string passed to type_obj")
        if not isinstance(type_obj, Type):
            raise TypeError("define_user_type needs a Type")
        qualified = QualifiedName(name)
        self.user_types[qualified] = type_obj.immutable_copy()
        self._new_id(qualified)
        self.mutations.append(("type", str(qualified)))

    def define_user_types(self, types: Sequence[Tuple[Any, Any]], progress_func: Optional[Callable]) -> None:
        for index, (name, type_obj) in enumerate(types):
            self.define_user_type(name, type_obj)
            if progress_func is not None:
                progress_func(index + 1, len(types))

    def get_type_by_name(self, name: Any) -> Optional[Type]:
        qualified = QualifiedName(name)
        return self.user_types.get(qualified) or self._library_types.get(qualified)

    def get_type_id(self, name: Any) -> str:
        qualified = QualifiedName(name)
        if qualified not in self.user_types and qualified not in self._library_types:
            return ""
        return self._type_ids.get(qualified, "")

    def get_type_by_id(self, id: str) -> Optional[Type]:
        for name, type_id in self._type_ids.items():
            if type_id == id:
                return self.get_type_by_name(name)
        return None

    def get_type_name_by_id(self, id: str) -> Optional[QualifiedName]:
        for name, type_id in self._type_ids.items():
            if type_id == id and self.get_type_by_name(name) is not None:
                return QualifiedName(name)
        return None

    def rename_type(self, old_name: Any, new_name: Any) -> None:
        """As Binary Ninja's: the type keeps its type id (displays that show it keep showing it)."""
        old, new = QualifiedName(old_name), QualifiedName(new_name)
        for table in (self.user_types, self._library_types):
            if old in table:
                table[new] = table.pop(old)
        if old in self._type_ids:
            self._type_ids[new] = self._type_ids.pop(old)
        self.mutations.append(("rename", str(old), str(new)))

    def import_library_type(self, name: str, lib: Optional[TypeLibrary] = None) -> Optional[Type]:
        libraries = [lib] if lib is not None else self._libraries
        for library in libraries:
            found = library.named_types.get(QualifiedName(name))
            if found is None or self.import_none:
                continue
            qualified = QualifiedName(name)
            self._library_types[qualified] = found
            self._new_id(qualified)
            self.mutations.append(("import", str(qualified)))
            return NamedTypeReferenceType(qualified, found.width)
        return None

    # -- metadata
    def store_metadata(self, key: str, md: Any,
                       flags: Any = MetadataStoreFlag.MetadataStorePersistent
                       | MetadataStoreFlag.MetadataStoreMarksAnalysisChanged,
                       isAuto: Optional[bool] = None) -> None:
        if self.metadata_error is not None:
            raise self.metadata_error
        _check_metadata(md)
        self._metadata[key] = json.loads(json.dumps(md))
        self.mutations.append(("metadata", key))

    def query_metadata(self, key: str) -> Any:
        if self.metadata_error is not None:
            raise self.metadata_error
        if key not in self._metadata:
            raise KeyError(key)
        return self._metadata[key]

    def get_metadata(self, key: str, default: Any = None) -> Any:
        """As Binary Ninja's: ``default`` only when nothing is stored under ``key``."""
        if self.metadata_error is not None:
            raise self.metadata_error
        if key not in self._metadata:
            return default
        return self._metadata[key]

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    @property
    def metadata(self) -> Dict[str, Any]:
        """As Binary Ninja's: every key stored in the view with its value, read through another call of the core
        (``BNBinaryViewGetMetadata``) than ``get_metadata`` (``BNBinaryViewQueryMetadata``)."""
        if self.metadata_error is not None:
            raise self.metadata_error
        return json.loads(json.dumps(self._metadata))

    # -- undo (an exception inside a transaction reverts it, as in Binary Ninja)
    @contextmanager
    def undoable_transaction(self) -> Iterator[str]:
        """As Binary Ninja 6.0's (``FileMetadata.undoable_transaction``): the view's own begin, commit and revert
        calls, so each of them is the call it is (a hook on one of them faults the transaction too)."""
        state = self.begin_undo_actions(False)
        try:
            yield state
            self.commit_undo_actions(state)
        except Exception:
            self.revert_undo_actions(state)
            raise

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self._snapshots.append(self._snapshot())
        return f"undo-{len(self._snapshots)}"

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        if self._snapshots:
            self._snapshots.pop()

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        if self._snapshots:
            self._restore(self._snapshots.pop())

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))


FakeBinaryView = BinaryView
