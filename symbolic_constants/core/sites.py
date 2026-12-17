"""Integer operands of an instruction or IL line, as Binary Ninja's integer display API numbers them.

The adapter turns Binary Ninja's ``InstructionTextToken`` objects into
:class:`Token` values.  An integer token's *operand* is the number of
operand-separator tokens before it on a disassembly line (the
``set_int_display_type`` convention); tokens of an IL line carry their own
instruction address and operand index instead.  Branch targets
(``CodeRelativeAddressToken``) are never offered, and memory displacements
(``[rbp-0x8]``) are marked so the function and program scopes can leave
them out.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .errors import AnalysisCancelled, ParseError
from .values import VALID_WIDTHS, in_range, matches, to_unsigned

__all__ = [
    "IL_NO_OPERAND",
    "MAX_SITES",
    "MAX_TOKENS",
    "MAX_TOKEN_TEXT",
    "MAX_VALUES",
    "TOKEN_BEGIN_MEMORY",
    "TOKEN_CODE_RELATIVE",
    "TOKEN_END_MEMORY",
    "TOKEN_INTEGER",
    "TOKEN_KINDS",
    "TOKEN_POSSIBLE_ADDRESS",
    "TOKEN_SEPARATOR",
    "TOKEN_TEXT",
    "OperandSite",
    "ScanResult",
    "Token",
    "distinct_values",
    "integer_operands",
    "match_sites",
    "render",
    "same_value",
    "scan",
]

TOKEN_INTEGER = "integer"
TOKEN_POSSIBLE_ADDRESS = "possible_address"
TOKEN_CODE_RELATIVE = "code_relative"
TOKEN_SEPARATOR = "separator"
TOKEN_BEGIN_MEMORY = "begin_memory"
TOKEN_END_MEMORY = "end_memory"
TOKEN_TEXT = "text"
TOKEN_KINDS = (TOKEN_INTEGER, TOKEN_POSSIBLE_ADDRESS, TOKEN_CODE_RELATIVE, TOKEN_SEPARATOR, TOKEN_BEGIN_MEMORY,
               TOKEN_END_MEMORY, TOKEN_TEXT)
#: ``InstructionTextToken.operand`` of a token that belongs to no operand.
IL_NO_OPERAND = 0xFFFFFFFF
MAX_TOKENS = 512
MAX_TOKEN_TEXT = 1024
MAX_SITES = 100_000
#: Most distinct values the selection chooser lists.
MAX_VALUES = 500
_POLL_INSTRUCTIONS = 256
_MAX_ADDRESS = (1 << 64) - 1


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Token:
    """One text token: its kind (one of :data:`TOKEN_KINDS`), text, value, size, IL operand and address."""

    kind: str
    text: str
    value: int = 0
    size: int = 0
    operand: int = IL_NO_OPERAND
    address: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in TOKEN_KINDS:
            raise ParseError(f"unknown token kind {self.kind!r}")
        if not isinstance(self.text, str) or len(self.text) > MAX_TOKEN_TEXT:
            raise ParseError("token text must be a str of at most 1024 characters")
        if not in_range(self.value):
            raise ParseError(f"token value must be an int within 64 bits, not {self.value!r}")
        for name in ("size", "operand", "address"):
            field = getattr(self, name)
            if not _is_int(field) or not 0 <= field <= _MAX_ADDRESS:
                raise ParseError(f"token {name} must be a non-negative int, not {field!r}")


@dataclass(frozen=True)
class OperandSite:
    """An integer operand: where it is, its operand index, value, width and text; ``memory`` inside ``[...]``."""

    address: int
    operand: int
    value: int
    width: int
    text: str
    memory: bool = False

    @property
    def key(self) -> Tuple[int, int, int]:
        return (self.address, self.operand, self.value)


def _check(tokens: Iterable[Token]) -> Tuple[Token, ...]:
    if isinstance(tokens, (str, bytes, bytearray)):
        raise ParseError("expected a sequence of tokens, not text")
    try:
        iterator = iter(tokens)
    except TypeError:
        raise ParseError(f"expected a sequence of tokens, not {type(tokens).__name__}") from None
    result: List[Token] = []
    for token in iterator:
        if not isinstance(token, Token):
            raise ParseError(f"expected Token objects, not {type(token).__name__}")
        if len(result) == MAX_TOKENS:
            raise ParseError(f"an instruction has more than {MAX_TOKENS} tokens")
        result.append(token)
    return tuple(result)


def _width(token: Token, default_width: int, address_size: int) -> int:
    if token.size in VALID_WIDTHS:
        return token.size
    if token.kind == TOKEN_POSSIBLE_ADDRESS and address_size in VALID_WIDTHS:
        return address_size
    return default_width


def integer_operands(address: int, tokens: Iterable[Token], default_width: int = 4, address_size: int = 8,
                     il: bool = False) -> Tuple[OperandSite, ...]:
    """The integer operands of one line, in text order.

    For a disassembly line (``il`` False) the operand index is the count of
    separator tokens before the token.  For an IL line it is the token's own
    ``operand``, at the token's own ``address``; IL integers without an
    operand index are not displayable and left out.
    """
    if not _is_int(address) or not 0 <= address <= _MAX_ADDRESS:
        raise ParseError(f"invalid address {address!r}")
    if default_width not in VALID_WIDTHS or isinstance(default_width, bool):
        raise ValueError(f"invalid default width {default_width!r}")
    items = _check(tokens)
    found: List[OperandSite] = []
    separators = 0
    depth = 0
    for token in items:
        if token.kind == TOKEN_SEPARATOR:
            separators += 1
        elif token.kind == TOKEN_BEGIN_MEMORY:
            depth += 1
        elif token.kind == TOKEN_END_MEMORY:
            depth = max(0, depth - 1)
        elif token.kind in (TOKEN_INTEGER, TOKEN_POSSIBLE_ADDRESS):
            width = _width(token, default_width, address_size)
            if il:
                if token.operand == IL_NO_OPERAND or token.address == 0:
                    continue
                site_address, operand = token.address, token.operand
            else:
                site_address, operand = address, separators
            found.append(OperandSite(site_address, operand, token.value, width, token.text.strip(), depth > 0))
    return tuple(found)


def render(tokens: Iterable[Token]) -> str:
    """The text of a line."""
    return "".join(token.text for token in _check(tokens))


def match_sites(sites: Iterable[OperandSite], value: int, include_memory: bool = False) -> Tuple[OperandSite, ...]:
    """The sites the constant ``value`` names (see :func:`.values.matches`), deduplicated."""
    seen: Set[Tuple[int, int, int]] = set()
    out: List[OperandSite] = []
    for site in sites:
        if (site.memory and not include_memory) or site.key in seen:
            continue
        if matches(value, site.value, site.width):
            seen.add(site.key)
            out.append(site)
    return tuple(out)


def same_value(first: OperandSite, second: OperandSite) -> bool:
    """Whether two operands hold the same value, compared at the narrower of their widths."""
    width = min(first.width, second.width)
    return to_unsigned(first.value, width) == to_unsigned(second.value, width)


def distinct_values(sites: Iterable[OperandSite], limit: int = MAX_VALUES) -> Tuple[Tuple[int, int, int], ...]:
    """``(value, width, count)`` of the operands, most frequent first (then by value), at most ``limit``.

    Values are compared at their operand's width (``value`` is unsigned at
    ``width`` bytes): Binary Ninja gives a 4-byte signed immediate such as
    ``-1`` the token value ``0xffffffffffffffff``, and it is the same 4-byte
    value as an operand whose token says ``0xffffffff``.
    """
    counts: Dict[Tuple[int, int], int] = {}
    for site in sites:
        if site.memory:
            continue
        key = (to_unsigned(site.value, site.width), site.width)
        counts[key] = counts.get(key, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1]))
    return tuple((value, width, count) for (value, width), count in ordered[:max(0, limit)])


@dataclass(frozen=True)
class ScanResult:
    """Matching sites of a scan; ``truncated`` when it stopped at the cap, ``seen`` instructions read."""

    sites: Tuple[OperandSite, ...]
    truncated: bool
    seen: int


def scan(instructions: Iterable[Tuple[int, Sequence[Token]]], value: Optional[int],
         in_range_check: Optional[Callable[[int], bool]] = None, max_sites: int = MAX_SITES,
         should_cancel: Optional[Callable[[], bool]] = None, default_width: int = 4,
         address_size: int = 8, include_memory: bool = False) -> ScanResult:
    """The operands of ``(address, tokens)`` lines that ``value`` names (every integer operand when None).

    Stops at ``max_sites`` (``truncated``) and asks ``should_cancel`` every
    256 instructions.  Lines whose tokens are malformed are skipped.
    """
    found: List[OperandSite] = []
    seen_keys: Set[Tuple[int, int, int]] = set()
    seen = 0
    for address, tokens in instructions:
        seen += 1
        if should_cancel is not None and seen % _POLL_INSTRUCTIONS == 0 and should_cancel():
            raise AnalysisCancelled("cancelled while scanning instructions")
        if in_range_check is not None and not in_range_check(address):
            continue
        try:
            sites = integer_operands(address, tokens, default_width, address_size)
        except ParseError:
            continue
        for site in sites:
            if site.key in seen_keys or (site.memory and not include_memory):
                continue
            if value is not None and not matches(value, site.value, site.width):
                continue
            if len(found) >= max_sites:
                return ScanResult(tuple(found), True, seen)
            seen_keys.add(site.key)
            found.append(site)
    return ScanResult(tuple(found), False, seen)
