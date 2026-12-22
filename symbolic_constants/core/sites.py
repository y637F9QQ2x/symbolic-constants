"""Integer operands of an instruction or IL line, as Binary Ninja's integer display API numbers them.

The adapter turns Binary Ninja's ``InstructionTextToken`` objects into
:class:`Token` values.  An integer token's *operand* is the number of
operand-separator tokens before it on a disassembly line (the
``set_int_display_type`` convention); tokens of an IL line carry their own
instruction address and operand index instead.  Branch targets
(``CodeRelativeAddressToken``) are never offered, and memory displacements
(``[rbp-0x8]``) are marked so the function and program scopes can leave
them out.

The *numeric* tokens are the integer and possible-address tokens
(:data:`NUMERIC_KINDS`).  On an IL line each of them is either an operand
site (:func:`is_il_operand`: it carries an operand index and an instruction
address) or a *loose* constant that no display can reach;
:func:`split_il_line` sorts every numeric token of a line into exactly one
of the two, so a count of the loose ones never misses a constant that is
not offered as a site.
"""

from __future__ import annotations

from collections import abc
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from .errors import AnalysisCancelled, ParseError
from .values import VALID_WIDTHS, fits, in_range, matches, to_signed, to_unsigned

__all__ = [
    "IL_NO_OPERAND",
    "MAX_SITES",
    "MAX_TOKENS",
    "MAX_TOKEN_TEXT",
    "MAX_VALUES",
    "NUMERIC_KINDS",
    "TOKEN_BEGIN_MEMORY",
    "TOKEN_CODE_RELATIVE",
    "TOKEN_END_MEMORY",
    "TOKEN_INTEGER",
    "TOKEN_KINDS",
    "TOKEN_POSSIBLE_ADDRESS",
    "TOKEN_SEPARATOR",
    "TOKEN_TEXT",
    "ILLine",
    "OperandSite",
    "ScanResult",
    "Token",
    "count_same_value",
    "distinct_values",
    "integer_operands",
    "is_il_operand",
    "match_sites",
    "render",
    "same_value",
    "scan",
    "split_il_line",
    "token_width",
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
#: The kinds of token that hold a constant (a branch target, ``code_relative``, is no constant).
NUMERIC_KINDS = (TOKEN_INTEGER, TOKEN_POSSIBLE_ADDRESS)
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


def token_width(token: Token, default_width: int = 4, address_size: Optional[int] = 8) -> int:
    """The operand width of an integer token.

    The token's own size when it has one; otherwise the address size for a
    possible address, and ``default_width`` for a value that fits in it.
    Some architectures give no size at all (AArch64 integer tokens have size
    0), so a value that does not fit in ``default_width`` bytes, such as
    ``#0x100000000`` or a 64-bit ``#-1`` (``0xffffffffffffffff``), takes the
    address size when that is wider, instead of being cut to its low bytes.
    ``address_size`` None means the view's address size could not be read: a
    token whose width depends on it raises :class:`ParseError` (its width is
    unknown), never takes another width.
    """
    if token.size in VALID_WIDTHS:
        return token.size
    if token.kind == TOKEN_POSSIBLE_ADDRESS:
        if address_size is None:
            raise ParseError("the width of a possible address is the view's address size, which could not be read")
        if address_size in VALID_WIDTHS:
            return address_size
    if fits(token.value, default_width):
        return default_width
    if address_size is None:
        raise ParseError(f"the width of {token.value:#x} depends on the view's address size, which could not be read")
    if address_size in VALID_WIDTHS and address_size > default_width:
        return address_size
    return default_width


def is_il_operand(token: Token) -> bool:
    """Whether a token of an IL line is offered as an operand site.

    It must be numeric (:data:`NUMERIC_KINDS`) and carry both an operand
    index (not :data:`IL_NO_OPERAND`) and a nonzero instruction address:
    Binary Ninja's integer display API needs both to reach it.  Every other
    numeric token of an IL line is a loose constant (see :func:`split_il_line`).
    """
    return token.kind in NUMERIC_KINDS and token.operand != IL_NO_OPERAND and token.address != 0


@dataclass(frozen=True)
class ILLine:
    """The numeric tokens of one IL line, each in exactly one of two groups.

    ``sites`` are the operand sites (:func:`is_il_operand`), in text order;
    ``loose`` holds ``(value as an unsigned 64-bit number, width)`` of every
    other numeric token (no operand index, or no instruction address), in
    text order.  ``len(sites) + len(loose)`` is the number of numeric tokens.
    """

    sites: Tuple[OperandSite, ...]
    loose: Tuple[Tuple[int, int], ...]


def _walk(address: int, tokens: Iterable[Token], default_width: int, address_size: Optional[int],
          il: bool) -> ILLine:
    """The one pass behind :func:`integer_operands` and :func:`split_il_line`."""
    if not _is_int(address) or not 0 <= address <= _MAX_ADDRESS:
        raise ParseError(f"invalid address {address!r}")
    if default_width not in VALID_WIDTHS or isinstance(default_width, bool):
        raise ValueError(f"invalid default width {default_width!r}")
    items = _check(tokens)
    found: List[OperandSite] = []
    loose: List[Tuple[int, int]] = []
    separators = 0
    depth = 0
    for token in items:
        if token.kind == TOKEN_SEPARATOR:
            separators += 1
        elif token.kind == TOKEN_BEGIN_MEMORY:
            depth += 1
        elif token.kind == TOKEN_END_MEMORY:
            depth = max(0, depth - 1)
        elif token.kind in NUMERIC_KINDS:
            width = token_width(token, default_width, address_size)
            if il:
                if not is_il_operand(token):
                    loose.append((to_unsigned(token.value, 8), width))
                    continue
                site_address, operand = token.address, token.operand
            else:
                site_address, operand = address, separators
            found.append(OperandSite(site_address, operand, token.value, width, token.text.strip(), depth > 0))
    return ILLine(tuple(found), tuple(loose))


def integer_operands(address: int, tokens: Iterable[Token], default_width: int = 4,
                     address_size: Optional[int] = 8, il: bool = False) -> Tuple[OperandSite, ...]:
    """The integer operands of one line, in text order.

    For a disassembly line (``il`` False) the operand index is the count of
    separator tokens before the token.  For an IL line it is the token's own
    ``operand``, at the token's own ``address``; the IL's numeric tokens that
    :func:`is_il_operand` refuses (no operand index, or no instruction
    address) are not displayable and left out (:func:`split_il_line` lists them).
    """
    return _walk(address, tokens, default_width, address_size, il).sites


def split_il_line(tokens: Iterable[Token], default_width: int = 4, address_size: Optional[int] = 8) -> ILLine:
    """Every numeric token of an IL line, as an operand site or as a loose constant (see :class:`ILLine`).

    The sites are exactly ``integer_operands(..., il=True)``; the loose
    constants are every other integer or possible-address token, whatever
    its value, operand index or address, so the two together account for
    each numeric token of the line once.
    """
    return _walk(0, tokens, default_width, address_size, True)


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
    """Whether two operands hold the same value.

    Operands of one width are compared at that width.  Across widths the
    low bytes of the narrower width must be equal and the wider operand must
    be the zero or the sign extension of them (see :func:`_holds`): a 4-byte
    ``0x80000002`` and an 8-byte ``0xffffffff80000002`` are the same value,
    a 1-byte ``2`` and a 4-byte ``0x80000002`` are not.
    """
    return _holds(first.value, first.width, second.value, second.width)


def _holds(value: int, width: int, other: int, other_width: int) -> bool:
    """Whether the ``other_width``-byte constant ``other`` holds the ``width``-byte value ``value``.

    The low bytes of the narrower width must be equal, and the wider side
    must be exactly the zero or the sign extension of those low bytes: an
    8-byte ``0xffffffff80000002`` or ``0x80000002`` holds the 4-byte
    ``0x80000002``, and a 1-byte ``0xff`` holds a 4-byte ``-1``, while a
    1-byte ``2`` does not hold the 4-byte ``0x80000002`` and an 8-byte
    ``0x180000002`` does not either.  A constant without a valid width is
    compared at ``width``.
    """
    if other_width not in VALID_WIDTHS:
        other_width = width
    narrow = min(width, other_width)
    low = to_unsigned(value, narrow)
    if to_unsigned(other, narrow) != low:
        return False
    if other_width == width:
        return True
    wide, wide_width = (other, other_width) if other_width > width else (value, width)
    return to_unsigned(wide, wide_width) in (low, to_unsigned(to_signed(low, narrow), wide_width))


def count_same_value(constants: Union[Iterable[Tuple[int, int]], Mapping[Tuple[int, int], int]], value: int,
                     width: int) -> int:
    """How many ``(value, width)`` constants hold ``value``, a ``width``-byte operand value.

    Two values of different widths are the same when the wider one is the
    zero or the sign extension of the narrower one (see :func:`_holds`);
    values of the same width are compared at that width.  ``constants`` is
    either an iterable of ``(value, width)`` pairs, each counted once, or a
    mapping of such pairs to how many constants had them (a
    :class:`collections.Counter`), each counted that many times, so a caller
    can aggregate any number of constants without listing them one by one.
    A count that is not a non-negative int raises :class:`ValueError`.
    """
    if width not in VALID_WIDTHS or isinstance(width, bool):
        raise ValueError(f"invalid width {width!r}")
    weighted: Iterable[Tuple[Tuple[int, int], int]]
    weighted = constants.items() if isinstance(constants, abc.Mapping) else ((pair, 1) for pair in constants)
    count = 0
    for (other, other_width), times in weighted:
        if not _is_int(times) or times < 0:
            raise ValueError(f"invalid constant count {times!r}")
        if _holds(value, width, other, other_width):
            count += times
    return count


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
    """Matching sites of a scan; ``truncated`` when it stopped at the cap, ``seen`` instructions read.

    ``skipped`` counts the lines within range whose operands may be missing
    (see :func:`scan`): each such line once, whether it was read only in part
    or its tokens could not be used at all.  Their operands are unknown, so a
    count of the sites is then a lower bound even when the scan was not
    ``truncated``.
    """

    sites: Tuple[OperandSite, ...]
    truncated: bool
    seen: int
    skipped: int = 0


Line = Union[Tuple[int, Sequence[Token]], Tuple[int, Sequence[Token], bool]]


def scan(instructions: Iterable[Line], value: Optional[int],
         in_range_check: Optional[Callable[[int], bool]] = None, max_sites: int = MAX_SITES,
         should_cancel: Optional[Callable[[], bool]] = None, default_width: int = 4,
         address_size: Optional[int] = 8, include_memory: bool = False) -> ScanResult:
    """The operands of ``(address, tokens)`` lines that ``value`` names (every integer operand when None).

    A line may carry a third item, ``partial``: True when its tokens are only
    a part of the line (the reader cut it or could not read a token).  Each
    line within range gets one verdict: it counts once in
    :attr:`ScanResult.skipped` when it is partial, when its tokens are
    malformed (it is then skipped), or both.  Stops at ``max_sites``
    (``truncated``) and asks ``should_cancel`` every 256 instructions.
    """
    found: List[OperandSite] = []
    seen_keys: Set[Tuple[int, int, int]] = set()
    seen = 0
    skipped = 0
    for line in instructions:
        address, tokens = line[0], line[1]
        partial = len(line) > 2 and bool(line[2])  # type: ignore[misc]
        seen += 1
        if should_cancel is not None and seen % _POLL_INSTRUCTIONS == 0 and should_cancel():
            raise AnalysisCancelled("cancelled while scanning instructions")
        if in_range_check is not None and not in_range_check(address):
            continue
        try:
            sites = integer_operands(address, tokens, default_width, address_size)
        except ParseError:
            skipped += 1  # unusable, whether or not it was also partial: one line, counted once
            continue
        if partial:
            skipped += 1
        for site in sites:
            if site.key in seen_keys or (site.memory and not include_memory):
                continue
            if value is not None and not matches(value, site.value, site.width):
                continue
            if len(found) >= max_sites:
                return ScanResult(tuple(found), True, seen, skipped)
            seen_keys.add(site.key)
            found.append(site)
    return ScanResult(tuple(found), False, seen, skipped)
