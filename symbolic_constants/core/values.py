"""Integer widths, two's complement views of a value, matching and parsing of typed numbers.

A constant (a corpus entry) *matches* an operand when both are equal at the
operand's width: ``-1`` matches ``0xff`` in a 1-byte operand and
``0xffffffff`` in a 4-byte one.  An 8-byte operand that holds a sign- or
zero-extended 32-bit value also matches every 32-bit constant with that low
half, because 64-bit code loads 32-bit constants such as ``HKEY_LOCAL_MACHINE``
(``0x80000002``) or ``STATUS_ACCESS_DENIED`` (``0xc0000022``) into 64-bit
registers as ``0xffffffff80000002`` or ``0xffffffffc0000022``.
"""

from __future__ import annotations

import re
from typing import Optional, Tuple

from .errors import ParseError

__all__ = [
    "MAX_TEXT",
    "VALID_WIDTHS",
    "VALUE_MAX",
    "VALUE_MIN",
    "extended_low32",
    "fits",
    "format_value",
    "in_range",
    "lookup_keys",
    "mask",
    "matches",
    "member_value",
    "narrowest_width",
    "parse_int_text",
    "to_signed",
    "to_unsigned",
]

VALID_WIDTHS = (1, 2, 4, 8)
#: Values outside ``[VALUE_MIN, VALUE_MAX]`` (signed or unsigned 64-bit) are never accepted.
VALUE_MIN = -(1 << 63)
VALUE_MAX = (1 << 64) - 1
#: Longest number text :func:`parse_int_text` accepts.
MAX_TEXT = 128

_NUMBER = re.compile(r"(?P<sign>[-+]?)\s*(?P<body>(?:0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+|[0-9]+|[0-9][0-9a-fA-F]*[hH]))"
                     r"(?P<suffix>(?:[uU](?:[lL]{1,2}|i64|I64)?|(?:[lL]{1,2}|i64|I64)[uU]?)?)")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_width(width: object) -> int:
    if not _is_int(width) or width not in VALID_WIDTHS:
        raise ValueError(f"width must be one of {VALID_WIDTHS}, not {width!r}")
    return width  # type: ignore[return-value]


def _check_value(value: object) -> int:
    if not _is_int(value):
        raise TypeError(f"expected an int, not {type(value).__name__}")
    return value  # type: ignore[return-value]


def in_range(value: object) -> bool:
    """Whether ``value`` is an int (not a bool) that fits in 64 bits, signed or unsigned."""
    return _is_int(value) and VALUE_MIN <= value <= VALUE_MAX  # type: ignore[operator]


def mask(width: int) -> int:
    """All ones at ``width`` bytes."""
    return (1 << (8 * _check_width(width))) - 1


def to_unsigned(value: int, width: int) -> int:
    """``value`` as an unsigned ``width``-byte number (two's complement)."""
    return _check_value(value) & mask(width)


def to_signed(value: int, width: int) -> int:
    """``value`` as a signed ``width``-byte number (two's complement)."""
    unsigned = to_unsigned(value, width)
    bits = 8 * width
    return unsigned - (1 << bits) if unsigned >> (bits - 1) else unsigned


def fits(value: int, width: int) -> bool:
    """Whether ``value`` can be written in ``width`` bytes, signed or unsigned."""
    _check_value(value)
    bits = 8 * _check_width(width)
    return -(1 << (bits - 1)) <= value < (1 << bits)


def member_value(value: int, width: int) -> int:
    """An enumeration member's value as the corpus keeps it, for a ``width``-byte enumeration.

    Binary Ninja may hand a negative member of a narrow enumeration back
    sign-extended to 64 bits (``0xfffffffffffffff0`` for ``-16`` in a 4-byte
    enumeration), which would never match a 4-byte operand.  The value is
    reduced to ``width`` bytes: a sign-extended one keeps its sign
    (``-16``), anything else is masked (``0xfffffff0`` stays as it is).
    """
    _check_value(value)
    _check_width(width)
    if width == 8:
        return to_signed(value, 8) if value < 0 else to_unsigned(value, 8)
    unsigned = to_unsigned(value, 8)
    bits = 8 * width
    if unsigned >> bits == (1 << (64 - bits)) - 1:
        return to_signed(unsigned & mask(width), width)
    return unsigned & mask(width)


def narrowest_width(value: int) -> int:
    """The smallest of 4 and 8 bytes that ``value`` fits in."""
    return 4 if fits(value, 4) else 8


def extended_low32(value: int) -> Optional[int]:
    """The low 32 bits of a 64-bit ``value`` that is a sign- or zero-extended 32-bit number, else None."""
    unsigned = to_unsigned(value, 8)
    high = unsigned >> 32
    low = unsigned & 0xFFFFFFFF
    if high == 0 or (high == 0xFFFFFFFF and low >> 31):
        return low
    return None


def matches(candidate: int, value: int, width: int) -> bool:
    """Whether the constant ``candidate`` names the ``width``-byte operand ``value``.

    Both sides are compared at ``width`` bytes; a candidate that does not
    fit in ``width`` bytes never matches.  For 8-byte operands that hold a
    sign- or zero-extended 32-bit value, every 32-bit candidate with the same
    low 32 bits matches too (see the module documentation).
    """
    _check_value(candidate)
    _check_value(value)
    _check_width(width)
    if fits(candidate, width) and to_unsigned(candidate, width) == to_unsigned(value, width):
        return True
    if width == 8 and fits(candidate, 4):
        low = extended_low32(value)
        return low is not None and to_unsigned(candidate, 4) == low
    return False


def lookup_keys(value: int, width: int) -> Tuple[int, ...]:
    """Index keys (``to_unsigned(candidate, 8)``) of every candidate that can match ``value`` at ``width``.

    The caller still filters the candidates found under these keys with
    :func:`matches`; the keys only narrow the search.
    """
    _check_value(value)
    _check_width(width)
    unsigned = to_unsigned(value, width)
    keys = {unsigned, to_unsigned(to_signed(unsigned, width), 8)}
    if width == 8:
        low = extended_low32(value)
        if low is not None:
            keys.add(low)
            keys.add(to_unsigned(to_signed(low, 4), 8))
    return tuple(sorted(keys))


def parse_int_text(text: str) -> int:
    """Parse a number as written in C or in a disassembly listing.

    Accepted: an optional sign, then decimal, ``0x`` hexadecimal, ``0o``
    octal, ``0b`` binary, C octal with a leading zero (``0755``) or
    hexadecimal with an ``h`` suffix (``80000002h``), optionally followed
    by C suffixes (``u``, ``l``, ``ll``, ``ul``, ``ull``, ``i64``).  The
    result must fit in 64 bits, signed or unsigned.
    """
    if not isinstance(text, str):
        raise TypeError(f"parse_int_text needs str, not {type(text).__name__}")
    stripped = text.strip()
    if not stripped:
        raise ParseError("no number given")
    if len(stripped) > MAX_TEXT:
        raise ParseError(f"number text longer than {MAX_TEXT} characters")
    match = _NUMBER.fullmatch(stripped)
    if match is None:
        raise ParseError(f"not a number: {stripped[:40]!r}")
    body = match.group("body")
    lowered = body.lower()
    try:
        if lowered.endswith("h"):  # first: 0bh and 0b1h are hexadecimal with the h suffix, not binary
            magnitude = int(lowered[:-1], 16)
        elif lowered.startswith("0x"):
            magnitude = int(lowered[2:], 16)
        elif lowered.startswith("0b"):
            magnitude = int(lowered[2:], 2)
        elif lowered.startswith("0o"):
            magnitude = int(lowered[2:], 8)
        elif len(lowered) > 1 and lowered.startswith("0"):
            if any(c in "89" for c in lowered):
                raise ParseError(f"invalid octal number {body!r}")
            magnitude = int(lowered, 8)
        else:
            magnitude = int(lowered, 10)
    except ValueError as exc:
        if isinstance(exc, ParseError):
            raise
        raise ParseError(f"not a number: {stripped[:40]!r}") from None
    value = -magnitude if match.group("sign") == "-" else magnitude
    if not in_range(value):
        raise ParseError(f"{stripped[:40]} does not fit in 64 bits")
    return value


def format_value(value: int, width: Optional[int] = None) -> str:
    """``value`` in hexadecimal: unsigned at ``width`` bytes when given, else with its sign."""
    _check_value(value)
    if width is not None:
        return f"{to_unsigned(value, width):#x}"
    return f"-{-value:#x}" if value < 0 else f"{value:#x}"
