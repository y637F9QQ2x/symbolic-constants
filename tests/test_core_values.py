"""Widths, two's complement, matching (with 32-bit extension) and number parsing."""

from __future__ import annotations

import pytest

from symbolic_constants.core.errors import ParseError
from symbolic_constants.core.values import (extended_low32, fits, format_value, in_range, lookup_keys, mask, matches,
                                            member_value, narrowest_width, parse_int_text, to_signed, to_unsigned)

HKLM = -2147483646  # HKEY_LOCAL_MACHINE as win32metadata stores it (a signed 32-bit value)
ACCESS_DENIED = -1073741790  # STATUS_ACCESS_DENIED


def test_masks_and_two_complement_views():
    assert [mask(w) for w in (1, 2, 4, 8)] == [0xFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF]
    assert to_unsigned(-1, 4) == 0xFFFFFFFF and to_signed(0xFFFFFFFF, 4) == -1
    assert to_signed(0x7F, 1) == 127 and to_signed(0x80, 1) == -128 and to_unsigned(0x1FF, 1) == 0xFF
    for bad in (0, 3, 16, True, "4"):
        with pytest.raises(ValueError):
            mask(bad)
    with pytest.raises(TypeError):
        to_unsigned(1.0, 4)
    with pytest.raises(TypeError):
        to_unsigned(True, 4)


def test_fits_and_range():
    assert fits(-128, 1) and fits(255, 1) and not fits(256, 1) and not fits(-129, 1)
    assert fits(-(1 << 63), 8) and fits((1 << 64) - 1, 8) and not fits(1 << 64, 8)
    assert in_range(-(1 << 63)) and in_range((1 << 64) - 1) and not in_range(1 << 64) and not in_range(True)
    assert not in_range("1") and narrowest_width(0xFFFFFFFF) == 4 and narrowest_width(1 << 32) == 8
    assert narrowest_width(-1) == 4


@pytest.mark.parametrize("candidate, value, width, expected", [
    (HKLM, 0x80000002, 4, True),
    (HKLM, 0xFFFFFFFF80000002, 8, True),
    (HKLM, 0x0000000080000002, 8, True),
    (0x80000002, 0xFFFFFFFF80000002, 8, True),
    (ACCESS_DENIED, 0xFFFFFFFFC0000022, 8, True),
    (ACCESS_DENIED, 0xC0000022, 4, True),
    (-1, 0xFF, 1, True),
    (-1, 0xFFFF, 2, True),
    (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 8, True),
    (0x105, 0x05, 1, False),
    (5, 5, 1, True),
    (0x180000002, 0x80000002, 4, False),
    (0xFFFFFFFF80000002, 0x80000002, 4, False),
    (HKLM, 0x1180000002, 8, False),
    (1 << 40, 1 << 40, 8, True),
    (0x80000002, 0x7FFFFFFF80000002, 8, False),
])
def test_matching_at_the_operand_width(candidate, value, width, expected):
    assert matches(candidate, value, width) is expected
    if expected:
        keys = lookup_keys(value, width)
        assert to_unsigned(candidate, 8) in keys or to_unsigned(candidate, 4) in keys


def test_extended_low32():
    assert extended_low32(0xFFFFFFFF80000002) == 0x80000002
    assert extended_low32(0x80000002) == 0x80000002
    assert extended_low32(0xFFFFFFFF00000002) is None
    assert extended_low32(0x100000000) is None
    assert extended_low32(-2) == 0xFFFFFFFE


def test_lookup_keys_cover_signed_and_unsigned_spellings():
    assert set(lookup_keys(0xFF, 1)) == {0xFF, 0xFFFFFFFFFFFFFFFF}
    assert set(lookup_keys(5, 4)) == {5}
    assert set(lookup_keys(0xFFFFFFFF80000002, 8)) == {0xFFFFFFFF80000002, 0x80000002}
    assert set(lookup_keys(1 << 40, 8)) == {1 << 40}


@pytest.mark.parametrize("text, value", [
    ("0", 0), ("42", 42), ("-1", -1), ("+7", 7), ("0x80000002", 0x80000002), ("0X1f", 31), ("0b101", 5),
    ("0o17", 15), ("017", 15), ("80000002h", 0x80000002), ("0FFh", 255), ("0xFFFFFFFFUL", 0xFFFFFFFF),
    ("10u", 10), ("10LL", 10), ("0x10i64", 16), ("  12  ", 12), ("- 5", -5), ("18446744073709551615", (1 << 64) - 1),
    ("-9223372036854775808", -(1 << 63)), ("0bh", 0xB), ("0B1h", 0xB1),
])
def test_parse_int_text(text, value):
    assert parse_int_text(text) == value


@pytest.mark.parametrize("text", ["", "   ", "x", "0x", "1.5", "08", "0b2", "18446744073709551616",
                                  "-9223372036854775809", "1uu", "9" * 200, "0x-1", "--1"])
def test_parse_int_text_rejects(text):
    with pytest.raises(ParseError):
        parse_int_text(text)


def test_parse_int_text_needs_text():
    with pytest.raises(TypeError):
        parse_int_text(5)


def test_format_value():
    assert format_value(-1) == "-0x1" and format_value(255) == "0xff"
    assert format_value(-1, 4) == "0xffffffff" and format_value(HKLM, 8) == "0xffffffff80000002"


@pytest.mark.parametrize("value, width, expected", [
    (0xFFFFFFFFFFFFFFF0, 4, -16), (-16, 4, -16), (0xFFFFFFF0, 4, 0xFFFFFFF0), (5, 4, 5), (0xFF, 1, 0xFF),
    (0xFFFFFFFFFFFFFF80, 1, -128), (0x1180000002, 4, 0x80000002), (0xFFFFFFFF80000002, 4, -2147483646),
    (-1, 8, -1), ((1 << 64) - 1, 8, (1 << 64) - 1), (0xFFFF8000, 2, 0x8000), (1 << 70, 8, 0),
])
def test_member_value_reduces_to_the_enumeration_width(value, width, expected):
    assert member_value(value, width) == expected
    assert matches(member_value(value, width), value & ((1 << (8 * width)) - 1), width)


def test_member_value_needs_a_width():
    with pytest.raises(ValueError):
        member_value(1, 3)
    with pytest.raises(TypeError):
        member_value("1", 4)
