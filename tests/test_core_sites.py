"""Operand numbering, memory marking, IL operands, matching, value counts and scans."""

from __future__ import annotations

from collections import Counter

import pytest

from symbolic_constants.core.errors import AnalysisCancelled, ParseError
from symbolic_constants.core.sites import (IL_NO_OPERAND, MAX_TOKENS, NUMERIC_KINDS, ILLine, OperandSite, Token,
                                           count_same_value, distinct_values, integer_operands, is_il_operand,
                                           match_sites, render, same_value, scan, split_il_line, token_width)
from symbolic_constants.core.values import to_unsigned


def t(kind, text="", value=0, size=0, operand=IL_NO_OPERAND, address=0):
    return Token(kind, text, value, size, operand, address)


def mov(value, size=4):
    return [t("text", "mov "), t("text", "eax"), t("separator", ", "), t("integer", hex(value), value, size)]


def test_operand_index_counts_separators():
    tokens = [t("text", "enter "), t("integer", "0x10", 0x10, 2), t("separator", ", "), t("integer", "0x0", 0, 1)]
    sites = integer_operands(0x401000, tokens)
    assert sites == (OperandSite(0x401000, 0, 0x10, 2, "0x10"), OperandSite(0x401000, 1, 0, 1, "0x0"))
    assert render(tokens) == "enter 0x10, 0x0"


def test_memory_displacements_are_marked_and_branch_targets_skipped():
    tokens = [t("text", "cmp "), t("begin_memory", "["), t("text", "rbp"), t("integer", "-0x8", 2 ** 64 - 8, 8),
              t("end_memory", "]"), t("separator", ", "), t("integer", "0x5", 5, 4), t("end_memory", "]"),
              t("code_relative", "0x401000", 0x401000, 8)]
    sites = integer_operands(0x1000, tokens)
    assert [(s.operand, s.value, s.memory) for s in sites] == [(0, 2 ** 64 - 8, True), (1, 5, False)]


def test_unknown_sizes_fall_back_to_address_size_or_four():
    tokens = [t("possible_address", "0x404000", 0x404000), t("separator", ","), t("integer", "1", 1)]
    sites = integer_operands(0, tokens, address_size=8)
    assert [s.width for s in sites] == [8, 4]
    assert [s.width for s in integer_operands(0, tokens, default_width=2, address_size=3)] == [2, 2]


def test_il_tokens_use_their_own_operand_and_address():
    tokens = [t("text", "RegOpenKeyExW("), t("integer", "0x80000002", 0x80000002, 8, 1, 0x1400010A0),
              t("text", ", "), t("integer", "0", 0, 4, IL_NO_OPERAND, 0x1400010A5), t("integer", "1", 1, 4, 2, 0)]
    sites = integer_operands(0x1400010B0, tokens, il=True)
    assert sites == (OperandSite(0x1400010A0, 1, 0x80000002, 8, "0x80000002"),)


@pytest.mark.parametrize("bad", [
    lambda: Token("bogus", ""), lambda: Token("text", 5), lambda: Token("text", "x" * 1025),
    lambda: Token("integer", "1", 1 << 64), lambda: Token("integer", "1", True), lambda: Token("integer", "1", 1, -1),
    lambda: Token("integer", "1", 1, 4, -1), lambda: Token("integer", "1", 1, 4, 0, 1 << 64),
])
def test_token_validation(bad):
    with pytest.raises(ParseError):
        bad()


def test_token_list_validation():
    with pytest.raises(ParseError):
        integer_operands(0, "text")
    with pytest.raises(ParseError):
        integer_operands(0, 5)
    with pytest.raises(ParseError):
        integer_operands(0, ["not a token"])
    with pytest.raises(ParseError):
        integer_operands(0, [t("text", "x")] * (MAX_TOKENS + 1))
    with pytest.raises(ParseError):
        integer_operands(-1, [])
    with pytest.raises(ValueError):
        integer_operands(0, [], default_width=3)
    assert len(integer_operands(0, [t("integer", "1", 1)] * MAX_TOKENS)) == MAX_TOKENS


def test_match_sites_dedupes_and_respects_memory():
    sites = [OperandSite(1, 1, 0xFFFFFFFF80000002, 8, "x"), OperandSite(1, 1, 0xFFFFFFFF80000002, 8, "x"),
             OperandSite(2, 0, 0x80000002, 4, "y"), OperandSite(3, 0, 0x80000002, 4, "z", True),
             OperandSite(4, 0, 0x1180000002, 8, "w")]
    assert [s.address for s in match_sites(sites, -2147483646)] == [1, 2]
    assert [s.address for s in match_sites(sites, -2147483646, include_memory=True)] == [1, 2, 3]


def test_distinct_values_most_frequent_first():
    sites = [OperandSite(i, 0, 5, 4, "5") for i in range(3)] + [OperandSite(9, 0, 1, 4, "1"),
                                                               OperandSite(8, 0, 7, 4, "7", True),
                                                               OperandSite(7, 0, 5, 8, "5")]
    assert distinct_values(sites) == ((5, 4, 3), (1, 4, 1), (5, 8, 1))
    assert distinct_values(sites, 1) == ((5, 4, 3),) and distinct_values(sites, -1) == ()


def test_scan_matches_caps_and_cancels():
    lines = [(0x1000 + 5 * i, mov(i % 3)) for i in range(600)]
    result = scan(lines, 1)
    assert len(result.sites) == 200 and not result.truncated and result.seen == 600
    assert scan(lines, None, max_sites=10).truncated
    within = scan(lines, None, in_range_check=lambda a: a < 0x1000 + 50)
    assert len(within.sites) == 10
    with pytest.raises(AnalysisCancelled):
        scan(lines, 1, should_cancel=lambda: True)
    broken = [(0x10, ["junk"]), (0x20, mov(1))]
    assert [s.address for s in scan(broken, 1).sites] == [0x20]
    memory = [(0x30, [t("begin_memory", "["), t("integer", "1", 1, 4), t("end_memory", "]")])]
    assert scan(memory, 1).sites == () and len(scan(memory, 1, include_memory=True).sites) == 1
    duplicate = [(0x40, mov(1)), (0x40, mov(1))]
    assert len(scan(duplicate, 1).sites) == 1


def test_distinct_values_compare_at_the_operand_width():
    """Binary Ninja gives a 4-byte -1 the token value 0xffffffffffffffff: it is the same 4-byte value as 0xffffffff."""
    sites = [OperandSite(1, 1, 0xFFFFFFFFFFFFFFFF, 4, "0xffffffff"), OperandSite(2, 1, 0xFFFFFFFF, 4, "0xffffffff"),
             OperandSite(3, 0, 0xFFFFFFFF80000002, 4, "0x80000002"), OperandSite(4, 0, 0x80000002, 4, "0x80000002"),
             OperandSite(5, 0, 0xFFFFFFFFFFFFFFFF, 8, "-1")]
    assert distinct_values(sites) == ((0x80000002, 4, 2), (0xFFFFFFFF, 4, 2), ((1 << 64) - 1, 8, 1))


def test_same_value_compares_at_the_narrower_width():
    wide = OperandSite(1, 1, 0xFFFFFFFF80000002, 8, "x")
    assert same_value(OperandSite(1, 0, 0x80000002, 4, "y"), wide)
    assert same_value(OperandSite(1, 0, 0xFFFFFFFF80000002, 4, "y"), wide)
    assert not same_value(OperandSite(1, 0, 0x80000003, 4, "y"), wide)
    assert same_value(OperandSite(1, 0, 0x102, 1, "y"), OperandSite(1, 0, 2, 4, "z"))


def test_same_value_needs_the_wider_operand_to_extend_the_narrower_one():
    """Equal low bytes are not enough across widths, as for count_same_value: 2 is not 0x80000002."""
    def site(value, width):
        return OperandSite(1, 0, value, width, "x")

    assert not same_value(site(2, 1), site(0x80000002, 4)) and not same_value(site(0x80000002, 4), site(2, 1))
    assert not same_value(site(0x80000002, 4), site(0x180000002, 8))
    assert not same_value(site(0x82, 1), site(0xFF82, 4)) and not same_value(site(0x82, 2), site(0x7F82, 4))
    assert not same_value(site(0x0102, 2), site(0x02, 1))
    # the zero and the sign extensions are the same value, whichever side is the wider one
    assert same_value(site(0x82, 1), site(0xFFFFFF82, 4)) and same_value(site(0x82, 1), site(0x82, 4))
    assert same_value(site(0xFFFFFFFF80000002, 8), site(0x80000002, 4))
    assert same_value(site(0x80000002, 8), site(0x80000002, 4))
    assert same_value(site(0xFFFF, 2), site(0xFFFFFFFFFFFFFFFF, 8))
    # one width: compared at that width (a token may carry the sign-extended 64-bit value)
    assert same_value(site(0xFFFFFFFFFFFFFFFF, 4), site(0xFFFFFFFF, 4))


@pytest.mark.parametrize("value, address_size, width", [
    (0x100000000, 8, 8),  # AArch64 `mov x0, #0x100000000`: the token has no size
    (0xFFFFFFFFFFFFFFFF, 8, 8),  # AArch64 `mov x0, #-1`
    (0xFFFFFFFFFFFFFFFF, 4, 4),  # a 32-bit target stays at 4 bytes
    (0x10, 8, 4),
    (0xFFFFFFFF, 8, 4),
    (-1, 8, 4),
    (0x100000000, 3, 4),  # no usable address size: the default width
])
def test_integer_tokens_without_a_size_keep_values_wider_than_the_default(value, address_size, width):
    token = t("integer", "#" + hex(value), value, 0)
    (site,) = integer_operands(0x1000, [t("text", "mov x0, "), token], address_size=address_size)
    assert (site.value, site.width) == (value, width) and token_width(token, 4, address_size) == width
    assert token_width(t("integer", "#0x10", 0x10, 2), 4, 8) == 2  # a size given by the architecture wins


def test_a_scan_names_a_64_bit_immediate_without_a_size_only_at_64_bits():
    lines = [(0x1000, [t("text", "mov x0, "), t("integer", "#0x100000000", 0x100000000, 0)]),
             (0x1004, [t("text", "mov x0, "), t("integer", "#0x0", 0, 0)])]
    assert [(s.address, s.width) for s in scan(lines, 0x100000000).sites] == [(0x1000, 8)]
    assert [s.address for s in scan(lines, 0).sites] == [0x1004]  # 0x100000000 is not 0 cut to 32 bits


def test_count_same_value_compares_at_the_narrower_width():
    constants = [(0x80000002, 4), (0xFFFFFFFF80000002, 8), (0x18, 4), (0x80000002, 0), (0x80000003, 4)]
    assert count_same_value(constants, 0xFFFFFFFF80000002, 8) == 2
    assert count_same_value(constants, 0x80000002, 4) == 3
    assert count_same_value(constants, 0x18, 4) == 1 and count_same_value([], 1, 4) == 0


def test_count_same_value_needs_the_wider_value_to_extend_the_narrower_one():
    """Equal low bytes are not enough across widths: the wider value must zero- or sign-extend the narrower one."""
    assert count_same_value({(2, 1): 1, (2, 2): 1}, 0x80000002, 4) == 0  # 2 is not 0x80000002
    assert count_same_value({(0x102, 4): 1}, 2, 1) == 0  # 0x102 is not a byte 2
    assert count_same_value({(0x180000002, 8): 1}, 0x80000002, 4) == 0
    assert count_same_value({(0x7FFFFFFF80000002, 8): 1}, 0x80000002, 4) == 0
    assert count_same_value([(0x80000002, 4)], 0x180000002, 8) == 0 and count_same_value([(2, 1)], 0x102, 4) == 0
    # sign and zero extensions hold the value, whichever side is the wider one
    assert count_same_value({(0xFFFFFFFF80000002, 8): 1}, 0x80000002, 4) == 1
    assert count_same_value({(0x80000002, 8): 1}, 0x80000002, 4) == 1
    assert count_same_value({(0xFF, 1): 1}, -1, 4) == 1 and count_same_value({(0xFFFF, 2): 1}, -1, 8) == 1
    assert count_same_value({(0xFFFFFFFFFFFFFFFF, 4): 1}, 0xFF, 1) == 1  # a 4-byte -1 as its unsigned 64-bit key
    assert count_same_value([(0x80000002, 4)], 0xFFFFFFFF80000002, 8) == 1
    assert count_same_value([(0x80000002, 4)], 0x80000002, 8) == 1 and count_same_value([(2, 1)], 2, 4) == 1
    assert count_same_value([(0x82, 1)], 0xFFFFFF82, 4) == 1 and count_same_value([(0x82, 1)], 0x82, 4) == 1
    assert count_same_value([(0x82, 1)], 0xFF82, 4) == 0  # neither the zero nor the sign extension of 0x82
    with pytest.raises(ValueError):
        count_same_value([], 1, 3)
    with pytest.raises(ValueError):
        count_same_value([], 1, True)


def test_count_same_value_weights_a_mapping_by_its_counts():
    """A Counter of (value, width) counts every constant it aggregated, however many there are."""
    constants = Counter({(0x80000002, 4): 5000, (0xFFFFFFFF80000002, 8): 7, (0x18, 4): 3, (0x80000002, 0): 2,
                         (0x80000003, 4): 0})
    assert count_same_value(constants, 0xFFFFFFFF80000002, 8) == 5000 + 7
    assert count_same_value(constants, 0x80000002, 4) == 5000 + 7 + 2
    assert count_same_value(constants, 0x80000003, 4) == 0 and count_same_value(Counter(), 1, 4) == 0
    assert count_same_value({(0x18, 4): 3}, 0x18, 4) == 3  # any mapping, not only a Counter
    for bad in (-1, 1.5, True, None):
        with pytest.raises(ValueError):
            count_same_value({(0x18, 4): bad}, 0x18, 4)


# --------------------------------------------------------------------------- IL lines: sites and loose constants


def _every_il_token():
    """Every token shape an IL line can hold: each kind, with and without an operand index and an address."""
    for kind in ("integer", "possible_address", "code_relative", "separator", "begin_memory", "end_memory", "text"):
        for operand in (IL_NO_OPERAND, 0, 1, 0xFFFFFFFE):
            for address in (0, 0x401000):
                for value, size in ((0x80000002, 4), (0xFFFFFFFF80000002, 8), (0x80000002, 0), (0, 0)):
                    yield t(kind, hex(value), value, size, operand, address)


def test_split_il_line_puts_every_numeric_token_in_exactly_one_group():
    """The not-displayable count and the IL sites are exact complements: no integer or possible-address token of an
    IL line (with or without an operand index, at address zero or not) is neither offered nor counted."""
    tokens = list(_every_il_token())
    numeric = [token for token in tokens if token.kind in NUMERIC_KINDS]
    assert len(numeric) == 2 * 4 * 2 * 4
    for start in range(0, len(tokens), MAX_TOKENS):
        line = tokens[start:start + MAX_TOKENS]
        split = split_il_line(line, 4, 8)
        assert split.sites == integer_operands(0x1000, line, 4, 8, il=True)
        expected_sites = [token for token in line if is_il_operand(token)]
        expected_loose = [token for token in line if token.kind in NUMERIC_KINDS and not is_il_operand(token)]
        assert [(s.address, s.operand, s.value) for s in split.sites] == [(k.address, k.operand, k.value)
                                                                          for k in expected_sites]
        assert split.loose == tuple((to_unsigned(k.value, 8), token_width(k, 4, 8)) for k in expected_loose)
        assert len(split.sites) + len(split.loose) == sum(token.kind in NUMERIC_KINDS for token in line)
    for token in tokens:
        assert is_il_operand(token) == (token.kind in NUMERIC_KINDS and token.operand != IL_NO_OPERAND
                                        and token.address != 0)
        assert not is_il_operand(token) or token.kind in NUMERIC_KINDS  # a branch target is never a site


def test_split_il_line_counts_the_two_shapes_the_old_count_missed():
    """A possible address without an operand index (an unsymbolized pointer constant) and an integer with an operand
    index at address zero are loose constants, not sites."""
    line = [t("text", "x = "), t("possible_address", "0x80000002", 0x80000002, 0),
            t("text", " + "), t("integer", "0x80000002", 0x80000002, 4, 1, 0),
            t("text", " + "), t("integer", "0x80000002", 0x80000002, 4, 2, 0x401000)]
    split = split_il_line(line, 4, 8)
    assert split.loose == ((0x80000002, 8), (0x80000002, 4))
    assert [(s.address, s.operand) for s in split.sites] == [(0x401000, 2)]
    assert count_same_value(split.loose, 0x80000002, 4) == 2  # the 8-byte pointer is the zero extension
    assert count_same_value(split.loose, 0x180000002, 8) == 0 and count_same_value(split.loose, 2, 1) == 0


def test_split_il_line_validates_like_integer_operands():
    with pytest.raises(ParseError):
        split_il_line([t("text", "x")] * (MAX_TOKENS + 1))
    with pytest.raises(ParseError):
        split_il_line(["not a token"])
    with pytest.raises(ValueError):
        split_il_line([], default_width=3)
    assert split_il_line([]) == ILLine((), ())


def test_scan_counts_the_lines_it_could_not_use():
    lines = [(0x10, ["junk"]), (0x20, mov(1)), (-1, mov(1)), (0x30, ["junk"])]
    result = scan(lines, 1)
    assert [s.address for s in result.sites] == [0x20] and result.skipped == 3
    assert scan(lines, 1, in_range_check=lambda a: a == 0x10).skipped == 1  # only lines within range count
    assert scan([(0x20, mov(1))], 1).skipped == 0


def test_a_width_that_depends_on_an_address_size_that_could_not_be_read_is_never_guessed():
    """``address_size`` None: a token whose width is the address size raises; one with its own size, or a value
    that fits the default width, does not depend on it."""
    for token in (t("possible_address", "0x401000", 0x401000, 0), t("integer", "#0x100000000", 0x100000000, 0)):
        with pytest.raises(ParseError, match="could not be read"):
            token_width(token, 4, None)
    assert token_width(t("possible_address", "0x401000", 0x401000, 8), 4, None) == 8
    assert token_width(t("integer", "#0x10", 0x10, 0), 4, None) == 4
    lines = [(0x1000, [t("text", "mov x0, "), t("integer", "#0x100000000", 0x100000000, 0)]),
             (0x1004, [t("text", "mov w0, "), t("integer", "#0x10", 0x10, 0)])]
    result = scan(lines, None, address_size=None)
    assert [site.address for site in result.sites] == [0x1004] and result.skipped == 1


def test_a_line_read_in_part_and_unusable_counts_once():
    """One verdict per line: a partial line counts once, and so does one that is partial and also unusable."""
    lines = [(0x10, mov(1), True), (0x20, ["junk"], True), (0x30, mov(1), False), (0x40, ["junk"])]
    result = scan(lines, 1)
    assert [s.address for s in result.sites] == [0x10, 0x30] and result.skipped == 3
    assert scan([(0x10, mov(1), True)], 1, in_range_check=lambda a: a != 0x10).skipped == 0  # out of range
