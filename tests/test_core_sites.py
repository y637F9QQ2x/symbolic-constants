"""Operand numbering, memory marking, IL operands, matching, value counts and scans."""

from __future__ import annotations

import pytest

from symbolic_constants.core.errors import AnalysisCancelled, ParseError
from symbolic_constants.core.sites import (IL_NO_OPERAND, MAX_TOKENS, OperandSite, Token, distinct_values,
                                           integer_operands, match_sites, render, same_value, scan)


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
