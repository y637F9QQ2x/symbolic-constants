"""The #define reader, macro expansion and the C integer constant evaluator."""

from __future__ import annotations

import pytest

from symbolic_constants.core import defines
from symbolic_constants.core.defines import (MacroTable, decode_header, group_families, logical_lines, parse_defines,
                                             sanitize_family)
from symbolic_constants.core.errors import AnalysisCancelled, LimitError, ParseError

import headers


def values(raw: bytes, model: str = "LLP64", **kwargs) -> dict:
    return dict(parse_defines(raw, model, **kwargs).constants)


def one(expression: str, model: str = "LLP64"):
    result = parse_defines(f"#define VALUE_UNDER_TEST {expression}\n".encode(), model)
    return dict(result.constants).get("VALUE_UNDER_TEST"), result


# --------------------------------------------------------------------------- literals


@pytest.mark.parametrize("text, value", [
    ("0", 0), ("42", 42), ("0x2A", 42), ("052", 42), ("0b101010", 42), ("42u", 42), ("42UL", 42), ("42ll", 42),
    ("42LLU", 42), ("0x2ai64", 42), ("0x" + "0" * 100 + "2a", 42), ("0b" + "1" * 64, (1 << 64) - 1), ("0x2Aui64", 42), ("1'000", 1000), ("2147483647", 2147483647),
    ("2147483648", 2147483648), ("0x80000000", 0x80000000), ("0xFFFFFFFFFFFFFFFF", (1 << 64) - 1),
    ("18446744073709551615", (1 << 64) - 1), ("0x8000000000000000LL", 1 << 63), ("'A'", 65), ("'\\n'", 10),
    ("'\\x41'", 65), ("'\\101'", 65), ("'\\0'", 0), ("'AB'", 0x4142), ("'ABCD'", 0x41424344), ("L'A'", 65),
    ("'\\u0041'", 65), ("'\\''", 39), ("'\\e'", 27),
])
def test_integer_literals(text, value):
    assert one(text)[0] == value


@pytest.mark.parametrize("text, reason", [
    ("1.5", defines.FLOATING), ("1e5", defines.FLOATING), ("0x1p3", defines.FLOATING), (".5", defines.FLOATING),
    ("08", defines.BAD_NUMBER), ("12abc", defines.BAD_NUMBER), ("1uu", defines.BAD_NUMBER),
    ("18446744073709551616", defines.OUT_OF_RANGE), ("9" * 5000, defines.OUT_OF_RANGE),
    ("0x" + "f" * 65, defines.OUT_OF_RANGE), ("''", defines.BAD_NUMBER), ("'ABCDE'", defines.BAD_NUMBER),
    ("'\\q'", defines.BAD_NUMBER), ("'\\x'", defines.BAD_NUMBER), ("'\\u12'", defines.BAD_NUMBER),
    ('"text"', defines.NOT_INTEGER), ("sizeof(int)", defines.SIZEOF), ("UNKNOWN_NAME", defines.UNKNOWN),
])
def test_unusable_literals_are_skipped_with_a_reason(text, reason):
    value, result = one(text)
    assert value is None and result.skipped == {reason: 1}
    assert result.unresolved_examples == (("VALUE_UNDER_TEST", reason),)


def test_literal_types_follow_the_data_model():
    # 0xFFFFFFFF is unsigned int, so ~ keeps 32 bits; 0xFFFFFFFFL is unsigned long under LLP64 but long under LP64.
    assert one("~0xFFFFFFFF")[0] == 0
    assert one("-0xFFFFFFFFL", "LLP64")[0] == 1
    assert one("-0xFFFFFFFFL", "LP64")[0] == -0xFFFFFFFF
    assert one("-1UL", "LP64")[0] == (1 << 64) - 1 and one("-1UL", "LLP64")[0] == 0xFFFFFFFF
    assert one("-2147483648")[0] == -2147483648
    assert one("-1L")[0] == -1 and one("0x80000000L", "LLP64")[0] == 0x80000000


# --------------------------------------------------------------------------- operators


@pytest.mark.parametrize("expression, value", [
    ("1 + 2 * 3", 7), ("(1 + 2) * 3", 9), ("10 - 4 - 3", 3), ("100 / 10 / 5", 2), ("7 % 4", 3), ("-7 / 2", -3),
    ("-7 % 2", -1), ("7 / -2", -3), ("1 << 4", 16), ("256 >> 4", 16), ("-16 >> 2", -4), ("1 < 2", 1),
    ("2 <= 1", 0), ("3 > 2", 1), ("3 >= 4", 0), ("5 == 5", 1), ("5 != 5", 0), ("6 & 3", 2), ("6 ^ 3", 5),
    ("6 | 3", 7), ("1 && 0", 0), ("1 || 0", 1), ("0 || 0", 0), ("2 && 3", 1), ("!0", 1), ("!5", 0), ("~0", -1),
    ("-(-5)", 5), ("+5", 5), ("1 ? 2 : 3", 2), ("0 ? 2 : 3", 3), ("1 ? 0 ? 4 : 5 : 6", 5),
    ("1 | 2 ^ 3 & 4", 3), ("1 + 2 << 3", 24), ("1 < 2 == 1", 1), ("0 && (1 / 0)", 0), ("1 || (1 / 0)", 1),
    ("1 ? 5 : 1 / 0", 5), ("0 ? 1 / 0 : 7", 7), ("0 && (1 << 99)", 0), ("(1 << 31)", -2147483648),
    ("1u << 31", 0x80000000), ("1 << 40", 1 << 40), ("0xFFFFFFFFu + 1", 0), ("-1 < 0u", 0), ("-1L < 0u", 0),
    ("(unsigned char)0x1FF", 0xFF), ("(signed char)0xFF", -1), ("(short)0x18000", -32768),
    ("(unsigned long long)-1", (1 << 64) - 1), ("(long)-1", -1), ("(unsigned)-1", 0xFFFFFFFF), ("(_Bool)2", 1),
    ("(__int64)-1", -1), ("(const DWORD)-1", 0xFFFFFFFF), ("(DWORD)(-1)", 0xFFFFFFFF), ("(BYTE)0x1234", 0x34),
    ("(LONG)0x80000002", -2147483646), ("(MYSTERY_T)5", 5), ("(MYSTERY_T)-5", -5),
])
def test_operators_and_precedence(expression, value):
    assert one(expression)[0] == value


@pytest.mark.parametrize("expression, reason", [
    ("1 / 0", defines.DIVISION), ("1 % 0", defines.DIVISION), ("1 << 64", defines.SHIFT), ("1 >> -1", defines.SHIFT),
    ("(1 + 2", defines.SYNTAX), ("1 +", defines.SYNTAX), ("1 2", defines.SYNTAX), ("( )", defines.SYNTAX),
    ("1 ? 2", defines.SYNTAX), ("a = 1", defines.UNKNOWN), ("1, 2", defines.SYNTAX), ("(void)1", defines.BAD_CAST),
    ("(void (*)(int))-1", defines.BAD_CAST), ("(float)1", defines.FLOATING), ("@", defines.SYNTAX),
    ("{1}", defines.SYNTAX), ("(" * 70 + "1" + ")" * 70, defines.TOO_DEEP), ("~" * 70 + "1", defines.TOO_DEEP), ("--1", defines.SYNTAX),
    ("(UNKNOWN_T)", defines.UNKNOWN), ("(A B C) 1", defines.UNKNOWN), ("(WM_USER) + 1", defines.UNKNOWN),
    ("(BASE_VALUE) - 4", defines.UNKNOWN),
])
def test_bad_expressions(expression, reason):
    value, result = one(expression)
    assert value is None and reason in result.skipped, result.skipped


def test_casts_per_data_model():
    raw = headers.registry_style()
    llp64, ilp32, lp64 = values(raw, "LLP64"), values(raw, "ILP32"), values(raw, "LP64")
    assert llp64["HKEY_LOCAL_MACHINE"] == 0xFFFFFFFF80000002
    assert llp64["HKEY_CLASSES_ROOT"] == 0xFFFFFFFF80000000
    assert ilp32["HKEY_LOCAL_MACHINE"] == 0x80000002 and lp64["HKEY_LOCAL_MACHINE"] == 0xFFFFFFFF80000002
    assert llp64["INVALID_HANDLE_VALUE"] == (1 << 64) - 1 and ilp32["INVALID_HANDLE_VALUE"] == 0xFFFFFFFF
    assert llp64["INFINITE"] == 0xFFFFFFFF
    model = headers.data_model_style()
    assert values(model, "LP64")["ALL_LONG_BITS"] == (1 << 64) - 1
    assert values(model, "LLP64")["ALL_LONG_BITS"] == 0xFFFFFFFF
    assert values(model, "LP64")["MINUS_ONE_LONG"] == -1
    assert values(model, "ILP32")["POINTER_MINUS_ONE"] == 0xFFFFFFFF
    assert values(model, "LP64")["POINTER_MINUS_ONE"] == (1 << 64) - 1
    assert values(model, "LP64")["LONG_SHIFT"] == 1 << 40
    assert values(model, "ILP32")["LONG_SHIFT"] == 1 << 40  # widened rather than lost
    assert values(model, "ILP32")["FIXED_64"] == (1 << 64) - 1
    with pytest.raises(ValueError):
        parse_defines(b"", "LP32")


# --------------------------------------------------------------------------- macros


def test_status_style_header():
    result = parse_defines(headers.ntstatus_style(), "LLP64")
    found = dict(result.constants)
    assert found == {"STATUS_ACCESS_DENIED": -1073741790, "STATUS_FATAL_APP_EXIT": 0x40000015, "STATUS_SUCCESS": 0}
    assert result.skipped == {defines.RESERVED: 1} and result.families == {"STATUS": tuple(result.constants)}
    assert result.lines == 6 and result.definitions == 4 and not result.empty


def test_function_like_macros_expand():
    found = values(headers.winerror_style())
    assert found["E_FAIL"] == -2147467259 and found["E_ACCESSDENIED"] == -2147024891 and found["S_OK"] == 0
    assert found["MY_ERROR"] == -2147024891
    ioctls = values(headers.ctl_code_style())
    assert ioctls["IOCTL_SAMPLE_READ"] == 0x226000 and ioctls["IOCTL_SAMPLE_RAW"] == 0x222007
    assert ioctls["FILE_READ_ACCESS"] == 1


def test_recursive_and_malformed_macros_end_as_reasons():
    result = parse_defines(headers.recursive_and_malformed(), "LP64")
    found = dict(result.constants)
    assert found == {"GOOD": 42}
    skipped = result.skipped
    assert skipped[defines.UNKNOWN] == 3  # SELF, PING, PONG
    assert skipped[defines.HASH_OPERATOR] == 1 and skipped[defines.VARIADIC] == 1
    assert skipped[defines.SYNTAX] == 1 and skipped[defines.NO_VALUE] == 1
    assert skipped[defines.MALFORMED] == 4 and skipped[defines.FUNCTION_LIKE] == 3
    examples = dict(result.unresolved_examples)
    assert examples["PING"] == defines.UNKNOWN and examples["USES_PASTE"] == defines.HASH_OPERATOR


def test_expansion_limits():
    chain = "".join(f"#define L{i} L{i + 1}\n" for i in range(80)) + "#define L80 1\n"
    assert defines.TOO_DEEP in parse_defines(chain.encode(), "LP64").skipped
    doubling = "".join(f"#define D{i} (D{i + 1} + D{i + 1})\n" for i in range(20)) + "#define D20 1\n"
    result = parse_defines(doubling.encode(), "LP64")
    assert defines.TOO_LARGE in result.skipped and dict(result.constants)["D12"] == 256
    wide = "#define WIDE " + " + ".join(["1"] * 600) + "\n"
    assert parse_defines(wide.encode(), "LP64").skipped == {defines.TOO_LONG: 1}
    nested = "#define F(x) x\n#define DEEP " + "F(" * 70 + "1" + ")" * 70 + "\n"
    assert defines.TOO_DEEP in parse_defines(nested.encode(), "LP64").skipped
    unclosed = "#define F(x) x\n#define OPEN F(1\n"
    assert parse_defines(unclosed.encode(), "LP64").skipped.get(defines.SYNTAX) == 1
    arity = "#define F(x, y) x\n#define WRONG F(1)\n#define NOARGS() 7\n#define CALL NOARGS()\n"
    found = parse_defines(arity.encode(), "LP64")
    assert dict(found.constants) == {"CALL": 7} and found.skipped[defines.SYNTAX] == 1


def test_function_like_name_without_arguments_and_object_like_feeding_a_call():
    raw = b"#define F(x) (x + 1)\n#define G F\n#define USE G(2)\n#define BARE F\n#define PAREN (F)(3)\n"
    found = parse_defines(raw, "LP64")
    assert dict(found.constants)["USE"] == 3
    assert dict(found.unresolved_examples)["BARE"] == defines.UNKNOWN


def test_work_budget_stops_further_evaluation(monkeypatch):
    monkeypatch.setattr(defines, "WORK_BUDGET", 50)
    raw = "".join(f"#define N{i} ({i} + 1)\n" for i in range(40)).encode()
    result = parse_defines(raw, "LP64")
    assert result.skipped[defines.WORK_LIMIT] > 0 and len(result.constants) < 40


def test_first_definition_wins_and_conflicts_are_counted():
    raw = b"#if A\n#define X 1\n#else\n#define X 2\n#endif\n#define X 1\n#define Y 5\n#define Y 5\n"
    result = parse_defines(raw, "LP64")
    assert dict(result.constants) == {"X": 1, "Y": 5} and result.conflicts == 1 and result.conflict_examples == ("X",)


def test_undef_allows_a_new_definition():
    raw = b"#define X 1\n#undef X\n#define X 2\n#define Z X\n#undef NEVER_DEFINED\n#undef\n"
    assert values(raw) == {"X": 2, "Z": 2}


def test_reserved_names_prefixes_and_families():
    raw = b"#define _Reserved 1\n#define __internal 2\n#define AF_INET 2\n#define SOCK_STREAM 1\n#define LONE 3\n"
    result = parse_defines(raw, "LP64", stem="net")
    assert dict(result.constants) == {"AF_INET": 2, "SOCK_STREAM": 1, "LONE": 3}
    assert set(result.families) == {"AF", "SOCK", "HEADER_net"} and result.skipped[defines.RESERVED] == 2
    kept = parse_defines(raw, "LP64", keep_reserved=True)
    assert dict(kept.constants)["_Reserved"] == 1 and kept.families["HEADER_IMPORT"][0] == ("_Reserved", 1)
    only = parse_defines(raw, "LP64", prefixes=("AF_",))
    assert dict(only.constants) == {"AF_INET": 2} and only.skipped[defines.NOT_SELECTED] == 2
    single = parse_defines(raw, "LP64", family="my family")
    assert list(single.families) == ["my_family"]
    with pytest.raises(ValueError):
        parse_defines(raw, "LP64", prefixes="AF_")
    with pytest.raises(ValueError):
        parse_defines(raw, "LP64", prefixes=("",))
    with pytest.raises(TypeError):
        parse_defines("text", "LP64")


def test_group_and_sanitize():
    assert group_families(["E_FAIL", "SIGKILL", "_A_B", "X_"]) == {"E": ["E_FAIL"], "A": ["_A_B"],
                                                                    "HEADER_IMPORT": ["SIGKILL", "X_"]}
    assert sanitize_family("9 bad-name") == "_9_bad_name" and sanitize_family("") == "DEFINES"
    assert len(sanitize_family("A" * 100)) == 64 and len(sanitize_family("1" * 100)) == 64


# --------------------------------------------------------------------------- reading


def test_comments_continuations_and_line_endings():
    raw = (b"/* header */\r\n#define A 1 /* one */ + 1\r\n#define B /* multi\r\nline */ 2\r\n"
           b"#define C 3 // trailing \\\r\n continued comment\r\n#define D \\\r\n   4\r\n"
           b"#define E '/' // char\r\n#define F \"a // b\" \r\n   #  define G 7\r\n#define H(x) x // \\\r\n"
           b"#define I 9\r\n#define J 10\r#define K 11\n#definition L 1\n#pragma once\n#define\tTAB 12\n")
    found = values(raw)
    assert found == {"A": 2, "B": 2, "C": 3, "D": 4, "E": 47, "G": 7, "J": 10, "K": 11, "TAB": 12}
    assert "I" not in found  # swallowed by the continued // comment


def test_unterminated_comment_and_long_lines():
    raw = b"#define A 1\n#define B 2 /* never closed\n#define C 3\n"
    result = parse_defines(raw, "LP64")
    assert dict(result.constants) == {"A": 1, "B": 2} and result.skipped[defines.UNTERMINATED_COMMENT] == 1
    long_line = b"#define LONG " + b"1" * (defines.MAX_LINE + 10) + b"\n#define AFTER 1\n"
    result = parse_defines(long_line, "LP64")
    assert dict(result.constants) == {"AFTER": 1} and result.skipped[defines.LINE_TOO_LONG] == 1
    spliced = b"#define S \\\n" + (b"1 + \\\n" * 20000) + b"1\n#define T 2\n"
    result = parse_defines(spliced, "LP64")
    assert dict(result.constants) == {"T": 2} and result.skipped[defines.LINE_TOO_LONG] == 1


def test_byte_order_marks_and_encodings():
    text = "#define A 1\n#define B 0x2\n"
    for raw in (b"\xef\xbb\xbf" + text.encode(), b"\xff\xfe" + text.encode("utf-16-le"),
                b"\xfe\xff" + text.encode("utf-16-be")):
        assert values(raw) == {"A": 1, "B": 2}
    assert decode_header(b"\xff\xfe" + "x".encode("utf-16-le") + b"\x00")[1] == "utf-16"
    assert decode_header(b"plain") == (b"plain", None)
    cp1252 = b"#define CAFE 1 // caf\xe9\n#define NEXT 2\n"
    assert values(cp1252) == {"CAFE": 1, "NEXT": 2}


def test_empty_and_binary_files():
    for raw in (b"", b"\x00\x01\x02\xff" * 100, b"int x;\n"):
        result = parse_defines(raw, "LP64")
        assert result.empty and result.constants == ()


def test_caps(monkeypatch):
    monkeypatch.setattr(defines, "MAX_LINES", 3)
    with pytest.raises(LimitError):
        parse_defines(b"\n" * 5, "LP64")
    monkeypatch.setattr(defines, "MAX_LINES", 2_000_000)
    monkeypatch.setattr(defines, "MAX_DEFINES", 2)
    with pytest.raises(LimitError):
        parse_defines(b"#define A 1\n#define B 2\n#define C 3\n", "LP64")
    monkeypatch.setattr(defines, "MAX_DEFINES", 200_000)
    monkeypatch.setattr(defines, "MAX_FAMILIES", 1)
    with pytest.raises(LimitError):
        parse_defines(b"#define A_X 1\n#define B_X 2\n", "LP64")
    monkeypatch.setattr(defines, "MAX_FILE", 4)
    with pytest.raises(LimitError):
        parse_defines(b"#define A 1\n", "LP64")


def test_cancellation_while_reading_and_evaluating():
    raw = b"\n" * 3000 + b"#define A 1\n"
    with pytest.raises(AnalysisCancelled):
        parse_defines(raw, "LP64", should_cancel=lambda: True)
    calls = []

    def later() -> bool:
        calls.append(1)
        return len(calls) > 1

    many = "".join(f"#define N{i} {i}\n" for i in range(70)).encode()
    with pytest.raises(AnalysisCancelled):
        parse_defines(many, "LP64", should_cancel=later)
    assert len(calls) == 2


def test_logical_lines_count_physical_lines():
    skipped = {}
    counter = [0]
    out = list(logical_lines(b"a\nb \\\nc\n", skipped, None, counter))
    assert out == [(1, "a"), (2, "b c")] and counter == [3]


def test_conditions_for_the_generator():
    table = MacroTable("LP64")
    table.define("__LONG_MAX 0x7fffffffffffffffL")
    table.define("FEATURE 1")
    table.define("F(x) (x)")
    assert table.condition("__LONG_MAX > 0x7fffffff")
    assert table.condition("defined(FEATURE) && FEATURE == 1")
    assert table.condition("defined FEATURE")
    assert not table.condition("defined(MISSING)")
    assert not table.condition("MISSING_NAME")
    assert table.condition("F(2) == 2 && true")
    assert not table.condition("false")
    assert table.defined("FEATURE") and not table.defined("MISSING")
    for bad in ("defined(", "defined", "defined(1)", "1 +", "defined(A B"):
        with pytest.raises(ParseError):
            table.condition(bad)
    assert table.define("") == (None, defines.MALFORMED)


def test_rare_paths_of_the_evaluator():
    assert one("(__int3264)-1", "ILP32")[0] == -1 and one("(__int3264)-1", "LP64")[0] == -1
    assert one("(0u - 1) + 0LL")[0] == 0xFFFFFFFF  # unsigned int meets a wider signed type
    assert one("(char * const)-1", "ILP32")[0] == 0xFFFFFFFF
    assert one("(char * x) 1")[0] is None
    assert one("(short int)0x18000")[0] == -32768
    conflicting = "".join(f"#define C{i} 1\n#define C{i} 2\n" for i in range(30)).encode()
    result = parse_defines(conflicting, "LP64")
    assert result.conflicts == 30 and len(result.conflict_examples) == defines.MAX_EXAMPLES
    table = MacroTable("LP64")
    table.define("EMPTY")
    table.define("BROKEN(a) #a")
    with pytest.raises(ParseError):
        table.evaluate("EMPTY")
    assert defines.collect(table, ["MISSING", "BROKEN"]) == ([], {defines.FUNCTION_LIKE: 1}, [])
    with pytest.raises(ParseError):
        defines._escape("\\", 0)
    with pytest.raises(ParseError):
        defines._Evaluator([("num", "1")] * (defines.MAX_EXPANDED + 1), defines._Model("LP64"), False)


# --------------------------------------------------------------------------- hostile headers (work and size bounds)


def _amplifier(count: int, width: int = 500) -> bytes:
    """``F(x)`` repeats ``x`` ``width`` times, ``G`` is ``width`` tokens, and every ``A<i>`` is ``F(G G ... G)``."""
    text = "#define F(x) " + " ".join(["x"] * width) + "\n#define G " + " ".join(["1"] * width) + "\n"
    text += "".join(f"#define A{i} F(G G G G G G G G)\n" for i in range(count))
    return text.encode()


def test_a_substituted_body_is_sized_before_it_is_built(monkeypatch):
    """F(G G ...) would build 2 million entries before the old check; now nothing past MAX_EXPANDED is built."""
    tables = []
    original = defines.MacroTable

    class Recording(original):  # type: ignore[misc, valid-type]
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            tables.append(self)

    monkeypatch.setattr(defines, "MacroTable", Recording)
    result = parse_defines(_amplifier(40), "LP64")
    assert result.skipped[defines.TOO_LARGE] == 40 and not result.constants
    (table,) = tables
    assert table.peak <= defines.MAX_EXPANDED
    # every refused expansion was still charged: argument expansion plus the sizing pass
    assert table.work >= 40 * (8 * 500 + 500)


def test_every_evaluation_stays_within_the_expansion_cap():
    table = MacroTable("LP64")
    for line in _amplifier(3).decode().splitlines():
        table.define(line[len("#define "):])
    for name in ("A0", "A1", "A2"):
        with pytest.raises(ParseError, match=defines.TOO_LARGE):
            table.evaluate(name)
        assert table.built <= defines.MAX_EXPANDED
    table.define("H(x) (x)")
    table.define("SMALL H(7)")
    assert table.evaluate("SMALL").value == 7 and 0 < table.built <= table.peak <= defines.MAX_EXPANDED


def test_unterminated_literals_are_one_token():
    """An unterminated string or character literal takes the rest of its line in one linear pass."""
    escaped = '"' + '\\"' * 30000
    assert defines.tokenize(escaped, 4) == (("str", escaped),)
    assert defines.tokenize("'" + "\\'" * 30000, 4)[0][0] == "chr"
    assert defines.tokenize('L"ab\\"cd" 1') == (("str", 'L"ab\\"cd"'), ("num", "1"))
    assert defines.tokenize("'a' 'b") == (("chr", "'a'"), ("chr", "'b"))
    line = ('#define A ' + escaped + "\n").encode()
    assert parse_defines(line * 4, "LP64").skipped == {defines.TOO_LONG: 1}  # (the same definition 4 times)
    value, result = one("'abc")
    assert value is None and result.skipped == {defines.BAD_NUMBER: 1}
    value, result = one("'\\'")
    assert value is None and result.skipped == {defines.BAD_NUMBER: 1}
    assert one('"unterminated')[1].skipped == {defines.NOT_INTEGER: 1}


def test_long_bodies_are_not_tokenized(monkeypatch):
    calls = []
    original = defines.tokenize

    def counting(text, limit=defines.MAX_EXPR_TOKENS):
        calls.append(len(text))
        return original(text, limit)

    monkeypatch.setattr(defines, "tokenize", counting)
    big = "#define BIG " + "1" * (defines.MAX_BODY + 1) + "\n"
    result = parse_defines((big + "#define OK 1\n").encode(), "LP64")
    assert result.skipped == {defines.TOO_LONG: 1} and dict(result.constants) == {"OK": 1}
    assert max(calls) <= defines.MAX_BODY
    calls.clear()
    same = "#define SAME (1 + 2)\n" * 500 + "#define SAME (1 +  2)\n"
    result = parse_defines(same.encode(), "LP64")
    assert dict(result.constants) == {"SAME": 3} and result.conflicts == 0
    assert len(calls) == 2  # the first definition and the one written differently; the 499 copies are skipped
    other = "#define LONGX " + "2" * (defines.MAX_BODY + 1) + "\n#define LONGX " + "3" * (defines.MAX_BODY + 1)
    assert parse_defines(other.encode(), "LP64").conflicts == 1


def test_a_long_literal_is_parsed_once_and_charged(monkeypatch):
    parses = []
    original = defines._Model.literal

    def counting(self, text):
        parses.append(len(text))
        return original(self, text)

    monkeypatch.setattr(defines._Model, "literal", counting)
    literal = "0x" + "0" * 7000 + "1"
    header = (f"#define N {literal}\n#define F(x) " + "+".join(["x"] * 250) + "\n#define G(x) " +
              "+".join(["F(x)"] * 7) + "\n" + "".join(f"#define A{i} G(N)\n" for i in range(5)))
    tables = []
    table_type = defines.MacroTable

    class Recording(table_type):  # type: ignore[misc, valid-type]
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            tables.append(self)

    monkeypatch.setattr(defines, "MacroTable", Recording)
    result = parse_defines(header.encode(), "LP64")
    assert dict(result.constants) == {"N": 1, **{f"A{i}": 1750 for i in range(5)}}
    assert parses.count(len(literal)) == 1  # 1 + 5 * 1750 uses, one parse
    assert tables[0].work >= len(literal) // 8


def test_the_literal_memo_is_bounded(monkeypatch):
    monkeypatch.setattr(defines, "_MAX_MEMO", 4)
    model = defines._Model("LP64")
    texts = [str(i) for i in range(10)]
    assert [model.constant("num", text).value for text in texts] == list(range(10))
    assert len(model._memo) <= 4
    with pytest.raises(ParseError):
        model.constant("num", "08")
    with pytest.raises(ParseError):
        model.constant("num", "08")  # the remembered reason is raised again
    assert model.constant("chr", "'A'").value == 65


def test_cancellation_reaches_the_evaluator(monkeypatch):
    monkeypatch.setattr(defines, "_POLL_WORK", 1000)
    calls = []

    def later() -> bool:
        calls.append(1)
        return len(calls) > 1

    header = "#define F(x) " + " + ".join(["x"] * 200) + "\n" + "".join(
        f"#define A{i} F(F(1))\n" for i in range(50))
    with pytest.raises(AnalysisCancelled, match="evaluating"):
        parse_defines(header.encode(), "LP64", should_cancel=later)
    table = MacroTable("LP64", should_cancel=lambda: True)
    table.define("F(x) " + " + ".join(["x"] * 200))
    table.define("A F(F(F(1)))")
    with pytest.raises(AnalysisCancelled):
        table.evaluate("A")


def test_cancellation_while_reading_long_lines():
    """Few but long lines: the reader asks every 64 KiB, not only every 1024 lines."""
    long_line = b"// " + b"x" * 60000 + b"\n"
    calls = []

    def later() -> bool:
        calls.append(1)
        return len(calls) > 1

    with pytest.raises(AnalysisCancelled, match="reading"):
        parse_defines(long_line * 4, "LP64", should_cancel=later)
    many = "".join(f"#define N{i} {i}\n" for i in range(200)).encode()
    with pytest.raises(AnalysisCancelled, match="reading"):
        parse_defines(many, "LP64", should_cancel=lambda: True)


@pytest.mark.parametrize("expression, value", [
    ("(_Bool)0", 0), ("(bool)-5", 1), ("(_Bool)0x100000000", 1), ("(_Bool)2 + 1", 2),
    ("(my_type_t) - 1", -1), ("(MYSTERY_T)+5", 5), ("(UNKNOWN)~0", -1), ("(UNKNOWN)!0", 1), ("(UNKNOWN)(3)", 3),
])
def test_casts_of_bool_and_type_like_unknown_names(expression, value):
    assert one(expression)[0] == value


@pytest.mark.parametrize("expression", ["(WM_USER) + 1", "(BASE_VALUE) - 4", "(OTHER)-1", "(OTHER) +1"])
def test_a_parenthesized_unknown_value_plus_or_minus_is_not_a_cast(expression):
    value, result = one(expression)
    assert value is None and result.skipped == {defines.UNKNOWN: 1}
    assert result.unresolved_examples == (("VALUE_UNDER_TEST", defines.UNKNOWN),)
