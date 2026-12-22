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


def test_conflicts_are_names_with_another_value_each_counted_once():
    """A later body that gives the same value (1 and 0x1, or a macro of it) is no conflict; a name defined three
    times is one name; a later function-like definition is a conflict, one that cannot be evaluated is unknown."""
    raw = (b"#define AA_ONE 1\n#define AA_ONE 0x1\n#define BB_TWO 2\n#define BB_TWO 3\n#define BB_TWO 4\n"
           b"#define CC_ONE ONE_MACRO\n#define ONE_MACRO 1\n#define CC_ONE 1\n#define DD_F 5\n#define DD_F(x) x\n"
           b"#define EE_X 6\n#define EE_X UNKNOWN_NAME\n#define FF_GONE 7\n#define FF_GONE 8\n#undef FF_GONE\n"
           b"#define FF_GONE 9\n")
    result = parse_defines(raw, "LP64")
    assert dict(result.constants) == {"AA_ONE": 1, "BB_TWO": 2, "CC_ONE": 1, "ONE_MACRO": 1, "DD_F": 5, "EE_X": 6,
                                      "FF_GONE": 9}
    assert result.conflicts == 2 and result.conflict_examples == ("BB_TWO", "DD_F")
    assert result.conflicts_unknown == 1  # EE_X: whether UNKNOWN_NAME gives 6 cannot be told
    many = "".join(f"#define K{i} 1\n" + "".join(f"#define K{i} {j + 2}\n" for j in range(defines.MAX_ALTERNATIVES + 3))
                   for i in range(2)).encode()
    counted = parse_defines(many, "LP64")
    assert counted.conflicts == 2 and counted.conflict_examples == ("K0", "K1")  # one name each, however often
    same = parse_defines(b"#define S 1\n" + b"#define S 0x1\n" * 10 + b"#define S (0+1)\n" * 10, "LP64")
    assert same.conflicts == 0 and same.conflicts_unknown == 0


def test_a_value_that_depends_on_what_could_not_be_read_is_skipped_alone():
    """Given every possible data model or plain char signedness, a name is evaluated under each of them and keeps
    a value only when they all agree; the others are skipped as undecided, never guessed."""
    raw = (b"#define WIDE_ALL (~0UL)\n#define WIDE_MINUS ((long)-1)\n#define DELIM ((char)0xff)\n#define PLAIN 5\n"
           b"#define DELIM_LOW ((char)0x7f)\n#define PTR_ALL ((ULONG_PTR)-1)\n")
    both = parse_defines(raw, ("LP64", "LLP64"), char_signed=(True, False))
    # (long)-1 is -1 whatever the width of long; ~0UL and (char)0xff are not the same under every possibility
    assert dict(both.constants) == {"WIDE_MINUS": -1, "PLAIN": 5, "DELIM_LOW": 0x7F, "PTR_ALL": 0xFFFFFFFFFFFFFFFF}
    assert both.skipped == {defines.UNDECIDED: 2}
    assert {name for name, _reason in both.unresolved_examples} == {"WIDE_ALL", "DELIM"}
    assert both.uncounted  # the header may hold more integer constants than were counted
    windows = parse_defines(raw, "LLP64", char_signed=True)
    assert dict(windows.constants)["WIDE_ALL"] == 0xFFFFFFFF and not windows.skipped and not windows.uncounted
    anything = parse_defines(raw, ("ILP32", "LP64", "LLP64"), char_signed=(True, False))
    # a pointer-sized cast depends on the data model too
    assert dict(anything.constants) == {"WIDE_MINUS": -1, "PLAIN": 5, "DELIM_LOW": 0x7F}
    with pytest.raises(ValueError):
        parse_defines(raw, ())
    with pytest.raises(ValueError):
        parse_defines(raw, "LP64", char_signed=("yes",))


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
    assert decode_header(b"plain") == (b"plain", None, ())
    cp1252 = b"#define CAFE 1 // caf\xe9\n#define NEXT 2\n"
    assert values(cp1252) == {"CAFE": 1, "NEXT": 2}


@pytest.mark.parametrize("raw, expected", [
    # a UTF-16 header cut in the middle of its last character: "12" must never be read as 1
    (b"\xff\xfe" + "#define CUT_TWELVE 12".encode("utf-16-le")[:-1], {}),
    (b"\xfe\xff" + "#define OK 1\n#define CUT_TWELVE 12".encode("utf-16-be")[:-1], {"OK": 1}),
    # an unpaired surrogate: its line is not read, the others are
    (b"\xff\xfe" + "#define A 1\n".encode("utf-16-le") + b"\x00\xd8" + "#define B 2\n#define C 3\n".encode(
        "utf-16-le"), {"A": 1, "C": 3}),
    # a byte no character set the line is read with has a character for
    (b"#define D 1\x81\n#define E 2\n", {"E": 2}),
])
def test_bytes_that_cannot_be_decoded_skip_their_line_and_are_counted(raw, expected):
    """No byte is dropped silently and no value is read from what is left of a line: a line holding bytes that could
    not be decoded is skipped, counted as one line, and the counts of the header's constants are lower bounds."""
    result = parse_defines(raw, "LP64")
    assert dict(result.constants) == expected
    assert result.skipped[defines.UNDECODABLE] == 1 and result.uncounted
    assert not result.constants_count.is_exact and not result.definitions_count.is_exact
    data, encoding, bad = decode_header(raw)
    assert all(data[offset:offset + 3] == "\ufffd".encode("utf-8") for offset in bad)
    whole = b"\xff\xfe" + "#define WHOLE 12\n".encode("utf-16-le")
    assert decode_header(whole)[2] == () and values(whole) == {"WHOLE": 12}
    assert values(b"\xff\xfe" + "#define PAIR 1 // \U0001f600\n".encode("utf-16-le")) == {"PAIR": 1}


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
    # the same definition 4 times: 4 #define directives, each one definition skipped (the unit of a skip count)
    assert parse_defines(line * 4, "LP64").skipped == {defines.TOO_LONG: 4}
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
    calls.clear()
    other = "#define LONGX 2\n#define LONGX " + "3" * (defines.MAX_BODY + 1) + "\n"
    result = parse_defines(other.encode(), "LP64")
    assert max(calls) <= defines.MAX_BODY  # the long later body is never tokenized either
    # a later body too long to evaluate: whether it gives another value is unknown, never a conflict or none
    assert dict(result.constants) == {"LONGX": 2} and result.conflicts == 0 and result.conflicts_unknown == 1
    longer = "#define LONGY " + "2" * (defines.MAX_BODY + 1) + "\n#define LONGY " + "3" * (defines.MAX_BODY + 1)
    assert parse_defines(longer.encode(), "LP64").conflicts == 0  # LONGY has no value to conflict with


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


# --------------------------------------------------------------------------- names and character signedness


def test_a_name_longer_than_an_identifier_may_be_is_skipped_with_a_reason():
    from symbolic_constants.core.corpus import MAX_NAME
    from symbolic_constants.core.enumplan import plan_import

    too_long = "A_" + "X" * 130
    result = parse_defines(f"#define {too_long} 1\n#define A_OK 2\n".encode(), "LP64")
    assert dict(result.constants) == {"A_OK": 2} and result.skipped == {defines.NAME_TOO_LONG: 1}
    assert result.unresolved_examples == ((too_long, defines.NAME_TOO_LONG),)
    (plan,) = plan_import(lambda _name: None, result)  # every constant is a name the planner accepts
    assert plan.added == (("A_OK", 2),) and plan.create
    longest = "A_" + "X" * (MAX_NAME - 2)
    assert dict(parse_defines(f"#define {longest} 3\n".encode(), "LP64").constants) == {longest: 3}
    quiet = parse_defines(f"#define {too_long}\n#define _{too_long} 1\n".encode(), "LP64")
    assert quiet.skipped == {defines.NO_VALUE: 1, defines.RESERVED: 1}  # the quieter reasons come first


@pytest.mark.parametrize("text, signed, unsigned", [
    ("'\x7f'", 127, 127), ("'A'", 65, 65), ("'A' + 1", 66, 66),
    # a wide or UTF-16 constant holds the character's code, whatever the signedness of char
    ("L'\xff'", 255, 255), ("u'\xff'", 255, 255), ("U'\xff'", 255, 255), ("L'\N{EURO SIGN}'", 0x20AC, 0x20AC),
])
def test_plain_character_constants_follow_the_signedness_of_char(text, signed, unsigned):
    """The header holds the character itself (UTF-8); the escapes are in the test below."""
    raw = f"#define DELIM {text}\n".encode()
    assert dict(parse_defines(raw, "LLP64").constants)["DELIM"] == signed  # the default, as on x86 and Windows
    assert dict(parse_defines(raw, "LP64", char_signed=True).constants)["DELIM"] == signed
    assert dict(parse_defines(raw, "LP64", char_signed=False).constants)["DELIM"] == unsigned
    table = MacroTable("ILP32", char_signed=False)
    table.define(f"DELIM {text}")
    assert table.evaluate("DELIM").value == unsigned


@pytest.mark.parametrize("text, encoding", [
    ("'\xff'", "utf-8"), ("'\x80'", "utf-8"), ("'\xff' + 1", "utf-8"), ("(unsigned char)'\xff'", "utf-8"),
    ("'\N{EURO SIGN}'", "utf-8"), ("'A\xe9'", "utf-8"), ("'\xff'", "cp1252"), ("'\xe9'", "cp1252"),
    ("'\\u00ff'", "ascii"), (r"'\U000000e9'", "ascii"), ("'\\u20ac'", "ascii"),
    ("L'AB'", "ascii"), ("u'AB'", "ascii"), ("U'AB'", "ascii"), (r"L'\U0001F600'", "ascii"), ("L'\U0001F600'", "utf-8"),
    ("u'\U0001F600'", "utf-8"), (r"u'\U0001F600'", "ascii"),
])
def test_character_constants_whose_value_depends_on_the_character_set_are_skipped(text, encoding):
    """A plain constant holds bytes: the character '\\xff' (or '\\u00ff') is the two bytes c3 bf in UTF-8, which
    GCC makes the constant 0xc3bf, and the byte ff in Latin-1, so its value depends on the compiler's character
    sets; so do a multi-character wide constant, a wchar_t code beyond 16 bits (Windows) and a char16_t character
    beyond 16 bits."""
    raw = f"#define DELIM {text}\n#define OK_AFTER 7\n".encode(encoding)
    for char_signed in (True, False):
        result = parse_defines(raw, "LP64", char_signed=char_signed)
        assert dict(result.constants) == {"OK_AFTER": 7}
        assert result.skipped == {defines.CHARSET_DEPENDENT: 1}
        assert result.unresolved_examples == (("DELIM", defines.CHARSET_DEPENDENT),)


@pytest.mark.parametrize("text", [r"'\x100'", r"'\400'", r"'\777'", r"'\xfff'", r"'A\x100'", r"u'\x10000'"])
def test_escapes_beyond_the_range_of_their_character_type_are_out_of_range(text):
    """C11 6.4.4.4p9: an \\x or octal escape must fit in unsigned char (no prefix) or in char16_t (u)."""
    raw = f"#define DELIM {text}\n".encode("ascii")
    assert parse_defines(raw, "LP64").skipped == {defines.OUT_OF_RANGE: 1}


@pytest.mark.parametrize("text, value", [
    (r"'\x41'", 65), (r"'A'", 65), (r"L'\xffff'", 0xFFFF), (r"u'\xffff'", 0xFFFF), (r"U'\xffffffff'", 0xFFFFFFFF),
    (r"U'\U0001F600'", 0x1F600), (r"U'\xffffffff' + 1", 0), (r"'\xff\xff\xff\xff'", -1), (r"'\x7f\xff'", 0x7FFF),
])
def test_character_constants_within_their_types(text, value):
    raw = f"#define DELIM {text}\n".encode("ascii")
    assert dict(parse_defines(raw, "LP64").constants) == {"DELIM": value}
    assert dict(parse_defines(raw, "LP64", char_signed=False).constants) == {"DELIM": value}


@pytest.mark.parametrize("text, signed, unsigned", [
    (r"'\xff'", -1, 255), (r"'\x80'", -128, 128), (r"'\377'", -1, 255), (r"'\200'", -128, 128),
    (r"'\x7f'", 127, 127), (r"'\0'", 0, 0), (r"-'\x80'", 128, -128), (r"'\xff' + 1", 0, 256),
    (r"(unsigned char)'\xff'", 255, 255), (r"L'\xff'", 255, 255), (r"u'\xff'", 255, 255), (r"U'\xff'", 255, 255),
    (r"'\xff\xff'", 0xFFFF, 0xFFFF),  # a multi-character constant packs bytes into an int either way
])
def test_c_escapes_in_plain_character_constants_follow_the_signedness_of_char(text, signed, unsigned):
    """The header text holds the C escape itself (backslash, x, f, f), as ``#define DELIM '\xff'`` does."""
    raw = f"#define DELIM {text}\n".encode("ascii")
    assert b"\\" in raw
    assert dict(parse_defines(raw, "LLP64").constants)["DELIM"] == signed
    assert dict(parse_defines(raw, "ILP32", char_signed=True).constants)["DELIM"] == signed
    assert dict(parse_defines(raw, "LP64", char_signed=False).constants)["DELIM"] == unsigned


@pytest.mark.parametrize("text, signed, unsigned", [
    (r"(char)0x80", -128, 128), (r"(char)'\xff'", -1, 255), (r"(char)-1", -1, 255), (r"(char)0xff", -1, 255),
    (r"((char)0xA5)", -91, 165), (r"(const char)0xA5", -91, 165), (r"(char)0x1A5", -91, 165),
    (r"(char)0x7f", 127, 127), (r"(char)'A'", 65, 65), (r"(char)0xff + 1", 0, 256),
    # an explicit signedness, __int8 and the Windows CHAR/CCHAR types keep their own on every target
    (r"(signed char)0xff", -1, -1), (r"(unsigned char)0x80", 128, 128), (r"(unsigned char)'\xff'", 255, 255),
    (r"(__int8)0xff", -1, -1), (r"(CHAR)0xff", -1, -1), (r"(CCHAR)0x80", -128, -128), (r"(UCHAR)0xff", 255, 255),
])
def test_a_cast_to_plain_char_follows_the_signedness_of_char(text, signed, unsigned):
    """``(char)0xff`` is -1 where plain char is signed and 255 where it is unsigned, as the character constant."""
    raw = f"#define MARK {text}\n".encode("ascii")
    assert dict(parse_defines(raw, "LLP64").constants)["MARK"] == signed  # the default, as on x86 and Windows
    assert dict(parse_defines(raw, "ILP32", char_signed=True).constants)["MARK"] == signed
    assert dict(parse_defines(raw, "LP64", char_signed=False).constants)["MARK"] == unsigned
    table = MacroTable("LP64", char_signed=False)
    table.define(f"MARK {text}")
    assert table.evaluate("MARK").value == unsigned


def test_a_char_cast_and_a_character_constant_agree_on_an_unsigned_char_target():
    raw = b"#define MARK_CAST ((char)0xA5)\n#define MARK_CHAR '\\xA5'\n"
    for char_signed, expected in ((True, -91), (False, 165)):
        found = dict(parse_defines(raw, "LP64", char_signed=char_signed).constants)
        assert found == {"MARK_CAST": expected, "MARK_CHAR": expected}


def test_each_skip_reason_is_declared_once_with_whether_it_is_a_limit():
    """The reasons a limit of this plugin (or what could not be read or decided) gives are the capped ones, so a
    header's counts read "at least" for each of them, the name length limit included."""
    reasons = [reason for reason, _limit, _unit in defines.SKIP_REASONS]
    assert len(reasons) == len(set(reasons))
    assert defines.CAPPED_REASONS == {defines.LINE_TOO_LONG, defines.UNDECODABLE, defines.TOO_LONG, defines.TOO_DEEP,
                                      defines.TOO_LARGE, defines.WORK_LIMIT, defines.NAME_TOO_LONG, defines.UNDECIDED,
                                      defines.EARLIER_UNREAD}
    assert defines.QUIET_REASONS < set(reasons) and not defines.QUIET_REASONS & defines.CAPPED_REASONS
    result = parse_defines(b"#define FOO_" + b"L" * 200 + b" 1\n#define FOO_SHORT 2\n#define FOO_BAD (1/0)\n",
                           "LLP64")
    assert result.capped == ((defines.NAME_TOO_LONG, 1),) and result.uncounted
    assert result.unresolved_total == 2 and len(result.unresolved_examples) == 2
    assert result.definitions == 3 and result.definitions_count.is_exact


def test_each_skip_reason_counts_its_own_unit():
    """A line whose code is too long to be read, or one that could not be decoded, is a line (it may hold no
    definition), and an unterminated comment is a comment: neither is ever counted as a definition, so the examples of
    the skipped definitions, the warnings and the counts of definitions never add them."""
    units = dict((reason, unit) for reason, _limit, unit in defines.SKIP_REASONS)
    assert units == dict(defines.SKIP_UNITS)
    assert {reason for reason, unit in units.items() if unit != defines.DEFINITION} == {
        defines.LINE_TOO_LONG, defines.UNDECODABLE, defines.UNTERMINATED_COMMENT}
    assert defines.skip_unit(defines.LINE_TOO_LONG) == ("line", "lines")
    assert defines.skip_unit(defines.UNTERMINATED_COMMENT) == ("comment", "comments")
    assert defines.skip_unit(defines.UNKNOWN) == ("definition", "definitions")
    long_code = parse_defines(b"int table[] = {" + b"0," * (defines.MAX_LINE // 2 + 10) + b"0};\n#define AAA_ONE 1\n"
                              b"#define AAA_BAD FOO\n", "LP64")
    assert dict(long_code.skipped) == {defines.LINE_TOO_LONG: 1, defines.UNKNOWN: 1}
    assert long_code.unresolved_total == 1 == len(long_code.unresolved_examples)  # the line is no definition
    assert long_code.uncounted == ("lines skipped as 'line too long' may hold integer #define lines",)
    assert dict(long_code.constants) == {"AAA_ONE": 1}  # its first bytes show no #define: nothing is held back
    # a comment holds no code, so however long it is the line it is on is read
    long_comment = parse_defines(b"// " + b"x" * (defines.MAX_LINE + 10) + b"\n#define AAA_ONE 1\n"
                                 b"#define AAA_BAD FOO\n", "LP64")
    assert dict(long_comment.skipped) == {defines.UNKNOWN: 1} and long_comment.constants_count.is_exact
    open_comment = parse_defines(b"#define CC_ONE 1\n#define CC_BAD FOO\n/* never closed\n", "LP64")
    assert dict(open_comment.skipped) == {defines.UNTERMINATED_COMMENT: 1, defines.UNKNOWN: 1}
    assert open_comment.unresolved_total == 1 and not open_comment.uncounted
    # the count of the header's constants is exact only while nothing that may be one was skipped for a limit
    assert parse_defines(b"#define LONG_" + b"N" * 130 + b" 1\n", "LP64").constants_count == defines.Count(0, True, (
        "definitions skipped as 'name too long' may be integer constants",))
    assert parse_defines(b"#define BIG_SUM " + b"1+" * 5000 + b"1\n", "LP64").constants_count.lower_bound
    assert parse_defines(b"#define NOTHING\n", "LP64").constants_count.is_exact


# --------------------------------------------------------------------------- what is not read, and what it hides

BACKSLASH = b"\\"
LONG = defines.MAX_LINE + 10


@pytest.mark.parametrize("raw, constants, exact", [
    # a block comment opened in a line too long to be read: the #define after it is inside the comment
    (b"/* " + b"x" * LONG + b"\n#define AAA_FAKE 1\n*/\n", {}, True),
    # a continuation through a line too long to be read: AAA_V is part of AAA_W's body, never a definition
    (b"#define AAA_W " + BACKSLASH + b"\n" + b" " * LONG + BACKSLASH + b"\n#define AAA_V 3\n", {}, False),
    # a block comment closed in a line too long to be read: what follows is code again, and no comment stays open
    (b"/* start\n" + b"x" * LONG + b" */\n#define AAA_REAL 1\n", {"AAA_REAL": 1}, True),
    # a long comment is no code: the definition before it is read, and it is the first one
    (b"#define AAA_A 1 /* " + b"x" * LONG + b" */\n#define AAA_A 2\n", {"AAA_A": 1}, True),
    # a definition whose code is too long to be read is never replaced by a later one of the same name
    (b"#define AAA_A (" + b"1+" * (LONG // 2) + b"1)\n#define AAA_A 2\n", {}, False),
    # a line of code too long to be read, continued: the #define after it is part of it
    (b"int table[] = {" + b"0," * (LONG // 2) + b"0}; " + BACKSLASH + b"\n#define AAA_X 1\n", {}, False),
    # a // comment continued: the long line after it is comment too
    (b"// note " + BACKSLASH + b"\n#define AAA_HIDDEN 1 " + b"y" * LONG + b"\n#define AAA_SEEN 2\n", {"AAA_SEEN": 2},
     True),
    # a comment opener inside a literal of a line too long to be read opens no comment
    (b'#define AAA_S "/*" ' + b"x" * LONG + b"\n#define AAA_OK 1\n", {"AAA_OK": 1}, False),
], ids=["comment-opened", "continued", "comment-closed", "long-comment", "first-unread", "code-continued",
        "line-comment-continued", "literal"])
def test_the_lexical_state_is_carried_through_a_line_whatever_its_length(raw, constants, exact):
    """One lexer reads every physical line, also one whose code is too long to be read, so what it opens or closes
    (a comment, a literal, a continuation) is known after it, and no value is read from text whose context was not
    read; a count over what was not read reads "at least"."""
    result = parse_defines(raw, "LLP64")
    assert dict(result.constants) == constants
    assert defines.UNTERMINATED_COMMENT not in result.skipped
    assert result.constants_count.is_exact == exact and result.definitions_count.is_exact == exact
    if not exact:
        assert result.skipped[defines.LINE_TOO_LONG] == 1


def _random_header(rng) -> list:
    """Units of a C header (each a list of physical lines, and the name it defines) whose meaning the generator knows:
    definitions, an #undef, comments of either kind (one spanning lines, one continued), a continued definition and
    literals that hold comment openers."""
    units = []
    for index in range(rng.randint(3, 12)):
        name = f"AAA_{rng.randrange(6)}"
        kind = rng.randrange(9)
        if kind <= 2:
            units.append((["#define %s %d" % (name, rng.randrange(1, 9))], name))
        elif kind == 3:
            units.append((["#undef %s" % name], None))
        elif kind == 4:
            units.append((["/* begin %d" % index, "middle", "end */"], None))
        elif kind == 5:
            units.append((["// note %d" % index], None))
        elif kind == 6:
            units.append((["#define %s %s" % (name, chr(92)), "  %d" % rng.randrange(1, 9)], name))
        elif kind == 7:
            units.append((['#define BBB_%d "a/*b" /* c */' % index], None))
        else:
            units.append((["// continued " + chr(92), "#define CCC_HIDDEN 1"], None))
    return units


def _text(units) -> bytes:
    return ("\n".join(line for lines, _name in units for line in lines) + "\n").encode()


def test_a_long_comment_never_changes_what_a_header_defines_and_long_code_never_adds_a_value():
    """Property, over generated headers: a comment padded beyond the length of a line changes nothing (a comment is no
    code), and a definition whose code is padded beyond it (so it is not read) takes away at most what depends on it,
    never adds a name or gives one another value, and makes every count of the header read "at least"."""
    import random

    rng = random.Random(41)
    checked = 0
    for _ in range(60):
        units = _random_header(rng)
        plain = parse_defines(_text(units), "LP64")
        # a comment as long as a line may be, appended to a unit that ends in code (or inside a block comment)
        index = rng.randrange(len(units))
        lines, name = units[index]
        padded_lines = list(lines)
        if lines[0].startswith("/* begin"):
            padded_lines[1] = padded_lines[1] + " " + "z" * LONG
        elif not lines[-1].endswith(chr(92)) and not lines[0].startswith("// continued"):
            padded_lines[-1] = padded_lines[-1] + " /* " + "z" * LONG + " */"
        commented = parse_defines(_text(units[:index] + [(padded_lines, name)] + units[index + 1:]), "LP64")
        assert commented.constants == plain.constants and commented.skipped == plain.skipped
        assert commented.conflicts == plain.conflicts and commented.definitions == plain.definitions
        # a definition whose code is too long to be read
        defining = [position for position, (lines, name) in enumerate(units) if name and len(lines) == 1]
        if not defining:
            continue
        index = rng.choice(defining)
        (_line,), name = units[index]
        long_unit = (["#define %s (%s0)" % (name, "0+" * (LONG // 2))], name)
        unread = parse_defines(_text(units[:index] + [long_unit] + units[index + 1:]), "LP64")
        assert dict(unread.constants).items() <= dict(plain.constants).items()
        truths = ((unread.definitions_count, plain.definitions), (unread.constants_count, len(plain.constants)),
                  (unread.families_count, len(plain.families)), (unread.conflicts_count, plain.conflicts))
        for count, truth in truths:
            assert count.lower_bound and count.value <= truth
        checked += 1
    assert checked >= 20


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
@pytest.mark.parametrize("marked", [True, False], ids=["bom", "no-bom"])
def test_a_wide_header_reads_as_its_text(encoding, marked):
    """A header in UTF-16 or UTF-32, with a byte order mark or (told from its first characters) without one, reads
    as its text does in UTF-8: every line, definition and constant."""
    text = "// keys\n#define AAA_ONE 1\n#define AAA_TWO 0x2 /* two */\n"
    marks = {"utf-16-le": b"\xff\xfe", "utf-16-be": b"\xfe\xff", "utf-32-le": b"\xff\xfe\x00\x00",
             "utf-32-be": b"\x00\x00\xfe\xff"}
    raw = (marks[encoding] if marked else b"") + text.encode(encoding)
    wide, narrow = parse_defines(raw, "LP64"), parse_defines(text.encode(), "LP64")
    assert dict(wide.constants) == dict(narrow.constants) == {"AAA_ONE": 1, "AAA_TWO": 2}
    assert (wide.lines, wide.definitions, dict(wide.skipped)) == (narrow.lines, narrow.definitions, {}) == (3, 2, {})
    assert wide.constants_count.is_exact
    assert decode_header(raw)[1] == encoding[:6]


def test_bytes_that_are_no_c_source_text_are_never_read_or_taken_for_none_found():
    """A NUL byte is no character of C source text (a wide header nothing told, or binary data): its line is not
    read, and the counts read "at least", so no report says that no #define was found."""
    result = parse_defines(b"#define AAA_N 1\x00\n#define AAA_OK 2\n", "LP64")
    assert dict(result.constants) == {"AAA_OK": 2} and result.skipped == {defines.UNDECODABLE: 1}
    assert not result.constants_count.is_exact and not result.definitions_count.is_exact
    # a wide header whose first characters do not tell its encoding: each of its lines holds NUL bytes
    untold = "été\n#define AAA_ONE 1\n#define AAA_TWO 2\n".encode("utf-16-le")
    hidden = parse_defines(untold, "LP64")
    assert hidden.constants == () and hidden.skipped.get(defines.UNDECODABLE) and hidden.constants_count.lower_bound
    for raw in (b"\x00\x01\x02\xff" * 100, b"\x7fELF\x02\x01\x01\x00" + bytes(range(256))):
        binary = parse_defines(raw, "LP64")
        assert binary.empty and binary.constants_count.lower_bound  # never "no integer #define was found"
    # a UTF-32 unit that is no character is never read as one
    bad_unit = b"\xff\xfe\x00\x00" + "#define AAA_A 1\n".encode("utf-32-le") + b"\xff\xff\xff\xff" + \
        "#define AAA_B 2\n#define AAA_C 3\n".encode("utf-32-le")
    assert dict(parse_defines(bad_unit, "LP64").constants) == {"AAA_A": 1, "AAA_C": 3}
    # such bytes in a comment are bytes of an encoding this plugin does not read too: not even where the comment ends
    # is trusted, so the line is not read (a long comment whose bytes all decode is read, see above)
    for raw in (b"#define CP_ONE 1 /* \x81 */\n#define CP_TWO 2\n", b"#define CP_ONE 1 // \x00\n#define CP_TWO 2\n",
                b"#define CP_ONE 1 /* " + b"x" * (70 * 1024) + b"\x9d */\n#define CP_TWO 2\n"):
        commented = parse_defines(raw, "LP64")
        assert dict(commented.constants) == {"CP_TWO": 2} and commented.skipped == {defines.UNDECODABLE: 1}
        assert not commented.constants_count.is_exact
    # one of those bytes inside a UTF-8 character is no failure: the line is UTF-8
    assert values("#define CP_ONE 1 /* ŁÝ */\n".encode("utf-8")) == {"CP_ONE": 1}


def test_each_skipped_definition_counts_its_directives():
    """A skip count is of #define directives, as the header's count of macro definitions is: a name defined twice
    and skipped is two definitions."""
    result = parse_defines(b"#define __X 1\n#define __X 1\n#define AAA_Y 2\n#define F(x) x\n#define F(x) x\n", "LP64")
    assert result.definitions == 5 and dict(result.skipped) == {defines.RESERVED: 2, defines.FUNCTION_LIKE: 2}


@pytest.mark.parametrize("raw", [getattr(headers, name)() for name in (
    "ntstatus_style", "winerror_style", "ctl_code_style", "registry_style", "data_model_style",
    "recursive_and_malformed")] + [b"#define _A 1\n#define B(x) x\n#define C\n#define D (1/0)\n#define E_F 1\n"],
    ids=["ntstatus", "winerror", "ctl", "registry", "model", "malformed", "mixed"])
def test_every_definition_count_is_of_directives(raw):
    """Property: when every #define directive of a header (with the lines that continue it) is written twice, the
    number of macro definitions and every skip count of the definition unit double, and the constants and the names
    defined again stay as they are: each counts #define directives."""
    groups, current = [], []
    for line in raw.decode().splitlines():
        current.append(line)
        if not line.endswith(chr(92)):
            groups.append(current)
            current = []
    groups += [current] if current else []
    doubled = "".join("\n".join(group) + "\n" for group in groups
                      for _ in range(2 if group[0].lstrip().startswith("#define") else 1)).encode()
    once, twice = parse_defines(raw, "LP64", stem="x"), parse_defines(doubled, "LP64", stem="x")
    assert twice.constants == once.constants and twice.conflicts == once.conflicts
    assert twice.definitions == 2 * once.definitions
    definition_reasons = {reason for reason in once.skipped if defines.SKIP_UNITS[reason] == defines.DEFINITION}
    assert {reason: twice.skipped[reason] for reason in definition_reasons} == {
        reason: 2 * once.skipped[reason] for reason in definition_reasons}
    assert set(twice.skipped) == set(once.skipped)


def test_one_record_of_what_was_not_read_bounds_every_count_of_the_header():
    """Whatever a header could not be read or evaluated for, every count of its content takes its lower bound from
    the one record (:attr:`DefineSet.unread`): a line that was not read lower-bounds the definitions, the constants,
    the families and the names defined again alike, and a later definition that could not be compared (not read,
    or malformed) the names defined again."""
    redefined = parse_defines(b"#define AAA_A 1\n#define AAA_A 2\n#define AAA_B 1\n#define AAA_B (2" +
                              b"+0" * (LONG // 2) + b")\n", "LP64")
    assert redefined.conflicts == 1 and redefined.conflicts_unknown == 1
    for count in (redefined.definitions_count, redefined.constants_count, redefined.families_count,
                  redefined.conflicts_count):
        assert count.lower_bound and set(count.reasons) <= set(redefined.unread)
    malformed = parse_defines(b"#define AAA_A 1\n#define AAA_A(\n", "LP64")
    assert malformed.conflicts_count.lower_bound and malformed.conflicts_unknown == 1
    assert malformed.constants_count.is_exact  # a malformed later definition hides no constant
    evaluated = parse_defines(b"#define AAA_BIG " + b"1+" * 5000 + b"1\n#define AAA_OK 1\n", "LP64")
    assert evaluated.constants_count.lower_bound and evaluated.definitions_count.is_exact
    plain = parse_defines(b"#define AAA_A 1\n#define AAA_A 2\n", "LP64")
    assert plain.unread == () and all(count.is_exact for count in (
        plain.definitions_count, plain.constants_count, plain.families_count, plain.conflicts_count))
