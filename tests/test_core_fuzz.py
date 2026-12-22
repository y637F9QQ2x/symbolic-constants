"""Seeded mutation fuzzing: malformed input only ever raises ParseError, respects the caps and is deterministic.

Every parser gets at least 2000 mutations (``SYMBOLIC_CONSTANTS_FUZZ=<n>``
raises the count).  The runs are bounded by iteration counts, not by wall
clock, so a slow machine cannot make them flaky; the hostile-header run is
instrumented (expansion work, expansion size and tokenized text per input are
checked against fixed ceilings), and one guard with a generous CPU-time bound
catches an algorithmic regression of the three inputs that once took minutes.
"""

from __future__ import annotations

import gzip
import json
import os
import random
import struct
import time
import zlib
from typing import Callable, List, Sequence

import pytest

from symbolic_constants.core import defines
from symbolic_constants.core import defines as defines_mod
from symbolic_constants.core.bytereader import ByteReader
from symbolic_constants.core.config import SETTINGS, Options, options_from_values
from symbolic_constants.core.context import MAX_CALLEE, families_for_call, normalize_callee
from symbolic_constants.core.corpus import MAX_CONSTANTS, MAX_FAMILIES, Family, from_records, is_identifier, load_bundled
from symbolic_constants.core.defines import MacroTable, parse_defines, sanitize_family
from symbolic_constants.core.enumplan import stem_of
from symbolic_constants.core.errors import LimitError, ParseError
from symbolic_constants.core.jsonio import loads_bounded
from symbolic_constants.core.sites import MAX_TOKENS, TOKEN_KINDS, Token, integer_operands
from symbolic_constants.core.state import MAX_EQUATES, Equate, Site, State
from symbolic_constants.core.values import in_range, parse_int_text

import headers

ITERATIONS = max(2000, int(os.environ.get("SYMBOLIC_CONSTANTS_FUZZ", "2000") or "2000"))

INFLATED = (b"9223372036854775807", b"9223372036854775808", b"18446744073709551615", b"18446744073709551616",
            b"-9223372036854775809", b"-1", b"1" + b"0" * 400, b"9" * 5000, b"0x" + b"f" * 40, b"1e400", b"-0")
STRUCTURE = (b"#define ", b"#undef ", b"\\\n", b"/*", b"*/", b"//", b"(", b")", b",", b"'", b'"', b"[", b"]", b"{",
             b"}", b":", b"\r", b"\n", b"\x00", b"\xff\xfe", b"\xef\xbb\xbf", b"##", b"#", b"...", b"?", b"<<")


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 5)):
        if not buf:
            buf += b"0"
        position = rng.randrange(len(buf) + 1)
        choice = rng.randrange(8)
        if choice == 0 and position < len(buf):
            buf[position] ^= 1 << rng.randrange(8)
        elif choice == 1:
            buf[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif choice == 2:
            del buf[position:position + rng.randint(1, 32)]
        elif choice == 3:
            del buf[position:]
        elif choice == 4:
            end = min(len(buf), position + rng.randint(1, 64))
            buf[position:position] = buf[position:end] * rng.randint(1, 4)
        elif choice == 5:
            buf[position:position] = rng.choice(INFLATED)
        else:
            buf[position:position] = rng.choice(STRUCTURE)
    roll = rng.randrange(400)
    if roll == 0:
        buf += b"(" * 10000
    elif roll == 1:
        buf += b"[" * 100000
    elif roll == 2:
        buf += b"x" * (1024 * 1024) + b"\n"
    return bytes(buf)


REPLACEMENTS = (-1, 0, 1 << 63, 1 << 64, -(1 << 63) - 1, 10 ** 30, 2.5, True, False, None, "", "x" * 300,
                "bad name", "windows", "any", [], {}, ["x86_64", "x86_64"], ["vax"], [["A", 1]], [[]], {"id": 1})


def _mutate_tree(rng: random.Random, node: object, depth: int = 0) -> object:
    """``node`` with one random element replaced, removed or duplicated (structure-aware JSON mutation)."""
    if isinstance(node, dict) and node and depth < 8:
        key = rng.choice(sorted(node))
        choice = rng.randrange(4)
        out = dict(node)
        if choice == 0:
            del out[key]
        elif choice == 1:
            out[key] = rng.choice(REPLACEMENTS)
        elif choice == 2:
            out[key + "_extra"] = out[key]
        else:
            out[key] = _mutate_tree(rng, node[key], depth + 1)
        return out
    if isinstance(node, list) and node and depth < 8:
        index = rng.randrange(len(node))
        choice = rng.randrange(4)
        out = list(node)
        if choice == 0:
            del out[index]
        elif choice == 1:
            out[index] = rng.choice(REPLACEMENTS)
        elif choice == 2:
            out.append(out[index])
        else:
            out[index] = _mutate_tree(rng, node[index], depth + 1)
        return out
    return rng.choice(REPLACEMENTS)


def mutate_json(rng: random.Random, data: bytes) -> bytes:
    tree = json.loads(data)
    for _ in range(rng.randint(1, 3)):
        tree = _mutate_tree(rng, tree)
    return json.dumps(tree).encode()


def run(seed: int, seeds: Sequence[bytes], parser: Callable[[bytes], object], check: Callable[[object], None],
        count: int = ITERATIONS, structured: bool = False) -> List[str]:
    rng = random.Random(seed)
    outcomes = []
    for _ in range(count):
        seed_data = rng.choice(seeds)
        data = mutate_json(rng, seed_data) if structured and rng.random() < 0.6 else mutate(rng, seed_data)
        try:
            result = parser(data)
        except ParseError as exc:
            outcomes.append(f"{type(exc).__name__}: {exc}"[:200])
            continue
        check(result)
        outcomes.append(repr(result)[:200])
    return outcomes


# --------------------------------------------------------------------------- #define parser

HEADER_SEEDS = (headers.ntstatus_style(), headers.winerror_style(), headers.ctl_code_style(),
                headers.registry_style(), headers.data_model_style(), headers.recursive_and_malformed())


def _check_define_set(result: object) -> None:
    assert len(result.constants) <= defines_mod.MAX_DEFINES
    assert len(result.families) <= defines_mod.MAX_FAMILIES
    assert len(result.unresolved_examples) <= defines_mod.MAX_EXAMPLES
    for name, value in result.constants:
        assert isinstance(name, str) and -(1 << 63) <= value < (1 << 64)


@pytest.mark.parametrize("model", ["LLP64", "LP64", "ILP32"])
def test_parse_defines_fuzz(model):
    outcomes = run(1, HEADER_SEEDS, lambda data: parse_defines(data, model), _check_define_set,
                   ITERATIONS if model == "LLP64" else ITERATIONS // 4)
    assert len(outcomes) >= 500
    # the mix, not just the count: most mutants still define constants, some define none, few are refused
    with_constants = sum("constants=((" in o for o in outcomes)
    without = sum("constants=()" in o for o in outcomes)
    refused = sum(o.startswith(("ParseError", "LimitError")) for o in outcomes)
    assert with_constants >= len(outcomes) // 2 and without >= 1 and refused <= len(outcomes) // 20


def test_parse_defines_fuzz_is_deterministic():
    first = run(2, HEADER_SEEDS, lambda data: parse_defines(data, "LP64"), _check_define_set, 200)
    assert first == run(2, HEADER_SEEDS, lambda data: parse_defines(data, "LP64"), _check_define_set, 200)


# --------------------------------------------------------------------------- bundled corpus


def _bundled_document() -> bytes:
    doc = {"format": "symbolic-constants", "version": 1, "families": [
        {"id": "HKEY", "title": "keys", "os": "windows", "flags": False,
         "members": [["HKEY_LOCAL_MACHINE", -2147483646], ["HKEY_CURRENT_USER", -2147483647]]},
        {"id": "O", "title": "open", "os": "linux", "flags": True,
         "members": [["O_CREAT", 64, ["x86_64", "i386"]], ["O_CREAT", 256, ["mips"]], ["O_RDONLY", 0]]}]}
    return json.dumps(doc).encode()


def _check_corpus(result: object) -> None:
    assert len(result.families) <= MAX_FAMILIES and len(result.constants) <= MAX_CONSTANTS


def test_load_bundled_fuzz_on_the_json_text():
    text = _bundled_document()
    outcomes = run(3, (text,), lambda data: load_bundled(gzip.compress(data, mtime=0)), _check_corpus,
                   structured=True)
    assert sum(o.startswith("<") for o in outcomes) >= 20 and sum("Error" in o for o in outcomes) >= 500


def test_load_bundled_fuzz_on_the_gzip_bytes():
    """Raw byte mutations of the compressed file almost never get through zlib; each one ends as a ParseError.

    The framing-aware fuzzer below is the one that reaches the corpus checks.
    """
    packed = gzip.compress(_bundled_document(), mtime=0)
    outcomes = run(4, (packed,), load_bundled, _check_corpus)
    errors = [o for o in outcomes if o.startswith(("ParseError", "LimitError"))]
    assert len(outcomes) == ITERATIONS and len(errors) >= ITERATIONS * 9 // 10
    assert all(any(word in o for word in ("corrupt", "truncated", "magic", "trailing")) for o in errors)
    assert {"corrupt", "truncated"} <= {word for o in errors for word in ("corrupt", "truncated") if word in o}


# --------------------------------------------------------------------------- stored state


def _state_seed() -> bytes:
    equate = Equate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, "HKEY", "HKEY_DEFINES_64", 8, "bundled")
    state = State(0x140000000).with_applied(equate, [Site(0x140001000, 1, 0xFFFFFFFF80000002, "x86_64", 0, ""),
                                                     Site(0x140001010, 0, 0xFFFFFFFF80000002, "x86_64", 7, "t")])
    return state.touch_family("HKEY").with_headers(["A_DEFINES_32"]).to_json().encode()


def _check_state(result: object) -> None:
    assert len(result.equates) <= MAX_EQUATES and len(result.recent) <= 16
    assert State.from_json(result.to_json()) == result  # whatever parses also round-trips


def test_state_from_json_fuzz():
    def parse(data: bytes) -> object:
        return State.from_json(data.decode("utf-8", "replace"))

    outcomes = run(5, (_state_seed(),), parse, _check_state, structured=True)
    assert sum(o.startswith("State") for o in outcomes) >= 20


#: ``(valid, invalid)`` choices for every stored field; the reader refuses each invalid one.
_EQUATE_FIELDS = (
    (("A", "HKEY_LOCAL_MACHINE", "N" * 128), ("", "bad name", "N" * 129, "9lives", 5)),
    ((0, 1, -1, (1 << 64) - 1, -(1 << 63)), (1 << 64, -(1 << 63) - 1, True, "1")),
    (("", "HKEY", "F" * 256), ("F" * 257, None, 5)),
    (("HKEY_DEFINES_64", "ns::Keys", "E" * 256), ("", "Outer<" + "T" * 300 + ">::Keys", None)),
    ((1, 2, 4, 8), (0, 3, 16, True)),
    (("user", "view", "typelib", "header", "bundled"), ("elsewhere", None)),
)
_SITE_FIELDS = (
    ((0, 0x401000, (1 << 64) - 1), (-1, 1 << 64, True, "0x10")),
    ((0, 1, 0xFFFFFFFF), (-1, 1 << 32, False)),
    ((0, -1, (1 << 64) - 1, -(1 << 63)), (1 << 64, None)),
    (("x86_64", "a" * 256), ("a" * 257, None)),
    ((0, 12, 255), (256, -1, True)),
    (("", "t" * 36, "t" * 256), ("t" * 257, None)),
)


def _fields(rng: random.Random, table: Sequence) -> List[object]:
    return [rng.choice(valid) if rng.random() < 0.8 else rng.choice(invalid) for valid, invalid in table]


def test_the_state_writer_never_records_what_its_reader_refuses():
    """Whatever with_applied, with_sites, touch_family and with_headers accept, from_json reads back."""
    rng = random.Random(23)
    written = refused = 0
    for _ in range(ITERATIONS):
        equate = Equate(*_fields(rng, _EQUATE_FIELDS))
        sites = [Site(*_fields(rng, _SITE_FIELDS)) for _ in range(rng.randint(0, 2))]
        try:
            state = State(0x1000).with_applied(equate, sites).touch_family(rng.choice(("", "HKEY", "F" * 257)))
            if rng.random() < 0.5:
                state = state.with_sites(equate.key, [Site(*_fields(rng, _SITE_FIELDS))])
            if rng.random() < 0.3:
                state = state.with_headers([rng.choice(("A_DEFINES_32", "H" * 256, "H" * 257))])
        except ParseError:
            refused += 1
            continue
        written += 1
        assert State.from_json(state.stored_json()) == state
    assert written >= 50 and refused >= 1000


# --------------------------------------------------------------------------- JSON


def test_loads_bounded_fuzz():
    seeds = (_bundled_document(), _state_seed(), b'{"a": [1, 2.5, "x", null, true, {"b": []}]}')
    run(6, seeds, lambda data: loads_bounded(data.decode("utf-8", "replace"), 4 * 1024 * 1024), lambda _r: None,
        structured=True)


# --------------------------------------------------------------------------- lines


def test_bytereader_line_fuzz():
    rng = random.Random(7)
    seeds = HEADER_SEEDS + (b"a\rb\r\nc\n\n\r\r\n", b"x" * 300)
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds))
        limit = rng.choice((0, 1, 2, 16, 64, 4096))
        reader = ByteReader(data)
        steps = 0
        while True:
            steps += 1
            assert steps <= len(data) + 2, "the reader made no progress"
            before = reader.pos
            try:
                line = reader.line(limit)
            except LimitError:
                assert reader.pos > before
                continue
            if line is None:
                break
            assert len(line) <= limit and b"\n" not in line and b"\r" not in line and reader.pos > before


# --------------------------------------------------------------------------- operands


def _random_token(rng: random.Random) -> object:
    if rng.randrange(50) == 0:
        return rng.choice((None, "token", 5, b"x"))
    kind = rng.choice(TOKEN_KINDS + ("bogus",))
    value = rng.choice((0, 1, -1, (1 << 64) - 1, 1 << 64, -(1 << 63) - 1, rng.randrange(1 << 32), True))
    size = rng.choice((0, 1, 2, 4, 8, 3, -1, 1 << 64))
    operand = rng.choice((0, 1, 2, 0xFFFFFFFF, -1))
    address = rng.choice((0, 0x1000, -5, 1 << 64))
    text = rng.choice(("", "0x10", "[", ", ", "x" * 1100))
    try:
        return Token(kind, text, value, size, operand, address)
    except ParseError:
        return Token("integer", "0x1", 1, 4, 1, 0x1000)


def test_integer_operands_fuzz():
    rng = random.Random(8)
    for _ in range(ITERATIONS):
        tokens = [_random_token(rng) for _ in range(rng.choice((0, 1, 5, 40, MAX_TOKENS, MAX_TOKENS + 1)))]
        try:
            sites = integer_operands(rng.choice((0, 0x401000, -1)), tokens, rng.choice((1, 2, 4, 8)),
                                     rng.choice((4, 8, 3)), rng.random() < 0.5)
        except ParseError:
            continue
        assert len(sites) <= MAX_TOKENS
        for site in sites:
            assert site.width in (1, 2, 4, 8) and site.operand >= 0


# --------------------------------------------------------------------------- outcome mix of the header fuzz


def _define_set_mix(seed: int, model: str, count: int) -> dict:
    rng = random.Random(seed)
    mix = {"with constants": 0, "empty": 0, "reasons": set()}
    for _ in range(count):
        result = parse_defines(mutate(rng, rng.choice(HEADER_SEEDS)), model)
        _check_define_set(result)
        mix["with constants" if result.constants else "empty"] += 1
        mix["reasons"] |= set(result.skipped)
    return mix


def test_parse_defines_fuzz_reaches_both_outcomes_and_many_reasons():
    mix = _define_set_mix(11, "LLP64", ITERATIONS)
    assert mix["with constants"] >= ITERATIONS // 2 and mix["empty"] >= 1
    assert len(mix["reasons"]) >= 8, mix["reasons"]


# --------------------------------------------------------------------------- hostile headers (instrumented)


def _hostile_header(rng: random.Random) -> bytes:
    """Seeded C-preprocessor-aware inputs aimed at the work bounds, never larger than about 200 KiB."""
    kind = rng.randrange(8)
    width = rng.choice((2, 10, 100, 500))
    lines = []
    if kind == 0:  # a function-like body that repeats a wide argument
        lines.append("#define F(x) " + " ".join(["x"] * width))
        lines.append("#define G " + " ".join(["1"] * width))
        lines += [f"#define A{i} F(" + " ".join(["G"] * rng.randint(1, 9)) + ")" for i in range(rng.randint(1, 40))]
    elif kind == 1:  # nested function-like macros, each doubling
        depth = rng.randint(2, 12)
        lines.append("#define M0(x) (x + x)")
        lines += [f"#define M{i}(x) M{i - 1}(x) + M{i - 1}(x)" for i in range(1, depth)]
        lines += [f"#define USE{i} M{depth - 1}({i})" for i in range(rng.randint(1, 8))]
    elif kind == 2:  # runs of escaped quotes, terminated or not
        quote = rng.choice(('"', "'"))
        run = quote + ("\\" + quote) * rng.choice((rng.randint(1, 600), rng.randint(1, 30000))) + \
            (quote if rng.random() < 0.3 else "")
        lines += [f"#define S{i} {run}" for i in range(rng.randint(1, 3))]
    elif kind == 3:  # long literals with leading zeros, used through a wide macro
        literal = rng.choice(("0x", "0b", "0", "")) + "0" * rng.randint(100, 8100) + "1" + rng.choice(("", "u", "LL"))
        lines.append(f"#define N {literal}")
        lines.append("#define F(x) " + "+".join(["x"] * min(width, 250)))
        lines += [f"#define A{i} F(N)" for i in range(rng.randint(1, 30))]
    elif kind == 4:  # many parameters and arguments
        params = [f"p{i}" for i in range(rng.randint(1, 300))]
        lines.append("#define P(" + ", ".join(params) + ") " + " + ".join(params))
        lines += [f"#define C{i} P(" + ", ".join(["1"] * len(params)) + ")" for i in range(rng.randint(1, 20))]
    elif kind == 5:  # character constants of every length, and unterminated ones
        lines += [f"#define K{i} '" + "\\x41" * rng.randint(0, 600) + rng.choice(("'", "")) for i in range(8)]
    elif kind == 6:  # bodies around the body cap, and duplicates of them
        body = "1 + " * (defines.MAX_BODY // 4 + rng.randint(-5, 5)) + "1"
        lines += ["#define BIG " + body] * rng.randint(1, 10)
    else:  # mutual recursion through function-like and object-like macros
        lines += ["#define PING(x) PONG(x x)", "#define PONG(x) PING(x x)", "#define START PING(1)",
                  "#define SELF SELF + SELF", "#define LOOP(x) LOOP(LOOP(x))", "#define RUN LOOP(1)"]
    return ("\n".join(lines) + "\n").encode()


def test_hostile_headers_stay_within_the_work_and_size_bounds(monkeypatch):
    """Each input's work, expansion size and tokenized text are checked against fixed per-input ceilings."""
    tables = []
    tokenized = []
    table_type = defines.MacroTable
    tokenize = defines.tokenize

    class Recording(table_type):  # type: ignore[misc, valid-type]
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            tables.append(self)

    def counting(text, limit=defines.MAX_EXPR_TOKENS):
        tokenized.append(len(text))
        return tokenize(text, limit)

    monkeypatch.setattr(defines, "MacroTable", Recording)
    monkeypatch.setattr(defines, "tokenize", counting)
    rng = random.Random(12)
    slack = defines.MAX_LINE // 8 + defines.MAX_EXPANDED + defines.MAX_EXPR_TOKENS + 2
    reasons = set()
    for _ in range(ITERATIONS):
        raw = _hostile_header(rng)
        tables.clear()
        tokenized.clear()
        result = parse_defines(raw, rng.choice(("LLP64", "LP64", "ILP32")))
        _check_define_set(result)
        (table,) = tables
        assert table.peak <= defines.MAX_EXPANDED
        assert table.work <= defines.WORK_BUDGET + slack
        assert sum(tokenized) <= len(raw) and all(size <= defines.MAX_BODY for size in tokenized)
        reasons |= set(result.skipped)
    assert {defines.TOO_LARGE, defines.TOO_LONG, defines.NOT_INTEGER, defines.BAD_NUMBER, defines.UNKNOWN} <= reasons


def test_hostile_headers_are_not_slow():
    """Algorithmic guard (CPU time, generous bounds): inputs that took minutes before take milliseconds now."""
    amplifier = ("#define F(x) " + " ".join(["x"] * 500) + "\n#define G " + " ".join(["1"] * 500) + "\n" +
                 "".join(f"#define A{i} F(G G G G G G G G)\n" for i in range(40))).encode()
    quotes = ('#define A "' + '\\"' * 32000 + "\n").encode()
    quote_lines = b"".join(quotes.replace(b"#define A ", f"#define A{i} ".encode()) for i in range(30))
    literal = ("#define N 0x" + "0" * 8000 + "1\n#define F(x) " + "+".join(["x"] * 250) + "\n#define G(x) " +
               "+".join(["F(x)"] * 7) + "\n" + "".join(f"#define A{i} G(N)\n" for i in range(200))).encode()
    for raw in (amplifier, quote_lines, literal):
        start = time.process_time()
        parse_defines(raw, "LP64")
        if os.environ.get("SYMBOLIC_CONSTANTS_PERF"):
            assert time.process_time() - start < 10.0


# --------------------------------------------------------------------------- other inputs from the user or the view


NUMBER_PARTS = ("0x", "0X", "0b", "0o", "0", "1", "7", "9", "f", "F", "h", "H", "u", "U", "l", "L", "ll", "i64", "I64",
                "-", "+", " ", "\t", ".", "e", "x", "'", "_", "18446744073709551616", "9" * 30, "0" * 200, "١")


VALID_NUMBERS = ("0x80000002", "-1", "+7", "0b101", "0o17", "017", "80000002h", "0xFFFFFFFFUL", "10LL", "0x10i64",
                 "18446744073709551615", "-9223372036854775808", "42u", "  12  ")


def test_parse_int_text_fuzz():
    rng = random.Random(13)
    parsed = rejected = 0
    for _ in range(ITERATIONS):
        if rng.random() < 0.5:
            text = "".join(rng.choice(NUMBER_PARTS) for _ in range(rng.randint(0, 12)))
        elif rng.random() < 0.7:
            text = mutate(rng, rng.choice(VALID_NUMBERS).encode()).decode("utf-8", "replace")
        else:
            text = rng.choice(VALID_NUMBERS)
        try:
            value = parse_int_text(text)
        except ParseError:
            rejected += 1
            continue
        assert in_range(value)
        parsed += 1
    assert parsed >= 100 and rejected >= 100


SETTING_VALUES = (True, False, 0, 1, 20, 300, 5000, 10 ** 30, -1, 2.0, 2.5, float("nan"), float("inf"), "auto",
                  "all", "linux", "windows", "none", "macos", "", None, [], {}, ["auto"], b"auto", "x" * 10000,
                  object())


def test_options_from_values_fuzz():
    rng = random.Random(14)
    names = [name for name, _props in SETTINGS] + ["unknown", ""]
    warned = clean = 0
    for _ in range(ITERATIONS):
        values = {rng.choice(names): rng.choice(SETTING_VALUES) for _ in range(rng.randint(0, 6))}
        options, warnings = options_from_values(values)
        assert isinstance(options, Options) and all(isinstance(w, str) and len(w) < 300 for w in warnings)
        warned += bool(warnings)
        clean += not warnings
    assert warned >= 100 and clean >= 100
    for bad in ([], None, "values", 5):
        with pytest.raises(ParseError):
            options_from_values(bad)


FAMILY_FIELDS = ("view:E", "", "x" * 300, "E", "E-1", "ns::E", "9E", "e" * 80, 5, None, "any", "linux", "mars", True,
                 "view", "typelib")
MEMBER_NAMES = ("E_A", "E B", "", "x" * 200, "_", "A1", 5, None, b"E_A", "é")
MEMBER_VALUES = (0, 1, -1, 1 << 63, (1 << 64) - 1, 1 << 64, -(1 << 63) - 1, True, 2.5, None, "1")


def _random_record(rng: random.Random) -> object:
    if rng.randrange(20) == 0:
        return rng.choice(("record", 5, None, (), (1, 2, 3)))
    fields = [rng.choice(FAMILY_FIELDS) if rng.random() < 0.2 else default
              for default in ("view:E%d" % rng.randrange(50), "E%d" % rng.randrange(50), "title", "any", False,
                              "view")]
    family = Family(*fields)
    members = [(rng.choice(MEMBER_NAMES), rng.choice(MEMBER_VALUES)) if rng.random() < 0.5 else
               (f"E_{rng.randrange(1000)}", rng.randrange(1 << 32)) for _ in range(rng.randint(0, 6))]
    if rng.randrange(20) == 0:
        members.append(rng.choice(("member", (1,), None)))
    return family, members


def test_from_records_fuzz():
    rng = random.Random(15)
    built_any = skipped_any = 0
    for _ in range(ITERATIONS):
        records = [_random_record(rng) for _ in range(rng.randint(0, 8))]
        try:
            corpus, skipped = from_records("view", records)
        except ParseError as exc:  # only a family of another source is refused as a whole
            assert "not from source" in str(exc)
            continue
        assert skipped >= 0 and len(corpus.families) <= len(records)
        assert all(fam.source == "view" for fam in corpus.families.values())
        built_any += bool(corpus.constants)
        skipped_any += bool(skipped)
    assert built_any >= 500 and skipped_any >= 500


NAME_PARTS = ("_DEFINES_", "8", "16", "32", "64", "_", "2", "16", "17", "0", "HKEY", "::", "ns", " ", "é", "x" * 70,
              "__imp_", "_imp__", "j_", "@", "12", "A", "W", "RegOpenKeyEx", "socket", "\x00",
              # digits str.isdigit() accepts but int() refuses or reads as another number, and too many digits
              "²", "①", "١", "٢", "２", "9" * 5000)


VALID_NAMES = ("HKEY_DEFINES_64", "HKEY_DEFINES_64_2", "WM_DEFINES_32_16", "ns::FOO_DEFINES_32", "__imp_RegOpenKeyExW",
               "_imp__socket@12", "j_mmap", "SendMessageW")


def test_type_and_callee_names_fuzz():
    rng = random.Random(16)
    stems = 0
    for _ in range(ITERATIONS):
        if rng.random() < 0.5:
            text = "".join(rng.choice(NAME_PARTS) for _ in range(rng.randint(0, 8)))
        elif rng.random() < 0.6:
            text = mutate(rng, rng.choice(VALID_NAMES).encode()).decode("utf-8", "replace")
        else:
            text = rng.choice(VALID_NAMES)
        stem = stem_of(text)  # never raises, whatever the digits
        if stem is not None:
            stems += 1
            assert stem and text.startswith(stem) and "_DEFINES_" in text
            index = text.rpartition("_DEFINES_")[2].partition("_")[2]
            assert not index or (index.isascii() and index.isdigit() and len(index) <= 2)
        family = sanitize_family(stem or text)
        assert is_identifier(family, 64)
        callee = normalize_callee(text)
        assert isinstance(callee, str) and len(callee) <= MAX_CALLEE
        for index in (0, 1, 2, 63, 64, -1):
            assert all(isinstance(f, str) for f in families_for_call(text, index, rng.choice(("windows", "linux"))))
    assert stems >= 100


CONDITIONS = ("defined(FEATURE) && FEATURE == 1", "__LONG_MAX > 0x7fffffff", "F(2) == 2 && true", "!defined X",
              "(1 ? 2 : 3) << 4", "'A' == 65", "SELF + 1")


def test_macro_conditions_fuzz():
    table = MacroTable("LP64")
    for line in ("__LONG_MAX 0x7fffffffffffffffL", "FEATURE 1", "F(x) (x)", "SELF SELF", "X 1"):
        table.define(line)
    rng = random.Random(17)
    truths = errors = 0
    for _ in range(ITERATIONS):
        text = mutate(rng, rng.choice(CONDITIONS).encode()).decode("utf-8", "replace")
        try:
            truth = table.condition(text)
        except ParseError:
            errors += 1
            continue
        assert isinstance(truth, bool)
        truths += 1
    assert truths >= 200 and errors >= 200


# --------------------------------------------------------------------------- gzip framing


def _gzip_member(payload: bytes, flags: int = 0, extra: bytes = b"", name: bytes = b"", comment: bytes = b"",
                 header_crc: bool = False, mtime: int = 0, os_byte: int = 255) -> bytes:
    """A gzip member built field by field (RFC 1952), so the fuzzer can bend each field on its own."""
    flg = flags | (4 if extra else 0) | (8 if name else 0) | (16 if comment else 0) | (2 if header_crc else 0)
    header = b"\x1f\x8b\x08" + bytes([flg & 0xFF]) + struct.pack("<I", mtime & 0xFFFFFFFF) + b"\x00" + bytes([os_byte])
    if extra:
        header += struct.pack("<H", len(extra) & 0xFFFF) + extra
    if name:
        header += name + b"\x00"
    if comment:
        header += comment + b"\x00"
    if header_crc:
        header += struct.pack("<H", zlib.crc32(header) & 0xFFFF)
    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = deflate.compress(payload) + deflate.flush()
    return header + body + struct.pack("<II", zlib.crc32(payload), len(payload) & 0xFFFFFFFF)


def test_load_bundled_fuzz_on_the_gzip_framing():
    """Header fields, optional fields, trailer and member boundaries are bent one at a time."""
    payload = _bundled_document()
    rng = random.Random(18)
    outcomes = {"loaded": 0, "error": 0}
    messages = set()
    for _ in range(ITERATIONS):
        choice = rng.randrange(9)
        if choice == 0:  # fields the decoder must skip
            data = _gzip_member(payload, extra=bytes(rng.randrange(256) for _ in range(rng.randint(1, 40))),
                                name=b"constants.json", comment=b"x" * rng.randint(1, 30), header_crc=rng.random() < 0.5,
                                mtime=rng.randrange(1 << 32), os_byte=rng.randrange(256))
        elif choice == 1:  # an inflated or truncated extra-field length
            data = bytearray(_gzip_member(payload, extra=b"ab"))
            data[10:12] = struct.pack("<H", rng.choice((0, 1, 3, 0xFFFF, rng.randrange(1 << 16))))
            data = bytes(data)
        elif choice == 2:  # a wrong CRC or size in the trailer
            data = bytearray(_gzip_member(payload))
            data[-rng.randint(1, 8)] ^= 1 << rng.randrange(8)
            data = bytes(data)
        elif choice == 3:  # reserved flag bits, another method
            data = bytearray(_gzip_member(payload, flags=rng.choice((0x20, 0x40, 0x80))))
            if rng.random() < 0.5:
                data[2] = rng.randrange(256)
            data = bytes(data)
        elif choice == 4:  # a second member or trailing bytes
            data = _gzip_member(payload) + rng.choice((_gzip_member(b"{}"), b"\x00", b"\x1f\x8b", b"junk"))
        elif choice == 5:  # cut anywhere
            whole = _gzip_member(payload)
            data = whole[:rng.randrange(len(whole))]
        elif choice == 6:  # a name or comment without its terminating zero
            data = _gzip_member(payload, name=b"n")
            data = data[:10] + b"never terminated" * rng.randint(1, 4)
        elif choice == 7:  # an inflated size field with a valid stream
            data = bytearray(_gzip_member(payload))
            data[-4:] = struct.pack("<I", rng.choice((0, len(payload) + 1, 0xFFFFFFFF)))
            data = bytes(data)
        else:  # the plain member
            data = _gzip_member(payload, mtime=rng.randrange(1 << 32))
        try:
            corpus = load_bundled(data)
        except ParseError as exc:
            outcomes["error"] += 1
            messages.add(str(exc).split(":")[0][:40])
            continue
        _check_corpus(corpus)
        outcomes["loaded"] += 1
    assert outcomes["loaded"] >= 200 and outcomes["error"] >= 500
    assert len(messages) >= 3, messages



# --------------------------------------------------------------------------- real token streams, mutated


def _line(*parts) -> List[Token]:
    return [Token(*part) for part in parts]


TOKEN_LINES = (
    _line(("text", "mov "), ("text", "ecx"), ("separator", ", "), ("integer", "0x80000002", 0x80000002, 4)),
    _line(("text", "push "), ("possible_address", "0x80000002", 0xFFFFFFFF80000002, 4)),
    _line(("text", "cmp "), ("text", "eax"), ("separator", ", "), ("integer", "0xffffffff", (1 << 64) - 1, 4)),
    _line(("text", "cmp "), ("text", "dword "), ("begin_memory", "["), ("text", "rbp"), ("text", "-"),
          ("integer", "0x8", 8, 1), ("end_memory", "]"), ("separator", ", "), ("integer", "0x5", 5, 4)),
    _line(("text", "enter "), ("integer", "0x10", 0x10, 2), ("separator", ", "), ("integer", "0x0", 0, 1)),
    _line(("text", "call "), ("code_relative", "0x401000", 0x401000, 8)),
    _line(("text", "RegOpenKeyExW("), ("integer", "0x80000002", 0x80000002, 8, 1, 0x1400010A0), ("text", ", "),
          ("integer", "0", 0, 4, 0xFFFFFFFF, 0x1400010A5)),
)


def _mutate_tokens(rng: random.Random, tokens: Sequence[Token]) -> List[object]:
    out: List[object] = list(tokens)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(6)
        index = rng.randrange(len(out)) if out else 0
        if choice == 0 and out:
            del out[index]
        elif choice == 1 and out:
            out.insert(index, out[index])
        elif choice == 2 and out:
            rng.shuffle(out)
        elif choice == 3 and out and isinstance(out[index], Token):
            token = out[index]
            try:
                out[index] = Token(rng.choice(TOKEN_KINDS), token.text, rng.choice((token.value, 0, (1 << 64) - 1)),
                                   rng.choice((token.size, 0, 3, 8)), rng.choice((token.operand, 0, 0xFFFFFFFF)),
                                   rng.choice((token.address, 0, 0x401000)))
            except ParseError:
                pass
        elif choice == 4:
            out += [rng.choice(rng.choice(TOKEN_LINES))] * rng.randint(1, 300)
        else:
            out.insert(index, rng.choice(("junk", None, 5)))
    return out


def test_integer_operands_fuzz_on_real_token_streams():
    rng = random.Random(20)
    found = refused = 0
    for _ in range(ITERATIONS):
        tokens = _mutate_tokens(rng, rng.choice(TOKEN_LINES))
        il = rng.random() < 0.3
        try:
            sites = integer_operands(0x401000, tokens, 4, rng.choice((4, 8)), il)
        except ParseError:
            refused += 1
            continue
        separators = sum(1 for t in tokens if isinstance(t, Token) and t.kind == "separator")
        for site in sites:
            assert site.width in (1, 2, 4, 8)
            assert il or site.operand <= separators
        found += bool(sites)
    assert found >= 500 and refused >= 100
