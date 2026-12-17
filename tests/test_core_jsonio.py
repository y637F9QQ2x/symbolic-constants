"""Bounded JSON decoding and deterministic encoding."""

from __future__ import annotations

import pytest

from symbolic_constants.core.errors import LimitError, ParseError
from symbolic_constants.core.jsonio import MAX_NUMBER_DIGITS, dumps_compact, loads_bounded, nesting_depth


def test_round_trip_and_compact_sorted_output():
    value = {"b": [1, 2, {"c": None}], "a": "caf" + chr(0xE9)}
    text = dumps_compact(value)
    assert text == '{"a":"caf\\u00e9","b":[1,2,{"c":null}]}'
    assert loads_bounded(text, 100) == value


def test_depth_prescan_ignores_brackets_in_strings():
    assert nesting_depth('{"a": "[[[[[[", "b": [1]}') == 2
    assert nesting_depth('"\\"[[["') == 0
    assert nesting_depth("]]]") == 0
    with pytest.raises(LimitError):
        nesting_depth("[" * 65)
    assert loads_bounded("[" * 64 + "]" * 64, 1000) is not None


def test_deep_nesting_never_reaches_the_decoder():
    with pytest.raises(LimitError):
        loads_bounded("[" * 100000, 200000)
    with pytest.raises(LimitError):
        loads_bounded("[" * 3, 10, max_depth=2)


def test_size_and_number_caps():
    with pytest.raises(LimitError):
        loads_bounded("[1, 2]", 3)
    assert loads_bounded("1" * MAX_NUMBER_DIGITS, 100) == int("1" * MAX_NUMBER_DIGITS)
    with pytest.raises(LimitError):
        loads_bounded("1" * (MAX_NUMBER_DIGITS + 1), 1000)
    assert loads_bounded('"' + "9" * 500 + '"', 1000) == "9" * 500
    assert loads_bounded("1e400", 100) == float("inf")


@pytest.mark.parametrize("text", ["", "{", "[1,]", '{"a": 1, "a": 2}', "NaN", "[Infinity]", "-Infinity",
                                  "nul", "[1] [2]"])
def test_invalid_json_raises_parse_error(text):
    with pytest.raises(ParseError):
        loads_bounded(text, 100)


def test_argument_errors():
    with pytest.raises(TypeError):
        loads_bounded(b"[]", 10)
    with pytest.raises(ValueError):
        loads_bounded("[]", -1)
    with pytest.raises(ValueError):
        loads_bounded("[]", True)
    with pytest.raises(ValueError):
        loads_bounded("[]", 10, max_depth=0)
    with pytest.raises(ValueError):
        loads_bounded("[]", 10, max_depth=65)
