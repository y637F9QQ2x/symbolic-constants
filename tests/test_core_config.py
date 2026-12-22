"""Settings schema and validation."""

from __future__ import annotations

import pytest

from symbolic_constants.core.config import (BUNDLED_SETS, SETTINGS, SETTINGS_GROUP, Options, key,
                                            options_from_values)
from symbolic_constants.core.errors import ParseError


def test_schema():
    names = [name for name, _props in SETTINGS]
    assert names == ["bundledSets", "typeLibraries", "maxCandidates", "overwrite", "showReport"]
    titles = {name: props["title"] for name, props in SETTINGS}
    assert titles == {"bundledSets": "Bundled constant sets", "typeLibraries": "Search type library enumerations",
                      "maxCandidates": "Names listed", "overwrite": "Replace existing constant displays",
                      "showReport": "Show report"}
    for _name, props in SETTINGS:
        assert {"title", "type", "default", "description"} <= set(props)
    assert dict(SETTINGS)["bundledSets"]["enum"] == list(BUNDLED_SETS)
    assert key("overwrite") == f"{SETTINGS_GROUP}.overwrite" == "symbolic_constants.overwrite"


def test_defaults():
    options, warnings = options_from_values({})
    assert options == Options() and warnings == ()
    assert options.bundled_sets == "auto" and options.type_libraries and options.max_candidates == 300
    assert not options.overwrite and options.show_report


def test_values_are_used():
    options, warnings = options_from_values({"bundledSets": "linux", "typeLibraries": False, "maxCandidates": 50,
                                             "overwrite": True, "showReport": False})
    assert options == Options("linux", False, 50, True, False) and warnings == ()
    assert options_from_values({"maxCandidates": 60.0})[0].max_candidates == 60


@pytest.mark.parametrize("values, field, fallback", [
    ({"bundledSets": "macos"}, "bundled_sets", "auto"),
    ({"bundledSets": 5}, "bundled_sets", "auto"),
    ({"typeLibraries": "yes"}, "type_libraries", True),
    ({"overwrite": 1}, "overwrite", False),
    ({"showReport": None}, "show_report", True),
    ({"maxCandidates": "many"}, "max_candidates", 300),
    ({"maxCandidates": True}, "max_candidates", 300),
    ({"maxCandidates": 2.5}, "max_candidates", 300),
    ({"maxCandidates": 5}, "max_candidates", 20),
    ({"maxCandidates": 10 ** 9}, "max_candidates", 5000),
])
def test_bad_values_fall_back_with_a_warning(values, field, fallback):
    options, warnings = options_from_values(values)
    assert getattr(options, field) == fallback and len(warnings) == 1 and "symbolic_constants." in warnings[0]


def test_invalid_input_and_direct_construction():
    with pytest.raises(ParseError):
        options_from_values([("overwrite", True)])
    for bad in (dict(bundled_sets="x"), dict(type_libraries=1), dict(max_candidates=10), dict(max_candidates=True),
                dict(show_report="no")):
        with pytest.raises(ParseError):
            Options(**bad)


def test_warnings_show_bad_values_briefly():
    class Unprintable:
        def __repr__(self):
            raise RuntimeError("no repr")

    options, warnings = options_from_values({"bundledSets": "x" * 10000, "overwrite": Unprintable(),
                                             "maxCandidates": [1] * 5000})
    assert options == Options() and len(warnings) == 3
    assert all(len(warning) < 200 for warning in warnings)
    assert any("<Unprintable>" in warning for warning in warnings) and any("..." in warning for warning in warnings)


def test_problems_are_texts_and_take_no_part_in_comparisons():
    assert Options(problems=("a setting could not be used as stored: x",)) == Options()
    for bad in (["x"], ("x", 1), "x"):
        with pytest.raises(ParseError, match="problems must be a tuple of texts"):
            Options(problems=bad)
