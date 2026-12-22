"""The corpus: bundled document validation, sources, merging and lookup."""

from __future__ import annotations

import gzip
import json

import pytest

from symbolic_constants.core import corpus as corpus_mod
from symbolic_constants.core.corpus import (Constant, Family, build, empty, flag_members, from_records, is_identifier,
                                            load_bundled, merge, summary)
from symbolic_constants.core.errors import LimitError, ParseError


def document(families=None, **extra):
    doc = {"format": "symbolic-constants", "version": 1, "families": families if families is not None else [
        {"id": "HKEY", "title": "keys", "os": "windows", "flags": False,
         "members": [["HKEY_LOCAL_MACHINE", -2147483646], ["HKEY_CURRENT_USER", -2147483647]]},
        {"id": "O", "title": "open", "os": "linux", "flags": True,
         "members": [["O_CREAT", 64, ["x86_64", "i386"]], ["O_CREAT", 256, ["mips"]], ["O_RDONLY", 0]]},
    ]}
    doc.update(extra)
    return doc


def packed(doc) -> bytes:
    return gzip.compress(json.dumps(doc).encode(), mtime=0)


def test_a_minimal_document_loads():
    corpus = load_bundled(packed(document(source="test data")))
    assert len(corpus) == 5
    assert set(corpus.families) == {"bundled:windows:HKEY", "bundled:linux:O"}
    family = corpus.family("bundled:linux:O")
    assert family.name == "O" and family.flags and family.source == "bundled" and family.os == "linux"
    assert [c.name for c in corpus.named("O_CREAT")] == ["O_CREAT", "O_CREAT"]
    assert corpus.named("NOPE") == ()
    assert summary(corpus) == {"bundled:linux:O": 3, "bundled:windows:HKEY": 2}


def test_lookup_by_width_os_and_arch():
    corpus = load_bundled(packed(document()))
    hits = corpus.lookup(0xFFFFFFFF80000002, 8, "windows", "x64")
    assert [c.name for c in hits] == ["HKEY_LOCAL_MACHINE"]
    assert [c.name for c in corpus.lookup(0x80000002, 4, "windows", None)] == ["HKEY_LOCAL_MACHINE"]
    assert [c.name for c in corpus.lookup(64, 4, "linux", "x86_64")] == ["O_CREAT"]
    assert corpus.lookup(64, 4, "linux", "mips") == ()
    assert [c.value for c in corpus.lookup(256, 4, "linux", "mips")] == [256]
    assert corpus.lookup(64, 4, "linux", None) == ()  # an unknown architecture has only arch-free values
    assert corpus.lookup(64, 4, "windows", "x86_64", include_other_os=False) == ()
    assert [c.name for c in corpus.lookup(0, 4, "linux", "m68k")] == ["O_RDONLY"]
    assert corpus.lookup(0x80000002, 4, "linux", None, include_other_os=False) == ()


@pytest.mark.parametrize("doc", [
    [],
    {"format": "other", "version": 1, "families": []},
    {"format": "symbolic-constants", "version": 2, "families": []},
    {"format": "symbolic-constants", "version": "1", "families": []},
    {"format": "symbolic-constants", "version": True, "families": []},
    {"format": "symbolic-constants", "version": 1},
    {"format": "symbolic-constants", "version": 1, "families": {}},
    {"format": "symbolic-constants", "version": 1, "families": [], "extra": 1},
    {"format": "symbolic-constants", "version": 1, "families": [], "source": 5},
    document([{"id": "A", "title": "t", "os": "windows", "flags": False}]),
    document([{"id": "1A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1]]}]),
    document([{"id": "A", "title": 5, "os": "windows", "flags": False, "members": [["A_B", 1]]}]),
    document([{"id": "A", "title": "t", "os": "any", "flags": False, "members": [["A_B", 1]]}]),
    document([{"id": "A", "title": "t", "os": "beos", "flags": False, "members": [["A_B", 1]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": 1, "members": [["A_B", 1]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": []}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A B", 1]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", True]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1.5]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1 << 64]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", -(1 << 63) - 1]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B"]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1, [], 4]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1, []]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1, ["vax"]]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1, ["x64", "x64"]]]}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": "A_B"}]),
    document([{"id": "A", "title": "t", "os": "windows", "flags": False, "members": [["A_B", 1]]},
              {"id": "A", "title": "other", "os": "windows", "flags": False, "members": [["A_C", 1]]}]),
])
def test_every_schema_violation_is_rejected(doc):
    with pytest.raises(ParseError):
        load_bundled(packed(doc))


def test_identifier_and_text_limits():
    long_name = "A" * 129
    with pytest.raises(ParseError):
        load_bundled(packed(document([{"id": "A", "title": "t", "os": "windows", "flags": False,
                                       "members": [[long_name, 1]]}])))
    with pytest.raises(ParseError):
        load_bundled(packed(document([{"id": "A", "title": "t" * 300, "os": "windows", "flags": False,
                                       "members": [["A_B", 1]]}])))
    assert is_identifier("_X1") and not is_identifier("") and not is_identifier(5) and not is_identifier("a-b")
    assert not is_identifier("x" * 129) and is_identifier("x" * 64, 64) and not is_identifier("x" * 65, 64)


def test_decoding_failures_are_parse_errors():
    with pytest.raises(ParseError):
        load_bundled(gzip.compress(b"\xff\xfe not utf-8", mtime=0))
    with pytest.raises(ParseError):
        load_bundled(b"not gzip")
    with pytest.raises(LimitError):
        load_bundled(packed(document()), limit=10)


def test_caps_on_families_and_members(monkeypatch):
    monkeypatch.setattr(corpus_mod, "MAX_FAMILIES", 1)
    with pytest.raises(LimitError):
        load_bundled(packed(document()))
    monkeypatch.setattr(corpus_mod, "MAX_FAMILIES", 4096)
    monkeypatch.setattr(corpus_mod, "MAX_CONSTANTS", 3)
    with pytest.raises(LimitError):
        load_bundled(packed(document()))


def test_a_member_count_larger_than_the_document_is_refused_before_allocation(monkeypatch):
    monkeypatch.setattr(corpus_mod, "_MIN_MEMBER_CHARS", 10 ** 6)
    with pytest.raises(LimitError, match="claims more members"):
        load_bundled(packed(document()))


def family(fid="view:E", name="E", source="view", os="any", flags=False, title="t"):
    return Family(fid, name, title, os, flags, source)


def test_records_from_view_sources_skip_bad_members():
    built, skipped = from_records("view", [(family(), [("E_A", 1), ("E B", 2), ("E_C", 1 << 70), ("E_D", True)])])
    assert [c.name for c in built.constants] == ["E_A"] and skipped == 3
    with pytest.raises(ValueError):
        from_records("nowhere", [])
    with pytest.raises(ParseError):
        from_records("view", [(family(source="typelib"), [])])
    with pytest.raises(LimitError):
        from_records("view", [(family("view:A", "A"), []), (family("view:B", "B"), [])], max_families=1)
    with pytest.raises(LimitError):
        from_records("view", [(family(), [("A", 1), ("B", 2)])], max_constants=1)


@pytest.mark.parametrize("bad", [
    Family("", "E", "t", "any", False, "view"),
    Family("x", "E-1", "t", "any", False, "view"),
    Family("x", "E", 5, "any", False, "view"),
    Family("x", "E", "t", "mars", False, "view"),
    Family("x", "E", "t", "any", "no", "view"),
    Family("x", "E", "t", "any", False, "elsewhere"),
    "not a family",
])
def test_invalid_families_are_rejected(bad):
    with pytest.raises(ParseError):
        build([bad], [])


def test_build_rejects_invalid_constants():
    fam = family()
    for bad in (Constant("E A", 1, fam.id), Constant("E_A", 1 << 64, fam.id), Constant("E_A", 1, "view:missing"),
                Constant("E_A", 1, fam.id, ("vax",)), Constant("E_A", 1, fam.id, ["x64"]), "constant"):
        with pytest.raises(ParseError):
            build([fam], [bad])
    with pytest.raises(LimitError):
        build([fam], [Constant("A", 1, fam.id), Constant("B", 1, fam.id)], max_constants=1)
    with pytest.raises(LimitError):
        build([fam, family("view:F", "F")], [], max_families=1)


def test_merge_deduplicates():
    one, _ = from_records("view", [(family(), [("E_A", 1), ("E_B", 2)])])
    two, _ = from_records("view", [(family(), [("E_A", 1)])])
    merged = merge(one, two, empty())
    assert [c.name for c in merged.constants] == ["E_A", "E_B"]
    assert len(merge()) == 0
    with pytest.raises(TypeError):
        merge(one, "two")


def test_flag_members_of_a_family():
    corpus = load_bundled(packed(document()))
    assert flag_members(corpus, "bundled:linux:O", 4, "x86_64") == (("O_CREAT", 64), ("O_RDONLY", 0))
    assert flag_members(corpus, "bundled:windows:HKEY", 4) == ()
    assert flag_members(corpus, "bundled:none", 4) == ()


def test_constant_arch_filter():
    assert Constant("A", 1, "f").for_arch(None)
    assert Constant("A", 1, "f", ("x86_64",)).for_arch("x86_64")
    assert not Constant("A", 1, "f", ("x86_64",)).for_arch("mips")
    assert not Constant("A", 1, "f", ("x86_64",)).for_arch(None)


def test_one_bad_family_never_discards_the_others():
    good = family("view:GOOD", "GOOD")
    records = [
        (good, [("GOOD_A", 1), ("GOOD_B", 2)]),
        (family("view:ns::FOO_DEFINES_32", "ns::FOO"), [("FOO_A", 1)]),
        (family("view:x y_DEFINES_8", "x y"), [("X_A", 1), ("X_B", 2)]),
        (family("view:LONG", "L" * 80), [("L_A", 1)]),
        (family("view:GOOD", "OTHER"), [("OTHER_A", 3)]),  # another family under a taken id
        "not a record", (good,), (good, 5), (good, ["bad member", ("ok_name", 9)]),
        ("not a family", [("A", 1)]),
    ]
    built, skipped = from_records("view", records)
    assert sorted(c.name for c in built.constants) == ["GOOD_A", "GOOD_B", "ok_name"]
    assert list(built.families) == ["view:GOOD"]
    # 2 + 3 + 2 + 2 (bad families with their members), 1 + 1 + 1 (bad records), 1 (bad member), 2 (bad family)
    assert skipped == 2 + 3 + 2 + 2 + 3 + 1 + 2
    with pytest.raises(ParseError):  # a record of another source is a caller's mistake
        from_records("view", [(family(source="typelib"), [])])


def test_lookup_with_architecture_tags_per_operating_system():
    doc = document()
    doc["families"].append({"id": "SO", "title": "win", "os": "windows", "flags": False,
                            "members": [["SO_WIN", 64, ["x64"]]]})
    corpus = load_bundled(packed(doc))
    tags = {"linux": "x86_64", "windows": "x64"}
    assert [c.name for c in corpus.lookup(64, 4, "windows", tags)] == ["O_CREAT", "SO_WIN"]
    assert [c.name for c in corpus.lookup(64, 4, "windows", "x64")] == ["SO_WIN"]
    assert [c.name for c in corpus.lookup(64, 4, "windows", "x86_64")] == ["O_CREAT"]
    assert corpus.lookup(64, 4, "linux", {"linux": None}) == ()
    assert corpus_mod.arch_for({"linux": 5}, "linux") is None and corpus_mod.arch_for("arm", "linux") == "arm"
    assert flag_members(corpus, "bundled:linux:O", 4, tags) == (("O_CREAT", 64), ("O_RDONLY", 0))


def _source(source: str, count: int, members: int = 1):
    records = [(Family(f"{source}:E{index}", f"E{index}", "t", "any", False, source),
                [(f"{source.upper()}_{index}_{member}", member) for member in range(members)]) for index in range(count)]
    corpus, skipped = from_records(source, records)
    assert skipped == 0
    return corpus


def test_the_bundled_view_and_type_library_corpora_merge_at_their_full_caps():
    """name_sources merges three sources; the view and the type libraries may each fill their own caps."""
    from pathlib import Path

    raw = (Path(__file__).resolve().parent.parent / "symbolic_constants" / "data" / "constants.json.gz").read_bytes()
    bundled = load_bundled(raw)
    view = _source("view", corpus_mod.MAX_SOURCE_FAMILIES)
    typelib = _source("typelib", corpus_mod.MAX_SOURCE_FAMILIES)
    merged = merge(bundled, view, typelib)
    assert len(merged.families) == len(bundled.families) + 2 * corpus_mod.MAX_SOURCE_FAMILIES == 65_584
    assert len(merged) == len(bundled) + 2 * corpus_mod.MAX_SOURCE_FAMILIES


def test_the_caps_of_a_merge_follow_its_inputs(monkeypatch):
    first, second, third = _source("bundled", 2, 3), _source("view", 2, 3), _source("typelib", 2, 3)
    monkeypatch.setattr(corpus_mod, "MAX_SOURCE_FAMILIES", 2)  # each input fills the source caps exactly
    monkeypatch.setattr(corpus_mod, "MAX_SOURCE_CONSTANTS", 6)
    merged = merge(first, second, third)
    assert len(merged.families) == 6 and len(merged) == 18
    assert len(merge(first, first)) == 6  # duplicates once


def test_from_records_offers_only_identifiers_but_the_alias_check_sees_every_member():
    """The corpus keeps the names that can be offered; whether another member holds a value is judged on the
    records themselves (enumplan.aliased_values), so a member the corpus leaves out still counts there."""
    from symbolic_constants.core.enumplan import aliased_values

    family = Family("view:KIND", "KIND", "enum KIND", "any", False, "view")
    hidden = ["B$TWO", chr(0xC9) + "TAT_TWO", "B" * (corpus_mod.MAX_NAME + 1), "2ND"]
    members = [(name, 5) for name in hidden] + [("A_ONE", 5), ("A_SIX", 6), ("B" * corpus_mod.MAX_NAME, 7)]
    corpus, skipped = from_records("view", [(family, members)])
    assert {c.name for c in corpus.constants} == {"A_ONE", "A_SIX", "B" * corpus_mod.MAX_NAME}
    assert skipped == len(hidden)
    assert aliased_values(members, 4) == frozenset({5})
    assert aliased_values([(c.name, c.value) for c in corpus.constants], 4) == frozenset()  # the corpus alone: blind


def test_a_name_longer_than_the_limit_is_counted_apart_never_dropped_silently():
    """A member whose name is a C identifier longer than :data:`MAX_NAME` is a limit of this plugin: it is counted in
    ``dropped`` (the caller says so), apart from one that is no C identifier at all (no name this plugin offers)."""
    long_name = "L_" + "X" * corpus_mod.MAX_NAME
    dropped = corpus_mod.Dropped()
    assert not dropped
    built, skipped = from_records("view", [(family(), [("E_A", 1), (long_name, 2), ("B$TWO", 3), (long_name, 1 << 70)])],
                                  dropped=dropped)
    assert [constant.name for constant in built.constants] == ["E_A"] and skipped == 3
    assert dropped.long_names == 1 and dropped.families == [] and dropped  # the value out of range is no name
    bad = corpus_mod.Dropped()
    from_records("view", [(family("view:A", "A"), [("A_X", 1)]), (family("view:A", "B"), [("B_X", 1)]),
                          (Family("view:C", "9C", "t", "any", False, "view"), [("C_X", 1)]), ("no pair",)],
                 dropped=bad)
    assert bad.long_names == 0 and len(bad.families) == 3
    assert any("another family with the id view:A" in text for text in bad.families)
