"""The stored equates: round trip, strict parsing, caps, rebasing and the recently used families."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from symbolic_constants.core import state as state_mod
from symbolic_constants.core.errors import LimitError, ParseError
from symbolic_constants.core.state import Equate, RecordConflict, Site, State, StateTooLarge

HKLM = Equate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, "HKEY", "HKEY_DEFINES_64", 8, "bundled")


def site(address=0x140001000, operand=1, value=0xFFFFFFFF80000002, prev=0, typeid=""):
    return Site(address, operand, value, "x86_64", prev, typeid)


def test_round_trip():
    state = State(0x140000000).with_applied(HKLM, [site(), site(0x140001010, prev=7)]).touch_family("HKEY")
    state = state.with_headers(["WINCRYPT_DEFINES_32"])
    again = State.from_json(state.to_json())
    assert again == state and again.site_count == 2 and bool(again)
    assert again.equate(HKLM.key).sites[1].prev_display == 7 and again.equate("missing") is None
    assert not State() and State().to_json() == State.from_json(State().to_json()).to_json()


def test_applying_again_records_the_display_the_caller_decided_to_keep():
    """The caller (``core.policy.previous_display``) decides which display an application keeps to put back; a
    site recorded before for the same operand is replaced in its place, never kept with a stale display."""
    state = State().with_applied(HKLM, [site(prev=7, typeid="old")])
    state = state.with_applied(HKLM, [site(prev=12, typeid="ours"), site(0x2000)])
    sites = state.equate(HKLM.key).sites
    assert [(s.address, s.prev_display, s.prev_typeid) for s in sites] == [(0x140001000, 12, "ours"), (0x2000, 0, "")]
    again = state.with_applied(HKLM, [site(0x2000, prev=4)])
    assert [(s.address, s.prev_display) for s in again.equate(HKLM.key).sites] == [(0x140001000, 12), (0x2000, 4)]
    other = Equate("HKEY_CURRENT_USER", 0xFFFFFFFF80000001, "HKEY", "HKEY_DEFINES_64", 8, "bundled")
    state = state.with_applied(other, [site(0x3000, value=0xFFFFFFFF80000001)])
    assert [e.name for e in state.equates] == ["HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"]


def test_sites_replacement_and_removal():
    state = State().with_applied(HKLM, [site(), site(0x2000)])
    trimmed = state.with_sites(HKLM.key, [site()])
    assert trimmed.equate(HKLM.key).sites == (site(),)
    assert trimmed.with_sites(HKLM.key, []).equates == ()
    assert state.without(HKLM.key).equates == () and state.without("other") == state


def test_recent_families_are_an_mru_of_sixteen():
    state = State()
    for index in range(20):
        state = state.touch_family(f"F{index}")
    state = state.touch_family("F10")
    assert state.recent[0] == "F10" and len(state.recent) == 16 and state.recent.count("F10") == 1
    assert state.touch_family("") is state and state.touch_family(5) is state


def test_headers_are_capped(monkeypatch):
    monkeypatch.setattr(state_mod, "MAX_HEADERS", 3)
    state = State().with_headers(["A", "B"]).with_headers(["B", "C", "D"])
    assert state.headers == ("B", "C", "D")


def test_a_reimported_header_name_counts_as_the_newest(monkeypatch):
    """Importing an enumeration name again moves it to the newest end, so the cap drops the truly oldest import."""
    monkeypatch.setattr(state_mod, "MAX_HEADERS", 3)
    state = State().with_headers(["A", "B", "C"]).with_headers(["A"])
    assert state.headers == ("B", "C", "A") and state.headers_dropped == ()
    capped = state.with_headers(["D"])
    assert capped.headers == ("C", "A", "D") and capped.headers_dropped == ("B",)
    assert State().with_headers(["A", "A"]).headers == ("A",)


def test_no_capped_field_of_the_record_drops_anything_silently(monkeypatch):
    """One cap policy for every capped field of the record: a change that would pass the cap of the equates, the
    sites or the stored text is refused, and a list of ranking hints that keeps its newest entries (the header
    enumerations) hands back what it drops (:attr:`State.headers_dropped`, carried over to every state derived from
    it, never stored), so the command can say so."""
    monkeypatch.setattr(state_mod, "MAX_HEADERS", 3)
    state = State().with_headers(["A", "B"])
    assert state.headers_dropped == ()
    capped = state.with_headers(["B", "C", "D", "E"])
    assert capped.headers == ("C", "D", "E") and capped.headers_dropped == ("A", "B")
    assert capped.at_base(0x1000).touch_family("F").headers_dropped == ("A", "B")
    assert capped == State(headers=("C", "D", "E"))  # what was dropped takes no part in comparisons
    assert State.from_json(capped.to_json()).headers_dropped == ()
    assert set(state_mod.CAP_POLICY) == {"equates", "sites", "text", "recent", "headers"}
    assert {field for field, policy in state_mod.CAP_POLICY.items() if policy == "refused"} == {
        "equates", "sites", "text"}
    monkeypatch.setattr(state_mod, "MAX_EQUATES", 1)
    with pytest.raises(StateTooLarge):
        State().with_applied(HKLM, [site()]).with_applied(Equate("A", 1, "A", "A_DEFINES_32", 4, "user"), [site()])


def test_rebase_moves_sites():
    state = State(0x400000).with_applied(HKLM, [site(0x401000)])
    moved = state.at_base(0x10000000)
    assert moved.base == 0x10000000 and moved.equate(HKLM.key).sites[0].address == 0x10001000
    assert moved.at_base(None) is moved
    assert State().at_base(0x1000).base == 0x1000
    assert state.at_base(0x400000) == state
    with pytest.raises(ParseError):
        State(0x10000000).with_applied(HKLM, [site(0x10)]).at_base(0)
    with pytest.raises(ParseError):
        state.at_base(-1)


def valid_document():
    return json.loads(State(0x1000).with_applied(HKLM, [site()]).touch_family("HKEY").to_json())


def mutate(change):
    document = valid_document()
    change(document)
    return json.dumps(document)


@pytest.mark.parametrize("change", [
    lambda d: d.update(format="other"),
    lambda d: d.update(version=0),
    lambda d: d.update(version="1"),
    lambda d: d.update(version=True),
    lambda d: d.pop("recent"),
    lambda d: d.update(extra=1),
    lambda d: d.update(base=-1),
    lambda d: d.update(base=1 << 64),
    lambda d: d.update(base="0x1000"),
    lambda d: d.update(recent="HKEY"),
    lambda d: d.update(recent=[5]),
    lambda d: d.update(recent=["x"] * 17),
    lambda d: d.update(headers={}),
    lambda d: d.update(equates={}),
    lambda d: d["equates"].append(d["equates"][0]),
    lambda d: d["equates"][0].update(name="bad name"),
    lambda d: d["equates"][0].update(value=1 << 64),
    lambda d: d["equates"][0].update(family=5),
    lambda d: d["equates"][0].update(enum=""),
    lambda d: d["equates"][0].update(enum="x" * 300),
    lambda d: d["equates"][0].update(width=3),
    lambda d: d["equates"][0].update(width=True),
    lambda d: d["equates"][0].update(source="elsewhere"),
    lambda d: d["equates"][0].update(sites={}),
    lambda d: d["equates"][0].pop("sites"),
    lambda d: d["equates"][0]["sites"].append([1, 2, 3]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, "x", 0, ""]),  # a format-1 site in a format-2 document
    lambda d: d["equates"][0]["sites"].append([-1, 0, 0, "x", 0, "", None]),
    lambda d: d["equates"][0]["sites"].append([1, -1, 0, "x", 0, "", None]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 1 << 64, "x", 0, "", None]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, 5, 0, "", None]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, "x", 256, "", None]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, "x", 0, None, None]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, "x", 0, "", -1]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, "x", 0, "", "0x401000"]),
    lambda d: d["equates"][0].update(type_id=5),
    lambda d: d["equates"][0].update(type_id="t" * 257),
    lambda d: d["equates"][0].pop("type_id"),
    lambda d: d["equates"].append("equate"),
])
def test_strict_rejection_of_every_field(change):
    with pytest.raises(ParseError):
        State.from_json(mutate(change))


def test_newer_versions_and_non_json_are_refused():
    document = valid_document()
    document["version"] = 3
    with pytest.raises(ParseError, match="newer version"):
        State.from_json(json.dumps(document))
    for raw in (b"{}", 5, None, "not json", "[]", "[" * 1000):
        with pytest.raises(ParseError):
            State.from_json(raw)


def test_caps(monkeypatch):
    monkeypatch.setattr(state_mod, "MAX_EQUATES", 1)
    two = State().with_applied(HKLM, [site()])
    other = Equate("A_B", 1, "A", "A_DEFINES_32", 4, "user")
    with pytest.raises(LimitError):
        two.with_applied(other, [site(value=1)])
    document = valid_document()
    document["equates"].append(dict(document["equates"][0], name="OTHER"))
    with pytest.raises(LimitError):
        State.from_json(json.dumps(document))
    monkeypatch.setattr(state_mod, "MAX_EQUATES", 20_000)
    monkeypatch.setattr(state_mod, "MAX_SITES", 1)
    with pytest.raises(LimitError):
        State().with_applied(HKLM, [site(), site(0x2000)])
    document = valid_document()
    document["equates"][0]["sites"].append(document["equates"][0]["sites"][0])
    with pytest.raises(LimitError):
        State.from_json(json.dumps(document))
    monkeypatch.setattr(state_mod, "MAX_JSON", 10)
    with pytest.raises(LimitError):
        State.from_json(json.dumps(valid_document()))


def test_sites_leave_their_equates_in_one_pass():
    other = Equate("HKEY_CURRENT_USER", 0xFFFFFFFF80000001, "HKEY", "HKEY_DEFINES_64", 8, "bundled")
    state = State().with_applied(HKLM, [site(), site(0x2000), site(0x3000)])
    state = state.with_applied(other, [site(0x4000, value=0xFFFFFFFF80000001)])
    moved = state.without_sites({HKLM.key: {site(0x2000).key, site().key},
                                 other.key: {site(0x4000, value=0xFFFFFFFF80000001).key}, "missing": {(1, 2, 3, "x")}})
    assert [e.key for e in moved.equates] == [HKLM.key]
    assert moved.equate(HKLM.key).sites == (site(0x3000),)
    assert state.without_sites({}) == state and state.without_sites({HKLM.key: set()}) == state


class _ListOfKeys(list):
    """A list of site keys that counts how often it is searched (a search of a list is linear)."""

    searches = 0

    def __contains__(self, item):
        type(self).searches += 1
        return super().__contains__(item)


def test_sites_leave_their_equates_in_one_pass_whatever_collection_holds_the_keys():
    """The keys may come in any collection; they are made a set first, so no site searches a list."""
    state = State().with_applied(HKLM, [site(address) for address in range(0x1000, 0x1000 + 600)])
    keys = _ListOfKeys(site(address).key for address in range(0x1000, 0x1000 + 600, 2))
    moved = state.without_sites({HKLM.key: keys})
    assert moved.equate(HKLM.key).sites == tuple(site(address) for address in range(0x1001, 0x1000 + 600, 2))
    assert _ListOfKeys.searches == 0
    assert moved == state.without_sites({HKLM.key: set(keys)}) == state.without_sites({HKLM.key: tuple(keys)})


# --------------------------------------------------------------------------- the writer keeps to the reader's rules


def test_the_text_cap_is_public():
    assert state_mod.MAX_TEXT == state_mod._MAX_TEXT == 256


@pytest.mark.parametrize("equate", [
    Equate("HKEY_LOCAL_MACHINE", 1, "HKEY", "Outer<" + "T" * 300 + ">::Keys", 8, "view"),  # a long C++ enum name
    Equate("bad name", 1, "F", "E", 4, "user"),
    Equate("N" * 129, 1, "F", "E", 4, "user"),
    Equate("A", 1 << 64, "F", "E", 4, "user"),
    Equate("A", True, "F", "E", 4, "user"),
    Equate("A", 1, "F" * 257, "E", 4, "user"),
    Equate("A", 1, "F", "", 4, "user"),
    Equate("A", 1, "F", 5, 4, "user"),
    Equate("A", 1, "F", "E", 3, "user"),
    Equate("A", 1, "F", "E", True, "user"),
    Equate("A", 1, "F", "E", 4, "elsewhere"),
])
def test_an_equate_the_reader_would_refuse_is_never_recorded(equate):
    with pytest.raises(ParseError):
        State().with_applied(equate, [site(value=1)])


@pytest.mark.parametrize("bad", [
    Site(-1, 0, 0, "x86_64"), Site(1 << 64, 0, 0, "x86_64"), Site(1, -1, 0, "x86_64"), Site(1, 1 << 32, 0, "x86_64"),
    Site(1, 0, 1 << 64, "x86_64"), Site(1, 0, 0, "a" * 257), Site(1, 0, 0, None), Site(1, 0, 0, "x86_64", 256),
    Site(1, 0, 0, "x86_64", True), Site(1, 0, 0, "x86_64", 0, "t" * 257), Site(1, 0, 0, "x86_64", 0, None),
])
def test_a_site_the_reader_would_refuse_is_never_recorded(bad):
    with pytest.raises(ParseError):
        State().with_applied(HKLM, [site(), bad])
    with pytest.raises(ParseError):
        State().with_applied(HKLM, [site()]).with_sites(HKLM.key, [bad])


def test_what_the_writer_records_always_reads_back():
    edge = Equate("N" * 128, -(1 << 63), "F" * 256, "E" * 256, 8, "typelib")
    state = State(0x1000).with_applied(edge, [Site((1 << 64) - 1, 0xFFFFFFFF, (1 << 64) - 1, "a" * 256, 255,
                                                   "t" * 256)])
    state = state.touch_family("F" * 257).touch_family("").with_headers(["H" * 256])
    assert state.recent == () and State.from_json(state.stored_json()) == state
    with pytest.raises(ParseError):
        State().with_headers(["H" * 257])
    with pytest.raises(ParseError):
        State().with_headers([None])


def test_stored_json_refuses_a_text_the_reader_would_refuse(monkeypatch):
    state = State(0x1000).with_applied(HKLM, [site(), site(0x2000)])
    assert State.from_json(state.stored_json()) == state
    monkeypatch.setattr(state_mod, "MAX_JSON", len(state.to_json()) - 1)
    with pytest.raises(StateTooLarge):
        state.stored_json()
    with pytest.raises(LimitError):  # the reader refuses exactly that text
        State.from_json(state.to_json())
    monkeypatch.setattr(state_mod, "MAX_JSON", len(state.to_json()))
    assert State.from_json(state.stored_json()) == state


def test_the_count_caps_are_refused_as_too_large(monkeypatch):
    assert issubclass(StateTooLarge, LimitError)
    monkeypatch.setattr(state_mod, "MAX_SITES", 1)
    with pytest.raises(StateTooLarge):
        State().with_applied(HKLM, [site(), site(0x2000)])
    with pytest.raises(StateTooLarge):
        State().with_applied(HKLM, [site()]).with_sites(HKLM.key, [site(), site(0x2000)])
    monkeypatch.setattr(state_mod, "MAX_SITES", 500_000)
    monkeypatch.setattr(state_mod, "MAX_EQUATES", 1)
    other = Equate("A_B", 1, "A", "A_DEFINES_32", 4, "user")
    with pytest.raises(StateTooLarge):
        State().with_applied(HKLM, [site()]).with_applied(other, [site(value=1)])


# --------------------------------------------------------------------------- format 2: type ids and functions


def test_format_1_records_still_read_and_are_written_as_format_2():
    """A record of the earlier format has no type ids (looked up by name once) and sites without a function."""
    old = {"format": state_mod.FORMAT, "version": 1, "base": 0x1000, "recent": ["HKEY"], "headers": [],
           "equates": [{"name": "HKEY_LOCAL_MACHINE", "value": 0x80000002, "family": "HKEY", "enum": "HKEY_DEFINES_32",
                        "width": 4, "source": "bundled", "sites": [[0x401000, 1, 0x80000002, "x86_64", 0, ""]]}]}
    raw = json.dumps(old)
    state = State.from_json(raw)
    (equate,) = state.equates
    assert equate.type_id == "" and equate.sites[0].function is None and state.origin == raw
    assert equate.sites[0].key == (None, 0x401000, 1, 0x80000002, "x86_64") == equate.sites[0].legacy_key
    written = json.loads(state.to_json())
    assert written["version"] == state_mod.VERSION == 2 and written["equates"][0]["type_id"] == ""
    assert written["equates"][0]["sites"][0] == [0x401000, 1, 0x80000002, "x86_64", 0, "", None]
    resolved = state.with_type_ids({equate.key: "fake-type-0001", "other": "x"})
    assert resolved.equates[0].type_id == "fake-type-0001" and resolved.origin == raw
    assert resolved.with_type_ids({equate.key: "fake-type-0002"}).equates[0].type_id == "fake-type-0001"
    assert State.from_json(resolved.to_json()) == resolved
    with pytest.raises(ParseError):
        state.with_type_ids({equate.key: "t" * 257})


def test_a_site_is_one_display_of_one_function():
    """Binary Ninja keeps a display per function: one operand two functions hold is two sites, each with its own
    previous display, and a rebase moves the functions with the addresses."""
    keys = Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (), "fake-type-0001")
    first = Site(0x401000, 1, 0x80000002, "x86_64", 4, "", 0x401000)
    second = Site(0x401000, 1, 0x80000002, "x86_64", 0, "", 0x400FF0)
    state = State(0x400000).with_applied(keys, [first, second])
    assert [site.prev_display for site in state.equates[0].sites] == [4, 0] and state.site_count == 2
    assert state.equates[0].type_id == "fake-type-0001"
    moved = state.at_base(0x500000)
    assert [(s.address, s.function) for s in moved.equates[0].sites] == [(0x501000, 0x501000), (0x501000, 0x500FF0)]
    assert State.from_json(moved.to_json()) == moved
    with pytest.raises(ParseError):
        State(0x400000).with_applied(keys, [Site(0x401000, 1, 5, "x86_64", 0, "", 0x10)]).at_base(0x10)
    with pytest.raises(ParseError):
        State().with_applied(keys, [Site(0x401000, 1, 5, "x86_64", 0, "", -1)])


def test_a_state_remembers_the_text_it_was_read_from_without_comparing_it():
    state = State(0x1000).with_applied(HKLM, [site()])
    raw = state.to_json()
    read = State.from_json(raw)
    assert read.origin == raw and state.origin is None and read == state  # the origin takes no part in comparisons
    assert read.touch_family("X").origin == raw and read.at_base(0x2000).origin == raw


def test_a_site_of_the_first_format_is_replaced_by_one_site_per_function_in_its_place():
    legacy = Site(0x401000, 1, 5, "x86_64", 7, "", None)
    other = Site(0x402000, 1, 5, "x86_64", 0, "", 0x402000)
    exact = Site(0x401000, 1, 5, "x86_64", 3, "", 0x401000)
    equate = Equate("NAME_A", 5, "NAME", "NAME_DEFINES_32", 4, "user")
    # the writer never makes two sites of one equate hold one display (a format-1 site stands for every function at
    # its address), in either order; a record that holds both (read as it was stored) is split all the same
    with pytest.raises(RecordConflict):
        State().with_applied(equate, [legacy, other, exact])
    with pytest.raises(RecordConflict):
        State().with_applied(equate, [exact]).with_applied(equate, [legacy])
    state = State(equates=(replace(equate, sites=(legacy, other, exact)),))
    parts = [Site(0x401000, 1, 5, "x86_64", 7, "", 0x400FF0), Site(0x401000, 1, 5, "x86_64", 7, "", 0x401000)]
    split = state.with_split(equate.key, legacy.key, parts)
    # the new site of 0x400ff0 takes the place of the old one; the one of 0x401000 the equate held already stays
    assert split.equate(equate.key).sites == (parts[0], other, exact)
    assert state.with_split(equate.key, other.key, ()).equate(equate.key).sites == (legacy, exact)
    alone = State().with_applied(equate, [legacy])
    assert alone.with_split(equate.key, legacy.key, ()).equate(equate.key) is None  # nothing left: removed
    assert state.with_split("NOPE@E", legacy.key, parts) is state
    assert split.with_split(equate.key, legacy.key, parts) is split  # no such site any more
    with pytest.raises(ParseError):
        state.with_split(equate.key, legacy.key, [Site(-1, 1, 5, "x86_64")])
