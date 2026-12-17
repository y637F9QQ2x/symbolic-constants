"""The stored equates: round trip, strict parsing, caps, rebasing and the recently used families."""

from __future__ import annotations

import json

import pytest

from symbolic_constants.core import state as state_mod
from symbolic_constants.core.errors import LimitError, ParseError
from symbolic_constants.core.state import Equate, Site, State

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


def test_applying_again_keeps_the_first_previous_display():
    state = State().with_applied(HKLM, [site(prev=7, typeid="old")])
    state = state.with_applied(HKLM, [site(prev=12, typeid="ours"), site(0x2000)])
    sites = state.equate(HKLM.key).sites
    assert [(s.address, s.prev_display, s.prev_typeid) for s in sites] == [(0x140001000, 7, "old"), (0x2000, 0, "")]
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
    lambda d: d["equates"][0]["sites"].append([-1, 0, 0, "x", 0, ""]),
    lambda d: d["equates"][0]["sites"].append([1, -1, 0, "x", 0, ""]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 1 << 64, "x", 0, ""]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, 5, 0, ""]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, "x", 256, ""]),
    lambda d: d["equates"][0]["sites"].append([1, 0, 0, "x", 0, None]),
    lambda d: d["equates"].append("equate"),
])
def test_strict_rejection_of_every_field(change):
    with pytest.raises(ParseError):
        State.from_json(mutate(change))


def test_newer_versions_and_non_json_are_refused():
    document = valid_document()
    document["version"] = 2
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
