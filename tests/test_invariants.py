"""The three properties, one test per defect that broke them (P1 to P24) and per rule that now keeps them.

1. A read that fails is never taken for an absent one, and is never silent.
2. Every count is exact or says that it is a lower bound ("at least").
3. Nothing is changed on an unknown: a display, an enumeration, an import or the record.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re

import binaryninja as bn
import pytest

from symbolic_constants import bn_adapter as adapter
from symbolic_constants import plugin
from symbolic_constants.core import policy
from symbolic_constants.core.config import Options, key
from symbolic_constants.core.counts import exactly
from symbolic_constants.core.corpus import Family
from symbolic_constants.core.defines import DefineSet
from symbolic_constants.core.enumplan import TypeInfo, plan_family_enum, plan_import
from symbolic_constants.core.policy import EnumFacts
from symbolic_constants.core.rank import Candidate
from symbolic_constants.core.reads import found as found_read
from symbolic_constants.core.report import apply_report, apply_text, equates_text, render
from symbolic_constants.core.sites import count_same_value
from symbolic_constants.core.state import Equate, Site, State

from views import (OP, ops, TT, add_function, call, hlil_call, hlil_statement, imm, loose_constants, make_view,
                   mnemonic, mov, token)

ENUM = int(bn.IntegerDisplayType.EnumerationDisplayType)
HKLM = -2147483646
HKEY_FAMILY = Family("bundled:windows:HKEY", "HKEY", "keys", "windows", False, "bundled")
USER_FAMILY = Family("user:USER", "USER", "typed", "any", False, "user")
README = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")


@pytest.fixture(autouse=True)
def _fresh():
    plugin._register_settings()
    plugin._RUNNING.clear()
    adapter.reset_bundled_cache()
    adapter._WARNED.clear()
    bn.BackgroundTaskThread.cancel_after = None
    yield
    plugin._RUNNING.clear()
    adapter.reset_bundled_cache()


def _rendered(removal):
    """``(restored, left, unknown)`` of what Remove Equate did, each as a report writes it (``N`` or ``at least N``)."""
    return tuple(render(count) for count in (removal.restored, removal.left, removal.unknown))


def boom(*_args, **_kwargs):
    raise RuntimeError("core busy")


def hkey(name="HKEY_LOCAL_MACHINE", value=HKLM):
    return Candidate(name, value, HKEY_FAMILY, "bundled")


def apply(bv, targets, candidate=None, overwrite=False, state=None, refs=None):
    return adapter.apply_equate(bv, candidate or hkey(), targets, refs or {}, overwrite,
                                state if state is not None else State(), "This operand", 4)


def logged(text):
    return [line for _level, line, _logger in bn.LOG if text in line]


# --------------------------------------------------------------------------- P1: "already" is never exact on an unknown


def test_p1_an_operand_showing_a_view_enumeration_that_cannot_be_read_makes_already_a_lower_bound():
    bv = make_view()
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("A_ONE", 5)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    (item,) = adapter.sites_at(bv, 0x401000)[0]
    func.set_int_display_type(0x401000, 5, item.site.operand, ENUM, enum_display_typeid=bv.get_type_id("KIND"))
    candidate = Candidate("A_ONE", 5, Family("view:KIND", "KIND", "enum KIND", "any", False, "view"), "view")
    refs = {"view:KIND": adapter.EnumRef("KIND", 4, "", ("KIND",), frozenset())}
    bv.get_type_by_name = boom  # the type id still reads
    outcome, _state = apply(bv, [item], candidate=candidate, refs=refs)
    assert not outcome.applied and ops(outcome.kept) == ((0x401000, item.site.operand),)
    assert outcome.already_text == "at least 0" and ", at least 0 already shown" in apply_text(outcome)
    assert any("already shows the name could not be told" in error for error in outcome.errors)
    assert func.get_int_display_type_and_typeid(0x401000, 5, item.site.operand)[0] == ENUM  # left as it is


def _shown_family_operand():
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    (item,) = adapter.sites_at(bv, 0x401000)[0]
    func.set_int_display_type(0x401000, 0x80000002, item.site.operand, ENUM,
                              enum_display_typeid=bv.get_type_id("HKEY_DEFINES_32"))
    return bv, func, item


def test_p1b_an_operand_whose_display_cannot_be_read_makes_already_a_lower_bound():
    bv, func, item = _shown_family_operand()
    func.display_error = RuntimeError("gated")
    outcome, _state = apply(bv, [item])
    assert outcome.already_text == "at least 0" and len(outcome.kept) == 1
    assert outcome.errors == ("the current display of 1 operand could not be read, so it was left unchanged",)


def test_p1c_a_chosen_enumeration_whose_type_id_cannot_be_read_is_not_used_and_every_operand_is_still_counted():
    """Nothing is made at that width, and each operand is still counted by the one verdict, from what its own display
    shows: this one shows HKEY_DEFINES_32, which holds the name alone (read by the display's type id), so it already
    shows the name, exactly; no group-level refusal counts operands on its own."""
    bv, _func, item = _shown_family_operand()
    bv.get_type_id = boom
    before = len(bv.mutations)
    outcome, _state = apply(bv, [item])
    assert outcome.already_text == "1" and not outcome.kept and not outcome.applied
    assert outcome.errors == ("the type id of the enumeration HKEY_DEFINES_32 could not be read, so it could not be "
                              "used; nothing was applied for it",)
    assert not [change for change in bv.mutations[before:] if change[0] in ("display", "type", "import")]
    view, other_func, other = _shown_family_operand()
    other_func.set_int_display_type(0x401000, 0x80000002, other.site.operand,
                                    bn.IntegerDisplayType.SignedDecimalDisplayType)
    view.get_type_id = boom
    kept, _state = apply(view, [other])  # another display: kept, and counted so, exactly
    assert kept.already_text == "0" and len(kept.kept) == 1 and "0 already shown, 1 kept" in apply_text(kept)


# --------------------------------------------------------------------------- P2: a truncated scan keeps its counts


def test_p2_a_scan_that_stopped_at_its_limit_keeps_the_not_displayable_count_and_its_problems():
    bv = make_view()
    add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    task = plugin.NameTask(bv, 0x401000)
    task._apply(hkey(), [], adapter.Sources(adapter.bundled_corpus().get()), False, State(), plugin.SCOPE_PROGRAM, 4,
                True, not_displayable=exactly(7), gaps=adapter.ScanGaps(functions=2))
    outcome = task.outcome
    assert outcome.truncated and outcome.not_displayable == exactly(7) and not outcome.already_count.counted
    assert outcome.errors == ("2 functions could not be read, so matching operands there were not found and not "
                              "changed",)
    text = apply_text(outcome)
    assert "7 not displayable" in text and "were not counted" in text and "0 already shown" not in text
    assert "| Already showing it |" not in apply_report(outcome, "t")


# --------------------------------------------------------------------------- P3, P4: a record that cannot be read


def _recorded_view():
    bv = make_view()
    state = State().with_applied(Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled"),
                                 [Site(0x401000, 1, 0x80000002, "x86_64")])
    bv.store_metadata(adapter.STATE_KEY, state.at_base(bv.image_base).to_json())
    return bv


def test_p3_the_equates_table_never_says_no_equates_when_the_record_cannot_be_read():
    bv = _recorded_view()
    bv.metadata_error = RuntimeError("database busy")
    task = plugin.show_equates_table(bv)
    assert task.completed and "No equates are recorded" not in bn.LOG[-1][1]
    assert "The stored equates cannot be read" in bn.LOG[-1][1] and "database busy" in bn.LOG[-1][1]
    bn.STATE["ui"] = True
    plugin.show_equates_table(bv)
    assert "No equates are recorded" not in bn.REPORTS[-1][2] and "cannot be read" in bn.REPORTS[-1][2]


def test_p4_a_query_that_fails_is_never_offered_for_discarding_and_a_valid_record_stays():
    bv = _recorded_view()
    original = bv.get_metadata
    calls = [0]

    def flaky(name, default=None):
        calls[0] += 1
        if calls[0] in (1, 3):  # the first and the third query fail, the second works
            raise RuntimeError("database busy")
        return original(name, default)

    bv.get_metadata = flaky
    bn.STATE["ui"] = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    task = plugin.remove_equate_command(bv)
    assert not task.completed and not any("Discard them?" in message[1] for message in bn.MESSAGES)
    assert any("could not be read" in message[1] and "nothing was changed" in message[1] for message in bn.MESSAGES)
    assert adapter.STATE_KEY in bv._metadata and adapter.STATE_BACKUP_KEY not in bv._metadata
    bv.get_metadata = original
    assert not adapter.discard_unreadable_state(bv)  # a valid record is never discarded


@pytest.mark.parametrize("error", [KeyError("symbolic_constants.state"), AttributeError("value"), MemoryError(),
                                   TypeError("decode"), ValueError("decode")])
def test_an_exception_is_never_read_as_no_record(error):
    """Binary Ninja raises KeyError while decoding a stored document too: any exception is an unreadable record,
    never an absent one, so no command overwrites it."""
    bv = _recorded_view()
    stored = bv.query_metadata(adapter.STATE_KEY)

    def broken(name, default=None):
        raise error

    bv.get_metadata = broken
    record = adapter.read_record(bv)
    assert record.stored.status == adapter.UNREADABLE and not record.corrupt
    assert not adapter.load_record(bv).is_found
    with pytest.raises(adapter.CommandRefused):
        adapter.save_state(bv, State().touch_family("X"))
    assert bv._metadata[adapter.STATE_KEY] == stored


def test_a_record_written_while_the_command_ran_is_never_overwritten():
    """The record is replaced only while it is the one the change was computed from."""
    bv = _recorded_view()
    state = adapter.load_state(bv, strict=True)
    bv.store_metadata(adapter.STATE_KEY, State().touch_family("OTHER").to_json())  # another command wrote it
    with pytest.raises(adapter.CommandRefused, match="changed while the command ran"):
        adapter.save_state(bv, state.touch_family("HKEY"))
    assert State.from_json(bv.query_metadata(adapter.STATE_KEY)).recent == ("OTHER",)
    fresh = make_view()
    with pytest.raises(adapter.CommandRefused, match="changed while the command ran"):
        adapter.save_state(fresh, state)  # a state read from a record, where none is stored now
    stored = adapter.save_state(fresh, State().touch_family("A"))
    assert adapter.save_state(fresh, stored.touch_family("B")).recent == ("B", "A")


def test_a_corrupt_record_is_discarded_only_while_it_is_the_one_offered(monkeypatch):
    bv = make_view()
    bv.store_metadata(adapter.STATE_KEY, "{not a record")
    bn.STATE["ui"] = True
    questions = []

    def answer(_title, text, _buttons, _icon):
        questions.append(text)
        bv.store_metadata(adapter.STATE_KEY, "{another text")  # written while the question was open
        return bn.MessageBoxButtonResult.YesButton

    monkeypatch.setattr(bn, "show_message_box", answer)
    task = plugin.remove_equate_command(bv)
    assert not task.completed and "Discard them?" in questions[0]
    assert bv.query_metadata(adapter.STATE_KEY) == "{another text" and adapter.STATE_BACKUP_KEY not in bv._metadata
    assert logged("changed since they were found unreadable, so nothing was discarded")


# --------------------------------------------------------------------------- P5: the image base


class _RebasedView(bn.BinaryView):
    fail_base = False

    @property
    def image_base(self):
        if self.fail_base:
            raise RuntimeError("core busy")
        return self.__dict__.get("_base_value", self._start)

    @image_base.setter
    def image_base(self, value):
        self.__dict__["_base_value"] = value


def test_p5_an_image_base_that_cannot_be_read_never_lets_the_record_go_stale():
    arch = bn.Architecture("x86_64", 8)
    bv = _RebasedView(b"\x90" * 0x4000, start=0x401000, arch=arch, platform=bn.Platform("windows-x86_64", arch),
                      filename="x.exe")
    bv.store_metadata(adapter.STATE_KEY, State(base=0x400000, recent=("HKEY",)).to_json())  # before a rebase
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    bv.fail_base = True
    with pytest.raises(adapter.CommandRefused, match="image base of the view could not be read.*nothing was changed"):
        adapter.load_state(bv, strict=True)
    stored = State.from_json(bv.query_metadata(adapter.STATE_KEY))  # the record the change is computed from
    with pytest.raises(adapter.CommandRefused, match="could not be recorded; nothing was changed"):
        adapter.save_state(bv, stored.touch_family("WM"))
    bn.queue_response("get_large_choice_input", lambda _p, _t, choices: 1)
    task = plugin.name_constant(bv, 0x401000)
    assert not task.completed and not bv._displays and not logged("NameTask failed")
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")
    assert adapter.read_record(bv).placed().status == adapter.UNREADABLE


def test_p5_the_equates_table_counts_at_least_0_where_the_recorded_operands_are_not_known():
    arch = bn.Architecture("x86_64", 8)
    bv = _RebasedView(b"\x90" * 0x4000, start=0x401000, arch=arch, platform=bn.Platform("windows-x86_64", arch),
                      filename="x.exe")
    state = State().with_applied(Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled"),
                                 [Site(0x401000, 1, 0x80000002, "x86_64")])
    bv.store_metadata(adapter.STATE_KEY, state.at_base(0x401000).to_json())
    bv.fail_base = True
    task = plugin.show_equates_table(bv)
    assert task.completed and task.live == {state.equates[0].key: 0} and task.unknown == {state.equates[0].key: 1}
    text = bn.LOG[-1][1]
    assert "at least 1 operand, at least 0 still shown" in text and "The recorded operands could not be checked" in text
    assert "image base of the view could not be read" in text


def test_the_table_takes_a_site_whose_enumeration_holds_the_name_at_another_width_for_unknown():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    _outcome, state = apply(bv, targets)
    equate = state.equates[0]
    assert adapter.live_status(bv, equate) == (1, 0)
    # the enumeration is defined again at 8 bytes, holding the name: what the 4-byte operand shows is not known
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 8))
    assert adapter.live_status(bv, equate) == (0, 1)
    task = plugin.show_equates_table(bv)
    assert task.unknown == {equate.key: 1} and "1 operand, at least 0 still shown" in bn.LOG[-1][1]
    bn.STATE["ui"] = True
    plugin.show_equates_table(bv)
    assert "or holds the name at another width now, so they may show the name too" in bn.REPORTS[-1][2]
    # without the name at any width, the operand shows no member of it: gone, counted exactly
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("OTHER", 0x80000002)], 8))
    assert adapter.live_status(bv, equate) == (0, 0)


# --------------------------------------------------------------------------- P6: the architecture of an operand


class _NamelessArch(bn.Architecture):
    """An architecture whose name Binary Ninja cannot give (the rest of it reads)."""

    def __init__(self, base):  # noqa: D107 - copies every field of ``base`` but its name
        self.__dict__.update({field: value for field, value in base.__dict__.items() if field != "name"})

    @property
    def name(self):
        raise RuntimeError("busy")


def test_p6_an_operand_whose_function_cannot_be_told_apart_is_left_unchanged_and_never_claimed():
    """Its function's architecture cannot be named: the record could not hold the operand, and it cannot be told
    apart from the same operand found another way, so it is left unchanged, not counted, and said so."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    found, _ = adapter.sites_at(bv, 0x401000)
    _first, state = apply(bv, found[:1])
    func._arch = _NamelessArch(bv.arch)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)  # a later command reads the function again
    assert targets and targets[0].key is None
    second, after = apply(bv, targets, candidate=Candidate("MY_KEY", 0x80000002, USER_FAMILY, "user"),
                          overwrite=True, state=state)
    assert not second.applied and not second.kept and not second.already and after == state
    assert second.errors == ("the start or the architecture of the function of 1 operand could not be read, so the "
                             "record could not hold it and it could not be told apart from the other operands; it was "
                             "left unchanged and is not counted",)
    assert "0 applied, at least 0 already shown, at least 0 kept" in apply_text(second)
    assert [equate.name for equate in after.equates] == ["HKEY_LOCAL_MACHINE"]


# --------------------------------------------------------------------------- P7: a shared site, decided by all


def _two_functions_one_address():
    bv = make_view()
    first = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    second = bv.add_fake_function(0x400FF0, None, [(0x400FF0, mnemonic("nop"), 0x10),
                                                   (0x401000, mov("ecx", 0x80000002), 5)])
    found, _ = adapter.sites_at(bv, 0x401000)
    item = next(found_item for found_item in found if found_item.function == first)
    _outcome, state = apply(bv, [item])
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    second.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=type_id)  # set by hand
    return bv, first, second, state, type_id


def _legacy(state):
    """``state`` as a record of the earlier format holds it: its sites name no function."""
    from dataclasses import replace

    (equate,) = state.equates
    return state.with_sites(equate.key, [replace(site, function=None) for site in equate.sites])


def test_p7_a_site_another_function_could_not_read_stays_recorded_after_a_restore():
    """A site of the earlier format names no function: every function holding the address decides it."""
    bv, _first, second, state, type_id = _two_functions_one_address()
    second.display_error = RuntimeError("gated")
    removal = adapter.remove_equate_sites(bv, _legacy(state), state.equates[0].key)
    after = removal.state
    assert _rendered(removal) == ("1", "at least 0", "1") and after.equate(state.equates[0].key) is not None
    second.display_error = None
    assert second.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, type_id)


def test_a_site_is_one_function_s_display_and_another_function_never_decides_it():
    """The site records the function whose display was set: a display set by hand in another function holding
    the address is not this plugin's, so it is neither restored nor waited for, readable or not."""
    bv, first, second, state, type_id = _two_functions_one_address()
    assert [site.function for site in state.equates[0].sites] == [0x401000]
    second.display_error = RuntimeError("gated")
    removal = adapter.remove_equate_sites(bv, state, state.equates[0].key)
    after = removal.state
    assert _rendered(removal) == ("1", "0", "0") and after.equate(state.equates[0].key) is None
    second.display_error = None
    assert second.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, type_id)  # not ours
    assert first.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")


def test_a_site_a_function_of_unknown_architecture_may_show_stays_recorded_and_is_not_restored_there():
    bv, first, second, state, type_id = _two_functions_one_address()
    key_ = state.equates[0].key
    readable = second.arch
    second._arch = _NamelessArch(bv.arch)
    removal = adapter.remove_equate_sites(bv, _legacy(state), key_)
    after = removal.state
    # a function there cannot be told apart, so the basic blocks cannot confirm the listing whole: the site may stand
    # for a function it lacks too, so the number of operands that could not be told is a lower bound
    assert _rendered(removal) == ("1", "at least 0", "at least 1") and after.equate(key_) is not None
    assert not removal.removed and removal.retry
    second._arch = readable
    assert second.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, type_id)  # not restored there
    assert first.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")
    # once that function's display is read and is not the enumeration, the site is gone and so is the equate; the
    # site stands for the operand of both functions at its address, so 2 operands no longer showed it
    second.set_int_display_type(0x401000, 0x80000002, 1, bn.IntegerDisplayType.DefaultIntegerDisplayType)
    assert _rendered(adapter.remove_equate_sites(bv, after, key_)) == ("0", "2", "0")


def test_a_site_no_function_holds_leaves_the_record_only_when_the_basic_blocks_agree(monkeypatch):
    """One answer that no function holds a recorded operand is not enough to drop it: the basic blocks at its address
    must agree (a second, independent read); until they do, the site is unknown and stays recorded."""
    bv, _first, _second, state, _type_id = _two_functions_one_address()
    key_ = state.equates[0].key
    monkeypatch.setattr(bv, "get_functions_containing", lambda address: [])
    assert adapter.live_status(bv, state.equates[0]) == (0, 1)
    removal = adapter.remove_equate_sites(bv, state, key_)
    after = removal.state
    assert _rendered(removal) == ("0", "at least 0", "1") and after.equate(key_) == state.equates[0]
    monkeypatch.setattr(bv, "get_basic_blocks_at", boom)  # the second read fails: still unknown
    assert _rendered(adapter.remove_equate_sites(bv, after, key_)) == ("0", "at least 0", "1")
    monkeypatch.setattr(bv, "get_basic_blocks_at", lambda address: [])  # both reads agree: it is gone
    removal = adapter.remove_equate_sites(bv, after, key_)
    gone = removal.state
    assert _rendered(removal) == ("0", "1", "0") and gone.equate(key_) is None


# --------------------------------------------------------------------------- P8: the values of a header import


class _NoSizeView(bn.BinaryView):
    @property
    def address_size(self):
        raise RuntimeError("core busy")


def test_p8_a_header_value_that_depends_on_what_could_not_be_read_is_never_written(tmp_path):
    """Every possible data model is tried: a definition whose value differs between them is skipped with a
    reason, and the others, whose value does not depend on it, are imported."""
    arch = bn.Architecture("x86", 4)
    bv = _NoSizeView(b"\x90" * 0x100, start=0x401000, arch=arch, platform=bn.Platform("linux-x86", arch),
                     filename="x.elf")
    header = tmp_path / "wide.h"
    header.write_bytes(b"#define WIDE_ALL ((unsigned long)-1)\n#define WIDE_ONE 1\n")
    bn.queue_response("get_text_line_input", "")
    task = plugin.ImportTask(bv, str(header))
    task.start()
    assert task.completed and [plan.type_name for plan in task.plans] == ["WIDE_DEFINES_32"]
    assert [(m.name, m.value) for m in bv.get_type_by_name("WIDE_DEFINES_32").members] == [("WIDE_ONE", 1)]
    text = bn.LOG[-1][1]
    # the skip is said from the skip count, with why: what could not be read, told apart from what the view lacks
    assert ("1 definition was skipped because its value depends on what the view does not decide (its data model: "
            "the address size of the view could not be read (RuntimeError: core busy))") in text
    assert "at least 1 constant in at least 1 family" in text and "data model or plain char signedness): 1" in text


def test_a_raw_view_without_platform_or_architecture_imports_what_does_not_depend_on_them(tmp_path):
    """A raw view has no platform and no architecture (an answer, not a failed read): plain char and the width of
    long are not decided, so only the definitions that depend on them are skipped."""
    bv = make_view()
    bv.platform = None
    bv.arch = None
    info = adapter.view_info(bv)
    assert info.platform.status == info.arch.status == adapter.ABSENT
    header = tmp_path / "raw.h"
    header.write_bytes(b"#define FOO_A 1\n#define FOO_B 2\n#define FOO_C '\\xff'\n#define FOO_D (~0UL)\n")
    bn.queue_response("get_text_line_input", "")
    task = plugin.ImportTask(bv, str(header))
    task.start()
    assert task.completed and [(m.name, m.value) for m in bv.get_type_by_name("FOO_DEFINES_32").members] == [
        ("FOO_A", 1), ("FOO_B", 2)]
    text = bn.LOG[-1][1]
    assert "data model or plain char signedness): 2" in text
    assert ("2 definitions were skipped because their values depend on what the view does not decide (its data model "
            "and the signedness of plain char: the view has no platform; the view has no architecture)") in text
    assert "could not be read" not in text  # the view lacks them: nothing failed, and nothing says so
    assert not logged("the architecture of the view could not be read")  # none is an answer: nothing failed
    plain = tmp_path / "plain.h"  # nothing of it depends on the data model: nothing is skipped, and none is claimed
    plain.write_bytes(b"#define BAR_A 1\n#define BAR_B 2\n")
    bn.queue_response("get_text_line_input", "")
    again = plugin.ImportTask(bv, str(plain))
    again.start()
    assert again.completed and "skipped" not in bn.LOG[-1][1] and "does not decide" not in bn.LOG[-1][1]


def test_a_line_whose_operand_width_depends_on_an_unreadable_address_size_is_a_gap():
    arch = bn.Architecture("x86_64", 8)
    bv = _NoSizeView(b"\x90" * 0x100, start=0x401000, arch=arch, platform=bn.Platform("linux-x86_64", arch),
                     filename="x.elf")
    func = add_function(bv, 0x401000, [mov("ecx", 5), mnemonic("mov") + [imm(0x100000000, 0)]])
    gaps = adapter.ScanGaps()
    sites, truncated = adapter.scan_functions(bv, [func], None, gaps=gaps)
    assert [item.site.value for item in sites] == [5] and not truncated and gaps.lines == 1
    assert gaps.problem() == ("1 instruction line could be read only in part, so matching operands there were not "
                              "found and not changed")


# --------------------------------------------------------------------------- P9: an import that cannot be read back


def test_p9_an_import_that_cannot_be_read_back_is_undone_and_said():
    bv = make_view()
    bv.add_type_library(bn.TypeLibrary("lib", {bn.QualifiedName(["KEYS"]): bn.Type.enumeration(None, [("K_ONE", 1)],
                                                                                                   4)}))
    add_function(bv, 0x401000, [mov("ecx", 1)])
    found, _ = adapter.sites_at(bv, 0x401000)
    calls = [0]
    original = bv.get_type_by_name

    def after_import(name):
        calls[0] += 1
        if calls[0] >= 2 and str(name) == "KEYS":
            raise RuntimeError("core busy")
        return original(name)

    bv.get_type_by_name = after_import
    family = Family("typelib:lib:KEYS", "KEYS", "enum KEYS (lib)", "any", False, "typelib")
    refs = {family.id: adapter.EnumRef("KEYS", 4, "lib", ("KEYS",), frozenset())}
    with pytest.raises(adapter.CommandRefused, match="could not be read back.*so the changes of the command were undone"
                                                     ", except: whether the enumeration KEYS that the command imported "
                                                     "was undone could not be read") as refused:
        apply(bv, found[:1], candidate=Candidate("K_ONE", 1, family, "typelib"), refs=refs)
    # the revert of the import could not be read back (the lookup still fails), so it is not said to be undone
    assert "nothing was changed" not in str(refused.value)
    assert not bv._library_types and not bv._displays and bv.reverted == 1


def test_an_import_that_worked_is_listed_as_created():
    bv = make_view()
    bv.add_type_library(bn.TypeLibrary("lib", {"KEYS": bn.Type.enumeration(None, [("K_ONE", 1)], 4)}))
    add_function(bv, 0x401000, [mov("ecx", 1)])
    family = Family("typelib:lib:KEYS", "KEYS", "enum KEYS (lib)", "any", False, "typelib")
    refs = {family.id: adapter.EnumRef("KEYS", 4, "lib", ("KEYS",), frozenset())}
    outcome, _state = apply(bv, adapter.sites_at(bv, 0x401000)[0][:1], candidate=Candidate("K_ONE", 1, family,
                                                                                          "typelib"), refs=refs)
    assert outcome.applied and outcome.changed_types == ("KEYS",) and "Created or extended: `KEYS`." in apply_report(
        outcome, "t")


# --------------------------------------------------------------------------- P10: the bundled data


def test_p10_bundled_data_that_could_not_be_read_is_said_and_read_again(tmp_path, monkeypatch):
    bv = make_view()
    monkeypatch.setattr(adapter, "DATA_FILE", tmp_path / "missing.json.gz")
    task = plugin.LookupTask(bv, 0x80000002)
    task.start()
    assert task.found == () and "no known name" not in bn.LOG[-1][1]
    assert "could not be loaded" in bn.LOG[-1][1] and "no name was found in what could be searched" in bn.LOG[-1][1]
    assert adapter._BUNDLED["corpus"] is None
    monkeypatch.undo()
    again = plugin.LookupTask(bv, 0x80000002)
    again.start()
    assert "HKEY_LOCAL_MACHINE" in [candidate.name for candidate in again.found]


def test_a_lookup_that_could_not_search_everything_says_at_least_for_the_names_not_listed():
    bv = make_view()
    bv.libraries_error = RuntimeError("no license")
    bn.Settings().set_integer(key("maxCandidates"), 20)
    task = plugin.LookupTask(bv, 1)
    task.start()
    text = bn.LOG[-1][1]
    assert len(task.found) == 20 and re.search(r"; at least \d+ more names are not listed", text)
    assert "The type libraries could not be read, so their names are not listed." in text
    bv.libraries_error = None
    complete = plugin.LookupTask(bv, 1)
    complete.start()
    assert re.search(r"; \d+ more names are not listed", bn.LOG[-1][1]) and "at least" not in bn.LOG[-1][1]


def test_a_setting_that_cannot_be_used_takes_its_default_and_the_log_says_so(monkeypatch):
    bv = make_view()
    settings = bn.Settings()
    settings.raw_set(key("bundledSets"), "macos")
    for _ in range(2):
        task = plugin.LookupTask(bv, 0x80000002)
        assert task.options.bundled_sets == "auto"
        task.start()
    assert len(logged("a setting could not be used as stored: symbolic_constants.bundledSets")) == 2  # every command
    settings.raw_set(key("maxCandidates"), 1)
    assert plugin.LookupTask(bv, 0x80000002).options.max_candidates == 20  # out of range: the nearest limit
    settings.raw_set(key("maxCandidates"), "lots")  # Binary Ninja cannot give it as a number
    for _ in range(2):
        assert plugin.LookupTask(bv, 0x80000002).options.max_candidates == 300
    assert len(logged("the setting symbolic_constants.maxCandidates could not be read, so its default is used")) == 2
    monkeypatch.setattr(bn.Settings, "get_bool", boom)
    task = plugin.LookupTask(bv, 0x80000002)
    assert task.options.overwrite is False and task.options.show_report is True
    assert logged("the setting symbolic_constants.overwrite could not be read, so its default is used: RuntimeError")


# --------------------------------------------------------------------------- P11, P12, P13: the code at the cursor


def test_p11_expressions_whose_index_cannot_be_read_are_never_counted_twice():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    statement = hlil_statement(func, 0x401000, [loose_constants(0x80000002, 4, 3)])
    del statement.expr_index  # reading it now raises
    func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, [statement])]
    loose = adapter.LooseConstants()
    adapter.sites_at(bv, 0x401000, loose)
    assert count_same_value(loose.counts, 0x80000002, 4) == 0 and loose.capped  # "at least 0", never 6


def test_p12_no_operand_is_never_stated_as_a_fact_when_the_il_could_not_be_read():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mnemonic("call")])
    hlil_call(func, 0x401005, "RegOpenKeyExW", 0x405000, [(0x80000002, 4, 1, 0x401000)], bv)
    func.llil_error = RuntimeError("no IL")
    task = plugin.name_constant(bv, 0x401005)
    assert not task.completed
    (message,) = logged("No integer operand at 0x401005")
    assert "could not give a part of the code there" in message


def test_p13_a_token_that_cannot_be_read_never_ends_the_command():
    bv = make_view()
    weird = token(TT.IntegerToken, "0x5", 5, 4)
    weird.value = float("inf")
    add_function(bv, 0x401000, [mnemonic("push") + [weird]])
    task = plugin.name_constant(bv, 0x401000)
    assert not task.completed and not logged("NameTask failed")
    assert any("could not give a part of the code there" in line for line in logged("No integer operand at"))
    assert logged("a token of a line of code could not be read")


# --------------------------------------------------------------------------- reads: never silent, never absent


def test_a_failed_read_is_noted_once_per_command_with_how_often_it_happened():
    with adapter.collecting() as failures:
        for _ in range(3):
            with adapter.Probe("the image base of the view") as probe:
                probe.value = boom()
            assert probe.read().status == adapter.UNREADABLE
        assert len(failures) == 1 and not logged("image base")
    assert logged("the image base of the view could not be read (3 times): RuntimeError: core busy")


def test_a_probe_tells_unreadable_and_refused_answers_apart_and_lets_cancellation_through():
    with adapter.Probe("the record") as probe:  # an exception is never an absence, whatever its type
        raise KeyError("nothing stored")
    assert probe.read().status == adapter.UNREADABLE and logged("the record could not be read: KeyError")
    with adapter.Probe("the image base") as probe:
        probe.value = None
    assert probe.read(lambda value: value is not None, "is no address").status == adapter.UNREADABLE
    assert logged("the image base could not be read: None is no address")
    with pytest.raises(adapter.AnalysisCancelled):
        with adapter.Probe("a type"):
            raise adapter.AnalysisCancelled("stop")


def test_a_change_beside_the_view_that_fails_is_said_and_the_command_goes_on():
    with adapter.guard("the progress of the task could not be shown") as guarded:
        boom()
    assert guarded.failed and logged("the progress of the task could not be shown: RuntimeError: core busy")


# --------------------------------------------------------------------------- enumerations: never replaced on an unknown


def test_a_name_is_free_only_when_both_lookups_agree_and_no_equate_names_it():
    bv = make_view()
    mine = bn.Type.enumeration(None, [("MY_OLD", 7)], 4)
    bv.define_user_type("MY_DEFINES_32", mine)
    original = bv.get_type_by_name
    bv.get_type_by_name = lambda name: None if str(bn.QualifiedName(name)) == "MY_DEFINES_32" else original(name)
    lookup = adapter.type_lookup(bv)
    skipped = lookup("MY_DEFINES_32")  # the type id says it is there: never taken for free
    assert skipped == TypeInfo(False) and skipped.unknown and "type id but no type" in skipped.reason
    assert lookup("NEW_DEFINES_32") is None
    recorded = adapter.type_lookup(bv, {"GONE_DEFINES_32"})("GONE_DEFINES_32")
    assert recorded == TypeInfo(False) and "recorded equate" in recorded.reason
    assert bv.user_types[bn.QualifiedName("MY_DEFINES_32")] is mine
    # both lookups agree that no type has the name, but the view's list of its types, read in full, holds it
    both = make_view()
    theirs = bn.Type.enumeration(None, [("T_A", 1)], 4)
    both.define_user_type("THEIRS_DEFINES_32", theirs)
    both.get_type_by_name = lambda name: None
    both.get_type_id = lambda name: ""
    listed = adapter.type_lookup(both)("THEIRS_DEFINES_32")
    assert listed == TypeInfo(False) and listed.unknown and "the view lists a type of that name" in listed.reason
    assert adapter.type_lookup(both)("FREE_DEFINES_32") is None  # the listing confirms a name it does not hold
    # a listing that could not be read in full confirms nothing
    both.types_error = RuntimeError("core busy")
    assert adapter.type_lookup(both)("FREE_DEFINES_32") == TypeInfo(False)
    assert both.user_types[bn.QualifiedName("THEIRS_DEFINES_32")] is theirs


@pytest.mark.parametrize("given", [[], [bn.EnumerationMember("", 0x80000000)]], ids=["no member", "unnamed member"])
def test_an_enumeration_that_gives_no_member_or_an_unnamed_one_is_never_redefined(given):
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])

    class Odd(bn.EnumerationType):
        @property
        def members(self):
            return list(given)

    stored = bv.user_types[bn.QualifiedName("HKEY_DEFINES_32")]
    original = bv.get_type_by_name
    bv.get_type_by_name = lambda name: Odd(stored._members, 4, False) if str(
        bn.QualifiedName(name)) == "HKEY_DEFINES_32" else original(name)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets)
    assert outcome.enum_types == ("HKEY_DEFINES_32_2",) and outcome.applied
    assert bv.user_types[bn.QualifiedName("HKEY_DEFINES_32")] is stored


def test_extending_an_enumeration_names_an_operand_that_showed_no_member_and_changes_no_shown_name():
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000000), mov("edx", 0x80000002), mov("eax", 0x80000002)])
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    func.set_int_display_type(0x401000, 0x80000000, 1, ENUM, enum_display_typeid=type_id)  # HKEY_CLASSES_ROOT
    func.set_int_display_type(0x401005, 0x80000002, 1, ENUM, enum_display_typeid=type_id)  # no member: a number
    found, _ = adapter.sites_at(bv, 0x40100A)
    outcome, _state = apply(bv, found)  # the eax operand only
    assert ops(outcome.applied) == ((0x40100A, 1),) and outcome.changed_types == ("HKEY_DEFINES_32",)
    extended = bv.get_type_by_name("HKEY_DEFINES_32")
    assert [(member.name, member.value) for member in extended.members] == [("HKEY_CLASSES_ROOT", 0x80000000),
                                                                           ("HKEY_LOCAL_MACHINE", 0x80000002)]
    # the edx operand shows the new name through its display, unchanged; the ecx operand keeps its name
    assert func.get_int_display_type_and_typeid(0x401005, 0x80000002, 1) == (ENUM, type_id)
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000000, 1) == (ENUM, type_id)


def test_without_a_way_to_undo_nothing_is_changed(monkeypatch):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    for name in ("undoable_transaction", "begin_undo_actions"):
        monkeypatch.setattr(bn.BinaryView, name, None)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    with pytest.raises(adapter.CommandRefused, match="no way to undo"):
        apply(bv, targets)
    assert not bv._displays and not bv.user_types and adapter.STATE_KEY not in bv._metadata


# --------------------------------------------------------------------------- operands: the name they show


def test_an_operand_showing_the_name_through_another_enumeration_counts_as_already_and_is_left_alone():
    bv = make_view()
    bv.define_user_type("MY_KEYS", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    mine = bv.get_type_id("MY_KEYS")
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=mine)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, state = apply(bv, targets, overwrite=True)
    assert ops(outcome.already) == ((0x401000, 1),) and ops(outcome.applied) == ((0x401005, 1),) and not outcome.kept
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, mine)  # not replaced
    assert [site.address for site in state.equates[0].sites] == [0x401005]


class _Unreadable(bn.EnumerationType):
    @property
    def members(self):
        raise RuntimeError("core busy")


@pytest.mark.parametrize("members, width, unreadable_members", [
    ([("HKEY_LOCAL_MACHINE", 0x80000002), ("MY_ALIAS", 0x80000002)], 4, False),
    ([("HKEY_LOCAL_MACHINE", 0x80000002)], 8, False),
    ([("HKEY_LOCAL_MACHINE", 0x80000002)], 4, True),
], ids=["another name holds the value", "another width", "cannot be read"])
def test_an_operand_that_may_show_the_name_through_another_enumeration_is_kept_and_already_is_a_lower_bound(
        members, width, unreadable_members):
    bv = make_view()
    bv.define_user_type("MY_KEYS", bn.Type.enumeration(None, members, width))
    if unreadable_members:
        bv.user_types[bn.QualifiedName("MY_KEYS")] = _Unreadable(members, width, False)
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    mine = bv.get_type_id("MY_KEYS")
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=mine)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, state = apply(bv, targets, overwrite=True)
    assert ops(outcome.kept) == ((0x401000, 1),) and not outcome.applied and not outcome.already
    assert outcome.already_text == "at least 0" and state == State() and not bv.get_type_id("HKEY_DEFINES_32")
    assert outcome.errors == ("whether 1 operand already shows the name could not be told (its enumeration could "
                              "not be read, holds the value under another name too, or holds the name at another "
                              "width), so it was left unchanged",)
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, mine)


def test_an_operand_named_anew_keeps_its_site_under_the_earlier_name_and_one_equate_shows_it():
    """Naming an operand anew never takes its site out of the earlier equate (Binary Ninja's undo would bring that
    display back, and the record is no part of the undo step); the display is the new equate's, so only that one
    shows it, and it keeps the display the operand had (the user's, here) to put back."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    _first, state = apply(bv, targets)
    func.set_int_display_type(0x401000, 0x80000002, 1, bn.IntegerDisplayType.UnsignedHexadecimalDisplayType)
    taken, after = apply(bv, targets, candidate=Candidate("MY_KEY", 0x80000002, USER_FAMILY, "user"), overwrite=True,
                         state=state)
    assert ops(taken.applied) == ((0x401000, 1),)
    holders = [equate.name for equate in after.equates for site in equate.sites if site.address == 0x401000]
    assert holders == ["HKEY_LOCAL_MACHINE", "MY_KEY"] and after.equates[0] == state.equates[0]
    shown = func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1)
    assert [equate.name for equate in after.equates if (ENUM, equate.type_id) == shown] == ["MY_KEY"]
    assert after.equates[1].sites[0].prev_display == int(bn.IntegerDisplayType.UnsignedHexadecimalDisplayType)
    # an undo of the command brings the earlier equate's display back: the record still holds that operand under it
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=state.equates[0].type_id)
    assert adapter.live_status(bv, after.equates[0]) == (1, 0) and adapter.live_status(bv, after.equates[1]) == (0, 0)


# --------------------------------------------------------------------------- P14: every change and absence confirmed


def _one_operand(value=0x80000002):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", value)])
    targets, _ = adapter.scan_functions(bv, [func], value)
    return bv, func, targets


def test_a_display_binary_ninja_ignores_undoes_the_command(monkeypatch):
    """The one display writer reads every display back with the Architecture it set it with: a display Binary Ninja
    ignored (no exception, no effect) is never counted as applied nor recorded; every change is undone and said."""
    bv, func, targets = _one_operand()
    monkeypatch.setattr(bn.Function, "set_int_display_type", lambda self, *args, **kwargs: None)
    with pytest.raises(adapter.CommandRefused, match="does not read back as set|but it reads back as"):
        apply(bv, targets)
    assert bv.reverted == 1 and not bv.user_types and adapter.STATE_KEY not in bv._metadata


def test_a_restore_binary_ninja_ignores_keeps_the_record():
    bv, func, targets = _one_operand()
    _outcome, state = apply(bv, targets)
    key_ = state.equates[0].key
    original = bn.Function.set_int_display_type
    bn.Function.set_int_display_type = lambda self, *args, **kwargs: None
    try:
        with pytest.raises(adapter.CommandRefused, match="reads back as"):
            adapter.remove_equate_sites(bv, adapter.load_state(bv, True), key_)
    finally:
        bn.Function.set_int_display_type = original
    assert adapter.load_state(bv, True).equate(key_) is not None  # still recorded: the display still shows it
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1)[0] == ENUM


def test_a_record_that_does_not_read_back_as_written_undoes_the_command(monkeypatch):
    """The stored equates are read back once they are written or removed: a write Binary Ninja ignored undoes every
    change of the command."""
    bv, _func, targets = _one_operand()
    monkeypatch.setattr(bn.BinaryView, "store_metadata", lambda self, key, md, *args, **kwargs: None)
    with pytest.raises(adapter.CommandRefused, match="were written, but nothing is stored"):
        apply(bv, targets)
    assert bv.reverted == 1 and not bv._displays and not bv.user_types
    monkeypatch.undo()
    stored = State().touch_family("X").at_base(bv.image_base).to_json()
    bv.store_metadata(adapter.STATE_KEY, stored)
    monkeypatch.setattr(bn.BinaryView, "remove_metadata", lambda self, key: None)
    with pytest.raises(adapter.CommandRefused, match="were removed, but it is still stored"):
        adapter.save_state(bv, dataclasses.replace(State(), origin=stored))


def test_an_answer_that_no_equates_are_stored_counts_only_when_the_view_s_metadata_agrees(monkeypatch):
    """``get_metadata`` answering its default is "nothing stored" only when the view's whole metadata, another call
    of the core, agrees: otherwise the record is unknown, never written over, and the command says so."""
    bv, _func, targets = _one_operand()
    stored = State().touch_family("KEEP").at_base(bv.image_base).to_json()
    bv.store_metadata(adapter.STATE_KEY, stored)
    real = bn.BinaryView.get_metadata
    monkeypatch.setattr(bn.BinaryView, "get_metadata", lambda self, key, default=None: (
        default if key == adapter.STATE_KEY else real(self, key, default)))
    record = adapter.read_record(bv)
    assert record.stored.is_unreadable and "lists it in the view's metadata" in record.stored.error
    with pytest.raises(adapter.CommandRefused, match="could not read the stored equates"):
        adapter.load_state(bv, True)
    with pytest.raises(adapter.CommandRefused, match="could not be read again before they were written"):
        adapter.save_state(bv, State().touch_family("OTHER"))
    assert bv._metadata[adapter.STATE_KEY] == stored
    task = plugin.name_constant(bv, 0x401000)
    assert not task.completed and bv._metadata[adapter.STATE_KEY] == stored and not bv._displays
    monkeypatch.undo()
    empty = make_view()
    assert adapter.read_record(empty).stored.is_absent  # both reads agree: nothing is stored


# --------------------------------------------------------------------------- P15: one read decides a width


def test_a_family_enumeration_reused_as_it_is_is_used_only_while_it_shows_the_name_alone(monkeypatch):
    """How the chosen enumeration stands to the name is read once, after the operands: an alias the user added while
    the operands were read makes a family enumeration reused as it is unusable, so nothing is applied and the operand
    showing it is not counted as already showing the name."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    func.set_int_display_type(0x401005, 0x80000002, 1, ENUM, enum_display_typeid=bv.get_type_id("HKEY_DEFINES_32"))
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    real = adapter.read_display
    edited = []

    def display(*args):
        if not edited:  # the user adds an alias of the value while the command reads the operands
            edited.append(1)
            bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(
                None, [("HKEY_LOCAL_MACHINE", 0x80000002), ("HKEY_ALIAS", 0x80000002)], 4))
        return real(*args)

    monkeypatch.setattr(adapter, "read_display", display)
    outcome, state = apply(bv, targets)
    assert not outcome.applied and not outcome.already and outcome.already_text == "at least 0"
    assert any("holds the value of HKEY_LOCAL_MACHINE under another name too" in error for error in outcome.errors)
    assert state == State() and not [k for k in bv._displays if k[2] == 0x401000]


def test_an_enumeration_an_operand_of_another_width_showed_first_is_read_once(monkeypatch):
    """The 4-byte operand shows the 8-byte HKEY_DEFINES_64, so that enumeration is read while the 4-byte operands
    are; the 8-byte operand decides on that same read, never on a second one, and an alias the user added after it
    is caught when the enumeration is read back once the display is set: the command is undone."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8))
    type_id = bv.get_type_id("HKEY_DEFINES_64")
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("rdx", 0xFFFFFFFF80000002, 8)])
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=type_id)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    real = adapter.read_display
    displays = []

    def display(*args):
        displays.append(1)
        if len(displays) == 2:  # the 8-byte operand: the enumeration was read for the 4-byte one already
            bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(
                None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002), ("HKEY_ALIAS", 0xFFFFFFFF80000002)], 8))
        return real(*args)

    monkeypatch.setattr(adapter, "read_display", display)
    with pytest.raises(adapter.CommandRefused, match="HKEY_DEFINES_64 holds the value of HKEY_LOCAL_MACHINE under "
                                                     "another name too"):
        apply(bv, targets)
    assert bv.reverted == 1 and adapter.STATE_KEY not in bv._metadata
    assert func.get_int_display_type_and_typeid(0x401005, 0xFFFFFFFF80000002, 1)[0] != ENUM


def test_an_extension_that_is_not_exactly_the_members_it_had_and_the_new_one_undoes_the_command(monkeypatch):
    bv, _func, targets = _one_operand()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    real = bn.EnumerationBuilder.immutable_copy

    def built(self):  # the copy loses the member it had on the way
        made = real(self)
        made._members = made._members[1:]
        return made

    monkeypatch.setattr(bn.EnumerationBuilder, "immutable_copy", built)
    with pytest.raises(adapter.CommandRefused, match="is not what was defined"):
        apply(bv, targets)
    assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [("HKEY_CLASSES_ROOT",
                                                                                           0x80000000)]


def test_a_record_that_names_another_enumeration_applies_nothing_and_still_counts_every_operand():
    """The record holds the name for the enumeration the user renamed since, while a new one of that name holds it
    too: nothing is applied, and the operands are counted by the one verdict, through either enumeration."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    old = bv.get_type_id("HKEY_DEFINES_32")
    bv.rename_type("HKEY_DEFINES_32", "HKEY_OLD")
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    new = bv.get_type_id("HKEY_DEFINES_32")
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002), mov("eax", 0x80000002)])
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=new)
    func.set_int_display_type(0x401005, 0x80000002, 1, ENUM, enum_display_typeid=old)
    state = State().with_applied(Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled",
                                        (), old), [Site(0x402000, 1, 0x80000002, "x86_64", 0, "", 0x402000)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, after = apply(bv, targets, state=state)
    assert not outcome.applied and ops(outcome.already) == ((0x401000, 1), (0x401005, 1))
    assert outcome.already_text == "2" and ops(outcome.kept) == ((0x40100A, 1),)
    assert outcome.errors[0].startswith("the record holds HKEY_LOCAL_MACHINE for another enumeration")
    assert after == state


# --------------------------------------------------------------------------- P16: counts over what could not be read


def test_an_operand_of_a_function_read_twice_is_counted_once(monkeypatch):
    """A function is read once per command, whichever object Binary Ninja hands out for it, so an operand of a
    function whose start cannot be read is counted once in the problem line, however often it was found."""
    bv = make_view()
    add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    monkeypatch.setattr(bn.Function, "start", property(lambda self: (_ for _ in ()).throw(RuntimeError("busy"))))
    with adapter.collecting():
        found, _ = adapter.sites_at(bv, 0x401000)
        targets, _ = adapter.scan_functions(bv, adapter.all_functions(bv), HKLM)
        outcome, _state = apply(bv, targets + found)
    assert not outcome.applied and not outcome.kept and not outcome.already
    assert outcome.errors[0].startswith("the start or the architecture of the function of 2 operands could not be "
                                        "read")


def test_the_functions_at_an_address_are_read_once_for_the_first_addresses_of_a_command(monkeypatch):
    """A command reads the functions at an address once and decides on that listing wherever it needs it again; it
    keeps the listings of its first addresses only (memory stays bounded), so past them a listing is read again for
    each use, and outside a command it is read at every use."""
    assert f"kept for up to {adapter.MAX_COMMAND_ADDRESSES:,} addresses per command" in _readme()
    bv = make_view()
    for start in (0x401000, 0x402000, 0x403000):
        add_function(bv, start, [mov("ecx", 0x80000002)])
    real = bv.get_functions_containing
    calls = []
    monkeypatch.setattr(bv, "get_functions_containing", lambda address: calls.append(address) or real(address))
    monkeypatch.setattr(adapter, "MAX_COMMAND_ADDRESSES", 2)
    with adapter.collecting():
        listings = [adapter.functions_containing(bv, address)
                    for address in (0x401000, 0x402000, 0x403000, 0x401000, 0x403000, 0x402000)]
    assert calls == [0x401000, 0x402000, 0x403000, 0x403000]  # the third address is past the two kept
    assert [len(listing.value.functions) for listing in listings] == [1] * 6
    assert all(listing.value.complete is True for listing in listings)  # the basic blocks there agree
    assert listings[3] is listings[0] and listings[5] is listings[1]
    calls.clear()
    adapter.functions_containing(bv, 0x401000)
    adapter.functions_containing(bv, 0x401000)
    assert calls == [0x401000, 0x401000]


def test_a_count_over_a_listing_that_broke_off_is_a_lower_bound():
    class Broken:
        def __init__(self, entries):
            self.entries = entries

        def __iter__(self):
            for entry in self.entries:
                if entry is None:
                    raise RuntimeError("the listing broke off")
                yield entry

    class Nameless:
        """A type name that is no name (its components cannot be read)."""

    enum = bn.Type.enumeration(None, [("ONE", 1)], 4)
    view = type("View", (), {"types": Broken([(Nameless(), enum), None, ("LATER", enum)])})()
    notes = []
    with adapter.collecting():
        adapter.view_enum_source(view, notes=notes)
    assert "at least 1 enumeration of the view could not be read, so its names are not listed." in notes
    gaps = adapter.ScanGaps(functions=2, lines=1, listing=True)
    assert gaps.what() == ("the list of functions could not be read in full, at least 2 functions could not be read "
                           "and at least 1 instruction line could be read only in part")


def test_a_count_over_a_scan_that_stopped_at_its_limit_is_a_lower_bound():
    """A scan that stops at its limit of matching operands does not read the functions after it, so the numbers of
    functions and lines it could not read are lower bounds; a scan that reads every function counts them exactly."""

    class Unreadable:
        """A function whose instructions cannot be read."""

        start, arch = 0x409000, None

        @property
        def instructions(self):
            raise RuntimeError("busy")

    bv = make_view()
    many = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002), mov("eax", 0x80000002)])
    later = add_function(bv, 0x402000, [mov("ecx", 0x80000002)])
    gaps = adapter.ScanGaps()
    with adapter.collecting():
        sites, truncated = adapter.scan_functions(bv, [Unreadable(), many, later], HKLM, max_sites=2, gaps=gaps)
    assert truncated and len(sites) == 2 and gaps.stopped
    assert gaps.what() == "at least 1 function could not be read"
    whole = adapter.ScanGaps()
    with adapter.collecting():
        _sites, truncated = adapter.scan_functions(bv, [Unreadable(), many, later], HKLM, gaps=whole)
    assert not truncated and not whole.stopped and whole.what() == "1 function could not be read"
    assert gaps.merged(whole).stopped and not whole.merged(adapter.ScanGaps()).stopped


def test_a_count_over_enumerations_a_cap_stopped_reading_is_a_lower_bound(monkeypatch):
    """Past the caps the rest of the enumerations is not read, so the counts of what could not be read (or indexed,
    or offered) over them say "at least", as they do over a listing that broke off."""
    monkeypatch.setattr(adapter.corpus_mod, "MAX_SOURCE_FAMILIES", 2)
    long_name = "LONG_" + "X" * adapter.corpus_mod.MAX_NAME
    bv = make_view()
    bv.define_user_type("ODD", bn.Type.enumeration(None, [("ODD_A", 1)], 3))  # Binary Ninja cannot read its width
    bv.define_user_type("V0", bn.Type.enumeration(None, [("V0_A", 1), (long_name, 2)], 4))
    for index in range(1, 3):
        bv.define_user_type(f"V{index}", bn.Type.enumeration(None, [(f"V{index}_A", 1)], 4))
    bv.add_type_library(bn.TypeLibrary("gated.dll", {"G": bn.Type.enumeration(None, [("G_A", 1)], 4)},
                                       license_error=True))
    bv.add_type_library(bn.TypeLibrary("odd.dll", {"ODD2": bn.Type.enumeration(None, [("ODD_B", 1)], 3)}))
    bv.add_type_library(bn.TypeLibrary("big.dll", {f"L{k}": bn.Type.enumeration(None, [(f"L{k}_A", 1)], 4)
                                                   for k in range(3)}))
    notes = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State()).notes
    long_note = (f"at least 1 member of the enumerations of the view has a name longer than "
                 f"{adapter.corpus_mod.MAX_NAME} characters, which this plugin does not offer, so it is not listed.")
    assert notes == [adapter.cap_note("The view holds"),
                     "at least 1 enumeration of the view could not be read, so its names are not listed.",
                     long_note,
                     adapter.cap_note("The type libraries hold"),
                     "at least 1 type library could not be read (in whole or in part), so names there may not be "
                     "listed.",
                     "at least 1 enumeration of the type libraries could not be read, so its names are not listed."]
    assert any(long_note in text for _level, text, _logger in bn.LOG)


def test_a_member_name_longer_than_the_limit_is_noted_never_dropped_silently():
    bv = make_view()
    bv.define_user_type("LONG_KIND", bn.Type.enumeration(None, [("LONG_" + "X" * 140, 0x1234)], 4))
    bv.define_user_type("SHORT_KIND", bn.Type.enumeration(None, [("SHORT_ONE", 0x1234)], 4))
    bn.Settings().set_string(key("bundledSets"), "none")
    task = plugin.LookupTask(bv, 0x1234)
    task.start()
    text = bn.LOG[-1][1]
    assert [candidate.name for candidate in task.found] == ["SHORT_ONE"]
    assert "1 member of the enumerations of the view has a name longer than 128 characters" in text
    assert logged("has a name longer than 128 characters")


def test_an_enumeration_without_members_holds_no_name_and_is_no_failure():
    bv = make_view()
    bv.define_user_type("align_val_t", bn.Type.enumeration(None, [], 8))
    bv.add_type_library(bn.TypeLibrary("msvcp140.dll", {"byte": bn.Type.enumeration(None, [], 1)}))
    task = plugin.LookupTask(bv, 5)
    task.start()
    assert "could not be read" not in bn.LOG[-1][1] and not logged("cannot be read is skipped")
    assert adapter.TYPELIB_CACHE_KEY in bv.session_data  # the type-library index read in full is kept


# --------------------------------------------------------------------------- P17: Remove Equate and the record


def test_remove_counts_the_sites_that_no_longer_show_it_as_a_lower_bound_while_some_cannot_be_told():
    bv, _first, second, state, _type_id = _two_functions_one_address()
    key_ = state.equates[0].key
    second.display_error = RuntimeError("gated")
    removal = adapter.remove_equate_sites(bv, _legacy(state), key_)
    assert _rendered(removal) == ("1", "at least 0", "1") and "its display could not be read" in removal.why
    title, markdown, text = plugin.remove_report("HKEY_LOCAL_MACHINE", removal.restored, removal.left, "t",
                                                 removal.unknown, removal.why, removal.removed, removal.retry)
    assert not removal.removed and removal.retry and title == "t: HKEY_LOCAL_MACHINE stays recorded"
    assert "at least 0 operands no longer showed it" in text and "(its display could not be read)" in text
    assert "run Remove Equate... again to retry it." in text and "HKEY\\_LOCAL\\_MACHINE stays recorded" in markdown


def test_a_site_of_the_first_format_keeps_the_displays_of_the_other_functions():
    """A site of a format-1 record stands for the display of both functions at its address.  Naming the operand anew
    under another name in one of them leaves it whole: it no longer shows in that function (a later read tells), and
    an undo of the command brings that display back to it.  Naming it again under its own name in one of them
    first writes it as one site per function it stands for, each with its earlier display, so the record holds each
    display once and that function's site keeps the display it had; when the functions there cannot be read as a
    whole list, that operand is left unchanged and the problem says why."""
    bv, first, second, state, type_id = _two_functions_one_address()
    legacy = _legacy(state)
    found, _ = adapter.sites_at(bv, 0x401000)
    item = next(found_item for found_item in found if found_item.function == first)
    user = Candidate("MY_KEY", 0x80000002, USER_FAMILY, "user")
    with adapter.collecting():
        outcome, after = apply(bv, [item], candidate=user, overwrite=True, state=legacy)
    assert ops(outcome.applied) == ((0x401000, 1),)
    assert after.equate(state.equates[0].key) == legacy.equates[0]  # kept whole
    assert second.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, type_id)
    # the same name again, where the user set another display in the first function since
    view, first2, second2, state2, type_id2 = _two_functions_one_address()
    first2.set_int_display_type(0x401000, 0x80000002, 1, bn.IntegerDisplayType.SignedDecimalDisplayType)
    found2, _ = adapter.sites_at(view, 0x401000)
    item2 = next(found_item for found_item in found2 if found_item.function == first2)
    with adapter.collecting():
        again, split = apply(view, [item2], overwrite=True, state=_legacy(state2))
    assert ops(again.applied) == ((0x401000, 1),) and not again.errors
    sites = split.equate(state2.equates[0].key).sites
    assert sorted((site.function, site.prev_display) for site in sites) == [
        (0x400FF0, 0), (0x401000, int(bn.IntegerDisplayType.SignedDecimalDisplayType))]
    # when the basic blocks there do not confirm the listing, the site cannot be written per function: that operand is
    # left unchanged (its function's site could not stand beside the one of the earlier format) and the problem says so
    view3, first3, _second3, state3, _type_id3 = _two_functions_one_address()
    first3.set_int_display_type(0x401000, 0x80000002, 1, bn.IntegerDisplayType.SignedDecimalDisplayType)
    view3.get_basic_blocks_at = boom
    found3, _ = adapter.sites_at(view3, 0x401000)
    item3 = next(found_item for found_item in found3 if found_item.function == first3)
    with adapter.collecting():
        kept, whole = apply(view3, [item3], overwrite=True, state=_legacy(state3))
    assert not kept.applied and ops(kept.kept) == ((0x401000, 1),)
    assert any("without its function" in error for error in kept.errors)
    assert whole.equate(state3.equates[0].key) == _legacy(state3).equates[0]  # kept whole
    assert first3.get_int_display_type_and_typeid(0x401000, 0x80000002, 1)[0] == \
        int(bn.IntegerDisplayType.SignedDecimalDisplayType)


def test_a_basic_block_of_no_function_never_confirms_that_no_function_holds_a_site(monkeypatch):
    bv, _first, _second, state, _type_id = _two_functions_one_address()
    key_ = state.equates[0].key
    monkeypatch.setattr(bv, "get_functions_containing", lambda address: [])
    monkeypatch.setattr(bv, "get_basic_blocks_at", lambda address: [bn.BasicBlock(None, bv)])
    removal = adapter.remove_equate_sites(bv, state, key_)
    assert _rendered(removal) == ("0", "at least 0", "1") and removal.state.equate(key_) == state.equates[0]


# --------------------------------------------------------------------------- P18: an import does what it reads back


def test_an_import_appends_to_the_enumeration_as_it_is_and_reports_what_it_did(tmp_path, monkeypatch):
    """Checked again on a fresh read right before it is changed: a member the user added since stays, a name it holds
    by then is not added again, and the report counts only what was added."""
    bv = make_view()
    bv.define_user_type("MY_DEFINES_32", bn.Type.enumeration(None, [("MY_OLD", 7)], 4))
    header = tmp_path / "my.h"
    header.write_bytes(b"#define MY_NEW 8\n#define MY_MORE 9\n")
    real = adapter.define_enums

    def define_enums(view, *args, **kwargs):  # the user adds MY_NEW, and another member, after the import planned
        view.define_user_type("MY_DEFINES_32", bn.Type.enumeration(None, [("MY_OLD", 7), ("MY_USER", 10),
                                                                          ("MY_NEW", 8)], 4))
        return real(view, *args, **kwargs)

    monkeypatch.setattr(adapter, "define_enums", define_enums)
    bn.queue_response("get_text_line_input", "")
    task = plugin.ImportTask(bv, str(header))
    task.start()
    assert task.completed
    assert [(m.name, m.value) for m in bv.get_type_by_name("MY_DEFINES_32").members] == [
        ("MY_OLD", 7), ("MY_USER", 10), ("MY_NEW", 8), ("MY_MORE", 9)]
    assert "1 enumeration created or extended" in bn.LOG[-1][1]
    monkeypatch.undo()
    bn.STATE["ui"] = True
    bn.queue_response("get_text_line_input", "")
    again = plugin.ImportTask(bv, str(header))
    again.start()
    assert "| `MY_DEFINES_32` | 4 | 0 | no |" in bn.REPORTS[-1][2]  # a re-import changes nothing and says so


# --------------------------------------------------------------------------- P19: the stored equates and undo


def _named_once():
    """HKEY_LOCAL_MACHINE named at 0x401000 (the record is stored); 0x401005 holds the same constant, unnamed."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    apply(bv, targets[:1])
    return bv, func, targets, adapter.load_state(bv, strict=True)


def _failing_after_a_write(bv, writes_failing=()):
    """The first read of the record right after it was written raises (Binary Ninja's read-back failed); with
    ``writes_failing``, the writes of those numbers (1: the first) raise too."""
    real_store, real_get = bv.store_metadata, bv.get_metadata
    state = {"writes": 0, "fail_next_read": False, "failed": 0}

    def store(key_, document, *args, **kwargs):
        state["writes"] += 1
        if state["writes"] in writes_failing:
            raise RuntimeError("the core is busy")
        real_store(key_, document, *args, **kwargs)
        if state["failed"] == 0:
            state["fail_next_read"] = True

    def get(key_, default=None):
        if state["fail_next_read"]:
            state["fail_next_read"] = False
            state["failed"] += 1
            raise RuntimeError("the core is busy")
        return real_get(key_, default)

    bv.store_metadata, bv.get_metadata = store, get


def test_a_record_written_before_a_refusal_is_put_back_as_it_was():
    """Binary Ninja's undo reverts types and displays, never a view's metadata (the stand-in does the same): a command
    whose record does not read back as written writes back the record it replaced and reads it back, so that its
    message, "nothing was changed", is true."""
    bv, func, targets, state = _named_once()
    stored = bv.query_metadata(adapter.STATE_KEY)
    _failing_after_a_write(bv)
    with pytest.raises(adapter.CommandRefused, match="could not be read back.*nothing was changed"):
        apply(bv, targets[1:], state=state)
    assert bv.query_metadata(adapter.STATE_KEY) == stored and bv.reverted == 1
    assert func.get_int_display_type_and_typeid(0x401005, 0x80000002, 1) == (0, "")  # the display was reverted


def test_a_record_that_cannot_be_put_back_says_so_and_never_that_nothing_was_changed():
    """When the record the command replaced cannot be written back, the message says so, and where to see what the
    record holds now, never that nothing was changed."""
    bv, _func, targets, state = _named_once()
    _failing_after_a_write(bv, writes_failing=(2,))  # the write that puts the record back raises
    with pytest.raises(adapter.CommandRefused) as refused:
        apply(bv, targets[1:], state=state)
    message = str(refused.value)
    assert "the stored equates could not be put back as they were" in message and "nothing was changed" not in message
    assert message.startswith("the stored equates were written, but it could not be read back")
    assert "Show Equates Table" in message


def test_a_discard_that_fails_puts_back_the_record_and_its_copy():
    """The copy of a corrupt record and its removal are written through the undo group's writer: when the removal does
    not read back as made, the record and the copy's key are put back as they were."""
    bv = make_view()
    bv.store_metadata(adapter.STATE_KEY, "{not a record")
    bv.store_metadata(adapter.STATE_BACKUP_KEY, "an older copy")
    real_remove = bv.remove_metadata
    bv.remove_metadata = lambda key_: None  # Binary Ninja ignores the removal
    with pytest.raises(adapter.CommandRefused, match="removed, but it is still stored"):
        adapter.discard_unreadable_state(bv)
    bv.remove_metadata = real_remove
    assert bv.query_metadata(adapter.STATE_KEY) == "{not a record"
    assert bv.query_metadata(adapter.STATE_BACKUP_KEY) == "an older copy"
    real_get = bv.get_metadata
    bv.get_metadata = lambda key_, default=None: boom() if key_ == adapter.STATE_BACKUP_KEY else real_get(key_, default)
    with pytest.raises(adapter.CommandRefused, match="could not be read .*so it could not be put back"):
        adapter.discard_unreadable_state(bv)  # what the copy's key holds could not be read: nothing is discarded
    assert bv.query_metadata(adapter.STATE_KEY) == "{not a record"


def test_an_undo_step_that_cannot_be_committed_is_reverted_and_the_record_put_back(monkeypatch):
    class NoTransactions(bn.BinaryView):
        undoable_transaction = None

    arch = bn.Architecture("x86_64", 8)
    bv = NoTransactions(b"\x90" * 0x4000, start=0x1000, arch=arch, platform=bn.Platform("windows-x86_64", arch))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    monkeypatch.setattr(NoTransactions, "commit_undo_actions", lambda self, token=None: boom())
    with pytest.raises(adapter.CommandRefused, match=r"could not make the changes of the command one undo step "
                                                     r"\(RuntimeError: core busy\), so every change was undone; "
                                                     r"nothing was changed"):
        apply(bv, targets)
    assert bv.reverted == 1 and not bv._displays and adapter.STATE_KEY not in bv._metadata


def _boom_method(self, *_args, **_kwargs):
    raise RuntimeError("core busy")


@pytest.mark.parametrize("revert", [lambda self, token=None: None, _boom_method], ids=["does nothing", "raises"])
def test_a_revert_binary_ninja_does_not_make_is_read_back_and_said(monkeypatch, revert):
    """Binary Ninja's revert of a refused command is read back like every other change: when it does nothing, or
    raises, each display the command set is set again as the stored equates describe it (and read back), each type it
    changed is read back, and the message says which change stays (the enumeration it extended), never that nothing
    was changed."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    monkeypatch.setattr(bn.BinaryView, "revert_undo_actions", revert)
    _failing_after_a_write(bv)
    with pytest.raises(adapter.CommandRefused) as refused:
        apply(bv, targets)
    message = str(refused.value)
    assert message.startswith("the stored equates were written, but it could not be read back")
    assert "the enumeration HKEY_DEFINES_32 stays extended" in message and "nothing was changed" not in message
    assert ("Binary Ninja could not undo the changes as one step" in message) is (revert is _boom_method)
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")  # set back and read back
    assert adapter.STATE_KEY not in bv._metadata  # the record as it was before the command: none
    assert bv.reverted == 0


def test_a_record_that_cannot_be_put_back_keeps_the_changes_of_the_view_with_it():
    """When a stored document cannot be written back, it and the ones written before it stay as the command wrote
    them, and so do the command's changes of the view (kept as one undo step, not reverted), so that the view and the
    stored equates agree: the operand the command named shows the name and is recorded, and the message says which
    changes stay."""
    bv, func, targets, state = _named_once()
    _failing_after_a_write(bv, writes_failing=(2,))  # the write that puts the record back raises
    with pytest.raises(adapter.CommandRefused) as refused:
        apply(bv, targets[1:], state=state)
    message = str(refused.value)
    assert "so the stored equates stay as the command wrote them, and so do the changes of the view, so that they " \
           "agree" in message
    assert "the display of 1 operand stays as the command set it (0x401005 operand 1)" in message
    assert bv.reverted == 0 and func.get_int_display_type_and_typeid(0x401005, 0x80000002, 1)[0] == ENUM
    stored = State.from_json(bv.query_metadata(adapter.STATE_KEY))
    assert sorted(site.address for site in stored.equates[0].sites) == [0x401000, 0x401005]


def test_a_discard_whose_put_back_fails_keeps_the_record_under_one_key():
    """A discard copies the unreadable record and removes it; when the removal does not read back and the record then
    cannot be put back, the copy written before it stays: the record the user agreed to discard survives under one of
    the two keys, as the message says."""
    bv = make_view()
    bv.store_metadata(adapter.STATE_KEY, "{broken")
    real_remove, real_get, real_store = bv.remove_metadata, bv.get_metadata, bv.store_metadata
    state = {"removed": False, "stores": 0}

    def remove(key_):
        real_remove(key_)
        state["removed"] = True

    def get(key_, default=None):
        if state["removed"]:  # the read-back of the removal fails
            state["removed"] = False
            raise RuntimeError("core busy")
        return real_get(key_, default)

    def store(key_, document, *args, **kwargs):
        state["stores"] += 1
        if state["stores"] == 2:  # the put back of the record raises
            raise RuntimeError("core busy")
        real_store(key_, document, *args, **kwargs)

    bv.remove_metadata, bv.get_metadata, bv.store_metadata = remove, get, store
    with pytest.raises(adapter.CommandRefused) as refused:
        adapter.discard_unreadable_state(bv)
    assert "{broken" in (bv._metadata.get(adapter.STATE_KEY), bv._metadata.get(adapter.STATE_BACKUP_KEY))
    assert bv._metadata.get(adapter.STATE_BACKUP_KEY) == "{broken"
    assert "could not be put back as they were" in str(refused.value) and "nothing was changed" not in \
        str(refused.value)


def _as_1_0_0(bv):
    """The stored record rewritten as 1.0.0 wrote it: the first format, no type id, sites without their function."""
    document = json.loads(bv.query_metadata(adapter.STATE_KEY))
    document["version"] = 1
    for equate in document["equates"]:
        equate.pop("type_id")
        equate["sites"] = [site[:6] for site in equate["sites"]]
    bv.store_metadata(adapter.STATE_KEY, json.dumps(document))


def test_a_record_of_the_first_format_that_shows_nowhere_is_no_veto():
    """1.0.0 wrote no type id; its operand was set back to the default display since (by the user, or by an Undo of
    the 1.0.0 command, which never reverted the record).  The equate shows nowhere, so nothing vetoes a command over
    it: Name Constant with Replace applies the name again (the record then ties it to the enumeration it was applied
    through), and Remove Equate takes it out of the record; after a rename of its enumeration, its display shows the
    renamed one holding the name, so it is bound to that one and its display is this plugin's (Replace replaces it)."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    apply(bv, targets)
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    _as_1_0_0(bv)
    func.set_int_display_type(0x401000, 0x80000002, 1, 0)
    older = adapter.load_state(bv, strict=True)
    assert older.equates[0].type_id == "" and older.equates[0].nowhere
    outcome, state = apply(bv, targets, overwrite=True, state=older)  # (a) applied, never refused
    assert ops(outcome.applied) == ((0x401000, 1),) and outcome.errors == ()
    assert state.equates[0].type_id == type_id
    _as_1_0_0(bv)
    func.set_int_display_type(0x401000, 0x80000002, 1, 0)
    removal = adapter.remove_equate_sites(bv, adapter.load_state(bv, strict=True), older.equates[0].key)  # (b)
    assert removal.removed and removal.state.equates == () and _rendered(removal) == ("0", "1", "0")
    # (c) renamed since: the display shows the renamed enumeration, which holds the name: bound, and ours
    bv.remove_metadata(adapter.STATE_KEY)
    apply(bv, targets)
    _as_1_0_0(bv)
    bv.rename_type("HKEY_DEFINES_32", "MY_KEYS")
    renamed = adapter.load_state(bv, strict=True)
    assert renamed.equates[0].type_id == type_id
    typed = Candidate("MY_ROOT", HKLM, USER_FAMILY, "user")
    outcome, _state = apply(bv, targets, candidate=typed, overwrite=True, state=renamed)
    assert ops(outcome.applied) == ((0x401000, 1),) and outcome.errors == ()


def test_a_type_library_import_of_1_0_0_undone_since_is_imported_again():
    """1.0.0 imported ALG_ID for CALG_MD5 and recorded it without its type id; an Undo of that command reverted the
    import and the display, never the record.  The equate shows nowhere, so it ties no import: another name of the
    enumeration (CALG_SHA1) imports it again and is applied, and so is CALG_MD5."""
    bv, _functions, candidate, sources, state = _typelib_view()
    bv.rename_type("MyAlg", "ALG_ID")
    _as_1_0_0(bv)
    del bv._library_types[bn.QualifiedName("ALG_ID")]  # the Undo of the import
    del bv._type_ids[bn.QualifiedName("ALG_ID")]
    first = next(function for function in bv.functions if function.start == 0x401000)
    first.set_int_display_type(0x401000, 0x8003, 1, 0)
    older = adapter.load_state(bv, strict=True)
    assert older.equates[0].nowhere
    sha1 = Candidate("CALG_SHA1", 0x8004, candidate.family, "typelib")
    third_sites, _ = adapter.sites_at(bv, 0x403005)
    outcome, after = apply(bv, third_sites, candidate=sha1, refs=sources.refs, state=older)
    assert ops(outcome.applied) == ((0x403000, 1),) and outcome.changed_types == ("ALG_ID",)
    first_sites, _ = adapter.sites_at(bv, 0x401005)
    again, _recorded = apply(bv, first_sites, candidate=candidate, refs=sources.refs, state=after)
    assert ops(again.applied) == ((0x401000, 1),) and again.errors == ()


def test_a_refusal_names_the_recorded_names_it_comes_from_and_what_allows_it():
    """CALG_MD5 was recorded for advapi32.dll's ALG_ID (renamed MyAlg since); the user deletes MyAlg.  CALG_SHA1 is
    then refused, and the refusal says that the record holds CALG_MD5 (not CALG_SHA1) for that enumeration and that
    removing CALG_MD5 with Remove Equate... first allows the import."""
    bv, _functions, candidate, sources, state = _typelib_view()
    del bv._library_types[bn.QualifiedName("MyAlg")]
    del bv._type_ids[bn.QualifiedName("MyAlg")]
    sha1 = Candidate("CALG_SHA1", 0x8004, candidate.family, "typelib")
    third_sites, _ = adapter.sites_at(bv, 0x403005)
    outcome, _after = apply(bv, third_sites, candidate=sha1, refs=sources.refs, state=state)
    assert not outcome.applied
    (refusal,) = [error for error in outcome.errors if "is no longer in the view" in error]
    assert "the enumeration the record holds CALG_MD5 for (named ALG_ID when it was recorded) is no longer in the " \
           "view, so CALG_SHA1 was not applied through it (remove CALG_MD5 first with Remove Equate...)" in refusal
    assert "holds CALG_SHA1" not in refusal


def test_a_site_of_an_earlier_version_counts_one_operand_for_each_function_it_stands_for():
    """One site of a format-1 record at 0x401000, which two functions hold and both show the name: it stands for two
    operands, so the table counts 2 recorded and 2 shown, the Remove Equate chooser offers it with 2 operands, and
    Remove Equate restores 2 operands; with the functions there not confirmed whole it counts "at least 1"."""
    bv, first, second, state, _type_id = _two_functions_one_address()
    for function in (first, second):
        function.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=_type_id)
    legacy = _legacy(state)
    bv.store_metadata(adapter.STATE_KEY, legacy.at_base(bv.image_base).to_json())
    (equate,) = legacy.equates
    status = adapter.equate_status(bv, equate)
    assert (render(status.recorded), render(status.shown)) == ("2", "2")
    assert render(adapter.recorded_operands(bv, equate)) == "2"
    task = plugin.show_equates_table(bv)
    assert task.live == {equate.key: 2} and "2 operands, 2 still shown" in bn.LOG[-1][1]
    bn.queue_response("get_large_choice_input", lambda _p, _t, labels: [label.endswith("(2 operands)")
                                                                        for label in labels].index(True))
    removed = plugin.remove_equate_command(bv)
    assert removed.restored == 2 and "restored the previous display at 2 operands" in bn.LOG[-1][1]


def test_the_problem_lines_count_kept_operands_only():
    """One operand with two displays (the disassembly's raw value and the IL token's sign-extended one): the IL
    display cannot be read, the disassembly one is set, so the operand counts as applied, and no problem line counts it
    as left unchanged (each operand under Problems is kept)."""
    bv, func = _twin_view()
    found_sites, _ = adapter.sites_at(bv, 0x401000)
    real = bn.Function.get_int_display_type_and_typeid

    def read(self, address, value, operand, arch=None):
        if value == 0xFFFFFFFF80000002:
            raise RuntimeError("core busy")
        return real(self, address, value, operand, arch)

    bn.Function.get_int_display_type_and_typeid = read
    try:
        outcome, _state = apply(bv, found_sites)
    finally:
        bn.Function.get_int_display_type_and_typeid = real
    assert ops(outcome.applied) == ((0x401000, 1),) and not outcome.kept and outcome.kept_for == ()
    assert not any("could not be read, so it was left unchanged" in error for error in outcome.errors)
    assert "1 applied, 0 already shown, 0 kept" in apply_text(outcome)


def test_one_read_that_would_permit_an_extension_never_does():
    """A signed HKEY_DEFINES_32 whose own read of its signedness comes back unsigned: the copy the member would be
    appended to reads it as signed, the two reads disagree, and the enumeration is left as it is (nothing is applied at
    that width, and the report says why)."""
    class Lying(bn.EnumerationType):
        @property
        def signed(self):
            return False

        @signed.setter
        def signed(self, value):
            self.__dict__["_true_signed"] = value

        def mutable_copy(self):
            return bn.EnumerationBuilder(list(self._members), self._width, self.__dict__["_true_signed"])

    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", Lying([("HKEY_CLASSES_ROOT", 0x80000000)], 4, True))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets)
    assert not outcome.applied and "a copy of it is signed, though it read as unsigned" in outcome.errors[0]
    assert [m.name for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == ["HKEY_CLASSES_ROOT"]


def test_an_import_past_the_cap_of_header_names_says_which_it_dropped(tmp_path, monkeypatch):
    """The stored equates keep the names of the newest enumerations imports made (they rank as header sources): an
    import past that cap drops the oldest, and the log warns and the report says so."""
    from symbolic_constants.core import state as state_mod

    assert state_mod.MAX_HEADERS == 4096 and state_mod.CAP_POLICY["headers"] == "newest, said"
    monkeypatch.setattr(state_mod, "MAX_HEADERS", 1)
    bv = make_view()
    bv.store_metadata(adapter.STATE_KEY, State(base=bv.image_base, headers=("OLD_DEFINES_32",)).to_json())
    task = _import(bv, tmp_path, "one.h", b"#define AF_INET 2\n")
    assert task.completed
    assert State.from_json(bv.query_metadata(adapter.STATE_KEY)).headers == ("AF_DEFINES_32",)
    assert logged("1 enumeration name of earlier imports was dropped") and "OLD_DEFINES_32" in logged(
        "was dropped from the stored equates")[0]


@pytest.mark.parametrize("raw, constants, absent", [
    (b"/* " + b"x" * (70 * 1024) + b"\n#define AAA_FAKE 1\n*/\n#define AAA_REAL 2\n", {"AAA_REAL": 2}, "AAA_FAKE"),
    (b"#define AAA_W \\\n" + b" " * (70 * 1024) + b"\\\n#define AAA_V 3\n#define AAA_REAL 2\n", {"AAA_REAL": 2}, "AAA_V"),
    (b"/* start\n" + b"x" * (70 * 1024) + b" */\n#define AAA_REAL 1\n", {"AAA_REAL": 1}, ""),
    ("#define AAA_ONE 1\n#define AAA_TWO 2\n".encode("utf-16-le"), {"AAA_ONE": 1, "AAA_TWO": 2}, ""),
    (b"\xff\xfe\x00\x00" + "#define AAA_ONE 1\n".encode("utf-32-le"), {"AAA_ONE": 1}, ""),
], ids=["comment", "continuation", "comment-end", "utf-16", "utf-32"])
def test_what_follows_a_line_too_long_to_be_read_is_read_in_its_context(tmp_path, raw, constants, absent):
    """A line too long to be read keeps the comments, quotes and continuations that pass through it, and a header in
    UTF-16 or UTF-32 is read with or without its byte order mark: the import writes exactly the names the header
    defines, and none it only mentions in a comment or in another definition's body."""
    bv = make_view()
    task = _import(bv, tmp_path, "lex.h", raw)
    assert task.completed
    written = {member.name: member.value for type_obj in bv.user_types.values() for member in type_obj.members}
    assert written == constants and absent not in written


def test_every_count_of_a_header_reads_at_least_for_one_record_of_what_was_not_read(tmp_path):
    """A redefinition in a line too long to be read: whether it gives the name another value is not known, so the
    number of names defined again reads "at least" like the header's other counts, in both renderings."""
    bv = make_view()
    bn.STATE["ui"] = True
    raw = b"#define AAA_A 1\n#define AAA_A 2\n#define AAA_B 1\n#define AAA_B (" + b"0+" * (40 * 1024) + b"2)\n"
    _import(bv, tmp_path, "again.h", raw)
    markdown, plaintext = bn.REPORTS[-1][2], bn.REPORTS[-1][3]
    assert "at least 1 name was defined again" in markdown.replace("\\", "")
    assert "at least 1 name defined again with another value" in plaintext
    assert "(4 lines, at least 4 macro definitions)" in markdown and "at least 2 constants" in plaintext


# --------------------------------------------------------------------------- P20: one operand, its displays, its line


def _twin_view(shown=False):
    """``mov ecx, 0x80000002``, whose High Level IL token (the argument of the call after it) carries the sign-extended
    raw value with the same address and operand index: one operand of one function, two displays."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), call(0x405000)])
    hlil_call(func, 0x401005, "RegOpenKeyExW", 0x405000, [(0xFFFFFFFF80000002, 4, 1, 0x401000)], bv)
    func.llil_at[0x401000] = func.llil_at[0x401005]
    if shown:
        bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
        func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=bv.get_type_id("HKEY_DEFINES_32"))
    return bv, func


def test_one_operand_with_two_raw_values_is_counted_once_everywhere():
    """Binary Ninja keys a display on the raw value of a token: the disassembly and the IL of one operand are two
    displays, both set, and one operand in every count (applied, the table and Remove Equate)."""
    bv, func = _twin_view()
    found, _ = adapter.sites_at(bv, 0x401000)
    assert sorted(item.site.value for item in found) == [0x80000002, 0xFFFFFFFF80000002]
    outcome, state = apply(bv, found)
    assert ops(outcome.applied) == ((0x401000, 1),) and "1 applied, 0 already shown" in apply_text(outcome)
    for value in (0x80000002, 0xFFFFFFFF80000002):
        assert func.get_int_display_type_and_typeid(0x401000, value, 1)[0] == ENUM
    (equate,) = state.equates
    assert len(equate.sites) == 2 and len(equate.operands) == 1
    assert adapter.live_status(bv, equate) == (1, 0)
    assert "1 operand, 1 still shown" in equates_text(state, {equate.key: exactly(1)})
    removal = adapter.remove_equate_sites(bv, state, equate.key)
    assert _rendered(removal) == ("1", "0", "0")
    # one display of it shows the name already, the other is set: one operand, applied
    shown, _func2 = _twin_view(shown=True)
    found2, _ = adapter.sites_at(shown, 0x401000)
    outcome2, _state = apply(shown, found2)
    assert ops(outcome2.applied) == ((0x401000, 1),) and not outcome2.already and not outcome2.kept


def test_no_operand_at_or_after_a_token_that_cannot_be_read_is_offered():
    """An operand's index is the number of separators before it: when the separator of ``mov ecx, 0x80000002`` cannot
    be read, the constant after it is not offered with another index (a display keyed on a wrong index shows
    nothing); the line is a gap of the scan."""
    bv = make_view()
    tokens = mov("ecx", 0x80000002)
    separator = next(index for index, item in enumerate(tokens) if item.type == TT.OperandSeparatorToken)

    class Unreadable:
        @property
        def type(self):
            raise RuntimeError("the token could not be read")

    func = add_function(bv, 0x401000, [tokens[:separator] + [Unreadable()] + tokens[separator + 1:]])
    gaps = adapter.ScanGaps()
    found, _ = adapter.sites_at(bv, 0x401000, gaps=gaps)
    assert found == [] and gaps.cursor == 1
    scan_gaps = adapter.ScanGaps()
    assert adapter.scan_functions(bv, [func], HKLM, gaps=scan_gaps)[0] == [] and scan_gaps.lines == 1
    assert "1 instruction line could be read only in part" in scan_gaps.what()


def test_an_operand_whose_code_was_read_only_in_part_is_never_counted_as_already_showing_the_name():
    """The disassembly display of ``mov ecx, 0x80000002`` shows HKEY_LOCAL_MACHINE already, but the IL there could
    not be read: a display of the operand that was not found (its IL token's) may not show the name, so the operand is
    counted as kept, never as already showing it, and that count reads "at least"."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=bv.get_type_id("HKEY_DEFINES_32"))
    func.llil_error = RuntimeError("no IL")
    gaps = adapter.ScanGaps()
    found, _ = adapter.sites_at(bv, 0x401000, gaps=gaps)
    assert [item.origin for item in found] == ["disassembly"] and gaps.cursor == 1
    outcome, state = adapter.apply_equate(bv, hkey(), found, {}, False, State(), "This operand", 4, gaps=gaps)
    assert not outcome.applied and not outcome.already and ops(outcome.kept) == ((0x401000, 1),)
    assert outcome.already_text == "at least 0" and not state.equates
    # read whole, the same display is counted as showing the name, exactly
    func.llil_error = None
    found, _ = adapter.sites_at(bv, 0x401000)
    outcome, _state = apply(bv, found)
    assert ops(outcome.already) == ((0x401000, 1),) and not outcome.kept and outcome.already_text == "1"


def test_call_hints_never_compare_il_expressions(monkeypatch):
    """Binary Ninja's equality of an IL expression reads its function and index: a constant in a call nested in another
    call (the parents read for it hold both calls) is ranked without comparing them, so a failing comparison never ends
    the command."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), call(0x405000), call(0x406000)])
    bv.add_symbol(0x405000, "RegOpenKeyExW")
    bv.add_symbol(0x406000, "RegCloseKey")
    constant = bn.HighLevelILInstruction(OP.HLIL_CONST, (), address=0x401000, size=4, constant=0x80000002)
    inner = bn.HighLevelILInstruction(OP.HLIL_CALL, (bn.HighLevelILInstruction(OP.HLIL_CONST_PTR, (), size=8,
                                                                                  constant=0x405000), [constant]))
    bn.HighLevelILInstruction(OP.HLIL_CALL, (bn.HighLevelILInstruction(OP.HLIL_CONST_PTR, (), size=8,
                                                                       constant=0x406000), [inner]))
    func.llil_at[0x401000] = bn.LowLevelILInstruction(0x401000, [constant])
    monkeypatch.setattr(bn.HighLevelILInstruction, "__eq__", boom)
    monkeypatch.setattr(bn.HighLevelILInstruction, "__hash__", boom)
    assert adapter.call_hints(bv, func, 0x401000, 0x80000002, 4) == ("HKEY",)


# --------------------------------------------------------------------------- P21: the functions at an address


def test_a_listing_the_basic_blocks_do_not_confirm_never_drops_or_splits_a_site(monkeypatch):
    """A site of a format-1 record stands for every function at its address: when Binary Ninja lists one of the two
    functions there while the basic blocks belong to both, the site is never taken out of the record (the other
    function still shows the name), nor written per function."""
    bv, first, second, state, type_id = _two_functions_one_address()
    legacy = _legacy(state)
    real = bv.get_functions_containing
    monkeypatch.setattr(bv, "get_functions_containing",
                        lambda address, plat=None: [f for f in real(address) if f.start != 0x401000])
    with adapter.collecting():
        listed = adapter.functions_containing(bv, 0x401000)
    assert listed.value.complete is False and "a function the listing lacks" in listed.value.why
    removal = adapter.remove_equate_sites(bv, legacy, state.equates[0].key)
    assert removal.state.equate(state.equates[0].key) == legacy.equates[0]  # stays recorded, as unknown
    assert render(removal.unknown) == "at least 1" and "could not be confirmed" in removal.why[0]
    assert removal.unknown.unit == ("operand", "operands") and not removal.removed and removal.retry
    assert first.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, type_id)
    with adapter.collecting():
        assert adapter._legacy_parts(bv, legacy.equates[0].sites[0]) is None


def test_two_functions_at_one_start_with_one_architecture_are_not_told_apart():
    """Binary Ninja keeps one function per platform at a start, each with its own displays: two functions of one
    command with the same start and architecture are not told apart, so their operands are left unchanged, not
    recorded, and counted in the problem line (two operands)."""
    bv = make_view()
    first = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    bv.add_fake_function(0x401000, None, [(0x401000, mov("ecx", 0x80000002), 5)],
                         platform=bn.Platform("windows-kernel-x86_64", bv.arch))
    with adapter.collecting():
        found, _ = adapter.sites_at(bv, 0x401000)
        assert len(found) == 2 and all(item.key is None for item in found)
        outcome, state = apply(bv, found)
    assert not outcome.applied and not state.equates and not bv._displays
    assert outcome.errors[0].startswith("the start or the architecture of the function of 2 operands could not be "
                                        "read, or another function has the same ones")
    assert logged("two functions of the view could not be told apart")
    assert first.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")


# --------------------------------------------------------------------------- P22: one site per display, one identity


def test_one_display_is_held_by_one_site_and_remove_decides_before_restoring():
    """The record never holds one display under two sites of one equate; a record that does (written by an earlier
    build) is decided whole before any display is restored, and a display is restored once, with the previous
    display the function's own site kept."""
    bv, first, second, state, type_id = _two_functions_one_address()
    legacy_site = dataclasses.replace(state.equates[0].sites[0], function=None, prev_display=0)
    signed = int(bn.IntegerDisplayType.SignedDecimalDisplayType)
    own = dataclasses.replace(state.equates[0].sites[0], prev_display=signed)
    with pytest.raises(adapter.RecordConflict):
        State().with_applied(state.equates[0], [legacy_site, own])
    stored = adapter.load_state(bv, strict=True)  # the record the removal replaces (it remembers the stored text)
    double = dataclasses.replace(stored, equates=(dataclasses.replace(state.equates[0], sites=(legacy_site, own)),))
    first.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=type_id)
    removal = adapter.remove_equate_sites(bv, double, state.equates[0].key)
    assert _rendered(removal) == ("2", "0", "0")
    # the function's own site's display, not the old one's
    assert first.get_int_display_type_and_typeid(0x401000, 0x80000002, 1)[0] == signed
    assert second.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")


def _typelib_view():
    """``CryptCreateHash(h, CALG_MD5)`` at 0x401000 and at 0x402000, ``CryptCreateHash(h, CALG_SHA1)`` at 0x403000;
    advapi32.dll's ALG_ID was imported when CALG_MD5 was named at 0x401000, and the user renamed it MyAlg since."""
    bv = make_view()
    library = bn.TypeLibrary("advapi32.dll", {"ALG_ID": bn.Type.enumeration(
        None, [("CALG_MD5", 0x8003), ("CALG_SHA1", 0x8004)], 4)})
    bv.add_type_library(library)
    functions = []
    for start, value in ((0x401000, 0x8003), (0x402000, 0x8003), (0x403000, 0x8004)):
        func = add_function(bv, start, [mov("edx", value), call(0x405000)])
        hlil_call(func, start + 5, "CryptCreateHash", 0x405000, [(0, 8, 0xFFFFFFFF, 0), (value, 4, 1, start)], bv)
        functions.append(func)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    family = sources.corpus.families["typelib:advapi32.dll:ALG_ID"]
    candidate = Candidate("CALG_MD5", 0x8003, family, "typelib")
    first_sites, _ = adapter.sites_at(bv, 0x401005)
    outcome, state = apply(bv, first_sites, candidate=candidate, refs=sources.refs)
    assert outcome.changed_types == ("ALG_ID",)  # imported
    bv.rename_type("ALG_ID", "MyAlg")
    return bv, functions, candidate, sources, adapter.load_state(bv, strict=True)


def test_a_renamed_type_library_enumeration_of_a_recorded_name_is_used_by_type_id_not_imported_again():
    """The record ties CALG_MD5@ALG_ID to the type id ALG_ID was imported with: once the user renamed it, applying the
    name again uses that enumeration as the view holds it (no second import that would rebind the equate), so the
    record keeps its type id and every site shows the name; another name of that enumeration is tied to it too."""
    bv, _functions, candidate, sources, state = _typelib_view()
    (equate,) = state.equates
    types_before = dict(bv._library_types)
    second_sites, _ = adapter.sites_at(bv, 0x402005)
    outcome, after = apply(bv, second_sites, candidate=candidate, refs=sources.refs, state=state)
    assert ops(outcome.applied) == ((0x402000, 1),) and not outcome.changed_types and outcome.enum_types == ("MyAlg",)
    assert dict(bv._library_types) == types_before  # nothing imported again
    (kept,) = after.equates
    assert kept.key == equate.key and kept.type_id == equate.type_id and len(kept.operands) == 2
    assert adapter.live_status(bv, kept) == (2, 0)
    # a name of that enumeration the record does not hold is not imported again either: the enumeration the record's
    # names of it are tied to is used, as the view holds it
    sha1 = Candidate("CALG_SHA1", 0x8004, candidate.family, "typelib")
    third_sites, _ = adapter.sites_at(bv, 0x403005)
    other, recorded = apply(bv, third_sites, candidate=sha1, refs=sources.refs, state=after)
    assert ops(other.applied) == ((0x403000, 1),) and not other.changed_types and other.enum_types == ("MyAlg",)
    assert dict(bv._library_types) == types_before
    assert recorded.equate("CALG_SHA1@ALG_ID").type_id == equate.type_id
    assert adapter.live_status(bv, recorded.equate("CALG_SHA1@ALG_ID")) == (1, 0)
    assert _rendered(adapter.remove_equate_sites(bv, recorded, kept.key)) == ("2", "0", "0")


def test_a_recorded_name_keeps_its_value_and_each_site_is_judged_at_its_own_value():
    """The user edited KIND so that KIND_FIVE is 6 (the record holds it with 5, at 0x401000): applying KIND_FIVE at a
    6 applies nothing at that width (the equate's value never changes), and the table judges the recorded site at its
    own value 5, which KIND no longer holds, also when an earlier build rewrote the equate's value."""
    bv = make_view()
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("KIND_FIVE", 5), ("KIND_ONE", 1)], 4))
    first = add_function(bv, 0x401000, [mov("ecx", 5)])
    add_function(bv, 0x402000, [mov("ecx", 6)])
    family = Family("view:KIND", "KIND", "enum KIND", "any", False, "view")
    refs = {"view:KIND": adapter.EnumRef("KIND", 4, "", ("KIND",), frozenset())}
    targets, _ = adapter.scan_functions(bv, [first], 5)
    apply(bv, targets, candidate=Candidate("KIND_FIVE", 5, family, "view"), refs=refs)
    state = adapter.load_state(bv, strict=True)
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("KIND_FIVE", 6), ("KIND_ONE", 1)], 4))
    other, _ = adapter.sites_at(bv, 0x402000)
    outcome, after = apply(bv, other, candidate=Candidate("KIND_FIVE", 6, family, "view"), refs=refs, state=state)
    assert not outcome.applied and ops(outcome.kept) == ((0x402000, 1),)
    assert any("the record holds KIND_FIVE for the enumeration KIND with the value 0x5" in error
               for error in outcome.errors)
    assert after == state and after.equates[0].value == 5
    rewritten = State(equates=(dataclasses.replace(state.equates[0], value=6),))
    assert adapter.live_status(bv, rewritten.equates[0]) == (0, 0)  # the site's own value 5 shows no name


def test_a_type_id_found_by_the_name_of_a_format_1_record_is_taken_only_when_a_display_shows_it():
    """A record of the first format names its enumeration only: its type id is the one of the enumeration its sites'
    displays show holding its name alone (core.policy.equate_binding).  After the user renamed that enumeration and
    defined another type of the old name, the type found by the name is never taken for the equate's (no site shows
    it): the renamed one the display shows is, so the table counts the operand as shown and Remove Equate restores
    it.  A display of the type that has the name now (which lacks the equate's name) cannot be told: only its contents
    could say whether it is the equate's own enumeration, edited since, or another one, so the equate stays recorded
    with its operand, nothing is changed, and Remove Equate does not advise a retry (what the view holds decides it).
    Once that display is the default one, the equate shows nowhere and is gone like any gone equate."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    old_id = bv.get_type_id("HKEY_DEFINES_32")
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=old_id)
    equate = Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled")
    state = State(base=bv.image_base).with_applied(equate, [Site(0x401000, 1, 0x80000002, "x86_64")])
    with adapter.collecting():
        assert adapter.resolve_type_ids(bv, state).equates[0].type_id == old_id  # its display shows it: taken
    bv.rename_type("HKEY_DEFINES_32", "HKEY_ROOTS")
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("SOMETHING_ELSE", 1)], 4))
    new_id = bv.get_type_id("HKEY_DEFINES_32")
    with adapter.collecting():
        resolved = adapter.resolve_type_ids(bv, state)
    assert new_id != old_id and resolved.equates[0].type_id == old_id  # the renamed enumeration its display shows
    assert adapter.live_status(bv, resolved.equates[0]) == (1, 0)
    assert adapter.current_names(bv, resolved) == {equate.key: "HKEY_ROOTS"}
    removal = adapter.remove_equate_sites(bv, state, equate.key)  # bound from its own reads of the sites
    assert removal.removed and removal.state.equate(equate.key) is None and _rendered(removal) == ("1", "0", "0")
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")
    # the display shows the type that has the name now, which lacks the equate's name: which enumeration it is cannot
    # be told from its contents, so nothing is changed and the equate stays recorded (no read failed: no retry)
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=new_id)
    with adapter.collecting():
        untold = adapter.resolve_type_ids(bv, state)
    assert untold.equates[0].type_id == "" and not untold.equates[0].nowhere
    assert "does not hold its name" in untold.equates[0].untold
    assert adapter.live_status(bv, untold.equates[0]) == (0, 1)
    kept = adapter.remove_equate_sites(bv, state, equate.key)
    assert not kept.removed and not kept.retry and kept.state == state and _rendered(kept) == ("0", "at least 0", "1")
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (ENUM, new_id)
    # once its display is the default one, it shows nowhere: gone like any gone equate, the display left as it is
    func.set_int_display_type(0x401000, 0x80000002, 1, 0)
    with adapter.collecting():
        nowhere = adapter.resolve_type_ids(bv, state)
    assert nowhere.equates[0].type_id == "" and nowhere.equates[0].nowhere
    assert adapter.live_status(bv, nowhere.equates[0]) == (0, 0)
    gone = adapter.remove_equate_sites(bv, state, equate.key)
    assert gone.removed and _rendered(gone) == ("0", "1", "0")
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")


# --------------------------------------------------------------------------- P23: what a header import says


def _import(bv, tmp_path, name, raw):
    header = tmp_path / name
    header.write_bytes(raw)
    bn.queue_response("get_open_filename_input", str(header))
    bn.queue_response("get_text_line_input", "")
    return plugin.import_header(bv)


def test_header_skips_are_counted_in_their_own_units(tmp_path):
    """A line whose code is too long to be read is a line, not a definition, and an unterminated comment is a comment:
    the examples of the skipped definitions, the skipped table and the warning count each in its own unit.  A comment
    line of any length is read (its code is short), so it makes no count a lower bound."""
    bv = make_view()
    task = _import(bv, tmp_path, "long.h", b"int x = " + b"1" * (70 * 1024) + b";\n#define AAA_ONE 1\n"
                                           b"#define AAA_BAD FOO\n")
    assert task.completed
    (text,) = [line for _level, line, _logger in bn.LOG if "long.h: at least 1 constant" in line]
    assert "skipped line too long: 1 line, unknown identifier: 1 definition" in text
    assert logged("long.h: 1 line skipped as 'line too long'") and not logged("definition skipped as 'line too long'")
    bn.STATE["ui"] = True
    _import(make_view(), tmp_path, "open.h", b"#define CC_ONE 1\n#define CC_BAD FOO\n/* never closed\n")
    markdown = bn.REPORTS[-1][2]
    assert "| unterminated comment | 1 comment |" in markdown and "| unknown identifier | 1 definition |" in markdown
    assert "Examples: CC\\_BAD (unknown identifier)." in markdown and "more definition" not in markdown


@pytest.mark.parametrize("raw", [b"#define LONG_" + b"N" * 130 + b" 1\n", b"#define BIG_SUM " + b"1+" * 5000 + b"1\n",
                                 b"\xff\xfe" + "#define TRUNC_TWELVE 12".encode("utf-16-le")[:-1],
                                 b"\xff\xfe" + "#define LONE 1\ud800\n".encode("utf-16-le", "surrogatepass"),
                                 b"#define CP_ONE 1 /* \x81 */\n"],
                         ids=["name too long", "body too long", "UTF-16 cut in a character", "unpaired surrogate",
                              "byte no Windows-1252 character has"])
def test_an_import_that_found_no_constant_says_at_least_0_when_a_limit_skipped_one(tmp_path, raw):
    """The one integer #define of the header was skipped for a limit of this plugin (or its line could not be
    decoded): the report never says that none was found, and the damaged line gives no value."""
    bn.STATE["ui"] = True
    bv = make_view()
    task = _import(bv, tmp_path, "only.h", raw)
    markdown, plaintext = bn.REPORTS[-1][2], bn.REPORTS[-1][3]
    assert task.completed and not bv.user_types
    assert "No integer #define was found" not in markdown and "no integer #define found" not in plaintext
    assert "At least 0 integer constants found" in markdown and "at least 0 integer constants found" in plaintext
    _import(bv, tmp_path, "none.h", b"#define NOTHING\nint x;\n")
    assert "No integer #define was found; nothing was changed." in bn.REPORTS[-1][2]  # exact: nothing was skipped


def test_a_counted_note_is_said_once_with_the_whole_count_of_its_source():
    """The view's own enumerations and the enumerations of imported headers are one source of names: a note that some
    of their member names are longer than the plugin offers is said once, with how many the whole source holds."""
    bv = make_view()
    bv.define_user_type("VIEW_KIND", bn.Type.enumeration(None, [("VIEW_" + "A" * 140, 0x1234)], 4))
    bv.define_user_type("HDR_DEFINES_32", bn.Type.enumeration(None, [("HDR_SHORT", 0x1234), ("HDR_" + "B" * 140,
                                                                                               0x7777)], 4))
    notes = []
    adapter.view_enum_source(bv, headers=("HDR_DEFINES_32",), notes=notes)
    long_notes = [note for note in notes if "longer than 128 characters" in note]
    assert long_notes == ["2 members of the enumerations of the view have a name longer than 128 characters, which "
                          "this plugin does not offer, so they are not listed."]
    assert len(logged("longer than 128 characters")) == 1


class _Listing:
    """``bv.types`` as a listing of ``(name, type)`` pairs that breaks off at a None entry."""

    def __init__(self, entries):
        self.entries = entries

    def __iter__(self):
        for entry in self.entries:
            if entry is None:
                raise RuntimeError("the listing broke off")
            yield entry


class _Nameless:
    """A type name that is no name (its components cannot be read)."""


@pytest.mark.parametrize("unread", ["collision", "record", "name", "listing"])
def test_a_count_over_the_members_of_a_source_is_a_lower_bound_while_a_member_list_was_not_read(unread):
    """The walk over the view's enumerations records once every enumeration whose member list it did not read (one
    passed over because another one has its name there, one whose record or name could not be read, the rest of a
    listing that broke off), and every count over the members of the source takes its lower bound from there: the
    note of the long names reads "at least" whatever left a member list unread.  The type libraries are walked so
    too (two libraries of one name)."""
    first = (bn.QualifiedName("ns::E"), bn.Type.enumeration(None, [("LA_" + "A" * 140, 0x1234), ("SHORT_A", 0x1235)],
                                                            4))
    other = bn.Type.enumeration(None, [("LB_" + "B" * 140, 0x5678)], 4)
    second = {"collision": (bn.QualifiedName(["ns", "E"]), other), "name": (_Nameless(), other), "listing": None,
              "record": ("OTHER", bn.EnumerationType([("LB_" + "B" * 140, 0x5678)], 3, False))}[unread]
    view = type("View", (), {"types": _Listing([first, second])})()
    notes = []
    with adapter.collecting():
        adapter.view_enum_source(view, notes=notes)
    (long_note,) = [note for note in notes if "longer than 128 characters" in note]
    assert long_note.startswith("at least 1 member of the enumerations of the view has a name longer than 128")
    whole = type("View", (), {"types": _Listing([first, ("OTHER", other)])})()  # every member list read: exact
    notes = []
    adapter.view_enum_source(whole, notes=notes)
    assert any(note.startswith("2 members of the enumerations of the view have a name longer") for note in notes)
    libraries = make_view()
    for value in (1, 2):
        libraries.add_type_library(bn.TypeLibrary("kernel32.dll", {"KIND": bn.Type.enumeration(
            None, [(f"LIB{value}_" + "C" * 140, value)], 4)}))
    notes = []
    adapter.typelib_source(libraries, notes=notes)
    (long_note,) = [note for note in notes if "longer than 128 characters" in note]
    assert long_note.startswith("at least 1 member of the enumerations of the type libraries has a name longer")


def test_a_failure_logged_before_the_end_says_so_far_and_the_end_gives_the_command_count():
    """A failure is logged before the command shows its report or a message (so the log holds it when the user reads
    them), with how often it failed so far; at the end it is logged again only when it failed again since, with the
    count of the command, so no two lines of one failure each read as the count of the command."""
    with adapter.collecting() as failures:
        with adapter.Probe("whether the user interface runs") as probe:
            probe.value = boom()
        failures.flush(final=False)
        with adapter.Probe("whether the user interface runs") as probe:
            probe.value = boom()
        with adapter.Probe("the image base of the view") as probe:
            probe.value = boom()
        failures.flush(final=False)
    lines = [line for _level, line, _logger in bn.LOG]
    assert lines == ["whether the user interface runs could not be read (1 time so far): RuntimeError: core busy",
                     "whether the user interface runs could not be read (2 times so far): RuntimeError: core busy",
                     "the image base of the view could not be read (1 time so far): RuntimeError: core busy"]
    bn.LOG.clear()
    with adapter.collecting() as failures:
        with adapter.Probe("the image base of the view") as probe:
            probe.value = boom()
        failures.flush(final=False)
        with adapter.Probe("the image base of the view") as probe:
            probe.value = boom()
    assert [line for _level, line, _logger in bn.LOG] == [
        "the image base of the view could not be read (1 time so far): RuntimeError: core busy",
        "the image base of the view could not be read (2 times in this command): RuntimeError: core busy"]


# --------------------------------------------------------------------------- P24: one list of extension conditions


def _extends(facts, wanted, allow_aliases=False):
    """Whether the planner extends the view's F_DEFINES_32 (``facts``) with ``wanted`` (else it takes the next name):
    as Name Constant plans it, or (``allow_aliases``) as an import does."""
    lookup = {"F_DEFINES_32": policy.enum_slot(found_read(facts), "F_DEFINES_32")}.get
    if allow_aliases:
        define_set = DefineSet(tuple(wanted), {"F": tuple(wanted)}, {}, (), 0, 1, len(wanted))
        (plan,) = plan_import(lookup, define_set, 4)
    else:
        plan = plan_family_enum(lookup, "F", 4, list(wanted))
    return plan.type_name == "F_DEFINES_32" and not plan.create


def test_one_list_of_conditions_decides_and_documents_every_extension():
    """Name Constant... and Import #define Constants from Header... extend an enumeration of the view under one list
    of conditions (``core.policy.EXTENSION_CONDITIONS``): each one, when it is not met, sends the names to the next
    free name, and the README states the whole list, word for word, in both places it says when an enumeration is
    extended (plugin.json says the same in short)."""
    good = EnumFacts(True, 4, False, (("F_OLD", 1),))
    for allow in (False, True):
        assert _extends(good, [("F_NEW", 9)], allow)
        missing = {
            "it is unsigned": (EnumFacts(True, 4, True, (("F_OLD", 1),)), [("F_NEW", 9)]),
            "it has at least one member": (EnumFacts(True, 4, False, ()), [("F_NEW", 9)]),
            "every member of it has a name": (EnumFacts(True, 4, False, (("", 1),)), [("F_NEW", 9)]),
            "it has no auto-numbered member": (EnumFacts(True, 4, False, (("F_OLD", None),)), [("F_NEW", 9)]),
            "every member value of it fits its width as an unsigned number":
                (EnumFacts(True, 4, False, (("F_OLD", 1 << 32),)), [("F_NEW", 9)]),
            "it stays within 4,096 members":
                (EnumFacts(True, 4, False, tuple((f"F_{i}", i + 16) for i in range(4096))), [("F_NEW", 9)]),
            "none of its members has one of the names with another value":
                (EnumFacts(True, 4, False, (("F_NEW", 3),)), [("F_NEW", 9)]),
            "none of the names it does not hold yet has a value one of its members already holds":
                (EnumFacts(True, 4, False, (("F_OLD", 9),)), [("F_NEW", 9)]),
        }
        assert set(missing) == set(policy.EXTENSION_CONDITIONS)
        for condition, (facts, wanted) in missing.items():
            assert not _extends(facts, wanted, allow), condition
    readme = _readme()
    conditions = ", ".join(policy.EXTENSION_CONDITIONS[:-1]) + ", and " + policy.EXTENSION_CONDITIONS[-1]
    assert f"values they store), only when {conditions}; otherwise the next free name" in readme
    assert f"is extended with the new member only when it has the operand's width, {conditions} (with" in readme
    with open(os.path.join(os.path.dirname(README), "plugin.json"), encoding="utf-8") as handle:
        longdescription = json.load(handle)["longdescription"]
    assert ("an enumeration already in the view is extended (by appending to it, so its members keep the values they "
            "store) only when it can take the names without changing a name it shows") in longdescription


# --------------------------------------------------------------------------- what the README promises


def _readme():
    with open(README, encoding="utf-8") as handle:
        return " ".join(handle.read().split())


#: Each sentence the README states about reads, counts and changes, with the tests of this module that check it.
PROMISES = [
    ("When Binary Ninja cannot give a value of the view that a change depends on (the image base where the stored "
     "equates are placed, the stored equates themselves, or a way to undo the change), the command changes nothing "
     "and says so.",
     ("test_p5_an_image_base_that_cannot_be_read_never_lets_the_record_go_stale",
      "test_p4_a_query_that_fails_is_never_offered_for_discarding_and_a_valid_record_stays",
      "test_without_a_way_to_undo_nothing_is_changed")),
    ("Every change is read back once it is made: an operand's display, an enumeration (its type id, and its members, "
     "which must be exactly the members it held before the change, unchanged and in order, followed by the new "
     "ones), an imported type and the stored equates; and once every display is set, each enumeration the report "
     "counts an operand as showing the name through is read back too and must be as the command read it when it "
     "decided on it.",
     ("test_a_display_binary_ninja_ignores_undoes_the_command",
      "test_a_restore_binary_ninja_ignores_keeps_the_record",
      "test_an_extension_that_is_not_exactly_the_members_it_had_and_the_new_one_undoes_the_command",
      "test_p9_an_import_that_cannot_be_read_back_is_undone_and_said",
      "test_a_record_that_does_not_read_back_as_written_undoes_the_command",
      "test_a_family_enumeration_reused_as_it_is_is_used_only_while_it_shows_the_name_alone")),
    ("When a change does not read back as made, or the stored equates changed while the command ran (another command "
     "or a script wrote them), every change of the command is undone and it says why.",
     ("test_p9_an_import_that_cannot_be_read_back_is_undone_and_said",
      "test_a_record_written_while_the_command_ran_is_never_overwritten")),
    ("An answer that there is nothing (no type of a name, no function at an address, no stored equates) frees a name, "
     "lets a recorded operand go or lets the stored equates be written over only when a second, independent read "
     "agrees.",
     ("test_a_name_is_free_only_when_both_lookups_agree_and_no_equate_names_it",
      "test_a_site_no_function_holds_leaves_the_record_only_when_the_basic_blocks_agree",
      "test_an_answer_that_no_equates_are_stored_counts_only_when_the_view_s_metadata_agrees")),
    ("Each fact a command decides on is read once and carried from there: a function's start and architecture "
     "(whichever object Binary Ninja hands out for it, while Binary Ninja can hash the function, which it does from "
     "its start, architecture and platform), the functions at an address (kept for up to 4,096 addresses per "
     "command), the view's "
     "platform, architecture and address size, how the chosen enumeration of a name stands to it, and the stored "
     "equates (read again only to make sure they did not change before they are replaced). So no decision rests on "
     "two answers to one question.",
     ("test_an_operand_of_a_function_read_twice_is_counted_once",
      "test_the_functions_at_an_address_are_read_once_for_the_first_addresses_of_a_command",
      "test_a_family_enumeration_reused_as_it_is_is_used_only_while_it_shows_the_name_alone")),
    ("Binary Ninja keeps a display per function, so an operand that two functions hold is named, and counted, in "
     "each.",
     ("test_a_site_is_one_function_s_display_and_another_function_never_decides_it",)),
    ("Every read of the view that Binary Ninja cannot give is listed in the log with how often it failed in the command"
     " (a line logged before the command showed its report or a message says how often so far, and is logged again at "
     "the end only when it failed again) and is never taken for a missing type, record or display: a count it could "
     "change reads \"at least\", and no change of the view is made on it.",
     ("test_a_failed_read_is_noted_once_per_command_with_how_often_it_happened",
      "test_a_failure_logged_before_the_end_says_so_far_and_the_end_gives_the_command_count",
      "test_a_probe_tells_unreadable_and_refused_answers_apart_and_lets_cancellation_through",
      "test_p1_an_operand_showing_a_view_enumeration_that_cannot_be_read_makes_already_a_lower_bound")),
    ("When a source of names was not searched in full (the bundled constants could not be loaded or are not searched "
     "for the view's platform, the view's platform or architecture, its enumerations or its type libraries could not "
     "be read, or a limit was reached), the report says so in a note, never says that no name has the value, and the "
     "number of names not listed reads \"at least\".",
     ("test_p10_bundled_data_that_could_not_be_read_is_said_and_read_again",
      "test_a_lookup_that_could_not_search_everything_says_at_least_for_the_names_not_listed")),
    ("(or which functions hold them, or the architecture of such a function), or when their enumeration cannot be "
     "read, now holds the value under another name too (the display shows one member per value, so it may show the "
     "other name) or holds the name at another width now.",
     ("test_the_table_takes_a_site_whose_enumeration_holds_the_name_at_another_width_for_unknown",)),
    ("An answer that no function holds an operand counts only when the basic blocks there agree (each block's "
     "function read and known not to hold it).",
     ("test_a_site_no_function_holds_leaves_the_record_only_when_the_basic_blocks_agree",
      "test_a_basic_block_of_no_function_never_confirms_that_no_function_holds_a_site")),
    ("When Binary Ninja cannot give the stored equates, the table says so instead of listing none; when it cannot "
     "give the image base, where the recorded operands are now is not known, so every count reads \"at least 0\" and "
     "a note says why.",
     ("test_p3_the_equates_table_never_says_no_equates_when_the_record_cannot_be_read",
      "test_p5_the_equates_table_counts_at_least_0_where_the_recorded_operands_are_not_known")),
    ("choose a name; every operand whose display is still the name's enumeration gets its previous display back, in "
     "each function that holds it (the display that function had there before).",
     ("test_a_site_is_one_function_s_display_and_another_function_never_decides_it",
      "test_a_restore_binary_ninja_ignores_keeps_the_record")),
    ("Where Binary Ninja cannot give which functions hold an operand, its display there, or the architecture of a "
     "function whose display there is the name's enumeration, the operand is left as it is there and stays recorded "
     "(also when its display was restored in another function), so running the command again retries it;",
     ("test_p7_a_site_another_function_could_not_read_stays_recorded_after_a_restore",
      "test_a_site_a_function_of_unknown_architecture_may_show_stays_recorded_and_is_not_restored_there")),
    ("The report counts operands (an operand with two displays counts once) and counts these apart, and while some "
     "operands could not be told, the number of operands that no longer showed the name reads \"at least\".",
     ("test_remove_counts_the_sites_that_no_longer_show_it_as_a_lower_bound_while_some_cannot_be_told",
      "test_one_operand_with_two_raw_values_is_counted_once_everywhere")),
    ("it discards the record only while it is still the one it offered. A record that Binary Ninja cannot give at all "
     "is never offered for discarding: the command changes nothing and says so.",
     ("test_a_corrupt_record_is_discarded_only_while_it_is_the_one_offered",
      "test_p4_a_query_that_fails_is_never_offered_for_discarding_and_a_valid_record_stays")),
    ("Each enumeration is checked again on a fresh read right before it is changed: when it no longer qualifies or "
     "can no longer take the names, nothing is imported and the command says so; a member the user added since "
     "stays, and a name it holds by then with its value is not added again. The report says which enumerations were "
     "created or extended, and how many members each gained, from what was read back once the change was made, "
     "never from the plan.",
     ("test_an_import_appends_to_the_enumeration_as_it_is_and_reports_what_it_did",)),
    ("A definition whose value depends on what the view does not decide (the data model, from its address size and "
     "platform, or the signedness of plain `char`, from its platform and architecture; a raw view has neither, and "
     "Binary Ninja may not give them) is evaluated for every possibility and skipped with the reason when the values "
     "differ, so no value is written from a guess; the other definitions are imported.",
     ("test_p8_a_header_value_that_depends_on_what_could_not_be_read_is_never_written",
      "test_a_raw_view_without_platform_or_architecture_imports_what_does_not_depend_on_them")),
    ("The extended enumeration is read back and must hold exactly the members it held on that read, unchanged and in "
     "order, followed by the new one, and show the name alone; otherwise every change of the command is undone (see "
     "Usage).",
     ("test_an_extension_that_is_not_exactly_the_members_it_had_and_the_new_one_undoes_the_command",)),
    ("An enumeration without members (C++ debug information holds such enumerations) does not qualify either and is "
     "left as it is, and neither does one that Binary Ninja gives with a member that has no name, which is no answer "
     "it gives.",
     ("test_an_enumeration_that_gives_no_member_or_an_unnamed_one_is_never_redefined",)),
    ("A name is taken for a free one only when Binary Ninja's two ways of looking a type up (by name and by type id) "
     "agree that no type has it, the view's list of its types (read in full) does not hold it, and no recorded "
     "equate names it.",
     ("test_a_name_is_free_only_when_both_lookups_agree_and_no_equate_names_it",)),
    ("Extending an enumeration can give a name to an operand that is displayed through it with a value no member held "
     "before; no operand's shown name changes from one name to another.",
     ("test_extending_an_enumeration_names_an_operand_that_showed_no_member_and_changes_no_shown_name",)),
    ("or when its display is another enumeration that holds the name with that value at the operand's width and no "
     "other member with that value (its display is then left as it is",
     ("test_an_operand_showing_the_name_through_another_enumeration_counts_as_already_and_is_left_alone",)),
    ("How the chosen enumeration stands to the name is read once, after the operands of its width (or before them, "
     "when an operand of another width read earlier shows it), and that one read decides every operand and whether "
     "the enumeration is used.",
     ("test_a_family_enumeration_reused_as_it_is_is_used_only_while_it_shows_the_name_alone",
      "test_an_enumeration_an_operand_of_another_width_showed_first_is_read_once")),
    ("When Binary Ninja cannot give the type id of the chosen enumeration before the change, or the record holds the "
     "name for another enumeration of that name, or with another value or width (an edit of the enumeration can give "
     "the name another value), nothing is applied at that operand width and the report says so; every operand there is "
     "still counted by what its own display shows, as already showing the name or kept.",
     ("test_p1c_a_chosen_enumeration_whose_type_id_cannot_be_read_is_not_used_and_every_operand_is_still_counted",
      "test_a_record_that_names_another_enumeration_applies_nothing_and_still_counts_every_operand",
      "test_a_recorded_name_keeps_its_value_and_each_site_is_judged_at_its_own_value")),
    ("or whose display is an enumeration of which it cannot be told whether it shows the name (the enumeration cannot "
     "be read, holds the value under another name too, or holds the name at another width). The report lists these "
     "operands as kept and counts them under Problems, each once and only while it is kept: an operand one of whose "
     "displays was set to show the name counts as applied, under no problem. An operand kept because something about "
     "it could not be read may show the name, so the already showing count then reads \"at least\".",
     ("test_p1b_an_operand_whose_display_cannot_be_read_makes_already_a_lower_bound",
      "test_an_operand_that_may_show_the_name_through_another_enumeration_is_kept_and_already_is_a_lower_bound",
      "test_the_problem_lines_count_kept_operands_only")),
    ("An operand whose function's start or architecture Binary Ninja cannot give is left unchanged too, but it could "
     "not be told apart from other operands nor recorded, so it is in none of the three counts: a problem line counts "
     "these operands (at least, when one of them may be an operand that was also found through another read of its "
     "function), and the already showing and kept counts then read \"at least\".",
     ("test_p6_an_operand_whose_function_cannot_be_told_apart_is_left_unchanged_and_never_claimed",
      "test_an_operand_of_a_function_read_twice_is_counted_once")),
    ("Such a record names no function for an operand, so it stands for the display of every function at that address: "
     "before a command records the operand under that same name in one of them, the old site is written as one site per"
     " function it stands for, each with its earlier display, from a list of the functions there that the basic blocks "
     "confirm (when that list cannot be had, the operand is left unchanged and the report says so).",
     ("test_a_site_of_the_first_format_keeps_the_displays_of_the_other_functions",
      "test_a_listing_the_basic_blocks_do_not_confirm_never_drops_or_splits_a_site")),
    ("A setting that Binary Ninja cannot give, or that holds a value it may not hold, is used at its default (a number "
     "out of range at the nearest limit), and the log says so at every command.",
     ("test_a_setting_that_cannot_be_used_takes_its_default_and_the_log_says_so",)),
    ("the report then does not count the matching operands.",
     ("test_p2_a_scan_that_stopped_at_its_limit_keeps_the_not_displayable_count_and_its_problems",)),
    ("or an operand whose width depends on an address size it cannot give) are counted under Problems in the report, "
     "since matching operands there are not found and not changed; the operand counts of a selection and the counts "
     "of operands already showing the name and kept then read \"at least\".",
     ("test_a_line_whose_operand_width_depends_on_an_unreadable_address_size_is_a_gap",
      "test_p2_a_scan_that_stopped_at_its_limit_keeps_the_not_displayable_count_and_its_problems")),
    ("A number of functions or lines that could not be read reads \"at least\" itself when the list of functions broke "
     "off or the scan stopped at its limit (the functions after it were not read), or when a function left out whole "
     "holds lines that were not counted.",
     ("test_a_count_over_a_listing_that_broke_off_is_a_lower_bound",
      "test_a_count_over_a_scan_that_stopped_at_its_limit_is_a_lower_bound")),
    ("When Binary Ninja cannot give the functions at the cursor, their disassembly or their IL there, or a line or "
     "token of them, Name Constant... says so in the log (and in its message when it finds no operand), since an "
     "operand there may be missing from its list;",
     ("test_p12_no_operand_is_never_stated_as_a_fact_when_the_il_could_not_be_read",
      "test_p13_a_token_that_cannot_be_read_never_ends_the_command")),
    ("a count of the enumerations that could not be read reads \"at least\" when the listing of the view's types "
     "broke off or a type library could not be read. An enumeration without members holds no name and is no "
     "failure.",
     ("test_a_count_over_a_listing_that_broke_off_is_a_lower_bound",
      "test_an_enumeration_without_members_holds_no_name_and_is_no_failure")),
    ("In both cases the names listed are not all there are: the Look Up Value... report and the log say so in a "
     "note, and the counts of what could not be read there read \"at least\", since the rest was not read.",
     ("test_a_count_over_enumerations_a_cap_stopped_reading_is_a_lower_bound",)),
    ("The bundled constants are read once; when they cannot be loaded, their names are not listed, the notes say so, "
     "and the next command tries again.",
     ("test_p10_bundled_data_that_could_not_be_read_is_said_and_read_again",)),
    ("A member whose name is a C identifier longer than 128 characters is a limit of this plugin: the Look Up "
     "Value... report says in a note that such names are not listed (so it never says that no name has the value, and "
     "the number of names not listed reads \"at least\"), and the log warns.",
     ("test_a_member_name_longer_than_the_limit_is_noted_never_dropped_silently",)),

    ("The stored equates it wrote are written back first, as they were before the command (the last one written first, "
     "each read back), and only then does Binary Ninja revert the command's changes of types and displays; the revert "
     "is read back too: each display the command set is read, and one the revert did not take back (Binary Ninja could "
     "not undo the step, or did nothing) is set again as the stored equates describe it, and each type it defined, "
     "extended or imported is read back. When a stored document cannot be written back, it and the ones written before "
     "it stay as the command wrote them (one of them may hold the one copy left of what failed), and the command's changes "
     "of the view stay too, as one undo step, so that the view and the stored equates agree. The message then says "
     "which changes stay and where to see what the stored equates hold, and it says that nothing was changed only when "
     "the revert was read back.",
     ("test_a_record_written_before_a_refusal_is_put_back_as_it_was",
      "test_a_record_that_cannot_be_put_back_says_so_and_never_that_nothing_was_changed",
      "test_a_discard_that_fails_puts_back_the_record_and_its_copy",
      "test_an_undo_step_that_cannot_be_committed_is_reverted_and_the_record_put_back",
      "test_a_revert_binary_ninja_does_not_make_is_read_back_and_said",
      "test_a_record_that_cannot_be_put_back_keeps_the_changes_of_the_view_with_it",
      "test_a_discard_whose_put_back_fails_keeps_the_record_under_one_key")),
    ("Binary Ninja's undo reverts the types and the displays a command changed, never a view's metadata, so the stored "
     "equates are no part of a command's undo step. A command whose changes are undone because one of them failed or "
     "did not read back as made writes the stored equates back as they were before it, before Binary Ninja reverts the "
     "rest, and when it cannot, it keeps its changes and the stored equates as it wrote them, so that they agree, and "
     "its message says so (see Usage).",
     ("test_a_record_written_before_a_refusal_is_put_back_as_it_was",
      "test_a_record_that_cannot_be_put_back_keeps_the_changes_of_the_view_with_it")),
    ("A command never takes an operand out of the stored equates because of a change it makes: an operand named anew "
     "keeps its site under the name it had, so an Undo of the command, which brings that name's display back, finds the"
     " operand still recorded under it",
     ("test_an_operand_named_anew_keeps_its_site_under_the_earlier_name_and_one_equate_shows_it",)),
    ("The functions at an address count as all the functions there only when the basic blocks there belong to exactly "
     "those functions (each block's function read and told apart); otherwise an operand there may be missing, counts "
     "over it read \"at least\", and no recorded operand there is taken out of the record on that listing.",
     ("test_a_listing_the_basic_blocks_do_not_confirm_never_drops_or_splits_a_site",
      "test_a_site_no_function_holds_leaves_the_record_only_when_the_basic_blocks_agree")),
    ("Binary Ninja keeps one function per platform at a start: two functions of one command with the same start and "
     "architecture cannot be told apart, so their operands are treated like those of a function whose start or "
     "architecture cannot be read (see How a name is shown).",
     ("test_two_functions_at_one_start_with_one_architecture_are_not_told_apart",)),
    ("So is an operand of a function whose start and architecture another function of the command has too.",
     ("test_two_functions_at_one_start_with_one_architecture_are_not_told_apart",)),
    ("It keys a display on the raw value of a token, and the disassembly and the High Level IL of one operand can carry"
     " two (a 4-byte immediate and its sign-extended IL constant): the name is set for both, and the operand is counted"
     " once in its function, as applied when one of its displays was set and as already showing the name only when each"
     " of them shows it.",
     ("test_one_operand_with_two_raw_values_is_counted_once_everywhere",)),
    ("the number of operands it was applied to (an operand two functions hold counts once in each, and an operand whose"
     " disassembly and IL displays the record holds counts once)",
     ("test_one_operand_with_two_raw_values_is_counted_once_everywhere",)),
    ("An operand is found only from the tokens of its line before one that Binary Ninja cannot give: an operand's index"
     " is the number of separators before it, and whether it is a memory operand the brackets before it, so no operand "
     "at or after such a token is offered, changed or counted, and the line counts under Problems.",
     ("test_no_operand_at_or_after_a_token_that_cannot_be_read_is_offered",)),
    ("(an operand at the cursor whose code there could be read only in part may have a display that was not found, so "
     "it is counted as kept, not as already showing the name).",
     ("test_an_operand_whose_code_was_read_only_in_part_is_never_counted_as_already_showing_the_name",)),
    ("Every operand is read before any display is restored, so restoring one never makes another read as no longer "
     "showing the name, and a display is restored once (one that two sites of the name stand for, a site of an earlier "
     "version beside one of the function, gets the display the function's own site kept).",
     ("test_one_display_is_held_by_one_site_and_remove_decides_before_restoring",)),
    ("Each display is held by at most one site of a name.",
     ("test_one_display_is_held_by_one_site_and_remove_decides_before_restoring",)),
    ("a record written by an earlier version names the enumeration only: its type id is the one of the enumeration its "
     "operands' displays show holding the name alone for their value, also after a rename (the type that has the "
     "recorded name now is never taken for it). When every display that decides its operands was read and none is an "
     "enumeration display (the default display, hexadecimal and so on, or an enumeration that is no longer in the "
     "view), it shows nowhere: it counts 0, Remove Equate... takes it out of the record, and Name Constant... applies "
     "the name through the enumeration it chooses, which the record then ties the name to. When a display could not be "
     "read, or one shows an enumeration that does not hold the name alone for its value (it may be the name's own, "
     "edited since, or another one the user chose), or two enumerations show it, its type id is not known.",
     ("test_a_type_id_found_by_the_name_of_a_format_1_record_is_taken_only_when_a_display_shows_it",
      "test_a_record_of_the_first_format_that_shows_nowhere_is_no_veto",
      "test_a_type_library_import_of_1_0_0_undone_since_is_imported_again")),
    ("Every count over the stored equates, here and in Remove Equate..., is a count of operands, each one function's "
     "operand at one address: a site of a record written by an earlier version names no function, so it stands for the "
     "operand of every function of its architecture at its address and counts once for each, from a list of the "
     "functions there that the basic blocks confirm (when they do not, it counts once and the count reads \"at "
     "least\").",
     ("test_a_site_of_an_earlier_version_counts_one_operand_for_each_function_it_stands_for",
      "test_a_listing_the_basic_blocks_do_not_confirm_never_drops_or_splits_a_site",
      "test_a_site_a_function_of_unknown_architecture_may_show_stays_recorded_and_is_not_restored_there")),
    ("Its title says whether the name was removed or stays recorded, and it advises running the command again only when "
     "a read failed (what the view holds, such as two enumerations that show the name, a retry does not change).",
     ("test_remove_counts_the_sites_that_no_longer_show_it_as_a_lower_bound_while_some_cannot_be_told",
      "test_a_type_id_found_by_the_name_of_a_format_1_record_is_taken_only_when_a_display_shows_it")),
    ("again on that read and on the copy the member is appended to (every fact this rule decides on, its width, its "
     "signedness and its members, is read from both, and when the two disagree the enumeration is left as it is)",
     ("test_one_read_that_would_permit_an_extension_never_does",)),
    ("What of the header could not be read or evaluated is recorded once, and every count of its content (its macro "
     "definitions, integer constants and families, and the names defined again with another value) reads \"at least\" "
     "for those reasons alone. The stored equates keep the names of up to 4,096 enumerations made by imports (they "
     "rank as header sources); an import that passes that number drops the oldest of them, which rank as the view's "
     "from then on, and the log warns and the report says so.",
     ("test_every_count_of_a_header_reads_at_least_for_one_record_of_what_was_not_read",
      "test_an_import_past_the_cap_of_header_names_says_which_it_dropped")),
    ("A line whose code (comments removed) is longer than 64 KiB is skipped as too long, but its comments, quotes and "
     "continuations are followed through it in one bounded pass, so what comes after it is read in its true context (a "
     "definition inside a comment that such a line opens is none, and a line continued over it belongs to it); a "
     "comment of any length is read. A name defined in a line that could not be read is never taken from a later "
     "definition, and whether a later definition there gives a name another value is not known, so the number of "
     "names defined again reads \"at least\".",
     ("test_what_follows_a_line_too_long_to_be_read_is_read_in_its_context",
      "test_every_count_of_a_header_reads_at_least_for_one_record_of_what_was_not_read")),
    ("A header in UTF-8, Windows-1252, UTF-16 or UTF-32 is read (a UTF-16 or UTF-32 one with its byte order mark, or "
     "without one when its first characters, plain ASCII, tell its encoding).",
     ("test_what_follows_a_line_too_long_to_be_read_is_read_in_its_context",)),
    ("An operand still shows the name when one of its displays shows the enumeration and the enumeration, as it is now,"
     " holds the name with the value of that display and no other member with that value",
     ("test_a_recorded_name_keeps_its_value_and_each_site_is_judged_at_its_own_value",
      "test_one_operand_with_two_raw_values_is_counted_once_everywhere")),
    ("A name the record holds keeps the value, width and enumeration (by its type id) it was recorded with: when the "
     "enumeration it was recorded with was renamed since, it is used again as the view holds it, by its type id, and "
     "nothing is created or imported for it.",
     ("test_a_recorded_name_keeps_its_value_and_each_site_is_judged_at_its_own_value",
      "test_a_renamed_type_library_enumeration_of_a_recorded_name_is_used_by_type_id_not_imported_again")),
    ("Nor is a type-library enumeration whose name the record holds names of imported again, also after the user "
     "renamed it: the enumeration the record ties those names to (by its type id) is used as the view holds it; when "
     "it is no longer in the view, nothing is applied for the name, and the report names the recorded names it is "
     "tied to and says to remove them first with Remove Equate....",
     ("test_a_renamed_type_library_enumeration_of_a_recorded_name_is_used_by_type_id_not_imported_again",
      "test_a_refusal_names_the_recorded_names_it_comes_from_and_what_allows_it")),
    ("Neither Name Constant... nor Import #define Constants from Header... ever adds a member to an enumeration of the "
     "view under a new name with a value one of its members already holds, so every name an operand shows now, "
     "including those of recorded equates, keeps showing.",
     ("test_one_list_of_conditions_decides_and_documents_every_extension",
      "test_extending_an_enumeration_names_an_operand_that_showed_no_member_and_changes_no_shown_name")),
    ("each in the unit of its reason: a line whose code is too long to be read, or that holds bytes that could not be "
     "decoded, is a line, an unterminated comment a comment, and every other reason counts definitions, each `#define` "
     "directive once, as the header's number of macro definitions does (see Limitations). When no integer `#define` can "
     "be imported, the report says that none was found only when nothing that may be one was skipped for a limit of "
     "this plugin; otherwise the number of the header's integer constants reads \"at least 0\".",
     ("test_header_skips_are_counted_in_their_own_units",
      "test_an_import_that_found_no_constant_says_at_least_0_when_a_limit_skipped_one")),
    ("A line that holds bytes the header's encoding cannot decode, in its code or in a comment (a UTF-16 header cut in "
     "the middle of a character, an unpaired surrogate, a byte no Windows-1252 character has, a NUL byte, which no C "
     "source text holds), is skipped with that reason, so no value is read from what is left of it, and the numbers of "
     "the header's constants read \"at least\".",
     ("test_an_import_that_found_no_constant_says_at_least_0_when_a_limit_skipped_one",)),
    ("Each such note is said once per source of names, with how many of them the whole source holds (the view's own "
     "enumerations and the enumerations of imported headers are one source); it reads \"at least\" while an "
     "enumeration of the source was not read (one passed over because another one has its name there, one that could "
     "not be read, or the rest past a limit).",
     ("test_a_counted_note_is_said_once_with_the_whole_count_of_its_source",
      "test_a_count_over_the_members_of_a_source_is_a_lower_bound_while_a_member_list_was_not_read")),
]


@pytest.mark.parametrize("promise, tests", PROMISES, ids=[tests[0] for _promise, tests in PROMISES])
def test_the_readme_states_each_rule_and_a_test_checks_it(promise, tests):
    assert promise in _readme()
    for name in tests:
        assert callable(globals().get(name)), name
