"""The Binary Ninja adapter against the stand-in API: sources, operands, displays, enumerations and state."""

from __future__ import annotations

import functools
import json
from collections import Counter
from pathlib import Path

import binaryninja as bn
import pytest

from symbolic_constants import bn_adapter as adapter
from symbolic_constants import plugin
from symbolic_constants.core import policy
from symbolic_constants.core import state as state_mod
from symbolic_constants.core.config import Options, key
from symbolic_constants.core.corpus import Family
from symbolic_constants.core.enumplan import EnumPlan
from symbolic_constants.core.errors import AnalysisCancelled
from symbolic_constants.core.rank import Candidate
from symbolic_constants.core.report import apply_report, apply_text, render
from symbolic_constants.core.sites import MAX_TOKENS, count_same_value
from symbolic_constants.core.state import Equate, Site, State, StateTooLarge

from views import (ops, OP, TT, add_function, address_of, call, cmp_memory, cmp_signed, const, hlil_call, hlil_statement,
                   imm, loose_constants, make_view, mnemonic, mov, push, push_signed, reg, sep, token, two_immediates)

HKLM = -2147483646
HKEY_FAMILY = Family("bundled:windows:HKEY", "HKEY", "keys", "windows", False, "bundled")
ENUM = int(bn.IntegerDisplayType.EnumerationDisplayType)
HEX = int(bn.IntegerDisplayType.UnsignedHexadecimalDisplayType)


@pytest.fixture(autouse=True)
def _fresh():
    plugin._register_settings()
    adapter.reset_bundled_cache()
    adapter._WARNED.clear()
    yield
    adapter.reset_bundled_cache()


def _rendered(removal):
    """``(restored, left, unknown)`` of what Remove Equate did, each as a report writes it (``N`` or ``at least N``)."""
    return tuple(render(count) for count in (removal.restored, removal.left, removal.unknown))


def hkey_candidate(source="bundled", family=HKEY_FAMILY):
    return Candidate("HKEY_LOCAL_MACHINE", HKLM, family, source)


def view_with_call():
    bv = make_view()
    func = add_function(bv, 0x140001000, [mov("ecx", 0x80000002), mov("rdx", 0xFFFFFFFF80000002, 8), call(0x140005000),
                                          cmp_memory("rbp", 8, 5), two_immediates(0x10, 0)])
    hlil_call(func, address_of(func, 2), "__imp_RegOpenKeyExW", 0x140005000,
              [(0xFFFFFFFF80000002, 8, 1, address_of(func, 1)), (0, 4, 0xFFFFFFFF, 0), (1, 4, 2, address_of(func, 2))],
              bv)
    return bv, func


# --------------------------------------------------------------------------- facts and messages


def test_view_info_and_image_base():
    bv = make_view("linux-armv7", "armv7", 4)
    info = adapter.view_info(bv)
    assert (info.os, info.arch_tag, info.data_model().get(), info.address_size.get()) == ("linux", "arm", "ILP32", 4)
    bv.platform = None
    bv.arch = None
    info = adapter.view_info(bv)
    assert (info.os, info.arch_tag, info.address_size.get()) == ("unknown", None, 8)
    # a raw view has no platform and no architecture: both are answers (Binary Ninja gives None for them)
    assert info.platform.status == adapter.ABSENT and info.arch.status == adapter.ABSENT
    # what they decide is not decided by them: no value of a header that depends on it is written from a guess
    assert info.char_signed().status == adapter.UNREADABLE and info.data_model().status == adapter.UNREADABLE
    assert info.char_signedness() == (True, False) and info.data_models() == ("LP64", "LLP64")
    # a platform or an architecture without a name is no answer Binary Ninja gives: unknown, never "none"
    bv.platform = bn.Platform(None)
    bv.arch = bn.Architecture(None)
    info = adapter.view_info(bv)
    assert info.platform.status == adapter.UNREADABLE and info.arch.status == adapter.UNREADABLE
    assert info.data_model().status == adapter.UNREADABLE and info.char_signed().status == adapter.UNREADABLE
    bv.arch = bn.Architecture()
    assert adapter.image_base(bv).get() == bv.image_base
    bv.image_base = -1
    assert adapter.image_base(bv).status == adapter.UNREADABLE  # never None, which State.at_base takes as "stay"
    bv.image_base = True
    assert adapter.image_base(bv).status == adapter.UNREADABLE


def test_messages_and_reports_headless_and_in_the_ui():
    bv = make_view()
    adapter.show_message("hello", "warn")
    assert bn.LOG[-1] == ("warn", "hello", adapter.LOGGER_NAME) and not bn.MESSAGES
    adapter.show_report(bv, "Title", "# md", "plain")
    assert bn.LOG[-1][1] == "Title\nplain" and not bn.REPORTS
    bn.STATE["ui"] = True
    adapter.show_message("boom", "error")
    assert bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    adapter.show_message("note")
    assert bn.MESSAGES[-1][3] == bn.MessageBoxIcon.InformationIcon
    adapter.show_report(bv, "Title", "# md", "plain")
    assert bn.REPORTS[-1] == (bv, "Title", "# md", "plain")


def test_ui_probe_never_raises(monkeypatch):
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False


def test_read_options_and_warnings_logged_once(monkeypatch):
    assert adapter.read_options() == Options()
    settings = bn.Settings()
    settings.set_string(key("bundledSets"), "linux")
    settings.set_integer(key("maxCandidates"), 40)
    settings.set_bool(key("overwrite"), True)
    assert adapter.read_options() == Options("linux", True, 40, True, True)
    settings.raw_set(key("maxCandidates"), 1)
    adapter.read_options()
    adapter.read_options()
    assert sum("maxCandidates" in text for _l, text, _g in bn.LOG) == 1
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, k, r=None: 1 / 0)
    assert adapter.read_options().overwrite is False
    monkeypatch.setattr(bn, "Settings", lambda: 1 / 0)
    assert adapter.read_options() == Options()


# --------------------------------------------------------------------------- name sources


def test_bundled_corpus_loads_once_and_failures_are_unreadable_and_not_kept(tmp_path, monkeypatch):
    first = adapter.bundled_corpus()
    assert first.status == adapter.FOUND and len(first.value) > 5000 and adapter.bundled_corpus().value is first.value
    assert adapter.bundled_corpus(tmp_path / "missing.json.gz").status == adapter.UNREADABLE
    junk = tmp_path / "junk.json.gz"
    junk.write_bytes(b"not gzip")
    assert adapter.bundled_corpus(junk).status == adapter.UNREADABLE
    big = tmp_path / "big.json.gz"
    big.write_bytes(b"\x1f\x8b" + b"\0" * (adapter.MAX_DATA_FILE + 5))
    assert adapter.bundled_corpus(big).status == adapter.UNREADABLE
    assert sum("could not be loaded" in text for _l, text, _g in bn.LOG) == 3
    # a failed read of the bundled file is never kept for the session: the next read tries the file again
    adapter.reset_bundled_cache()
    monkeypatch.setattr(adapter, "DATA_FILE", tmp_path / "missing.json.gz")
    assert adapter.bundled_corpus().status == adapter.UNREADABLE and adapter._BUNDLED["corpus"] is None
    monkeypatch.undo()
    assert adapter.bundled_corpus().status == adapter.FOUND


def test_view_enum_source():
    bv = make_view()
    bv.define_user_type("MY_FLAGS", bn.Type.enumeration(None, [("MY_A", 1), ("MY_B", 2), ("bad name", 3)], 4))
    bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8))
    bv.define_user_type("IMPORTED_DEFINES_32", bn.Type.enumeration(None, [("IMP_X", 7)], 4))
    bv.define_user_type("not_an_enum", bn.Type.int(4))
    corpus, refs = adapter.view_enum_source(bv, headers=("IMPORTED_DEFINES_32",))
    assert {c.name for c in corpus.constants} == {"MY_A", "MY_B", "HKEY_LOCAL_MACHINE", "IMP_X"}
    assert corpus.families["view:HKEY_DEFINES_64"].name == "HKEY"
    assert corpus.families["header:IMPORTED_DEFINES_32"].source == "header"
    assert refs["view:MY_FLAGS"] == adapter.EnumRef("MY_FLAGS", 4)
    with pytest.raises(AnalysisCancelled):
        adapter.view_enum_source(bv, cancelled=lambda: True)
    bv.types_error = RuntimeError("License is not valid")
    corpus, refs = adapter.view_enum_source(bv)
    assert len(corpus) == 0 and refs == {} and any("not searched" in t for _l, t, _g in bn.LOG)


def test_typelib_source_is_cached_per_session_and_tolerates_license_errors():
    bv = make_view()
    lib = bn.TypeLibrary("kernel32.dll", {"WAIT_EVENT": bn.Type.enumeration(None, [("WAIT_OBJECT_0", 0),
                                                                                  ("WAIT_TIMEOUT", 0x102)], 4),
                                          "HANDLE": bn.Type.int(8, False)})
    bv.add_type_library(lib)
    progress = []
    corpus, refs = adapter.typelib_source(bv, progress=progress.append)
    assert {c.name for c in corpus.constants} == {"WAIT_OBJECT_0", "WAIT_TIMEOUT"} and progress
    assert refs["typelib:kernel32.dll:WAIT_EVENT"] == adapter.EnumRef("WAIT_EVENT", 4, "kernel32.dll")
    assert adapter.typelib_source(bv)[0] is corpus  # cached for this set of libraries
    bv.add_type_library(bn.TypeLibrary("gated.dll", {"E": bn.Type.enumeration(None, [("E_A", 1)], 4)},
                                       license_error=True))
    again, _refs = adapter.typelib_source(bv)
    assert again is not corpus and len(again) == 2 and any("License" in t for _l, t, _g in bn.LOG)
    with pytest.raises(AnalysisCancelled):
        adapter.typelib_source(make_view_with(lib), cancelled=lambda: True)
    bv.libraries_error = RuntimeError("no libraries")
    assert len(adapter.typelib_source(bv)[0]) == 0


def make_view_with(lib):
    bv = make_view()
    bv.add_type_library(lib)
    return bv


def test_an_unknown_64_bit_platform_decides_no_data_model():
    # an EFI view has a platform, of no known system: it may be LLP64 (MS-ABI firmware) as well as LP64
    info = adapter.view_info(make_view("efi-x86_64"))
    assert info.os == "unknown" and info.data_models() == ("LP64", "LLP64")
    assert info.data_model().status == adapter.UNREADABLE
    assert adapter.view_info(make_view("linux-x86_64")).data_model().get() == "LP64"


def test_name_sources_follow_the_settings():
    bv = make_view("efi-x86_64")
    state = State()
    sources = adapter.name_sources(bv, Options(), adapter.view_info(bv), state)
    assert sources.os == "unknown" and sources.notes and not sources.include_other_os
    forced = adapter.name_sources(bv, Options(bundled_sets="linux"), adapter.view_info(bv), state)
    assert forced.os == "linux" and not forced.notes
    everything = adapter.name_sources(bv, Options(bundled_sets="all", type_libraries=False), adapter.view_info(bv),
                                      state, progress=lambda text: None)
    assert everything.include_other_os
    nothing = adapter.name_sources(bv, Options(bundled_sets="none", type_libraries=False), adapter.view_info(bv),
                                   state)
    assert len(nothing.corpus) == 0


# --------------------------------------------------------------------------- operands and hints


def test_sites_at_combine_disassembly_and_hlil():
    bv, func = view_with_call()
    found, not_displayable = adapter.sites_at(bv, address_of(func, 2))
    assert not_displayable == 1
    hlil = [item for item in found if item.origin == "hlil"]
    assert [(i.site.address, i.site.operand, i.site.value) for i in hlil] == [
        (address_of(func, 1), 1, 0xFFFFFFFF80000002), (address_of(func, 2), 2, 1)]
    assert all(item.line for item in found)
    memory, _ = adapter.sites_at(bv, address_of(func, 3))
    assert [(i.site.operand, i.site.memory) for i in memory] == [(0, True), (1, False)]
    two, _ = adapter.sites_at(bv, address_of(func, 4))
    assert [(i.site.operand, i.site.value, i.site.width) for i in two] == [(0, 0x10, 2), (1, 0, 1)]
    assert adapter.sites_at(bv, 0x10) == ([], 0)


def test_sites_in_overlapping_functions_and_broken_analysis():
    bv, func = view_with_call()
    other = bv.add_fake_function(func.start + 5, None, func._lines[1:])
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    assert {item.function.start for item in found} == {func.start, other.start}
    func.llil_error = RuntimeError("no IL")
    assert adapter.sites_at(bv, address_of(func, 2))[1] == 0
    bv.arch.listing.clear()
    assert adapter.sites_at(bv, address_of(func, 0))[0] == []
    bv.arch.max_instr_length = 0
    assert adapter.sites_at(bv, address_of(func, 0))[0] == []


def test_tokens_stop_at_the_first_unusable_token_and_say_so():
    class Odd:
        type = 4
        text = "0x1"
        value = 1 << 70
        size = -1
        operand = -5
        address = -1

    class Broken:
        type = "integer"

    class Fine(Odd):
        value = 1
        size = 4
        operand = 0xFFFFFFFF
        address = 0

    # fields outside what Binary Ninja gives are unreadable, never clamped to a value that could be real (a size of
    # 0 is "no size", an address of 0 makes an IL operand a loose constant): the token is left out and said so, and so
    # is every token after it (a disassembly operand's index is the number of separators before it, and whether it
    # is a memory operand the brackets before it, so nothing after an unread token keeps its identity)
    for unusable in (Odd(), Broken(), None):
        tokens, cut, unread = adapter._tokens_and_cut([Fine(), unusable, Fine()])
        assert [(token.value, token.size) for token in tokens] == [(1, 4)] and not cut and unread
    tokens, cut, unread = adapter._tokens_and_cut([Fine(), Fine()])
    assert len(tokens) == 2 and not cut and not unread
    assert adapter._tokens_and_cut(None) == ([], False, True)  # no token list at all: the line could not be read


def test_call_hints():
    bv, func = view_with_call()
    assert adapter.call_hints(bv, func, address_of(func, 2), 0xFFFFFFFF80000002, 8) == ("HKEY",)
    assert adapter.call_hints(bv, func, address_of(func, 2), 0x80000002, 4) == ()
    assert adapter.call_hints(bv, func, address_of(func, 0), 1, 4) == ()
    socket_view = make_view("linux-x86_64")
    sock = add_function(socket_view, 0x401000, [call(0x405000)])
    hlil_call(sock, 0x401000, "socket", 0x405000, [(2, 4, 1, 0x401000), (1, 4, 2, 0x401000), (6, 4, 3, 0x401000)],
              socket_view, tail=True, import_dest=True)
    assert adapter.call_hints(socket_view, sock, 0x401000, 1, 4) == ("SOCK",)
    assert adapter.call_hints(socket_view, sock, 0x401000, 2, 4) == ("AF",)
    unnamed = add_function(socket_view, 0x402000, [call(0x406000)])
    statement = hlil_call(unnamed, 0x402000, "", 0x406000, [(2, 4, 1, 0x402000)], socket_view)
    assert adapter.call_hints(socket_view, unnamed, 0x402000, 2, 4) == ()
    statement._operands[0] = bn.HighLevelILInstruction(OP.HLIL_VAR, ())
    assert adapter.call_hints(socket_view, unnamed, 0x402000, 2, 4) == ()


def test_calls_are_found_through_parents():
    bv, func = view_with_call()
    statement = func.llil_at[address_of(func, 2)].hlils[0]
    call_expr = statement.operands[1]
    argument = call_expr.params[0]
    assert adapter._calls_in(argument) == [call_expr]
    assert adapter._calls_in(const(1)) == []


# --------------------------------------------------------------------------- applying


def apply(bv, targets, candidate=None, overwrite=False, state=None, refs=None, **kwargs):
    return adapter.apply_equate(bv, candidate or hkey_candidate(), targets, refs or {}, overwrite,
                                state or adapter.load_state(bv, True), "This operand", 8, **kwargs)


def test_apply_creates_the_enumeration_sets_displays_and_records_state():
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, state = apply(bv, found)
    assert outcome.enum_types == ("HKEY_DEFINES_64",) and outcome.changed_types == ("HKEY_DEFINES_64",)
    enum = bv.get_type_by_name("HKEY_DEFINES_64")
    assert isinstance(enum, bn.EnumerationType) and enum.width == 8
    assert [(m.name, m.value) for m in enum.members] == [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)]
    type_id = bv.get_type_id("HKEY_DEFINES_64")
    display = func.get_int_display_type_and_typeid(address_of(func, 1), 0xFFFFFFFF80000002, 1)
    assert display == (bn.IntegerDisplayType.EnumerationDisplayType, type_id)
    stored = State.from_json(bv.query_metadata(adapter.STATE_KEY))
    assert stored == state and stored.recent == ("HKEY",) and stored.equates[0].sites[0].prev_display == 0
    assert bv.undo_groups == 1 and bv.mutations[-1][0] == "metadata"  # the state is written last
    again, _ = apply(bv, found, state=state)
    assert again.already and not again.applied and not again.changed_types


def test_existing_displays_are_kept_unless_overwrite_and_ours_are_taken_over():
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    func.set_int_display_type(address_of(func, 1), 0xFFFFFFFF80000002, 1, HEX)
    outcome, state = apply(bv, found)
    assert ops(outcome.kept) == ((address_of(func, 1), 1),) and not outcome.applied
    assert adapter.STATE_KEY not in bv._metadata
    outcome, state = apply(bv, found, overwrite=True)
    assert outcome.applied and state.equates[0].sites[0].prev_display == HEX
    user = Candidate("MY_KEY", 0xFFFFFFFF80000002, Family("user:USER", "USER", "t", "any", False, "user"), "user")
    earlier = state.equates[0]
    taken, state = apply(bv, found, candidate=user, state=state)
    assert taken.applied and [e.name for e in state.equates] == ["HKEY_LOCAL_MACHINE", "MY_KEY"]
    assert state.equates[1].sites[0].prev_display == HEX  # carried over from the equate whose display it showed
    # the earlier equate keeps its site: Binary Ninja's undo can bring its display back, and the record is no part of
    # the undo step, so the record never loses a site because of a change the command made
    assert state.equates[0] == earlier


def test_a_view_enumeration_of_the_operand_width_is_used_unchanged():
    bv, func = view_with_call()
    bv.define_user_type("REG_ROOTS", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8))
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    family = sources.corpus.families["view:REG_ROOTS"]
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, family, "view")
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, _ = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert outcome.enum_types == ("REG_ROOTS",) and outcome.changed_types == ()
    narrow, _ = adapter.sites_at(bv, address_of(func, 0))
    outcome, _ = apply(bv, narrow, candidate=Candidate("HKEY_LOCAL_MACHINE", 0x80000002, family, "view"),
                       refs=sources.refs)
    assert outcome.enum_types == ("REG_ROOTS_DEFINES_32",)


def test_type_library_candidates_are_imported():
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {"PREDEFINED_KEYS": bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    family = sources.corpus.families["typelib:advapi32.dll:PREDEFINED_KEYS"]
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, family, "typelib")
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, _ = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert outcome.enum_types == ("PREDEFINED_KEYS",) and bv.get_type_id("PREDEFINED_KEYS")
    bv.import_none = True
    failed_view = make_failed_view(lib)
    failed, _ = apply(failed_view, adapter.sites_at(failed_view, address_of(func, 1))[0], candidate=candidate,
                      refs=sources.refs)
    assert failed.errors and not failed.applied
    # operands that keep another display need no enumeration: nothing is imported, so no import can fail
    kept, _ = apply(make_failed_view(lib), adapter.sites_at(bv, address_of(func, 1))[0], candidate=candidate,
                    refs=sources.refs)
    assert kept.kept and not kept.applied and not kept.errors and not kept.enum_types


def make_failed_view(lib):
    bv, _func = view_with_call()
    bv.add_type_library(lib)
    bv.import_none = True
    return bv


def test_sign_and_zero_extended_operands_get_separate_enumerations():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("rcx", 0xFFFFFFFF80000002, 8), mov("rcx", 0x80000002, 8),
                                       mov("ecx", 0x80000002, 4)])
    targets, truncated = adapter.scan_functions(bv, [func], HKLM)
    assert len(targets) == 3 and not truncated
    outcome, state = apply(bv, targets)
    assert outcome.enum_types == ("HKEY_DEFINES_32", "HKEY_DEFINES_64", "HKEY_DEFINES_64_2")
    second = bv.get_type_by_name("HKEY_DEFINES_64_2")
    assert [(m.name, m.value) for m in second.members] == [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)]
    assert len(outcome.applied) == 3 and len(state.equates) == 3


def test_a_failure_reverts_every_change(monkeypatch):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    found, _ = adapter.scan_functions(bv, [func], HKLM)
    calls = []
    original = bn.Function.set_int_display_type

    def flaky(self, *args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("core failure")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(bn.Function, "set_int_display_type", flaky)
    with pytest.raises(RuntimeError):
        apply(bv, found)
    assert bv.reverted == 1 and bv.get_type_by_name("HKEY_DEFINES_64") is None and not bv._displays
    assert adapter.STATE_KEY not in bv._metadata


def test_cancel_during_apply_reverts():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002) for _ in range(300)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    with pytest.raises(AnalysisCancelled):
        apply(bv, targets, cancelled=lambda: True)
    assert bv.reverted == 1 and not bv._displays


def test_undo_group_fallback_without_transactions(monkeypatch):
    bv = make_view()
    monkeypatch.setattr(bn.BinaryView, "undoable_transaction", None)
    with adapter.undo_group(bv):
        bv.define_user_type("A_DEFINES_32", bn.Type.enumeration(None, [("A_X", 1)], 4))
    assert bv.undo_groups == 1
    with pytest.raises(RuntimeError):
        with adapter.undo_group(bv):
            bv.define_user_type("B_DEFINES_32", bn.Type.enumeration(None, [("B_X", 1)], 4))
            raise RuntimeError("stop")
    assert bv.get_type_by_name("B_DEFINES_32") is None and bv.reverted == 1


def test_define_enums_uses_the_plural_call_for_several():
    bv = make_view()
    from symbolic_constants.core.enumplan import EnumPlan
    plans = [EnumPlan(f"F{i}_DEFINES_32", 4, ((f"F{i}_A", 1),), True) for i in range(3)]
    progress = []
    ids = adapter.define_enums(bv, plans, progress.append)
    assert set(ids) == {p.type_name for p in plans} and len(progress) == 3
    # each read back after the define: its type id as the view gives it, and the members it holds now
    assert all(defined.type_id == bv.get_type_id(name) and defined.members == 1 for name, defined in ids.items())


# --------------------------------------------------------------------------- state


def test_state_round_trip_rebase_and_backups():
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    _outcome, state = apply(bv, found)
    bv.image_base += 0x1000
    moved = adapter.load_state(bv, strict=True)
    assert moved.base == bv.image_base and moved.equates[0].sites[0].address == found[0].site.address + 0x1000
    bv.store_metadata(adapter.STATE_KEY, "{broken")
    assert adapter.load_state(bv, strict=False) == State().at_base(bv.image_base)
    with pytest.raises(adapter.CommandRefused, match="nothing was changed"):
        adapter.load_state(bv, strict=True)
    assert adapter.read_record(bv).corrupt
    assert not adapter.discard_unreadable_state(bv, "{other")  # only the very text judged corrupt is discarded
    assert adapter.discard_unreadable_state(bv, "{broken")
    assert bv.query_metadata(adapter.STATE_BACKUP_KEY) == "{broken" and not adapter.read_record(bv).corrupt
    assert not adapter.discard_unreadable_state(bv)
    newer = json.loads(state.to_json())
    newer["version"] = 9
    bv.store_metadata(adapter.STATE_KEY, json.dumps(newer))
    with pytest.raises(adapter.CommandRefused, match="newer version"):
        adapter.load_state(bv, strict=True)
    assert not adapter.discard_unreadable_state(make_view())


def test_metadata_failures():
    bv = make_view()
    bv.metadata_error = RuntimeError("database closed")
    with pytest.raises(adapter.CommandRefused, match="could not read"):
        adapter.load_state(bv, strict=True)
    assert adapter.load_state(bv, strict=False) == State().at_base(bv.image_base)
    # a query that fails is no corrupt document: it is never offered for discarding, nor discarded
    record = adapter.read_record(bv)
    assert record.stored.status == adapter.UNREADABLE and "database closed" in record.stored.error
    assert not record.corrupt and not adapter.discard_unreadable_state(bv)
    # whatever a read raises is no answer: a KeyError (Binary Ninja's metadata decoding raises one for a document
    # that IS stored) never reads as "nothing stored", so a record is never taken for an empty one and overwritten
    for error in (KeyError(adapter.STATE_KEY), ValueError("bad"), TypeError("bad"), AttributeError("x"), MemoryError()):
        bv.metadata_error = error
        assert adapter.read_record(bv).stored.status == adapter.UNREADABLE
        with pytest.raises(adapter.CommandRefused):
            adapter.load_state(bv, strict=True)
        with pytest.raises(adapter.CommandRefused):
            adapter.save_state(bv, State(recent=("HKEY",)))
    bv.metadata_error = None
    adapter.save_state(bv, State())
    assert adapter.STATE_KEY not in bv._metadata


def test_remove_restores_only_where_our_enumeration_is_still_shown():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002), mov("eax", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    func.set_int_display_type(address_of(func, 0), 0x80000002, 1, HEX)
    _outcome, state = apply(bv, targets, overwrite=True)
    (equate,) = state.equates
    assert adapter.live_status(bv, equate) == (3, 0)
    func.set_int_display_type(address_of(func, 1), 0x80000002, 1, 0)  # an Undo removed this one
    removal = adapter.remove_equate_sites(bv, state, equate.key)
    new_state = removal.state
    assert _rendered(removal) == ("2", "1", "0") and new_state.equate(equate.key) is None
    assert func.get_int_display_type_and_typeid(address_of(func, 0), 0x80000002, 1) == (HEX, "")
    assert func.get_int_display_type_and_typeid(address_of(func, 2), 0x80000002, 1) == (0, "")
    kept = State.from_json(bv.query_metadata(adapter.STATE_KEY))  # the recently used families stay
    assert kept.equates == () and kept.recent == ("HKEY",)
    missing = adapter.remove_equate_sites(bv, new_state, "missing")
    assert _rendered(missing) == ("0", "0", "0") and missing.state == new_state
    assert adapter.live_status(bv, Equate("X", 1, "X", "NO_SUCH_TYPE", 4, "user")) == (0, 0)


def test_live_status_takes_unreadable_displays_for_unknown_not_for_default():
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    _outcome, state = apply(bv, found)
    func.display_error = RuntimeError("gated")
    assert adapter.live_status(bv, state.equates[0]) == (0, 1)  # not shown as far as known, and one unknown
    # there is no reader that gives the default display for one it could not read
    assert adapter.read_display(func, func.arch, 0, 0, 0).status == adapter.UNREADABLE
    assert not hasattr(adapter, "get_display")


# --------------------------------------------------------------------------- scans and files


def test_scans_report_progress_cancel_and_cap():
    bv = make_view()
    funcs = [add_function(bv, 0x401000 + 0x1000 * i, [mov("ecx", 5), push(5)]) for i in range(3)]
    progress = []
    found, truncated = adapter.scan_functions(bv, funcs, 5, progress=progress.append)
    assert len(found) == 6 and not truncated and progress[-1] == "scanning function 3 of 3"
    capped, truncated = adapter.scan_functions(bv, funcs, 5, max_sites=3)
    assert truncated and len(capped) == 3
    with pytest.raises(AnalysisCancelled):
        adapter.scan_functions(bv, funcs, 5, cancelled=lambda: True)
    everything, _ = adapter.scan_functions(bv, funcs, None, in_range=lambda a: a < 0x402000)
    assert len(everything) == 2


def test_scan_skips_functions_that_fail():
    bv = make_view()
    good = add_function(bv, 0x401000, [mov("ecx", 5)])

    class Broken:
        start = 0x500000

        @property
        def instructions(self):
            raise RuntimeError("no basic blocks")

    found, _ = adapter.scan_functions(bv, [Broken(), good], 5)
    assert len(found) == 1


def test_functions_in_range():
    bv = make_view()
    first = add_function(bv, 0x401000, [mov("ecx", 1), mov("ecx", 2)])
    add_function(bv, 0x402000, [mov("ecx", 3)])
    (facts,) = adapter.functions_in_range(bv, 0x401004, 2)
    # each function as read once: Binary Ninja's object (a new wrapper, equal to the first) and its start and
    # architecture, which every later read and write of it uses
    assert facts.function == first and facts.function is not first and facts.identity == (0x401000, "x86_64")
    assert len(adapter.functions_in_range(bv, 0x400000, 0x10000)) == 2
    with pytest.raises(AnalysisCancelled):
        adapter.functions_in_range(bv, 0, 1, cancelled=lambda: True)


def test_read_header(tmp_path, monkeypatch):
    header = tmp_path / "x.h"
    header.write_bytes(b"#define A 1\n")
    assert adapter.read_header(str(header)).get() == b"#define A 1\n"
    missing = adapter.read_header(str(tmp_path / "missing.h"))
    assert missing.status == adapter.UNREADABLE and "could not read" in missing.error
    # the file is read inside the probe: whatever its read raises makes it unreadable, never an escaping exception
    for error in (MemoryError(), KeyError("x"), RuntimeError("disk")):
        def failing(*_args, error=error, **_kwargs):
            raise error
        monkeypatch.setattr(adapter, "open", failing, raising=False)
        failed = adapter.read_header(str(header))
        assert failed.status == adapter.UNREADABLE and type(error).__name__ in failed.error
    monkeypatch.delattr(adapter, "open")
    monkeypatch.setattr(adapter, "MAX_FILE", 4)
    big = adapter.read_header(str(header))
    assert big.status == adapter.UNREADABLE and "larger than" in big.error


def test_family_enumeration_for_a_view_candidate_of_another_width_uses_its_stem():
    bv, func = view_with_call()
    plan, existing = adapter._enum_for(bv, hkey_candidate(), {}, 4, 0x80000002, [])
    assert plan.type_name == "HKEY_DEFINES_32" and existing is None


def test_type_lookup_reports_enums_and_other_types():
    bv = make_view()
    bv.define_user_type("E_DEFINES_32", bn.Type.enumeration(None, [("E_A", 1)], 4))
    bv.define_user_type("S", bn.Type.structure_type(8, "S"))
    lookup = adapter.type_lookup(bv)
    assert lookup("E_DEFINES_32").members == (("E_A", 1),) and not lookup("S").is_enum and lookup("none") is None


def test_partial_scan_reuse_with_functools():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 5)] * 4)
    limited = functools.partial(adapter.scan_functions, max_sites=2)
    assert limited(bv, [func], 5)[1] is True


def test_restoring_a_display_type_of_a_newer_version_passes_the_number_through():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    site = Site(0x401000, 1, 0x80000002, func.arch.name, 77, "", func.start)
    adapter.restore_display(func, func.arch, site)  # with the Architecture read once for the function
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (77, "")
    adapter.restore_display(func, func.arch, Site(0x401000, 1, 0x80000002, func.arch.name, HEX, "", func.start))
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (HEX, "")


def test_very_long_type_names_that_only_differ_past_the_cut_are_each_indexed():
    bv = make_view()
    stem = "E" * 300
    bv.define_user_type(stem + "_A", bn.Type.enumeration(None, [("ONE", 1)], 4))
    bv.define_user_type(stem + "_B", bn.Type.enumeration(None, [("TWO", 2)], 4))
    notes = []
    corpus, refs = adapter.view_enum_source(bv, notes=notes)
    # a family id that is cut keeps a digest of the whole name, so the two never share one and neither is dropped
    assert len(refs) == 2 and len(corpus.families) == 2 and not notes
    assert {c.name for c in corpus.constants} == {"ONE", "TWO"}
    assert all(len(family_id) <= adapter.corpus_mod.MAX_FAMILY_ID for family_id in refs)
    lib = bn.TypeLibrary("long.dll", {stem + "_A": bn.Type.enumeration(None, [("ONE", 1)], 4),
                                      stem + "_B": bn.Type.enumeration(None, [("TWO", 2)], 4)})
    lib_notes = []
    assert len(adapter.typelib_source(make_view_with(lib), notes=lib_notes)[1]) == 2 and not lib_notes


def test_two_view_types_whose_names_read_the_same_are_said_not_lost():
    bv = make_view()
    bv.define_user_type(bn.QualifiedName(["ns", "X"]), bn.Type.enumeration(None, [("NS_ONE", 1)], 4))
    bv.define_user_type("ns::X", bn.Type.enumeration(None, [("FLAT_TWO", 2)], 4))  # one component holding "::"
    notes = []
    corpus, refs = adapter.view_enum_source(bv, notes=notes)
    # only one of them can be indexed under the name both read as; the other is said in a note, never dropped silently
    assert len(refs) == 1 and len(corpus.constants) == 1
    assert notes == ["1 enumeration of the view could not be indexed (another one has the same name there), so its "
                     "names are not listed."]


# --------------------------------------------------------------------------- hardening


def test_view_info_tags_every_operating_system():
    info = adapter.view_info(make_view())
    assert info.arch_tag == "x64" and dict(info.arch_tags) == {"windows": "x64", "linux": "x86_64", "mac": "x86_64",
                                                                "any": "x64"}


def test_hostile_enumeration_names_never_spoil_the_view_index():
    bv = make_view()
    bv.define_user_type("GOOD", bn.Type.enumeration(None, [("GOOD_A", 1)], 4))
    for name in ("x y_DEFINES_8", "L" * 80 + "_DEFINES_32", "9lives"):
        bv.define_user_type(name, bn.Type.enumeration(None, [("BAD_" + str(len(name)), 2)], 4))
    bv.define_user_type(bn.QualifiedName(["ns", "FOO_DEFINES_32"]), bn.Type.enumeration(None, [("NS_A", 3)], 4))
    corpus, refs = adapter.view_enum_source(bv)
    assert {c.name for c in corpus.constants} == {"GOOD_A", "BAD_13", "BAD_91", "BAD_6", "NS_A"}
    names = {f.name for f in corpus.families.values()}
    assert names == {"GOOD", "x_y", "L" * 64, "_9lives", "ns__FOO"}
    assert refs["view:ns::FOO_DEFINES_32"].path == ("ns", "FOO_DEFINES_32")


def test_an_unreadable_enumeration_is_skipped_alone():
    """Binary Ninja raises for an enumeration of an odd width; only that type is left out."""
    bv = make_view()
    bv.define_user_type("ODD", bn.Type.enumeration(None, [("ODD_A", 1)], 3))
    bv.define_user_type("FINE", bn.Type.enumeration(None, [("FINE_A", 1)], 4))
    corpus, refs = adapter.view_enum_source(bv)
    assert {c.name for c in corpus.constants} == {"FINE_A"} and set(refs) == {"view:FINE"}
    lib = bn.TypeLibrary("odd.dll", {"ODD": bn.Type.enumeration(None, [("ODD_A", 1)], 3),
                                     "FINE": bn.Type.enumeration(None, [("FINE_B", 2)], 4)})
    corpus, refs = adapter.typelib_source(make_view_with(lib))
    assert {c.name for c in corpus.constants} == {"FINE_B"}
    assert sum("cannot be read is skipped" in t for _l, t, _g in bn.LOG) >= 1


def test_the_type_library_index_is_truncated_at_its_caps_not_dropped(monkeypatch):
    monkeypatch.setattr(adapter.corpus_mod, "MAX_SOURCE_FAMILIES", 3)
    bv = make_view()
    for index in range(3):
        bv.add_type_library(bn.TypeLibrary(f"lib{index}.dll", {
            f"E{index}_{k}": bn.Type.enumeration(None, [(f"E{index}_{k}_A", k)], 4) for k in range(2)}))
    corpus, refs = adapter.typelib_source(bv)
    assert len(corpus.families) == 3 and len(refs) == 3
    assert sum("more enumerations than are searched" in t for _l, t, _g in bn.LOG) == 1
    monkeypatch.setattr(adapter.corpus_mod, "MAX_SOURCE_FAMILIES", 100)
    monkeypatch.setattr(adapter.corpus_mod, "MAX_SOURCE_CONSTANTS", 3)
    big = make_view()
    big.add_type_library(bn.TypeLibrary("big.dll", {
        f"B{k}": bn.Type.enumeration(None, [(f"B{k}_A", 1), (f"B{k}_B", 2)], 4) for k in range(4)}))
    corpus, _refs = adapter.typelib_source(big)
    assert len(corpus) == 2 and len(corpus.families) == 1
    view = make_view()
    for k in range(4):
        view.define_user_type(f"V{k}", bn.Type.enumeration(None, [(f"V{k}_A", 1), (f"V{k}_B", 2)], 4))
    corpus, refs = adapter.view_enum_source(view)
    assert len(corpus) == 2 and len(refs) == 1


def test_auto_numbered_members_get_their_c_values_and_are_never_extended():
    bv = make_view()
    auto = bn.Type.enumeration(None, [bn.EnumerationMember("A_FIRST"), ("A_FIVE", 5), "A_SIX"], 4)
    bv.define_user_type("AUTO", auto)
    corpus, _refs = adapter.view_enum_source(bv)
    assert {(c.name, c.value) for c in corpus.constants} == {("A_FIRST", 0), ("A_FIVE", 5), ("A_SIX", 6)}
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, ["MINE", ("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    assert adapter.type_lookup(bv)("HKEY_DEFINES_32") == adapter.TypeInfo(False)
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets)
    assert outcome.enum_types == ("HKEY_DEFINES_32_2",)
    mine = bv.get_type_by_name("HKEY_DEFINES_32")
    assert [(m.name, m.value) for m in mine.members] == [("MINE", None), ("HKEY_LOCAL_MACHINE", 0x80000002)]


def test_negative_members_of_narrow_enumerations_match_narrow_operands():
    bv = make_view()
    # stored sign-extended to 64 bits, as Binary Ninja stores a negative member; read back converted to the width
    # (unsigned for an unsigned enumeration, negative for a signed one), as Binary Ninja reads it
    stored = bn.Type.enumeration(None, [("GWL_STYLE", 0xFFFFFFFFFFFFFFF0), ("GWL_ID", 0xFFFFFFFFFFFFFFF4)], 4)
    assert stored._members[0] == ("GWL_STYLE", 0xFFFFFFFFFFFFFFF0) and stored.members[0].value == 0xFFFFFFF0
    lib = bn.TypeLibrary("user32.dll", {"WINDOW_LONG_PTR_INDEX": stored})
    bv.add_type_library(lib)
    bv.define_user_type("SIGNED_IDX", bn.Type.enumeration(None, [("IDX_STYLE", -16)], 4, True))
    assert bv.get_type_by_name("SIGNED_IDX").members[0].value == -16
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    names = {c.name for c in plugin.candidates(sources.corpus, 0xFFFFFFF0, 4, "windows", None)}
    assert {"GWL_STYLE", "IDX_STYLE"} <= names
    wide = {c.name for c in plugin.candidates(sources.corpus, 0xFFFFFFFFFFFFFFF0, 8, "windows", None)}
    assert {"GWL_STYLE", "IDX_STYLE"} <= wide


def test_namespaced_enumerations_are_applied_counted_and_removed():
    bv, func = view_with_call()
    bv.define_user_type(bn.QualifiedName(["ns", "Keys"]),
                        bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8))
    assert bv.get_type_id("ns::Keys") == ""  # a string is one component, as in Binary Ninja
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    family = sources.corpus.families["view:ns::Keys"]
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, family, "view")
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert outcome.enum_types == ("ns::Keys",) and not outcome.errors and len(outcome.applied) == 1
    (equate,) = state.equates
    assert equate.enum_type == "ns::Keys" and adapter.live_status(bv, equate) == (1, 0)
    again, _state = apply(bv, found, candidate=candidate, refs=sources.refs, state=state)
    assert len(again.already) == 1 and not again.applied and again.enum_types == ("ns::Keys",)
    assert _rendered(adapter.remove_equate_sites(bv, state, equate.key)) == ("1", "0", "0")


def test_namespaced_type_library_enumerations_are_imported():
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {bn.QualifiedName(["Win", "Keys"]): bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    family = sources.corpus.families["typelib:advapi32.dll:Win::Keys"]
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, family, "typelib")
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert outcome.enum_types == ("Win::Keys",) and outcome.applied and not outcome.errors
    assert bv.get_type_id(bn.QualifiedName(["Win", "Keys"])) and adapter.live_status(bv, state.equates[0]) == (1, 0)


def test_an_imported_enumeration_that_lacks_the_member_is_reported(monkeypatch):
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {"KEYS": bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)],
                                                                      8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, sources.corpus.families["typelib:advapi32.dll:KEYS"],
                          "typelib")
    monkeypatch.setattr(adapter, "import_library_enum",
                        lambda _bv, ref: (("KEYS",), 8, (("OTHER", 1),), "fake-type-0099"))
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    # the import does not do what it was made for: it is undone with every change of the command, and said why
    with pytest.raises(adapter.CommandRefused, match="KEYS as imported from advapi32.dll does not hold "
                                                     "HKEY_LOCAL_MACHINE as a 64-bit value, so the import was undone"):
        apply(bv, found, candidate=candidate, refs=sources.refs)
    assert bv.reverted == 1 and not bv._displays and adapter.STATE_KEY not in bv._metadata


def test_keeping_every_display_creates_no_enumeration():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("rcx", 0xFFFFFFFF80000002, 8)])
    func.set_int_display_type(address_of(func, 0), 0x80000002, 1, HEX)
    func.set_int_display_type(address_of(func, 1), 0xFFFFFFFF80000002, 1, HEX)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    types_before = dict(bv.user_types)
    outcome, state = apply(bv, targets)
    assert len(outcome.kept) == 2 and not outcome.applied and not outcome.changed_types and not outcome.enum_types
    assert bv.user_types == types_before and adapter.STATE_KEY not in bv._metadata and state == State().at_base(
        bv.image_base)


@pytest.mark.parametrize("platform, arch, size, tokens, value, name", [
    ("windows-x86", "x86", 4, push_signed(0x80000002, 4), 0xFFFFFFFF80000002, "HKEY_LOCAL_MACHINE"),
    ("windows-x86_64", "x86_64", 8, cmp_signed("eax", -1, 4, 8), 0xFFFFFFFFFFFFFFFF, "INFINITE"),
    ("windows-x86_64", "x86_64", 8, cmp_signed("eax", 0xC0000022, 4, 8), 0xFFFFFFFFC0000022, "STATUS_ACCESS_DENIED"),
])
def test_sign_extended_immediates_of_operand_width_are_applied(platform, arch, size, tokens, value, name):
    """Binary Ninja gives a signed imm32 its sign-extended 64-bit value with size 4: the name is applied there."""
    bv = make_view(platform, arch, size)
    func = add_function(bv, 0x401000, [tokens])
    (site,) = [item for item in adapter.sites_at(bv, 0x401000)[0] if item.origin == "disassembly"]
    assert (site.site.value, site.site.width) == (value, 4)
    sources = adapter.name_sources(bv, Options(), adapter.view_info(bv), State())
    found = plugin.candidates(sources.corpus, site.site.value, 4, "windows", adapter.view_info(bv).arch_tags)
    chosen = next(c for c in found if c.name == name)
    outcome, state = apply(bv, [site], candidate=chosen, refs=sources.refs)
    assert ops(outcome.applied) == ((0x401000, site.site.operand),) and not outcome.errors
    type_id = bv.get_type_id(outcome.enum_types[0])
    assert func.get_int_display_type_and_typeid(0x401000, value, site.site.operand) == (ENUM, type_id)
    enum = bv.get_type_by_name(outcome.enum_types[0])
    assert enum.width == 4 and [m.name for m in enum.members] == [name]
    assert state.equates[0].sites[0].value == value  # the raw token value: Binary Ninja keys displays on it


def test_displacements_have_binary_ninjas_token_shape():
    bv = make_view()
    func = add_function(bv, 0x401000, [cmp_memory("rbp", 8, 5)])
    sites, _ = adapter.sites_at(bv, 0x401000)
    assert [(s.site.operand, s.site.value, s.site.width, s.site.memory) for s in sites] == [(0, 8, 1, True),
                                                                                           (1, 5, 4, False)]
    assert adapter.scan_functions(bv, [func], 8)[0] == []  # displacements are left out of the wider scopes


def test_hlil_of_every_llil_at_an_address_in_a_stable_order():
    bv, func = view_with_call()
    address = address_of(func, 2)
    first = func.llil_at[address].hlils[0]
    extra = bn.HighLevelILInstruction(OP.HLIL_ASSIGN, (), address=address)
    func.more_llils[address] = [bn.LowLevelILInstruction(address, [extra, first]),
                                bn.LowLevelILInstruction(address, [first])]
    facts = adapter._hlils_and_cut(func, address)[0]
    found = [item.expr for item in facts]
    assert found == sorted({id(x): x for x in (first, extra)}.values(), key=lambda x: x.expr_index)
    assert [x.expr_index for x in found] == sorted(x.expr_index for x in found)
    # each expression's index and parents are read once, with it, and carried (never read again)
    assert [item.index.get() for item in facts] == [x.expr_index for x in found]
    assert all(item.top is True for item in facts)
    func.more_llils[address] = [bn.LowLevelILInstruction(address, [bn.HighLevelILInstruction(OP.HLIL_NOP, ())])
                                for _ in range(40)]
    assert len(adapter._hlils_and_cut(func, address)[0]) == adapter.MAX_HLILS


def test_taking_over_many_sites_is_one_pass(monkeypatch):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002) for _ in range(600)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    _outcome, state = apply(bv, targets)
    calls = []
    original = State.with_sites
    monkeypatch.setattr(State, "with_sites", lambda self, *a: calls.append(1) or original(self, *a))
    user = Candidate("MY_KEY", 0x80000002, Family("user:USER", "USER", "t", "any", False, "user"), "user")
    taken, new_state = apply(bv, targets, candidate=user, state=state)
    assert len(taken.applied) == 600 and not calls
    # the earlier equate keeps its 600 sites (an undo can bring their displays back; a later read tells that they no
    # longer show it), and the new one records each operand once
    assert [e.name for e in new_state.equates] == ["HKEY_LOCAL_MACHINE", "MY_KEY"] and new_state.site_count == 1200
    assert new_state.equates[0] == state.equates[0] and len(new_state.equates[1].operands) == 600


def test_a_listing_of_types_that_gives_no_pairs_is_no_answer_and_is_said():
    """Binary Ninja's ``bv.types`` yields ``(name, type)`` pairs (``tests/test_api_conformance.py`` checks it): a
    listing that yields names alone is no answer it gives, so it is never read through another call; the listing
    counts as broken off, and the notes say so."""
    class PlainTypes(dict):
        pass

    bv = make_view()
    bv.define_user_type("E", bn.Type.enumeration(None, [("E_A", 1)], 4))
    plain = PlainTypes(bv.user_types)
    view = type("View", (), {"types": plain})()
    with pytest.raises(adapter.ParseError, match="without its name or its type"):
        list(adapter._view_types(view))
    notes = []
    corpus, refs = adapter.view_enum_source(view, notes=notes)
    assert len(corpus) == 0 and refs == {}
    assert notes == ["The view's enumerations could not be read, so their names are not listed."]
    pairs = type("View", (), {"types": bv.types})()
    assert list(adapter._view_types(pairs)) == list(bv.user_types.items())


# --------------------------------------------------------------------------- the stored record stays readable


LONG_PATH = ("Outer<" + "T" * 300 + ">", "Keys")  # a C++ enumeration from PDB or DWARF information


def test_an_enumeration_name_the_record_cannot_hold_is_reported_and_not_applied():
    bv, func = view_with_call()
    bv.define_user_type(bn.QualifiedName(list(LONG_PATH)),
                        bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8))
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    (family,) = sources.corpus.families.values()
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, family, "view")
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert not outcome.applied and outcome.errors == (
        "the enumeration name is longer than 256 characters and cannot be recorded; nothing was applied for it",)
    assert not bv._displays and adapter.STATE_KEY not in bv._metadata and state == State().at_base(bv.image_base)
    assert adapter.load_state(bv, strict=True) == State().at_base(bv.image_base)  # the commands keep working


def test_a_type_library_enumeration_the_record_cannot_hold_is_not_even_imported():
    bv, func = view_with_call()
    bv.add_type_library(bn.TypeLibrary("long.dll", {bn.QualifiedName(list(LONG_PATH)): bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8)}))
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    (family,) = sources.corpus.families.values()
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, family, "typelib")
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, _state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert not outcome.applied and "longer than 256 characters" in outcome.errors[0]
    assert not bv._library_types and not [m for m in bv.mutations if m[0] == "import"]
    adapter.load_state(bv, strict=True)


def test_an_imported_type_renamed_past_the_limit_is_reported(monkeypatch):
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {"KEYS": bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE",
                                                                              0xFFFFFFFF80000002)], 8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, sources.corpus.families["typelib:advapi32.dll:KEYS"],
                          "typelib")
    monkeypatch.setattr(adapter, "_materialize", lambda *_a: ("K" * 300, "fake-type-0001", False))
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, _state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert not outcome.applied and "cannot be recorded" in outcome.errors[0]
    adapter.load_state(bv, strict=True)


#: Binary Ninja 6.0 builds the id of a PDB, DWARF or demangled type from its full qualified name.
LONG_ID = 'pdb:["Outer<' + "T" * 300 + '>","Keys"]'
UNRECORDABLE = ("1 operand shows an enumeration whose type id is longer than 256 characters, which the record cannot "
                "hold; it was left unchanged")


def long_id_view(count=2, path=LONG_PATH, type_id=LONG_ID):
    """``count`` operands of 0x80000002, the first one shown through an enumeration whose type id is ``type_id``."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002) for _ in range(count)])
    name = bn.QualifiedName(list(path))
    bv.define_user_type(name, bn.Type.enumeration(None, [("KEY_LM", 0x80000002)], 4))
    bv._type_ids[name] = type_id
    func.set_int_display_type(address_of(func, 0), 0x80000002, 1, ENUM, enum_display_typeid=type_id)
    return bv, func


def test_an_operand_whose_enumeration_type_id_the_record_cannot_hold_keeps_its_display():
    """Replacing it would store that type id as the display to restore, which the reader refuses."""
    assert len(LONG_ID) > state_mod.MAX_TEXT
    bv, func = long_id_view()
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, state = apply(bv, targets, overwrite=True)
    assert ops(outcome.applied) == ((address_of(func, 1), 1),) and ops(outcome.kept) == ((address_of(func, 0), 1),)
    assert outcome.errors == (UNRECORDABLE,) and outcome.enum_types == ("HKEY_DEFINES_32",)
    assert func.get_int_display_type_and_typeid(address_of(func, 0), 0x80000002, 1) == (ENUM, LONG_ID)
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    assert func.get_int_display_type_and_typeid(address_of(func, 1), 0x80000002, 1) == (ENUM, type_id)
    assert [site.address for site in state.equates[0].sites] == [address_of(func, 1)]
    assert adapter.load_state(bv, strict=True) == state  # the record still reads back


def test_when_every_operand_shows_such_an_enumeration_no_enumeration_is_made():
    bv, func = long_id_view(count=1)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    types_before = dict(bv.user_types)
    outcome, state = apply(bv, targets, overwrite=True)
    assert not outcome.applied and ops(outcome.kept) == ((address_of(func, 0), 1),) and outcome.errors == (UNRECORDABLE,)
    assert not outcome.enum_types and bv.user_types == types_before and bv.get_type_by_name("HKEY_DEFINES_32") is None
    assert adapter.STATE_KEY not in bv._metadata and state == State().at_base(bv.image_base)
    assert func.get_int_display_type_and_typeid(address_of(func, 0), 0x80000002, 1) == (ENUM, LONG_ID)
    outcome, _state = apply(bv, targets)  # without Replace, the display is kept as any other one, without a problem
    assert ops(outcome.kept) == ((address_of(func, 0), 1),) and not outcome.errors


def test_the_count_of_operands_with_such_an_enumeration_is_reported_once():
    bv, func = long_id_view(count=3)
    func.set_int_display_type(address_of(func, 1), 0x80000002, 1, ENUM, enum_display_typeid=LONG_ID)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets, overwrite=True)
    assert ops(outcome.applied) == ((address_of(func, 2), 1),) and len(outcome.kept) == 2
    assert outcome.errors == (UNRECORDABLE.replace("1 operand shows", "2 operands show").replace(
        "it was", "they were"),)
    adapter.load_state(bv, strict=True)


OURS_UNKNOWN = ("whether the display of 1 operand is one this plugin set could not be told (the record holds it under an "
                "equate of an older record that names its enumeration only, and the displays of its operands do not "
                "tell the type id of that enumeration), so it was left unchanged")


def test_a_display_of_an_enumeration_an_equate_uses_is_ours_only_where_the_record_holds_the_operand():
    """Whether a display is one this plugin set is decided from the record alone, never by the enumeration's name: a
    display of an enumeration some equate uses that the record does not hold is kept without Replace."""
    bv, func = long_id_view(path=("OUR_DEFINES_32",))
    ours = adapter.save_state(bv, State().with_applied(
        Equate("KEY_LM", 0x80000002, "OUR", "OUR_DEFINES_32", 4, "user"),
        [Site(0x500000, 1, 0x80000002, "x86_64", 0, "", 0x500000)]))
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, state = apply(bv, targets, state=ours)
    assert ops(outcome.applied) == ((address_of(func, 1), 1),) and ops(outcome.kept) == ((address_of(func, 0), 1),)
    assert outcome.errors == ()  # another display, kept as any other one
    assert func.get_int_display_type_and_typeid(address_of(func, 0), 0x80000002, 1) == (ENUM, LONG_ID)
    assert adapter.load_state(bv, strict=True) == state
    # the record holds the operand, but the type id of its equate's enumeration is not known (the record cannot hold
    # one that long, so it was never stored): whether the display is ours cannot be told, so it is kept and said so
    bv, func = long_id_view(path=("OUR_DEFINES_32",))
    recorded = adapter.save_state(bv, State().with_applied(
        Equate("KEY_LM", 0x80000002, "OUR", "OUR_DEFINES_32", 4, "user"),
        [Site(address_of(func, 0), 1, 0x80000002, "x86_64", HEX)]))
    loaded = adapter.load_state(bv, strict=True)
    assert loaded.equates[0].type_id == ""  # looked up by name, but too long for the record: not taken
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, state = apply(bv, targets, state=loaded)
    assert ops(outcome.applied) == ((address_of(func, 1), 1),) and ops(outcome.kept) == ((address_of(func, 0), 1),)
    assert outcome.errors == (OURS_UNKNOWN,) and outcome.already_count.lower_bound
    assert func.get_int_display_type_and_typeid(address_of(func, 0), 0x80000002, 1) == (ENUM, LONG_ID)
    assert adapter.load_state(bv, strict=True) == state


def test_a_record_that_would_pass_its_size_limit_is_refused_and_every_change_reverted(monkeypatch):
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    monkeypatch.setattr(state_mod, "MAX_JSON", 100)
    with pytest.raises(StateTooLarge):
        apply(bv, found)
    assert bv.reverted == 1 and not bv._displays and bv.get_type_by_name("HKEY_DEFINES_64") is None
    assert adapter.STATE_KEY not in bv._metadata
    with pytest.raises(StateTooLarge):
        adapter.save_state(bv, State().with_headers(["H" * 200]))
    assert adapter.STATE_KEY not in bv._metadata


# --------------------------------------------------------------------------- aliases


def test_an_enumeration_that_holds_the_value_under_another_name_is_not_used_for_it():
    """DEV_OK and DEV_NONE (both 0) share the header's enumeration; only one of them can be shown."""
    bv = make_view()
    bv.define_user_type("DEV_DEFINES_32", bn.Type.enumeration(None, [("DEV_OK", 0), ("DEV_NONE", 0), ("DEV_ERR", 1)],
                                                              4))
    state = adapter.save_state(bv, State().with_headers(["DEV_DEFINES_32"]))  # as stored: the record to replace
    func = add_function(bv, 0x401000, [mov("ecx", 0), mov("ecx", 1)])
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), state)
    family = sources.corpus.families["header:DEV_DEFINES_32"]
    none = Candidate("DEV_NONE", 0, family, "header")
    targets, _ = adapter.scan_functions(bv, [func], 0)
    outcome, state = apply(bv, targets, candidate=none, refs=sources.refs, state=state)
    assert outcome.enum_types == ("DEV_DEFINES_32_2",) and outcome.changed_types == ("DEV_DEFINES_32_2",)
    own = bv.get_type_by_name("DEV_DEFINES_32_2")
    assert [(m.name, m.value) for m in own.members] == [("DEV_NONE", 0)]
    assert func.get_int_display_type_and_typeid(0x401000, 0, 1) == (ENUM, bv.get_type_id("DEV_DEFINES_32_2"))
    assert state.equates[0].key == "DEV_NONE@DEV_DEFINES_32_2"
    err = Candidate("DEV_ERR", 1, family, "header")  # no alias: the header's enumeration is used as it is
    targets, _ = adapter.scan_functions(bv, [func], 1)
    outcome, _state = apply(bv, targets, candidate=err, refs=sources.refs, state=state)
    assert outcome.enum_types == ("DEV_DEFINES_32",) and not outcome.changed_types


def kinds_view():
    bv = make_view()
    bv.add_type_library(bn.TypeLibrary("user32.dll", {"MSG_KIND": bn.Type.enumeration(
        None, [("KIND_FIRST", 5), ("KIND_FIVE", 5)], 4)}))
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    return bv, func


def test_a_type_library_enumeration_with_an_alias_is_not_imported_for_it():
    bv, func = kinds_view()
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    candidate = Candidate("KIND_FIVE", 5, sources.corpus.families["typelib:user32.dll:MSG_KIND"], "typelib")
    targets, _ = adapter.scan_functions(bv, [func], 5)
    outcome, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)
    assert outcome.enum_types == ("MSG_KIND_DEFINES_32",) and not bv._library_types
    # the alias travels with the index (EnumRef.aliased), so any caller with the refs gets the same decision
    assert sources.refs["typelib:user32.dll:MSG_KIND"].aliased == frozenset({5})
    other, other_func = kinds_view()
    targets, _ = adapter.scan_functions(other, [other_func], 5)
    again, _state = apply(other, targets, candidate=candidate, refs=sources.refs)
    assert again.enum_types == ("MSG_KIND_DEFINES_32",) and not other._library_types
    # it is EnumRef.aliased that decides before the import: a reference that knows of no alias gets as far as
    # the import, and the imported type, checked again, refuses the command: the import is undone with every change
    blind = {"typelib:user32.dll:MSG_KIND": adapter.EnumRef("MSG_KIND", 4, "user32.dll")}
    third, third_func = kinds_view()
    targets, _ = adapter.scan_functions(third, [third_func], 5)
    with pytest.raises(adapter.CommandRefused, match="MSG_KIND as imported from user32.dll holds the value of KIND_FIVE "
                                                     "under another name too, so it could show that name, so the "
                                                     "import was undone; nothing was changed"):
        apply(third, targets, candidate=candidate, refs=blind)
    assert not third._library_types and not third._displays and third.reverted == 1
    assert adapter.STATE_KEY not in third._metadata


#: Member names the corpus leaves out (no C identifier, not ASCII, longer than 128 characters, a leading digit)
#: that Binary Ninja's enumeration display can still show for their value.
HIDDEN_NAMES = ["B$TWO", "ÉTAT_TWO", "B" * 129, "2ND"]


@pytest.mark.parametrize("source", ["view", "header"])
@pytest.mark.parametrize("alias", HIDDEN_NAMES)
def test_an_alias_the_corpus_leaves_out_still_rules_out_a_view_or_header_enumeration(alias, source):
    bv = make_view()
    bv.define_user_type("KIND", bn.Type.enumeration(None, [(alias, 5), ("A_ONE", 5), ("A_SIX", 6)], 4))
    state = State().with_headers(["KIND"]) if source == "header" else State()
    func = add_function(bv, 0x401000, [mov("ecx", 5), mov("ecx", 6)])
    sources = adapter.name_sources(bv, Options(bundled_sets="none", type_libraries=False), adapter.view_info(bv),
                                   state)
    assert {c.name for c in sources.corpus.constants} == {"A_ONE", "A_SIX"}  # the alias is never offered
    assert sources.refs[f"{source}:KIND"] == adapter.EnumRef("KIND", 4, "", ("KIND",), frozenset({5}))
    family = sources.corpus.families[f"{source}:KIND"]
    targets, _ = adapter.scan_functions(bv, [func], 5)
    outcome, state = apply(bv, targets, candidate=Candidate("A_ONE", 5, family, source), refs=sources.refs,
                           state=state)
    assert outcome.enum_types == ("KIND_DEFINES_32",) == outcome.changed_types and outcome.applied
    assert [(m.name, m.value) for m in bv.get_type_by_name("KIND_DEFINES_32").members] == [("A_ONE", 5)]
    assert func.get_int_display_type_and_typeid(0x401000, 5, 1) == (ENUM, bv.get_type_id("KIND_DEFINES_32"))
    assert state.equates[0].key == "A_ONE@KIND_DEFINES_32"
    assert [(m.name, m.value) for m in bv.get_type_by_name("KIND").members] == [(alias, 5), ("A_ONE", 5),
                                                                                ("A_SIX", 6)]  # unchanged
    # a value no other member holds is still shown through the enumeration itself
    targets, _ = adapter.scan_functions(bv, [func], 6)
    six, _state = apply(bv, targets, candidate=Candidate("A_SIX", 6, family, source), refs=sources.refs, state=state)
    assert six.enum_types == ("KIND",) and not six.changed_types
    assert func.get_int_display_type_and_typeid(address_of(func, 1), 6, 1) == (ENUM, bv.get_type_id("KIND"))


@pytest.mark.parametrize("alias", HIDDEN_NAMES)
def test_an_alias_the_corpus_leaves_out_still_rules_out_a_type_library_enumeration(alias):
    bv = make_view()
    bv.add_type_library(bn.TypeLibrary("user32.dll", {"MSG_KIND": bn.Type.enumeration(
        None, [(alias, 5), ("KIND_FIVE", 5), ("KIND_SIX", 6)], 4)}))
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    assert {c.name for c in sources.corpus.constants} == {"KIND_FIVE", "KIND_SIX"}
    assert sources.refs["typelib:user32.dll:MSG_KIND"].aliased == frozenset({5})
    candidate = Candidate("KIND_FIVE", 5, sources.corpus.families["typelib:user32.dll:MSG_KIND"], "typelib")
    targets, _ = adapter.scan_functions(bv, [func], 5)
    outcome, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)
    assert outcome.enum_types == ("MSG_KIND_DEFINES_32",) == outcome.changed_types and outcome.applied
    assert [(m.name, m.value) for m in bv.get_type_by_name("MSG_KIND_DEFINES_32").members] == [("KIND_FIVE", 5)]
    assert not bv._library_types and not [m for m in bv.mutations if m[0] == "import"]  # nothing imported


def test_aliases_are_taken_at_the_width_of_the_enumeration():
    """Members are compared as Binary Ninja's display compares them: by their value at the enumeration's width."""
    bv = make_view()
    bv.define_user_type("BYTES", bn.Type.enumeration(None, [("LOW_FIVE", 0x105), ("FIVE", 5), ("SEVEN", 7),
                                                            ("SEVEN", 7)], 1))
    bv.define_user_type("AUTO", bn.Type.enumeration(None, [("A_ZERO", 0), "A_ONE", ("A_ALSO_ONE", 1)], 4))
    _corpus, refs = adapter.view_enum_source(bv)
    assert refs["view:BYTES"].aliased == frozenset({5})  # 0x105 is 5 in one byte; one name twice is no alias
    assert refs["view:AUTO"].aliased == frozenset({1})  # an auto-numbered member has the value C gives it
    assert adapter._aliases(3, [("A", 1), ("B", 1)]) == frozenset()  # no operand has 3 bytes


def test_enum_refs_keep_their_aliases_as_a_frozen_set():
    ref = adapter.EnumRef("E", 4, aliased={1, 2})
    assert ref.aliased == frozenset({1, 2}) and isinstance(ref.aliased, frozenset) and hash(ref)
    assert adapter.EnumRef("E", 4).aliased == frozenset() and adapter.EnumRef("E", 4).path == ("E",)


def test_an_imported_type_library_enumeration_with_an_alias_is_refused(monkeypatch):
    """The index is checked again on the type the import gave the view: an alias there is reported, not used."""
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {"KEYS": bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)],
                                                                      8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, sources.corpus.families["typelib:advapi32.dll:KEYS"],
                          "typelib")
    imported = (("KEYS",), 8, (("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002), ("KEY$LM", 0xFFFFFFFF80000002)),
                "fake-type-0099")
    monkeypatch.setattr(adapter, "import_library_enum", lambda _bv, ref: imported)
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    with pytest.raises(adapter.CommandRefused, match="KEYS as imported from advapi32.dll holds the value of "
                                                     "HKEY_LOCAL_MACHINE under another name too, so it could show that "
                                                     "name, so the import was undone; nothing was changed"):
        apply(bv, found, candidate=candidate, refs=sources.refs)
    assert not bv._displays and bv.reverted == 1 and adapter.STATE_KEY not in bv._metadata


def test_a_cached_type_library_index_of_another_shape_is_built_again():
    """An index an earlier load of the plugin left in the session has no alias information: it is not reused."""
    bv = make_view()
    bv.add_type_library(bn.TypeLibrary("user32.dll", {"MSG_KIND": bn.Type.enumeration(
        None, [("KIND$FIRST", 5), ("KIND_FIVE", 5)], 4)}))
    for stale in ((("user32.dll",), "corpus", {}), (("user32.dll",), adapter.corpus_mod.empty(), {"x": ("MSG_KIND", 4)}),
                  (("user32.dll",), adapter.corpus_mod.empty(), []), "junk"):
        bv.session_data[adapter.TYPELIB_CACHE_KEY] = stale
        corpus, refs = adapter.typelib_source(bv)
        assert {c.name for c in corpus.constants} == {"KIND_FIVE"}
        assert refs["typelib:user32.dll:MSG_KIND"].aliased == frozenset({5})
        assert bv.session_data[adapter.TYPELIB_CACHE_KEY] == (("user32.dll",), corpus, refs)
    again = adapter.typelib_source(bv)
    assert again[0] is corpus and again[1] is refs  # an index of this shape is reused


# --------------------------------------------------------------------------- hostile names, cancellation, IL constants


@pytest.mark.parametrize("suffix", ["²", "①", "١", "２", "9" * 5000])
def test_a_type_name_with_other_digits_never_empties_the_view_or_library_index(suffix):
    bv = make_view()
    bv.define_user_type("GOOD", bn.Type.enumeration(None, [("GOOD_A", 1)], 4))
    bv.define_user_type("EVIL_DEFINES_32_" + suffix, bn.Type.enumeration(None, [("EVIL_A", 2)], 4))
    corpus, refs = adapter.view_enum_source(bv)
    assert {c.name for c in corpus.constants} == {"GOOD_A", "EVIL_A"} and len(refs) == 2
    lib = bn.TypeLibrary("evil.dll", {"GOOD": bn.Type.enumeration(None, [("GOOD_B", 1)], 4),
                                      "EVIL_DEFINES_32_" + suffix: bn.Type.enumeration(None, [("EVIL_B", 2)], 4)})
    corpus, refs = adapter.typelib_source(make_view_with(lib))
    assert {c.name for c in corpus.constants} == {"GOOD_B", "EVIL_B"} and len(refs) == 2


def test_live_status_polls_across_the_equates_of_a_scan():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    _outcome, state = apply(bv, targets)
    (equate,) = state.equates
    assert adapter.live_status(bv, equate, lambda: True) == (1, 0)  # one site: no check within this equate alone
    with pytest.raises(AnalysisCancelled):
        adapter.live_status(bv, equate, lambda: True, 255)  # the 256th site of the whole scan is checked


def test_define_enums_stops_binary_ninjas_batch_when_cancelled(monkeypatch):
    bv = make_view()
    plans = [EnumPlan(f"F{i}_DEFINES_32", 4, ((f"F{i}_A", 1),), True) for i in range(3)]
    answers = []

    def batch(types, progress_func):  # as Binary Ninja: a callback that answers False stops the batch
        for index, (name, type_obj) in enumerate(types):
            bv.define_user_type(name, type_obj)
            answers.append(progress_func(index + 1, len(types)))
            if not answers[-1]:
                break

    monkeypatch.setattr(bv, "define_user_types", batch)
    reads = []

    def cancelled():
        reads.append(1)
        return len(reads) > 2

    with pytest.raises(AnalysisCancelled):
        adapter.define_enums(bv, plans, None, cancelled)
    assert answers == [True, False]
    fresh = make_view()
    with pytest.raises(AnalysisCancelled):
        adapter.define_enums(fresh, plans, None, lambda: True)  # before any type is built
    assert not fresh.user_types
    lone = make_view()
    with pytest.raises(AnalysisCancelled):
        adapter.define_enums(lone, plans[:1], None, lambda: True)
    ids = adapter.define_enums(lone, plans[:1], None, lambda: False)
    assert {name: read.type_id for name, read in ids.items()} == {"F0_DEFINES_32": lone.get_type_id("F0_DEFINES_32")}
    # what was done, as read back: created, with its one member added
    assert ids["F0_DEFINES_32"] == adapter.DefinedEnum(lone.get_type_id("F0_DEFINES_32"), 1, True, plans[0].added)
    assert ids["F0_DEFINES_32"].changed


def test_sites_at_counts_the_il_constants_without_an_operand():
    bv, func = view_with_call()
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, address_of(func, 2), loose)
    assert count == 1 and loose.counts == Counter({(0, 4): 1}) and not loose.capped and found
    assert adapter.sites_at(bv, address_of(func, 2)) == (found, 1)  # the record is optional


def test_sites_at_counts_every_il_constant_without_an_operand_within_its_caps():
    """An HLIL array initializer can hold more than 4096 operand-less constants; within the scan caps
    (16 statements, 64 lines of each, 512 tokens of a line) each one is counted and the count is exact."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    lines = [loose_constants(0x80000002, 4, MAX_TOKENS) for _ in range(8)]  # 4096 of the value
    lines.append(loose_constants(0xFFFFFFFF80000002, 8, 300) + loose_constants(0x18, 4, MAX_TOKENS - 300))
    lines.append(loose_constants(-1, 4, 5))  # a signed token value is counted as its unsigned 64-bit number
    hlil_statement(func, 0x401000, lines)
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, 0x401000, loose)
    assert [(item.site.value, item.origin) for item in found] == [(0x80000002, "disassembly")]
    assert count == 8 * MAX_TOKENS + MAX_TOKENS + 5 == sum(loose.counts.values())
    assert loose.counts == Counter({(0x80000002, 4): 8 * MAX_TOKENS, (0xFFFFFFFF80000002, 8): 300,
                                    (0x18, 4): MAX_TOKENS - 300, ((1 << 64) - 1, 4): 5})
    assert not loose.capped  # a line of exactly MAX_TOKENS tokens is read whole
    # exact, not cut at 4096 (the 8-byte copies are the sign extension of the 4-byte value, so both hold it)
    assert count_same_value(loose.counts, 0x80000002, 4) == count_same_value(loose.counts, 0xFFFFFFFF80000002, 8) \
        == 8 * MAX_TOKENS + 300 > 4096
    assert count_same_value(loose.counts, 0x18, 4) == MAX_TOKENS - 300
    assert count_same_value(loose.counts, -1, 4) == 5


def test_sites_at_says_when_its_caps_cut_the_count():
    """70 lines of 512 loose copies plus 100 more tokens on the first line: 64 lines of 512 are read, and the
    record says the count is a lower bound."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    lines = [loose_constants(0x80000002, 4, MAX_TOKENS) for _ in range(70)]
    lines[0] = lines[0] + loose_constants(0x80000002, 4, 100)
    hlil_statement(func, 0x401000, lines)
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, 0x401000, loose)
    assert found and count == adapter.MAX_LINES_PER_HLIL * MAX_TOKENS == 32768 < 70 * MAX_TOKENS + 100
    assert loose.capped and count_same_value(loose.counts, 0x80000002, 4) == 32768


def test_the_readme_states_the_scan_caps_of_the_not_displayable_count():
    readme = " ".join((Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8").split())
    assert (f"It reads the High Level IL of at most {adapter.MAX_LLILS} Low Level IL instructions there, at most "
            f"{adapter.MAX_HLILS} statements in all, {adapter.MAX_LINES_PER_HLIL} lines of each statement and "
            f"{MAX_TOKENS} tokens of a line, and the count reads \"at least\" when a limit left something out or a "
            "part of the IL could not be read.") in readme


def test_the_readme_states_the_alias_rule_the_adapter_follows():
    readme = " ".join((Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8").split())
    assert ("use that enumeration when its width fits and no other member of it has the same value; otherwise the "
            "family enumeration is used. Every member counts here, also one whose name is not a C identifier of at "
            f"most {adapter.corpus_mod.MAX_NAME} characters and so is never offered.") in readme
    # the check again covers view and header enumerations too (see test_a_view_enumeration_changed_since_the_index_*)
    assert ("The enumeration is checked on the type itself, by its type id (a type-library one once it is imported): "
            "when it is no longer there or cannot be read, when it does not hold the name at the operand's width, or "
            "when another member of it has that value too, nothing is applied for it and the report says so.") in readme
    # when: on the one read of it the command decides on (see test_the_chosen_enumeration_is_read_once_*)
    assert ("How the chosen enumeration stands to the name is read once, after the operands of its width (or before "
            "them, when an operand of another width read earlier shows it), and that one read decides every operand "
            "and whether the enumeration is used.") in readme
    # a family enumeration is extended only under the same rule, judged on every member, with its members unchanged:
    # the one list of conditions, written the same way where Name Constant and where an import extends one
    conditions = ", ".join(policy.EXTENSION_CONDITIONS[:-1]) + ", and " + policy.EXTENSION_CONDITIONS[-1]
    assert (f"An enumeration of that name is extended with the new member only when it has the operand's width, "
            f"{conditions} (with the one name of Name Constant...: no member of another name holds its value; every "
            "member counts, also one whose name is never offered), so its other members stay exactly as they are and "
            "the value shows the chosen name.") in readme
    assert (f"is extended, by appending the names it lacks to it as the view holds it (its members keep exactly the "
            f"values they store), only when {conditions};") in readme
    # the writer appends on the core side, on a fresh read (test_an_extension_keeps_every_stored_member_value_exactly,
    # test_a_user_edit_while_the_operands_are_read_is_kept)
    assert ("The new member is appended to the enumeration as the view holds it when the change is made, after the "
            "enumeration is checked again on that read and on the copy the member is appended to (every fact this rule "
            "decides on, its width, its signedness and its members, is read from both, and when the two disagree the "
            "enumeration is left as it is): the values its members store stay exactly as they are") in readme
    # an operand the extension makes show the name counts as already, whatever Replace says
    assert ("(its display is then left as it is, and it is not counted as kept, whether or not Replace existing "
            "constant displays is ticked)") in readme
    assert ("The command adds the name to that enumeration when another operand is to change at that width, or for "
            "such an operand alone when Replace existing constant displays is ticked or the enumeration is the one of "
            "a recorded equate; otherwise nothing changes at that width and the operand is kept as it is.") in readme
    # whose display is the plugin's, and which display is kept to put back
    # (test_a_display_the_user_set_is_not_taken_for_one_this_plugin_set)
    assert ("A display is one this plugin set when the record holds the operand, in that function, under a name whose "
            "enumeration is the one the display shows (by its type id)") in readme
    assert ("the display that name kept for it to put back carries over only while the operand shows that name's "
            "enumeration; otherwise the display the operand has is the one kept.") in readme
    # an enumeration whose type id is not known is never taken for a missing one, and the type id of a record of an
    # earlier version is the one its operands' displays show holding the name, never the type that has its name now
    # (test_an_older_record_whose_enumeration_cannot_be_looked_up_keeps_its_equate_recorded, and in test_invariants
    # test_a_type_id_found_by_the_name_of_a_format_1_record_is_taken_only_when_a_display_shows_it)
    assert ("one whose type id is not known (see above) is never taken for a missing one, so its count reads \"at "
            "least 0\".") in readme
    assert ("When the type id of the name's enumeration is not known (a record of an earlier version whose operands' "
            "displays do not tell it, see Show Equates Table), nothing is changed and the name stays recorded with "
            "every operand.") in readme
    assert ("its type id is the one of the enumeration its operands' displays show holding the name alone for their "
            "value, also after a rename (the type that has the recorded name now is never taken for it).") in readme
    # a rename keeps the type id (test_a_renamed_enumeration_keeps_its_equates_by_type_id)
    assert ("A name is tied to its enumeration by the type id the displays point to, which a rename keeps") in readme
    assert ("A type-library enumeration that the view already holds (imported before, and perhaps edited since) is used "
            "as the view holds it and not imported again") in readme
    # name stability: no planner gives an enumeration of the view a new name for a value it holds (type_lookup and
    # plan_family_enum / plan_import), and a name Binary Ninja cannot look up is skipped, never replaced
    assert ("Neither Name Constant... nor Import #define Constants from Header... ever adds a member to an enumeration "
            "of the view under a new name with a value one of its members already holds, so every name an operand "
            "shows now, including those of recorded equates, keeps showing.") in readme
    assert "or Binary Ninja cannot look the name up (the type there, if any, is left unchanged)" in readme
    assert ("none of the names it does not hold yet has a value one of its members already holds; otherwise the next "
            "free name") in readme


def _one_constant_statement():
    """An HLIL statement at 0x401000 of one line holding one operand-less constant 2."""
    return bn.HighLevelILInstruction(OP.HLIL_ASSIGN, (), address=0x401000,
                                     lines=[bn.DisassemblyTextLine(loose_constants(2, 4, 1), 0x401000)])


@pytest.mark.parametrize("shape", ["lines", "tokens", "statements", "expressions", "llils"])
def test_sites_at_flags_each_of_its_caps(shape):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    if shape == "lines":  # one line more than a statement is read for
        hlil_statement(func, 0x401000, [loose_constants(2, 4, 1)] * (adapter.MAX_LINES_PER_HLIL + 1))
        expected = adapter.MAX_LINES_PER_HLIL
    elif shape == "tokens":  # one token more than a line is read for
        hlil_statement(func, 0x401000, [loose_constants(2, 4, MAX_TOKENS + 1)])
        expected = MAX_TOKENS
    elif shape == "llils":  # one LLIL instruction more than are read, each lifting to its own statement
        func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, [_one_constant_statement()])
                                     for _ in range(adapter.MAX_LLILS + 1)]
        expected = adapter.MAX_LLILS
    else:  # one statement more than are read, or more expressions of one LLIL instruction than are merged
        count = adapter.MAX_HLILS + 1 if shape == "statements" else 4 * adapter.MAX_HLILS + 1
        func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, [_one_constant_statement()
                                                                         for _ in range(count)])]
        expected = adapter.MAX_HLILS
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, 0x401000, loose)
    assert loose.capped and count == expected == loose.counts[(2, 4)]
    assert adapter.sites_at(bv, 0x401000) == (found, count)  # without the record, the same answer


def test_sites_at_at_its_caps_is_not_flagged():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    hlil_statement(func, 0x401000, [loose_constants(2, 4, MAX_TOKENS)] * adapter.MAX_LINES_PER_HLIL)
    # every statement Binary Ninja renders has a text line with a token (one without a number here); a statement
    # with no line, or a line with no token, could not be read, which would make the count a lower bound
    func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, [bn.HighLevelILInstruction(
        OP.HLIL_ASSIGN, (), address=0x401000, lines=[bn.DisassemblyTextLine([token(TT.KeywordToken, "return")],
                                                                           0x401000)])
        for _ in range(adapter.MAX_HLILS - 1)])]
    loose = adapter.LooseConstants()
    _found, count = adapter.sites_at(bv, 0x401000, loose)
    assert count == adapter.MAX_LINES_PER_HLIL * MAX_TOKENS and not loose.capped


class _UnreadableLines(bn.HighLevelILInstruction):
    """An HLIL statement whose lines Binary Ninja cannot give."""

    @property
    def lines(self):
        raise RuntimeError("no lines")


class _UnreadableHlils(bn.LowLevelILInstruction):
    """An LLIL instruction whose HLIL Binary Ninja cannot give."""

    @property
    def hlils(self):
        raise RuntimeError("no HLIL")


class _UnreadableLine:
    """A line whose tokens cannot be read."""

    @property
    def tokens(self):
        raise RuntimeError("no tokens")


class _MalformedToken:
    type = "integer"  # not a token type number: the token cannot be read


def _statement_of(*lines):
    return bn.HighLevelILInstruction(OP.HLIL_ASSIGN, (), address=0x401000, lines=list(lines))


@pytest.mark.parametrize("shape", ["statement lines", "line tokens", "a token", "hlils", "llils"])
def test_sites_at_makes_the_count_a_lower_bound_when_a_part_of_the_il_cannot_be_read(shape):
    """Constants in a part of the IL that could not be read are unknown, so the count is "at least", never exact."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    readable = bn.DisassemblyTextLine(loose_constants(2, 4, 1), 0x401000)
    expected = 1
    if shape == "statement lines":
        statements = [_statement_of(readable), _UnreadableLines(OP.HLIL_ASSIGN, (), address=0x401000)]
        func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, statements)]
    elif shape == "line tokens":
        func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, [_statement_of(readable, _UnreadableLine())])]
    elif shape == "a token":
        broken = bn.DisassemblyTextLine(loose_constants(2, 4, 1) + [_MalformedToken()], 0x401000)
        func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, [_statement_of(broken)])]
    elif shape == "hlils":
        func.more_llils[0x401000] = [bn.LowLevelILInstruction(0x401000, [_statement_of(readable)]),
                                     _UnreadableHlils(0x401000)]
    else:
        func.llil_error = RuntimeError("no LLIL")
        expected = 0
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, 0x401000, loose)
    assert loose.capped and count == expected == loose.counts[(2, 4)]
    assert [(item.site.value, item.origin) for item in found] == [(0x80000002, "disassembly")]
    assert adapter.sites_at(bv, 0x401000) == (found, count)


def test_a_line_whose_tokens_all_read_is_not_flagged():
    tokens, cut, unread = adapter._tokens_and_cut(loose_constants(2, 4, 3))
    assert len(tokens) == 3 and not cut and not unread
    tokens, cut, unread = adapter._tokens_and_cut(loose_constants(2, 4, 3) + [_MalformedToken()])
    assert len(tokens) == 3 and unread and not cut  # read in part: a token could not be read
    tokens, cut, unread = adapter._tokens_and_cut(loose_constants(2, 4, MAX_TOKENS) + [_MalformedToken()])
    assert len(tokens) == MAX_TOKENS and cut and not unread  # the malformed token is past the cap: cut by the cap
    # a line Binary Ninja renders has a token: a line without any (or without a token list) could not be read
    assert adapter._tokens_and_cut(None) == ([], False, True) and adapter._tokens_and_cut([]) == ([], False, True)


def test_aarch64_immediates_without_a_size_keep_their_64_bit_value():
    bv = make_view("linux-aarch64", "aarch64", 8)
    wide = mnemonic("mov") + [reg("x0"), sep(), imm(0x100000000, 0, "#0x100000000")]
    func = add_function(bv, 0x401000, [wide, mnemonic("mov") + [reg("w0"), sep(), imm(0x10, 0, "#0x10")]])
    (site,) = adapter.sites_at(bv, 0x401000)[0]
    assert (site.site.value, site.site.width) == (0x100000000, 8)
    assert [item.site.width for item in adapter.sites_at(bv, address_of(func, 1))[0]] == [4]
    assert adapter.scan_functions(bv, [func], 0)[0] == []  # 0x100000000 is not 0 cut to 32 bits


# --------------------------------------------------------------------------- the count complements the sites exactly


def test_sites_at_counts_every_numeric_il_token_that_is_not_offered_as_a_site():
    """An unsymbolized pointer constant (a possible address without an operand index) and an integer with an
    operand index at address zero are offered as no site, so both are counted, and the count is exact."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    hlil_statement(func, 0x401000, [[
        token(TT.PossibleAddressToken, "0x80000002", 0x80000002, 0),
        token(TT.IntegerToken, "0x80000002", 0x80000002, 4, 1, 0),
        token(TT.CodeRelativeAddressToken, "0x80000002", 0x80000002, 8, 1, 0x401000),  # a branch target: neither
        token(TT.PossibleAddressToken, "0x180000002", 0x180000002, 8),  # same low bytes, another value
    ]])
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, 0x401000, loose)
    assert count == 3 == sum(loose.counts.values()) and not loose.capped
    assert count_same_value(loose.counts, 0x80000002, 4) == 2
    assert count_same_value(loose.counts, 0xFFFFFFFF80000002, 8) == 1  # the 4-byte one only: its sign extension
    assert [(item.site.value, item.origin) for item in found] == [(0x80000002, "disassembly")]
    assert adapter.sites_at(bv, 0x401000) == (found, 3)


def test_sites_at_offers_or_counts_each_numeric_il_token_once():
    """Every shape of integer and possible-address token: each is an HLIL site or counted, never both or neither."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 7)])
    shapes = [(kind, operand, address) for kind in (TT.IntegerToken, TT.PossibleAddressToken)
              for operand in (0xFFFFFFFF, 0, 3) for address in (0, 0x401000, 0x400FF0)]
    hlil_statement(func, 0x401000, [[token(kind, "0x7", 7, 4, operand, address) for kind, operand, address in shapes]])
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, 0x401000, loose)
    il_sites = [item for item in found if item.origin == "hlil"]
    expected_sites = {(address, operand) for _kind, operand, address in shapes if operand != 0xFFFFFFFF and address}
    assert {(item.site.address, item.site.operand) for item in il_sites} == expected_sites
    offered = sum(1 for _kind, operand, address in shapes if operand != 0xFFFFFFFF and address)
    assert offered == 8 and count == len(shapes) - offered == 10 and not loose.capped


def test_sites_at_makes_the_count_a_lower_bound_when_a_line_cannot_be_split(monkeypatch):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    hlil_statement(func, 0x401000, [loose_constants(0x80000002, 4, 2)])

    def refuse(*_args):
        raise adapter.ParseError("unusable line")

    monkeypatch.setattr(adapter, "split_il_line", refuse)
    loose = adapter.LooseConstants()
    found, count = adapter.sites_at(bv, 0x401000, loose)
    assert count == 0 and loose.capped and [item.origin for item in found] == ["disassembly"]


# --------------------------------------------------------------------------- the enumeration as it is when it is used


@pytest.mark.parametrize("source", ["view", "header"])
@pytest.mark.parametrize("alias", HIDDEN_NAMES)
def test_a_view_enumeration_that_gained_an_alias_since_the_index_is_not_used(alias, source):
    """The index (EnumRef.aliased) was taken before the type changed: the type as it is now has the last word,
    also for a member whose name the corpus would leave out."""
    bv = make_view()
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("A_ONE", 5), ("A_SIX", 6)], 4))
    state = State().with_headers(["KIND"]) if source == "header" else State()
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    sources = adapter.name_sources(bv, Options(bundled_sets="none", type_libraries=False), adapter.view_info(bv),
                                   state)
    assert sources.refs[f"{source}:KIND"].aliased == frozenset()
    family = sources.corpus.families[f"{source}:KIND"]
    bv.define_user_type("KIND", bn.Type.enumeration(None, [(alias, 5), ("A_ONE", 5), ("A_SIX", 6)], 4))
    targets, _ = adapter.scan_functions(bv, [func], 5)
    outcome, new_state = apply(bv, targets, candidate=Candidate("A_ONE", 5, family, source), refs=sources.refs,
                               state=state)
    assert not outcome.applied and not outcome.enum_types and not bv._displays and new_state.equates == ()
    assert outcome.errors == ("KIND in the view holds the value of A_ONE under another name too, so it could show "
                              "that name; nothing was applied for it",)


def test_a_view_enumeration_that_lost_the_member_or_left_the_view_is_reported():
    bv = make_view()
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("A_ONE", 5)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    sources = adapter.name_sources(bv, Options(bundled_sets="none", type_libraries=False), adapter.view_info(bv),
                                   State())
    candidate = Candidate("A_ONE", 5, sources.corpus.families["view:KIND"], "view")
    targets, _ = adapter.scan_functions(bv, [func], 5)
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("A_ONE", 6)], 4))
    changed, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)
    assert not changed.applied and changed.errors == (
        "KIND in the view does not hold A_ONE as a 32-bit value; nothing was applied for it",)
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("A_ONE", 5)], 8))  # another width
    wider, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)
    assert not wider.applied and "does not hold A_ONE as a 32-bit value" in wider.errors[0]
    del bv.user_types[bn.QualifiedName("KIND")]
    gone, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)
    assert not gone.applied and gone.errors == (
        "the enumeration KIND is no longer in the view; nothing was applied for it",)
    assert not bv._displays and adapter.STATE_KEY not in bv._metadata


@pytest.mark.parametrize("alias", HIDDEN_NAMES)
def test_a_family_enumeration_with_an_alias_the_corpus_leaves_out_is_not_extended(alias):
    """The family enumeration HKEY_DEFINES_32 is judged on its whole member list too."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [(alias, 0x80000002), ("HKEY_X", 1)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets)
    assert outcome.enum_types == ("HKEY_DEFINES_32_2",) and outcome.applied
    assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [(alias, 0x80000002),
                                                                                         ("HKEY_X", 1)]


# --------------------------------------------------------------------------- displays Binary Ninja cannot give


def test_an_operand_whose_display_cannot_be_read_is_kept_and_counted():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    func.display_error = RuntimeError("gated")
    assert adapter.read_display(func, func.arch, 0x401000, 0x80000002, 1).status == adapter.UNREADABLE
    assert not hasattr(adapter, "get_display")  # no reader gives the default display for one it could not read
    outcome, state = apply(bv, targets, overwrite=True)
    assert not outcome.applied and len(outcome.kept) == 2 and not outcome.enum_types
    assert outcome.errors == ("the current display of 2 operands could not be read, so they were left unchanged",)
    assert bv.get_type_by_name("HKEY_DEFINES_32") is None and adapter.STATE_KEY not in bv._metadata
    assert state == State().at_base(bv.image_base)
    one, _state = apply(bv, targets[:1], overwrite=True)
    assert one.errors == ("the current display of 1 operand could not be read, so it was left unchanged",)


def test_live_status_tells_unknown_sites_apart(monkeypatch):
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    _outcome, state = apply(bv, found)
    (equate,) = state.equates
    assert adapter.live_status(bv, equate) == (1, 0)
    func.display_error = RuntimeError("gated")
    assert adapter.live_status(bv, equate) == (0, 1)
    func.display_error = None
    monkeypatch.setattr(bv, "get_functions_containing", lambda address: 1 / 0)
    assert adapter.live_status(bv, equate) == (0, 1)
    monkeypatch.setattr(bv, "get_functions_containing", lambda address: [])
    # one read says no function holds it, while the basic blocks there say one does: that absence is not confirmed,
    # so the site is unknown, never gone
    assert adapter.live_status(bv, equate) == (0, 1)
    monkeypatch.setattr(bv, "get_basic_blocks_at", lambda address: [])
    assert adapter.live_status(bv, equate) == (0, 0)  # both reads agree that no function holds it: it shows nowhere
    monkeypatch.setattr(bv, "get_basic_blocks_at", lambda address: 1 / 0)
    assert adapter.live_status(bv, equate) == (0, 1)  # the second read failed: the absence is not confirmed
    # an equate whose type id is not known (a format-1 record whose enumeration is not found by its name): unknown
    assert adapter.live_status(bv, Equate("X", 1, "X", "NO_SUCH_TYPE", 4, "user", equate.sites)) == (0, 1)


def test_remove_keeps_the_sites_it_cannot_read_recorded():
    bv = make_view()
    first = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    second = add_function(bv, 0x402000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [first, second], HKLM)
    _outcome, state = apply(bv, targets)
    (equate,) = state.equates
    second.display_error = RuntimeError("gated")
    removal = adapter.remove_equate_sites(bv, state, equate.key)
    kept = removal.state
    assert _rendered(removal) == ("1", "at least 0", "1")
    assert [site.address for site in kept.equate(equate.key).sites] == [0x402000]
    assert State.from_json(bv.query_metadata(adapter.STATE_KEY)) == kept
    assert _rendered(adapter.remove_equate_sites(bv, kept, equate.key)) == ("0", "at least 0", "1")  # still unknown: never counted as left
    second.display_error = None
    removal = adapter.remove_equate_sites(bv, kept, equate.key)
    done = removal.state
    assert _rendered(removal) == ("1", "0", "0") and done.equate(equate.key) is None
    assert first.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (0, "")
    again = adapter.remove_equate_sites(bv, done, equate.key)
    assert _rendered(again) == ("0", "0", "0") and again.state == done


# --------------------------------------------------------------------------- what a scan could not read


class _CutLines:
    """A function with a line of more tokens than are read, one with a token that cannot be read, and a whole one."""

    start = 0x600000

    def __init__(self, extra=()):
        self.extra = list(extra)

    @property
    def instructions(self):
        yield mov("ecx", 5) + [token(TT.TextToken, " ")] * MAX_TOKENS, 0x600000
        yield mov("ecx", 5) + [_MalformedToken()], 0x600005
        yield mov("ecx", 5), 0x600010
        yield from self.extra


class _FailsLate(_CutLines):
    """A function whose instructions stop with an error after some lines were read."""

    @property
    def instructions(self):
        yield from super().instructions
        raise RuntimeError("no more basic blocks")


def test_scan_functions_reports_what_it_could_not_read():
    bv = make_view()
    good = add_function(bv, 0x401000, [mov("ecx", 5)])
    gaps = adapter.ScanGaps()
    found, truncated = adapter.scan_functions(bv, [good, _CutLines([(mov("ecx", 5), -5)])], 5, gaps=gaps)
    assert len(found) == 4 and not truncated  # both cut lines still give their first operand
    assert (gaps.functions, gaps.lines) == (0, 3) and gaps  # two cut lines and one with no usable address
    assert gaps.problem() == ("3 instruction lines could be read only in part, so matching operands there were not "
                              "found and not changed")
    late = adapter.ScanGaps()
    found, _ = adapter.scan_functions(bv, [_FailsLate(), good], 5, gaps=late)
    assert len(found) == 1 and (late.functions, late.lines) == (1, 0)  # the function counts once, whole
    assert late.problem() == "1 function could not be read, so matching operands there were not found and not changed"
    both = adapter.ScanGaps(functions=2, lines=1)  # the functions left out whole hold lines that were not counted
    assert both.problem().startswith("2 functions could not be read and at least 1 instruction line could be read only "
                                     "in part")
    ranged = adapter.ScanGaps()
    adapter.scan_functions(bv, [_CutLines()], 5, in_range=lambda address: address >= 0x600010, gaps=ranged)
    assert not ranged and ranged.problem() == ""  # cut lines outside the range do not count
    whole = adapter.ScanGaps()
    assert len(adapter.scan_functions(bv, [good], 5, gaps=whole)[0]) == 1 and not whole


# --------------------------------------------------------------------------- what the name sources could not search


def test_the_name_sources_note_the_enumerations_they_could_not_search(monkeypatch):
    monkeypatch.setattr(adapter.corpus_mod, "MAX_SOURCE_FAMILIES", 2)
    bv = make_view()
    for index in range(3):
        bv.define_user_type(f"V{index}", bn.Type.enumeration(None, [(f"V{index}_A", 1)], 4))
    bv.add_type_library(bn.TypeLibrary("big.dll", {f"L{k}": bn.Type.enumeration(None, [(f"L{k}_A", 1)], 4)
                                                   for k in range(3)}))
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    assert sources.notes == [adapter.cap_note("The view holds"), adapter.cap_note("The type libraries hold")]
    assert "(at most 2 enumerations and 500,000 members)" in sources.notes[0]
    again = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    assert again.notes == sources.notes  # the cached type-library index keeps its note
    monkeypatch.setattr(adapter.corpus_mod, "MAX_SOURCE_FAMILIES", 100)
    small = make_view()
    small.add_type_library(bn.TypeLibrary("small.dll", {"S": bn.Type.enumeration(None, [("S_A", 1)], 4)}))
    assert adapter.name_sources(small, Options(bundled_sets="none"), adapter.view_info(small), State()).notes == []


def test_the_name_sources_note_what_could_not_be_read():
    bv = make_view()
    bv.define_user_type("ODD", bn.Type.enumeration(None, [("ODD_A", 1)], 3))
    bv.add_type_library(bn.TypeLibrary("odd.dll", {"ODD2": bn.Type.enumeration(None, [("ODD_B", 1)], 3),
                                                   "ODD3": bn.Type.enumeration(None, [("ODD_C", 1)], 3)}))
    bv.add_type_library(bn.TypeLibrary("gated.dll", {"E": bn.Type.enumeration(None, [("E_A", 1)], 4)},
                                       license_error=True))
    notes = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State()).notes
    assert notes == ["1 enumeration of the view could not be read, so its names are not listed.",
                     "1 type library could not be read (in whole or in part), so names there may not be listed.",
                     # the library that could not be read holds enumerations that were not counted
                     "at least 2 enumerations of the type libraries could not be read, so their names are not "
                     "listed."]
    bv.types_error = RuntimeError("License is not valid")
    bv.libraries_error = RuntimeError("no libraries")
    notes = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State()).notes
    assert notes == ["The view's enumerations could not be read, so their names are not listed.",
                     "The type libraries could not be read, so their names are not listed."]
    corpus, refs = adapter.view_enum_source(bv)  # the notes are optional
    assert len(corpus) == 0 and refs == {}


# --------------------------------------------------------------------------- an expression inside another one read


def _call_with_loose_argument(address):
    """``f(5)`` as a statement holding a call expression; the 5 carries no operand index."""
    line = bn.DisassemblyTextLine(loose_constants(5, 4, 1), address)
    call_expr = bn.HighLevelILInstruction(OP.HLIL_CALL, (), address=address, lines=[line])
    statement = bn.HighLevelILInstruction(OP.HLIL_ASSIGN, (bn.HighLevelILInstruction(OP.HLIL_VAR, ()), call_expr),
                                          address=address, lines=[line])
    return statement, call_expr


def test_a_constant_of_an_expression_inside_another_one_read_is_counted_once():
    """An LLIL instruction can map to the HLIL statement and to the call inside it: both are read (for their
    sites), but the constant the two lines repeat is counted once, and the count stays exact."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    statement, call_expr = _call_with_loose_argument(0x401000)
    func.llil_at[0x401000] = bn.LowLevelILInstruction(0x401000, [call_expr, statement])
    loose = adapter.LooseConstants()
    _found, count = adapter.sites_at(bv, 0x401000, loose)
    assert count == 1 and loose.counts == Counter({(5, 4): 1}) and not loose.capped
    assert adapter._nested(adapter._hlils_and_cut(func, 0x401000)[0]) == [True, False]  # the call lies inside the statement
    func.llil_at[0x401000] = bn.LowLevelILInstruction(0x401000, [call_expr])  # alone, the call is counted
    assert adapter.sites_at(bv, 0x401000)[1] == 1


class _NoParent(bn.HighLevelILInstruction):
    @property
    def parent(self):
        raise RuntimeError("no parent")


def test_an_expression_whose_place_cannot_be_told_makes_the_count_a_lower_bound(monkeypatch):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    line = bn.DisassemblyTextLine(loose_constants(5, 4, 1), 0x401000)
    unknown = _NoParent(OP.HLIL_ASSIGN, (), address=0x401000, lines=[line])
    func.llil_at[0x401000] = bn.LowLevelILInstruction(0x401000, [unknown])
    loose = adapter.LooseConstants()
    _found, count = adapter.sites_at(bv, 0x401000, loose)
    assert count == 0 and loose.capped  # not counted, so it cannot be counted twice; "at least 0"
    statement, call_expr = _call_with_loose_argument(0x401000)
    func.llil_at[0x401000] = bn.LowLevelILInstruction(0x401000, [call_expr])
    monkeypatch.setattr(adapter, "MAX_PARENT_DEPTH", 0)  # the walk stops before it reaches the top
    loose = adapter.LooseConstants()
    assert adapter.sites_at(bv, 0x401000, loose)[1] == 0 and loose.capped
    assert statement.parent is None and call_expr.parent is statement


def test_a_view_enumeration_that_cannot_be_read_when_it_is_used_is_reported(monkeypatch):
    bv = make_view()
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("A_ONE", 5)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    sources = adapter.name_sources(bv, Options(bundled_sets="none", type_libraries=False), adapter.view_info(bv),
                                   State())
    candidate = Candidate("A_ONE", 5, sources.corpus.families["view:KIND"], "view")
    targets, _ = adapter.scan_functions(bv, [func], 5)
    original = bv.get_type_by_name
    monkeypatch.setattr(bv, "get_type_by_name", lambda name: 1 / 0)
    failed, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)
    assert not failed.applied and failed.errors == (
        "the enumeration KIND could not be read; nothing was applied for it",)
    monkeypatch.setattr(bv, "get_type_by_name", lambda name: bn.Type.int(4) if str(name) == "KIND" else original(name))
    other, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)  # no longer an enumeration
    assert other.errors == ("the enumeration KIND is no longer in the view; nothing was applied for it",)
    odd = bn.Type.enumeration(None, [("A_ONE", 5)], 3)  # Binary Ninja raises for its width
    monkeypatch.setattr(bv, "get_type_by_name", lambda name: odd if str(name) == "KIND" else original(name))
    unread, _state = apply(bv, targets, candidate=candidate, refs=sources.refs)
    assert unread.errors == ("the enumeration KIND could not be read; nothing was applied for it",)
    assert not bv._displays and adapter.STATE_KEY not in bv._metadata


# --------------------------------------------------------------------------- name stability and exact counts


class _NoRanges:
    """A function whose address ranges Binary Ninja cannot give."""

    start = 0x700000

    @property
    def address_ranges(self):
        raise RuntimeError("no basic blocks")


def _failing_functions(*listed):
    """A ``BinaryView.functions`` that gives ``listed`` and then fails, as a list Binary Ninja cannot give in full."""

    def functions(_self):
        def gen():
            yield from listed
            raise RuntimeError("the function list is gone")
        return gen()

    return property(functions)


def display_of(func, address, value, operand):
    return func.get_int_display_type_and_typeid(address, value, operand)


def test_type_lookup_skips_a_name_it_cannot_read_and_types_it_may_not_rewrite(monkeypatch):
    bv = make_view()
    bv.define_user_type("S_DEFINES_32", bn.Type.enumeration(None, [("S_MINUS", -1)], 4, True))
    lookup = adapter.type_lookup(bv)
    assert lookup("S_DEFINES_32") == adapter.TypeInfo(False)  # signed: Binary Ninja gives its members negative
    monkeypatch.setattr(bv, "get_type_by_name", lambda name: 1 / 0)
    assert lookup("ANY_DEFINES_32") == adapter.TypeInfo(False)  # unreadable: skipped, never taken for a free name
    assert any("could not be looked up, so it is left unchanged" in text for _l, text, _g in bn.LOG)


def test_an_unreadable_family_name_is_skipped_and_the_type_there_left_unchanged(monkeypatch):
    """One get_type_by_name failure must not make define_user_type replace the user's enumeration."""
    bv = make_view()
    mine = bn.Type.enumeration(None, [("MY_OWN", 0x80000002), ("MY_OTHER", 0x80000002)], 4)
    bv.define_user_type("HKEY_DEFINES_32", mine)
    original = bv.get_type_by_name

    def flaky(name):
        if str(bn.QualifiedName(name)) == "HKEY_DEFINES_32":
            raise RuntimeError("core error")
        return original(name)

    monkeypatch.setattr(bv, "get_type_by_name", flaky)
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets)
    assert outcome.enum_types == ("HKEY_DEFINES_32_2",) and outcome.changed_types == ("HKEY_DEFINES_32_2",)
    assert outcome.applied and not outcome.errors
    assert bv.user_types[bn.QualifiedName("HKEY_DEFINES_32")] is mine
    assert display_of(func, 0x401000, 0x80000002, 1) == (ENUM, bv.get_type_id("HKEY_DEFINES_32_2"))
    # the header importer skips it the same way
    from symbolic_constants.core.defines import parse_defines
    from symbolic_constants.core.enumplan import plan_import
    (plan,) = plan_import(adapter.type_lookup(bv), parse_defines(b"#define HKEY_X 7\n", "LLP64"), 4)
    assert plan.type_name == "HKEY_DEFINES_32_2" and plan.added == (("HKEY_X", 7),)


def test_functions_in_range_and_all_functions_record_what_they_could_not_read(monkeypatch):
    bv = make_view()
    first = add_function(bv, 0x401000, [mov("ecx", 1), mov("ecx", 2)])
    bv._functions[_NoRanges.start] = _NoRanges()
    gaps = adapter.ScanGaps()

    def in_range(*args):
        return [facts.function for facts in adapter.functions_in_range(bv, *args)]

    assert in_range(0x400000, 0x400000, None, gaps) == [first]
    assert (gaps.functions, gaps.lines, gaps.listing) == (1, 0, False) and gaps
    assert gaps.what() == "1 function could not be read"
    assert in_range(0x400000, 0x400000) == [first]  # without gaps: the same functions
    monkeypatch.setattr(bn.BinaryView, "functions", _failing_functions(first))
    listed = adapter.ScanGaps()
    assert adapter.all_functions(bv, listed) == [first] and listed.listing and listed.functions == 0
    assert listed.problem() == ("the list of functions could not be read in full, so matching operands there were not "
                                "found and not changed")
    ranged = adapter.ScanGaps()
    assert in_range(0x401000, 4, None, ranged) == [first] and ranged.listing
    monkeypatch.setattr(bn.BinaryView, "functions", property(lambda _self: 1 / 0))
    nothing = adapter.ScanGaps()
    assert adapter.all_functions(bv, nothing) == [] and nothing.listing
    assert adapter.all_functions(bv) == []
    every = adapter.ScanGaps(functions=2, lines=1, listing=True)  # the list broke off: every count is a lower bound
    assert every.what() == ("the list of functions could not be read in full, at least 2 functions could not be read "
                            "and at least 1 instruction line could be read only in part")


def test_live_status_counts_the_name_the_enumeration_shows_not_only_its_type_id(monkeypatch):
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    _outcome, state = apply(bv, found)
    (equate,) = state.equates
    assert adapter.live_status(bv, equate) == (1, 0)
    # the enumeration gains another member of the value: the display may show that name, so it is unknown
    bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002), ("MY_ALIAS", 0xFFFFFFFF80000002)], 8))
    assert adapter.live_status(bv, equate) == (0, 1)
    # it no longer holds the name with that value: the operand shows something else
    bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 1)], 8))
    assert adapter.live_status(bv, equate) == (0, 0)
    bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 4))
    assert adapter.live_status(bv, equate) == (0, 1)  # another width: which member shows cannot be told
    bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8))
    assert adapter.live_status(bv, equate) == (1, 0)
    monkeypatch.setattr(bv, "get_type_by_name", lambda name: 1 / 0)
    assert adapter.live_status(bv, equate) == (0, 1)  # the enumeration cannot be read


def test_already_counts_only_operands_whose_enumeration_shows_the_name():
    """The type-library index is kept for the session; the view's copy of the type can gain an alias since."""
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {"PREDEFINED_KEYS": bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002,
                          sources.corpus.families["typelib:advapi32.dll:PREDEFINED_KEYS"], "typelib")
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    first, state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert len(first.applied) == 1
    again, _ = apply(bv, found, candidate=candidate, refs=sources.refs, state=state)
    assert len(again.already) == 1 and not again.applied and not again.kept
    bv.define_user_type("PREDEFINED_KEYS", bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002), ("MY_ALIAS", 0xFFFFFFFF80000002)], 8))
    stale, _ = apply(bv, found, candidate=candidate, refs=sources.refs, state=state)
    assert not stale.already and not stale.applied and len(stale.kept) == 1
    assert any("under another name too" in error for error in stale.errors)


def test_every_target_is_counted_once_when_nothing_could_be_applied():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    for index in range(1, 17):
        name = "HKEY_DEFINES_32" + ("" if index == 1 else f"_{index}")
        bv.define_user_type(name, bn.Type.structure_type(4, name))
    outcome, state = apply(bv, targets)
    assert not outcome.applied and not outcome.already and len(outcome.kept) == 2
    assert outcome.errors == ("no free enumeration name for family HKEY at 32 bits (HKEY_DEFINES_32 to "
                              "HKEY_DEFINES_32_16 are taken); nothing was applied for it",)
    assert not bv._displays and adapter.STATE_KEY not in bv._metadata and not state.equates
    lib = bn.TypeLibrary("advapi32.dll", {"KEYS": bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE",
                                                                              0xFFFFFFFF80000002)], 8)})
    failed_view = make_failed_view(lib)
    sources = adapter.name_sources(failed_view, Options(bundled_sets="none"), adapter.view_info(failed_view), State())
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, sources.corpus.families["typelib:advapi32.dll:KEYS"],
                          "typelib")
    failed_func = failed_view.functions[0]
    failed, _ = apply(failed_view, adapter.sites_at(failed_view, address_of(failed_func, 1))[0], candidate=candidate,
                      refs=sources.refs)
    assert failed.errors and not failed.applied and len(failed.kept) == 1  # the import failed: kept, not lost


def test_sites_at_says_when_it_could_not_read_the_code(monkeypatch):
    bv, func = view_with_call()
    loose = adapter.LooseConstants()
    assert adapter.sites_at(bv, address_of(func, 2), loose)[1] == 1 and not loose.capped and not loose.unread
    broken = adapter.LooseConstants()
    monkeypatch.setattr(bv, "get_functions_containing", lambda address: 1 / 0)
    assert adapter.sites_at(bv, address_of(func, 2), broken) == ([], 0) and broken.capped and broken.unread
    monkeypatch.undo()
    no_text = adapter.LooseConstants()
    monkeypatch.setattr(bv.arch, "get_instruction_text", lambda data, address: 1 / 0)
    found, count = adapter.sites_at(bv, address_of(func, 2), no_text)
    assert no_text.unread and not no_text.capped and count == 1  # the IL is still read in full
    assert found and all(item.origin == "hlil" for item in found)


def test_an_operand_showing_a_family_enumeration_that_lacks_the_name_is_not_already_showing_it():
    """The plan extends WM_DEFINES_32 with WM_KEYUP: an operand the user showed through it does not show the name."""
    bv = make_view()
    bv.define_user_type("WM_DEFINES_32", bn.Type.enumeration(None, [("WM_CHAR", 0x102)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x101)])
    func.set_int_display_type(0x401000, 0x101, 1, ENUM, enum_display_typeid=bv.get_type_id("WM_DEFINES_32"))
    keyup = Candidate("WM_KEYUP", 0x101, Family("bundled:windows:WM", "WM", "messages", "windows", False, "bundled"),
                      "bundled")
    targets, _ = adapter.scan_functions(bv, [func], 0x101)
    outcome, _state = apply(bv, targets, candidate=keyup)
    assert not outcome.already and ops(outcome.kept) == ((0x401000, 1),) and not outcome.changed_types
    assert [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members] == [("WM_CHAR", 0x102)]
    # with Replace, the enumeration gains the name (0x101 was no value of it), so the operand shows it as it is
    replaced, _state = apply(bv, targets, candidate=keyup, overwrite=True)
    assert ops(replaced.already) == ((0x401000, 1),) and not replaced.applied and not replaced.kept
    assert replaced.changed_types == ("WM_DEFINES_32",)
    assert [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members] == [("WM_CHAR", 0x102),
                                                                                       ("WM_KEYUP", 0x101)]


# --------------------------------------------------------------------------- one invariant on every path


WM_FAMILY = Family("bundled:windows:WM", "WM", "messages", "windows", False, "bundled")


def test_lookup_type_tells_found_absent_and_unreadable_apart(monkeypatch):
    """The one helper every type lookup goes through: a raising call is unreadable, never absent."""
    bv = make_view()
    bv.define_user_type("KIND", bn.Type.enumeration(None, [("A_ONE", 1)], 4))
    bv.define_user_type(bn.QualifiedName(["ns", "Keys"]), bn.Type.enumeration(None, [("K_ONE", 1)], 4))
    type_id = bv.get_type_id("KIND")
    found = adapter.lookup_type(bv, "KIND", "type")
    assert found.status == adapter.FOUND and found.path == ("KIND",) and isinstance(found.type_obj, bn.EnumerationType)
    assert adapter.lookup_type(bv, "KIND", "id") == adapter.TypeRead(adapter.FOUND, ("KIND",), type_id=type_id)
    assert adapter.lookup_type(bv, type_id, "name") == adapter.TypeRead(adapter.FOUND, ("KIND",), type_id=type_id)
    assert adapter.lookup_type(bv, "ns::Keys", "id").path == ("ns", "Keys")  # a stored name: split as a fallback
    assert adapter.lookup_type(bv, ("ns::Keys",), "id").status == adapter.ABSENT  # components: exactly as given
    for asked, want in (("NONE", "type"), ("NONE", "id"), ("fake-type-9999", "name"), ("", "name")):
        assert adapter.lookup_type(bv, asked, want).status == adapter.ABSENT
    original = bv.get_type_id

    def first_path_fails(name):
        if list(bn.QualifiedName(name)) == ["ns::Keys"]:
            raise RuntimeError("core error")
        return original(name)

    monkeypatch.setattr(bv, "get_type_id", first_path_fails)
    # the one-component name could be the type meant: the split one found after it is not taken instead
    assert adapter.lookup_type(bv, "ns::Keys", "id").status == adapter.UNREADABLE
    monkeypatch.setattr(bv, "get_type_id", lambda name: 1 / 0)
    monkeypatch.setattr(bv, "get_type_by_name", lambda name: 1 / 0)
    monkeypatch.setattr(bv, "get_type_name_by_id", lambda type_id: 1 / 0)
    for asked, want in (("KIND", "type"), ("KIND", "id"), (type_id, "name")):
        read = adapter.lookup_type(bv, asked, want)
        assert read.status == adapter.UNREADABLE and "division by zero" in read.error


def _format_1(state):
    """The text format 1 of the record stored for ``state``: no type id, and sites without their function."""
    document = json.loads(state.to_json())
    document["version"] = 1
    for equate in document["equates"]:
        del equate["type_id"]
        equate["sites"] = [site[:6] for site in equate["sites"]]
    return json.dumps(document)


def test_an_older_record_whose_enumeration_cannot_be_looked_up_keeps_its_equate_recorded(monkeypatch):
    """A format-1 record names the enumeration only; its type id is taken from the displays at its sites, each
    enumeration a display shows read by its type id.  A raising get_type_by_id is no missing type: whether the
    enumeration the displays show holds the name cannot be told, so Still shown is "at least 0", and Remove Equate
    changes nothing, counts every operand as unknown and keeps the whole record, so it can be retried.  The type id of
    the name is never asked (a type of that name may be another one now), so a raising get_type_id changes nothing."""
    bv = make_view()
    first = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    second = add_function(bv, 0x402000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [first, second], HKLM)
    _outcome, state = apply(bv, targets)
    (equate,) = state.equates
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    assert equate.type_id == type_id and [site.function for site in equate.sites] == [0x401000, 0x402000]
    bv.store_metadata(adapter.STATE_KEY, _format_1(state))
    stored = bv.query_metadata(adapter.STATE_KEY)
    mutations = len(bv.mutations)
    monkeypatch.setattr(bv, "get_type_id", lambda name: 1 / 0)
    assert adapter.load_state(bv, strict=True).equates[0].type_id == type_id  # the displays tell it
    monkeypatch.setattr(bv, "get_type_by_id", lambda type_id_: 1 / 0)
    older = adapter.load_state(bv, strict=True)
    (legacy,) = older.equates
    assert legacy.type_id == "" and all(site.function is None for site in legacy.sites)
    assert "an enumeration one of its operands shows could not be read" in legacy.untold
    assert adapter.live_status(bv, legacy) == (0, 2)
    removal = adapter.remove_equate_sites(bv, older, legacy.key)
    kept = removal.state
    assert _rendered(removal) == ("0", "at least 0", "2") and kept == older and kept.equate(legacy.key) == legacy
    assert bv.query_metadata(adapter.STATE_KEY) == stored and len(bv.mutations) == mutations  # nothing changed
    assert display_of(first, 0x401000, 0x80000002, 1) == (ENUM, type_id) == display_of(second, 0x402000, 0x80000002, 1)
    assert _rendered(adapter.remove_equate_sites(bv, older, legacy.key)) == ("0", "at least 0", "2")  # unknown, never counted as left
    monkeypatch.undo()
    resolved = adapter.load_state(bv, strict=True)  # looked up by its name once it can be
    assert resolved.equates[0].type_id == type_id
    assert adapter.live_status(bv, resolved.equates[0]) == (2, 0)
    assert _rendered(adapter.remove_equate_sites(bv, resolved, legacy.key)) == ("2", "0", "0")  # retried once it can be read
    # an enumeration no type of the view has the id of (confirmed by its id and its name) shows nowhere: the
    # displays were read and none is it, so the count is an exact zero and the record goes
    bv.remove_metadata(adapter.STATE_KEY)
    gone = Equate(equate.name, equate.value, equate.family, "NO_SUCH_DEFINES_32", 4, "bundled", equate.sites,
                  "fake-type-9999")
    gone_state = State().with_applied(gone, gone.sites)
    assert adapter.live_status(bv, gone) == (0, 0)
    assert _rendered(adapter.remove_equate_sites(bv, gone_state, gone.key)) == ("0", "2", "0")


def test_an_operand_showing_the_family_enumeration_counts_as_already_once_the_command_extends_it():
    """HKEY_DEFINES_32 holds HKEY_CLASSES_ROOT; op0 shows it by hand and op1 has the default display.  op1 makes
    the command add HKEY_LOCAL_MACHINE, so op0 shows the name too: already (its display untouched), never kept,
    with or without Replace."""
    for overwrite in (False, True):
        bv = make_view()
        bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
        func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
        type_id = bv.get_type_id("HKEY_DEFINES_32")
        func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=type_id)
        targets, _ = adapter.scan_functions(bv, [func], HKLM)
        mutations = len(bv.mutations)
        outcome, state = apply(bv, targets, overwrite=overwrite)
        assert ops(outcome.applied) == ((address_of(func, 1), 1),) and ops(outcome.already) == ((0x401000, 1),)
        assert ops(outcome.kept) == () and outcome.errors == () and not outcome.already_count.lower_bound
        assert outcome.changed_types == ("HKEY_DEFINES_32",) == outcome.enum_types
        assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [
            ("HKEY_CLASSES_ROOT", 0x80000000), ("HKEY_LOCAL_MACHINE", 0x80000002)]
        assert display_of(func, 0x401000, 0x80000002, 1) == (ENUM, type_id)
        assert not [m for m in bv.mutations[mutations:] if m[0] == "display" and m[1][2] == 0x401000]
        assert [site.address for site in state.equates[0].sites] == [address_of(func, 1)]


def test_an_operand_showing_one_of_our_family_enumerations_has_it_extended_without_replace():
    """The enumeration is one a recorded equate made: the plugin may change it without Replace, so an operand that
    shows it makes the command add the name, and then counts as already showing it."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000000), mov("edx", 0x80000002)])
    hkcr = Candidate("HKEY_CLASSES_ROOT", 0x80000000, HKEY_FAMILY, "bundled")
    first, _ = adapter.scan_functions(bv, [func], 0x80000000)
    _outcome, state = apply(bv, first, candidate=hkcr)
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    func.set_int_display_type(address_of(func, 1), 0x80000002, 1, ENUM, enum_display_typeid=type_id)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, new_state = apply(bv, targets, state=state)
    assert ops(outcome.already) == ((address_of(func, 1), 1),) and not outcome.applied and not outcome.kept
    assert outcome.changed_types == ("HKEY_DEFINES_32",) and outcome.errors == ()
    assert new_state == state  # nothing was applied, so nothing new is recorded


def test_an_extension_whose_type_id_cannot_be_read_back_reverts_the_whole_command(monkeypatch):
    """A read-back that does not confirm a change is no answer to go on from: the command's undo group reverts the
    extension with every other change, and the reason is the command's message."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=type_id)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    original = bv.get_type_id
    calls = []

    def fails_after_the_first(name):
        calls.append(name)
        if len(calls) > 1:
            raise RuntimeError("core error")
        return original(name)

    monkeypatch.setattr(bv, "get_type_id", fails_after_the_first)
    with pytest.raises(adapter.CommandRefused, match=r"HKEY_DEFINES_32 was defined, but its type id could not be read "
                                                     r"back \(RuntimeError: core error\), so every change was undone"):
        apply(bv, targets)
    assert bv.reverted == 1 and adapter.STATE_KEY not in bv._metadata
    assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [
        ("HKEY_CLASSES_ROOT", 0x80000000)]
    assert display_of(func, 0x401000, 0x80000002, 1) == (ENUM, type_id)
    assert display_of(func, address_of(func, 1), 0x80000002, 1) == (0, "")
    # an empty answer right after the define is no confirmation either (the view gives the type by its name)
    calls.clear()

    def empty_after_the_first(name):
        calls.append(name)
        return original(name) if len(calls) == 1 else ""

    monkeypatch.setattr(bv, "get_type_id", empty_after_the_first)
    with pytest.raises(adapter.CommandRefused, match="Binary Ninja gives a type but no type id for it"):
        apply(bv, targets)
    assert bv.reverted == 2 and [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [
        ("HKEY_CLASSES_ROOT", 0x80000000)]


def test_when_the_chosen_enumeration_s_type_id_cannot_be_read_nothing_changes_at_that_width(monkeypatch):
    bv = make_view()
    mine = bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4)
    bv.define_user_type("HKEY_DEFINES_32", mine)
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    types_before = dict(bv.user_types)
    monkeypatch.setattr(bv, "get_type_id", lambda name: 1 / 0)
    outcome, state = apply(bv, targets, overwrite=True)
    assert not outcome.applied and not outcome.already and len(outcome.kept) == 2 and not outcome.enum_types
    assert outcome.errors == ("the type id of the enumeration HKEY_DEFINES_32 could not be read, so it could not be "
                              "used; nothing was applied for it",)
    assert outcome.already_text == "0"  # each operand was counted by what its own display shows: none shows the name
    assert bv.user_types == types_before and bv.user_types[bn.QualifiedName("HKEY_DEFINES_32")] is mine
    assert not bv._displays and adapter.STATE_KEY not in bv._metadata and not state.equates


SHOWN_UNKNOWN = ("whether 1 operand already shows the name could not be told (its enumeration could not be read, holds "
                 "the value under another name too, or holds the name at another width), so it was left unchanged")


def test_an_operand_whose_enumeration_display_cannot_be_read_is_kept_and_counted(monkeypatch):
    """Whether the enumeration its display shows shows the name cannot be told, so it is neither replaced nor
    recorded, and the already showing count is a lower bound."""
    bv = make_view()
    bv.define_user_type("OTHER", bn.Type.enumeration(None, [("O_TWO", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    other_id = bv.get_type_id("OTHER")
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=other_id)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    original = bv.get_type_by_id
    monkeypatch.setattr(bv, "get_type_by_id", lambda type_id: 1 / 0 if type_id == other_id else original(type_id))
    outcome, state = apply(bv, targets, overwrite=True)
    assert ops(outcome.applied) == ((address_of(func, 1), 1),) and ops(outcome.kept) == ((0x401000, 1),)
    assert outcome.errors == (SHOWN_UNKNOWN,) and outcome.already_text == "at least 0"
    assert "| Already showing it | at least 0 |" in apply_report(outcome, "T")
    assert ", at least 0 already shown, 1 kept" in apply_text(outcome)
    assert display_of(func, 0x401000, 0x80000002, 1) == (ENUM, other_id)
    assert [site.address for site in state.equates[0].sites] == [address_of(func, 1)]


def test_the_name_of_an_enumeration_a_display_shows_is_not_needed_to_decide(monkeypatch):
    """A display points to its enumeration by type id: the enumeration is read by its id, and its name (which a
    failing name lookup would hide) takes no part in any verdict."""
    bv = make_view()
    bv.define_user_type("OTHER", bn.Type.enumeration(None, [("O_TWO", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    other_id = bv.get_type_id("OTHER")
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=other_id)
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    monkeypatch.setattr(bv, "get_type_name_by_id", lambda type_id: 1 / 0)
    kept, _state = apply(bv, targets)  # another display, kept without Replace
    assert ops(kept.applied) == ((address_of(func, 1), 1),) and ops(kept.kept) == ((0x401000, 1),)
    assert kept.errors == () and kept.already_text == "0"
    replaced, _state = apply(bv, targets, overwrite=True, state=_state)
    assert ops(replaced.applied) == ((0x401000, 1),) and ops(replaced.already) == ((address_of(func, 1), 1),)
    assert replaced.errors == ()


def test_operand_verdicts_before_and_after_the_enumeration_is_settled():
    verdict, read = adapter._operand_verdict, adapter._OperandRead
    yes, no = (lambda: True), (lambda: False)
    known = "fake-type-0001"
    shows = read((ENUM, known))
    assert verdict(shows, known, yes, False) == adapter.ALREADY
    assert verdict(shows, known, no, False) == verdict(shows, known, no, True) == adapter.PENDING  # whatever Replace
    assert verdict(shows, known, no, False, known) == adapter.ALREADY  # extended: it shows the name now
    assert verdict(shows, known, no, True, "") == adapter.KEPT  # nothing was made
    hexed = read((HEX, ""))
    assert verdict(hexed, known, no, False) == adapter.KEPT == verdict(hexed, known, no, False, known)
    assert verdict(hexed, known, no, True) == adapter.CHANGE == verdict(hexed, known, no, True, known)
    assert verdict(hexed, known, no, True, "") == adapter.KEPT
    assert verdict(read((0, "")), "", no, False) == adapter.CHANGE
    assert verdict(read((ENUM, "new")), "", no, True, "new") == adapter.ALREADY  # its display is the one made
    assert verdict(read(None, None), known, yes, True) == adapter.KEPT_UNREADABLE
    assert verdict(read((ENUM, "x"), None), known, yes, True, known) == adapter.KEPT_UNREADABLE
    assert verdict(read((ENUM, "x" * 300)), known, no, True) == adapter.KEPT_UNRECORDABLE
    recorded = ("K@E", Site(0x401000, 1, 5, "x86_64"))
    assert verdict(read((ENUM, "x" * 300), True, recorded), known, no, False) == adapter.CHANGE
    assert adapter._standing(make_view(), "", "N", 1, 4).is_absent  # no enumeration yet: it shows nothing


def test_the_chosen_enumeration_is_read_once_per_operand_width_after_the_operands(monkeypatch):
    """Every verdict and every use of the chosen enumeration at a width is decided on one read of how it stands to
    the name, taken after the operands were read; a later read only confirms the displays once they are set."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    order = []
    real_state, real_display = adapter._enum_state, adapter.read_display
    monkeypatch.setattr(adapter, "_enum_state", lambda *args: order.append("enumeration") or real_state(*args))
    monkeypatch.setattr(adapter, "read_display", lambda *args: order.append("display") or real_display(*args))
    outcome, _state = apply(bv, targets)
    assert ops(outcome.applied) == ((0x401000, 1), (0x401005, 1))
    # the two operands, the one read of the enumeration, each display set and read back, then the read back of the
    # enumeration, which must be as it was read when the command decided on it
    assert order == ["display", "display", "enumeration", "display", "display", "enumeration"]


def test_objects_of_functions_that_could_not_be_told_apart_are_counted_by_equality(monkeypatch):
    """Binary Ninja's hash of a function reads its start (and architecture and platform), so a function whose start
    cannot be read is not kept for the command and each object of it is read on its own; its operands are then
    counted once per function by Binary Ninja's equality of a function (it compares handles), and the count is a
    lower bound when even that cannot tell."""
    bv = make_view()
    add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    add_function(bv, 0x402000, [mov("ecx", 0x80000002)])
    unread = adapter.unreadable("the start of a function", "busy")

    def facts(address, kept=False):
        (function,) = bv.get_functions_containing(address)  # a new object of the function each time
        return adapter.FunctionFacts(function, unread, adapter.found(function.arch, "a"),
                                     adapter.found("x86_64", "a"), kept)

    first, again, other = facts(0x401000), facts(0x401000), facts(0x402000)
    assert first.function is not again.function and first.function == again.function
    assert adapter._distinct([first, again]) == (1, False) and adapter._distinct([first, other]) == (2, False)
    assert adapter._distinct([first, again, other, first]) == (2, False)
    kept_one, kept_two = facts(0x401000, True), facts(0x402000, True)
    real_eq = bn.Function.__eq__
    monkeypatch.setattr(bn.Function, "__eq__", lambda self, value: 1 / 0)  # Binary Ninja cannot compare them
    assert adapter._distinct([kept_one, kept_two]) == (2, False)  # the command keeps one read per function
    assert adapter._distinct([first, again]) == (1, True)  # one or two functions: at least one
    assert adapter._distinct([kept_one, again]) == (1, True)
    monkeypatch.setattr(bn.Function, "__eq__", real_eq)
    monkeypatch.setattr(adapter, "_MAX_COMPARED", 2)  # the reads compared for one operand are bounded
    assert adapter._distinct([first, other, again]) == (2, True)  # the third is not compared: at least 2
    monkeypatch.setattr(adapter, "_MAX_COMPARED", 64)
    # through the count of the problem line: exact while equality tells, at least otherwise
    targets = [adapter.FuncSite(read, Site(0x401000, 1, 0x80000002, "x86_64"), "", "disassembly")
               for read in (first, again)]
    assert render(adapter._targets(targets)[1]) == "1"
    monkeypatch.setattr(bn.Function, "__eq__", lambda self, value: 1 / 0)
    assert render(adapter._targets(targets)[1]) == "at least 1"


def test_an_enumeration_an_operand_of_another_width_showed_first_is_read_once_and_confirmed(monkeypatch):
    """The 4-byte operand shows the 8-byte HKEY_DEFINES_64, so that enumeration is read while the 4-byte operands
    are (it holds the name at another width: whether that operand shows it cannot be told).  The 8-byte operands
    decide on that same read (one answer per command), and once their displays are set it is read back: an edit
    made after the first read refuses the command."""

    def build():
        bv = make_view()
        bv.define_user_type("HKEY_DEFINES_64", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE",
                                                                             0xFFFFFFFF80000002)], 8))
        func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("rdx", 0xFFFFFFFF80000002, 8)])
        func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=bv.get_type_id("HKEY_DEFINES_64"))
        targets, _ = adapter.scan_functions(bv, [func], HKLM)
        return bv, func, targets

    bv, func, targets = build()
    order = []
    real_state, real_display = adapter._enum_state, adapter.read_display
    monkeypatch.setattr(adapter, "_enum_state", lambda *args: order.append("enumeration") or real_state(*args))
    monkeypatch.setattr(adapter, "read_display", lambda *args: order.append("display") or real_display(*args))
    outcome, _state = apply(bv, targets)
    assert ops(outcome.applied) == ((0x401005, 1),) and ops(outcome.kept) == ((0x401000, 1),)
    assert outcome.enum_types == ("HKEY_DEFINES_64",) and outcome.changed_types == ()
    assert outcome.errors == (SHOWN_UNKNOWN,) and outcome.already_text == "at least 0"
    # the 4-byte operand and the one read of HKEY_DEFINES_64 it needs, then the 8-byte operand (decided on that
    # read, not on another one), its display set and read back, and the read back of the enumeration
    assert order == ["display", "enumeration", "display", "display", "enumeration"]
    bv, func, targets = build()
    reads = []

    def edited(*args):
        reads.append(1)
        found = real_state(*args)
        if len(reads) == 2:  # the user added a member after the 4-byte operands were read
            width, members = found.value
            return adapter.found((width, members + (("HKEY_OTHER", 0x80000003),)), found.source)
        return found

    monkeypatch.setattr(adapter, "_enum_state", edited)
    with pytest.raises(adapter.CommandRefused, match="is not as it was when the command decided on it"):
        apply(bv, targets)
    assert bv.reverted == 1 and not bv._metadata.get(adapter.STATE_KEY)
    assert display_of(func, 0x401005, 0xFFFFFFFF80000002, 1)[0] != ENUM


def test_an_enumeration_the_report_counts_through_must_read_back_as_it_was_decided_on(monkeypatch):
    """Once every display is set, each enumeration an operand is counted as showing the name through is read back:
    when it is not exactly as the command read it when it decided (a member the user added since, even one that does
    not change what it shows, or one read differently), the command is refused and every change undone."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    real_state = adapter._enum_state
    reads = []

    def state(*args):
        reads.append(1)
        found = real_state(*args)
        if len(reads) == 2:  # the read back gives one more member than the read the command decided on
            width, members = found.value
            return adapter.found((width, members + (("HKEY_OTHER", 0x80000003),)), found.source)
        return found

    monkeypatch.setattr(adapter, "_enum_state", state)
    with pytest.raises(adapter.CommandRefused, match="is not as it was when the command decided on it once the "
                                                     "displays were set"):
        apply(bv, targets)
    assert bv.reverted == 1 and not bv._displays and adapter.STATE_KEY not in bv._metadata


def make_view_with_enum(type_obj, name="HKEY_DEFINES_32"):
    bv = make_view()
    bv.define_user_type(name, type_obj)
    return bv


#: Members as Binary Ninja stores them: P holds a value wider than the enumeration (it reads back as 7, like S), N
#: a negative one (stored sign-extended to 64 bits, read back as 0xfffffff0).  Reading and defining them again
#: would store other values for P and N.
STORED = [("P", 0x100000007), ("S", 7), ("N", 0xFFFFFFFFFFFFFFF0)]


def test_an_extension_keeps_every_stored_member_value_exactly():
    """The new members are appended to the enumeration as the view holds it (on the core side), never defined
    again from the values read through the API, which Binary Ninja gives converted to the width: by Name Constant
    and by a header import alike."""
    from symbolic_constants.core.defines import parse_defines
    from symbolic_constants.core.enumplan import plan_import

    bv = make_view_with_enum(bn.Type.enumeration(None, [("P", 0x100000007), ("S", 7), ("N", -16)], 4))
    assert bv.get_type_by_name("HKEY_DEFINES_32")._members == STORED
    assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [
        ("P", 7), ("S", 7), ("N", 0xFFFFFFF0)]  # as Binary Ninja gives them
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets)
    assert outcome.enum_types == ("HKEY_DEFINES_32",) == outcome.changed_types and outcome.applied
    assert bv.get_type_by_name("HKEY_DEFINES_32")._members == STORED + [("HKEY_LOCAL_MACHINE", 0x80000002)]
    (plan,) = plan_import(adapter.type_lookup(bv), parse_defines(b"#define HKEY_X 0x10\n", "LLP64"), 4)
    assert plan.type_name == "HKEY_DEFINES_32" and plan.added == (("HKEY_X", 0x10),) and plan.existing == 4
    with adapter.undo_group(bv):
        defined = adapter.define_enums(bv, [plan])
    assert defined["HKEY_DEFINES_32"].members == 5
    assert bv.get_type_by_name("HKEY_DEFINES_32")._members == STORED + [("HKEY_LOCAL_MACHINE", 0x80000002),
                                                                         ("HKEY_X", 0x10)]


class _Unconverted(bn.EnumerationType):
    """An enumeration whose members come back unconverted: an answer Binary Ninja never gives."""

    @property
    def members(self):
        return [bn.EnumerationMember(name, value) for name, value in self._members]


def test_an_enumeration_that_gives_member_values_outside_its_width_is_never_extended():
    """Binary Ninja gives every member value converted to the enumeration's width; one that gives another value
    is no answer to plan from, so the type stays as it is and ..._2 is used."""
    for value in (0x100000000, 0xFFFFFFFFFFFFFFFF):  # one past the width, and a value sign-extended to 64 bits
        lookup = adapter.type_lookup(make_view_with_enum(_Unconverted([("V", value)], 4, False)))
        assert lookup("HKEY_DEFINES_32") == adapter.TypeInfo(False)
    bv = make_view_with_enum(_Unconverted(list(STORED), 4, False))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    outcome, _state = apply(bv, targets)
    assert outcome.enum_types == ("HKEY_DEFINES_32_2",) == outcome.changed_types and outcome.applied
    assert bv.get_type_by_name("HKEY_DEFINES_32")._members == STORED


def test_a_header_import_through_the_view_s_lookup_never_adds_an_alias_of_a_value_it_holds():
    """WM_KEYDOWN was applied to 0x100 through WM_DEFINES_32, which also holds a member the corpus never offers.
    With the adapter's own lookup, a header defining WM_KEYFIRST as 0x100 (or a new name for the hidden member's
    value) goes to WM_DEFINES_32_2, so 0x100 keeps showing WM_KEYDOWN; re-imports and new values extend it."""
    from symbolic_constants.core.defines import parse_defines
    from symbolic_constants.core.enumplan import plan_import

    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x100)])
    targets, _ = adapter.scan_functions(bv, [func], 0x100)
    _outcome, state = apply(bv, targets, candidate=Candidate("WM_KEYDOWN", 0x100, WM_FAMILY, "bundled"))
    (equate,) = state.equates
    bv.define_user_type("WM_DEFINES_32", bn.Type.enumeration(None, [("WM_KEYDOWN", 0x100), ("WM$HIDDEN", 0x105)], 4))
    before = [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members]
    for header in (b"#define WM_KEYFIRST 0x100\n#define WM_KEYDOWN 0x100\n#define WM_CHAR 0x102\n",
                   b"#define WM_KEYFIRST 0x100\n", b"#define WM_SHOWN 0x105\n"):
        plans = plan_import(adapter.type_lookup(bv), parse_defines(header, "LLP64"), 4)
        assert [(p.type_name, p.create) for p in plans] == [("WM_DEFINES_32_2", True)]
    adapter.define_enums(bv, plans)
    assert [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members] == before
    assert adapter.live_status(bv, equate) == (1, 0)
    (again,) = plan_import(adapter.type_lookup(bv), parse_defines(b"#define WM_KEYDOWN 0x100\n#define WM_CHAR 0x102\n",
                                                                  "LLP64"), 4)
    assert again.type_name == "WM_DEFINES_32" and again.added == (("WM_CHAR", 0x102),)
    assert again.existing == len(before) and not again.create  # it holds only what it adds, never the members
    adapter.define_enums(bv, [again])
    assert [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members] == before + [("WM_CHAR", 0x102)]
    assert adapter.live_status(bv, equate) == (1, 0)


def test_a_type_library_enumeration_the_view_holds_already_is_used_as_it_is_and_not_imported_again(monkeypatch):
    """The view's copy may have been edited since it was imported; importing it again could redefine it and change
    the names its displays show, so the view's copy is checked and used.  When whether the view holds it cannot
    be read, nothing is imported."""
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {"PREDEFINED_KEYS": bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)], 8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002,
                          sources.corpus.families["typelib:advapi32.dll:PREDEFINED_KEYS"], "typelib")
    edited = bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002), ("MY_OWN", 1)], 8)
    bv.define_user_type("PREDEFINED_KEYS", edited)
    imports = []
    monkeypatch.setattr(adapter, "import_library_enum", lambda *_a: imports.append(1))
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, _state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert outcome.applied and outcome.enum_types == ("PREDEFINED_KEYS",) and not outcome.errors and not imports
    assert bv.user_types[bn.QualifiedName("PREDEFINED_KEYS")] is edited
    assert display_of(func, address_of(func, 1), 0xFFFFFFFF80000002, 1) == (ENUM, bv.get_type_id("PREDEFINED_KEYS"))
    fresh, fresh_func = view_with_call()
    fresh.add_type_library(lib)
    original = fresh.get_type_by_name

    def unreadable(name):
        if str(bn.QualifiedName(name)) == "PREDEFINED_KEYS":
            raise RuntimeError("core error")
        return original(name)

    monkeypatch.setattr(fresh, "get_type_by_name", unreadable)
    unread, _state = apply(fresh, adapter.sites_at(fresh, address_of(fresh_func, 1))[0], candidate=candidate,
                           refs=sources.refs)
    assert not unread.applied and len(unread.kept) == 1 and not imports and not fresh._library_types
    assert unread.errors == ("whether the view holds PREDEFINED_KEYS already could not be read, so it was not imported "
                             "from advapi32.dll; nothing was applied for it",)
    fresh.define_user_type("PREDEFINED_KEYS", bn.Type.structure_type(8, "PREDEFINED_KEYS"))
    monkeypatch.setattr(fresh, "get_type_by_name", original)
    other, _state = apply(fresh, adapter.sites_at(fresh, address_of(fresh_func, 1))[0], candidate=candidate,
                          refs=sources.refs)
    assert not other.applied and not imports and other.errors == (
        "the view holds another type named PREDEFINED_KEYS, so it was not imported from advapi32.dll; nothing was "
        "applied for it",)


# --------------------------------------------------------------------------- one read per fact, records by type id


def _two_function_view():
    """f1 from 0x401000 and f2 from 0x400ff0 both hold ``mov ecx, 0x80000002`` at 0x401000; f1 shows it signed."""
    bv = make_view()
    first = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    second = bv.add_fake_function(0x400FF0, None, [(0x400FF0, mnemonic("nop"), 0x10),
                                                   (0x401000, mov("ecx", 0x80000002), 5)])
    first.set_int_display_type(0x401000, 0x80000002, 1, int(bn.IntegerDisplayType.SignedDecimalDisplayType))
    return bv, first, second


def test_each_function_keeps_its_own_display_to_put_back():
    """Binary Ninja keeps one display per function: the record keeps one site per function, each with the display
    that function had, and Remove Equate puts each one back (the counts are per function display too)."""
    bv, first, second = _two_function_view()
    signed = int(bn.IntegerDisplayType.SignedDecimalDisplayType)
    found, _ = adapter.sites_at(bv, 0x401000)
    outcome, state = apply(bv, found, overwrite=True)
    assert sorted(outcome.applied) == [(0x401000, 1, 0x400FF0), (0x401000, 1, 0x401000)]
    (equate,) = state.equates
    assert sorted((site.function, site.prev_display) for site in equate.sites) == [(0x400FF0, 0), (0x401000, signed)]
    assert adapter.live_status(bv, equate) == (2, 0)
    removal = adapter.remove_equate_sites(bv, state, equate.key)
    _state = removal.state
    assert _rendered(removal) == ("2", "0", "0")
    assert display_of(first, 0x401000, 0x80000002, 1) == (signed, "")
    assert display_of(second, 0x401000, 0x80000002, 1) == (0, "")


def test_fresh_function_objects_of_one_function_are_one_operand():
    """Binary Ninja hands out a new Function object whenever it lists functions; an operand found twice (at the
    cursor and by a scan) through two of them is one target, applied and counted once."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    at_cursor, _ = adapter.sites_at(bv, 0x401000)
    scanned, _ = adapter.scan_functions(bv, adapter.all_functions(bv), HKLM)
    assert at_cursor[0].function is not scanned[0].function and at_cursor[0].key == scanned[0].key
    outcome, state = apply(bv, at_cursor + scanned)
    assert ops(outcome.applied) == ((0x401000, 1),) and state.site_count == 1
    assert display_of(func, 0x401000, 0x80000002, 1) == (ENUM, bv.get_type_id("HKEY_DEFINES_32"))


def test_a_partial_display_answer_is_unknown_never_not_shown(monkeypatch):
    """Binary Ninja reads a display's type and its enumeration's type id separately: an enumeration display without
    a type id is no answer, so the site is unknown (counted "at least", kept recorded), never "no longer shown"."""
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    _outcome, state = apply(bv, found)
    (equate,) = state.equates
    monkeypatch.setattr(bn.Function, "get_int_display_type_and_typeid",
                        lambda self, *args, **kwargs: (bn.IntegerDisplayType.EnumerationDisplayType, ""))
    assert adapter.read_display(func, func.arch, address_of(func, 1), 0xFFFFFFFF80000002, 1).status == \
        adapter.UNREADABLE
    assert adapter.live_status(bv, equate) == (0, 1)
    removal = adapter.remove_equate_sites(bv, state, equate.key)
    kept = removal.state
    assert _rendered(removal) == ("0", "at least 0", "1") and kept.equate(equate.key) == equate


def test_a_renamed_enumeration_keeps_its_equates_by_type_id():
    """A rename keeps the type id the displays point to: the table still counts the operand, names the
    enumeration as it is now, and Remove Equate still restores the operand (the record's name is for reports)."""
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    _outcome, state = apply(bv, found)
    (equate,) = state.equates
    bv.rename_type("HKEY_DEFINES_64", "REGISTRY_ROOTS")
    assert adapter.current_names(bv, state) == {equate.key: "REGISTRY_ROOTS"}
    assert adapter.live_status(bv, equate) == (1, 0)
    assert _rendered(adapter.remove_equate_sites(bv, state, equate.key)) == ("1", "0", "0")
    assert display_of(func, address_of(func, 1), 0xFFFFFFFF80000002, 1) == (0, "")


def test_a_display_the_user_set_is_not_taken_for_one_this_plugin_set():
    """Whether a display is the plugin's is decided from the record alone: an operand the user showed through an
    enumeration a recorded equate uses keeps that display without Replace, and with Replace the display it had is
    the one to put back; an operand the record holds under the enumeration it shows is taken over without Replace,
    and the display that equate kept for it carries over."""
    hexadecimal = int(bn.IntegerDisplayType.UnsignedHexadecimalDisplayType)
    bv = make_view()
    bv.define_user_type("AAA_DEFINES_32", bn.Type.enumeration(None, [("AAA_FIVE", 5)], 4))
    bv.define_user_type("CCC_DEFINES_32", bn.Type.enumeration(None, [("CCC_SIX", 6), ("CCC_FIVE", 5)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 5), mov("edx", 5)])
    aaa, ccc = bv.get_type_id("AAA_DEFINES_32"), bv.get_type_id("CCC_DEFINES_32")
    func.set_int_display_type(0x401000, 5, 1, ENUM, enum_display_typeid=ccc)  # the user's choice
    func.set_int_display_type(0x401005, 5, 1, ENUM, enum_display_typeid=aaa)  # the plugin's, recorded below
    state = adapter.save_state(bv, State().with_applied(
        Equate("AAA_FIVE", 5, "AAA", "AAA_DEFINES_32", 4, "user", (), aaa),
        [Site(0x401000, 1, 5, "x86_64", 0, "", 0x401000), Site(0x401005, 1, 5, "x86_64", hexadecimal, "", 0x401000)]))
    targets, _ = adapter.scan_functions(bv, [func], 5)
    typed = Candidate("BBB_FIVE", 5, Family("user:USER", "USER", "t", "any", False, "user"), "user")
    outcome, after = apply(bv, targets, candidate=typed, state=state)
    assert ops(outcome.applied) == ((0x401005, 1),) and ops(outcome.kept) == ((0x401000, 1),)
    assert display_of(func, 0x401000, 5, 1) == (ENUM, ccc)
    moved = after.equate("BBB_FIVE@USER_DEFINES_32").sites
    assert [(site.address, site.prev_display, site.prev_typeid) for site in moved] == [(0x401005, hexadecimal, "")]
    replaced, final = apply(bv, targets, candidate=typed, overwrite=True, state=after)
    assert ops(replaced.applied) == ((0x401000, 1),)
    recorded = {site.address: (site.prev_display, site.prev_typeid)
                for site in final.equate("BBB_FIVE@USER_DEFINES_32").sites}
    assert recorded[0x401000] == (ENUM, ccc)  # the user's display, not the one AAA_FIVE kept for it


def test_a_user_edit_while_the_operands_are_read_is_kept(monkeypatch):
    """The enumeration is extended as the view holds it when the change is made (checked again on that read), so a
    member the user added while the command read the operands stays."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    original = adapter.read_display
    edits = []

    def edit_while_reading(*args, **kwargs):
        if not edits:
            edits.append(1)
            bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(
                None, [("HKEY_CLASSES_ROOT", 0x80000000), ("HKEY_CURRENT_USER", 0x80000001)], 4))
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter, "read_display", edit_while_reading)
    outcome, _state = apply(bv, targets)
    assert len(outcome.applied) == 2 and outcome.changed_types == ("HKEY_DEFINES_32",)
    assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [
        ("HKEY_CLASSES_ROOT", 0x80000000), ("HKEY_CURRENT_USER", 0x80000001), ("HKEY_LOCAL_MACHINE", 0x80000002)]


def test_an_extension_that_does_not_read_back_as_planned_undoes_the_command(monkeypatch):
    """A change is confirmed by reading it back: when the enumeration read back by its type id lacks the member,
    every change of the command is undone and the command says why."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    monkeypatch.setattr(bn.EnumerationBuilder, "append", lambda self, name, value=None: self)  # appends nothing
    with pytest.raises(adapter.CommandRefused, match=r"HKEY_DEFINES_32 was defined, but read back it is not what was "
                                                     r"defined \(it lacks HKEY_LOCAL_MACHINE = 0x80000002\), so every "
                                                     "change was undone"):
        apply(bv, targets)
    assert bv.reverted == 1 and not bv._displays and adapter.STATE_KEY not in bv._metadata


@pytest.mark.parametrize("damage, why", [
    (lambda members: members[1:], r"its member 1 is HKEY_LOCAL_MACHINE = 0x80000002, not HKEY_CLASSES_ROOT"),
    (lambda members: [(members[0][0], members[0][1] + 0x10)] + members[1:], r"its member 1 is HKEY_CLASSES_ROOT = "
                                                                             r"0x80000010, not HKEY_CLASSES_ROOT"),
    (lambda members: members + [("HKEY_ALIAS", 0x80000002)], r"it holds HKEY_ALIAS = 0x80000002 too"),
], ids=["a member lost", "a value changed", "a member slipped in"])
def test_an_extension_must_read_back_as_exactly_the_members_it_had_and_the_new_one(monkeypatch, damage, why):
    """The read-back of a change confirms the whole enumeration: the members it held on the fresh read right before
    the change, unchanged and in order, then the new one; anything else (a member lost or changed on the way, or one
    that appeared between the two reads) refuses the change, and every change of the command is undone."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    real = bn.EnumerationBuilder.immutable_copy

    def built(self):
        made = real(self)
        made._members = damage(list(made._members))
        return made

    monkeypatch.setattr(bn.EnumerationBuilder, "immutable_copy", built)
    with pytest.raises(adapter.CommandRefused, match=why):
        apply(bv, targets)
    assert bv.reverted == 1 and not bv._displays and adapter.STATE_KEY not in bv._metadata
    assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [("HKEY_CLASSES_ROOT",
                                                                                           0x80000000)]


def test_the_copy_an_extension_starts_from_must_hold_the_members_the_fresh_read_gave(monkeypatch):
    """A copy of the enumeration whose own member list disagrees with the fresh read of the type (two independent
    reads of what the extension starts from) is never extended: nothing is defined at that width."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    real = bn.EnumerationType.mutable_copy

    def copied(self):
        builder = real(self)
        builder._members = builder._members[1:]
        return builder

    monkeypatch.setattr(bn.EnumerationType, "mutable_copy", copied)
    outcome, _state = apply(bv, targets)
    assert not outcome.applied and outcome.errors[0].startswith(
        "HKEY_DEFINES_32 changed while the command ran (a copy of it does not hold the members it was read with)")
    assert [(m.name, m.value) for m in bv.get_type_by_name("HKEY_DEFINES_32").members] == [("HKEY_CLASSES_ROOT",
                                                                                           0x80000000)]


class _UnsignedOnItsOwnRead(bn.EnumerationType):
    """A signed enumeration whose own read of its signedness comes back empty (unsigned), while the copy an extension
    appends to reads it as it is: one read that would permit an extension, which the other one refuses."""

    @property
    def signed(self):
        return False

    @signed.setter
    def signed(self, value):
        self.__dict__["_true_signed"] = value

    def mutable_copy(self):
        return bn.EnumerationBuilder(list(self._members), self._width, self.__dict__["_true_signed"])


def test_an_empty_answer_of_one_read_never_permits_an_extension():
    """Every fact the extension rule decides on comes from two reads that must agree: a signed MY_DEFINES_32 whose own
    read of its signedness comes back empty is not extended by an import (which tells why and changes nothing), and a
    signed family enumeration of Name Constant is not extended either."""
    bv = make_view()
    bv.define_user_type("MY_DEFINES_32", _UnsignedOnItsOwnRead([("MY_OLD", 7)], 4, True))
    plan = EnumPlan("MY_DEFINES_32", 4, (("MY_NEW", 8),), False, existing=1)
    with pytest.raises(adapter.EnumChanged, match=r"\(a copy of it is signed, though it read as unsigned\)"):
        with adapter.collecting(), adapter.undo_group(bv):
            adapter.define_enums(bv, [plan])
    assert [(m.name, m.value) for m in bv.get_type_by_name("MY_DEFINES_32").members] == [("MY_OLD", 7)]
    assert bv.get_type_by_name("MY_DEFINES_32").__dict__["_true_signed"] is True
    named = make_view()
    named.define_user_type("HKEY_DEFINES_32", _UnsignedOnItsOwnRead([("HKEY_CLASSES_ROOT", 0x80000000)], 4, True))
    func = add_function(named, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(named, [func], HKLM)
    outcome, state = apply(named, targets)
    assert not outcome.applied and not state.equates and outcome.errors[0].startswith(
        "HKEY_DEFINES_32 changed while the command ran (a copy of it is signed, though it read as unsigned)")
    assert [m.name for m in named.get_type_by_name("HKEY_DEFINES_32").members] == ["HKEY_CLASSES_ROOT"]


def test_a_function_that_gives_no_instruction_is_counted_as_not_read():
    """Every function has an instruction: one Binary Ninja gives none of is left out and counted, so the counts
    over the scope read "at least"."""
    bv = make_view()
    good = add_function(bv, 0x401000, [mov("ecx", 5)])
    empty = bv.add_fake_function(0x402000, None, [])
    gaps = adapter.ScanGaps()
    found, _ = adapter.scan_functions(bv, [good, empty], 5, gaps=gaps)
    assert len(found) == 1 and gaps.functions == 1 and gaps.what() == "1 function could not be read"


def test_applying_a_name_again_keeps_the_display_the_operand_has_now():
    """An operand the name was applied to before, whose display the user changed since, is named again with Replace:
    the display it has now is the one kept to put back (the earlier one would be stale), and a site of the first
    format of the same name is replaced by one in the operand's function."""
    decimal = int(bn.IntegerDisplayType.SignedDecimalDisplayType)
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    targets, _ = adapter.scan_functions(bv, [func], HKLM)
    _outcome, state = apply(bv, targets)
    func.set_int_display_type(0x401000, 0x80000002, 1, decimal)  # the user's choice since
    again, state = apply(bv, targets, overwrite=True, state=state)
    assert ops(again.applied) == ((0x401000, 1),)
    (site,) = state.equates[0].sites
    assert (site.prev_display, site.function) == (decimal, 0x401000)
    adapter.remove_equate_sites(bv, state, state.equates[0].key)
    assert display_of(func, 0x401000, 0x80000002, 1) == (decimal, "")
    # the same name recorded by an earlier version (a site without its function) moves to the function's site
    func.set_int_display_type(0x401000, 0x80000002, 1, 0)
    bv.remove_metadata(adapter.STATE_KEY)
    equate = Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled", (),
                    bv.get_type_id("HKEY_DEFINES_32"))
    older = adapter.save_state(bv, State().with_applied(equate, [Site(0x401000, 1, 0x80000002, "x86_64", decimal)]))
    moved, after = apply(bv, targets, state=older)
    assert ops(moved.applied) == ((0x401000, 1),)
    assert [(s.function, s.prev_display) for s in after.equate(equate.key).sites] == [(0x401000, 0)]
