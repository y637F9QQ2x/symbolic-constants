"""The Binary Ninja adapter against the stand-in API: sources, operands, displays, enumerations and state."""

from __future__ import annotations

import functools
import json

import binaryninja as bn
import pytest

from symbolic_constants import bn_adapter as adapter
from symbolic_constants import plugin
from symbolic_constants.core.config import Options, key
from symbolic_constants.core.corpus import Family
from symbolic_constants.core.errors import AnalysisCancelled
from symbolic_constants.core.rank import Candidate
from symbolic_constants.core.state import Equate, Site, State

from views import (OP, add_function, address_of, call, cmp_memory, cmp_signed, const, hlil_call, make_view, mov,
                   push, push_signed, two_immediates)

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
    assert (info.os, info.arch_tag, info.data_model, info.address_size) == ("linux", "arm", "ILP32", 4)
    bv.platform = None
    bv.arch = None
    info = adapter.view_info(bv)
    assert (info.os, info.arch_tag, info.address_size) == ("unknown", None, 8)
    assert adapter.image_base(bv) == bv.image_base
    bv.image_base = -1
    assert adapter.image_base(bv) is None
    bv.image_base = True
    assert adapter.image_base(bv) is None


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


def test_bundled_corpus_loads_once_and_failures_give_an_empty_corpus(tmp_path):
    first = adapter.bundled_corpus()
    assert len(first) > 5000 and adapter.bundled_corpus() is first
    assert len(adapter.bundled_corpus(tmp_path / "missing.json.gz")) == 0
    junk = tmp_path / "junk.json.gz"
    junk.write_bytes(b"not gzip")
    assert len(adapter.bundled_corpus(junk)) == 0
    big = tmp_path / "big.json.gz"
    big.write_bytes(b"\x1f\x8b" + b"\0" * (adapter.MAX_DATA_FILE + 5))
    assert len(adapter.bundled_corpus(big)) == 0
    assert sum("could not be loaded" in text for _l, text, _g in bn.LOG) == 3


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


def test_tokens_of_skips_unusable_tokens():
    class Odd:
        type = 4
        text = "0x1"
        value = 1 << 70
        size = -1
        operand = -5
        address = -1

    class Broken:
        type = "integer"

    tokens = adapter.tokens_of([Odd(), Broken(), None])
    assert len(tokens) == 1 and tokens[0].value == (1 << 70) & ((1 << 64) - 1) and tokens[0].size == 0
    assert adapter.tokens_of(None) == []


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
    assert outcome.kept == ((address_of(func, 1), 1),) and not outcome.applied
    assert adapter.STATE_KEY not in bv._metadata
    outcome, state = apply(bv, found, overwrite=True)
    assert outcome.applied and state.equates[0].sites[0].prev_display == HEX
    user = Candidate("MY_KEY", 0xFFFFFFFF80000002, Family("user:USER", "USER", "t", "any", False, "user"), "user")
    taken, state = apply(bv, found, candidate=user, state=state)
    assert taken.applied and [e.name for e in state.equates] == ["MY_KEY"]
    assert state.equates[0].sites[0].prev_display == HEX  # carried over from the replaced equate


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
    plans = [EnumPlan(f"F{i}_DEFINES_32", 4, ((f"F{i}_A", 1),), ((f"F{i}_A", 1),), True) for i in range(3)]
    progress = []
    ids = adapter.define_enums(bv, plans, progress.append)
    assert set(ids) == {p.type_name for p in plans} and all(ids.values()) and len(progress) == 3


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
    with pytest.raises(RuntimeError, match="nothing was changed"):
        adapter.load_state(bv, strict=True)
    assert adapter.stored_state_unreadable(bv)
    assert adapter.discard_unreadable_state(bv)
    assert bv.query_metadata(adapter.STATE_BACKUP_KEY) == "{broken" and adapter.stored_state_unreadable(bv) is None
    assert not adapter.discard_unreadable_state(bv)
    newer = json.loads(state.to_json())
    newer["version"] = 9
    bv.store_metadata(adapter.STATE_KEY, json.dumps(newer))
    with pytest.raises(RuntimeError, match="newer version"):
        adapter.load_state(bv, strict=True)
    assert not adapter.discard_unreadable_state(make_view())


def test_metadata_failures():
    bv = make_view()
    bv.metadata_error = RuntimeError("database closed")
    with pytest.raises(RuntimeError, match="could not read"):
        adapter.load_state(bv, strict=True)
    assert adapter.load_state(bv, strict=False) == State().at_base(bv.image_base)
    assert "cannot be queried" in adapter.stored_state_unreadable(bv)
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
    assert adapter.live_count(bv, equate) == 3
    func.set_int_display_type(address_of(func, 1), 0x80000002, 1, 0)  # an Undo removed this one
    restored, left, new_state = adapter.remove_equate(bv, state, equate.key)
    assert (restored, left) == (2, 1) and new_state.equate(equate.key) is None
    assert func.get_int_display_type_and_typeid(address_of(func, 0), 0x80000002, 1) == (HEX, "")
    assert func.get_int_display_type_and_typeid(address_of(func, 2), 0x80000002, 1) == (0, "")
    kept = State.from_json(bv.query_metadata(adapter.STATE_KEY))  # the recently used families stay
    assert kept.equates == () and kept.recent == ("HKEY",)
    assert adapter.remove_equate(bv, new_state, "missing") == (0, 0, new_state)
    assert adapter.live_count(bv, Equate("X", 1, "X", "NO_SUCH_TYPE", 4, "user")) == 0


def test_live_count_skips_unreadable_displays():
    bv, func = view_with_call()
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    _outcome, state = apply(bv, found)
    func.display_error = RuntimeError("gated")
    assert adapter.live_count(bv, state.equates[0]) == 0
    assert adapter.get_display(func, 0, 0, 0) == (0, "")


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
    assert adapter.functions_in_range(bv, 0x401004, 2) == [first]
    assert len(adapter.functions_in_range(bv, 0x400000, 0x10000)) == 2
    with pytest.raises(AnalysisCancelled):
        adapter.functions_in_range(bv, 0, 1, cancelled=lambda: True)


def test_read_header(tmp_path, monkeypatch):
    header = tmp_path / "x.h"
    header.write_bytes(b"#define A 1\n")
    assert adapter.read_header(str(header)) == b"#define A 1\n"
    with pytest.raises(ValueError, match="could not read"):
        adapter.read_header(str(tmp_path / "missing.h"))
    monkeypatch.setattr(adapter, "MAX_FILE", 4)
    with pytest.raises(ValueError, match="larger than"):
        adapter.read_header(str(header))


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
    site = Site(0x401000, 1, 0x80000002, func.arch.name, 77, "")
    adapter.restore_display(func, site)
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (77, "")
    adapter.restore_display(func, Site(0x401000, 1, 0x80000002, func.arch.name, HEX, ""))
    assert func.get_int_display_type_and_typeid(0x401000, 0x80000002, 1) == (HEX, "")


def test_very_long_type_names_that_share_an_id_are_indexed_once():
    bv = make_view()
    stem = "E" * 300
    bv.define_user_type(stem + "_A", bn.Type.enumeration(None, [("ONE", 1)], 4))
    bv.define_user_type(stem + "_B", bn.Type.enumeration(None, [("TWO", 2)], 4))
    corpus, refs = adapter.view_enum_source(bv)
    assert len(refs) == 1 and len(corpus.families) == 1
    lib = bn.TypeLibrary("long.dll", {stem + "_A": bn.Type.enumeration(None, [("ONE", 1)], 4),
                                      stem + "_B": bn.Type.enumeration(None, [("TWO", 2)], 4)})
    assert len(adapter.typelib_source(make_view_with(lib))[1]) == 1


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


class _StoredEnum(bn.EnumerationType):
    """An enumeration whose members come back as stored (negative ones sign-extended to 64 bits)."""

    @property
    def members(self):
        return [bn.EnumerationMember(name, value) for name, value in self._members]


def test_negative_members_of_narrow_enumerations_match_narrow_operands():
    bv = make_view()
    stored = _StoredEnum([("GWL_STYLE", 0xFFFFFFFFFFFFFFF0), ("GWL_ID", 0xFFFFFFFFFFFFFFF4)], 4, False)
    lib = bn.TypeLibrary("user32.dll", {"WINDOW_LONG_PTR_INDEX": stored})
    bv.add_type_library(lib)
    bv.define_user_type("SIGNED_IDX", bn.Type.enumeration(None, [("IDX_STYLE", 0xFFFFFFFFFFFFFFF0)], 4))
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
    assert equate.enum_type == "ns::Keys" and adapter.live_count(bv, equate) == 1
    again, _state = apply(bv, found, candidate=candidate, refs=sources.refs, state=state)
    assert len(again.already) == 1 and not again.applied and again.enum_types == ("ns::Keys",)
    assert adapter.remove_equate(bv, state, equate.key)[:2] == (1, 0)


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
    assert bv.get_type_id(bn.QualifiedName(["Win", "Keys"])) and adapter.live_count(bv, state.equates[0]) == 1


def test_an_imported_enumeration_that_lacks_the_member_is_reported(monkeypatch):
    bv, func = view_with_call()
    lib = bn.TypeLibrary("advapi32.dll", {"KEYS": bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002)],
                                                                      8)})
    bv.add_type_library(lib)
    sources = adapter.name_sources(bv, Options(bundled_sets="none"), adapter.view_info(bv), State())
    candidate = Candidate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, sources.corpus.families["typelib:advapi32.dll:KEYS"],
                          "typelib")
    monkeypatch.setattr(adapter, "import_library_enum", lambda _bv, ref: (("KEYS",), 8, (("OTHER", 1),)))
    found, _ = adapter.sites_at(bv, address_of(func, 1))
    outcome, _state = apply(bv, found, candidate=candidate, refs=sources.refs)
    assert not outcome.applied and any("does not hold" in error for error in outcome.errors)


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
    assert outcome.applied == ((0x401000, site.site.operand),) and not outcome.errors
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
    found = adapter._hlils(func, address)
    assert found == sorted({id(x): x for x in (first, extra)}.values(), key=lambda x: x.expr_index)
    assert [x.expr_index for x in found] == sorted(x.expr_index for x in found)
    func.more_llils[address] = [bn.LowLevelILInstruction(address, [bn.HighLevelILInstruction(OP.HLIL_NOP, ())])
                                for _ in range(40)]
    assert len(adapter._hlils(func, address)) == adapter.MAX_HLILS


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
    assert [e.name for e in new_state.equates] == ["MY_KEY"] and new_state.site_count == 600


def test_a_plain_mapping_of_types_is_read_too():
    class PlainTypes(dict):
        pass

    bv = make_view()
    bv.define_user_type("E", bn.Type.enumeration(None, [("E_A", 1)], 4))
    plain = PlainTypes(bv.user_types)
    assert list(adapter._view_types(type("View", (), {"types": plain})())) == list(plain.items())
