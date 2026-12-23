"""Every command flow with scripted prompts, against the stand-in API."""

from __future__ import annotations

import functools

import binaryninja as bn
import pytest

from symbolic_constants import bn_adapter as adapter
from symbolic_constants import plugin
from symbolic_constants.core import rank, report
from symbolic_constants.core import state as state_mod
from symbolic_constants.core.config import key
from symbolic_constants.core.counts import exactly
from symbolic_constants.core.errors import ParseError
from symbolic_constants.core.sites import MAX_TOKENS
from symbolic_constants.core.state import Equate, Site, State, StateTooLarge

from views import (ops, TT, add_function, address_of, call, cmp_memory, cmp_signed, hlil_call, hlil_statement, imm,
                   loose_constants, make_view, mnemonic, mov, push, push_signed, reg, sep, token, two_immediates)

ENUM = bn.IntegerDisplayType.EnumerationDisplayType
HEX = bn.IntegerDisplayType.UnsignedHexadecimalDisplayType


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    plugin._RUNNING.clear()
    adapter.reset_bundled_cache()
    bn.BackgroundTaskThread.cancel_after = None
    yield
    plugin._RUNNING.clear()
    bn.BackgroundTaskThread.cancel_after = None


def pick(name):
    """A scripted answer that chooses the entry for ``name`` (the order of equal-tier names is by family)."""
    return lambda _prompt, _title, choices: next(i for i, c in enumerate(choices) if c.startswith(name + " "))


HKLM = pick("HKEY_LOCAL_MACHINE")
VALUE_HKLM = pick("0x80000002")


def windows_view():
    bv = make_view()
    func = add_function(bv, 0x140001000, [mov("ecx", 0x80000002), mov("rdx", 0xFFFFFFFF80000002, 8),
                                          call(0x140005000), cmp_memory("rbp", 8, 5), two_immediates(0x10, 0),
                                          mov("ecx", 0x80000002), push(5)])
    hlil_call(func, address_of(func, 2), "__imp_RegOpenKeyExW", 0x140005000,
              [(0xFFFFFFFF80000002, 8, 1, address_of(func, 1)), (1, 4, 2, address_of(func, 2))], bv)
    other = add_function(bv, 0x140002000, [mov("r8d", 0x80000002), mov("eax", 0x111)])
    return bv, func, other


def display(func, address, value, operand):
    return func.get_int_display_type_and_typeid(address, value, operand)


def labels(function_name):
    return [args for name, args in bn.PROMPTS if name == function_name]


def answer(*pairs):
    for function_name, value in pairs:
        bn.queue_response(function_name, value)


# --------------------------------------------------------------------------- Name Constant...


def test_name_constant_from_an_hlil_call_argument():
    bv, func, _other = windows_view()
    answer(("get_choice_input", 0), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 2))
    assert task.completed and ops(task.outcome.applied) == ((address_of(func, 1), 1),)
    choice = labels("get_choice_input")[0]
    assert "HLIL" in choice[2][0] and len(choice[2]) == 2
    names = labels("get_large_choice_input")[0][2]
    assert names[0] == plugin.TYPE_A_NAME and names[1] == "HKEY_LOCAL_MACHINE = 0xffffffff80000002 [HKEY; bundled]"
    type_id = bv.get_type_id("HKEY_DEFINES_64")
    assert display(func, address_of(func, 1), 0xFFFFFFFF80000002, 1) == (ENUM, type_id)
    assert any("HKEY_LOCAL_MACHINE" in text for _l, text, _g in bn.LOG)  # headless report
    assert State.from_json(bv.query_metadata(adapter.STATE_KEY)).recent == ("HKEY",)


def test_name_constant_function_and_program_scopes():
    bv, func, other = windows_view()
    answer(("get_large_choice_input", HKLM), ("get_form_input", [1, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert {a for a, _o in ops(task.outcome.applied)} == {address_of(func, 0), address_of(func, 1), address_of(func, 5)}
    answer(("get_large_choice_input", HKLM), ("get_form_input", [2, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert (address_of(other, 0), 1) in ops(task.outcome.applied) and len(task.outcome.already) == 3
    assert task.outcome.enum_types == ("HKEY_DEFINES_32", "HKEY_DEFINES_64")
    assert labels("get_large_choice_input")[0][2][1].startswith("EXCEPTION_")  # same tier: by family, then name


def test_name_constant_offers_recent_families_first():
    bv, func, other = windows_view()
    answer(("get_large_choice_input", None))
    plugin.name_constant(bv, address_of(other, 1))
    assert not labels("get_large_choice_input")[0][2][1].startswith("WM_COMMAND")
    answer(("get_large_choice_input", pick("WM_COMMAND")), ("get_form_input", [0, False]))
    plugin.name_constant(bv, address_of(other, 1))
    answer(("get_large_choice_input", None))
    plugin.name_constant(bv, address_of(func, 6))  # 5: WM_* names come first now
    third = labels("get_large_choice_input")[2][2]
    assert third[1].startswith("WM_") and "[WM; bundled]" in third[1]


def test_memory_operand_and_several_operands_on_a_line():
    bv, func, _other = windows_view()
    answer(("get_choice_input", 1), ("get_large_choice_input", 0), ("get_text_line_input", "MY_FIVE"),
           ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 3))
    assert ops(task.outcome.applied) == ((address_of(func, 3), 1),) and task.outcome.family == "USER"
    assert bv.get_type_by_name("USER_DEFINES_32") is not None
    assert "memory operand 0" in labels("get_choice_input")[0][2][0]
    answer(("get_choice_input", 1), ("get_large_choice_input", 0), ("get_text_line_input", "ZERO_ARG"),
           ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 4))
    assert ops(task.outcome.applied) == ((address_of(func, 4), 1),)
    assert bv.get_type_by_name("USER_DEFINES_8") is not None


def test_typed_names_are_validated_and_known_names_reused():
    bv, func, _other = windows_view()
    answer(("get_large_choice_input", 0), ("get_text_line_input", "not valid"), ("get_text_line_input", b"9x"),
           ("get_text_line_input", "HKEY_LOCAL_MACHINE"), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert task.outcome.source == "bundled" and task.outcome.family == "HKEY"
    assert sum("is not a C identifier" in text for _l, text, _g in bn.LOG) == 2
    answer(("get_large_choice_input", 0), *[("get_text_line_input", "bad name")] * plugin.MAX_NAME_PROMPTS)
    assert plugin.name_constant(bv, address_of(func, 0)).outcome is None


@pytest.mark.parametrize("responses", [
    [("get_choice_input", None)],
    [("get_choice_input", 0), ("get_large_choice_input", None)],
    [("get_choice_input", 0), ("get_large_choice_input", 0), ("get_text_line_input", None)],
    [("get_choice_input", 0), ("get_large_choice_input", 1)],
])
def test_cancel_at_every_prompt_changes_nothing(responses):
    bv, func, _other = windows_view()
    answer(*responses)
    task = plugin.name_constant(bv, address_of(func, 2))
    assert not task.completed and not bv._displays and adapter.STATE_KEY not in bv._metadata
    assert bv.get_type_by_name("HKEY_DEFINES_64") is None


def test_invalid_choices_are_logged_not_applied():
    bv, func, _other = windows_view()
    answer(("get_choice_input", 7))
    assert not plugin.name_constant(bv, address_of(func, 2)).completed
    answer(("get_large_choice_input", 99))
    assert not plugin.name_constant(bv, address_of(func, 0)).completed
    answer(("get_large_choice_input", HKLM), ("get_form_input", [5, False]))
    assert not plugin.name_constant(bv, address_of(func, 0)).completed
    assert sum("failed" in text for level, text, _g in bn.LOG if level == "error") == 3 and not bv._displays


def test_overwrite_checkbox():
    bv, func, _other = windows_view()
    func.set_int_display_type(address_of(func, 0), 0x80000002, 1, HEX)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert task.outcome.kept and not task.outcome.applied and any(level == "warn" for level, _t, _g in bn.LOG)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, True]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert task.outcome.applied
    bn.Settings().set_bool(key("overwrite"), True)
    answer(("get_large_choice_input", None))
    plugin.name_constant(bv, address_of(func, 5))
    assert labels("get_form_input") and labels("get_form_input")[-1][3][1] is False
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, True]))
    plugin.name_constant(bv, address_of(func, 5))
    assert labels("get_form_input")[-1][3][1] is True


def test_truncated_scan_changes_nothing(monkeypatch):
    bv, func, _other = windows_view()
    monkeypatch.setattr(adapter, "scan_functions", functools.partial(adapter.scan_functions, max_sites=1))
    answer(("get_large_choice_input", HKLM), ("get_form_input", [2, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert task.outcome.truncated and not bv._displays and adapter.STATE_KEY not in bv._metadata


def test_no_operand_and_not_displayable_constants():
    bv, func, _other = windows_view()
    plugin.name_constant(bv, 0x10)
    assert any("No integer operand at 0x10" in text for _l, text, _g in bn.LOG)
    hlil_call(func, address_of(func, 6), "Sleep", 0x140006000, [(5, 4, 0xFFFFFFFF, 0)], bv)
    bv.arch.listing.pop(address_of(func, 6))
    plugin.name_constant(bv, address_of(func, 6))
    assert any("folded by analysis" in text for _l, text, _g in bn.LOG)


def test_empty_corpus_offers_only_a_typed_name():
    bv, func, _other = windows_view()
    bn.Settings().set_string(key("bundledSets"), "none")
    answer(("get_large_choice_input", None))
    plugin.name_constant(bv, address_of(func, 6))
    assert labels("get_large_choice_input")[0][2] == [plugin.TYPE_A_NAME]


def test_unreadable_state_stops_the_command():
    bv, func, _other = windows_view()
    bv.store_metadata(adapter.STATE_KEY, "{broken")
    task = plugin.name_constant(bv, address_of(func, 0))
    assert not task.completed and not labels("get_large_choice_input")
    assert any("cannot be read" in text for level, text, _g in bn.LOG if level == "error")


def test_ui_reports_and_cancellation():
    bv, func, _other = windows_view()
    bn.STATE["ui"] = True
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    plugin.name_constant(bv, address_of(func, 0))
    assert bn.REPORTS and bn.REPORTS[-1][0] is bv and "HKEY\\_LOCAL\\_MACHINE" in bn.REPORTS[-1][2]
    bn.Settings().set_bool(key("showReport"), False)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [2, False]))
    reports = len(bn.REPORTS)
    plugin.name_constant(bv, address_of(func, 0))
    assert len(bn.REPORTS) == reports
    bn.BackgroundTaskThread.cancel_after = 0
    answer(("get_large_choice_input", HKLM), ("get_form_input", [2, False]))
    task = plugin.name_constant(bv, address_of(func, 5))
    assert not task.completed and any("cancelled" in text for _l, text, _g in bn.LOG)


def test_the_busy_guard():
    bv, func, _other = windows_view()
    plugin._RUNNING.add(plugin._view_key(bv))
    assert plugin.name_constant(bv, address_of(func, 0)) is None
    assert any("already running" in text for _l, text, _g in bn.LOG)
    plugin._RUNNING.clear()
    assert plugin._view_key(object())[0] == "object"


def test_a_failing_task_is_logged_and_releases_the_guard(monkeypatch):
    bv, func, _other = windows_view()
    bn.STATE["ui"] = True
    monkeypatch.setattr(adapter, "sites_at", lambda *_a: 1 / 0)
    task = plugin.name_constant(bv, address_of(func, 0))
    assert not task.completed and not plugin._RUNNING
    assert any("NameTask failed" in text for _l, text, _g in bn.LOG) and bn.MESSAGES


def test_launch_releases_the_guard_when_start_fails(monkeypatch):
    bv = make_view()
    monkeypatch.setattr(plugin.TableTask, "start", lambda self: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin._launch(bv, plugin.TableTask(bv))
    assert not plugin._RUNNING


# --------------------------------------------------------------------------- Name Constant in Selection...


def test_selection_chooses_a_value_and_names_its_operands():
    bv, func, other = windows_view()
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(bv, func.start, 5 * 7)
    values = labels("get_large_choice_input")[0][2]
    assert values == ["0x5 (32-bit, 2 operands)", "0x80000002 (32-bit, 2 operands)", "0x0 (8-bit, 1 operand)",
                      "0x10 (16-bit, 1 operand)", "0xffffffff80000002 (64-bit, 1 operand)"]  # no displacement
    # every operand the chosen name matches, also the sign-extended 64-bit one
    assert {a for a, _o in ops(task.outcome.applied)} == {address_of(func, 0), address_of(func, 1), address_of(func, 5)}
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [1, False]))
    task = plugin.name_in_selection(bv, func.start, 5 * 7)
    assert (address_of(other, 0), 1) in ops(task.outcome.applied)


def test_selection_without_operands_and_with_one_value():
    bv, func, _other = windows_view()
    plugin.name_in_selection(bv, address_of(func, 2), 5)
    assert any("No integer operand in the selection" in text for _l, text, _g in bn.LOG)
    answer(("get_large_choice_input", 1), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(bv, address_of(func, 6), 5)
    assert ops(task.outcome.applied) == ((address_of(func, 6), 0),)
    answer(("get_large_choice_input", None))
    assert not plugin.name_in_selection(bv, func.start, 5 * 7).completed
    answer(("get_large_choice_input", 0), ("get_large_choice_input", None))
    assert not plugin.name_in_selection(bv, func.start, 5 * 7).completed
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM))
    assert not plugin.name_in_selection(bv, func.start, 5 * 7).completed
    answer(("get_large_choice_input", 1000))
    assert not plugin.name_in_selection(bv, func.start, 5 * 7).completed


def test_selection_truncation_is_logged(monkeypatch):
    bv, func, _other = windows_view()
    monkeypatch.setattr(adapter, "scan_functions", functools.partial(adapter.scan_functions, max_sites=2))
    answer(("get_large_choice_input", 0), ("get_large_choice_input", None))
    plugin.name_in_selection(bv, func.start, 5 * 7)
    assert any("more operands than are listed" in text for _l, text, _g in bn.LOG)
    bv.store_metadata(adapter.STATE_KEY, "{broken")
    assert not plugin.name_in_selection(bv, func.start, 5).completed


# --------------------------------------------------------------------------- Look Up Value...


@pytest.mark.parametrize("text, expected", [
    ("0x80000002", "HKEY_LOCAL_MACHINE"), ("-2147483646", "HKEY_LOCAL_MACHINE"), ("0xC0000022", "STATUS_ACCESS_DENIED"),
    ("273", "WM_COMMAND"), (b"0x111", "WM_COMMAND"),
])
def test_look_up_value(text, expected):
    bv, _func, _other = windows_view()
    answer(("get_text_line_input", text))
    task = plugin.look_up_value(bv)
    assert task.completed and expected in [c.name for c in task.found]
    assert not bv._displays and bv.get_type_id("HKEY_DEFINES_32") == ""


def test_look_up_value_invalid_input_and_cancel():
    bv, _func, _other = windows_view()
    answer(("get_text_line_input", "not a number"))
    assert plugin.look_up_value(bv) is None and any("Not a value" in t for _l, t, _g in bn.LOG)
    assert plugin.look_up_value(bv) is None
    answer(("get_text_line_input", "123456789"))
    bn.STATE["ui"] = True
    task = plugin.look_up_value(bv)
    assert task.completed and "No known name" in bn.REPORTS[-1][2]


def test_look_up_lists_flag_decompositions_as_information_only():
    """Look Up Value lists a decomposition per bundled flag family of the view's system (never applied)."""
    bv = make_view("linux-x86_64")
    bn.STATE["ui"] = True
    answer(("get_text_line_input", "3"))
    task = plugin.look_up_value(bv)
    assert task.completed and not bv._displays
    names = {c.family.name: c.name for c in task.decompositions}
    assert names["PROT"] == "PROT_READ|PROT_WRITE"
    assert all(c.family.os == "linux" for c in task.decompositions)
    _view, _title, markdown, plaintext = bn.REPORTS[-1]
    assert "a decomposition: `PROT_READ|PROT_WRITE` (PROT; bundled)" in markdown
    assert "not necessarily the only one" in markdown and "the decomposition" not in markdown
    assert "more decomposition" in markdown  # more flag families than the listed ones: counted, not dropped
    assert "a decomposition: PROT_READ|PROT_WRITE [PROT; bundled]" in plaintext
    windows, _func, _other = windows_view()
    answer(("get_text_line_input", "0x80000002"))  # HKLM: the Windows CRYPT members cover it, but mix unrelated sets
    assert plugin.look_up_value(windows).decompositions == ()
    assert "The flag family CRYPT is not decomposed" in bn.REPORTS[-1][2]
    answer(("get_text_line_input", "1"))  # one flag is a plain name, no decomposition
    assert plugin.look_up_value(windows).decompositions == ()
    assert "decomposition" not in bn.REPORTS[-1][2]


def test_look_up_names_the_windows_crypt_flags_as_not_decomposed_and_logs_the_cut_ones():
    """The Windows CRYPT flag family mixes unrelated flag sets: it is named as not decomposed, never ORed (0x101 is
    no CRYPT_ASN_ENCODING|CRYPT_ARCHIVE); decompositions past the report's list are logged."""
    windows, _func, _other = windows_view()
    bn.STATE["ui"] = True
    for value in ("0x80800", "0x101", "0xC0000000"):
        answer(("get_text_line_input", value))
        task = plugin.look_up_value(windows)
        assert task.completed and task.decompositions == ()
        _view, _title, markdown, plaintext = bn.REPORTS[-1]
        assert "(CRYPT; bundled)" not in markdown and "[CRYPT; bundled]" not in plaintext
        assert "The flag family CRYPT is not decomposed: its members are several unrelated flag sets" in plaintext
        assert "The flag family CRYPT is not decomposed" in markdown and "over the limit" not in plaintext
    assert not any("CRYPT" in text for _level, text, _g in bn.LOG)  # a design choice, not a cut: no warning
    bv = make_view("linux-x86_64")
    answer(("get_text_line_input", "3"))
    task = plugin.look_up_value(bv)
    assert len(task.decompositions) > report.MAX_DECOMPOSITIONS
    cut = [c.family.name for c in task.decompositions[report.MAX_DECOMPOSITIONS:]]
    assert any(level == "warn" and "leaves out" in text and ", ".join(cut) in text for level, text, _g in bn.LOG)


def test_look_up_names_a_flag_family_over_the_member_limit(monkeypatch):
    windows, _func, _other = windows_view()
    bn.STATE["ui"] = True
    monkeypatch.setattr(rank, "MAX_FLAG_MEMBERS", 300)
    answer(("get_text_line_input", "0x80800"))
    task = plugin.look_up_value(windows)
    assert task.completed and task.decompositions == ()
    _view, _title, markdown, plaintext = bn.REPORTS[-1]
    assert "The flag family CRYPT has 319 members, over the limit of 300: not decomposed" in plaintext
    assert "The flag family CRYPT has 319 members" in markdown
    assert any(level == "warn" and "CRYPT has 319 members" in text for level, text, _g in bn.LOG)


def test_look_up_on_another_platform_explains_the_missing_bundled_set():
    bv = make_view("efi-x86_64")
    answer(("get_text_line_input", "0x80000002"))
    task = plugin.look_up_value(bv)
    assert task.found == () and any("No bundled constants" in t for _l, t, _g in bn.LOG)


# --------------------------------------------------------------------------- Show Equates Table / Remove Equate...


def name_two(bv, func):
    answer(("get_large_choice_input", HKLM), ("get_form_input", [1, False]))
    plugin.name_constant(bv, address_of(func, 0))
    answer(("get_choice_input", 0), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    plugin.name_constant(bv, address_of(func, 2))


def test_equates_table_counts_live_displays():
    bv, func, _other = windows_view()
    name_two(bv, func)
    func.set_int_display_type(address_of(func, 5), 0x80000002, 1, 0)
    task = plugin.show_equates_table(bv)
    assert sorted(task.live.values()) == [1, 1]
    text = bn.LOG[-1][1]
    assert "2 operands, 1 still shown" in text and "1 operand, 1 still shown" in text
    bv.store_metadata(adapter.STATE_KEY, "{broken")
    bn.STATE["ui"] = True
    plugin.show_equates_table(bv)
    assert "cannot be read" in bn.REPORTS[-1][2]


def test_remove_equate_restores_previous_displays():
    bv, func, _other = windows_view()
    name_two(bv, func)
    answer(("get_large_choice_input", 0))
    task = plugin.remove_equate_command(bv)
    assert task.completed and task.restored == 2
    assert display(func, address_of(func, 0), 0x80000002, 1) == (0, "")
    choices = labels("get_large_choice_input")[-1][2]
    assert choices[0].startswith("HKEY_LOCAL_MACHINE = 0x80000002 [HKEY_DEFINES_32]")
    answer(("get_large_choice_input", None))
    assert not plugin.remove_equate_command(bv).completed
    answer(("get_large_choice_input", 5))
    assert not plugin.remove_equate_command(bv).completed


def test_remove_equate_without_equates_and_with_unreadable_state():
    bv = make_view()
    plugin.remove_equate_command(bv)
    assert any("No equates are recorded" in t for _l, t, _g in bn.LOG)
    bv.store_metadata(adapter.STATE_KEY, "{broken")
    plugin.remove_equate_command(bv)
    assert any("Run this command in the user interface" in t for _l, t, _g in bn.LOG)
    bn.STATE["ui"] = True
    plugin.remove_equate_command(bv)  # the message box answers No by default
    assert bv.query_metadata(adapter.STATE_KEY) == "{broken"
    answer(("show_message_box", bn.MessageBoxButtonResult.YesButton))
    task = plugin.remove_equate_command(bv)
    assert task.completed and bv.query_metadata(adapter.STATE_BACKUP_KEY) == "{broken"
    with pytest.raises(KeyError):
        bv.query_metadata(adapter.STATE_KEY)


# --------------------------------------------------------------------------- Import #define Constants from Header...


def test_import_header(tmp_path):
    bv = make_view()
    header = tmp_path / "wincrypt_part.h"
    header.write_bytes(b"#define CALG_MD5 0x00008003\n#define CALG_SHA1 0x00008004\n#define PROV_RSA_FULL 1\n"
                       b"#define _RESERVED 1\n#define BROKEN (1/0)\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    task = plugin.import_header(bv)
    assert task.completed and {p.type_name for p in task.plans} == {"CALG_DEFINES_32", "PROV_DEFINES_32"}
    enum = bv.get_type_by_name("CALG_DEFINES_32")
    assert [(m.name, m.value) for m in enum.members] == [("CALG_MD5", 0x8003), ("CALG_SHA1", 0x8004)]
    state = State.from_json(bv.query_metadata(adapter.STATE_KEY))
    assert set(state.headers) == {"CALG_DEFINES_32", "PROV_DEFINES_32"} and bv.undo_groups == 1
    assert labels("get_open_filename_input")[0][1] == plugin.HEADER_FILTER
    answer(("get_text_line_input", "0x8003"))
    lookup = plugin.look_up_value(bv)
    assert lookup.found[0].name == "CALG_MD5" and lookup.found[0].source == "header"


def test_import_with_a_prefix_filter_and_the_edge_cases(tmp_path, monkeypatch):
    bv = make_view("linux-x86_64")
    header = tmp_path / "net.h"
    header.write_bytes(b"#define AF_INET 2\n#define SOCK_STREAM 1\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", b"AF_, "))
    task = plugin.import_header(bv)
    assert {p.type_name for p in task.plans} == {"AF_DEFINES_32"}
    answer(("get_open_filename_input", None))
    assert not plugin.import_header(bv).completed
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", None))
    assert not plugin.import_header(bv).completed
    answer(("get_open_filename_input", str(tmp_path / "missing.h")), ("get_text_line_input", ""))
    assert not plugin.import_header(bv).completed and any("could not read" in t for _l, t, _g in bn.LOG)
    empty = tmp_path / "empty.h"
    empty.write_bytes(b"int x;\n")
    answer(("get_open_filename_input", str(empty)), ("get_text_line_input", ""))
    assert plugin.import_header(bv).completed and any("no integer #define" in t for _l, t, _g in bn.LOG)
    from symbolic_constants.core import defines
    monkeypatch.setattr(defines, "MAX_LINES", 0)
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    assert not plugin.import_header(bv).completed and any("more than 0 lines" in t for _l, t, _g in bn.LOG)
    monkeypatch.setattr(defines, "MAX_LINES", 2_000_000)
    taken = {f"AF_DEFINES_32{'' if i == 1 else f'_{i}'}" for i in range(1, 17)}
    for name in taken:
        bv.define_user_type(name, bn.Type.structure_type(4, name))
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", "AF_"))
    assert not plugin.import_header(bv).completed and any("no free enumeration name" in t for _l, t, _g in bn.LOG)
    bv.store_metadata(adapter.STATE_KEY, "{broken")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    assert not plugin.import_header(bv).completed


def test_an_import_that_drops_header_names_from_the_record_warns_and_says_so(tmp_path, monkeypatch):
    """The record keeps the names of the most recent header enumerations (they rank as header sources); an import that
    passes that cap drops the oldest, and the log warns and the report notes how many, never silently."""
    from symbolic_constants.core import state as state_mod

    monkeypatch.setattr(state_mod, "MAX_HEADERS", 2)
    bv = make_view()
    bv.store_metadata(adapter.STATE_KEY, State(base=bv.image_base, headers=("OLD_DEFINES_32", "KEEP_DEFINES_32"))
                      .to_json())
    header = tmp_path / "net.h"
    header.write_bytes(b"#define AF_INET 2\n#define SOCK_STREAM 1\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    task = plugin.import_header(bv)
    assert task.completed
    stored = State.from_json(bv.query_metadata(adapter.STATE_KEY))
    assert stored.headers == ("AF_DEFINES_32", "SOCK_DEFINES_32")
    warned = [text for level, text, _g in bn.LOG if level == "warn" and "OLD_DEFINES_32" in text]
    assert warned and "2 enumeration names" in warned[0]
    (_view, _title, markdown, plaintext), = bn.REPORTS[-1:] if bn.REPORTS else [(None, "", "", "")]
    report = markdown + plaintext + " ".join(text for _l, text, _g in bn.LOG)
    assert "2 enumeration names of earlier imports were dropped" in report


# --------------------------------------------------------------------------- registration helpers


def test_wrappers_and_validity_checks():
    bv = make_view()
    assert plugin._has_view(bv) and not plugin._has_view(None)
    assert plugin._has_address(bv, 0x1000) and not plugin._has_address(bv, True) and not plugin._has_address(None, 1)
    assert plugin._has_range(bv, 0x1000, 4) and not plugin._has_range(bv, 0x1000, 0)
    assert plugin._safe(plugin.name_constant)(None, None) is None
    assert plugin._safe(plugin.name_in_selection)(bv, 0, 0) is None
    assert any("name_constant failed" in t for _l, t, _g in bn.LOG)
    assert plugin._safe_check(lambda *_a: 1 / 0)(bv) is False
    bn.STATE["ui"] = True
    plugin._safe(plugin.name_constant)(None, None)
    assert bn.MESSAGES


def test_settings_registration_problems_are_logged(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, k, p: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


def test_register_survives_a_settings_failure(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(plugin, "_register_settings", lambda: 1 / 0)
    plugin.register()
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)
    assert any("defaults are used" in t for _l, t, _g in bn.LOG)
    plugin.register()
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)


def test_one_operand_is_named_in_the_disassembly_and_the_il_views():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), call(0x405000)])
    # The HLIL statement at the mov shows the constant with its own operand index.
    hlil_call(func, address_of(func, 0), "RegCloseKey", 0x405000, [(0x80000002, 4, 0, address_of(func, 0))], bv)
    answer(("get_choice_input", 0), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert set(ops(task.outcome.applied)) == {(address_of(func, 0), 1), (address_of(func, 0), 0)}
    ambiguous = make_view()
    func = add_function(ambiguous, 0x401000, [two_immediates(7, 7)])
    hlil_call(func, address_of(func, 0), "f", 0x405000, [(7, 2, 0, address_of(func, 0))], ambiguous)
    answer(("get_choice_input", 0), ("get_large_choice_input", 0), ("get_text_line_input", "SEVEN"),
           ("get_form_input", [0, False]))
    task = plugin.name_constant(ambiguous, address_of(func, 0))
    assert ops(task.outcome.applied) == ((address_of(func, 0), 0),)  # the same value twice: no pairing


@pytest.mark.parametrize("platform, arch, size, stream", [("linux-x86_64", "x86_64", 8, 1), ("linux-mips32", "mips32", 4, 2)])
def test_call_hints_rank_the_expected_family_first_with_per_architecture_values(platform, arch, size, stream):
    bv = make_view(platform, arch, size)
    func = add_function(bv, 0x401000, [mov("esi", stream), call(0x405000)])
    hlil_call(func, address_of(func, 1), "socket", 0x405000,
              [(2, 4, 1, address_of(func, 1)), (stream, 4, 1, address_of(func, 0)), (0, 4, 2, address_of(func, 1))],
              bv)
    answer(("get_choice_input", lambda _p, _t, choices: next(i for i, c in enumerate(choices) if "HLIL" in c and
                                                             c.startswith(hex(stream)))),
           ("get_large_choice_input", None))
    plugin.name_constant(bv, address_of(func, 1))
    names = labels("get_large_choice_input")[0][2]
    expected = f"SOCK_STREAM = {hex(stream)} [SOCK; bundled]"
    if stream == 2:  # on mips AF_INET (argument 0) has the same value, so both hinted families lead
        assert names[1:3] == ["AF_INET = 0x2 [AF; bundled]", expected]
    else:
        assert names[1] == expected


# --------------------------------------------------------------------------- hardening


def test_every_task_that_is_built_is_finished():
    """A Binary Ninja task is listed in the status bar from its construction, so none may be left unfinished."""
    bv, func, _other = windows_view()
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    plugin.name_constant(bv, address_of(func, 0))
    plugin.show_equates_table(bv)
    assert bn.TASKS and all(task.finished for task in bn.TASKS)
    built = len(bn.TASKS)
    plugin._RUNNING.add(plugin._view_key(bv))
    for command in (lambda: plugin.name_constant(bv, address_of(func, 0)), lambda: plugin.show_equates_table(bv),
                    lambda: plugin.remove_equate_command(bv), lambda: plugin.import_header(bv),
                    lambda: plugin.name_in_selection(bv, func.start, 5)):
        assert command() is None
    assert len(bn.TASKS) == built  # the busy view builds no task at all
    ready = plugin.TableTask(bv)
    assert plugin._launch(bv, ready) is None and ready.finished  # one passed in ready-made is finished
    plugin._RUNNING.clear()


def test_a_task_that_cannot_start_is_finished(monkeypatch):
    bv = make_view()
    monkeypatch.setattr(plugin.TableTask, "start", lambda self: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin.show_equates_table(bv)
    assert not plugin._RUNNING and bn.TASKS and all(task.finished for task in bn.TASKS)
    monkeypatch.setattr(plugin.TableTask, "finish", lambda self: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin.show_equates_table(bv)  # a failing finish is logged, the start failure still propagates
    assert any("could not finish" in text for _l, text, _g in bn.LOG)


def test_a_truncated_selection_is_scanned_again_for_the_chosen_value(monkeypatch):
    bv, func, _other = windows_view()
    monkeypatch.setattr(adapter, "scan_functions", functools.partial(adapter.scan_functions, max_sites=4))
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(bv, func.start, 5 * 7)
    assert not task.outcome.truncated
    assert {a for a, _o in ops(task.outcome.applied)} == {address_of(func, 0), address_of(func, 1), address_of(func, 5)}
    monkeypatch.setattr(adapter, "scan_functions", functools.partial(adapter.scan_functions, max_sites=2))
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(make_view_like(bv), func.start, 5 * 7)
    assert task.outcome.truncated and not task.outcome.applied
    assert "narrow" in bn.LOG[-1][1].lower()


def make_view_like(bv):
    fresh, _func, _other = windows_view()
    return fresh


def test_linux_constants_on_a_windows_view_keep_their_architecture_values():
    bv = make_view("windows-x86_64")
    bn.Settings().set_string(key("bundledSets"), "linux")
    answer(("get_text_line_input", "1"))
    task = plugin.look_up_value(bv)
    assert "SOCK_STREAM" in [c.name for c in task.found]
    bn.Settings().set_string(key("bundledSets"), "all")
    answer(("get_text_line_input", "1"))
    assert "SOCK_STREAM" in [c.name for c in plugin.look_up_value(bv).found]


@pytest.mark.parametrize("platform, arch, size, tokens, value, name", [
    ("windows-x86", "x86", 4, push_signed(0x80000002, 4), 0xFFFFFFFF80000002, "HKEY_LOCAL_MACHINE"),
    ("windows-x86_64", "x86_64", 8, cmp_signed("eax", -1, 4, 8), 0xFFFFFFFFFFFFFFFF, "INFINITE"),
    ("windows-x86_64", "x86_64", 8, cmp_signed("eax", 0xC0000022, 4, 8), 0xFFFFFFFFC0000022, "STATUS_ACCESS_DENIED"),
])
def test_naming_a_sign_extended_immediate_sets_its_display(platform, arch, size, tokens, value, name):
    bv = make_view(platform, arch, size)
    func = add_function(bv, 0x401000, [tokens, tokens])
    answer(("get_large_choice_input", pick(name)), ("get_form_input", [1, False]))
    task = plugin.name_constant(bv, 0x401000)
    assert task.completed and len(task.outcome.applied) == 2 and not task.outcome.errors
    width = tokens[-1].size
    type_id = bv.get_type_id(task.outcome.enum_types[0])
    operand = 0 if tokens[0].text == "push" else 1
    assert display(func, 0x401000, value, operand) == (ENUM, type_id)
    assert bv.get_type_by_name(task.outcome.enum_types[0]).width == width


def test_selection_counts_a_sign_extended_immediate_with_its_plain_twin():
    bv = make_view()
    func = add_function(bv, 0x401000, [cmp_signed("eax", -1, 4, 8), mov("ecx", 0xFFFFFFFF)])
    answer(("get_large_choice_input", pick("INFINITE")), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(bv, func.start, 10)
    assert labels("get_large_choice_input")[0][0] == "Name for 0xffffffff"  # one value only: no value prompt
    assert len(task.outcome.applied) == 2


def test_a_sign_extended_disassembly_operand_pairs_with_its_hlil_twin():
    bv = make_view()
    func = add_function(bv, 0x401000, [cmp_signed("ecx", 0x80000002, 4, 8), call(0x405000)])
    hlil_call(func, address_of(func, 0), "RegCloseKey", 0x405000, [(0x80000002, 4, 0, address_of(func, 0))], bv)
    answer(("get_choice_input", 0), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert set(ops(task.outcome.applied)) == {(address_of(func, 0), 1), (address_of(func, 0), 0)}


# --------------------------------------------------------------------------- the stored record, cancellation, values


def test_a_change_that_would_pass_the_size_limit_of_the_record_is_refused(monkeypatch):
    bv, func, _other = windows_view()
    bn.STATE["ui"] = True
    monkeypatch.setattr(state_mod, "MAX_JSON", 100)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert not task.completed and not bv._displays and adapter.STATE_KEY not in bv._metadata
    assert bv.get_type_by_name("HKEY_DEFINES_32") is None
    assert any("would exceed their size limit" in text and "nothing was changed" in text
               for level, text, _g in bn.LOG if level == "error")
    assert not any("failed" in text for _l, text, _g in bn.LOG)
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    assert not plugin.name_in_selection(bv, func.start, 5 * 7).completed and not bv._displays


def test_an_operand_shown_through_an_enumeration_with_a_long_type_id_is_left_unchanged_and_reported():
    """Binary Ninja builds PDB, DWARF and demangled type ids from the full name; the record holds 256 characters."""
    long_id = 'pdb:["Outer<' + "T" * 300 + '>","Keys"]'
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("ecx", 0x80000002)])
    name = bn.QualifiedName(["Outer<" + "T" * 300 + ">", "Keys"])
    bv.define_user_type(name, bn.Type.enumeration(None, [("KEY_LM", 0x80000002)], 4))
    bv._type_ids[name] = long_id
    func.set_int_display_type(address_of(func, 0), 0x80000002, 1, ENUM, enum_display_typeid=long_id)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [1, True]))  # this function, Replace ticked
    task = plugin.name_constant(bv, address_of(func, 1))
    assert task.completed and ops(task.outcome.applied) == ((address_of(func, 1), 1),)
    assert ops(task.outcome.kept) == ((address_of(func, 0), 1),)
    assert display(func, address_of(func, 0), 0x80000002, 1) == (ENUM, long_id)
    assert display(func, address_of(func, 1), 0x80000002, 1) == (ENUM, bv.get_type_id("HKEY_DEFINES_32"))
    assert any("type id is longer than 256 characters, which the record cannot hold; it was left unchanged" in text
               for _l, text, _g in bn.LOG)  # the headless report
    assert not any("failed" in text or "ParseError" in text for _l, text, _g in bn.LOG)
    stored = adapter.load_state(bv, strict=True)
    assert [(site.address, site.prev_typeid) for site in stored.equates[0].sites] == [(address_of(func, 1), "")]


def test_an_import_that_would_pass_the_size_limit_of_the_record_changes_nothing(tmp_path, monkeypatch):
    bv = make_view()
    header = tmp_path / "net.h"
    header.write_bytes(b"#define AF_INET 2\n#define SOCK_STREAM 1\n")
    monkeypatch.setattr(state_mod, "MAX_JSON", 50)
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    task = plugin.import_header(bv)
    assert not task.completed and not bv.user_types and adapter.STATE_KEY not in bv._metadata
    assert any("would exceed their size limit" in text for _l, text, _g in bn.LOG)


def test_a_removal_refused_by_the_size_limit_is_reported(monkeypatch):
    bv, func, _other = windows_view()
    name_two(bv, func)

    def refuse(*_args):
        raise StateTooLarge("more than 10 characters")

    # Remove Equate... calls remove_equate_sites, the one removal (the lossy three-item form is gone)
    monkeypatch.setattr(adapter, "remove_equate_sites", refuse)
    answer(("get_large_choice_input", 0))
    assert not plugin.remove_equate_command(bv).completed
    assert any("would exceed their size limit" in text for _l, text, _g in bn.LOG)


def test_equates_table_can_be_cancelled_with_many_small_equates():
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_LOCAL_MACHINE", 0x80000002)], 4))
    add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    state = State()
    for index in range(20):  # 2,000 sites, fewer than 256 per equate
        equate = Equate(f"NAME_{index}", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "user")
        state = state.with_applied(equate, [Site(0x401000 + site, 1, 0x80000002, "x86_64") for site in range(100)])
    adapter.save_state(bv, state)
    bn.BackgroundTaskThread.cancel_after = 5
    task = plugin.show_equates_table(bv)
    assert not task.completed and any("cancelled" in text for _l, text, _g in bn.LOG)
    bn.BackgroundTaskThread.cancel_after = None
    assert plugin.show_equates_table(bv).completed


def _cancel_after(function):
    """``function``, after which the user presses Cancel (every later read of ``cancelled`` is True)."""

    def wrapper(*args, **kwargs):
        result = function(*args, **kwargs)
        bn.BackgroundTaskThread.cancel_after = 0
        return result

    return wrapper


@pytest.mark.parametrize("step", ["parse_defines", "plan_import"])
def test_import_cancelled_after_reading_the_header_changes_nothing(tmp_path, monkeypatch, step):
    bv = make_view()
    header = tmp_path / "many.h"
    header.write_bytes(b"".join(b"#define F%d_X %d\n" % (index, index) for index in range(10)))
    monkeypatch.setattr(plugin, step, _cancel_after(getattr(plugin, step)))
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    task = plugin.import_header(bv)
    assert not task.completed and not bv.user_types and adapter.STATE_KEY not in bv._metadata
    assert any("cancelled" in text for _l, text, _g in bn.LOG)


def test_import_skips_names_longer_than_an_identifier_may_be(tmp_path):
    bv = make_view()
    header = tmp_path / "long.h"
    header.write_bytes(b"#define A_" + b"X" * 130 + b" 1\n#define A_OK 2\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    task = plugin.import_header(bv)
    assert task.completed and [plan.type_name for plan in task.plans] == ["A_DEFINES_32"]
    assert [(m.name, m.value) for m in bv.get_type_by_name("A_DEFINES_32").members] == [("A_OK", 2)]
    assert any("name too long: 1" in text for _l, text, _g in bn.LOG)


def test_an_import_planning_problem_is_reported_not_a_failure(tmp_path, monkeypatch):
    bv = make_view()
    header = tmp_path / "net.h"
    header.write_bytes(b"#define AF_INET 2\n")

    def refuse(*_args, **_kwargs):
        raise ParseError("'AF_X' is not a C identifier")

    monkeypatch.setattr(plugin, "plan_import", refuse)
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    assert not plugin.import_header(bv).completed and not bv.user_types
    assert any("is not a C identifier" in text for level, text, _g in bn.LOG if level == "error")
    assert not any("ImportTask failed" in text for _l, text, _g in bn.LOG)


@pytest.mark.parametrize("platform, arch, size, value", [
    ("windows-x86_64", "x86_64", 8, -1), ("linux-x86_64", "x86_64", 8, -1), ("linux-aarch64", "aarch64", 8, 0xFF),
    # architectures without a bundled-data tag still get their ABI's unsigned char
    ("linux-rv32gc", "rv32gc", 4, 0xFF), ("linux-ppc32", "ppc_spe", 4, 0xFF), ("linux-ppc32", "ppc_ps", 4, 0xFF),
    ("linux-ppcvle", "ppcvle", 4, 0xFF), ("linux-mipsel", "mipsel32", 4, -1), ("mac-ppc", "ppc", 4, -1),
])
def test_import_evaluates_character_constants_with_the_targets_char(tmp_path, platform, arch, size, value):
    bv = make_view(platform, arch, size)
    header = tmp_path / "delim.h"
    header.write_bytes(b"#define DELIM_END '\\xff'\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    (plan,) = plugin.import_header(bv).plans
    assert plan.added == (("DELIM_END", value & 0xFFFFFFFF),) and plan.width == 4 and plan.create


@pytest.mark.parametrize("platform, arch, size, value", [
    ("linux-aarch64", "aarch64", 8, 0xFF), ("linux-armv7", "armv7", 4, 0xFF), ("linux-rv32gc", "rv32gc", 4, 0xFF),
    ("windows-x86_64", "x86_64", 8, -1), ("linux-x86_64", "x86_64", 8, -1), ("mac-aarch64", "aarch64", 8, -1),
])
def test_import_evaluates_a_cast_to_plain_char_with_the_targets_char(tmp_path, platform, arch, size, value):
    bv = make_view(platform, arch, size)
    header = tmp_path / "mark.h"
    header.write_bytes(b"#define X ((char)0xff)\n#define MARK_SIGNED ((signed char)0xff)\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    plans = plugin.import_header(bv).plans
    assert {name: (member, plan.width) for plan in plans for name, member in plan.added} == {
        "X": (value & 0xFFFFFFFF, 4), "MARK_SIGNED": (0xFFFFFFFF, 4)}  # signed char is -1 on every target


def test_look_up_a_negative_value_lists_its_64_bit_names_too():
    bv = make_view("linux-x86_64")
    answer(("get_text_line_input", "-1"))
    names = {c.name for c in plugin.look_up_value(bv).found}
    assert {"MAP_FAILED", "PR_SET_PTRACER_ANY", "RTLD_NEXT", "TCP_REPAIR_OFF_NO_WP"} <= names
    windows = make_view()
    answer(("get_text_line_input", "-1"))
    assert "INFINITE" in {c.name for c in plugin.look_up_value(windows).found}  # its 32-bit names stay
    answer(("get_text_line_input", "-2147483646"))
    assert "HKEY_LOCAL_MACHINE" in {c.name for c in plugin.look_up_value(windows).found}


@pytest.mark.parametrize("loose_value, loose_size, expected", [
    (0x18, 4, 0), (0x80000002, 4, 1),
    (0xFFFFFFFF80000002, 8, 1), (0x80000002, 8, 1),  # sign and zero extensions of the chosen 4-byte value
    (2, 1, 0), (2, 2, 0), (0x180000002, 8, 0),  # same low bytes, another value
])
def test_the_not_displayable_count_names_only_constants_of_the_chosen_value(loose_value, loose_size, expected):
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), call(0x405000)])
    hlil_call(func, address_of(func, 1), "RegCloseKey", 0x405000,
              [(0x80000002, 4, 1, address_of(func, 0)), (loose_value, loose_size, 0xFFFFFFFF, 0)], bv)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 1))
    assert task.completed and task.outcome.not_displayable == exactly(expected)
    assert f", {expected} not displayable at the cursor's line" in bn.LOG[-1][1] and "at least" not in bn.LOG[-1][1]


def test_the_not_displayable_count_is_exact_for_more_than_4096_constants_within_the_caps():
    """An HLIL array initializer with thousands of operand-less copies of the value, within the scan caps
    (16 statements, 64 lines of each, 512 tokens of a line): the report counts each one, with no "at least"."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    lines = [loose_constants(0x80000002, 4, MAX_TOKENS) for _ in range(9)]  # 4608 copies of the value
    lines.append(loose_constants(0xFFFFFFFF80000002, 8, 100) + loose_constants(0x18, 4, 200))
    hlil_statement(func, 0x401000, lines)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, 0x401000)
    expected = 9 * MAX_TOKENS + 100  # the 8-byte copies hold the 4-byte value too; the 0x18 ones are not counted
    assert expected > 4096 and task.completed and task.outcome.not_displayable == exactly(expected)
    assert ops(task.outcome.applied) == ((0x401000, 1),)
    assert f", {expected} not displayable" in bn.LOG[-1][1] and "at least" not in bn.LOG[-1][1]


def test_the_not_displayable_count_is_a_lower_bound_when_the_scan_caps_cut_it():
    """70 lines of 512 copies plus 100 more on the first line: 32768 are read, and the report says "at least"."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    lines = [loose_constants(0x80000002, 4, MAX_TOKENS) for _ in range(70)]
    lines[0] = lines[0] + loose_constants(0x80000002, 4, 100)
    hlil_statement(func, 0x401000, lines)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, 0x401000)
    nd = task.outcome.not_displayable
    assert task.completed and nd.value == 32768 and nd.lower_bound
    assert ops(task.outcome.applied) == ((0x401000, 1),)
    assert "at least 32768 not displayable" in bn.LOG[-1][1]
    bn.STATE["ui"] = True  # the Markdown report says it too
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    plugin.name_constant(bv, 0x401000)
    markdown = bn.REPORTS[-1][2]
    assert "(not displayable) | at least 32768 |" in markdown and "read only up to its limits" in markdown


def test_aarch64_immediates_without_a_size_are_named_at_64_bits():
    bv = make_view("linux-aarch64", "aarch64", 8)
    wide = mnemonic("mov") + [reg("x0"), sep(), imm(0x100000000, 0, "#0x100000000")]
    minus_one = mnemonic("mov") + [reg("x0"), sep(), imm(0xFFFFFFFFFFFFFFFF, 0, "#-1")]
    func = add_function(bv, 0x401000, [wide, minus_one])
    answer(("get_large_choice_input", None))
    plugin.name_constant(bv, address_of(func, 0))
    assert labels("get_large_choice_input")[0][0] == "Name for 0x100000000"
    answer(("get_large_choice_input", pick("RTLD_NEXT")), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 1))
    assert task.completed and ops(task.outcome.applied) == ((address_of(func, 1), 1),)
    (enum_type,) = task.outcome.enum_types
    assert bv.get_type_by_name(enum_type).width == 8
    assert display(func, address_of(func, 1), 0xFFFFFFFFFFFFFFFF, 1) == (ENUM, bv.get_type_id(enum_type))


def test_a_name_whose_header_enumeration_holds_an_alias_gets_its_own_enumeration(tmp_path):
    bv = make_view()
    bn.Settings().set_string(key("bundledSets"), "none")
    header = tmp_path / "dev.h"
    header.write_bytes(b"#define DEV_OK 0\n#define DEV_NONE 0\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    assert plugin.import_header(bv).completed
    func = add_function(bv, 0x401000, [mov("ecx", 0)])
    answer(("get_large_choice_input", pick("DEV_NONE")), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, 0x401000)
    assert task.outcome.enum_types == ("DEV_DEFINES_32_2",) and task.outcome.applied
    assert [(m.name, m.value) for m in bv.get_type_by_name("DEV_DEFINES_32_2").members] == [("DEV_NONE", 0)]
    assert display(func, 0x401000, 0, 1) == (ENUM, bv.get_type_id("DEV_DEFINES_32_2"))


#: Member names the corpus leaves out (and so never offers), which the enumeration display can still show.
HIDDEN_NAMES = ["B$TWO", "ÉTAT_TWO", "B" * 129]


@pytest.mark.parametrize("alias", HIDDEN_NAMES)
def test_a_view_enumeration_whose_alias_is_never_offered_is_not_used_for_the_name(alias):
    bv = make_view()
    bn.Settings().set_string(key("bundledSets"), "none")
    bv.define_user_type("KIND", bn.Type.enumeration(None, [(alias, 5), ("A_ONE", 5)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    answer(("get_large_choice_input", pick("A_ONE")), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, 0x401000)
    assert [label.split(" ")[0] for label in labels("get_large_choice_input")[0][2][1:]] == ["A_ONE"]
    assert task.completed and task.outcome.enum_types == ("KIND_DEFINES_32",) and task.outcome.applied
    assert [(m.name, m.value) for m in bv.get_type_by_name("KIND_DEFINES_32").members] == [("A_ONE", 5)]
    assert display(func, 0x401000, 5, 1) == (ENUM, bv.get_type_id("KIND_DEFINES_32"))
    assert State.from_json(bv.query_metadata(adapter.STATE_KEY)).equates[0].enum_type == "KIND_DEFINES_32"


@pytest.mark.parametrize("alias", HIDDEN_NAMES)
def test_a_type_library_enumeration_whose_alias_is_never_offered_is_not_imported_for_the_name(alias):
    bv = make_view()
    bn.Settings().set_string(key("bundledSets"), "none")
    bv.add_type_library(bn.TypeLibrary("user32.dll", {"MSG_KIND": bn.Type.enumeration(
        None, [(alias, 5), ("KIND_FIVE", 5)], 4)}))
    func = add_function(bv, 0x401000, [mov("ecx", 5)])
    answer(("get_large_choice_input", pick("KIND_FIVE")), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, 0x401000)
    assert task.completed and task.outcome.enum_types == ("MSG_KIND_DEFINES_32",) and task.outcome.applied
    assert not task.outcome.errors and not bv._library_types  # nothing is imported from the library
    assert [(m.name, m.value) for m in bv.get_type_by_name("MSG_KIND_DEFINES_32").members] == [("KIND_FIVE", 5)]
    assert display(func, 0x401000, 5, 1) == (ENUM, bv.get_type_id("MSG_KIND_DEFINES_32"))


def test_an_il_twin_whose_low_byte_only_matches_is_not_named():
    """A 1-byte HLIL constant 2 at the address of `mov ecx, 0x80000002` is another value, not its twin."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), call(0x405000)])
    hlil_call(func, address_of(func, 0), "f", 0x405000, [(2, 1, 0, address_of(func, 0))], bv)
    answer(("get_choice_input", 0), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert ops(task.outcome.applied) == ((address_of(func, 0), 1),) and task.outcome.enum_types == ("HKEY_DEFINES_32",)
    assert bv.get_type_by_name("HKEY_DEFINES_8") is None and display(func, address_of(func, 0), 2, 0) == (0, "")
    # nor does a 1-byte 2 next to 0x80000002 on the chosen line make that line hold the value twice: the HLIL
    # twin of 0x80000002 is still paired with it
    paired = make_view()
    func = add_function(paired, 0x401000, [mnemonic("op") + [imm(0x80000002, 4), sep(), imm(2, 1)], call(0x405000)])
    hlil_call(func, address_of(func, 0), "f", 0x405000, [(0x80000002, 4, 5, address_of(func, 0))], paired)
    answer(("get_choice_input", 0), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(paired, address_of(func, 0))
    assert set(ops(task.outcome.applied)) == {(address_of(func, 0), 0), (address_of(func, 0), 5)}


def test_an_il_twin_of_another_width_is_named_only_when_the_name_names_it_there():
    """A 4-byte 0xffffffff is the sign extension of the 1-byte 0xff, but a name for 255 does not name it;
    a 4-byte 0xff (the zero extension) it does name."""
    for twin, named in ((0xFFFFFFFF, False), (0xFF, True)):
        bv = make_view()
        func = add_function(bv, 0x401000, [mov("cl", 0xFF, 1), call(0x405000)])
        hlil_call(func, address_of(func, 0), "f", 0x405000, [(twin, 4, 0, address_of(func, 0))], bv)
        answer(("get_choice_input", 0), ("get_large_choice_input", 0), ("get_text_line_input", "MY_BYTE_ALL"),
               ("get_form_input", [0, False]))
        task = plugin.name_constant(bv, address_of(func, 0))
        expected = {(address_of(func, 0), 1)} | ({(address_of(func, 0), 0)} if named else set())
        assert set(ops(task.outcome.applied)) == expected, hex(twin)
        assert ("USER_DEFINES_32" in task.outcome.enum_types) is named
        if not named:
            assert display(func, address_of(func, 0), twin, 0) == (0, "") and bv.get_type_by_name("USER_DEFINES_32") \
                is None


def test_selection_counts_read_at_least_when_the_scan_stopped_at_its_cap(monkeypatch):
    bv, func, _other = windows_view()
    monkeypatch.setattr(adapter, "scan_functions", functools.partial(adapter.scan_functions, max_sites=2))
    answer(("get_large_choice_input", None))
    plugin.name_in_selection(bv, func.start, 5 * 7)
    assert labels("get_large_choice_input")[0][2] == ["0x80000002 (32-bit, at least 1 operand)",
                                                      "0xffffffff80000002 (64-bit, at least 1 operand)"]
    assert any("operand counts are lower bounds" in text for _l, text, _g in bn.LOG)


def test_a_selection_with_more_values_than_are_listed_says_so(monkeypatch):
    bv, func, _other = windows_view()
    monkeypatch.setattr(plugin, "MAX_VALUES", 2)
    answer(("get_large_choice_input", None))
    plugin.name_in_selection(bv, func.start, 5 * 7)
    assert labels("get_large_choice_input")[0][2] == ["0x5 (32-bit, 2 operands)", "0x80000002 (32-bit, 2 operands)"]
    assert any("more than 2 values; the 2 most frequent are listed" in text for _l, text, _g in bn.LOG)
    assert not any("lower bounds" in text for _l, text, _g in bn.LOG)  # every operand was read: exact counts
    bn.LOG.clear()
    monkeypatch.setattr(plugin, "MAX_VALUES", 5)  # exactly as many values as are listed: nothing to say
    answer(("get_large_choice_input", None))
    plugin.name_in_selection(bv, func.start, 5 * 7)
    assert len(labels("get_large_choice_input")[-1][2]) == 5 and not any("values;" in t for _l, t, _g in bn.LOG)


class _UnreadableLine:
    """An HLIL line whose tokens Binary Ninja cannot give."""

    @property
    def tokens(self):
        raise RuntimeError("no tokens")


def test_the_not_displayable_count_is_a_lower_bound_when_a_part_of_the_il_cannot_be_read():
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    statement = hlil_statement(func, 0x401000, [loose_constants(0x80000002, 4, 3)])
    statement._lines.append(_UnreadableLine())
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, 0x401000)
    assert task.completed and task.outcome.not_displayable.value == 3 and task.outcome.not_displayable.lower_bound
    assert "at least 3 not displayable" in bn.LOG[-1][1]


# --------------------------------------------------------------------------- counts that are exact or say "at least"


def test_the_not_displayable_count_has_every_numeric_il_token_that_is_not_offered():
    """A possible address without an operand index and an integer with an operand index at address zero hold the
    chosen value and are offered as no site: both are counted, exactly."""
    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002)])
    hlil_statement(func, 0x401000, [[token(TT.PossibleAddressToken, "0x80000002", 0x80000002, 0),
                                     token(TT.IntegerToken, "0x80000002", 0x80000002, 4, 1, 0)]])
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, 0x401000)
    assert task.completed and task.outcome.not_displayable == exactly(2)
    assert ops(task.outcome.applied) == ((0x401000, 1),)
    assert ", 2 not displayable" in bn.LOG[-1][1] and "at least" not in bn.LOG[-1][1]


class _Unreadable:
    """A function whose instructions Binary Ninja cannot give."""

    start = 0x500000

    @property
    def instructions(self):
        raise RuntimeError("no basic blocks")


def test_a_wider_scope_names_what_it_could_not_read(monkeypatch):
    bv, func, other = windows_view()
    monkeypatch.setattr(adapter, "all_functions", lambda _bv, _gaps=None: [_Unreadable(), func, other])
    answer(("get_large_choice_input", HKLM), ("get_form_input", [2, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    problem = "1 function could not be read, so matching operands there were not found and not changed"
    assert task.completed and task.outcome.applied and problem in task.outcome.errors
    assert problem in bn.LOG[-1][1]
    answer(("get_large_choice_input", HKLM), ("get_form_input", [0, False]))  # this operand: no scan, no problem
    assert not plugin.name_constant(bv, address_of(func, 5)).outcome.errors


def test_selection_counts_read_at_least_when_a_part_of_the_code_could_not_be_read(monkeypatch):
    bv, func, _other = windows_view()
    monkeypatch.setattr(adapter, "functions_in_range", lambda *_a: [func, _Unreadable()])
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(bv, func.start, 5 * 7)
    assert labels("get_large_choice_input")[0][2][:2] == ["0x5 (32-bit, at least 2 operands)",
                                                          "0x80000002 (32-bit, at least 2 operands)"]
    assert any("in the selection 1 function could not be read, so the operand counts are lower bounds" in text
               for _l, text, _g in bn.LOG)
    problem = "1 function could not be read, so matching operands there were not found and not changed"
    assert task.completed and task.outcome.applied and task.outcome.errors == (problem,)
    monkeypatch.setattr(adapter, "functions_in_range", lambda *_a: [_Unreadable()])
    plugin.name_in_selection(bv, func.start, 5 * 7)
    assert any("No integer operand in the selection" in text and "(1 function could not be read)" in text
               for _l, text, _g in bn.LOG)


def test_the_equates_table_says_at_least_when_a_display_cannot_be_read():
    bv, func, _other = windows_view()
    name_two(bv, func)
    func.display_error = RuntimeError("gated")
    task = plugin.show_equates_table(bv)
    assert task.completed and sorted(task.live.values()) == [0, 0] and sorted(task.unknown.values()) == [1, 2]
    assert "2 operands, at least 0 still shown" in bn.LOG[-1][1]
    func.display_error = None
    task = plugin.show_equates_table(bv)
    assert sorted(task.live.values()) == [1, 2] and set(task.unknown.values()) == {0}
    assert "at least" not in bn.LOG[-1][1]


def test_remove_equate_keeps_what_it_cannot_read_and_says_so():
    bv, func, _other = windows_view()
    name_two(bv, func)
    func.display_error = RuntimeError("gated")
    answer(("get_large_choice_input", 0))
    task = plugin.remove_equate_command(bv)
    assert task.completed and task.restored == 0
    assert bn.LOG[-1][1].startswith("Symbolic Constants: HKEY_LOCAL_MACHINE stays recorded\n")  # the title too
    assert "Whether 2 operands still show it could not be told" in bn.LOG[-1][1]
    assert "stays recorded" in bn.LOG[-1][1] and "Removed the equate" not in bn.LOG[-1][1]
    assert "run Remove Equate... again to retry them." in bn.LOG[-1][1]  # a read failed: a retry may tell
    stored = State.from_json(bv.query_metadata(adapter.STATE_KEY))
    assert sorted(len(equate.sites) for equate in stored.equates) == [1, 2]  # nothing left the record
    func.display_error = None
    answer(("get_large_choice_input", 0))
    assert plugin.remove_equate_command(bv).restored == 2 and "could not be read" not in bn.LOG[-1][1]
    assert bn.LOG[-1][1].startswith("Symbolic Constants: removed HKEY_LOCAL_MACHINE\n")


def test_look_up_notes_the_enumerations_it_could_not_search(monkeypatch):
    monkeypatch.setattr(adapter.corpus_mod, "MAX_SOURCE_FAMILIES", 1)
    bv = make_view()
    for index in range(2):
        bv.define_user_type(f"KIND{index}", bn.Type.enumeration(None, [(f"KIND{index}_FIVE", 5)], 4))
    bn.STATE["ui"] = True
    answer(("get_text_line_input", "5"))
    task = plugin.look_up_value(bv)
    assert task.completed and "KIND0_FIVE" in {c.name for c in task.found} and "KIND1_FIVE" not in {
        c.name for c in task.found}
    assert "The view holds more enumerations than are searched" in bn.REPORTS[-1][2]


def test_the_wider_scopes_leave_displacements_out_except_the_chosen_operand():
    bv = make_view()
    func = add_function(bv, 0x401000, [cmp_memory("rbp", 8, 5), cmp_memory("rbp", 8, 6), mov("ecx", 8)])
    answer(("get_choice_input", 0), ("get_large_choice_input", 0), ("get_text_line_input", "MY_EIGHT"),
           ("get_form_input", [1, False]))
    task = plugin.name_constant(bv, func.start)
    # the chosen displacement and the immediate 8 (another width, so another enumeration); not the other [rbp-0x8]
    assert set(ops(task.outcome.applied)) == {(func.start, 0), (address_of(func, 2), 1)}


# --------------------------------------------------------------------------- name stability


def test_importing_an_alias_of_a_named_value_never_changes_the_name_it_shows(tmp_path):
    """WM_KEYDOWN was applied to 0x100 through WM_DEFINES_32; a header defining WM_KEYFIRST as 0x100 too must not
    add it there (the display shows one member per value), so the header family goes to WM_DEFINES_32_2."""
    from symbolic_constants.core.enumplan import aliased_values

    bv = make_view()
    func = add_function(bv, 0x401000, [mov("ecx", 0x100), mov("ecx", 0x102)])
    answer(("get_large_choice_input", pick("WM_KEYDOWN")), ("get_form_input", [0, False]))
    assert plugin.name_constant(bv, func.start).outcome.enum_types == ("WM_DEFINES_32",)
    answer(("get_large_choice_input", pick("WM_CHAR")), ("get_form_input", [0, False]))
    assert plugin.name_constant(bv, address_of(func, 1)).outcome.changed_types == ("WM_DEFINES_32",)
    before = [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members]
    assert before == [("WM_KEYDOWN", 0x100), ("WM_CHAR", 0x102)]
    header = tmp_path / "winuser_part.h"
    header.write_bytes(b"#define WM_KEYFIRST 0x100\n#define WM_KEYDOWN 0x100\n#define WM_CHAR 0x102\n")
    answer(("get_open_filename_input", str(header)), ("get_text_line_input", ""))
    task = plugin.import_header(bv)
    assert task.completed and [(p.type_name, p.create) for p in task.plans] == [("WM_DEFINES_32_2", True)]
    assert [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32_2").members] == [
        ("WM_KEYFIRST", 0x100), ("WM_KEYDOWN", 0x100), ("WM_CHAR", 0x102)]  # the header keeps its own aliases
    members = [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members]
    assert members == before and 0x100 not in aliased_values(members, 4)  # no WM_KEYFIRST: 0x100 shows WM_KEYDOWN
    assert display(func, func.start, 0x100, 1) == (ENUM, bv.get_type_id("WM_DEFINES_32"))
    table = plugin.show_equates_table(bv)
    assert sorted(table.live.values()) == [1, 1] and set(table.unknown.values()) == {0}
    assert "at least" not in bn.LOG[-1][1]


def test_a_type_name_binary_ninja_cannot_look_up_is_never_replaced(monkeypatch):
    """One get_type_by_name failure while planning: the user's WM_DEFINES_32 stays as it is and WM_DEFINES_32_2
    takes the name."""
    bv = make_view()
    mine = bn.Type.enumeration(None, [("MY_OWN", 0x100), ("MY_OTHER", 0x100)], 4)
    bv.define_user_type("WM_DEFINES_32", mine)
    func = add_function(bv, 0x401000, [mov("ecx", 0x100)])
    original = bv.get_type_by_name
    failures = []

    def once(name):
        if str(bn.QualifiedName(name)) == "WM_DEFINES_32" and not failures:
            failures.append(name)
            raise RuntimeError("core error")
        return original(name)

    monkeypatch.setattr(bv, "get_type_by_name", once)
    answer(("get_large_choice_input", pick("WM_KEYDOWN")), ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, func.start)
    assert failures and task.outcome.changed_types == ("WM_DEFINES_32_2",) and task.outcome.errors == ()
    assert bv.user_types[bn.QualifiedName("WM_DEFINES_32")] is mine
    assert [(m.name, m.value) for m in bv.get_type_by_name("WM_DEFINES_32").members] == [("MY_OWN", 0x100),
                                                                                       ("MY_OTHER", 0x100)]
    assert display(func, func.start, 0x100, 1) == (ENUM, bv.get_type_id("WM_DEFINES_32_2"))


def test_the_equates_table_says_at_least_when_the_enumeration_holds_the_value_under_another_name_too():
    bv, func, _other = windows_view()
    name_two(bv, func)
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(
        None, [("HKEY_LOCAL_MACHINE", 0x80000002), ("MY_ALIAS", 0x80000002)], 4))
    task = plugin.show_equates_table(bv)
    assert sorted(task.live.values()) == [0, 1] and sorted(task.unknown.values()) == [0, 2]
    assert "2 operands, at least 0 still shown" in bn.LOG[-1][1] and "1 operand, 1 still shown" in bn.LOG[-1][1]



def test_an_enumeration_binary_ninja_cannot_look_up_reads_at_least_0_and_stays_recorded(monkeypatch):
    """A lookup that raises is not "the enumeration is gone": the table says at least 0 where it cannot tell which
    member the operands show.  The record holds the enumeration's type id, so Remove Equate needs no lookup: it
    decides each site by its display."""
    bv, func, _other = windows_view()
    name_two(bv, func)
    monkeypatch.setattr(bv, "get_type_by_id", lambda type_id: 1 / 0)
    task = plugin.show_equates_table(bv)
    assert task.completed and set(task.live.values()) == {0} and sorted(task.unknown.values()) == [1, 2]
    assert "2 operands, at least 0 still shown" in bn.LOG[-1][1] and \
        "1 operand, at least 0 still shown" in bn.LOG[-1][1]
    answer(("get_large_choice_input", 0))
    assert plugin.remove_equate_command(bv).restored == 2  # every display was read: no lookup was needed


def test_a_format_1_record_whose_enumeration_cannot_be_looked_up_stays_recorded(monkeypatch):
    """A record of the earlier format holds no type id: it is taken from the displays at its sites, each enumeration
    one of them shows read by its type id (never asked by the recorded name, so a raising get_type_id changes
    nothing).  While the enumeration the displays show cannot be read, the table says at least 0 and Remove Equate
    changes nothing, keeps every operand recorded and says that a retry may tell (a read failed)."""
    bv, func, _other = windows_view()
    name_two(bv, func)
    import json
    document = json.loads(bv.query_metadata(adapter.STATE_KEY))
    document["version"] = 1
    for equate in document["equates"]:
        equate.pop("type_id")
        equate["sites"] = [site[:6] for site in equate["sites"]]
    bv.store_metadata(adapter.STATE_KEY, json.dumps(document))
    stored = bv.query_metadata(adapter.STATE_KEY)
    displays = dict(bv._displays)
    monkeypatch.setattr(bv, "get_type_id", lambda name: 1 / 0)
    task = plugin.show_equates_table(bv)
    assert task.completed and sorted(task.live.values()) == [1, 2] and set(task.unknown.values()) == {0}
    monkeypatch.setattr(bv, "get_type_by_id", lambda type_id: 1 / 0)
    task = plugin.show_equates_table(bv)
    assert task.completed and set(task.live.values()) == {0} and sorted(task.unknown.values()) == [1, 2]
    answer(("get_large_choice_input", 0))
    removed = plugin.remove_equate_command(bv)
    assert removed.completed and removed.restored == 0
    assert bn.LOG[-1][1].startswith("Symbolic Constants: HKEY_LOCAL_MACHINE stays recorded\n")
    assert "Whether 2 operands still show it could not be told" in bn.LOG[-1][1]
    assert "an enumeration one of its operands shows could not be read" in bn.LOG[-1][1]
    assert "run Remove Equate... again to retry them." in bn.LOG[-1][1]
    assert bv.query_metadata(adapter.STATE_KEY) == stored and bv._displays == displays
    monkeypatch.undo()
    answer(("get_large_choice_input", 0))
    assert plugin.remove_equate_command(bv).restored == 2  # retried once the enumeration can be looked up


def test_name_constant_counts_an_operand_the_extension_makes_show_the_name_as_already():
    """An operand shown through the family enumeration by hand, while another operand makes the command add the
    name to it: the report counts it as already showing the name, without Replace, and keeps nothing."""
    bv = make_view()
    bv.define_user_type("HKEY_DEFINES_32", bn.Type.enumeration(None, [("HKEY_CLASSES_ROOT", 0x80000000)], 4))
    func = add_function(bv, 0x401000, [mov("ecx", 0x80000002), mov("edx", 0x80000002)])
    type_id = bv.get_type_id("HKEY_DEFINES_32")
    func.set_int_display_type(0x401000, 0x80000002, 1, ENUM, enum_display_typeid=type_id)
    answer(("get_large_choice_input", HKLM), ("get_form_input", [1, False]))
    task = plugin.name_constant(bv, address_of(func, 1))
    assert task.completed and ops(task.outcome.applied) == ((address_of(func, 1), 1),)
    assert ops(task.outcome.already) == ((0x401000, 1),) and ops(task.outcome.kept) == ()
    assert "1 applied, 1 already shown, 0 kept" in bn.LOG[-1][1]
    assert display(func, 0x401000, 0x80000002, 1) == (ENUM, type_id)


# --------------------------------------------------------------------------- function lists that cannot be read


class _NoRanges:
    """A function whose address ranges Binary Ninja cannot give (so whether the selection holds it is unknown)."""

    start = 0x140003000

    @property
    def address_ranges(self):
        raise RuntimeError("no basic blocks")


def test_a_selection_says_at_least_when_a_function_s_address_ranges_cannot_be_read():
    bv, func, _other = windows_view()
    bv._functions[_NoRanges.start] = _NoRanges()
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(bv, func.start, 5 * 7)
    assert labels("get_large_choice_input")[0][2][:2] == ["0x5 (32-bit, at least 2 operands)",
                                                          "0x80000002 (32-bit, at least 2 operands)"]
    problem = "1 function could not be read, so matching operands there were not found and not changed"
    assert task.completed and task.outcome.applied and task.outcome.errors == (problem,)
    assert problem in bn.LOG[-1][1]


def test_a_function_list_binary_ninja_cannot_give_makes_every_count_a_lower_bound(monkeypatch):
    bv, func, other = windows_view()
    every = [func, other]
    monkeypatch.setattr(bv, "get_functions_containing", lambda address, plat=None: [f for f in every
                                                                                    if f.contains(address)])
    # the basic blocks at an address are another call of the core than the list of the view's functions
    monkeypatch.setattr(bv, "get_basic_blocks_at", lambda address: [bn.BasicBlock(f, bv) for f in every
                                                                    if f.contains(address)])

    def partial(_self):
        yield func
        raise RuntimeError("the function list is gone")

    monkeypatch.setattr(bn.BinaryView, "functions", property(partial))
    problem = ("the list of functions could not be read in full, so matching operands there were not found and not "
               "changed")
    answer(("get_large_choice_input", HKLM), ("get_form_input", [2, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert task.completed and task.outcome.applied and problem in task.outcome.errors
    assert (address_of(other, 0), 1) not in ops(task.outcome.applied)  # past the failure: not found, and said so
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", None))
    plugin.name_in_selection(bv, func.start, 5 * 7)
    assert labels("get_large_choice_input")[-2][2][:2] == ["0x5 (32-bit, at least 2 operands)",
                                                           "0x80000002 (32-bit, at least 2 operands)"]
    assert any("the list of functions could not be read in full, so the operand counts are lower bounds" in text
               for _l, text, _g in bn.LOG)
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [1, False]))
    program = plugin.name_in_selection(bv, func.start, 5 * 7)
    assert program.completed and program.outcome.errors == (problem,)
    monkeypatch.setattr(bn.BinaryView, "functions", property(lambda _self: 1 / 0))
    plugin.name_in_selection(bv, func.start, 5 * 7)
    assert any("No integer operand in the selection" in text and "(the list of functions could not be read in full)"
               in text for _l, text, _g in bn.LOG)


def test_name_constant_says_when_it_could_not_read_the_code_at_the_cursor(monkeypatch):
    bv, func, _other = windows_view()
    monkeypatch.setattr(bv, "get_functions_containing", lambda address, plat=None: 1 / 0)
    assert not plugin.name_constant(bv, address_of(func, 0)).completed
    assert any(f"No integer operand at {address_of(func, 0):#x}" in text and "could not give a part of the code"
               in text for _l, text, _g in bn.LOG)
    monkeypatch.undo()
    monkeypatch.setattr(bv.arch, "get_instruction_text", lambda data, address: 1 / 0)
    answer(("get_choice_input", None))
    plugin.name_constant(bv, address_of(func, 2))  # the HLIL operands are still offered
    assert len(labels("get_choice_input")[-1][2]) == 2
    assert any("could not give a part of the code at" in text and "may be missing from the list" in text
               for _l, text, _g in bn.LOG)
