"""Every command flow with scripted prompts, against the stand-in API."""

from __future__ import annotations

import functools

import binaryninja as bn
import pytest

from symbolic_constants import bn_adapter as adapter
from symbolic_constants import plugin
from symbolic_constants.core.config import key
from symbolic_constants.core.state import State

from views import (add_function, address_of, call, cmp_memory, cmp_signed, hlil_call, make_view, mov, push,
                   push_signed, two_immediates)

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
    assert task.completed and task.outcome.applied == ((address_of(func, 1), 1),)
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
    assert {a for a, _o in task.outcome.applied} == {address_of(func, 0), address_of(func, 1), address_of(func, 5)}
    answer(("get_large_choice_input", HKLM), ("get_form_input", [2, False]))
    task = plugin.name_constant(bv, address_of(func, 0))
    assert (address_of(other, 0), 1) in task.outcome.applied and len(task.outcome.already) == 3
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
    assert task.outcome.applied == ((address_of(func, 3), 1),) and task.outcome.family == "USER"
    assert bv.get_type_by_name("USER_DEFINES_32") is not None
    assert "memory operand 0" in labels("get_choice_input")[0][2][0]
    answer(("get_choice_input", 1), ("get_large_choice_input", 0), ("get_text_line_input", "ZERO_ARG"),
           ("get_form_input", [0, False]))
    task = plugin.name_constant(bv, address_of(func, 4))
    assert task.outcome.applied == ((address_of(func, 4), 1),)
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
    assert values == ["0x5 (32-bit, 2 operands)", "0x80000002 (32-bit, 2 operands)", "0x0 (8-bit, 1 operands)",
                      "0x10 (16-bit, 1 operands)", "0xffffffff80000002 (64-bit, 1 operands)"]  # no displacement
    # every operand the chosen name matches, also the sign-extended 64-bit one
    assert {a for a, _o in task.outcome.applied} == {address_of(func, 0), address_of(func, 1), address_of(func, 5)}
    answer(("get_large_choice_input", VALUE_HKLM), ("get_large_choice_input", HKLM), ("get_form_input", [1, False]))
    task = plugin.name_in_selection(bv, func.start, 5 * 7)
    assert (address_of(other, 0), 1) in task.outcome.applied


def test_selection_without_operands_and_with_one_value():
    bv, func, _other = windows_view()
    plugin.name_in_selection(bv, address_of(func, 2), 5)
    assert any("No integer operand in the selection" in text for _l, text, _g in bn.LOG)
    answer(("get_large_choice_input", 1), ("get_form_input", [0, False]))
    task = plugin.name_in_selection(bv, address_of(func, 6), 5)
    assert task.outcome.applied == ((address_of(func, 6), 0),)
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
    assert "2 sites, 1 still shown" in text and "1 sites, 1 still shown" in text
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
    assert set(task.outcome.applied) == {(address_of(func, 0), 1), (address_of(func, 0), 0)}
    ambiguous = make_view()
    func = add_function(ambiguous, 0x401000, [two_immediates(7, 7)])
    hlil_call(func, address_of(func, 0), "f", 0x405000, [(7, 2, 0, address_of(func, 0))], ambiguous)
    answer(("get_choice_input", 0), ("get_large_choice_input", 0), ("get_text_line_input", "SEVEN"),
           ("get_form_input", [0, False]))
    task = plugin.name_constant(ambiguous, address_of(func, 0))
    assert task.outcome.applied == ((address_of(func, 0), 0),)  # the same value twice: no pairing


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
    assert {a for a, _o in task.outcome.applied} == {address_of(func, 0), address_of(func, 1), address_of(func, 5)}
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
    assert set(task.outcome.applied) == {(address_of(func, 0), 1), (address_of(func, 0), 0)}
