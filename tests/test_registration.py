"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
MENU = "Symbolic Constants"
EXPECTED_COMMANDS = {
    f"{MENU}\\Name Constant...": "address",
    f"{MENU}\\Name Constant in Selection...": "range",
    f"{MENU}\\Look Up Value...": "view",
    f"{MENU}\\Show Equates Table": "view",
    f"{MENU}\\Remove Equate...": "view",
    f"{MENU}\\Import #define Constants from Header...": "view",
}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) and c["description"]
               for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.symbolic_constants.plugin"]
    assert sys.modules[f"{name}.symbolic_constants.bn_adapter"] is plugin.adapter
    assert f"{name}.symbolic_constants.core.defines" in sys.modules  # relative imports resolved inside the package
    for setting in ("bundledSets", "typeLibraries", "maxCandidates", "overwrite", "showReport"):
        assert bn.Settings().contains(f"symbolic_constants.{setting}"), setting


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.symbolic_constants.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.symbolic_constants.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.symbolic_constants.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) may import the repository's __init__.py as a top-level module
    # without a parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    table = commands[f"{MENU}\\Show Equates Table"]
    bv = bn.BinaryView(b"\x90" * 64, start=0x1000)
    assert table["is_valid"](bv) is True and table["is_valid"](None) is False
    task = table["action"](bv)
    assert task.completed and any("No equates are recorded" in text for _l, text, _g in bn.LOG)
    name_constant = commands[f"{MENU}\\Name Constant..."]
    assert name_constant["is_valid"](bv, 0x1000) is True and name_constant["is_valid"](bv, None) is False
    assert name_constant["action"](None, None) is None  # a failing action is logged, not raised
    assert any("name_constant failed" in t for lvl, t, _g in bn.LOG if lvl == "error")
    selection = commands[f"{MENU}\\Name Constant in Selection..."]
    assert selection["is_valid"](bv, 0x1000, 8) is True and selection["is_valid"](bv, 0x1000, 0) is False
