"""Keep the fake Binary Ninja API honest: compare it, and the plugin's calls, with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The module is skipped when no installation is
found; set ``BN_PYTHON_API`` to the directory that contains ``binaryninja/``
to check a specific installation.
"""

from __future__ import annotations

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "symbolic_constants"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    if os.environ.get("BN_PYTHON_API"):
        yield Path(os.environ["BN_PYTHON_API"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["show_message_box", "show_markdown_report", "get_text_line_input", "get_choice_input",
                       "get_large_choice_input", "get_open_filename_input", "get_form_input"],
    "__init__.py": ["core_ui_enabled"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address", "register_for_range"],
    ("settings.py", "Settings"): ["__init__", "register_group", "register_setting", "contains", "get_bool",
                                  "get_integer", "get_string", "set_bool", "set_integer", "set_string"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): ["read", "get_functions_containing", "get_basic_blocks_at", "get_symbol_at",
                                      "get_type_by_name", "get_type_id", "get_type_by_id", "get_type_name_by_id",
                                      "define_user_type", "define_user_types", "import_library_type", "rename_type",
                                      "store_metadata", "query_metadata", "get_metadata", "remove_metadata",
                                      "undoable_transaction", "begin_undo_actions", "commit_undo_actions",
                                      "revert_undo_actions", "show_markdown_report"],
    ("function.py", "Function"): ["get_llil_at", "get_llils_at", "get_int_display_type_and_typeid",
                                  "set_int_display_type"],
    ("architecture.py", "Architecture"): ["get_instruction_text"],
    ("interaction.py", "ChoiceField"): ["__init__"],
    ("interaction.py", "CheckboxField"): ["__init__"],
    ("interaction.py", "TextLineField"): ["__init__"],
    ("function.py", "DisassemblyTextLine"): ["__init__"],
    ("types.py", "Type"): ["enumeration"],
    ("types.py", "EnumerationType"): ["mutable_copy"],
    ("types.py", "EnumerationBuilder"): ["append"],
    ("types.py", "QualifiedName"): ["__init__", "__str__", "__len__", "__iter__", "__eq__", "__hash__"],
}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["functions", "types", "type_libraries", "session_data", "image_base",
                                      "address_size", "arch", "platform", "file", "metadata"],
    ("binaryview.py", "TypeMapping"): ["items", "keys", "values", "__iter__", "__getitem__"],
    ("function.py", "Function"): ["start", "arch", "instructions", "address_ranges"],
    ("function.py", "DisassemblyTextLine"): ["tokens", "address"],
    ("lowlevelil.py", "LowLevelILInstruction"): ["hlils"],
    ("highlevelil.py", "HighLevelILInstruction"): ["operation", "operands", "parent", "lines", "expr_index", "address"],
    ("highlevelil.py", "HighLevelILCall"): ["dest", "params"],
    ("highlevelil.py", "HighLevelILTailcall"): ["dest", "params"],
    ("highlevelil.py", "HighLevelILConst"): ["constant"],
    ("highlevelil.py", "HighLevelILConstPtr"): ["constant"],
    ("highlevelil.py", "HighLevelILImport"): ["constant"],
    ("typelibrary.py", "TypeLibrary"): ["name", "named_types"],
    ("types.py", "EnumerationType"): ["members"],
    ("types.py", "EnumerationBuilder"): ["members", "append"],
    ("types.py", "TypeBuilder"): ["width", "signed"],
    ("basicblock.py", "BasicBlock"): ["function", "start"],
    ("types.py", "EnumerationMember"): ["name", "value"],
    ("types.py", "QualifiedName"): ["name", "join"],
    ("types.py", "CoreSymbol"): ["short_name"],
    ("filemetadata.py", "FileMetadata"): ["session_id", "filename"],
    ("architecture.py", "Architecture"): ["name", "address_size", "max_instr_length"],
    ("platform.py", "Platform"): ["name"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled", "finished", "finish"],
    ("interaction.py", "ChoiceField"): ["result"],
    ("interaction.py", "CheckboxField"): ["result"],
}
ENUMS = ["IntegerDisplayType", "InstructionTextTokenType", "HighLevelILOperation", "MessageBoxButtonSet",
         "MessageBoxIcon", "MessageBoxButtonResult", "SettingsScope", "SymbolType", "MetadataStoreFlag"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


def _members(cls_node):
    defined = {n.name for n in cls_node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    annotated = {n.target.id for n in cls_node.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
    assigned = {t.id for n in cls_node.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    return defined | annotated | assigned


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    params = _fake_params(method)
    if params and params[0] in ("self", "cls"):
        params = params[1:]
    real_params = [p for p in _real_params(real) if p not in ("handle",)]
    assert params[:len(real_params)] == real_params


@pytest.mark.parametrize("module, cls, name",
                         [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    real = _class(_tree(module), cls)
    members = _members(real)
    if name in ("result",):
        members |= {n.name for n in real.body if isinstance(n, ast.FunctionDef)}
    assert name in members, f"{cls}.{name} is not defined by the real API"


def test_instruction_text_token_fields_in_order():
    real = _class(_tree("architecture.py"), "InstructionTextToken")
    fields = [n.target.id for n in real.body if isinstance(n, ast.AnnAssign)]
    assert fields[:7] == ["type", "text", "value", "size", "operand", "context", "address"]
    assert _fake_params(fake.InstructionTextToken.__init__)[1:8] == fields[:7]


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def test_the_display_types_the_plugin_relies_on():
    real = _class(_tree("enums.py"), "IntegerDisplayType")
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body if isinstance(t, ast.Assign)}
    assert values["DefaultIntegerDisplayType"] == 0 and values["EnumerationDisplayType"] == 12


def test_set_int_display_type_takes_an_enumeration_type_id():
    real = _class(_tree("function.py"), "Function")
    method = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "set_int_display_type")
    assert _real_params(method) == ["instr_addr", "value", "operand", "display_type", "arch", "enum_display_typeid"]
    getter = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "get_int_display_type_and_typeid")
    assert _real_params(getter) == ["instr_addr", "value", "operand", "arch"]
    adapter = (PACKAGE / "bn_adapter.py").read_text(encoding="utf-8")
    # one writer sets every display (a name and a restored display alike), with the type id by keyword
    assert adapter.count("function.set_int_display_type(") == 1 and "enum_display_typeid=type_id or None" in adapter
    assert "site.prev_display, site.prev_typeid)" in adapter.split("def restore_display", 1)[1].split("\ndef ", 1)[0]
    assert "arch=arch" in adapter and "function.arch" not in adapter.split("def _read_function", 1)[0]


def test_enumeration_constructor_and_member_tuples():
    real = _class(_tree("types.py"), "Type")
    method = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "enumeration")
    assert _real_params(method) == ["arch", "members", "width", "sign"]
    builder = _class(_tree("types.py"), "EnumerationBuilder")
    adder = next(n for n in builder.body if isinstance(n, ast.FunctionDef) and n.name == "_add_members")
    assert "Tuple" in ast.unparse(adder)  # members are passed as tuples, as the adapter does
    adapter = (PACKAGE / "bn_adapter.py").read_text(encoding="utf-8")
    assert "bn.Type.enumeration(None, list(plan.added), plan.width, False)" in adapter
    assert "plan.members" not in adapter  # an enumeration is never defined again from members it gave


def test_an_enumeration_is_extended_on_the_core_side():
    """``mutable_copy`` copies the enumeration's members in the core (as stored, never converted) and ``append``
    adds one there, so the stored values of the members an extension keeps never pass through Python."""
    enum_type = _class(_tree("types.py"), "EnumerationType")
    copy = next(n for n in enum_type.body if isinstance(n, ast.FunctionDef) and n.name == "mutable_copy")
    assert "BNCreateEnumerationBuilderFromEnumeration" in ast.unparse(copy)
    builder = _class(_tree("types.py"), "EnumerationBuilder")
    append = next(n for n in builder.body if isinstance(n, ast.FunctionDef) and n.name == "append")
    assert _real_params(append) == ["name", "value"] and "_add_members" in ast.unparse(append)
    adapter = (PACKAGE / "bn_adapter.py").read_text(encoding="utf-8")
    assert "current.type_obj.mutable_copy()" in adapter and "builder.append(name, value)" in adapter
    assert "builder.immutable_copy()" in adapter


def test_choice_inputs_encode_with_charmap():
    source = (API / "interaction.py").read_text(encoding="utf-8")
    assert "encode('charmap')" in source  # why every label is made Latin-1 safe


def test_metadata_absence_is_an_answer_of_get_metadata():
    """``query_metadata`` raises ``KeyError`` for a missing key, and decoding a stored document can raise
    ``KeyError`` too, so the record is read with ``get_metadata``, whose default answers "nothing is stored"."""
    real = _class(_tree("binaryview.py"), "BinaryView")
    query = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "query_metadata")
    assert "KeyError" in ast.unparse(query)
    getter = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "get_metadata")
    source = ast.unparse(getter)
    assert _real_params(getter) == ["key", "default"] and "return default" in source and ".value" in source
    assert "BNBinaryViewQueryMetadata" in source
    # the independent read that confirms "nothing is stored": the view's whole metadata, another core call
    every = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "metadata")
    assert "BNBinaryViewGetMetadata" in ast.unparse(every) and "BNBinaryViewQueryMetadata" not in ast.unparse(every)
    adapter = (PACKAGE / "bn_adapter.py").read_text(encoding="utf-8")
    assert "bv.get_metadata(key_, _NOTHING)" in adapter and "query_metadata" not in adapter
    assert "every = bv.metadata" in adapter


def test_a_function_hashes_by_its_start_and_compares_by_its_handle():
    """Binary Ninja's hash of a function reads its start, architecture and platform, so it fails with them, while
    its equality compares the objects' handles: the stand-in hashes through the same properties, and the adapter
    keeps the facts of a function by hash and tells objects it cannot hash apart by equality (``_distinct``)."""
    real = _class(_tree("function.py"), "Function")
    hashed = ast.unparse(next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "__hash__"))
    equal = ast.unparse(next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "__eq__"))
    assert "self.start" in hashed and "self.arch" in hashed and "self.platform" in hashed
    assert "handle" in equal and "start" not in equal and "arch" not in equal
    stand_in = inspect.getsource(fake.Function.__hash__)
    assert "self.start" in stand_in and "self.arch" in stand_in
    adapter = (PACKAGE / "bn_adapter.py").read_text(encoding="utf-8")
    assert "command.functions.get(function)" in adapter and "first.function == second.function" in adapter


def _star_exports(module):
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets):
            return set(ast.literal_eval(node.value))
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}


def _exported_names():
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def test_every_binaryninja_name_the_plugin_uses_is_exported():
    used = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
    assert used >= {"PluginCommand", "Settings", "BackgroundTaskThread", "IntegerDisplayType", "EnumerationType",
                    "HighLevelILOperation", "InstructionTextTokenType", "Type", "get_large_choice_input",
                    "CheckboxField", "ChoiceField", "log_info"}
    assert used <= _exported_names(), used - _exported_names()
    assert used <= set(dir(fake))


def test_bv_methods_the_plugin_calls_exist_in_the_real_api():
    """Every ``bv.<method>(...)`` (also through ``getattr(bv, "...")``) is a real BinaryView member."""
    real = _class(_tree("binaryview.py"), "BinaryView")
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    called = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "bv":
                called.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id == "bv":
                called.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("getattr",
                                                                                                    "hasattr") and \
                    len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and \
                    ((isinstance(node.args[0], ast.Name) and node.args[0].id == "bv") or
                     (isinstance(node.args[0], ast.Attribute) and node.args[0].attr == "bv")):
                called.add(node.args[1].value)
    assert called and called <= defined, called - defined


def test_function_methods_the_plugin_calls_exist_in_the_real_api():
    real = _class(_tree("function.py"), "Function")
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    called = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id == "function":
                called.add(node.func.attr)
    assert called and called <= defined, called - defined


def test_plugin_call_sites_fit_the_real_signatures():
    """Positional and keyword arguments of ``bn.<function>(...)`` calls fit the real parameter lists."""
    targets = {
        "log_debug": ("log.py", None, "log_debug"), "log_info": ("log.py", None, "log_info"),
        "log_warn": ("log.py", None, "log_warn"), "log_error": ("log.py", None, "log_error"),
        "show_message_box": ("interaction.py", None, "show_message_box"),
        "get_text_line_input": ("interaction.py", None, "get_text_line_input"),
        "get_choice_input": ("interaction.py", None, "get_choice_input"),
        "get_large_choice_input": ("interaction.py", None, "get_large_choice_input"),
        "get_open_filename_input": ("interaction.py", None, "get_open_filename_input"),
        "get_form_input": ("interaction.py", None, "get_form_input"),
        "ChoiceField": ("interaction.py", "ChoiceField", "__init__"),
        "CheckboxField": ("interaction.py", "CheckboxField", "__init__"),
        "Settings": ("settings.py", "Settings", "__init__"),
    }
    seen = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
                    isinstance(node.func.value, ast.Name) and node.func.value.id == "bn"):
                continue
            name = node.func.attr
            if name not in targets:
                continue
            seen.add(name)
            module, cls, function = targets[name]
            body = _class(_tree(module), cls).body if cls else _tree(module).body
            real = next(n for n in body if isinstance(n, ast.FunctionDef) and n.name == function)
            params = [p for p in _real_params(real) if p != "handle"]
            assert len(node.args) <= len(params), (name, params)
            assert all(k.arg in params for k in node.keywords), (name, params)
    assert {"show_message_box", "get_large_choice_input", "get_form_input", "CheckboxField", "ChoiceField",
            "get_open_filename_input", "get_text_line_input", "get_choice_input"} <= seen


def test_background_tasks_begin_when_they_are_built():
    """Why the plugin builds a task only once the view is free, and finishes one that never runs."""
    real = _class(_tree("plugin.py"), "BackgroundTask")
    init = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "__init__")
    assert "BNBeginBackgroundTask" in ast.unparse(init)
    thread = _class(_tree("plugin.py"), "BackgroundTaskThread")
    assert "finish" in ast.unparse(thread)  # a thread that ran finishes its task


def test_type_names_are_components_and_enumerations_convert_their_values():
    """A string is one QualifiedName component; enumeration members are converted per width (odd widths raise)."""
    qualified = _class(_tree("types.py"), "QualifiedName")
    init = next(n for n in qualified.body if isinstance(n, ast.FunctionDef) and n.name == "__init__")
    source = ast.unparse(init)
    assert "isinstance(name, str)" in source and "self._name = [name]" in source
    enum_type = _class(_tree("types.py"), "EnumerationType")
    members = next(n for n in enum_type.body if isinstance(n, ast.FunctionDef) and n.name == "members")
    assert "convert_integer" in ast.unparse(members) and "isDefault" in ast.unparse(members)
    convert = next(n for n in _tree("types.py").body if isinstance(n, ast.FunctionDef) and n.name == "convert_integer")
    assert "ValueError" in ast.unparse(convert)


def test_type_mapping_iterates_pairs_and_hlils_are_a_set():
    mapping = _class(_tree("binaryview.py"), "TypeMapping")
    iterate = next(n for n in mapping.body if isinstance(n, ast.FunctionDef) and n.name == "__iter__")
    assert "yield (name, type)" in ast.unparse(iterate)
    llil = _class(_tree("lowlevelil.py"), "LowLevelILInstruction")
    hlils = next(n for n in llil.body if isinstance(n, ast.FunctionDef) and n.name == "hlils")
    assert "set()" in ast.unparse(hlils)


def _getter(cls_node, name):
    """The property getter ``name`` of a class of the real API (its setter has the same name)."""
    return next(n for n in cls_node.body if isinstance(n, ast.FunctionDef) and n.name == name and
                any(isinstance(decorator, ast.Name) and decorator.id == "property" for decorator in n.decorator_list))


def test_a_copy_of_an_enumeration_reads_its_width_and_signedness_itself():
    """Every fact an extension is decided on (width, signedness and members) is read twice, on the type and on the copy
    the new members are appended to, and the two reads must agree (``core.policy.confirmed_slot``): Binary Ninja 6.0's
    ``EnumerationBuilder`` derives from ``TypeBuilder``, which reads both through the builder's own handle, other calls
    of the core than a type's."""
    builder = _class(_tree("types.py"), "EnumerationBuilder")
    assert any(isinstance(base, ast.Name) and base.id == "TypeBuilder" for base in builder.bases)
    type_builder = _class(_tree("types.py"), "TypeBuilder")
    assert "BNGetTypeBuilderWidth" in ast.unparse(_getter(type_builder, "width"))
    assert "BNIsTypeBuilderSigned" in ast.unparse(_getter(type_builder, "signed"))
    integer = _class(_tree("types.py"), "IntegerType")
    assert "BNIsTypeSigned" in ast.unparse(_getter(integer, "signed"))
    adapter = (PACKAGE / "bn_adapter.py").read_text(encoding="utf-8")
    assert "width = builder.width" in adapter and "signed = bool(builder.signed)" in adapter
    assert "confirmed_slot(facts, _builder_facts(copied.value, plan), plan.type_name)" in adapter
    copy = fake.Type.enumeration(None, [("A", 1)], 4, True).mutable_copy()
    assert copy.width == 4 and bool(copy.signed) is True
