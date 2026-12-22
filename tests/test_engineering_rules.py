"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import gzip
import hashlib
import io
import os
import re
import sys
import tokenize
import unicodedata

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "symbolic_constants")


def _python_files(base: str) -> list:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name not in ("__pycache__", ".pytest_cache"))
        found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return found


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
TOOL_FILES = _python_files(os.path.join(ROOT, "tools"))
BN_FILES = {os.path.join(PACKAGE, name) for name in ("bn_adapter.py", "plugin.py")}
CORE_MODULES = ("bytereader", "config", "context", "corpus", "counts", "defines", "enumplan", "errors", "jsonio",
                "policy", "rank", "reads", "report", "sites", "state", "values")


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((0, alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_the_required_layout_exists():
    names = {_rel(path) for path in PACKAGE_FILES}
    assert {"__init__.py", "symbolic_constants/__init__.py", "symbolic_constants/bn_adapter.py",
            "symbolic_constants/plugin.py", "symbolic_constants/core/__init__.py"} | \
        {f"symbolic_constants/core/{m}.py" for m in CORE_MODULES} <= names
    tests = {_rel(path) for path in TEST_FILES}
    assert {"tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py", "tests/test_adapter.py",
            "tests/test_plugin.py", "tests/test_manifest.py", "tests/test_registration.py",
            "tests/test_core_fuzz.py", "tests/test_api_conformance.py", "tests/test_bundled_data.py",
            "tests/test_real_headers.py"} <= tests
    for module in CORE_MODULES:
        assert f"tests/test_core_{module}.py" in tests, module


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            assert level == 1, f"{_rel(path)}: core modules import only their siblings"
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports the non-stdlib module {module}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_never_mentions_binaryninja_imports(path):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    assert "import binaryninja" not in source and "from binaryninja" not in source


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "symbolic_constants", f"{_rel(path)} imports its own package absolutely"
        if top == "binaryninja":
            assert path in BN_FILES, f"{_rel(path)} must not import binaryninja"
        else:
            assert top != "binaryninjaui", f"{_rel(path)} must not import binaryninjaui"
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_has_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "symbolic_constants.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    (except_handler,) = handler.handlers
    assert isinstance(except_handler.type, ast.Name) and except_handler.type.id == "ImportError"
    (guard,) = except_handler.body
    assert isinstance(guard, ast.If) and isinstance(guard.body[0], ast.Raise) and guard.body[0].exc is None
    assert "binaryninja" in ast.unparse(guard.test) and "__package__" in ast.unparse(guard.test)


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                     "requests", "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio"}
DANGEROUS_OS = {"system", "popen", "startfile", "remove", "unlink"}
#: Whole families: os.spawnl/spawnv/spawnle/..., os.execv/execvp/execle/..., os.posix_spawn(p), os.fork/forkpty.
DANGEROUS_OS_PREFIXES = ("spawn", "exec", "posix_spawn", "fork")


def _dangerous_os(name: str) -> bool:
    return name in DANGEROUS_OS or name.startswith(DANGEROUS_OS_PREFIXES)


def _forbidden(tree: ast.AST) -> list:
    """What in ``tree`` runs dynamic code, starts processes, deletes files or opens the network."""
    problems = []
    for level, module, names in _imports(tree):
        if not level and module.split(".")[0] in DANGEROUS_MODULES:
            problems.append(f"imports {module}")
        if not level and module == "os":
            problems += [f"imports os.{name}" for name in names if _dangerous_os(name)]
        if not level and module == "builtins":
            problems += [f"imports builtins.{name}" for name in names if name in DANGEROUS_CALLS]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in DANGEROUS_CALLS:
                problems.append(f"{node.lineno} calls {func.id}")
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "os" and _dangerous_os(func.attr):
                    problems.append(f"{node.lineno} calls os.{func.attr}")
                if func.value.id == "builtins" and func.attr in DANGEROUS_CALLS:
                    problems.append(f"{node.lineno} calls builtins.{func.attr}")
                if func.value.id == "importlib" and func.attr == "import_module":
                    problems.append(f"{node.lineno} calls importlib.import_module")
    return problems


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_network_or_telemetry(path):
    assert _forbidden(_tree(path)) == [], _rel(path)


@pytest.mark.parametrize("path", TOOL_FILES, ids=_rel)
def test_the_generator_opens_no_network_and_starts_no_process(path):
    """The maintainer tool may import the plugin's core by name, nothing else on the forbidden list."""
    problems = [p for p in _forbidden(_tree(path)) if p.split()[-1] != "importlib.import_module"]
    assert problems == [], _rel(path)


def test_the_forbidden_call_check_catches_indirect_forms():
    snippet = ("from os import execvp, path\nfrom builtins import eval as run\nimport builtins, os\n"
               "builtins.eval(x)\nos.posix_spawnp(a, b, c, d)\nos.forkpty()\nos.spawnvpe(1, a, b, c)\n"
               "os.path.join(a)\n")
    problems = _forbidden(ast.parse(snippet))
    assert problems == ["imports os.execvp", "imports builtins.eval", "4 calls builtins.eval",
                        "5 calls os.posix_spawnp", "6 calls os.forkpty", "7 calls os.spawnvpe"]
    assert _forbidden(ast.parse("import os\nos.path.exists(p)\nos.getcwd()\n")) == []


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_no_file_io(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("write_text", "write_bytes", "read_text", "read_bytes", "mkdir"), _rel(path)


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound once to immutable values (or functions/classes)."""
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"]:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            f"{_rel(path)}:{node.lineno} binds a mutable container at module level")
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict"}, f"{_rel(path)}:{node.lineno}"
    for node in ast.walk(tree):
        assert not isinstance(node, (ast.Global,)), f"{_rel(path)}:{node.lineno} uses global state"
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__":
            raise AssertionError(f"{_rel(path)} extends __all__ at run time")


ALLOWED_RAISES = {"ParseError", "LimitError", "AnalysisCancelled", "TypeError", "ValueError"}


def _own_error_classes() -> set:
    """Classes the core defines that derive (directly or through each other) from its own error types."""
    bases = {}
    for path in CORE_FILES:
        for node in ast.walk(_tree(path)):
            if isinstance(node, ast.ClassDef):
                bases[node.name] = [b.id for b in node.bases if isinstance(b, ast.Name)]
    own = set(ALLOWED_RAISES) - {"TypeError", "ValueError"}
    changed = True
    while changed:
        changed = False
        for name, parents in bases.items():
            if name not in own and any(parent in own for parent in parents):
                own.add(name)
                changed = True
    return own


def test_internal_errors_derive_from_the_core_errors():
    own = _own_error_classes()
    assert {"_Unresolved", "_WorkLimit"} <= own


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_raises_only_its_own_errors_or_argument_errors(path):
    allowed = ALLOWED_RAISES | _own_error_classes()
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Raise) and node.exc is not None:
            target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            name = target.id if isinstance(target, ast.Name) else getattr(target, "attr", "")
            assert name in allowed, f"{_rel(path)}:{node.lineno} raises {name}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES + TOOL_FILES, ids=_rel)
def test_sources_parse_with_the_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path, feature_version=(3, 10))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Match)], "keep to if/elif"


NEWER_NAMES = {
    ("typing", "Self"), ("typing", "override"), ("typing", "Never"), ("typing", "LiteralString"),
    ("typing", "assert_never"), ("typing", "reveal_type"), ("typing", "TypeVarTuple"), ("typing", "Unpack"),
    ("typing", "TypeAliasType"), ("datetime", "UTC"), ("itertools", "batched"), ("enum", "StrEnum"),
    ("contextlib", "chdir"), ("hashlib", "file_digest"), ("asyncio", "TaskGroup"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES + TOOL_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


def _quote(token_text: str) -> str:
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES + TOOL_FILES, ids=_rel)
def test_fstrings_are_python_310_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES + TOOL_FILES, ids=_rel)
def test_modules_with_code_postpone_annotations(path):
    tree = _tree(path)
    if not any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return
    assert any(isinstance(node, ast.ImportFrom) and node.module == "__future__" and
               any(a.name == "annotations" for a in node.names) for node in tree.body), _rel(path)


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES + TOOL_FILES, ids=_rel)
def test_no_invisible_or_bidi_characters_in_sources(path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    assert not [(i, hex(ord(c))) for i, c in enumerate(text) if unicodedata.category(c) == "Cf"]


TEXT_SUFFIXES = (".py", ".md", ".json", ".toml", ".yml", ".txt")
TEXT_NAMES = ("LICENSE", ".gitignore", ".gitattributes")


def _text_files() -> list:
    found = []
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = sorted(name for name in subdirectories
                                   if name not in ("__pycache__", ".pytest_cache", ".git", "htmlcov"))
        found.extend(os.path.join(directory, name) for name in sorted(files)
                     if name.endswith(TEXT_SUFFIXES) or name in TEXT_NAMES)
    return found


def test_text_files_are_utf8_lf_without_bom():
    files = _text_files()
    assert len(files) >= 40
    for path in files:
        with open(path, "rb") as handle:
            raw = handle.read()
        assert not raw.startswith(b"\xef\xbb\xbf"), _rel(path)
        assert b"\r" not in raw, f"{_rel(path)} has CR line endings"
        raw.decode("utf-8")


#: The long dashes; spelled as escapes so this file holds none itself.
LONG_DASHES = (chr(0x2014), chr(0x2013))


def test_no_long_dashes_in_any_shipped_text():
    """Neither the em-dash nor the en-dash appears in the README, plugin.json, notices, sources or tests."""
    for path in _text_files():
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        for dash in LONG_DASHES:
            assert dash not in text, (_rel(path), hex(ord(dash)), text.count(dash))


DATA_DIR = os.path.join(PACKAGE, "data")
#: Signs of a machine's paths (home directories, user profiles, this workspace) that no shipped file may contain;
#: spelled in pieces so that this file does not match itself.
MACHINE_PATHS = tuple(a + b for a, b in ((b"/ho", b"me/"), (b"/Us", b"ers/"), (b"/ro", b"ot/"), (b":\\Us", b"ers"),
                                         (b":/Us", b"ers"), (b"AppD", b"ata"), (b":/To", b"ols"),
                                         (b":\\To", b"ols")))


def _data_files() -> list:
    found = []
    for directory, subdirectories, files in os.walk(DATA_DIR):
        subdirectories[:] = sorted(name for name in subdirectories if name != "__pycache__")
        found.extend(os.path.join(directory, name) for name in sorted(files))
    return found


def _contents(path: str) -> bytes:
    """A data file's bytes, unpacked when it is stored gzip-compressed."""
    with open(path, "rb") as handle:
        raw = handle.read()
    return gzip.decompress(raw) if path.endswith(".gz") else raw


def test_bundled_data_is_small_documented_and_free_of_machine_paths():
    with open(os.path.join(DATA_DIR, "PROVENANCE.md"), encoding="utf-8") as handle:
        provenance = handle.read()
    files = _data_files()
    assert files
    for path in files:
        assert os.path.getsize(path) <= 64 * 1024, _rel(path)
        raw = _contents(path)
        for needle in MACHINE_PATHS:
            assert needle not in raw, (_rel(path), needle)
    for name in sorted(os.listdir(DATA_DIR)):
        if name not in ("PROVENANCE.md", "__pycache__"):
            assert f"`{name}`" in provenance, f"PROVENANCE.md does not describe {name}"


def test_the_bundled_corpus_matches_its_recorded_checksum():
    with open(os.path.join(DATA_DIR, "PROVENANCE.md"), encoding="utf-8") as handle:
        provenance = handle.read()
    document = _contents(os.path.join(DATA_DIR, "constants.json.gz"))
    recorded = re.search(r"Decompressed JSON document: \d+ bytes, SHA-256\s+`([0-9a-f]{64})`", provenance)
    assert recorded and recorded.group(1) == hashlib.sha256(document).hexdigest()


def test_shipped_files_name_no_machine_paths():
    shipped = PACKAGE_FILES + TEST_FILES + TOOL_FILES + [os.path.join(ROOT, name) for name in (
        "README.md", "plugin.json", "pyproject.toml", "LICENSE", ".gitignore", ".gitattributes",
        os.path.join(".github", "workflows", "ci.yml"), os.path.join(".github", "workflows", "release.yml"),
        os.path.join(".github", "PROVENANCE.md"), os.path.join("tests", "fake_binaryninja", "PROVENANCE.md"))]
    for path in shipped:
        with open(path, "rb") as handle:
            raw = handle.read()
        for needle in MACHINE_PATHS:
            assert needle not in raw, (_rel(path), needle)


ATTRIBUTION_PHRASES = ("co-authored" + "-by", "generated " + "with cl" + "aude", "anthro" + "pic", "cl" + "aude" + ".ai")
"""Spelled in pieces so that this file does not match itself."""


def test_no_ai_attribution_anywhere():
    paths = PACKAGE_FILES + TEST_FILES + TOOL_FILES + [os.path.join(ROOT, name) for name in (
        "README.md", "plugin.json", "pyproject.toml")]
    paths += [path for path in _data_files() if path.endswith((".md", ".txt"))]
    paths += [os.path.join(ROOT, ".github", "PROVENANCE.md"), os.path.join(ROOT, "tests", "fake_binaryninja",
                                                                           "PROVENANCE.md")]
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            lowered = handle.read().lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{_rel(path)} mentions {phrase!r}"


def test_no_author_byline_in_the_readme():
    """The author's name belongs in LICENSE and the plugin.json author field only, never in README prose."""
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    assert "Kazuma Matsumoto" not in readme and "Matsumoto" not in readme
    assert "MIT, see [LICENSE](LICENSE)." in readme


def test_the_readme_credits_the_prior_art():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for project in ("github.com/junron/auto-enum", "github.com/lucasg/idamagnum", "www.magnumdb.com",
                    "github.com/securisec/r2magnum", "github.com/mandiant/flare-ida",
                    "github.com/NationalSecurityAgency/ghidra", "github.com/interruptlabs/header_query_bn",
                    "github.com/Vector35/binaryninja-api/issues/3923", "github.com/Vector35/binaryninja-api/issues/7949"):
        assert project in prior_art, project
    for credit in ("Lam Jun Rong", "lucasg", "Simon Mourier", "securisec", "Mandiant", "National Security Agency",
                   "Interrupt Labs", "Hex-Rays", "GNU GPL v3", "MIT license", "Apache-2.0"):
        assert credit in prior_art, credit
    assert "No code from these projects is used" in prior_art and "ISO C standard" in prior_art
    assert "not affiliated with or endorsed by" in prior_art


THIRD_PARTY_NOTICES = {
    ".github/PROVENANCE.md": "Copyright (c) <year> <copyright holders>",
    "tests/fake_binaryninja/PROVENANCE.md": "Copyright (c) 2015-2026 Vector 35 Inc",
}
DATA_NOTICES = {
    "symbolic_constants/data/LICENSE-win32metadata.txt": "Copyright (c) Microsoft Corporation.",
    "symbolic_constants/data/LICENSE-musl.txt": "2005-2020 Rich Felker, et al.",
}


def _license_section() -> str:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read().split("\n## License\n", 1)[1]


@pytest.mark.parametrize("path, copyright_line", sorted(THIRD_PARTY_NOTICES.items()))
def test_third_party_notices_are_kept_and_named_in_the_readme(path, copyright_line):
    with open(os.path.join(ROOT, *path.split("/")), encoding="utf-8") as handle:
        notice = handle.read()
    assert copyright_line in notice and "Permission is hereby granted, free of charge" in notice
    assert "not affiliated with or endorsed by Vector 35" in notice
    license_section = _license_section()
    assert f"`{path}`" in license_section and license_section.rstrip("\n").endswith("MIT, see [LICENSE](LICENSE).")


@pytest.mark.parametrize("path, copyright_line", sorted(DATA_NOTICES.items()))
def test_data_notices_are_kept_and_named_in_the_readme(path, copyright_line):
    with open(os.path.join(ROOT, *path.split("/")), encoding="utf-8") as handle:
        notice = handle.read()
    assert copyright_line in notice and "Permission is hereby granted, free of charge" in notice
    assert "MIT" in notice and f"`{path}`" in _license_section()


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))


# --------------------------------------------------------------------------- one place for each of the three properties

ADAPTER = os.path.join(PACKAGE, "bn_adapter.py")
PLUGIN = os.path.join(PACKAGE, "plugin.py")


def _scoped(tree: ast.AST) -> list:
    """Every node of ``tree`` with the dotted name of the class or function it is in."""
    found = []

    def walk(node: ast.AST, scope: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = f"{scope}.{child.name}" if scope else child.name
            found.append((child, inner))
            walk(child, inner)

    walk(tree, "")
    return found


def _broad(handler: ast.ExceptHandler) -> bool:
    kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(kind is None or (isinstance(kind, ast.Name) and kind.id in ("Exception", "BaseException"))
               for kind in kinds)


#: The handlers that catch every exception, and why: the log (it never raises: when the log itself fails there is
#: nowhere left to say it, and every failure handler reports through it), the command-level failure handlers (they
#: report the failure and never let it escape), a launch that releases its guard and raises again, the validity
#: check of a menu entry (a check that fails hides the command), and the undo group and the writer of the stored
#: documents, which revert and put back what a failed command changed and raise again (see RERAISING).
BROAD_HANDLERS = {
    ("bn_adapter.py", "log"), ("plugin.py", "_launch"), ("plugin.py", "_Task.run"),
    ("plugin.py", "_safe.wrapper"), ("plugin.py", "_safe_check.wrapper"), ("bn_adapter.py", "undo_group"),
    ("bn_adapter.py", "_write_stored"),
}
#: The broad handlers that end by raising again (the exception, or a refusal that replaces it), never swallowing it.
RERAISING = {("plugin.py", "_launch"), ("bn_adapter.py", "undo_group"), ("bn_adapter.py", "_write_stored")}


def test_only_the_probe_and_the_failure_handlers_catch_every_exception():
    """A read of Binary Ninja that fails becomes an unreadable answer in one place, ``Probe.__exit__`` (a side
    change that fails is noted in ``Guard.__exit__``); no other code catches every exception, so no call site
    decides on its own what a failure means."""
    seen = set()
    for path in (ADAPTER, PLUGIN):
        for node, scope in _scoped(_tree(path)):
            if isinstance(node, ast.ExceptHandler) and _broad(node):
                where = (os.path.basename(path), scope)
                assert where in BROAD_HANDLERS, where
                seen.add(where)
    assert seen == BROAD_HANDLERS
    for path in (ADAPTER, PLUGIN):
        for node, scope in _scoped(_tree(path)):
            if (os.path.basename(path), scope) in RERAISING and isinstance(node, ast.ExceptHandler) and _broad(node):
                assert isinstance(node.body[-1], ast.Raise) and node.body[-1].exc is None, scope  # it raises again
    exits = {scope for node, scope in _scoped(_tree(ADAPTER)) if isinstance(node, ast.FunctionDef) and
             node.name == "__exit__"}
    assert exits == {"Probe.__exit__", "Guard.__exit__"}


def test_every_refusal_names_its_cause_apart_from_what_it_led_to():
    """A refusal's message says what happened and what it led to ("nothing was changed", "the import was undone"); the
    cause alone (``CommandRefused.why``) is passed beside it, at every place a refusal is made, so the undo group of a
    command whose changes could not all be undone says what happened and which changes stay, and never repeats a
    "nothing was changed" that is no longer true (``bn_adapter._UndoState.roll_back``)."""
    made = []
    for path in (ADAPTER, PLUGIN):
        for node, scope in _scoped(_tree(path)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "CommandRefused":
                made.append((os.path.basename(path), scope, node.lineno))
                assert len(node.args) + len(node.keywords) == 2, (scope, node.lineno)
    assert len(made) >= 20  # every refusal of the adapter is checked here


def _literal(node: ast.AST) -> bool:
    return isinstance(node, (ast.Constant, ast.List, ast.Dict, ast.Tuple, ast.Set))


def test_the_adapter_never_answers_a_failure_with_a_made_up_value():
    """No except clause of the adapter returns a value it makes up (None, "", 0, an empty list): an unknown is an
    unreadable read, a problem line or a raise, never a value that could be a real answer."""
    for node, scope in _scoped(_tree(ADAPTER)):
        if isinstance(node, ast.ExceptHandler):
            for inner in ast.walk(node):
                assert not (isinstance(inner, ast.Return) and (inner.value is None or _literal(inner.value))), (
                    scope, inner.lineno)


def test_at_least_is_written_by_render_alone():
    """Whether a number reads as exact is decided in one place: only ``report.render`` formats "at least N"."""
    writers = []
    for path in PACKAGE_FILES:
        for node, scope in _scoped(_tree(path)):
            if isinstance(node, ast.JoinedStr) and any(
                    isinstance(part, ast.Constant) and isinstance(part.value, str) and "at least" in part.value
                    for part in ast.walk(node)):
                writers.append((_rel(path), scope))
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)) and isinstance(
                    node.left, ast.Constant) and isinstance(node.left.value, str) and "at least" in node.left.value:
                writers.append((_rel(path), scope))
    assert writers == [("symbolic_constants/core/report.py", "render")]


#: The calls that change the view, and the functions that make them, each carrying out a decision of
#: ``core.policy`` inside the command's undo group (or, for the discard, after the user agreed to it).
VIEW_CHANGES = {"set_int_display_type", "define_user_type", "define_user_types", "import_library_type",
                "store_metadata", "remove_metadata"}
WRITERS = {"_write_display", "define_enums", "import_library_enum", "_put"}


def test_the_view_is_changed_by_the_writers_alone():
    for path in (ADAPTER, PLUGIN):
        for node, scope in _scoped(_tree(path)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    node.func.attr in VIEW_CHANGES:
                assert os.path.basename(path) == "bn_adapter.py" and scope in WRITERS, (scope, node.lineno)


#: Names that hold Binary Ninja objects in the adapter and the plugin.
BN_OBJECTS = {"bv", "function", "type_obj", "raw", "expr", "node", "llil", "hlil", "library", "lib", "member",
              "dest", "call", "param", "imported", "platform", "symbol", "text_line", "mapping", "settings", "arch",
              "builder", "block"}
#: Further names that hold Binary Ninja objects where they are compared, hashed or iterated (the implicit uses).
IMPLICIT_OBJECTS = BN_OBJECTS | {"raw_tokens", "root", "owner", "calls"}
#: The attributes of the plugin's own objects that hold a Binary Ninja object (``facts.function``, ``hlil.expr``),
#: except on the names of the record's sites, whose ``function`` is a start.
BN_ATTRIBUTES = {"function", "expr", "type_obj"}
SITE_NAMES = {"site", "earlier", "legacy", "now", "part", "recorded", "kept_site"}
#: Functions that read Binary Ninja outside a probe of their own: every caller reads them inside one (a failure
#: there raises, and the caller's probe makes the answer unreadable), or they are the writers.
READ_BY_CALLERS = {"_raw_members", "_member_pairs", "_view_types", "_function_lines", "_register_settings",
                   "_tokens_and_cut", "_components"}
#: Builtins that call a method of their argument (``__hash__``, ``__eq__``, ``__len__``, ``__iter__``...): on an
#: object of Binary Ninja, each is a read of it like an attribute read.
DUNDER_BUILTINS = {"hash", "len", "iter", "next", "list", "tuple", "set", "frozenset", "sorted", "bool", "str",
                   "repr", "int", "float", "min", "max", "sum", "any", "all", "dict", "enumerate", "zip",
                   "reversed", "sum", "format"}
#: Methods of a container that hash their argument and compare it with what the container holds.
HASHING_METHODS = {"get", "setdefault", "pop", "add", "discard", "remove", "index", "count", "__contains__"}


def _is_probe(expression: ast.AST) -> bool:
    if not isinstance(expression, ast.Call):
        return False
    func = expression.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    return name in ("Probe", "guard")


def _root(node: ast.Attribute) -> str:
    """The name an attribute chain starts from (an attribute of ``self.function`` counts as one of ``function``)."""
    chain = []
    while isinstance(node, ast.Attribute):
        chain.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return "function" if node.id == "self" and len(chain) > 1 and chain[-1] == "function" else node.id
    return ""


def _reads_outside_probes(tree: ast.AST) -> list:
    """``(function, line, text)`` of each attribute read of a Binary Ninja object that no probe surrounds."""
    found = []

    def walk(node: ast.AST, scope: str, probed: bool) -> None:
        for child in ast.iter_child_nodes(node):
            inner, inside = scope, probed
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = f"{scope}.{child.name}" if scope else child.name
                inside = False  # a nested function runs when it is called, not inside the block around it
            if isinstance(child, ast.With) and any(_is_probe(item.context_expr) for item in child.items):
                for statement in child.body:
                    walk(statement, inner, True)
                continue
            if isinstance(child, ast.Attribute) and isinstance(child.ctx, ast.Load):
                if not inside and _root(child) in BN_OBJECTS and scope.split(".")[0] not in READ_BY_CALLERS and \
                        scope.split(".")[0] not in WRITERS:
                    found.append((scope, child.lineno, ast.unparse(child)))
                continue  # the chain was judged as a whole
            walk(child, inner, inside)

    walk(tree, "", False)
    return found


def _is_bn(node: ast.AST) -> bool:
    """Whether ``node`` is a Binary Ninja object of the adapter or the plugin: a name that holds one, an attribute
    chain that starts from one, or an attribute of the plugin's own objects that holds one."""
    if isinstance(node, ast.Name):
        return node.id in IMPLICIT_OBJECTS
    if isinstance(node, ast.Attribute):
        return _root(node) in BN_OBJECTS or (node.attr in BN_ATTRIBUTES and _root(node) not in SITE_NAMES)
    if isinstance(node, ast.Starred):
        return _is_bn(node.value)
    return False


def _implicit_uses_outside_probes(tree: ast.AST) -> list:
    """``(function, line, text)`` of each use of a Binary Ninja object that calls one of its methods without naming
    it, outside every probe: a comparison (``==``, ``!=``, ``in``, ``not in``: Binary Ninja's ``__eq__`` reads the
    object, an IL expression's its function and index), a builtin that calls a method of its argument (``hash``,
    ``len``, ``iter``...), an item of a container keyed by one, or a container method that hashes it."""
    found = []

    def judge(node: ast.AST, scope: str) -> None:
        text = ast.unparse(node)
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn))
                                                 for op in node.ops):
            if any(_is_bn(part) for part in [node.left] + list(node.comparators)):
                found.append((scope, node.lineno, text))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DUNDER_BUILTINS:
            if any(_is_bn(argument) for argument in node.args):
                found.append((scope, node.lineno, text))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                node.func.attr in HASHING_METHODS and not _is_bn(node.func.value):
            if node.args and _is_bn(node.args[0]):
                found.append((scope, node.lineno, text))
        elif isinstance(node, ast.Subscript) and _is_bn(node.slice) and not _is_bn(node.value):
            found.append((scope, node.lineno, text))

    def walk(node: ast.AST, scope: str, probed: bool) -> None:
        for child in ast.iter_child_nodes(node):
            inner, inside = scope, probed
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = f"{scope}.{child.name}" if scope else child.name
                inside = False  # a nested function runs when it is called, not inside the block around it
            if isinstance(child, ast.With) and any(_is_probe(item.context_expr) for item in child.items):
                for statement in child.body:
                    walk(statement, inner, True)
                continue
            if not inside and scope.split(".")[0] not in READ_BY_CALLERS and scope.split(".")[0] not in WRITERS:
                judge(child, inner if isinstance(child, (ast.FunctionDef, ast.ClassDef)) else scope)
            walk(child, inner, inside)

    walk(tree, "", False)
    return found


@pytest.mark.parametrize("path", [ADAPTER, PLUGIN], ids=_rel)
def test_binary_ninja_objects_are_compared_and_hashed_inside_a_probe(path):
    """A comparison, a hash or any other implicit call of a Binary Ninja object reads it as an attribute read does
    (Binary Ninja's ``__eq__`` of a function compares handles, an IL expression's reads its function and index), so
    it is made inside a probe too; the plugin tells IL expressions apart by the index read for them, never by
    their equality."""
    assert _implicit_uses_outside_probes(_tree(path)) == []


def test_the_implicit_use_check_sees_a_comparison_a_hash_and_a_lookup_outside_a_probe():
    snippet = "\n".join([
        "def reader(node, calls, facts, index):",
        "    with Probe('x') as probe:",
        "        probe.value = node in calls",
        "    if node not in calls:",
        "        calls.append(node)",
        "    seen = {hash(node)}",
        "    known = index.get(facts.function)",
        "    same = facts.function == other.function",
        "    return index[node], node is calls[0], id(node)",
    ])
    assert [line for _scope, line, _text in _implicit_uses_outside_probes(ast.parse(snippet))] == [4, 6, 7, 8, 9]


@pytest.mark.parametrize("path", [ADAPTER, PLUGIN], ids=_rel)
def test_binary_ninja_is_read_inside_a_probe(path):
    """Every attribute read of a Binary Ninja object is inside a ``Probe`` (or a ``guard`` for a side change), so a
    failure is turned into an unreadable answer and said; the few helpers that read on behalf of a caller are
    always called inside the caller's probe."""
    assert _reads_outside_probes(_tree(path)) == []


def test_the_probe_check_sees_a_read_outside_a_probe():
    snippet = "\n".join([
        "def reader(bv):",
        "    with Probe('x') as probe:",
        "        probe.value = bv.arch.name",
        "    helper = lambda: bv.image_base",
        "    return bv.platform, probe.read()",
        "class Site:",
        "    def key(self):",
        "        return self.function.start, self.function",
    ])
    assert _reads_outside_probes(ast.parse(snippet)) == [("reader", 4, "bv.image_base"), ("reader", 5, "bv.platform"),
                                                         ("Site.key", 8, "self.function.start")]
