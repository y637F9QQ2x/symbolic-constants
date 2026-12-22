"""plugin.json must satisfy the Binary Ninja extension-repository rules; the repository files must be complete."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""
#: Claims of superiority that the README and the long description must not make.
BOASTS = re.compile(r"\b(?:the first|the only|best|better than|faster|superior|state[- ]of[- ]the[- ]art)\b", re.I)


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


@pytest.fixture(scope="module")
def readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(v == "Install via the Extension Manager (Plugins > Manage Extensions)."
               for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    long = manifest["longdescription"]
    assert "## Features" in long and "## Usage" in long and "Plugins > Symbolic Constants" in long
    assert "Settings > Symbolic Constants" in long and len(long) < 4000
    assert "first" not in long.replace("come first", "").lower()
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto" and len(manifest["author"]) <= 128


def test_long_description_names_every_command(manifest):
    from symbolic_constants import plugin

    for _method, name, *_rest in plugin.COMMANDS:
        assert name in manifest["longdescription"], name


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Symbolic Constants" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Name constants with #define and enum names"
    assert 0 < len(manifest["description"]) <= 50 and "\n" not in manifest["description"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version) and len(version) <= 16
    assert version == "1.0.1"
    from symbolic_constants import __version__

    assert __version__ == version


def test_license(manifest):
    license_file = (ROOT / "LICENSE").read_bytes()
    assert b"\r" not in license_file and license_file.decode("utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_manifest_formatting(manifest):
    """UTF-8 without BOM, 2-space indent, non-ASCII kept, one trailing newline: exactly what the writer produces."""
    expected = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    assert (ROOT / "plugin.json").read_bytes() == expected


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/PROVENANCE.md",
                 "symbolic_constants/data/PROVENANCE.md", "symbolic_constants/data/constants.json.gz",
                 "symbolic_constants/data/LICENSE-win32metadata.txt", "symbolic_constants/data/LICENSE-musl.txt",
                 "tools/gen_constants.py", "tests/fake_binaryninja/PROVENANCE.md"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.splitlines()[0] == ("# Symbolic Constants is a Binary Ninja plugin, not an installable Python "
                                         "distribution.")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    for line in ("fail_under = 90", "branch = true", 'include = ["symbolic_constants/core/*"]',
                 'source = ["symbolic_constants/core"]', "show_missing = true"):
        assert line in pyproject, line
    assert "[project]" not in pyproject
    assert (ROOT / "symbolic_constants" / "__init__.py").is_file()
    assert (ROOT / "symbolic_constants" / "core" / "__init__.py").is_file()


def test_readme_documents_commands_settings_and_test_variables(readme):
    from symbolic_constants import plugin

    for _method, name, *_rest in plugin.COMMANDS:
        assert f"Plugins > {plugin.MENU} > {name}" in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`symbolic_constants.{key}`" in readme and properties["title"] in readme, key
    variables = set()
    for path in sorted((ROOT / "tests").glob("*.py")):
        variables |= set(re.findall(r"""os\.environ(?:\.get\(|\[)\s*["']([A-Z][A-Z0-9_]*)["']""",
                                    path.read_text(encoding="utf-8")))
    variables.discard("LOCALAPPDATA")  # where Binary Ninja is looked for, not a switch
    assert {"BN_PYTHON_API", "SYMBOLIC_CONSTANTS_HEADERS", "SYMBOLIC_CONSTANTS_FUZZ"} <= variables
    for variable in sorted(variables):
        assert f"| `{variable}` |" in readme, variable
    for text in ("symbolic_constants.state", "symbolic_constants.state.corrupt", "## Limitations", "## Installation",
                 "## Development", "## Settings", "## Usage"):
        assert text in readme, text


def test_prior_art_is_credited_humbly(manifest, readme):
    prior = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for text in ("Select Enum", "Vector 35", "#3923", "#5069", "#6066", "#6420", "#7949", "Auto Enum",
                 "github.com/junron/auto-enum", "Lam Jun Rong", "MIT license", "idamagnum", "github.com/lucasg/idamagnum",
                 "lucasg", "MagnumDB", "Simon Mourier", "r2magnum", "securisec", "GNU GPL v3", "FLARE IDA",
                 "github.com/mandiant/flare-ida", "Mandiant", "Apache-2.0", "Hex-Rays", "Ghidra",
                 "National Security Agency", "header-query", "github.com/interruptlabs/header_query_bn",
                 "Interrupt Labs", "win32metadata", "musl", "With thanks", "No code from these projects is used",
                 "not affiliated with or endorsed by", "Annotate Functions", "github.com/bkerler/annotate", "bkerler",
                 "Interrupt Labs (no license file published)", "Related requests are discussed in"):
        assert text in prior, text
    assert "The requests this plugin answers" not in prior  # those requests ask for changes to Select Enum itself
    for text in (readme, manifest["longdescription"]):
        assert not BOASTS.search(text), BOASTS.search(text)
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")


def test_no_ai_attribution_or_bylines(readme):
    """Docs and code carry no AI attribution and no author byline (the copyright notice is enough)."""
    banned = ("co-authored" + "-by", "generated with cl" + "aude", "anthro" + "pic", "chat" + "gpt", "open" + "ai",
              "cl" + "aude")
    paths = [ROOT / "README.md", ROOT / "plugin.json", ROOT / "symbolic_constants" / "data" / "PROVENANCE.md",
             ROOT / ".github" / "PROVENANCE.md", ROOT / "tests" / "fake_binaryninja" / "PROVENANCE.md",
             ROOT / "tools" / "gen_constants.py"] + sorted((ROOT / "symbolic_constants").rglob("*.py"))
    for path in paths:
        text = path.read_text(encoding="utf-8").lower()
        assert not [word for word in banned if word in text], path
    assert "Kazuma Matsumoto" not in readme and "Matsumoto" not in readme
    for byline in ("Author:", "Created by", "Written by"):
        assert byline not in readme


def test_no_machine_paths_in_shipped_files():
    """No file of the repository names a home directory or a path of the development machine."""
    patterns = [p.lower() for p in ("C:" + "/Users", "C:" + "\\Users", "C:" + "\\\\Users", "C:" + "/Tools",
                                    "C:" + "\\Tools", "/" + "home/", "/" + "Users/", "$" + "HOME", "~" + "/",
                                    "/App" + "Data/", "scratch" + "pad/")]
    skipped = {".git", "__pycache__", ".pytest_cache", "htmlcov"}
    checked = 0
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or skipped & set(path.relative_to(ROOT).parts) or path.suffix in (".gz", ".pyc") \
                or path.name == ".coverage":
            continue
        text = path.read_bytes().decode("utf-8", "replace").lower()
        assert not [p for p in patterns if p in text], path
        checked += 1
    assert checked >= 40


def test_workflows():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci, version
    assert "os: [ubuntu-latest, windows-latest]" in ci and "fail-fast: false" in ci
    assert "macos" not in ci
    assert 'python -m pip install pytest "coverage[toml]"' in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "uses: Vector35/plugin_actions@v1" in release and "workflow_dispatch:" in release
