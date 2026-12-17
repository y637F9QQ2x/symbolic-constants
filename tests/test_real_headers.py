"""Opt-in: parse real SDK and libc headers and compare the names they share with the bundled data.

Set ``SYMBOLIC_CONSTANTS_HEADERS`` to a directory holding headers such as a
Windows SDK ``Include`` folder (``winreg.h``, ``ntstatus.h``, ``winerror.h``)
or ``/usr/include`` (``fcntl.h``, ``asm-generic/errno-base.h``...).  The
headers are searched below it (bounded), parsed with each data model, and
every name they share with the bundled corpus must have the same value at
32 bits (Windows) or for x86_64 (Linux).  Skipped when the variable is unset.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

import pytest

from symbolic_constants.core.corpus import load_bundled
from symbolic_constants.core.defines import parse_defines
from symbolic_constants.core.values import to_unsigned

ROOT = os.environ.get("SYMBOLIC_CONSTANTS_HEADERS", "")
pytestmark = pytest.mark.skipif(not ROOT, reason="set SYMBOLIC_CONSTANTS_HEADERS to a directory of C headers")

#: Headers by the end of their path (a Windows SDK ``Include/<version>`` folder, or ``/usr/include``).
WINDOWS_HEADERS = ("um/winreg.h", "shared/ntstatus.h", "shared/winerror.h", "um/winsvc.h", "um/wincrypt.h",
                   "um/winuser.h", "um/winnt.h")
LINUX_HEADERS = ("asm-generic/fcntl.h", "asm-generic/errno-base.h", "asm-generic/errno.h",
                 "asm-generic/mman-common.h", "asm-generic/signal.h", "asm-generic/socket.h", "linux/sched.h")
#: Known differences: glibc or kernel headers against the bundled musl values (the kernel's asm-generic/fcntl.h
#: defines the F_*64 commands for 32-bit targets only, which a parser that ignores #if cannot see).
KNOWN = {"O_LARGEFILE", "O_ACCMODE", "F_GETLK64", "F_SETLK64", "F_SETLKW64"}
MAX_FILES = 20000


def find(suffixes) -> Dict[str, List[Path]]:
    """The files below ``ROOT`` whose paths end with each of ``suffixes``."""
    found: Dict[str, List[Path]] = {suffix: [] for suffix in suffixes}
    seen = 0
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories.sort()
        for name in sorted(files):
            seen += 1
            if seen > MAX_FILES:
                return found
            path = Path(directory) / name
            text = path.as_posix()
            for suffix in suffixes:
                if text.endswith("/" + suffix):
                    found[suffix].append(path)
    return found


def compare(paths, os_name: str, model: str, arch: str, width: int) -> int:
    corpus = load_bundled((Path(__file__).resolve().parent.parent / "symbolic_constants" / "data" /
                           "constants.json.gz").read_bytes())
    compared = 0
    problems = []
    for path in paths:
        result = parse_defines(path.read_bytes()[:16 * 1024 * 1024], model, keep_reserved=False)
        for name, value in result.constants:
            bundled = {c.value for c in corpus.named(name)
                       if corpus.families[c.family].os == os_name and (not arch or c.for_arch(arch))}
            if not bundled or name in KNOWN:
                continue
            compared += 1
            if to_unsigned(value, width) not in {to_unsigned(v, width) for v in bundled}:
                problems.append((path.name, name, hex(value), sorted(hex(v) for v in bundled)))
    assert not problems, problems[:20]
    return compared


def test_windows_sdk_headers():
    found = find(WINDOWS_HEADERS)
    paths = [p for name in WINDOWS_HEADERS for p in found[name][:1]]
    if not paths:
        pytest.skip("no Windows SDK header below SYMBOLIC_CONSTANTS_HEADERS")
    assert compare(paths, "windows", "LLP64", "", 4) + compare(paths, "windows", "ILP32", "", 4) > 0


def test_linux_headers():
    found = find(LINUX_HEADERS)
    paths = [p for name in LINUX_HEADERS for p in found[name][:2]]
    if not paths:
        pytest.skip("no Linux header below SYMBOLIC_CONSTANTS_HEADERS")
    assert compare(paths, "linux", "LP64", "x86_64", 8) >= 0
