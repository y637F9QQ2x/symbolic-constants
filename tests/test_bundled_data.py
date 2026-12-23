"""The bundled corpus: budget, provenance and checksum, the names it must hold, and a live cross-check.

The cross-check compares the bundled values with the constants of the
running interpreter: on Linux x86_64 those of ``errno``, ``signal``,
``socket``, ``os``, ``mmap`` and ``stat`` (glibc), on Windows those of
``winreg``, ``_winapi`` and ``socket``.  Names of some of those modules must
also be present in the bundle (every ``S_I*`` of ``stat``, the ``W*`` wait
options of ``os``, every ``HKEY_*`` of ``winreg``), so a name lost by the
generator is noticed.  It is skipped elsewhere.
"""

from __future__ import annotations

import gzip
import hashlib
import platform
import re
import sys
from pathlib import Path
from typing import Dict, Sequence

import pytest

from symbolic_constants.core.context import API_HINTS, TYPELIB_ENUMS, families_for_call
from symbolic_constants.core.corpus import Family, from_records, load_bundled, merge
from symbolic_constants.core.rank import candidates
from symbolic_constants.core.values import to_unsigned

DATA = Path(__file__).resolve().parent.parent / "symbolic_constants" / "data"
RAW = (DATA / "constants.json.gz").read_bytes()
CORPUS = load_bundled(RAW)
PROVENANCE = (DATA / "PROVENANCE.md").read_text(encoding="utf-8")

#: Where glibc (the reference on Linux CI) and musl (the bundled source) define a name differently.
KNOWN_LIBC_DIFFERENCES = {
    "O_LARGEFILE": "glibc defines it as 0 on 64-bit targets; musl keeps the kernel flag",
    "O_ACCMODE": "musl includes O_SEARCH (O_PATH) in O_ACCMODE",
}


def values(name: str, os: str, arch: str = "") -> set:
    found = set()
    for constant in CORPUS.named(name):
        if CORPUS.families[constant.family].os == os and (not arch or constant.for_arch(arch)):
            found.add(constant.value)
    return found


def test_budget_and_size():
    assert len(RAW) <= 64 * 1024
    assert len(CORPUS) > 5000 and len(CORPUS.families) > 40


def test_checksums_match_the_provenance():
    document = gzip.decompress(RAW)
    match = re.search(r"Decompressed JSON document: (\d+) bytes, SHA-256\s+`([0-9a-f]{64})`", PROVENANCE)
    assert match, "PROVENANCE.md must record the size and SHA-256 of the decompressed document"
    assert (int(match.group(1)), match.group(2)) == (len(document), hashlib.sha256(document).hexdigest())
    packed = re.search(r"`constants\.json\.gz`: (\d+) bytes, SHA-256\s+`([0-9a-f]{64})`", PROVENANCE)
    assert packed and (int(packed.group(1)), packed.group(2)) == (len(RAW), hashlib.sha256(RAW).hexdigest())
    count = re.search(r"- (\d+) constants in (\d+) families", PROVENANCE)
    assert count and (int(count.group(1)), int(count.group(2))) == (len(CORPUS), len(CORPUS.families))


def test_provenance_records_sources_and_every_family():
    for text in ("97d24cf1a9dc3e50782bbf1dba0952bf6a025fa583d8b3ae6c5ef713b463c869",
                 "81b7ec123a4eadd44d1f44f76804316b477b2537abed9a2ab950b3c54afa1fcf",
                 "a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4",
                 "tools/gen_constants.py", "Dropped for this file: none", "MIT"):
        assert text in PROVENANCE, text
    for family in CORPUS.families.values():
        assert f"| {family.os} | `{family.name}` |" in PROVENANCE, family.id


@pytest.mark.parametrize("name, value", [
    ("HKEY_LOCAL_MACHINE", -2147483646), ("HKEY_CURRENT_USER", -2147483647), ("INFINITE", 0xFFFFFFFF),
    ("DLL_PROCESS_ATTACH", 1), ("DLL_THREAD_DETACH", 3), ("SC_MANAGER_ALL_ACCESS", 0xF003F), ("SERVICE_START", 0x10),
    ("STATUS_ACCESS_DENIED", -1073741790), ("STATUS_FATAL_APP_EXIT", 0x40000015), ("WM_COMMAND", 0x111),
    ("CRYPT_VERIFYCONTEXT", 0xF0000000), ("PROV_RSA_FULL", 1), ("CSIDL_APPDATA", 0x1A), ("SOL_SOCKET", 0xFFFF),
    ("SO_REUSEADDR", 4), ("EXCEPTION_ACCESS_VIOLATION", -1073741819), ("INTERNET_FLAG_RELOAD", 0x80000000),
])
def test_windows_acceptance_names(name, value):
    assert values(name, "windows") == {value}


@pytest.mark.parametrize("name, arch, value", [
    ("PROT_READ", "x86_64", 1), ("PROT_EXEC", "mips", 4), ("O_CREAT", "x86_64", 0o100), ("O_CREAT", "i386", 0o100),
    ("O_CREAT", "mips", 0o400), ("O_CREAT", "mips64", 0o400), ("MAP_ANONYMOUS", "x86_64", 0x20),
    ("MAP_ANONYMOUS", "mips", 0x800), ("SIGKILL", "x86_64", 9), ("SIGUSR1", "mips", 16), ("EINVAL", "aarch64", 22),
    ("SOCK_STREAM", "x86_64", 1), ("SOCK_STREAM", "i386", 1), ("SOCK_STREAM", "mips", 2), ("AF_INET", "arm", 2),
    ("CLONE_VM", "riscv64", 0x100), ("PR_SET_NAME", "powerpc64", 15), ("SO_REUSEADDR", "mips", 4),
    ("SO_RCVTIMEO", "x86_64", 20), ("SOL_SOCKET", "x86_64", 1), ("SOL_SOCKET", "mips", 0xFFFF),
    ("S_IRUSR", "x86_64", 0o400), ("S_IRWXU", "aarch64", 0o700), ("S_ISUID", "mips", 0o4000), ("S_IXOTH", "arm", 1),
    ("S_IFDIR", "x86_64", 0o40000), ("EPOLL_CTL_ADD", "x86_64", 1),
])
def test_linux_acceptance_names(name, arch, value):
    assert values(name, "linux", arch) == {value}


def test_windows_socket_options_are_socket_options_only():
    """GDI text flags share the SO_ prefix (SO_VERTICAL is 4, like SO_REUSEADDR) and are left out."""
    for gdi in ("SO_VERTICAL", "SO_HORIZONTAL", "SO_DXDY", "SO_GLYPHINDEX_TEXTOUT", "SO_FLAG_DEFAULT_PLACEMENT"):
        assert values(gdi, "windows") == set(), gdi
    assert values("SO_REUSEADDR", "windows") == {4} and values("SO_BTH_ENCRYPT", "windows")
    assert not [f for f in CORPUS.families.values() if f.name == "CALG"]  # ALG_ID is a type-library enumeration


def test_every_hint_names_a_family_that_exists():
    """A hint only helps when its family holds names: a bundled family, a type-library enumeration, or CALG
    (the family a header import of wincrypt.h produces)."""
    bundled = {family.name for family in CORPUS.families.values()}
    hinted = {family for families in API_HINTS.values() for family in families}
    assert not hinted - bundled - TYPELIB_ENUMS - {"CALG"}, hinted - bundled - TYPELIB_ENUMS


@pytest.mark.parametrize("callee, index, value, os, arch, expected", [
    ("epoll_ctl", 1, 1, "linux", "x86_64", "EPOLL_CTL_ADD"), ("epoll_ctl", 1, 2, "linux", "x86_64", "EPOLL_CTL_DEL"),
    ("__imp_RegOpenKeyExW", 0, 0x80000002, "windows", "x64", "HKEY_LOCAL_MACHINE"),
    ("WaitForSingleObject", 1, 0xFFFFFFFF, "windows", "x64", "INFINITE"),
    ("OpenSCManagerW", 2, 0xF003F, "windows", "x64", "SC_MANAGER_ALL_ACCESS"),
    ("CryptAcquireContextW", 3, 1, "windows", "x64", "PROV_RSA_FULL"),
    ("CryptAcquireContextW", 4, 0xF0000000, "windows", "x64", "CRYPT_VERIFYCONTEXT"),
    ("SHGetFolderPathW", 1, 0x1A, "windows", "x64", "CSIDL_APPDATA"),
    ("SendMessageW", 1, 0x111, "windows", "x64", "WM_COMMAND"),
    ("RaiseException", 0, 0xC0000005, "windows", "x64", "EXCEPTION_ACCESS_VIOLATION"),
    ("setsockopt", 1, 0xFFFF, "windows", "x64", "SOL_SOCKET"), ("setsockopt", 2, 4, "windows", "x64", "SO_REUSEADDR"),
    ("socket", 1, 1, "linux", "x86_64", "SOCK_STREAM"), ("mmap", 2, 1, "linux", "x86_64", "PROT_READ"),
    ("open", 2, 0o700, "linux", "x86_64", "S_IRWXU"), ("waitpid", 2, 1, "linux", "x86_64", "WNOHANG"),
])
def test_hints_rank_the_expected_bundled_name_first(callee, index, value, os, arch, expected):
    hints = families_for_call(callee, index, os)
    found = candidates(CORPUS, value, 4, os, {os: arch}, (), hints, False, 20)
    assert found and found[0].name == expected, [c.name for c in found[:5]]


@pytest.mark.parametrize("callee, index, value, enum, members, expected", [
    ("CryptCreateHash", 1, 0x8003, "ALG_ID", [("CALG_MD5", 0x8003), ("CALG_SHA1", 0x8004)], "CALG_MD5"),
    ("socket", 0, 2, "ADDRESS_FAMILY", [("AF_INET", 2), ("AF_INET6", 23)], "AF_INET"),
    ("WSASocketW", 1, 1, "WINSOCK_SOCKET_TYPE", [("SOCK_STREAM", 1), ("SOCK_DGRAM", 2)], "SOCK_STREAM"),
    ("socket", 2, 6, "IPPROTO", [("IPPROTO_TCP", 6), ("IPPROTO_UDP", 17)], "IPPROTO_TCP"),
    ("send", 3, 1, "SEND_RECV_FLAGS", [("MSG_OOB", 1)], "MSG_OOB"),
    ("shutdown", 1, 1, "WINSOCK_SHUTDOWN_HOW", [("SD_RECEIVE", 0), ("SD_SEND", 1)], "SD_SEND"),
    ("InternetOpenW", 1, 0, "INTERNET_ACCESS_TYPE", [("INTERNET_OPEN_TYPE_PRECONFIG", 0)],
     "INTERNET_OPEN_TYPE_PRECONFIG"),
    ("CreateServiceW", 5, 2, "SERVICE_START_TYPE", [("SERVICE_AUTO_START", 2)], "SERVICE_AUTO_START"),
    ("VirtualAlloc", 2, 0x2000, "VIRTUAL_ALLOCATION_TYPE", [("MEM_COMMIT", 0x1000), ("MEM_RESERVE", 0x2000),
                                                             ("MEM_RESET", 0x80000)], "MEM_RESERVE"),
    ("VirtualAlloc", 3, 0x40, "PAGE_PROTECTION_FLAGS", [("PAGE_EXECUTE_READWRITE", 0x40)], "PAGE_EXECUTE_READWRITE"),
    ("VirtualAllocEx", 3, 0x1000, "VIRTUAL_ALLOCATION_TYPE", [("MEM_COMMIT", 0x1000)], "MEM_COMMIT"),
    ("VirtualAllocEx", 4, 0x40, "PAGE_PROTECTION_FLAGS", [("PAGE_EXECUTE_READWRITE", 0x40)], "PAGE_EXECUTE_READWRITE"),
    ("VirtualProtect", 2, 0x20, "PAGE_PROTECTION_FLAGS", [("PAGE_EXECUTE_READ", 0x20)], "PAGE_EXECUTE_READ"),
    ("__imp_VirtualProtectEx", 3, 0x4, "PAGE_PROTECTION_FLAGS", [("PAGE_READWRITE", 0x4)], "PAGE_READWRITE"),
    ("CreateFileW", 1, 0x80000000, "GENERIC_ACCESS_RIGHTS", [("GENERIC_READ", 0x80000000)], "GENERIC_READ"),
    ("CreateFileW", 1, 0x120089, "FILE_ACCESS_RIGHTS", [("FILE_GENERIC_READ", 0x120089)], "FILE_GENERIC_READ"),
    ("CreateFileA", 2, 1, "FILE_SHARE_MODE", [("FILE_SHARE_READ", 1), ("FILE_SHARE_WRITE", 2)], "FILE_SHARE_READ"),
    ("CreateFileW", 4, 3, "FILE_CREATION_DISPOSITION", [("OPEN_EXISTING", 3)], "OPEN_EXISTING"),
    ("CreateFileW", 5, 0x80, "FILE_FLAGS_AND_ATTRIBUTES", [("FILE_ATTRIBUTE_NORMAL", 0x80)], "FILE_ATTRIBUTE_NORMAL"),
    ("OpenProcess", 0, 0x1FFFFF, "PROCESS_ACCESS_RIGHTS", [("PROCESS_ALL_ACCESS", 0x1FFFFF)], "PROCESS_ALL_ACCESS"),
    ("CreateProcessW", 5, 4, "PROCESS_CREATION_FLAGS", [("CREATE_SUSPENDED", 4)], "CREATE_SUSPENDED"),
    ("LoadLibraryExW", 2, 2, "LOAD_LIBRARY_FLAGS", [("LOAD_LIBRARY_AS_DATAFILE", 2)], "LOAD_LIBRARY_AS_DATAFILE"),
    ("MessageBoxA", 3, 0x10, "MESSAGEBOX_STYLE", [("MB_ICONHAND", 0x10)], "MB_ICONHAND"),
    ("ShowWindow", 1, 0, "SHOW_WINDOW_CMD", [("SW_HIDE", 0)], "SW_HIDE"),
    ("RegOpenKeyExW", 3, 0x20019, "REG_SAM_FLAGS", [("KEY_READ", 0x20019)], "KEY_READ"),
])
def test_windows_hints_rank_the_type_library_enumeration_first(callee, index, value, enum, members, expected):
    """The Windows type-library enumerations a hint names (as Binary Ninja's type libraries call them) lead."""
    family = Family(f"typelib:lib.dll:{enum}", enum, f"enum {enum}", "any", False, "typelib")
    library, _skipped = from_records("typelib", [(family, members)])
    found = candidates(merge(CORPUS, library), value, 4, "windows", {"windows": "x64"}, (),
                       families_for_call(callee, index, "windows"), False, 20)
    assert found[0].name == expected, [c.name for c in found[:5]]


def test_every_linux_value_holds_for_x86_64_or_says_where_it_holds():
    tagged = [c for c in CORPUS.constants if c.arches]
    assert tagged and all(set(c.arches) <= {"x86_64", "i386", "aarch64", "arm", "mips", "mips64", "powerpc",
                                             "powerpc64", "riscv64", "s390x", "loongarch64"} for c in tagged)


def _compare(live: Dict[str, int], os: str, arch: str, width: int, required: Sequence[str] = ()) -> int:
    """Compare the live values with the bundle; every name of ``required`` must be in the bundle."""
    missing = sorted(name for name in required if not values(name, os, arch))
    assert not missing, f"names lost from the bundle: {missing}"
    compared = 0
    problems = []
    for name, value in sorted(live.items()):
        bundled = values(name, os, arch)
        if not bundled or name in KNOWN_LIBC_DIFFERENCES:
            continue
        compared += 1
        if to_unsigned(value, width) not in {to_unsigned(v, width) for v in bundled}:
            problems.append((name, hex(value), sorted(hex(v) for v in bundled)))
    assert not problems, problems
    return compared


@pytest.mark.skipif(not (sys.platform.startswith("linux") and platform.machine() == "x86_64"),
                    reason="the Linux reference values come from an x86_64 Linux interpreter")
def test_live_cross_check_linux_x86_64():
    import errno
    import mmap
    import os
    import signal
    import socket
    import stat

    live: Dict[str, int] = {}
    live.update({n: getattr(errno, n) for n in dir(errno) if re.fullmatch(r"E[A-Z0-9]+", n)})
    live.update({s.name: int(s) for s in signal.Signals})
    for name in dir(socket):
        if name.split("_")[0] in ("AF", "SOCK", "IPPROTO", "SOL", "SO", "MSG") and isinstance(getattr(socket, name),
                                                                                           int):
            live[name] = int(getattr(socket, name))
    for name in dir(os):
        if (name.split("_")[0] in ("O", "SEEK", "RTLD", "CLONE") or name in (
                "WNOHANG", "WUNTRACED", "WCONTINUED", "WEXITED", "WSTOPPED", "WNOWAIT")) and \
                isinstance(getattr(os, name), int):
            live[name] = getattr(os, name)
    live.update({n: getattr(mmap, n) for n in dir(mmap) if n.split("_")[0] in ("PROT", "MAP")
                 and isinstance(getattr(mmap, n), int)})
    # S_IFDOOR, S_IFPORT and S_IFWHT are Solaris and BSD file types (0 on Linux) that no Linux header defines
    modes = {n: getattr(stat, n) for n in dir(stat) if n.startswith("S_I") and isinstance(getattr(stat, n), int)
             and n not in ("S_IFDOOR", "S_IFPORT", "S_IFWHT")}
    live.update(modes)
    waits = [n for n in ("WNOHANG", "WUNTRACED", "WCONTINUED", "WEXITED", "WSTOPPED", "WNOWAIT") if hasattr(os, n)]
    assert len(modes) >= 20 and waits
    assert _compare(live, "linux", "x86_64", 8, sorted(modes) + waits) >= 170


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows reference values come from a Windows interpreter")
def test_live_cross_check_windows():
    import _winapi
    import socket
    import winreg

    live: Dict[str, int] = {n: getattr(winreg, n) for n in dir(winreg) if n.startswith("HKEY_")}
    live.update({n: getattr(_winapi, n) for n in dir(_winapi) if n == "INFINITE" or n.startswith("WAIT_")})
    live.update({n: getattr(socket, n) for n in dir(socket) if n.startswith(("SO_", "SOL_"))
                 and isinstance(getattr(socket, n), int)})
    keys = [n for n in dir(winreg) if n.startswith("HKEY_")]
    assert keys
    assert _compare(live, "windows", "", 4, keys + ["INFINITE", "SO_REUSEADDR", "SOL_SOCKET"]) >= 10
