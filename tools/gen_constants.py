"""Regenerate the bundled constant corpus (a maintainer tool; the plugin never imports it).

Usage::

    python tools/gen_constants.py --winmd Windows.Win32.winmd --musl musl-1.2.5 \\
        --out symbolic_constants/data/constants.json.gz [--stats stats.json] [--budget 65536]

``--winmd`` is ``Windows.Win32.winmd`` of win32metadata (the copy Microsoft
redistributes in the ``windows-bindgen`` crate, MIT OR Apache-2.0); ``--musl``
is an unpacked musl release (MIT).  Neither is downloaded: the tool reads
local files only, opens no network connection and starts no process.

Windows: the ECMA-335 ``Constant``, ``Field`` and ``TypeDef`` tables are
read directly.  Kept are integer constants (fields of the ``Apis`` classes)
whose names belong to an allowlisted family (:data:`WINDOWS_FAMILIES`) and
are a member of no enumeration (Binary Ninja's type libraries already carry
win32metadata's enumerations).  A family can be limited to the namespaces
that declare its names (``SO_*`` socket options, not the GDI ``SO_*`` text
flags).  A ``SupportedArchitectureAttribute`` on the declaring class limits a
constant to those architectures.

Linux: for every architecture of :data:`MUSL_ARCHES` the entry headers of
:data:`LINUX_FAMILIES` are preprocessed the way a compiler would for that
architecture (``#include`` of musl's ``include/`` and ``arch/<arch>/bits``
with the ``arch/generic`` fallback, ``#if``/``#ifdef`` evaluated with the
architecture's ``alltypes.h.in`` definitions and the feature macros of a
``_GNU_SOURCE`` build), and the macros are evaluated with the plugin's own
``core.defines`` under that architecture's data model.  A name with the same
value on every architecture is stored once; others carry architecture tags.

The output is deterministic (sorted, compact JSON; gzip with mtime 0).  The
tool fails when a selected name has conflicting definitions on one
architecture, and drops the lowest-priority families first when the
compressed file would exceed ``--budget`` bytes.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib
import json
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


def _package() -> str:
    """Name of the plugin package next to this tool (never hard-coded)."""
    root = Path(__file__).resolve().parent.parent
    packages = sorted(p.parent.parent.name for p in root.glob("*/core/defines.py"))
    if len(packages) != 1:
        raise SystemExit(f"expected exactly one plugin package under {root}, found {packages}")
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    return packages[0]


_PKG = _package()
_defines = importlib.import_module(f"{_PKG}.core.defines")
_corpus = importlib.import_module(f"{_PKG}.core.corpus")
_context = importlib.import_module(f"{_PKG}.core.context")

DEFAULT_BUDGET = 64 * 1024
MAX_WINMD = 256 * 1024 * 1024


# ============================================================================ family rules


@dataclass(frozen=True)
class Rule:
    """A family: its id, title, whether it holds bit flags and the name pattern.

    ``files`` limits the names to those defined where it says: the musl
    headers (Linux) or the win32metadata namespaces of the declaring class
    (Windows).  Empty: anywhere.
    """

    family: str
    title: str
    flags: bool
    pattern: str
    files: Tuple[str, ...] = ()
    priority: int = 0
    exclude: Tuple[str, ...] = ()

    def matches(self, name: str, origin: str = "") -> bool:
        if name in self.exclude or re.fullmatch(self.pattern, name) is None:
            return False
        return not self.files or origin in self.files


#: The win32metadata namespaces that declare socket option names (WinSock, and Bluetooth sockets).
WINSOCK_NAMESPACES = ("Windows.Win32.Networking.WinSock", "Windows.Win32.Devices.Bluetooth")

#: Windows families (win32metadata constants that are in no enumeration); higher priority survives the budget.
WINDOWS_FAMILIES: Tuple[Rule, ...] = (
    Rule("HKEY", "Predefined registry keys (HKEY_*)", False, r"HKEY_[A-Z_]+", priority=100),
    Rule("WAIT", "Wait timeout INFINITE", False, r"INFINITE|WAIT_[A-Z0-9_]+", priority=99),
    Rule("DLL", "DllMain reasons (DLL_PROCESS_*, DLL_THREAD_*)", False, r"DLL_(?:PROCESS|THREAD)_[A-Z_]+",
         priority=98),
    Rule("SC_MANAGER", "Service control manager access rights (SC_MANAGER_*)", True, r"SC_MANAGER_[A-Z_]+",
         priority=97),
    Rule("SERVICE", "Service constants (SERVICE_*)", False, r"SERVICE_[A-Z0-9_]+", priority=96),
    # Three codes whose win32metadata 63.0.31 values differ from ntstatus.h of the Windows SDK (10.0.26100 and
    # 10.0.28000) are left out rather than shipped with a value that may be wrong.
    Rule("STATUS", "NTSTATUS codes (STATUS_*)", False, r"STATUS_[A-Z0-9_]+", priority=95,
         exclude=("STATUS_VOLUME_UPGRADE_NOT_NEEDED", "STATUS_VOLUME_UPGRADE_PENDING", "STATUS_INVALID_CONFIG_VALUE")),
    Rule("EXCEPTION", "Exception codes and flags (EXCEPTION_*)", False, r"EXCEPTION_[A-Z0-9_]+", priority=94),
    Rule("WM", "Window messages (WM_*)", False, r"WM_[A-Z0-9_]+", priority=93),
    Rule("CRYPT", "CryptoAPI flags (CRYPT_*)", True, r"CRYPT_[A-Z0-9_]+", priority=92),
    Rule("PROV", "Cryptographic provider types (PROV_*)", False, r"PROV_[A-Z0-9_]+", priority=91),
    Rule("CSIDL", "Shell folder ids (CSIDL_*)", False, r"CSIDL_[A-Z0-9_]+", priority=89),
    # SO_* and SOL_* of the socket APIs only: Windows.Win32.Devices.Display declares GDI text flags such as
    # SO_VERTICAL (4, equal to SO_REUSEADDR) that are no socket options.
    Rule("SO", "Windows socket options (SO_*)", False, r"SO_[A-Z0-9_]+", WINSOCK_NAMESPACES, 88),
    Rule("SOL", "Windows socket levels (SOL_*)", False, r"SOL_[A-Z0-9_]+", WINSOCK_NAMESPACES, 87),
    Rule("INTERNET", "WinINet constants (INTERNET_*)", False, r"INTERNET_[A-Z0-9_]+", priority=84),
    Rule("HTTP", "HTTP query and status constants (HTTP_*)", False, r"HTTP_[A-Z0-9_]+", priority=83),
    Rule("WINHTTP", "WinHTTP constants (WINHTTP_*)", False, r"WINHTTP_[A-Z0-9_]+", priority=82),
)

#: musl architecture directories and the corpus tags they produce.
MUSL_ARCHES: Tuple[Tuple[str, str, int, bool], ...] = (  # (directory, tag, pointer bytes, big endian)
    ("x86_64", "x86_64", 8, False), ("i386", "i386", 4, False), ("aarch64", "aarch64", 8, False),
    ("arm", "arm", 4, False), ("mips", "mips", 4, True), ("mips64", "mips64", 8, True),
    ("powerpc", "powerpc", 4, True), ("powerpc64", "powerpc64", 8, True), ("riscv64", "riscv64", 8, False),
    ("s390x", "s390x", 8, True), ("loongarch64", "loongarch64", 8, False),
)

#: Linux families: name pattern and the musl headers (relative to include/ or the bits directory) defining them.
LINUX_FAMILIES: Tuple[Rule, ...] = (
    Rule("PROT", "Memory protection (PROT_*)", True, r"PROT_[A-Z0-9_]+", ("sys/mman.h", "bits/mman.h"), 80),
    Rule("MAP", "mmap flags (MAP_*)", True, r"MAP_[A-Z0-9_]+", ("sys/mman.h", "bits/mman.h"), 79),
    Rule("MADV", "madvise advice (MADV_*)", False, r"MADV_[A-Z0-9_]+", ("sys/mman.h", "bits/mman.h"), 60),
    Rule("O", "open flags (O_*)", True, r"O_[A-Z0-9_]+", ("fcntl.h", "bits/fcntl.h"), 78),
    Rule("AT", "*at() flags (AT_*)", True, r"AT_[A-Z0-9_]+", ("fcntl.h", "bits/fcntl.h"), 70),
    Rule("F", "fcntl commands (F_*)", False, r"F_[A-Z0-9_]+", ("fcntl.h", "bits/fcntl.h"), 69),
    Rule("SEEK", "lseek whence (SEEK_*)", False, r"SEEK_[A-Z]+", ("unistd.h", "stdio.h"), 68),
    Rule("ERRNO", "errno values (E*)", False, r"E[A-Z0-9]+", ("errno.h", "bits/errno.h"), 77),
    Rule("SIG", "Signal numbers (SIG*)", False, r"SIG[A-Z0-9]+", ("signal.h", "bits/signal.h"), 76,
         ("SIGSTKSZ",)),
    Rule("SA", "sigaction flags (SA_*)", True, r"SA_[A-Z0-9_]+", ("signal.h", "bits/signal.h"), 59),
    Rule("AF", "Address families (AF_*)", False, r"AF_[A-Z0-9_]+", ("sys/socket.h", "bits/socket.h"), 75),
    Rule("SOCK", "Socket types (SOCK_*)", False, r"SOCK_[A-Z0-9_]+", ("sys/socket.h", "bits/socket.h"), 74),
    Rule("IPPROTO", "IP protocols (IPPROTO_*)", False, r"IPPROTO_[A-Z0-9_]+", ("netinet/in.h",), 73),
    Rule("SOL", "Socket option levels (SOL_*)", False, r"SOL_[A-Z0-9_]+", ("sys/socket.h", "bits/socket.h"), 72),
    Rule("SO", "Socket options (SO_*)", False, r"SO_[A-Z0-9_]+", ("sys/socket.h", "bits/socket.h"), 71),
    Rule("MSG", "send/recv flags (MSG_*)", True, r"MSG_[A-Z0-9_]+", ("sys/socket.h", "bits/socket.h"), 67),
    Rule("SHUT", "shutdown how (SHUT_*)", False, r"SHUT_[A-Z]+", ("sys/socket.h",), 66),
    Rule("TCP", "TCP options (TCP_*)", False, r"TCP_[A-Z0-9_]+", ("netinet/tcp.h",), 58),
    Rule("IP", "IP options (IP_*)", False, r"IP_[A-Z0-9_]+", ("netinet/in.h",), 57),
    Rule("CLONE", "clone flags (CLONE_*)", True, r"CLONE_[A-Z0-9_]+", ("sched.h",), 65),
    Rule("PR", "prctl options (PR_*)", False, r"PR_[A-Z0-9_]+", ("sys/prctl.h",), 64),
    Rule("PTRACE", "ptrace requests and options (PTRACE_*)", False, r"PTRACE_[A-Z0-9_]+",
         ("sys/ptrace.h", "bits/ptrace.h"), 63),
    Rule("MS", "mount flags (MS_*)", True, r"MS_[A-Z0-9_]+", ("sys/mount.h",), 56),
    # musl's fcntl.h defines the permission bits (S_IRUSR...) too and is read first, so it is their origin.
    Rule("STAT", "File mode bits (S_I*)", True, r"S_I[A-Z]+", ("sys/stat.h", "bits/stat.h", "fcntl.h"), 62),
    Rule("WAIT", "waitpid options (W*)", True, r"W(?:NOHANG|UNTRACED|STOPPED|EXITED|CONTINUED|NOWAIT)",
         ("sys/wait.h",), 61),
    Rule("RLIMIT", "Resource limits (RLIMIT_*)", False, r"RLIMIT_[A-Z0-9_]+", ("sys/resource.h", "bits/resource.h"),
         55),
    Rule("FUTEX", "futex operations (FUTEX_*)", False, r"FUTEX_[A-Z0-9_]+", ("internal/futex.h",), 54),
    Rule("EPOLL_CTL", "epoll_ctl operations (EPOLL_CTL_*)", False, r"EPOLL_CTL_[A-Z]+", ("sys/epoll.h",), 53),
    Rule("EPOLL", "epoll events and flags (EPOLL*)", True, r"EPOLL(?!_CTL_)[A-Z_]+", ("sys/epoll.h",), 52),
    Rule("IN", "inotify events (IN_*)", True, r"IN_[A-Z0-9_]+", ("sys/inotify.h",), 51),
    Rule("RTLD", "dlopen flags and handles (RTLD_*)", True, r"RTLD_[A-Z0-9_]+", ("dlfcn.h",), 50),
    Rule("POLL", "poll events (POLL*)", True, r"POLL[A-Z0-9]+", ("poll.h", "bits/poll.h"), 49),
)

#: The musl headers whose macros are read (relative to include/, or src/ for the internal futex header).
MUSL_ENTRY_HEADERS = ("sys/mman.h", "fcntl.h", "unistd.h", "stdio.h", "errno.h", "signal.h", "sys/socket.h",
                      "netinet/in.h", "netinet/tcp.h", "sched.h", "sys/prctl.h", "sys/ptrace.h", "sys/mount.h",
                      "sys/stat.h", "sys/wait.h", "sys/resource.h", "sys/epoll.h", "sys/inotify.h", "dlfcn.h",
                      "poll.h", "@internal/futex.h")


# ============================================================================ win32metadata


class WinmdError(Exception):
    pass


class _Bytes:
    """Bounds-checked little-endian reads at absolute offsets."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def need(self, offset: int, size: int) -> None:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise WinmdError(f"read of {size} bytes at {offset:#x} is outside the file")

    def u8(self, offset: int) -> int:
        self.need(offset, 1)
        return self.data[offset]

    def u16(self, offset: int) -> int:
        self.need(offset, 2)
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset: int) -> int:
        self.need(offset, 4)
        return struct.unpack_from("<I", self.data, offset)[0]

    def u64(self, offset: int) -> int:
        self.need(offset, 8)
        return struct.unpack_from("<Q", self.data, offset)[0]

    def bytes_at(self, offset: int, size: int) -> bytes:
        self.need(offset, size)
        return self.data[offset:offset + size]


def _compressed(reader: _Bytes, offset: int) -> Tuple[int, int]:
    """ECMA-335 II.23.2 compressed unsigned integer: ``(value, next offset)``."""
    first = reader.u8(offset)
    if first & 0x80 == 0:
        return first, offset + 1
    if first & 0xC0 == 0x80:
        return ((first & 0x3F) << 8) | reader.u8(offset + 1), offset + 2
    if first & 0xE0 == 0xC0:
        rest = reader.bytes_at(offset + 1, 3)
        return ((first & 0x1F) << 24) | (rest[0] << 16) | (rest[1] << 8) | rest[2], offset + 4
    raise WinmdError(f"invalid compressed integer at {offset:#x}")


# Coded index kinds (ECMA-335 II.24.2.6): the tables a tag selects and the tag width.
_CODED = {
    "TypeDefOrRef": ((0x02, 0x01, 0x1B), 2),
    "HasConstant": ((0x04, 0x08, 0x17), 2),
    "HasCustomAttribute": ((0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
                            0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B), 5),
    "HasFieldMarshal": ((0x04, 0x08), 1),
    "HasDeclSecurity": ((0x02, 0x06, 0x20), 2),
    "MemberRefParent": ((0x02, 0x01, 0x1A, 0x06, 0x1B), 3),
    "HasSemantics": ((0x14, 0x17), 1),
    "MethodDefOrRef": ((0x06, 0x0A), 1),
    "MemberForwarded": ((0x04, 0x06), 1),
    "Implementation": ((0x26, 0x23, 0x27), 2),
    "CustomAttributeType": ((-1, -1, 0x06, 0x0A, -1), 3),
    "ResolutionScope": ((0x00, 0x1A, 0x23, 0x01), 2),
    "TypeOrMethodDef": ((0x02, 0x06), 1),
}
# Column kinds per table: an int is a fixed width; "S"/"G"/"B" heap indexes; ("T", n) a table index; a str a coded index.
_SCHEMA = {
    0x00: (2, "S", "G", "G", "G"), 0x01: ("ResolutionScope", "S", "S"),
    0x02: (4, "S", "S", "TypeDefOrRef", ("T", 0x04), ("T", 0x06)), 0x04: (2, "S", "B"),
    0x06: (4, 2, 2, "S", "B", ("T", 0x08)), 0x08: (2, 2, "S"), 0x09: (("T", 0x02), "TypeDefOrRef"),
    0x0A: ("MemberRefParent", "S", "B"), 0x0B: (1, 1, "HasConstant", "B"),
    0x0C: ("HasCustomAttribute", "CustomAttributeType", "B"), 0x0D: ("HasFieldMarshal", "B"),
    0x0E: (2, "HasDeclSecurity", "B"), 0x0F: (2, 4, ("T", 0x02)), 0x10: (4, ("T", 0x04)), 0x11: ("B",),
    0x12: (("T", 0x02), ("T", 0x14)), 0x14: (2, "S", "TypeDefOrRef"), 0x15: (("T", 0x02), ("T", 0x17)),
    0x17: (2, "S", "B"), 0x18: (2, ("T", 0x06), "HasSemantics"),
    0x19: (("T", 0x02), "MethodDefOrRef", "MethodDefOrRef"), 0x1A: ("S",), 0x1B: ("B",),
    0x1C: (2, "MemberForwarded", "S", ("T", 0x1A)), 0x1D: (4, ("T", 0x04)), 0x1E: (4, 4), 0x1F: (4,),
    0x20: (4, 2, 2, 2, 2, 4, "B", "S", "S"), 0x21: (4,), 0x22: (4, 4, 4), 0x23: (2, 2, 2, 2, 4, "B", "S", "S", "B"),
    0x24: (4, ("T", 0x23)), 0x25: (4, 4, 4, ("T", 0x23)), 0x26: (4, "S", "B"), 0x27: (4, 4, "S", "S", "Implementation"),
    0x28: (4, 4, "S", "Implementation"), 0x29: (("T", 0x02), ("T", 0x02)), 0x2A: (2, 2, "TypeOrMethodDef", "S"),
    0x2B: ("MethodDefOrRef", "B"), 0x2C: (("T", 0x2A), "TypeDefOrRef"),
}


def _decode_coded(value: int, kind: str) -> Tuple[int, int]:
    tables, bits = _CODED[kind]
    tag = value & ((1 << bits) - 1)
    table = tables[tag] if tag < len(tables) else -1
    if table < 0:
        raise WinmdError(f"coded index {value:#x} ({kind}) uses an unused tag")
    return table, value >> bits


class Winmd:
    """The metadata tables of a .winmd (an ECMA-335 PE file)."""

    def __init__(self, data: bytes) -> None:
        self.r = _Bytes(data)
        sections, cli_rva, cli_size = self._pe()
        self.sections = sections
        self.streams = self._root(cli_rva, cli_size)
        self._tables()

    def _pe(self) -> Tuple[List[Tuple[int, int, int]], int, int]:
        r = self.r
        if r.bytes_at(0, 2) != b"MZ":
            raise WinmdError("not a PE file")
        pe = r.u32(0x3C)
        if r.bytes_at(pe, 4) != b"PE\0\0":
            raise WinmdError("no PE signature")
        coff = pe + 4
        count = r.u16(coff + 2)
        if count > 96:
            raise WinmdError(f"{count} sections")
        optional = coff + 20
        magic = r.u16(optional)
        if magic == 0x10B:
            directories, directory_count = optional + 96, r.u32(optional + 92)
        elif magic == 0x20B:
            directories, directory_count = optional + 112, r.u32(optional + 108)
        else:
            raise WinmdError(f"unknown optional header magic {magic:#x}")
        if directory_count <= 14:
            raise WinmdError("no CLI header")
        table = optional + r.u16(coff + 16)
        sections = [(r.u32(table + 40 * i + 12), r.u32(table + 40 * i + 20), r.u32(table + 40 * i + 16))
                    for i in range(count)]
        return sections, r.u32(directories + 14 * 8), r.u32(directories + 14 * 8 + 4)

    def _offset(self, rva: int, size: int) -> int:
        for virtual, raw, raw_size in self.sections:
            if virtual <= rva and rva + size <= virtual + raw_size:
                offset = raw + rva - virtual
                self.r.need(offset, size)
                return offset
        raise WinmdError(f"RVA {rva:#x} is not backed by the file")

    def _root(self, cli_rva: int, cli_size: int) -> Dict[str, Tuple[int, int]]:
        r = self.r
        if cli_size < 16:
            raise WinmdError("CLI header too small")
        cli = self._offset(cli_rva, 16)
        md_size = r.u32(cli + 12)
        md = self._offset(r.u32(cli + 8), md_size)
        if r.u32(md) != 0x424A5342:
            raise WinmdError("bad metadata signature")
        length = r.u32(md + 12)
        if length > 256:
            raise WinmdError("bad version length")
        cursor = md + 16 + length
        count = r.u16(cursor + 2)
        cursor += 4
        streams = {}
        for _ in range(min(count, 16)):
            offset, size = r.u32(cursor), r.u32(cursor + 4)
            raw = r.bytes_at(cursor + 8, min(32, len(r.data) - cursor - 8))
            end = raw.find(b"\0")
            if end <= 0:
                raise WinmdError("bad stream name")
            if offset + size > md_size:
                raise WinmdError("stream outside the metadata")
            streams[raw[:end].decode("ascii")] = (md + offset, size)
            cursor += 8 + ((end + 4) & ~3)
        for name in ("#~", "#Strings", "#Blob"):
            if name not in streams:
                raise WinmdError(f"no {name} stream")
        return streams

    def _tables(self) -> None:
        r = self.r
        start, size = self.streams["#~"]
        heaps = r.u8(start + 6)
        valid = r.u64(start + 8)
        self.widths = {"S": 4 if heaps & 1 else 2, "G": 4 if heaps & 2 else 2, "B": 4 if heaps & 4 else 2}
        cursor = start + 24
        self.rows = [0] * 64
        for table in range(64):
            if valid >> table & 1:
                if table not in _SCHEMA:
                    raise WinmdError(f"table {table:#x} is not supported")
                self.rows[table] = r.u32(cursor)
                cursor += 4
        self.layout: Dict[int, Tuple[int, int, Tuple[int, ...]]] = {}
        for table in range(64):
            if self.rows[table]:
                widths = tuple(self._width(column) for column in _SCHEMA[table])
                self.layout[table] = (cursor, sum(widths), widths)
                cursor += sum(widths) * self.rows[table]
        if cursor > start + size:
            raise WinmdError("tables run past the #~ stream")

    def _width(self, column: object) -> int:
        if isinstance(column, int):
            return column
        if column in ("S", "G", "B"):
            return self.widths[column]  # type: ignore[index]
        if isinstance(column, tuple):
            return 2 if self.rows[column[1]] < 0x10000 else 4
        tables, bits = _CODED[column]  # type: ignore[index]
        largest = max(self.rows[t] if t >= 0 else 0 for t in tables)
        return 2 if largest < (1 << (16 - bits)) else 4

    def row(self, table: int, index: int) -> Tuple[int, ...]:
        if not 1 <= index <= self.rows[table]:
            raise WinmdError(f"row {index} of table {table:#x} does not exist")
        offset, size, widths = self.layout[table]
        cursor = offset + (index - 1) * size
        values = []
        for width in widths:
            values.append(self.r.u8(cursor) if width == 1 else self.r.u16(cursor) if width == 2 else self.r.u32(cursor))
            cursor += width
        return tuple(values)

    def string(self, index: int) -> str:
        start, size = self.streams["#Strings"]
        if not 0 <= index < size:
            raise WinmdError("string index outside the heap")
        chunk = self.r.bytes_at(start + index, min(4096, size - index))
        end = chunk.find(b"\0")
        if end < 0:
            raise WinmdError("unterminated string")
        return chunk[:end].decode("utf-8")

    def blob(self, index: int) -> bytes:
        start, size = self.streams["#Blob"]
        if not 0 <= index < size:
            raise WinmdError("blob index outside the heap")
        length, body = _compressed(self.r, start + index)
        if body + length > start + size:
            raise WinmdError("blob runs past the heap")
        return self.r.bytes_at(body, length)


_INT_ELEMENTS = {0x04: "<b", 0x05: "<B", 0x06: "<h", 0x07: "<H", 0x08: "<i", 0x09: "<I", 0x0A: "<q", 0x0B: "<Q"}
_ARCH_FLAGS = ((1, "x86"), (2, "x64"), (4, "arm64"))


def windows_constants(path: Path, stats: Dict[str, object]) -> Dict[str, Tuple[int, Tuple[str, ...], str]]:
    """``name -> (value, arch tags, namespace)`` of the integer constants that are no enumeration member."""
    data = path.read_bytes()
    if len(data) > MAX_WINMD:
        raise SystemExit(f"{path} is larger than {MAX_WINMD} bytes")
    md = Winmd(data)
    typerefs = {}
    for index in range(1, md.rows[0x01] + 1):
        _scope, name, namespace = md.row(0x01, index)
        typerefs[index] = (md.string(namespace), md.string(name))
    raw_types = [md.row(0x02, index) for index in range(1, md.rows[0x02] + 1)]
    owner: Dict[int, int] = {}
    enum_fields: Set[int] = set()
    enum_names: Set[str] = set()
    for position, (_flags, _name, _namespace, extends, field_list, _methods) in enumerate(raw_types):
        end = raw_types[position + 1][4] if position + 1 < len(raw_types) else md.rows[0x04] + 1
        table, row = _decode_coded(extends, "TypeDefOrRef")
        is_enum = table == 0x01 and typerefs.get(row) == ("System", "Enum")
        for field in range(field_list, end):
            owner[field] = position + 1
            if is_enum:
                enum_fields.add(field)
                enum_names.add(md.string(md.row(0x04, field)[1]))
    # SupportedArchitectureAttribute on type definitions.
    constructors = {}
    for index in range(1, md.rows[0x0A] + 1):
        parent, name, _sig = md.row(0x0A, index)
        table, row = _decode_coded(parent, "MemberRefParent")
        if table == 0x01 and md.string(name) == ".ctor" and row in typerefs:
            constructors[index] = typerefs[row][1]
    type_arches: Dict[int, Tuple[str, ...]] = {}
    for index in range(1, md.rows[0x0C] + 1):
        parent, attribute, value = md.row(0x0C, index)
        table, row = _decode_coded(attribute, "CustomAttributeType")
        if table != 0x0A or constructors.get(row) != "SupportedArchitectureAttribute":
            continue
        target_table, target = _decode_coded(parent, "HasCustomAttribute")
        if target_table != 0x02:
            continue
        blob = md.blob(value)
        if len(blob) < 6 or blob[:2] != b"\x01\x00":
            raise WinmdError("unexpected SupportedArchitectureAttribute blob")
        mask = struct.unpack_from("<i", blob, 2)[0]
        type_arches[target] = tuple(sorted(tag for bit, tag in _ARCH_FLAGS if mask & bit))
    found: Dict[str, Tuple[int, Tuple[str, ...], str]] = {}
    skipped_enum = 0
    for index in range(1, md.rows[0x0B] + 1):
        element, _pad, parent, value = md.row(0x0B, index)
        table, field = _decode_coded(parent, "HasConstant")
        if table != 0x04 or field in enum_fields or element not in _INT_ELEMENTS:
            continue
        name = md.string(md.row(0x04, field)[1])
        if name in enum_names:
            skipped_enum += 1
            continue
        blob = md.blob(value)
        number = struct.unpack(_INT_ELEMENTS[element], blob)[0]
        arches = type_arches.get(owner.get(field, 0), ())
        if name in found and found[name][:2] != (number, arches):
            raise SystemExit(f"win32metadata defines {name} twice with different values")
        owner_row = owner.get(field, 0)
        namespace = md.string(raw_types[owner_row - 1][2]) if 1 <= owner_row <= len(raw_types) else ""
        found.setdefault(name, (number, arches, namespace))
    stats["windows integer constants (no enumeration member)"] = len(found)
    stats["windows names skipped as enumeration members"] = skipped_enum
    return found


# ============================================================================ musl


class MuslPreprocessor:
    """Preprocess musl headers for one architecture into a :class:`MacroTable`, remembering each name's header."""

    def __init__(self, root: Path, arch: str, pointer: int, big_endian: bool) -> None:
        self.root = root
        self.arch = arch
        self.table = _defines.MacroTable("LP64" if pointer == 8 else "ILP32",
                                         char_signed=_context.char_signed("linux", arch))
        self.origin: Dict[str, str] = {}
        self.included: Set[Path] = set()
        self.stack: List[Path] = []
        predefined = {
            "_GNU_SOURCE": "1", "_BSD_SOURCE": "1", "_ALL_SOURCE": "1", "_DEFAULT_SOURCE": "1",
            "_XOPEN_SOURCE": "700", "_POSIX_SOURCE": "1", "_POSIX_C_SOURCE": "200809L",
            "_LARGEFILE64_SOURCE": "1", "__STDC_VERSION__": "201112L", "__GNUC__": "4",
            "__LITTLE_ENDIAN": "1234", "__BIG_ENDIAN": "4321",
            "__ORDER_LITTLE_ENDIAN__": "1234", "__ORDER_BIG_ENDIAN__": "4321",
            "__BYTE_ORDER__": "4321" if big_endian else "1234",
            "__SIZEOF_POINTER__": str(pointer), "__CHAR_BIT__": "8",
        }
        if pointer == 8:
            predefined["__LP64__"] = "1"
        if big_endian:
            predefined.update({"__MIPSEB__": "1", "_MIPSEB": "1", "__BIG_ENDIAN__": "1"})
        if arch.startswith("mips"):
            predefined.update({"__mips__": "1", "__mips": "1", "_MIPS_SIM": "1" if pointer == 4 else "3",
                               "_ABIO32": "1", "_ABI64": "3", "_ABIN32": "2"})
        for name, value in predefined.items():
            self.table.define(f"{name} {value}")

    def _bits(self, name: str) -> Optional[Path]:
        for directory in (self.root / "arch" / self.arch / "bits", self.root / "arch" / "generic" / "bits"):
            candidate = directory / name
            if candidate.is_file():
                return candidate
        return None

    def _resolve(self, target: str) -> List[Path]:
        if target == "bits/alltypes.h":
            return [self.root / "arch" / self.arch / "bits" / "alltypes.h.in", self.root / "include" / "alltypes.h.in"]
        if target in ("bits/syscall.h",):
            return []
        if target.startswith("bits/"):
            found = self._bits(target[5:])
            return [found] if found is not None else []
        if target.startswith("@"):
            return [self.root / "src" / target[1:]]
        candidate = self.root / "include" / target
        return [candidate] if candidate.is_file() else []

    def _label(self, path: Path) -> str:
        parts = path.relative_to(self.root).parts
        if parts[0] == "include":
            return "/".join(parts[1:])
        if parts[0] == "arch":
            return "bits/" + "/".join(parts[3:])
        return "/".join(parts[1:])  # src/internal/futex.h -> internal/futex.h

    def include(self, target: str) -> None:
        for path in self._resolve(target):
            self.process(path)

    def process(self, path: Path) -> None:
        if path in self.stack or len(self.stack) > 32:
            return
        self.stack.append(path)
        try:
            self._lines(path)
        finally:
            self.stack.pop()

    def _lines(self, path: Path) -> None:
        label = self._label(path)
        skipped: Dict[str, int] = {}
        conditions: List[Tuple[bool, bool]] = []  # (active, a branch was taken)
        for _number, text in _defines.logical_lines(path.read_bytes(), skipped):
            stripped = text.strip()
            if not stripped.startswith("#"):
                continue
            body = stripped[1:].strip()
            word = re.match(r"[a-z_]*", body).group()  # type: ignore[union-attr]
            rest = body[len(word):].strip()
            active = all(state for state, _taken in conditions)
            if word in ("if", "ifdef", "ifndef"):
                if not active:
                    conditions.append((False, True))
                    continue
                if word == "if":
                    value = self.table.condition(rest)
                else:
                    value = self.table.defined(rest.split()[0]) == (word == "ifdef")
                conditions.append((value, value))
            elif word == "elif":
                if not conditions:
                    raise SystemExit(f"{path}: #elif without #if")
                _state, taken = conditions.pop()
                parent = all(state for state, _t in conditions)
                value = parent and not taken and self.table.condition(rest)
                conditions.append((value, taken or value))
            elif word == "else":
                if not conditions:
                    raise SystemExit(f"{path}: #else without #if")
                _state, taken = conditions.pop()
                parent = all(state for state, _t in conditions)
                conditions.append((parent and not taken, True))
            elif word == "endif":
                if not conditions:
                    raise SystemExit(f"{path}: #endif without #if")
                conditions.pop()
            elif not active:
                continue
            elif word == "define":
                name, reason = self.table.define(rest)
                if name is not None and not reason and name not in self.origin:
                    self.origin[name] = label
            elif word == "undef":
                self.table.undef(rest)
                self.origin.pop(rest.split()[0] if rest.split() else "", None)
            elif word == "include":
                match = re.match(r"[<\"]([^>\"]+)[>\"]", rest)
                if match:
                    self.include(match.group(1))
        if conditions:
            raise SystemExit(f"{path}: unterminated #if")


def musl_constants(root: Path, stats: Dict[str, object]) -> Dict[str, Dict[str, Dict[str, int]]]:
    """``family -> name -> {arch tag: value}`` from musl."""
    result: Dict[str, Dict[str, Dict[str, int]]] = {rule.family: {} for rule in LINUX_FAMILIES}
    for directory, tag, pointer, big_endian in MUSL_ARCHES:
        pre = MuslPreprocessor(root, directory, pointer, big_endian)
        for header in MUSL_ENTRY_HEADERS:
            pre.include(header)
        selected: Dict[str, Rule] = {}
        for name in pre.table.order:
            for rule in LINUX_FAMILIES:
                if rule.matches(name, pre.origin.get(name, "")):
                    selected[name] = rule
                    break
        conflicts = [n for n in pre.table.conflict_names if n in selected]
        if conflicts:
            raise SystemExit(f"{directory}: conflicting definitions of {conflicts}")
        constants, skipped, examples = _defines.collect(pre.table, list(selected))
        stats[f"musl {directory}: selected"] = len(selected)
        stats[f"musl {directory}: evaluated"] = len(constants)
        stats[f"musl {directory}: skipped"] = dict(sorted(skipped.items()))
        stats[f"musl {directory}: unresolved"] = [list(e) for e in examples]
        for name, value in constants:
            result[selected[name].family].setdefault(name, {})[tag] = value
    return result


# ============================================================================ document


def _members_for(per_arch: Dict[str, Dict[str, int]], all_tags: Sequence[str]) -> List[list]:
    members: List[list] = []
    for name in sorted(per_arch):
        values = per_arch[name]
        if set(values) == set(all_tags) and len(set(values.values())) == 1:
            members.append([name, next(iter(values.values()))])
            continue
        by_value: Dict[int, List[str]] = {}
        for tag, value in values.items():
            by_value.setdefault(value, []).append(tag)
        for value in sorted(by_value):
            members.append([name, value, sorted(by_value[value])])
    return members


def build_families(windows: Dict[str, Tuple[int, Tuple[str, ...], str]],
                   linux: Dict[str, Dict[str, Dict[str, int]]]) -> List[Tuple[int, dict]]:
    """``(priority, family document)`` of every family with members."""
    out: List[Tuple[int, dict]] = []
    taken: Set[str] = set()
    for rule in WINDOWS_FAMILIES:
        members = []
        for name in sorted(windows):
            value, arches, namespace = windows[name]
            if name in taken or not rule.matches(name, namespace):
                continue
            taken.add(name)
            members.append([name, value] + ([list(arches)] if arches else []))
        if members:
            out.append((rule.priority, {"id": rule.family, "title": rule.title, "os": "windows",
                                        "flags": rule.flags, "members": members}))
    tags = [tag for _d, tag, _p, _b in MUSL_ARCHES]
    for rule in LINUX_FAMILIES:
        members = _members_for(linux.get(rule.family, {}), tags)
        if members:
            out.append((rule.priority, {"id": rule.family, "title": rule.title, "os": "linux", "flags": rule.flags,
                                        "members": members}))
    return out


def encode(families: Iterable[dict], source: str) -> Tuple[bytes, bytes]:
    """The JSON document and its deterministic gzip encoding."""
    ordered = sorted(families, key=lambda f: (f["os"], f["id"]))
    document = {"format": "symbolic-constants", "version": 1, "source": source, "families": ordered}
    text = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return text, gzip.compress(text, compresslevel=9, mtime=0)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--winmd", required=True, type=Path)
    parser.add_argument("--musl", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--stats", type=Path)
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    parser.add_argument("--source", default="win32metadata 63.0.31 (windows-bindgen 0.66.0) and musl 1.2.5")
    args = parser.parse_args(argv)
    stats: Dict[str, object] = {}
    windows = windows_constants(args.winmd, stats)
    linux = musl_constants(args.musl, stats)
    families = build_families(windows, linux)
    dropped: List[str] = []
    while True:
        text, packed = encode((f for _p, f in families), args.source)
        if len(packed) <= args.budget:
            break
        if not families:
            raise SystemExit("not even an empty document fits the budget")
        lowest = min(range(len(families)), key=lambda i: (families[i][0], families[i][1]["id"]))
        _priority, family = families.pop(lowest)
        dropped.append(f"{family['os']}:{family['id']} ({len(family['members'])} members)")
    corpus = _corpus.load_bundled(packed)  # the plugin's own loader must accept it
    stats["families"] = {f"{f['os']}:{f['id']}": len(f["members"]) for _p, f in sorted(
        families, key=lambda item: (item[1]["os"], item[1]["id"]))}
    stats["dropped for the budget"] = dropped
    stats["constants"] = len(corpus.constants)
    stats["json bytes"] = len(text)
    stats["gzip bytes"] = len(packed)
    stats["json sha256"] = hashlib.sha256(text).hexdigest()
    stats["gzip sha256"] = hashlib.sha256(packed).hexdigest()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(packed)
    report = json.dumps(stats, indent=1, sort_keys=True)
    if args.stats is not None:
        args.stats.write_text(report + "\n", encoding="utf-8", newline="\n")
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
