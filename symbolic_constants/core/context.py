"""What the view and the call around a constant say about the names it can have.

* :func:`platform_os` and :func:`arch_tag` turn Binary Ninja platform and
  architecture names into the operating system and architecture tags of the
  bundled data; :func:`data_model` gives the C data model for header casts
  and :func:`char_signed` whether plain ``char`` is signed there.
  :func:`data_models` and :func:`char_signedness` give every possibility
  when what decides them is not known (no value is ever taken from a guess).
* :data:`API_HINTS` maps an argument of a well-known API (``RegOpenKeyExW``
  argument 0, ``mmap`` argument 2...) to the constant families it takes.  The
  hints only move those families to the top of the list of names; nothing is
  typed automatically.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

__all__ = [
    "API_HINTS",
    "DATA_MODELS",
    "MAX_CALLEE",
    "TYPELIB_ENUMS",
    "arch_tag",
    "char_signed",
    "char_signedness",
    "data_model",
    "data_models",
    "families_for_call",
    "normalize_callee",
    "platform_os",
]

DATA_MODELS = ("ILP32", "LP64", "LLP64")
MAX_CALLEE = 256

_ARCH_TAGS: Mapping[str, str] = MappingProxyType({
    "x86_64": "x86_64", "x86": "i386", "i386": "i386", "i686": "i386",
    "aarch64": "aarch64", "arm64": "aarch64", "arm64e": "aarch64",
    "armv7": "arm", "armv7eb": "arm", "thumb2": "arm", "thumb2eb": "arm", "arm": "arm", "armv6": "arm",
    "mips32": "mips", "mipsel32": "mips", "mips": "mips", "mipsel": "mips", "mips3": "mips",
    "mips64": "mips64", "mipsel64": "mips64",
    "ppc": "powerpc", "ppc_le": "powerpc", "powerpc": "powerpc",
    "ppc64": "powerpc64", "ppc64_le": "powerpc64", "powerpc64": "powerpc64",
    "rv64gc": "riscv64", "riscv64": "riscv64", "rv64": "riscv64",
    "s390x": "s390x", "loongarch64": "loongarch64",
})
_WINDOWS_ARCH_TAGS: Mapping[str, str] = MappingProxyType({
    "x86_64": "x64", "x86": "x86", "i386": "x86", "aarch64": "arm64", "arm64": "arm64",
})
#: Architecture name families (name prefixes) whose ELF ABI makes plain ``char`` unsigned: ARM and AArch64
#: (``armv7``, ``thumb2eb``, ``arm64e``...), PowerPC (``ppc``, ``ppc_spe``, ``ppc_ps``, ``ppc_qpx``,
#: ``ppcvle32``...), RISC-V (``rv32gc``, ``rv64gc``, ``riscv32``...) and s390.  This is decided from the name
#: family, not from :data:`_ARCH_TAGS`, which only lists the architectures of the bundled data.
_UNSIGNED_CHAR_PREFIXES = ("aarch64", "arm", "thumb", "ppc", "powerpc", "rv32", "rv64", "rv128", "riscv", "s390")

#: Enumerations of Binary Ninja's Windows type libraries (named as in win32metadata) that some hints name:
#: their members are not in the bundled set because win32metadata already has them as enumeration members,
#: and a type-library or view enumeration ranks as the family of its type name.  (The Windows enumeration
#: ``IPPROTO`` shares its name with the bundled Linux family, so the hints name it for both.)  The names are the
#: win32metadata enumeration names; that Binary Ninja's shipped Windows type libraries carry each one under exactly
#: that name is not verified here.  A name the view's type libraries do not carry simply never matches (the hint
#: then moves nothing), so an unverified name cannot change a result.
TYPELIB_ENUMS = frozenset({
    "ADDRESS_FAMILY",  # AF_INET...
    "ALG_ID",  # CALG_MD5, CALG_SHA1...
    "ENUM_SERVICE_TYPE",  # SERVICE_WIN32_OWN_PROCESS...
    "FILE_ACCESS_RIGHTS",  # FILE_READ_DATA, FILE_GENERIC_READ...
    "GENERIC_ACCESS_RIGHTS",  # GENERIC_READ, GENERIC_WRITE...
    "FILE_CREATION_DISPOSITION",  # CREATE_NEW, OPEN_EXISTING...
    "FILE_FLAGS_AND_ATTRIBUTES",  # FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED...
    "FILE_SHARE_MODE",  # FILE_SHARE_READ...
    "INTERNET_ACCESS_TYPE",  # INTERNET_OPEN_TYPE_PRECONFIG...
    "LOAD_LIBRARY_FLAGS",  # LOAD_LIBRARY_AS_DATAFILE...
    "MESSAGEBOX_STYLE",  # MB_OK, MB_ICONERROR...
    "PAGE_PROTECTION_FLAGS",  # PAGE_EXECUTE_READWRITE...
    "PROCESS_ACCESS_RIGHTS",  # PROCESS_ALL_ACCESS, PROCESS_VM_READ...
    "PROCESS_CREATION_FLAGS",  # CREATE_SUSPENDED, CREATE_NO_WINDOW...
    "REG_SAM_FLAGS",  # KEY_READ, KEY_WOW64_64KEY...
    "SEND_RECV_FLAGS",  # MSG_OOB...
    "SERVICE_ERROR",  # SERVICE_ERROR_NORMAL...
    "SERVICE_START_TYPE",  # SERVICE_AUTO_START...
    "SHOW_WINDOW_CMD",  # SW_HIDE, SW_SHOW...
    "VIRTUAL_ALLOCATION_TYPE",  # MEM_COMMIT, MEM_RESERVE...
    "WINHTTP_ACCESS_TYPE",  # WINHTTP_ACCESS_TYPE_DEFAULT_PROXY...
    "WINHTTP_OPEN_REQUEST_FLAGS",  # WINHTTP_FLAG_SECURE...
    "WINSOCK_SHUTDOWN_HOW",  # SD_RECEIVE...
    "WINSOCK_SOCKET_TYPE",  # SOCK_STREAM...
})

#: ``(callee, argument index) -> constant families`` of well-known APIs (names without A/W suffixes).
API_HINTS: Mapping[Tuple[str, int], Tuple[str, ...]] = MappingProxyType({
    # Windows registry: the predefined root keys
    ("RegOpenKeyEx", 0): ("HKEY",), ("RegOpenKey", 0): ("HKEY",), ("RegCreateKeyEx", 0): ("HKEY",),
    ("RegCreateKey", 0): ("HKEY",), ("RegQueryValueEx", 0): ("HKEY",), ("RegSetValueEx", 0): ("HKEY",),
    ("RegGetValue", 0): ("HKEY",), ("RegSetKeyValue", 0): ("HKEY",), ("RegDeleteKey", 0): ("HKEY",),
    ("RegDeleteKeyEx", 0): ("HKEY",), ("RegDeleteValue", 0): ("HKEY",), ("RegDeleteTree", 0): ("HKEY",),
    ("RegEnumKeyEx", 0): ("HKEY",), ("RegEnumValue", 0): ("HKEY",), ("RegQueryInfoKey", 0): ("HKEY",),
    ("RegConnectRegistry", 1): ("HKEY",), ("RegOpenKeyTransacted", 0): ("HKEY",), ("RegLoadKey", 0): ("HKEY",),
    ("RegSaveKey", 0): ("HKEY",), ("RegNotifyChangeKeyValue", 0): ("HKEY",), ("SHGetValue", 0): ("HKEY",),
    ("SHSetValue", 0): ("HKEY",), ("SHDeleteKey", 0): ("HKEY",), ("SHRegGetValue", 0): ("HKEY",),
    # Windows waits
    ("WaitForSingleObject", 1): ("WAIT",), ("WaitForSingleObjectEx", 1): ("WAIT",),
    ("WaitForMultipleObjects", 3): ("WAIT",), ("WaitForMultipleObjectsEx", 3): ("WAIT",),
    ("MsgWaitForMultipleObjects", 3): ("WAIT",), ("SignalObjectAndWait", 2): ("WAIT",), ("Sleep", 0): ("WAIT",),
    ("SleepEx", 0): ("WAIT",), ("WaitForInputIdle", 1): ("WAIT",),
    # Windows services
    ("OpenSCManager", 2): ("SC_MANAGER",), ("OpenService", 2): ("SERVICE",), ("CreateService", 3): ("SERVICE",),
    ("CreateService", 4): ("ENUM_SERVICE_TYPE", "SERVICE"), ("CreateService", 5): ("SERVICE_START_TYPE", "SERVICE"),
    ("CreateService", 6): ("SERVICE_ERROR", "SERVICE"), ("ControlService", 1): ("SERVICE",),
    ("ChangeServiceConfig", 1): ("ENUM_SERVICE_TYPE", "SERVICE"),
    ("ChangeServiceConfig", 2): ("SERVICE_START_TYPE", "SERVICE"),
    ("ChangeServiceConfig", 3): ("SERVICE_ERROR", "SERVICE"),
    # Windows CryptoAPI (CALG_* are members of the type-library enumeration ALG_ID, or of an imported header)
    ("CryptAcquireContext", 3): ("PROV",), ("CryptAcquireContext", 4): ("CRYPT",),
    ("CryptCreateHash", 1): ("ALG_ID", "CALG"), ("CryptGenKey", 1): ("ALG_ID", "CALG"),
    ("CryptDeriveKey", 1): ("ALG_ID", "CALG"),
    # Windows shell folders
    ("SHGetFolderPath", 1): ("CSIDL",), ("SHGetSpecialFolderPath", 2): ("CSIDL",),
    ("SHGetSpecialFolderLocation", 1): ("CSIDL",), ("SHGetFolderLocation", 1): ("CSIDL",),
    # WinINet and WinHTTP
    ("InternetOpen", 1): ("INTERNET_ACCESS_TYPE", "INTERNET"), ("InternetOpen", 4): ("INTERNET",),
    ("InternetConnect", 2): ("INTERNET",),
    ("InternetConnect", 5): ("INTERNET",), ("InternetConnect", 6): ("INTERNET",),
    ("InternetOpenUrl", 4): ("INTERNET",), ("HttpOpenRequest", 6): ("INTERNET",),
    ("InternetSetOption", 1): ("INTERNET",), ("InternetQueryOption", 1): ("INTERNET",),
    ("HttpQueryInfo", 1): ("HTTP",), ("WinHttpOpen", 1): ("WINHTTP_ACCESS_TYPE", "WINHTTP"),
    ("WinHttpOpen", 4): ("WINHTTP",), ("WinHttpConnect", 2): ("INTERNET",),
    ("WinHttpOpenRequest", 6): ("WINHTTP_OPEN_REQUEST_FLAGS", "WINHTTP"),
    ("WinHttpQueryHeaders", 1): ("WINHTTP",), ("WinHttpSetOption", 1): ("WINHTTP",),
    ("WinHttpQueryOption", 1): ("WINHTTP",),
    # Window messages
    ("SendMessage", 1): ("WM",), ("PostMessage", 1): ("WM",), ("SendMessageTimeout", 1): ("WM",),
    ("SendNotifyMessage", 1): ("WM",), ("PostThreadMessage", 1): ("WM",), ("DefWindowProc", 1): ("WM",),
    ("CallWindowProc", 2): ("WM",),
    # Windows memory, files, processes, libraries and windows (type-library enumerations only)
    ("VirtualAlloc", 2): ("VIRTUAL_ALLOCATION_TYPE",), ("VirtualAlloc", 3): ("PAGE_PROTECTION_FLAGS",),
    ("VirtualAllocEx", 3): ("VIRTUAL_ALLOCATION_TYPE",), ("VirtualAllocEx", 4): ("PAGE_PROTECTION_FLAGS",),
    ("VirtualProtect", 2): ("PAGE_PROTECTION_FLAGS",), ("VirtualProtectEx", 3): ("PAGE_PROTECTION_FLAGS",),
    ("CreateFile", 1): ("GENERIC_ACCESS_RIGHTS", "FILE_ACCESS_RIGHTS"), ("CreateFile", 2): ("FILE_SHARE_MODE",),
    ("CreateFile", 4): ("FILE_CREATION_DISPOSITION",), ("CreateFile", 5): ("FILE_FLAGS_AND_ATTRIBUTES",),
    ("OpenProcess", 0): ("PROCESS_ACCESS_RIGHTS",), ("CreateProcess", 5): ("PROCESS_CREATION_FLAGS",),
    ("LoadLibraryEx", 2): ("LOAD_LIBRARY_FLAGS",), ("MessageBox", 3): ("MESSAGEBOX_STYLE",),
    ("ShowWindow", 1): ("SHOW_WINDOW_CMD",), ("RegOpenKeyEx", 3): ("REG_SAM_FLAGS",),
    # NT status and exceptions
    ("RaiseException", 0): ("EXCEPTION", "STATUS"), ("RtlNtStatusToDosError", 0): ("STATUS",),
    ("NtTerminateProcess", 1): ("STATUS",), ("ZwTerminateProcess", 1): ("STATUS",),
    # sockets (Linux families from the bundled set, Windows ones from the type libraries)
    ("socket", 0): ("AF", "ADDRESS_FAMILY"), ("socket", 1): ("SOCK", "WINSOCK_SOCKET_TYPE"),
    ("socket", 2): ("IPPROTO",), ("socketpair", 0): ("AF",), ("socketpair", 1): ("SOCK",),
    ("socketpair", 2): ("IPPROTO",), ("WSASocket", 0): ("AF", "ADDRESS_FAMILY"),
    ("WSASocket", 1): ("SOCK", "WINSOCK_SOCKET_TYPE"), ("WSASocket", 2): ("IPPROTO",),
    ("setsockopt", 1): ("SOL", "IPPROTO"), ("setsockopt", 2): ("SO", "IP", "TCP"),
    ("getsockopt", 1): ("SOL", "IPPROTO"), ("getsockopt", 2): ("SO", "IP", "TCP"),
    ("send", 3): ("MSG", "SEND_RECV_FLAGS"), ("recv", 3): ("MSG", "SEND_RECV_FLAGS"),
    ("sendto", 3): ("MSG", "SEND_RECV_FLAGS"), ("recvfrom", 3): ("MSG", "SEND_RECV_FLAGS"),
    ("sendmsg", 2): ("MSG",), ("recvmsg", 2): ("MSG",), ("shutdown", 1): ("SHUT", "WINSOCK_SHUTDOWN_HOW"),
    # Linux memory, files and processes
    ("mmap", 2): ("PROT",), ("mmap", 3): ("MAP",), ("mmap64", 2): ("PROT",), ("mmap64", 3): ("MAP",),
    ("mprotect", 2): ("PROT",), ("pkey_mprotect", 2): ("PROT",), ("madvise", 2): ("MADV",),
    ("posix_madvise", 2): ("MADV",), ("open", 1): ("O",), ("open64", 1): ("O",), ("open", 2): ("STAT",),
    ("openat", 0): ("AT",), ("openat", 2): ("O",), ("openat", 3): ("STAT",), ("fcntl", 1): ("F",),
    ("fcntl64", 1): ("F",), ("lseek", 2): ("SEEK",), ("lseek64", 2): ("SEEK",), ("fseek", 2): ("SEEK",),
    ("fseeko", 2): ("SEEK",), ("creat", 1): ("STAT",), ("chmod", 1): ("STAT",), ("fchmod", 1): ("STAT",),
    ("mkdir", 1): ("STAT",), ("fchmodat", 0): ("AT",), ("fchmodat", 2): ("STAT",), ("unlinkat", 2): ("AT",),
    ("kill", 1): ("SIG",), ("tgkill", 2): ("SIG",), ("pthread_kill", 1): ("SIG",), ("raise", 0): ("SIG",),
    ("signal", 0): ("SIG",), ("sigaction", 0): ("SIG",), ("clone", 2): ("CLONE",), ("unshare", 0): ("CLONE",),
    ("setns", 1): ("CLONE",), ("prctl", 0): ("PR",), ("ptrace", 0): ("PTRACE",), ("mount", 3): ("MS",),
    ("waitpid", 2): ("WAIT",), ("wait4", 2): ("WAIT",), ("waitid", 3): ("WAIT",), ("getrlimit", 0): ("RLIMIT",),
    ("setrlimit", 0): ("RLIMIT",), ("prlimit", 1): ("RLIMIT",), ("futex", 1): ("FUTEX",),
    ("epoll_ctl", 1): ("EPOLL_CTL",), ("epoll_create1", 0): ("EPOLL",), ("inotify_add_watch", 2): ("IN",),
    ("inotify_init1", 0): ("IN",), ("dlopen", 1): ("RTLD",), ("dlsym", 0): ("RTLD",),
})

_STDCALL_SUFFIX = re.compile(r"@\d{1,4}$")
_IMPORT_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_", "imp_", "j_")


def platform_os(platform_name: object) -> str:
    """``windows``, ``linux``, ``mac``, ``freebsd`` or ``unknown`` for a Binary Ninja platform name."""
    if not isinstance(platform_name, str):
        return "unknown"
    name = platform_name.strip().lower()
    for prefix, os in (("windows", "windows"), ("linux", "linux"), ("android", "linux"), ("mac", "mac"),
                       ("ios", "mac"), ("freebsd", "freebsd")):
        if name.startswith(prefix):
            return os
    return "unknown"


def arch_tag(arch_name: object, os: Optional[str] = None) -> Optional[str]:
    """The architecture tag of the bundled data for a Binary Ninja architecture name (None when unknown)."""
    if not isinstance(arch_name, str):
        return None
    name = arch_name.strip().lower()
    if os == "windows":
        return _WINDOWS_ARCH_TAGS.get(name)
    return _ARCH_TAGS.get(name)


def data_model(os: object, address_size: object) -> str:
    """``LLP64`` for 64-bit Windows, ``LP64`` for other 64-bit targets, ``ILP32`` otherwise."""
    if address_size == 8 and not isinstance(address_size, bool):
        return "LLP64" if os == "windows" else "LP64"
    return "ILP32"


def char_signed(os: object, arch_name: object) -> bool:
    """Whether plain ``char`` is signed for C code of operating system ``os`` on the architecture ``arch_name``.

    MSVC (Windows on every architecture) and Apple's ABIs make it signed; the
    ELF ABIs of ARM, AArch64, PowerPC, RISC-V and s390 make it unsigned (every
    variant of those families, see :data:`_UNSIGNED_CHAR_PREFIXES`), and x86,
    x86_64, MIPS, LoongArch and unknown architectures signed.
    """
    if os in ("windows", "mac") or not isinstance(arch_name, str):
        return True
    return not arch_name.strip().lower().startswith(_UNSIGNED_CHAR_PREFIXES)


def data_models(os: Optional[str], address_size: Optional[int]) -> Tuple[str, ...]:
    """Every data model a target may have: one when what decides it is known.

    ``os`` is the operating system of :func:`platform_os` (None when the view's platform is not known: it
    could be Windows or another one), ``address_size`` the view's address size (None when not known). An
    ``unknown`` system (a platform that was read but is of no known system, such as EFI) decides no more than
    None: a 64-bit target of it may be LLP64 (an MS-ABI firmware) as well as LP64.
    """
    undecided = os is None or os == "unknown"
    if address_size is None:
        wide = ("LLP64",) if os == "windows" else ("LP64",) if not undecided else ("LP64", "LLP64")
        return ("ILP32",) + wide
    if address_size != 8 or isinstance(address_size, bool):
        return ("ILP32",)
    if undecided:
        return ("LP64", "LLP64")
    return (data_model(os, address_size),)


def char_signedness(os: Optional[str], arch_name: Optional[str]) -> Tuple[bool, ...]:
    """Every signedness plain ``char`` may have for a target (see :func:`char_signed`): one when it is decided.

    ``os`` is None when the view's platform is not known (it could be Windows or macOS, where ``char`` is
    signed, or another system), ``arch_name`` None when the view's architecture is not known.
    """
    if os in ("windows", "mac"):
        return (True,)
    if arch_name is None:
        return (True, False)
    by_arch = char_signed("linux", arch_name)
    if os is None:
        return tuple(dict.fromkeys((True, by_arch)))
    return (char_signed(os, arch_name),)


def normalize_callee(name: object) -> str:
    """A symbol name reduced to its API name: ``__imp_RegOpenKeyExW`` -> ``RegOpenKeyEx``.

    Import prefixes, leading underscores, a ``@N`` stdcall suffix and an
    ``A``/``W`` character-set suffix (only where the rest names a known API)
    are removed; anything else is returned unchanged.
    """
    if not isinstance(name, str):
        return ""
    text = name.strip()[:MAX_CALLEE]
    changed = True
    while changed:
        changed = False
        for prefix in _IMPORT_PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix):]
                changed = True
    text = _STDCALL_SUFFIX.sub("", text)
    text = text.lstrip("_") or text
    if text.endswith(("A", "W")) and _known(text[:-1]):
        text = text[:-1]
    return text


def _known(name: str) -> bool:
    return any((name, index) in API_HINTS for index in range(8))


def families_for_call(name: object, index: object, os: Optional[str] = None) -> Tuple[str, ...]:
    """The constant families argument ``index`` of the API called ``name`` takes (empty when unknown).

    The Windows type-library enumerations of :data:`TYPELIB_ENUMS` are
    included only for a Windows view (``os`` ``windows``).
    """
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < 64:
        return ()
    families = API_HINTS.get((normalize_callee(name), index), ())
    if os != "windows":
        families = tuple(family for family in families if family not in TYPELIB_ENUMS)
    return families
