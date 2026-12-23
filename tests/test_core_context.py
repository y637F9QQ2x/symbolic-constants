"""Platform, architecture and data model tables, and the API argument hints."""

from __future__ import annotations

from pathlib import Path

import pytest

from symbolic_constants.core.context import (API_HINTS, TYPELIB_ENUMS, arch_tag, char_signed, data_model,
                                             families_for_call, normalize_callee, platform_os)


@pytest.mark.parametrize("name, os", [
    ("windows-x86_64", "windows"), ("windows-x86", "windows"), ("Windows-aarch64", "windows"),
    ("linux-x86_64", "linux"), ("linux-armv7", "linux"), ("android-aarch64", "linux"), ("mac-x86_64", "mac"),
    ("ios-aarch64", "mac"), ("freebsd-x86_64", "freebsd"), ("efi-x86_64", "unknown"), ("", "unknown"),
    (None, "unknown"), (5, "unknown"),
])
def test_platform_os(name, os):
    assert platform_os(name) == os


@pytest.mark.parametrize("arch, os, tag", [
    ("x86_64", "linux", "x86_64"), ("x86", "linux", "i386"), ("aarch64", "linux", "aarch64"),
    ("armv7", "linux", "arm"), ("thumb2", "linux", "arm"), ("thumb2eb", None, "arm"), ("mips32", "linux", "mips"),
    ("mipsel32", "linux", "mips"), ("mips64", "linux", "mips64"), ("ppc", "linux", "powerpc"),
    ("ppc64_le", "linux", "powerpc64"), ("rv64gc", "linux", "riscv64"), ("s390x", "linux", "s390x"),
    ("loongarch64", "linux", "loongarch64"), ("m68k", "linux", None), ("x86_64", "windows", "x64"),
    ("x86", "windows", "x86"), ("aarch64", "windows", "arm64"), ("armv7", "windows", None), (None, "linux", None),
])
def test_arch_tags(arch, os, tag):
    assert arch_tag(arch, os) == tag


def test_data_models():
    assert data_model("windows", 8) == "LLP64"
    assert data_model("linux", 8) == "LP64"
    assert data_model("mac", 8) == "LP64"
    assert data_model("windows", 4) == "ILP32"
    assert data_model("linux", 4) == "ILP32"
    assert data_model("linux", True) == "ILP32"


@pytest.mark.parametrize("raw, name", [
    ("__imp_RegOpenKeyExW", "RegOpenKeyEx"), ("_imp__RegOpenKeyExA@20", "RegOpenKeyEx"),
    ("RegOpenKeyExA", "RegOpenKeyEx"), ("_socket", "socket"), ("__imp__WaitForSingleObject@8", "WaitForSingleObject"),
    ("j_mmap", "mmap"), ("CreateWindowExW", "CreateWindowExW"), ("___", "___"), (None, ""),
    ("SendMessageW", "SendMessage"), ("Sleep", "Sleep"),
])
def test_callee_normalization(raw, name):
    assert normalize_callee(raw) == name


def test_hints_for_well_known_arguments():
    assert families_for_call("__imp_RegOpenKeyExW", 0) == ("HKEY",)
    assert families_for_call("socket", 0) == ("AF",) and families_for_call("socket", 1) == ("SOCK",)
    assert families_for_call("socket", 2) == ("IPPROTO",)
    assert families_for_call("mmap", 2) == ("PROT",) and families_for_call("mmap64", 3) == ("MAP",)
    assert families_for_call("WaitForSingleObject", 1) == ("WAIT",)
    assert families_for_call("OpenSCManagerW", 2) == ("SC_MANAGER",)
    assert families_for_call("socket", 3) == () and families_for_call("unknown_api", 0) == ()
    assert families_for_call("socket", -1) == () and families_for_call("socket", True) == ()
    assert families_for_call("socket", 64) == ()
    assert len(API_HINTS) >= 60
    with pytest.raises(TypeError):
        API_HINTS[("x", 0)] = ("Y",)  # type: ignore[index]


def test_hints_name_the_family_that_holds_the_expected_names():
    """epoll_ctl's operation is EPOLL_CTL_*, not the EPOLL event flags; CryptCreateHash takes ALG_ID (CALG_*)."""
    assert families_for_call("epoll_ctl", 1) == ("EPOLL_CTL",)
    assert families_for_call("epoll_create1", 0) == ("EPOLL",)
    assert families_for_call("CryptCreateHash", 1) == ("CALG",)  # the header family; ALG_ID is Windows only
    assert families_for_call("CryptCreateHash", 1, "windows") == ("ALG_ID", "CALG")
    assert families_for_call("socket", 1, "windows") == ("SOCK", "WINSOCK_SOCKET_TYPE")
    assert families_for_call("socket", 1, "linux") == ("SOCK",)
    assert families_for_call("WSASocketW", 0, "windows") == ("AF", "ADDRESS_FAMILY")
    assert families_for_call("shutdown", 1, "windows") == ("SHUT", "WINSOCK_SHUTDOWN_HOW")
    assert families_for_call("CreateServiceA", 5, "windows") == ("SERVICE_START_TYPE", "SERVICE")
    assert families_for_call("socket", 2, "windows") == ("IPPROTO",) == families_for_call("socket", 2, "linux")
    assert families_for_call("VirtualAlloc", 3, "windows") == ("PAGE_PROTECTION_FLAGS",)
    assert families_for_call("VirtualAlloc", 3, "linux") == ()  # type-library enumerations are Windows only
    assert families_for_call("CreateFileW", 4, "windows") == ("FILE_CREATION_DISPOSITION",)
    # GENERIC_READ and GENERIC_WRITE are members of GENERIC_ACCESS_RIGHTS, FILE_GENERIC_READ of FILE_ACCESS_RIGHTS
    assert families_for_call("CreateFileW", 1, "windows") == ("GENERIC_ACCESS_RIGHTS", "FILE_ACCESS_RIGHTS")
    assert families_for_call("RegOpenKeyExA", 3, "windows") == ("REG_SAM_FLAGS",)
    assert families_for_call("RegOpenKeyExA", 0, "windows") == ("HKEY",)
    assert normalize_callee("CreateProcessW") == "CreateProcess" and normalize_callee("MessageBoxA") == "MessageBox"
    assert all(name.isupper() or "_" in name for name in TYPELIB_ENUMS)
    assert {family for hinted in API_HINTS.values() for family in hinted} >= TYPELIB_ENUMS


@pytest.mark.parametrize("os, arch, signed", [
    ("windows", "x86_64", True), ("windows", "x86", True), ("windows", "aarch64", True), ("windows", "thumb2", True),
    ("linux", "x86_64", True), ("linux", "x86", True), ("linux", "mips32", True), ("linux", "loongarch64", True),
    ("linux", "aarch64", False), ("linux", "armv7", False), ("linux", "thumb2", False), ("linux", "ppc", False),
    ("linux", "ppc64_le", False), ("linux", "rv64gc", False), ("linux", "s390x", False),
    ("linux", "rv32gc", False), ("unknown", "ppcvle", False), ("linux", "ppc_spe", False), ("linux", "ppc_ps", False),
    ("linux", "ppc_qpx", False), ("linux", "ppcvle32", False), ("linux", "ppcvle64", False),
    ("linux", "riscv32", False), ("freebsd", "rv64gc", False), ("linux", " RV32GC ", False),
    ("linux", "armv7eb", False), ("linux", "thumb2eb", False), ("linux", "arm64e", False), ("linux", "s390", False),
    ("mac", "aarch64", True), ("mac", "armv7", True), ("mac", "ppc", True), ("windows", "ppc_le", True),
    ("freebsd", "aarch64", False), ("unknown", "x86_64", True), ("linux", "mipsel32", True),
    ("linux", "x86_16", True), ("linux", "msp430", True), ("linux", "r5900l", True),
    ("unknown", "something-new", True), ("linux", None, True), ("linux", 5, True),
])
def test_char_signedness_per_target(os, arch, signed):
    assert char_signed(os, arch) is signed


# Architecture names registered by Binary Ninja 6.0's own architecture plugins (and the s390 aliases).
_UNSIGNED_CHAR_ELF_ARCHES = ("aarch64", "armv7", "armv7eb", "thumb2", "thumb2eb", "ppc", "ppc_le", "ppc64",
                             "ppc64_le", "ppc_ps", "ppc_qpx", "ppc_spe", "ppcvle", "ppcvle32", "ppcvle64",
                             "rv32gc", "rv64gc", "s390x")


def test_char_signedness_follows_the_architecture_family_not_the_data_tags():
    # Several of these names have no bundled-data tag (RV32 and the PowerPC variants); plain char is still
    # unsigned for every one of them on an ELF system, and adding them never changed the data-tag map.
    untagged = [arch for arch in _UNSIGNED_CHAR_ELF_ARCHES if arch_tag(arch) is None]
    assert {"rv32gc", "ppcvle", "ppc_spe", "ppc_ps", "ppc_qpx"} <= set(untagged)
    for os in ("linux", "freebsd", "unknown"):
        assert not any(char_signed(os, arch) for arch in _UNSIGNED_CHAR_ELF_ARCHES), os
    for os in ("windows", "mac"):
        assert all(char_signed(os, arch) for arch in _UNSIGNED_CHAR_ELF_ARCHES), os
    assert arch_tag("rv32gc") is None and arch_tag("riscv32") is None and arch_tag("ppcvle") is None


def test_the_readme_states_the_char_rule_the_code_follows():
    """Every platform and architecture the README names for plain char gets the signedness it says."""
    readme = " ".join((Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8").split())
    assert ("Plain `char` is taken as unsigned for the ARM, AArch64, PowerPC, RISC-V and s390 architecture families "
            "(every variant, such as `thumb2`, `rv32gc`, `ppc_spe`, `ppcvle` and `s390x`) on every platform other "
            "than Windows, macOS and iOS (Linux, Android, FreeBSD and unknown platforms), and as signed everywhere "
            "else (every Windows, macOS and iOS target, and x86, x86_64, MIPS, LoongArch and any other "
            "architecture).") in readme
    unsigned = ("armv7", "aarch64", "ppc", "ppc64", "rv64gc", "s390x", "thumb2", "rv32gc", "ppc_spe", "ppcvle")
    signed = ("x86", "x86_64", "mips32", "mips64", "loongarch64", "hexagon")
    for platform in ("linux-x", "android-x", "freebsd-x", "efi-x"):
        os = platform_os(platform)
        assert not any(char_signed(os, arch) for arch in unsigned), platform
        assert all(char_signed(os, arch) for arch in signed), platform
    for platform in ("windows-x", "mac-x", "ios-x"):
        assert all(char_signed(platform_os(platform), arch) for arch in unsigned + signed), platform


def test_every_possible_data_model_when_what_decides_it_is_not_known():
    from symbolic_constants.core.context import data_models

    assert data_models("windows", 8) == ("LLP64",) and data_models("linux", 8) == ("LP64",)
    # a platform that was read, of no known system (EFI): it may be an MS-ABI (LLP64) target as well as LP64
    assert data_models("unknown", 8) == ("LP64", "LLP64")
    assert data_models(platform_os("efi-x86_64"), 8) == ("LP64", "LLP64")
    assert data_models("unknown", None) == ("ILP32", "LP64", "LLP64") and data_models("unknown", 4) == ("ILP32",)
    assert data_models(None, 8) == ("LP64", "LLP64")  # the platform could not be read, or there is none
    assert data_models(None, 4) == data_models("windows", 4) == ("ILP32",)
    assert data_models("windows", None) == ("ILP32", "LLP64") and data_models("linux", None) == ("ILP32", "LP64")
    assert data_models(None, None) == ("ILP32", "LP64", "LLP64")


def test_every_possible_signedness_of_plain_char_when_what_decides_it_is_not_known():
    from symbolic_constants.core.context import char_signedness

    assert char_signedness("windows", None) == (True,) and char_signedness("mac", "aarch64") == (True,)
    assert char_signedness("linux", "aarch64") == (False,) and char_signedness("linux", "x86_64") == (True,)
    assert char_signedness("linux", None) == (True, False)  # no architecture: it could be either
    assert char_signedness(None, "x86_64") == (True,)  # signed under every system for x86_64
    assert char_signedness(None, "armv7") == (True, False)  # signed on Windows, unsigned on Linux
    assert char_signedness(None, None) == (True, False)


def test_a_header_on_an_unknown_64_bit_platform_skips_what_its_data_model_decides():
    """``~0UL`` is 64 bits under LP64 and 32 bits under LLP64: on a platform of no known system neither is a fact."""
    from symbolic_constants.core import defines
    from symbolic_constants.core.context import data_models

    result = defines.parse_defines(b"#define M_ALL (~0UL)\n#define M_ONE 1\n", data_models("unknown", 8))
    assert result.skipped == {defines.UNDECIDED: 1}
    assert dict(result.constants) == {"M_ONE": 1}
    assert {name for name, _reason in result.unresolved_examples} == {"M_ALL"}
