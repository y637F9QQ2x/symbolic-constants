"""Platform, architecture and data model tables, and the API argument hints."""

from __future__ import annotations

import pytest

from symbolic_constants.core.context import (API_HINTS, TYPELIB_ENUMS, arch_tag, data_model, families_for_call,
                                             normalize_callee, platform_os)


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
    assert all(name.isupper() or "_" in name for name in TYPELIB_ENUMS)
    assert {family for hinted in API_HINTS.values() for family in hinted} >= TYPELIB_ENUMS
