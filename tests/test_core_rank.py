"""Ranking tiers, MRU, determinism, filtering, labels and flag decomposition."""

from __future__ import annotations

import pytest

from symbolic_constants.core import rank
from symbolic_constants.core.corpus import Constant, Family, build
from symbolic_constants.core.rank import (TIER_BUNDLED, TIER_HEADER, TIER_HINT, TIER_OTHER_OS, TIER_RECENT,
                                          TIER_TYPELIB, TIER_VIEW, Candidate, candidates, composite_candidates,
                                          decompose_flags, display_name, filter_candidates, label, safe_label)

WIN_HKEY = Family("bundled:windows:HKEY", "HKEY", "keys", "windows", False, "bundled")
WIN_ERR = Family("bundled:windows:STATUS", "STATUS", "status", "windows", False, "bundled")
LIN_SIG = Family("bundled:linux:SIG", "SIG", "signals", "linux", False, "bundled")
LIN_PROT = Family("bundled:linux:PROT", "PROT", "prot", "linux", True, "bundled")
VIEW = Family("view:MY_ENUM", "MY_ENUM", "enum MY_ENUM", "any", False, "view")
LIB = Family("typelib:kernel32:LIB_ENUM", "LIB_ENUM", "enum", "any", False, "typelib")
HEAD = Family("header:HDR_DEFINES_32", "HDR", "enum", "any", False, "header")


def corpus():
    return build([WIN_HKEY, WIN_ERR, LIN_SIG, LIN_PROT, VIEW, LIB, HEAD], [
        Constant("HKEY_LOCAL_MACHINE", -2147483646, WIN_HKEY.id),
        Constant("STATUS_TWO", 2, WIN_ERR.id),
        Constant("SIGINT", 2, LIN_SIG.id),
        Constant("PROT_WRITE", 2, LIN_PROT.id), Constant("PROT_READ", 1, LIN_PROT.id),
        Constant("PROT_EXEC", 4, LIN_PROT.id), Constant("PROT_NONE", 0, LIN_PROT.id),
        Constant("MY_TWO", 2, VIEW.id), Constant("LIB_TWO", 2, LIB.id), Constant("HDR_TWO", 2, HEAD.id),
        Constant("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, VIEW.id),
    ])


def names(found):
    return [c.name for c in found]


def test_tier_order_for_the_view_os():
    found = candidates(corpus(), 2, 4, "windows", "x64")
    assert names(found) == ["MY_TWO", "LIB_TWO", "STATUS_TWO", "HDR_TWO"]
    assert [c.tier for c in found] == [TIER_VIEW, TIER_TYPELIB, TIER_BUNDLED, TIER_HEADER]
    linux = candidates(corpus(), 2, 4, "linux", "x86_64")
    assert names(linux) == ["MY_TWO", "LIB_TWO", "PROT_WRITE", "SIGINT", "HDR_TWO"]


def test_other_os_only_when_asked_and_last():
    found = candidates(corpus(), 2, 4, "windows", "x64", include_other_os=True)
    assert names(found)[-2:] == ["PROT_WRITE", "SIGINT"] and found[-1].tier == TIER_OTHER_OS


def test_hints_then_recent_then_sources():
    found = candidates(corpus(), 2, 4, "windows", "x64", recent=("HDR",), hint_families=("STATUS",))
    assert names(found) == ["STATUS_TWO", "HDR_TWO", "MY_TWO", "LIB_TWO"]
    assert found[0].tier == TIER_HINT and found[1].tier == TIER_RECENT
    mru = candidates(corpus(), 2, 4, "windows", "x64", recent=("LIB_ENUM", "HDR"))
    assert names(mru)[:2] == ["LIB_TWO", "HDR_TWO"] and [c.order for c in mru[:2]] == [0, 1]
    # a hint never promotes a family of another operating system
    other = candidates(corpus(), 2, 4, "windows", "x64", hint_families=("SIG",), include_other_os=True)
    assert other[-1].name == "SIGINT" and other[-1].tier == TIER_OTHER_OS


def test_deterministic_and_limited():
    first = candidates(corpus(), 2, 4, "linux", "x86_64", include_other_os=True)
    assert first == candidates(corpus(), 2, 4, "linux", "x86_64", include_other_os=True)
    assert names(candidates(corpus(), 2, 4, "linux", "x86_64", limit=2)) == ["MY_TWO", "LIB_TWO"]
    assert candidates(corpus(), 2, 4, "linux", "x86_64", limit=-5) == ()


def test_the_same_name_from_several_sources_is_listed_once_from_the_best():
    found = candidates(corpus(), 0xFFFFFFFF80000002, 8, "windows", "x64")
    assert names(found) == ["HKEY_LOCAL_MACHINE"] and found[0].source == "view"
    narrow = candidates(corpus(), 0x80000002, 4, "windows", "x86")
    assert names(narrow) == ["HKEY_LOCAL_MACHINE"] and narrow[0].source == "bundled"


def test_filter_by_prefix_substring_and_family():
    found = candidates(corpus(), 2, 4, "linux", "x86_64", include_other_os=True)
    assert names(filter_candidates(found, "s")) == ["SIGINT", "STATUS_TWO"]
    assert names(filter_candidates(found, "two")) == ["MY_TWO", "LIB_TWO", "HDR_TWO", "STATUS_TWO"]
    assert names(filter_candidates(found, "prot")) == ["PROT_WRITE"]
    assert names(filter_candidates(found, "my_")) == ["MY_TWO"]
    assert filter_candidates(found, "  ") == found
    assert names(filter_candidates(found, "LIB")) == ["LIB_TWO"]


def test_labels_are_latin1_and_bounded():
    found = candidates(corpus(), 2, 4, "linux", "x86_64")
    assert label(found[0], 4) == "MY_TWO = 0x2 [MY_ENUM; view]"
    long_family = Family("view:X", "X" * 64, "t", "any", False, "view")
    item = Candidate("N" + chr(0x2014) + "A" * 200, 1, long_family, "view")
    text = label(item, 4)
    text.encode("charmap")
    assert len(text) == 120 and text.endswith("...") and chr(0x2014) not in text
    assert safe_label("caf" + chr(0xE9) + " " + chr(0x4E2D) + "\x01") == "caf" + chr(0xE9) + " ??"
    assert display_name(Candidate("A|B", 3, LIN_PROT, "bundled", ("A", "B"))) == "A|B"


@pytest.mark.parametrize("value, members, width, expected", [
    (3, [("PROT_READ", 1), ("PROT_WRITE", 2), ("PROT_EXEC", 4)], 4, ("PROT_READ", "PROT_WRITE")),
    (7, [("PROT_READ", 1), ("PROT_WRITE", 2), ("PROT_EXEC", 4)], 4, ("PROT_READ", "PROT_WRITE", "PROT_EXEC")),
    (0x13, [("A", 0x01), ("B", 0x02), ("AB", 0x03), ("C", 0x10)], 4, ("AB", "C")),
    (1, [("PROT_READ", 1), ("PROT_WRITE", 2)], 4, None),
    (8, [("PROT_READ", 1), ("PROT_WRITE", 2)], 4, None),
    (0, [("NONE", 0), ("A", 1)], 4, None),
    (0xFFFFFFFF, [("A", 0xFFFF0000), ("B", 0xFFFF)], 4, None),
    (0xFF, [("A", 0xF0), ("B", 0x0F)], 1, None),
    (0xF0, [("A", 0xF0), ("B", 0x0F)], 1, None),
    (0x1F0, [("A", 0x100), ("B", 0xF0)], 2, ("B", "A")),
    (5, [("A", 0x6), ("B", 0x1)], 4, None),
])
def test_decompose_flags(value, members, width, expected):
    assert decompose_flags(value, members, width) == expected


def test_decompose_flags_caps():
    many = [(f"F{i}", 1 << (i % 32)) for i in range(rank.MAX_FLAG_MEMBERS + 1)]
    assert decompose_flags(3, many, 4) is None
    bits = [(f"B{i}", 1 << i) for i in range(20)]
    assert decompose_flags((1 << 17) - 1, bits, 4) is None
    assert len(decompose_flags((1 << 16) - 1, bits, 4)) == 16


@pytest.mark.parametrize("value, family, members, expected", [
    # a dlinfo() request is no dlopen() flag, and the binding mode is one value of a two-bit field
    (0x102, "RTLD", [("RTLD_LAZY", 1), ("RTLD_NOW", 2), ("RTLD_DI_LINKMAP", 2), ("RTLD_GLOBAL", 0x100)],
     ("RTLD_NOW", "RTLD_GLOBAL")),
    (0x3, "RTLD", [("RTLD_LAZY", 1), ("RTLD_NOW", 2), ("RTLD_DI_LINKMAP", 2)], None),
    # the access mode of open() is one value: O_WRONLY|O_RDWR is none
    (0x3, "O", [("O_RDONLY", 0), ("O_WRONLY", 1), ("O_RDWR", 2), ("O_ACCMODE", 0x200003)], None),
    (0x41, "O", [("O_WRONLY", 1), ("O_RDWR", 2), ("O_CREAT", 0x40)], ("O_WRONLY", "O_CREAT")),
    # of two names with the same bits the canonical one, not the legacy alias
    (0x802, "O", [("O_RDWR", 2), ("O_NDELAY", 0x800), ("O_NONBLOCK", 0x800)], ("O_RDWR", "O_NONBLOCK")),
    (0x22, "MAP", [("MAP_SHARED", 1), ("MAP_PRIVATE", 2), ("MAP_SHARED_VALIDATE", 3), ("MAP_TYPE", 0xF),
                   ("MAP_ANON", 0x20), ("MAP_ANONYMOUS", 0x20)], ("MAP_PRIVATE", "MAP_ANONYMOUS")),
    # MAP_HUGE_SHIFT is a shift count, MAP_HUGE_* a page size field
    (0x5404001A, "MAP", [("MAP_PRIVATE", 2), ("MAP_FIXED", 0x10), ("MAP_HUGE_SHIFT", 0x1A), ("MAP_HUGETLB", 0x40000),
                         ("MAP_HUGE_64KB", 0x40000000), ("MAP_HUGE_2MB", 0x54000000)], None),
    (0x54040022, "MAP", [("MAP_PRIVATE", 2), ("MAP_ANONYMOUS", 0x20), ("MAP_HUGETLB", 0x40000),
                         ("MAP_HUGE_64KB", 0x40000000), ("MAP_HUGE_2MB", 0x54000000)],
     ("MAP_PRIVATE", "MAP_ANONYMOUS", "MAP_HUGETLB", "MAP_HUGE_2MB")),
    # S_IF* are file types (one value of S_IFMT), S_IREAD an alias of S_IRUSR
    (0x6000, "STAT", [("S_IFCHR", 0x2000), ("S_IFDIR", 0x4000), ("S_IFBLK", 0x6000), ("S_IFMT", 0xF000)], None),
    (0x8100, "STAT", [("S_IREAD", 0x100), ("S_IRUSR", 0x100), ("S_IFREG", 0x8000)], ("S_IRUSR", "S_IFREG")),
])
def test_decompositions_use_flag_bits_only_and_canonical_names(value, family, members, expected):
    assert decompose_flags(value, members, 4, family) == expected


def test_decompositions_of_the_bundled_linux_flags_are_meaningful():
    """Pinned against the bundled musl data (Linux x86_64): no request code, no two values of one field, no alias."""
    from pathlib import Path

    from symbolic_constants.core.corpus import load_bundled

    data = Path(rank.__file__).resolve().parents[1] / "data" / "constants.json.gz"
    bundled = load_bundled(data.read_bytes())

    def by_family(value):
        return {c.family.name: c.name for c in composite_candidates(bundled, value, 4, "linux", "x86_64")}

    assert by_family(0x102)["RTLD"] == "RTLD_NOW|RTLD_GLOBAL"
    assert "O" not in by_family(0x3) and "RTLD" not in by_family(0x3)
    assert by_family(0x802)["O"] == "O_RDWR|O_NONBLOCK"
    assert by_family(0x41)["O"] == "O_WRONLY|O_CREAT"
    assert by_family(0x22)["MAP"] == "MAP_PRIVATE|MAP_ANONYMOUS"
    assert by_family(0x3)["WAIT"] == "WNOHANG|WUNTRACED"
    assert "STAT" not in by_family(0x6000) and "AT" not in by_family(0x6000)


def test_the_windows_crypt_grab_bag_is_named_not_decomposed():
    """CRYPT holds unrelated flag sets under one prefix: its covers (HKLM 0x80000002 as
    CRYPT_CACHE_ONLY_RETRIEVAL|CRYPT_OID_DISABLE_SEARCH_DS_FLAG) are no decomposition."""
    from pathlib import Path

    from symbolic_constants.core.corpus import load_bundled

    data = Path(rank.__file__).resolve().parents[1] / "data" / "constants.json.gz"
    bundled = load_bundled(data.read_bytes())
    for value in (0x80000002, 0x101, 0xC0000000, 0x80800):
        mixed = []
        found = composite_candidates(bundled, value, 4, "windows", "x64", not_decomposed=mixed)
        assert "CRYPT" not in {c.family.name for c in found}
        assert mixed == [("CRYPT", rank.NOT_DECOMPOSED["CRYPT"])]
        assert composite_candidates(bundled, value, 4, "windows", "x64") == found  # without a list it still skips
    mixed = []
    assert composite_candidates(bundled, 0x10, 4, "windows", "x64", not_decomposed=mixed) == () and mixed == []
    found = composite_candidates(bundled, 3, 4, "windows", "x64", not_decomposed=mixed)
    assert [c.name for c in found] == ["SC_MANAGER_CONNECT|SC_MANAGER_CREATE_SERVICE"] and mixed == []


def test_only_the_bundled_crypt_family_is_held_back():
    """A CRYPT enumeration of the view or a header is the user's own flag set: it is still decomposed."""
    flags = Family("view:CRYPT", "CRYPT", "CRYPT", "any", True, "view")
    own = build([flags], [Constant("CRYPT_A", 1, flags.id), Constant("CRYPT_B", 2, flags.id)])
    mixed = []
    assert [c.name for c in composite_candidates(own, 3, 4, "windows", "x64", not_decomposed=mixed)] == [
        "CRYPT_A|CRYPT_B"]
    assert mixed == []


def test_a_flag_family_over_the_member_limit_is_named_not_dropped_silently(monkeypatch):
    monkeypatch.setattr(rank, "MAX_FLAG_MEMBERS", 2)
    oversized = []
    assert composite_candidates(corpus(), 3, 4, "linux", "x86_64", oversized=oversized) == ()
    assert oversized == [("PROT", 4)]  # PROT_NONE, PROT_READ, PROT_WRITE and PROT_EXEC
    assert composite_candidates(corpus(), 3, 4, "linux", "x86_64") == ()  # without a list it still skips


def test_composite_candidates_of_flag_families():
    found = composite_candidates(corpus(), 3, 4, "linux", "x86_64", recent=("PROT",))
    assert [c.name for c in found] == ["PROT_READ|PROT_WRITE"] and found[0].parts == ("PROT_READ", "PROT_WRITE")
    assert found[0].tier == TIER_RECENT
    assert composite_candidates(corpus(), 3, 4, "windows", "x64") == ()
    assert not rank.OFFER_COMPOSITES  # stays off until a real Binary Ninja confirms the OR rendering
