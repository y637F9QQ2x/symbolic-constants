"""Choosing, extending and naming the family enumerations."""

from __future__ import annotations

import pytest

from symbolic_constants.core import enumplan
from symbolic_constants.core.defines import parse_defines
from symbolic_constants.core.enumplan import (EnumPlan, TypeInfo, enum_name, plan_family_enum, plan_import,
                                              stem_of)
from symbolic_constants.core.errors import LimitError, ParseError


def lookup_of(types):
    return lambda name: types.get(name)


def test_names_and_stems():
    assert enum_name("HKEY", 8) == "HKEY_DEFINES_64" and enum_name("HKEY", 4, 3) == "HKEY_DEFINES_32_3"
    assert enum_name("bad name", 1) == "bad_name_DEFINES_8"
    assert stem_of("HKEY_DEFINES_64") == "HKEY" and stem_of("SC_MANAGER_DEFINES_32_2") == "SC_MANAGER"
    for other in ("HKEY", "_DEFINES_32", "X_DEFINES_24", "X_DEFINES_32_1", "X_DEFINES_32_17", "X_DEFINES_32_a"):
        assert stem_of(other) is None


def test_a_free_name_creates_a_new_enumeration_with_masked_values():
    plan = plan_family_enum(lookup_of({}), "HKEY", 8, [("HKEY_LOCAL_MACHINE", -2147483646)])
    assert plan == EnumPlan("HKEY_DEFINES_64", 8, (("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002),),
                            (("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002),), True)
    assert plan.changes
    narrow = plan_family_enum(lookup_of({}), "HKEY", 4, [("HKEY_LOCAL_MACHINE", -2147483646)])
    assert narrow.members == (("HKEY_LOCAL_MACHINE", 0x80000002),)


def test_an_agreeing_enumeration_is_extended_or_reused():
    existing = {"WM_DEFINES_32": TypeInfo(True, 4, (("WM_COMMAND", 0x111),))}
    plan = plan_family_enum(lookup_of(existing), "WM", 4, [("WM_CLOSE", 0x10)])
    assert plan.type_name == "WM_DEFINES_32" and not plan.create and plan.added == (("WM_CLOSE", 0x10),)
    assert plan.members == (("WM_COMMAND", 0x111), ("WM_CLOSE", 0x10))
    same = plan_family_enum(lookup_of(existing), "WM", 4, [("WM_COMMAND", 0x111)])
    assert not same.changes and same.added == ()


@pytest.mark.parametrize("info", [
    TypeInfo(False),
    TypeInfo(True, 8, ()),
    TypeInfo(True, 4, (("WM_CLOSE", 0x99),)),
    TypeInfo(True, 4, (("OTHER_NAME", 0x10),)),
])
def test_unsuitable_types_move_to_the_next_suffix(info):
    plan = plan_family_enum(lookup_of({"WM_DEFINES_32": info}), "WM", 4, [("WM_CLOSE", 0x10)])
    assert plan.type_name == "WM_DEFINES_32_2" and plan.create


def test_all_suffixes_taken_raises_limit_error():
    taken = {enum_name("WM", 4, i): TypeInfo(False) for i in range(1, enumplan.MAX_SUFFIX + 1)}
    with pytest.raises(LimitError, match="no free enumeration name"):
        plan_family_enum(lookup_of(taken), "WM", 4, [("WM_CLOSE", 0x10)])


def test_member_validation_and_caps(monkeypatch):
    with pytest.raises(ParseError):
        plan_family_enum(lookup_of({}), "WM", 4, [])
    with pytest.raises(ParseError):
        plan_family_enum(lookup_of({}), "WM", 4, [("bad name", 1)])
    with pytest.raises(ParseError):
        plan_family_enum(lookup_of({}), "WM", 1, [("WM_X", 0x100)])
    with pytest.raises(ParseError):
        plan_family_enum(lookup_of({}), "WM", 4, [("WM_X", True)])
    with pytest.raises(ParseError):
        plan_family_enum(lookup_of({}), "WM", 4, [("WM_X", 1), ("WM_X", 2)])
    with pytest.raises(ParseError):
        plan_family_enum(lookup_of({}), "WM", 4, [("WM_X", 1), ("WM_Y", 1)])
    assert len(plan_family_enum(lookup_of({}), "WM", 4, [("WM_X", 1), ("WM_X", 1)]).members) == 1
    with pytest.raises(ValueError):
        plan_family_enum(lookup_of({}), "WM", 3, [("WM_X", 1)])
    monkeypatch.setattr(enumplan, "MAX_MEMBERS", 2)
    with pytest.raises(LimitError):
        plan_family_enum(lookup_of({}), "WM", 4, [("A", 1), ("B", 2), ("C", 3)])
    full = {"WM_DEFINES_32": TypeInfo(True, 4, (("A", 1), ("B", 2)))}
    assert plan_family_enum(lookup_of(full), "WM", 4, [("C", 3)]).type_name == "WM_DEFINES_32_2"


def test_import_plans_per_family_with_widths_and_aliases():
    raw = (b"#define EDEADLK 35\n#define EDEADLOCK EDEADLK\n#define BIG_ONE 0x100000000\n#define BIG_TWO 1\n"
           b"#define SMALL_X 1\n")
    define_set = parse_defines(raw, "LP64")
    plans = plan_import(lookup_of({}), define_set, 4)
    by_name = {plan.type_name: plan for plan in plans}
    assert set(by_name) == {"BIG_DEFINES_64", "HEADER_IMPORT_DEFINES_32", "SMALL_DEFINES_32"}
    assert by_name["HEADER_IMPORT_DEFINES_32"].members == (("EDEADLK", 35), ("EDEADLOCK", 35))
    assert by_name["BIG_DEFINES_64"].width == 8
    again = plan_import(lookup_of({p.type_name: TypeInfo(True, p.width, p.members) for p in plans}), define_set, 4)
    assert all(not plan.changes for plan in again)


def test_import_splits_huge_families(monkeypatch):
    monkeypatch.setattr(enumplan, "MAX_MEMBERS", 2)
    define_set = parse_defines(b"#define A_1 1\n#define A_2 2\n#define A_3 3\n", "LP64")
    plans = plan_import(lookup_of({}), define_set)
    assert [p.type_name for p in plans] == ["A_DEFINES_32", "A_DEFINES_32_2"]
    assert [len(p.members) for p in plans] == [2, 1]
