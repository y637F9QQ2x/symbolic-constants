"""Choosing, extending and naming the family enumerations."""

from __future__ import annotations

import pytest

from symbolic_constants.core import enumplan
from symbolic_constants.core.defines import parse_defines
from symbolic_constants.core.enumplan import (EnumPlan, TypeInfo, aliased_values, enum_name, plan_family_enum,
                                              plan_import, stem_of)
from symbolic_constants.core.errors import AnalysisCancelled, LimitError, ParseError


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
    assert plan == EnumPlan("HKEY_DEFINES_64", 8, (("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002),), True)
    assert plan.changes and plan.existing == 0
    narrow = plan_family_enum(lookup_of({}), "HKEY", 4, [("HKEY_LOCAL_MACHINE", -2147483646)])
    assert narrow.added == (("HKEY_LOCAL_MACHINE", 0x80000002),)


def test_an_agreeing_enumeration_is_extended_or_reused():
    existing = {"WM_DEFINES_32": TypeInfo(True, 4, (("WM_COMMAND", 0x111),))}
    plan = plan_family_enum(lookup_of(existing), "WM", 4, [("WM_CLOSE", 0x10)])
    assert plan.type_name == "WM_DEFINES_32" and not plan.create and plan.added == (("WM_CLOSE", 0x10),)
    assert plan.existing == 1 and not hasattr(plan, "members")  # a plan holds only what it adds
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
    assert len(plan_family_enum(lookup_of({}), "WM", 4, [("WM_X", 1), ("WM_X", 1)]).added) == 1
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
    assert by_name["HEADER_IMPORT_DEFINES_32"].added == (("EDEADLK", 35), ("EDEADLOCK", 35))
    assert by_name["BIG_DEFINES_64"].width == 8
    again = plan_import(lookup_of({p.type_name: TypeInfo(True, p.width, p.added) for p in plans}), define_set, 4)
    assert all(not plan.changes for plan in again)


def test_import_splits_huge_families(monkeypatch):
    monkeypatch.setattr(enumplan, "MAX_MEMBERS", 2)
    define_set = parse_defines(b"#define A_1 1\n#define A_2 2\n#define A_3 3\n", "LP64")
    plans = plan_import(lookup_of({}), define_set)
    assert [p.type_name for p in plans] == ["A_DEFINES_32", "A_DEFINES_32_2"]
    assert [len(p.added) for p in plans] == [2, 1]


@pytest.mark.parametrize("name", [
    "FOO_DEFINES_32_²",  # superscript two: str.isdigit() is True, int() refuses it
    "FOO_DEFINES_32_①",  # circled one
    "FOO_DEFINES_32_١",  # Arabic-Indic one
    "FOO_DEFINES_32_٢",  # Arabic-Indic two: int() reads it as 2, but enum_name never writes it
    "FOO_DEFINES_32_２",  # fullwidth two
    "FOO_DEFINES_32_" + "9" * 5000,  # more digits than int() converts
    "FOO_DEFINES_32_100",
])
def test_stem_of_never_raises_and_takes_only_its_own_suffixes(name):
    assert stem_of(name) is None


def test_stem_of_still_reads_every_suffix_it_writes():
    for index in range(1, enumplan.MAX_SUFFIX + 1):
        assert stem_of(enum_name("FOO", 4, index)) == "FOO"


def test_an_enumeration_holding_the_value_under_another_name_is_never_reused():
    """Binary Ninja shows one member per value: of WM_KEYFIRST and WM_KEYDOWN only one could be shown."""
    aliased = {"WM_DEFINES_32": TypeInfo(True, 4, (("WM_KEYFIRST", 0x100), ("WM_KEYDOWN", 0x100)))}
    for name in ("WM_KEYDOWN", "WM_KEYFIRST"):
        plan = plan_family_enum(lookup_of(aliased), "WM", 4, [(name, 0x100)])
        assert plan == EnumPlan("WM_DEFINES_32_2", 4, ((name, 0x100),), True)
    single = {"WM_DEFINES_32": TypeInfo(True, 4, (("WM_KEYDOWN", 0x100), ("WM_CHAR", 0x102)))}
    reused = plan_family_enum(lookup_of(single), "WM", 4, [("WM_KEYDOWN", 0x100)])
    assert reused.type_name == "WM_DEFINES_32" and not reused.changes
    together = plan_family_enum(lookup_of(aliased), "WM", 4, [("WM_KEYDOWN", 0x100)], allow_aliases=True)
    assert together.type_name == "WM_DEFINES_32" and not together.changes  # the header importer keeps aliases


def test_import_planning_is_linear_in_the_families(monkeypatch):
    define_set = parse_defines("".join(f"#define F{i}_X 1\n" for i in range(4096)).encode(), "LP64")
    assert len(define_set.families) == 4096
    built = []
    original = enumplan.TypeInfo

    def counting(*args, **kwargs):
        built.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(enumplan, "TypeInfo", counting)
    looked_up = []
    plans = plan_import(lambda name: looked_up.append(name) or None, define_set)
    assert len(plans) == 4096 and all(plan.create for plan in plans)
    assert len(built) == 4096 and len(looked_up) == 4096  # one overlay entry and one view lookup per family


def test_import_planning_asks_for_cancellation_every_64_families():
    define_set = parse_defines("".join(f"#define F{i}_X 1\n" for i in range(130)).encode(), "LP64")
    asked = []
    assert len(plan_import(lookup_of({}), define_set, 4, lambda: asked.append(1) or False)) == 130
    assert len(asked) == 3
    with pytest.raises(AnalysisCancelled):
        plan_import(lookup_of({}), define_set, 4, lambda: True)


def test_aliased_values_come_from_every_member_whatever_its_name():
    """No corpus keeps these names, but the enumeration display can show any of them for its value."""
    for hidden in ("B$TWO", "\u00c9TAT_TWO", "B" * 129, "2ND", "", "has space"):
        assert aliased_values([(hidden, 5), ("A_ONE", 5), ("A_SIX", 6)], 4) == frozenset({5}), hidden
    assert aliased_values([("A", 5), ("B", 6)], 4) == frozenset()
    assert aliased_values([("A", 5), ("A", 5), ("B", 6)], 4) == frozenset()  # one name twice is no alias
    assert aliased_values([("A", 5), ("A", 5), ("B", 5)], 4) == frozenset({5})
    assert aliased_values([], 8) == frozenset()


def test_aliased_values_are_taken_at_the_width():
    assert aliased_values([("LOW", 0x105), ("FIVE", 5)], 1) == frozenset({5})
    assert aliased_values([("LOW", 0x105), ("FIVE", 5)], 2) == frozenset()
    assert aliased_values([("MINUS", -1), ("ALL", 0xFFFFFFFF)], 4) == frozenset({0xFFFFFFFF})
    assert aliased_values([("MINUS", -1), ("ALL", 0xFFFFFFFF)], 8) == frozenset()  # 2**64 - 1 is not 2**32 - 1
    assert aliased_values([("A", 1), ("B", None), ("C", True), ("D", "1")], 4) == frozenset()  # not ints: ignored
    for width in (0, 3, 16, True, None):
        with pytest.raises(ValueError):
            aliased_values([("A", 1), ("B", 1)], width)


def test_the_planner_and_the_alias_check_agree_on_an_enumeration_of_the_view():
    """An enumeration a wanted name cannot join because of an alias is one whose aliased values hold that value."""
    members = (("B$TWO", 5), ("A_ONE", 5), ("A_SIX", 6))
    info = TypeInfo(True, 4, members)
    assert aliased_values(members, 4) == frozenset({5})
    assert plan_family_enum(lookup_of({"KIND_DEFINES_32": info}), "KIND", 4, [("A_ONE", 5)]).type_name == \
        "KIND_DEFINES_32_2"
    six = plan_family_enum(lookup_of({"KIND_DEFINES_32": info}), "KIND", 4, [("A_SIX", 6)])
    assert six.type_name == "KIND_DEFINES_32" and not six.changes


# --------------------------------------------------------------------------- name stability


def test_an_import_never_gives_an_enumeration_of_the_view_a_new_name_for_a_value_it_holds():
    """WM_DEFINES_32 shows WM_KEYDOWN for 0x100 (a recorded equate depends on it): a header that also defines
    WM_KEYFIRST as 0x100 goes to WM_DEFINES_32_2, so 0x100 keeps showing WM_KEYDOWN."""
    existing = (("WM_KEYDOWN", 0x100), ("WM_CHAR", 0x102))
    view = {"WM_DEFINES_32": TypeInfo(True, 4, existing)}
    define_set = parse_defines(b"#define WM_KEYFIRST 0x100\n#define WM_KEYDOWN 0x100\n", "LLP64")
    (plan,) = plan_import(lookup_of(view), define_set, 4)
    assert plan == EnumPlan("WM_DEFINES_32_2", 4, (("WM_KEYFIRST", 0x100), ("WM_KEYDOWN", 0x100)), True)
    assert aliased_values(view["WM_DEFINES_32"].members, 4) == frozenset()  # untouched: no alias of 0x100 there
    # the same holds when the colliding name comes alone, and when the value only collides at the width
    alone = parse_defines(b"#define WM_KEYFIRST 0x100\n", "LLP64")
    assert plan_import(lookup_of(view), alone, 4)[0].type_name == "WM_DEFINES_32_2"
    masked = {"ALL_DEFINES_32": TypeInfo(True, 4, (("ALL_ONES", 0xFFFFFFFF),))}
    minus = parse_defines(b"#define ALL_MINUS (-1)\n", "LP64")
    assert plan_import(lookup_of(masked), minus, 4)[0].type_name == "ALL_DEFINES_32_2"


def test_an_import_keeps_its_own_aliases_and_re_imports_of_present_names():
    """Aliases among the header's own new names, at values the enumeration does not hold, extend it; names it holds
    with their value change nothing, also when they are aliases of each other already."""
    view = {"WM_DEFINES_32": TypeInfo(True, 4, (("WM_CHAR", 0x102),))}
    define_set = parse_defines(b"#define WM_KEYFIRST 0x100\n#define WM_KEYDOWN 0x100\n#define WM_CHAR 0x102\n",
                               "LLP64")
    (plan,) = plan_import(lookup_of(view), define_set, 4)
    assert plan.type_name == "WM_DEFINES_32" and not plan.create
    assert plan.added == (("WM_KEYFIRST", 0x100), ("WM_KEYDOWN", 0x100))
    assert plan.existing == 1 and plan.allow_aliases  # the writer appends the additions to the member it holds
    aliased = {"WM_DEFINES_32": TypeInfo(True, 4, view["WM_DEFINES_32"].members + plan.added)}
    (again,) = plan_import(lookup_of(aliased), define_set, 4)
    assert again.type_name == "WM_DEFINES_32" and not again.changes
    # a name the enumeration holds, together with a new alias of it, is a new name for a held value
    mixed = parse_defines(b"#define WM_CHAR 0x102\n#define WM_UNICHAR_ALIAS 0x102\n", "LLP64")
    assert plan_import(lookup_of(view), mixed, 4)[0].type_name == "WM_DEFINES_32_2"


@pytest.mark.parametrize("allow_aliases", [False, True])
def test_an_enumeration_with_one_name_under_two_values_takes_no_wanted_name_of_it(allow_aliases):
    info = TypeInfo(True, 4, (("A_X", 1), ("A_X", 2)))
    for wanted in ([("A_X", 1)], [("A_X", 2)]):
        plan = plan_family_enum(lookup_of({"A_DEFINES_32": info}), "A", 4, wanted, allow_aliases=allow_aliases)
        assert plan.type_name == "A_DEFINES_32_2" and plan.create
    other = plan_family_enum(lookup_of({"A_DEFINES_32": info}), "A", 4, [("A_Y", 3)], allow_aliases=allow_aliases)
    assert other.type_name == "A_DEFINES_32" and other.added == (("A_Y", 3),)


@pytest.mark.parametrize("allow_aliases", [False, True])
def test_no_plan_ever_changes_the_name_an_existing_value_shows(allow_aliases):
    """The invariant over many random enumerations and wanted lists: a plan to extend an enumeration holds only
    names it does not hold yet, at values none of its members holds (the writer appends them to the enumeration as
    it is, so its members stay exactly as they were); one with a member value that does not fit its width as an
    unsigned number (no answer Binary Ninja gives) is never extended."""
    import random

    rng = random.Random(0x5C)
    names = [f"F_{letter}" for letter in "ABCDEFGH"]
    checked = refused = 0
    for _ in range(3000):
        width = rng.choice((1, 2, 4, 8))
        limit = 1 << (8 * width)
        existing = tuple((rng.choice(names + ["F$HIDDEN", "2ND"]), rng.choice((0, 1, 2, -1, 0x100, 0xFF)))
                         for _ in range(rng.randrange(0, 5)))
        wanted = [(rng.choice(names), rng.choice((0, 1, 2, -1, 3))) for _ in range(rng.randrange(1, 4))]
        lookup = lookup_of({"F_DEFINES_" + str(8 * width): TypeInfo(True, width, existing)})
        try:
            plan = plan_family_enum(lookup, "F", width, wanted, allow_aliases=allow_aliases)
        except ParseError:  # two values for one wanted name, or (without aliases) two wanted names for one value
            continue
        if any(not 0 <= value < limit for _name, value in existing):
            assert plan.create and plan.type_name == "F_DEFINES_" + str(8 * width) + "_2"
            refused += 1
            continue
        if plan.create:
            continue
        checked += 1
        held = {value for _name, value in existing}
        present = {name for name, _value in existing}
        assert plan.existing == len(existing) and plan.allow_aliases == allow_aliases  # appended to, never redefined
        assert all(name not in present and value not in held for name, value in plan.added)
        assert len({value for _name, value in plan.added}) == len(plan.added) or allow_aliases
    assert checked > 100 and refused > 100


@pytest.mark.parametrize("members", [
    (("P", 0x100000007), ("S", 7)),  # wider than the enumeration: an unsigned redefinition would store 7
    (("N", 0xFFFFFFFFFFFFFFF0),),  # a negative member Binary Ninja gives back sign-extended to 64 bits
    (("M", -16),),  # a negative member given as such
    (("B", True),),  # not a number
])
def test_an_enumeration_whose_member_values_do_not_fit_its_width_unsigned_is_never_extended(members):
    """Binary Ninja gives every member value converted to the width, so another value is no answer it gives: such
    an enumeration is left as it is and the family goes to the next suffix, for Name Constant and for a header
    import alike."""
    view = {"HKEY_DEFINES_32": TypeInfo(True, 4, members)}
    plan = plan_family_enum(lookup_of(view), "HKEY", 4, [("HKEY_LOCAL_MACHINE", 0x80000002)])
    assert plan == EnumPlan("HKEY_DEFINES_32_2", 4, (("HKEY_LOCAL_MACHINE", 0x80000002),), True)
    (imported,) = plan_import(lookup_of(view), parse_defines(b"#define HKEY_X 0x10\n", "LLP64"), 4)
    assert imported.type_name == "HKEY_DEFINES_32_2" and imported.create
    fits = {"HKEY_DEFINES_32": TypeInfo(True, 4, (("S", 7), ("TOP", 0xFFFFFFFF)))}
    extended = plan_family_enum(lookup_of(fits), "HKEY", 4, [("HKEY_LOCAL_MACHINE", 0x80000002)])
    assert extended.type_name == "HKEY_DEFINES_32" and extended.existing == 2
    assert extended.added == (("HKEY_LOCAL_MACHINE", 0x80000002),)
