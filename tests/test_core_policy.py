"""The decisions behind every change of the view: never made on an unknown."""

from __future__ import annotations

import pytest

from symbolic_constants.core import policy
from symbolic_constants.core.enumplan import TypeInfo, plan_family_enum
from symbolic_constants.core.errors import LimitError
from symbolic_constants.core.policy import (ALIASED, ALREADY, CHANGE, GONE, KEPT, KEPT_UNREADABLE, KEPT_UNRECORDABLE,
                                            LACKS, OTHER_WIDTH, PENDING, SHOWN, SHOWS, UNKNOWN, EnumFacts,
                                            OperandRead, c_values, enum_slot, operand_verdict, shows_alone,
                                            site_state)
from symbolic_constants.core.counts import Count
from symbolic_constants.core.reads import ABSENT, FOUND, UNREADABLE, absent, found, unreadable
from symbolic_constants.core.state import Equate, Site

ENUM = policy.ENUMERATION_DISPLAY
HEX = 7


# --------------------------------------------------------------------------- which family enumeration names may change


def test_a_name_is_free_only_when_it_is_absent_and_no_equate_names_it():
    assert enum_slot(absent("E"), "E") is None
    named = enum_slot(absent("E"), "E", named_by_record=True)
    assert named == TypeInfo(False) and named.unknown and "recorded equate" in named.reason


def test_an_unreadable_name_is_skipped_never_free():
    slot = enum_slot(unreadable("E", "core busy"), "E")
    assert slot == TypeInfo(False) and slot.unknown and "core busy" in slot.reason


@pytest.mark.parametrize("facts, reason", [
    (EnumFacts(False), "another type"),
    (EnumFacts(True, 3, False, (("A", 1),)), "has 3 bytes"),
    (EnumFacts(True, 4, True, (("A", 1),)), "signed"),
    (EnumFacts(True, 4, False, ()), "has no members"),  # a mutation policy: an enumeration without members stays
    (EnumFacts(True, 4, False, (("", 1),)), "without a name"),
    (EnumFacts(True, 4, False, (("A", None),)), "auto-numbered"),
    (EnumFacts(True, 4, False, (("A", 1 << 32),)), "outside its width"),
    (EnumFacts(True, 4, False, (("A", -1),)), "outside its width"),
    (EnumFacts(True, 4, False, (("A", True),)), "outside its width"),
])
def test_an_enumeration_that_could_not_be_defined_again_exactly_is_never_extended(facts, reason):
    slot = enum_slot(found(facts), "E")
    assert slot == TypeInfo(False) and reason in slot.reason


def test_an_enumeration_without_members_is_a_read_and_the_policy_alone_leaves_it_as_it_is():
    """Binary Ninja gives an empty member list only for an enumeration that has none (C++ debug information holds
    such ``enum class`` types): that is an answer, so the name is taken (not unknown), and only this rule keeps it
    from being extended."""
    slot = enum_slot(found(EnumFacts(True, 8, False, ())), "E")
    assert slot == TypeInfo(False) and not slot.unknown and slot.reason == "E has no members"
    plan = plan_family_enum(lambda name: slot if name == "F_DEFINES_32" else None, "F", 4, [("F_A", 1)])
    assert plan.type_name == "F_DEFINES_32_2" and plan.create and plan.skipped == ("E has no members",)


def test_an_enumeration_read_in_full_may_be_extended_with_its_members_as_read():
    facts = EnumFacts(True, 4, False, (("S", 7), ("TOP", 0xFFFFFFF0)))
    assert enum_slot(found(facts), "E") == TypeInfo(True, 4, (("S", 7), ("TOP", 0xFFFFFFF0)))


@pytest.mark.parametrize("copy, why", [
    (found(EnumFacts(True, 4, True, (("S", 7),))), "a copy of it is signed, though it read as unsigned"),
    (found(EnumFacts(True, 8, False, (("S", 7),))), "a copy of it has 8 bytes, though it read as 4"),
    (found(EnumFacts(True, 4, False, ())), "a copy of it does not hold the members it was read with"),
    (found(EnumFacts(True, 4, False, (("S", 8),))), "a copy of it does not hold the members it was read with"),
    (found(EnumFacts(True, 4, False, (("S", None),))), "a copy of it does not hold the members it was read with"),
    (found(EnumFacts(False)), "a copy of it is no enumeration"),
    (unreadable("E", "core busy"), "its copy could not be read (core busy)"),
], ids=["signed", "width", "no-members", "value", "auto-numbered", "another-type", "unreadable"])
def test_one_read_of_an_enumeration_may_refuse_an_extension_but_never_permit_one(copy, why):
    """Every fact the extension rule decides on (width, signedness, members) comes from two independent reads that
    must agree (the type and the copy the members are appended to): an answer of one read that came back empty (an
    unsigned answer of a signed enumeration) permits nothing, in either read."""
    read = found(EnumFacts(True, 4, False, (("S", 7),)))
    assert policy.confirmed_slot(read, read, "E") == TypeInfo(True, 4, (("S", 7),))
    refused = policy.confirmed_slot(read, copy, "E")
    assert refused == TypeInfo(False) and refused.unknown and refused.reason == why
    # the type's own refusal stands whatever its copy says (a single read may refuse)
    signed = found(EnumFacts(True, 4, True, (("S", 7),)))
    assert policy.confirmed_slot(signed, read, "E").reason == "E is signed"
    assert policy.confirmed_slot(absent("E"), read, "E") is None  # a free name is decided by its own reads


def test_the_planner_skips_unknown_names_and_says_why():
    lookups = {"F_DEFINES_32": enum_slot(unreadable("F_DEFINES_32", "busy"), "F_DEFINES_32"),
               "F_DEFINES_32_2": enum_slot(found(EnumFacts(False)), "F_DEFINES_32_2")}
    plan = plan_family_enum(lambda name: lookups.get(name), "F", 4, [("F_A", 1)])
    assert plan.type_name == "F_DEFINES_32_3" and plan.create
    assert plan.skipped == ("F_DEFINES_32 could not be read (busy)", "F_DEFINES_32_2 is another type")
    unread = {name: enum_slot(unreadable(name, "busy"), name) for name in
              [f"G_DEFINES_32{'' if i == 1 else f'_{i}'}" for i in range(1, 17)]}
    with pytest.raises(LimitError, match="are taken or could not be read: G_DEFINES_32 could not be read"):
        plan_family_enum(lambda name: unread.get(name), "G", 4, [("G_A", 1)])


# --------------------------------------------------------------------------- the one alias rule


def test_c_values_number_auto_members_as_c_does():
    assert c_values([("A", None), ("B", 5), ("C", None)]) == (("A", 0), ("B", 5), ("C", 6))
    with pytest.raises(ValueError):
        c_values([("A", "1")])


def test_shows_alone_tells_the_four_standings():
    assert shows_alone(4, [("K_FIVE", 5)], "K_FIVE", 5, 4) == SHOWS
    assert shows_alone(4, [("K_FIVE", 5), ("K$ALSO", 5)], "K_FIVE", 5, 4) == ALIASED  # any member name counts
    assert shows_alone(4, [("K_FIVE", 6)], "K_FIVE", 5, 4) == LACKS
    assert shows_alone(4, [("OTHER", 5)], "K_FIVE", 5, 4) == LACKS
    assert shows_alone(8, [("K_FIVE", 5)], "K_FIVE", 5, 4) == OTHER_WIDTH  # what the display shows is not known
    assert shows_alone(8, [("OTHER", 5)], "K_FIVE", 5, 4) == LACKS
    assert shows_alone(1, [("LOW", 0x105), ("FIVE", 5)], "FIVE", 5, 1) == ALIASED  # compared at the width
    assert shows_alone(4, [("A", None), ("B", None)], "B", 1, 4) == SHOWS  # auto-numbered: B is 1
    assert shows_alone(4, [("M", 0xFFFFFFFFFFFFFFF0)], "M", 0xFFFFFFF0, 4) == SHOWS  # a sign-extended member


# --------------------------------------------------------------------------- one target operand


def verdict(read, known="fake-type-0001", shows=False, overwrite=False, settled=None):
    return operand_verdict(read, known, lambda: shows, overwrite, settled)


def test_nothing_is_changed_on_an_unknown():
    assert verdict(OperandRead(None, None)) == KEPT_UNREADABLE
    assert verdict(OperandRead((HEX, ""), None), overwrite=True) == KEPT_UNREADABLE  # whether it is ours: unknown
    assert verdict(OperandRead((0, ""), arch_known=False), overwrite=True) == KEPT_UNREADABLE  # the record needs it
    assert verdict(OperandRead((ENUM, "fake-type-0001")), shows=None) == KEPT_UNREADABLE  # the chosen enum: unknown
    assert verdict(OperandRead((ENUM, "other"), shows_name=None), overwrite=True) == KEPT_UNREADABLE
    for settled in ("", "fake-type-0001"):  # an unknown stays an unknown once the enumeration is settled
        assert verdict(OperandRead(None, None), settled=settled) == KEPT_UNREADABLE


def test_the_chosen_enumeration_and_another_one_that_shows_the_name_count_as_already():
    assert verdict(OperandRead((ENUM, "fake-type-0001")), shows=True) == ALREADY
    assert verdict(OperandRead((ENUM, "fake-type-0001"))) == verdict(OperandRead((ENUM, "fake-type-0001")),
                                                                       overwrite=True) == PENDING
    assert verdict(OperandRead((ENUM, "fake-type-0001")), settled="fake-type-0001") == ALREADY
    assert verdict(OperandRead((ENUM, "fake-type-0001")), settled="") == KEPT
    assert verdict(OperandRead((ENUM, "other"), shows_name=True)) == ALREADY  # its display is left as it is
    assert verdict(OperandRead((ENUM, "other"), shows_name=True), overwrite=True, settled="x") == ALREADY


def test_other_displays_follow_replace_and_the_record():
    assert verdict(OperandRead((HEX, ""))) == KEPT
    assert verdict(OperandRead((HEX, "")), overwrite=True) == CHANGE
    assert verdict(OperandRead((HEX, "")), overwrite=True, settled="") == KEPT  # nothing was made
    assert verdict(OperandRead((0, ""))) == CHANGE
    assert verdict(OperandRead((ENUM, "x" * 300)), overwrite=True) == KEPT_UNRECORDABLE
    recorded = ("K@E", Site(0x401000, 1, 5, "x86_64"))
    assert verdict(OperandRead((ENUM, "x" * 300), True, recorded)) == CHANGE  # ours, and the record holds it


# --------------------------------------------------------------------------- a recorded site


def test_a_site_is_gone_only_when_every_display_that_decides_it_was_read():
    # no function holds it: an absence alone never drops a site, a second read must confirm the listing whole
    assert site_state([]) == (UNKNOWN, (), True)
    assert site_state([], complete=True) == (GONE, (), False)
    assert site_state([(True, False)], complete=True) == (GONE, (), False)
    # a listing the basic blocks did not confirm may lack a function that shows it: never gone on it
    assert site_state([(True, False)]) == site_state([(True, False)], complete=None) == (UNKNOWN, (), True)
    assert site_state([(True, True)], complete=True) == (SHOWN, (0,), False)
    assert site_state([(True, True)]) == (SHOWN, (0,), True)  # restored there, and it stays recorded
    assert site_state([(True, None)], complete=True) == (UNKNOWN, (), True)
    # one function restored, another unreadable: shown (restore there), and still unknown (stays recorded)
    assert site_state([(True, True), (True, None)], complete=True) == (SHOWN, (0,), True)


def test_functions_of_another_architecture_do_not_decide_unless_none_has_it():
    assert site_state([(True, False), (False, True)], complete=True) == (GONE, (), False)
    assert site_state([(False, True)], complete=True) == (SHOWN, (0,), False)  # no function has the architecture
    # a function whose architecture could not be read is never restored, and makes the site unknown when it may
    # show the enumeration
    assert site_state([(True, False), (None, True)], complete=True) == (UNKNOWN, (), True)
    assert site_state([(True, False), (None, None)], complete=True) == (UNKNOWN, (), True)
    assert site_state([(True, False), (None, False)], complete=True) == (GONE, (), False)
    assert site_state([(None, True)], complete=True) == (UNKNOWN, (), True)


def test_a_site_of_the_current_format_is_decided_by_its_own_function_only():
    """A site records the function that holds its display: other functions never decide it, and when none of
    the functions read holds it, it is gone only once a second read confirms the listing whole."""
    assert site_state([(False, True)], legacy=False) == (UNKNOWN, (), True)
    assert site_state([(False, True)], complete=True, legacy=False) == (GONE, (), False)
    assert site_state([(False, False), (True, True)], complete=True, legacy=False) == (SHOWN, (1,), False)
    assert site_state([(None, False)], legacy=False) == (UNKNOWN, (), True)  # it may be that function: not confirmed
    assert site_state([(None, False)], complete=True, legacy=False) == (GONE, (), False)
    assert site_state([(True, False)], complete=None, legacy=False) == (UNKNOWN, (), True)


# --------------------------------------------------------------------------- which displays are this plugin's


def test_a_display_is_ours_only_by_the_record():
    recorded = ("NAME@E", Site(0x401000, 1, 5, "x86_64", function=0x401000))
    assert policy.is_ours((ENUM, "id-1"), recorded, "id-1") is True
    assert policy.is_ours((ENUM, "id-2"), recorded, "id-1") is False  # another enumeration the user selected
    assert policy.is_ours((ENUM, "id-1"), None, "id-1") is False  # not recorded: whatever its enumeration is
    assert policy.is_ours((HEX, ""), recorded, "id-1") is False
    assert policy.is_ours((ENUM, "id-1"), recorded, None) is None  # the equate's type id is not known
    assert policy.is_ours(None, recorded, "id-1") is None


def test_the_previous_display_carries_over_only_from_the_equate_whose_enumeration_is_shown():
    earlier = Site(0x401000, 1, 5, "x86_64", HEX, "", 0x401000)
    recorded = ("AAA_FIVE@USER_DEFINES_32", earlier)
    assert policy.previous_display(OperandRead((ENUM, "user"), True, recorded)) == (HEX, "")
    # the user selected another enumeration since: that display is the one to put back
    assert policy.previous_display(OperandRead((ENUM, "ccc"), False, recorded)) == (ENUM, "ccc")
    assert policy.previous_display(OperandRead((0, ""), False, None)) == (0, "")
    assert policy.previous_display(OperandRead(None, None, None)) == (0, "")


def test_a_change_must_read_back_as_exactly_the_members_it_had_and_the_new_ones():
    """The one read-back of an enumeration change: its members as they were on the read right before the change,
    unchanged and in order, followed by the new ones, at the width; anything else says why."""
    expected = (("A", 1), ("B", 0xFFFFFFF0), ("NEW", 2))
    good = EnumFacts(True, 4, False, (("A", 1), ("B", 0xFFFFFFF0), ("NEW", 2)))
    assert policy.changed_as_planned(good, expected, 4) == ""
    assert policy.changed_as_planned(EnumFacts(False), expected, 4) == "it is no enumeration"
    assert policy.changed_as_planned("not facts", expected, 4) == "it is no enumeration"
    assert policy.changed_as_planned(EnumFacts(True, 8, False, good.members), expected, 4) == "it has 8 bytes, not 4"
    assert policy.changed_as_planned(EnumFacts(True, 4, True, good.members), expected, 4) == "it is signed"
    assert policy.changed_as_planned(EnumFacts(True, 4, False, (("B", 0xFFFFFFF0), ("NEW", 2))), expected, 4) == \
        "its member 1 is B = 0xfffffff0, not A = 0x1"
    assert policy.changed_as_planned(EnumFacts(True, 4, False, (("A", 1), ("B", 0xFFFFFFF0))), expected, 4) == \
        "it lacks NEW = 0x2"
    assert policy.changed_as_planned(EnumFacts(True, 4, False, good.members + (("ALIAS", 2),)), expected, 4) == \
        "it holds ALIAS = 0x2 too"
    assert policy.changed_as_planned(EnumFacts(True, 4, False, (("A", None),) + good.members[1:]), expected, 4) == \
        "its member 1 is A = auto-numbered, not A = 0x1"
    assert policy.changed_as_planned(good, (("A", -0xFFFFFFFF),) + expected[1:], 4) == ""  # compared at the width


def test_a_site_of_the_first_format_is_written_per_function_only_from_a_whole_listing():
    """Each entry: (its architecture is the site's, its start and architecture tell it apart from every other
    function); the second argument: whether the basic blocks confirmed the listing whole."""
    assert policy.legacy_split([(True, True), (True, True), (False, True)], True) == (0, 1)
    assert policy.legacy_split([(True, True), (False, False)], True) == (0,)  # another architecture, whatever else
    assert policy.legacy_split([(True, True), (True, True)], None) is None  # the listing was not confirmed
    assert policy.legacy_split([(True, True)], False) is None  # a function there is missing from the listing
    assert policy.legacy_split([(None, False), (True, True)], True) is None  # an architecture not read
    assert policy.legacy_split([(True, False)], True) is None  # a function of the architecture not told apart
    assert policy.legacy_split([], True) is None and policy.legacy_split([(False, True)], True) is None


def test_an_operand_counts_once_whatever_displays_it_has():
    """The disassembly and the IL of one operand can be two displays (two raw values): applied when one was set,
    already showing the name only when every one shows it, kept otherwise."""
    assert policy.operand_outcome([policy.APPLIED, ALREADY]) == policy.APPLIED
    assert policy.operand_outcome([KEPT, policy.APPLIED]) == policy.APPLIED
    assert policy.operand_outcome([ALREADY, ALREADY]) == ALREADY
    assert policy.operand_outcome([ALREADY, KEPT_UNREADABLE]) == KEPT_UNREADABLE
    assert policy.operand_outcome([KEPT, policy.UNSPLIT]) == KEPT and policy.operand_outcome([]) == KEPT


def test_an_unsplit_format_1_site_keeps_an_operand_that_would_change():
    assert verdict(OperandRead((0, ""), unsplit=True)) == policy.UNSPLIT
    assert verdict(OperandRead((0, ""), unsplit=True), settled="fake-type-0001") == policy.UNSPLIT
    assert verdict(OperandRead((ENUM, "other"), shows_name=True, unsplit=True)) == ALREADY  # nothing to change
    assert verdict(OperandRead((HEX, ""), unsplit=True)) == KEPT


def test_a_display_is_ours_among_every_site_that_holds_the_operand():
    earlier = ("OLD@E1", Site(0x401000, 1, 5, "x86_64", HEX, "", 0x401000))
    later = ("NEW@E2", Site(0x401000, 1, 5, "x86_64", 0, "", 0x401000))
    holders = [(earlier, "id-1"), (later, "id-2")]
    assert policy.ours_among((ENUM, "id-2"), holders) == (True, later)
    assert policy.ours_among((ENUM, "id-1"), holders) == (True, earlier)
    assert policy.ours_among((ENUM, "id-3"), holders) == (False, None)
    assert policy.ours_among((ENUM, "id-3"), holders + [(earlier, None)]) == (None, None)  # a type id not known
    assert policy.ours_among((ENUM, "id-2"), [(earlier, None), (later, "id-2")]) == (True, later)
    assert policy.ours_among(None, holders) == (None, None) and policy.ours_among((HEX, ""), holders) == (False, None)


def test_the_record_ties_a_name_to_the_enumeration_it_was_recorded_with():
    held = Equate("K_FIVE", 5, "K", "KIND", 4, "view", (), "id-1")
    binding = policy.record_binding("K_FIVE", "KIND", 5, 4, held)
    assert binding == policy.Binding("id-1")
    assert policy.bound_enumeration(binding, "K_FIVE", "KIND", FOUND, "id-1") == ("id-1", "")
    taken, why = policy.bound_enumeration(binding, "K_FIVE", "KIND", FOUND, "id-2")
    assert not taken and why.startswith("the record holds K_FIVE for another enumeration named KIND")
    # renamed since: the recorded enumeration is used as the view holds it, by its type id; nothing is made
    assert policy.bound_enumeration(binding, "K_FIVE", "KIND", ABSENT, "", FOUND) == ("id-1", "")
    assert "no longer in the view" in policy.bound_enumeration(binding, "K_FIVE", "KIND", ABSENT, "", ABSENT)[1]
    assert "could not be read" in policy.bound_enumeration(binding, "K_FIVE", "KIND", ABSENT, "", UNREADABLE)[1]
    # its identity never changes: another value, another width, or a type id not known is a conflict
    assert "with the value 0x5 (32-bit), not 0x6 (32-bit)" in policy.record_binding("K_FIVE", "KIND", 6, 4,
                                                                                     held).conflict
    assert "not 0x5 (64-bit)" in policy.record_binding("K_FIVE", "KIND", 5, 8, held).conflict
    assert policy.record_binding("K_FIVE", "KIND", 0xFFFFFFFF00000005, 4, held) == binding  # the same at 32 bits
    unknown = Equate("K_FIVE", 5, "K", "KIND", 4, "view")
    assert "type id is not known" in policy.record_binding("K_FIVE", "KIND", 5, 4, unknown).conflict
    # a type-library enumeration whose name the record holds is not imported again: the equates of that name tie it
    other = Equate("K_SIX", 6, "K", "KIND", 4, "typelib", (), "id-1")
    assert policy.record_binding("K_FIVE", "KIND", 5, 4, None, [other], importing=True) == policy.Binding("id-1")
    assert policy.record_binding("K_FIVE", "KIND", 5, 4, None, [other], importing=False) == policy.Binding()
    split = [other, Equate("K_TWO", 2, "K", "KIND", 4, "typelib", (), "id-9")]
    assert "several enumerations" in policy.record_binding("K_FIVE", "KIND", 5, 4, None, split, True).conflict
    assert policy.bound_enumeration(policy.Binding(), "K", "KIND", ABSENT, "") == ("", "")  # made by the command
    assert policy.bound_enumeration(policy.Binding(conflict="x"), "K", "KIND", FOUND, "id-1") == ("", "x")


def _seen(*displays, complete=True, listed=True, legacy=True):
    """One site of an equate as read: each display ``(holds, display, standing[, named[, gone]])``."""
    return policy.SeenSite(tuple(policy.SeenDisplay(*display) for display in displays), complete, listed, legacy)


def test_a_type_id_found_by_name_is_an_equate_s_only_when_its_displays_show_it():
    """The one decision for an equate of a format-1 record (no type id): the displays at its sites, never the type
    that has the recorded name now (the user may have defined it after renaming the equate's own enumeration)."""
    shows, gone = (True, (ENUM, "id-1"), SHOWS), (True, (ENUM, "id-2"), LACKS, False, True)
    assert policy.equate_binding([_seen(shows), _seen(gone)]) == policy.EquateBinding(policy.BOUND, "id-1")
    # a display of an enumeration that is gone, or that is no enumeration display, does not show it, whatever its type
    # id: every site read so is gone
    assert policy.equate_binding([_seen(gone)]) == policy.EquateBinding(policy.NOWHERE)
    assert policy.equate_binding([_seen((True, (0, ""), None)), _seen((True, (HEX, ""), None)), _seen(gone)]) == \
        policy.EquateBinding(policy.NOWHERE)
    assert policy.equate_binding([]) == policy.EquateBinding(policy.NOWHERE)  # an equate without sites shows nowhere


@pytest.mark.parametrize("sites, retry, why", [
    ([_seen((True, None, None))], True, "could not be read"),
    ([_seen((True, (ENUM, "id-1"), None))], True, "could not be read"),
    ([_seen((True, (ENUM, "id-1"), ALIASED))], False, "under another name too"),
    ([_seen((True, (ENUM, "id-1"), OTHER_WIDTH))], False, "another width"),
    ([_seen((True, (0, ""), None), complete=None)], True, "could not be confirmed"),
    ([_seen((True, (0, ""), None), listed=False)], True, "could not be listed"),
    ([_seen((None, (ENUM, "id-1"), SHOWS))], True, "could not be told to"),
    ([_seen((True, (ENUM, "id-1"), SHOWS)), _seen((True, (ENUM, "id-2"), SHOWS))], False, "2 enumerations"),
    ([_seen((True, (ENUM, "id-1"), SHOWS)), _seen((True, None, None))], True, "could not be read"),
    # its own enumeration edited since, or another one the user chose that holds the name: which it is cannot be told,
    # and running the command again does not change that
    ([_seen((True, (ENUM, "id-1"), LACKS, True))], False, "holds its name with another value"),
    ([_seen((True, (ENUM, "id-1"), SHOWS)), _seen((True, (ENUM, "id-2"), LACKS, True))], False, "another value"),
    # an enumeration there that does not hold the name: only its contents could tell whether it is the equate's
    ([_seen((True, (ENUM, "id-1"), LACKS, False))], False, "does not hold its name"),
    ([_seen((True, (ENUM, "id-1"), LACKS))], False, "does not hold its name"),
], ids=["display", "enumeration", "aliased", "width", "listing", "unlisted", "untold", "two", "partly", "edited",
        "edited-beside", "unnamed", "unnamed-unread"])
def test_only_unread_displays_or_contradicting_enumerations_leave_a_format_1_equate_unknown(sites, retry, why):
    found_binding = policy.equate_binding(sites)
    assert found_binding.status == UNKNOWN and found_binding.retry is retry and why in found_binding.why


def test_an_equate_that_shows_nowhere_is_never_a_veto():
    """An equate of a format-1 record that every display decides against shows nowhere: the record does not tie
    the name to it (it takes the type id the name is applied through), no display is its, and it ties no import."""
    nowhere = Equate("K_FIVE", 5, "K", "KIND", 4, "view", (), "", nowhere=True)
    assert policy.record_binding("K_FIVE", "KIND", 5, 4, nowhere) == policy.Binding()
    assert policy.record_binding("K_SIX", "KIND", 6, 4, None, [nowhere], importing=True) == policy.Binding()
    unknown = Equate("K_FIVE", 5, "K", "KIND", 4, "view")
    refused = policy.record_binding("K_FIVE", "KIND", 5, 4, unknown, why="two enumerations show it")
    assert refused.conflict.endswith("whose type id is not known (two enumerations show it)")
    recorded = ("K_FIVE@KIND", Site(0x401000, 1, 5, "x86_64"))
    assert policy.ours_among((ENUM, "id-1"), [(recorded, "")]) == (False, None)  # shows nowhere: not its display
    assert policy.ours_among((ENUM, "id-1"), [(recorded, None)]) == (None, None)  # not known: may be its display


def test_every_refusal_of_a_binding_names_the_recorded_names_it_comes_from_and_the_remedy():
    """A refusal is written from where its binding comes from: the name itself, or the other names the record holds
    for an enumeration of the chosen one's name (a type-library one it does not import again)."""
    held = policy.record_binding("K_FIVE", "KIND", 5, 4, Equate("K_FIVE", 5, "K", "KIND", 4, "view", (), "id-1"))
    taken, why = policy.bound_enumeration(held, "K_FIVE", "KIND", FOUND, "id-2")
    assert why == "the record holds K_FIVE for another enumeration named KIND (remove K_FIVE first with Remove Equate...)"
    other = Equate("LIB_A", 5, "LIB_E", "LIB_E", 4, "typelib", (), "id-1")
    named = policy.record_binding("LIB_B", "LIB_E", 6, 4, None, [other], importing=True)
    assert named.names == ("LIB_A",) and named.holder("LIB_B") == "LIB_A"
    gone = policy.bound_enumeration(named, "LIB_B", "LIB_E", ABSENT, "", ABSENT)[1]
    assert gone == ("the enumeration the record holds LIB_A for (named LIB_E when it was recorded) is no longer in the "
                    "view, so LIB_B was not applied through it (remove LIB_A first with Remove Equate...)")
    assert "LIB_B for" not in gone  # the record never held LIB_B
    other_id = policy.bound_enumeration(named, "LIB_B", "LIB_E", FOUND, "id-9")[1]
    assert other_id.startswith("the record holds LIB_A for another enumeration named LIB_E, so LIB_B was not applied")
    several = [other, Equate("LIB_C", 7, "LIB_E", "LIB_E", 4, "typelib", (), "id-2"),
               Equate("LIB_D", 8, "LIB_E", "LIB_E", 4, "typelib", (), "id-2"),
               Equate("LIB_F", 9, "LIB_E", "LIB_E", 4, "typelib", (), "id-2")]
    split = policy.record_binding("LIB_B", "LIB_E", 6, 4, None, several, importing=True).conflict
    assert "LIB_A, LIB_C, LIB_D and 1 more for several enumerations named LIB_E" in split
    assert "remove the equates LIB_A, LIB_C, LIB_D and 1 more first with Remove Equate..." in split


# --------------------------------------------------------------------------- one unit for every count over the record


def test_a_site_of_the_first_format_stands_for_the_operand_of_every_function_of_its_architecture():
    legacy = Site(0x401000, 1, 5, "x86_64")
    functions = ((0x401000, "x86_64"), (0x400FF0, "x86_64"), (0x400F00, "thumb2"))
    assert policy.site_operands(legacy, functions, True) == (
        ((0x401000, 0x401000, 1, "x86_64"), (0x400FF0, 0x401000, 1, "x86_64")), True)
    assert policy.site_operands(legacy, ((0x400F00, "thumb2"),), True) == (((0x400F00, 0x401000, 1, "thumb2"),), True)
    assert policy.site_operands(legacy, (), True) == (((None, 0x401000, 1, "x86_64"),), True)  # no function there
    for functions_read, complete in ((functions, None), (None, True), (((None, "x86_64"),), True)):
        assert policy.site_operands(legacy, functions_read, complete) == (((None, 0x401000, 1, "x86_64"),), False)
    own = Site(0x401000, 1, 5, "x86_64", function=0x401000)
    assert policy.site_operands(own, None, None) == (((0x401000, 0x401000, 1, "x86_64"),), True)


def test_every_count_over_the_record_counts_operands_each_once():
    """One operand of one function counts once whatever raw values its displays key on, and a site of a format-1
    record counts once for each function it stands for, merged with that function's own sites; a site whose
    operands are not known counts once at most, and makes the count a lower bound, never more than there are."""
    a, b = (0x401000, 0x401000, 1, "x86_64"), (0x400FF0, 0x401000, 1, "x86_64")
    count, keys = policy.operand_count([((a, b), True), ((a,), True), ((a,), True)])
    assert count == Count(2, unit=policy.OPERAND) and keys == (a, b)
    unknown = (None, 0x401000, 1, "x86_64")
    count, keys = policy.operand_count([((a,), True), ((unknown,), False)])
    assert count.value == 1 and count.lower_bound and keys == (a,)  # it may be that very operand
    count, keys = policy.operand_count([((unknown,), False), (((None, 0x402000, 1, "x86_64"),), False)])
    assert count.value == 2 and count.lower_bound and count.unit == policy.OPERAND


# --------------------------------------------------------------------------- the counts of a Name Constant


def test_a_problem_line_counts_only_operands_that_were_kept():
    """Every count of Name Constant comes from the outcome of each operand: a problem kind counts an operand only when
    the operand is kept, so an operand one display of which was set is applied and in no problem line."""
    applied_twin = ("A", [policy.APPLIED, KEPT_UNREADABLE], {policy.DISPLAY_UNREAD}, False)
    kept = ("B", [KEPT_UNREADABLE], {policy.DISPLAY_UNREAD}, False)
    already = ("C", [ALREADY, ALREADY], set(), False)
    partial = ("D", [ALREADY], set(), True)
    long_and_kept = ("E", [KEPT_UNRECORDABLE, KEPT], {policy.LONG_TYPE_ID}, False)
    tally = policy.tally_operands([applied_twin, kept, already, partial, long_and_kept])
    assert tally.applied == ("A",) and tally.already == ("C",) and tally.kept == ("B", "D", "E")
    assert tally.problem(policy.DISPLAY_UNREAD) == ("B",) and tally.problem(policy.LONG_TYPE_ID) == ("E",)
    assert all(set(where) <= set(tally.kept) for _kind, where in tally.problems)
    assert tally.already_reasons == (policy.UNREAD_MAY_SHOW,)
    assert policy.tally_operands([already]).already_reasons == ()


@pytest.mark.parametrize("verdict_, read, kind", [
    (KEPT_UNREADABLE, OperandRead(None, None), policy.DISPLAY_UNREAD),
    (KEPT_UNREADABLE, OperandRead((0, ""), arch_known=False), policy.DISPLAY_UNREAD),
    (KEPT_UNREADABLE, OperandRead((ENUM, "x"), None), policy.OURS_UNKNOWN),
    (KEPT_UNREADABLE, OperandRead((ENUM, "x"), False, shows_name=None), policy.SHOWN_UNKNOWN),
    (KEPT_UNRECORDABLE, OperandRead((ENUM, "x" * 300)), policy.LONG_TYPE_ID),
    (policy.UNSPLIT, OperandRead((0, ""), unsplit=True), policy.NOT_SPLIT),
    (KEPT, OperandRead((HEX, "")), ""), (CHANGE, OperandRead((0, "")), ""), (ALREADY, OperandRead((0, "")), ""),
])
def test_each_kept_verdict_has_one_problem_kind(verdict_, read, kind):
    assert policy.problem_kind(verdict_, read) == kind
