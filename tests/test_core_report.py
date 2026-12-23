"""Markdown and plain-text reports: escaping, links and empty states."""

from __future__ import annotations

import pytest

from symbolic_constants.core import report
from symbolic_constants.core.corpus import Family
from symbolic_constants.core.counts import at_least, exactly, not_counted
from symbolic_constants.core.defines import parse_defines
from symbolic_constants.core.enumplan import EnumChange, EnumPlan
from symbolic_constants.core.rank import Candidate
from symbolic_constants.core.report import (ApplyOutcome, apply_report, apply_text, capped, equates_table, equates_text,
                                            import_report, import_text, limit, link, lookup_report, lookup_text,
                                            md_code, md_escape, remove_report, remove_title)
from symbolic_constants.core.state import Equate, Site, State

FAMILY = Family("bundled:windows:HKEY", "HKEY", "keys", "windows", False, "bundled")


def test_code_spans():
    assert md_code("a`b\x01") == "`a'b\\x01`"
    assert md_code("a|b") == "`a|b`" and md_code("a|b", True) == "`a\\|b`"


def test_escaping_and_links():
    assert md_escape("a*b_[c](d)|e\n") == "a\\*b\\_\\[c\\]\\(d\\)\\|e\\x0a"
    assert md_escape("<script>") == "\\<script\\>" and md_escape("\x7f") == "\\x7f"
    assert link(0x401000) == "[0x401000](binaryninja://?expr=0x401000)"


def test_every_cut_list_says_how_many_it_leaves_out_and_limits_have_their_own_writer():
    assert capped(["a", "b", "c"], 2, "problem") == (["a", "b"], "and 1 more problem")
    assert capped(["a", "b", "c", "d"], 2, "family", "families") == (["a", "b"], "and 2 more families")
    assert capped(["a"], 2, "x") == (["a"], "")
    assert limit(32768) == "32,768" and limit(4) == "4"
    with pytest.raises(TypeError):
        limit(True)


def test_a_cut_list_counts_what_it_leaves_out_from_the_total_it_stands_for():
    """A list that is itself a cut of more (the first examples a header gave) says how many the others are, from the
    total it stands for: a lower bound total makes the number left out one too, even when every item is shown."""
    assert capped(["a", "b"], 5, "name", total=exactly(7)) == (["a", "b"], "and 5 more names")
    assert capped(["a", "b"], 5, "name", total=at_least(26, "unknown")) == (["a", "b"], "and at least 24 more names")
    assert capped(["a", "b"], 5, "name", total=at_least(2, "unknown")) == (["a", "b"], "and at least 0 more names")
    assert capped(["a", "b", "c"], 1, "name", total=exactly(3)) == (["a"], "and 2 more names")
    assert capped(["a"], 1, "name", total=exactly(2)) == (["a"], "and 1 more name")
    assert capped(["a"], 1, "name", total=not_counted("x"))[1].startswith("and more names")
    with pytest.raises(TypeError):
        capped(["a"], 1, "name", total=3)


def test_the_cut_lists_of_an_import_say_how_many_they_leave_out_in_both_renderings():
    """25 names defined twice with another value and one whose later definition cannot be evaluated: the report
    lists the first 20 and says at least 5 more, in Markdown and in the plain text alike."""
    lines = [f"#define BAR_N{i} {value}" for i in range(25) for value in (1, 2)]
    lines += ["#define BAR_U 1", "#define BAR_U UNKNOWN_THING"]
    define_set = parse_defines(("\n".join(lines) + "\n").encode(), "LLP64")
    assert define_set.conflicts == 25 and define_set.conflicts_unknown == 1
    plans = [EnumPlan("BAR_DEFINES_32", 4, (("BAR_N0", 1),), True)]
    markdown = import_report(define_set, plans, "x.h", "Import")
    text = import_text(define_set, plans, "x.h")
    assert "at least 25 names were defined again" in markdown and "BAR\\_N19, and at least 5 more names." in markdown
    assert "at least 25 names defined again" in text and "BAR_N19, and at least 5 more names" in text
    assert "BAR_N20" not in text  # the rest is counted, not listed
    exact = parse_defines(b"#define X_A 1\n#define X_A 2\n", "LLP64")
    assert ": X\\_A." in import_report(exact, [], "x.h", "Import") and "more" not in import_text(exact, [], "x.h")


def test_the_examples_of_an_import_say_how_many_skipped_definitions_they_leave_out():
    raw = "".join(f"#define BAD_{i} (1/0)\n" for i in range(30)).encode()
    define_set = parse_defines(raw, "LLP64")
    assert len(define_set.unresolved_examples) == 20 and define_set.unresolved_total == 30
    assert "BAD\\_19 (division by zero), and 10 more definitions." in import_report(define_set, [], "x.h", "Import")


def test_the_definitions_of_a_header_are_its_define_directives():
    """A name defined again counts again, and an #undef takes no definition away: the header holds 4 of them."""
    define_set = parse_defines(b"#define BAZ_A 1\n#define BAZ_A 2\n#define BAZ_B 3\n#undef BAZ_B\n#define BAZ_C 4\n",
                               "LLP64")
    assert define_set.definitions == 4 and define_set.definitions_count == exactly(4)
    assert "(5 lines, 4 macro definitions)" in import_report(define_set, [], "x.h", "Import")
    long_line = b"#define LONG_A " + b"1" * (70 * 1024) + b"\n#define LONG_B 2\n"
    capped_set = parse_defines(long_line, "LLP64")
    # the long line is not read, but its first bytes show a #define: it counts, and the count stays a lower bound
    assert capped_set.definitions == 2 and capped_set.definitions_count.lower_bound
    assert "at least 2 macro definitions)" in import_report(capped_set, [], "x.h", "Import")


def test_apply_report_lists_counts_and_sites():
    outcome = ApplyOutcome("HKEY_LOCAL_MACHINE", -2147483646, 8, "HKEY", "bundled", "This operand",
                           ("HKEY_DEFINES_64",), ("HKEY_DEFINES_64",), ((0x1000, 1, 0x1000),), ((0x2000, 0, 0x2000),),
                           ((0x3000, 1, 0x3000),), exactly(2), False, ("problem *x*",))
    markdown = apply_report(outcome, "Title [x]")
    assert "# Title \\[x\\]" in markdown and "`0xffffffff80000002`" in markdown
    assert "Enumerations: `HKEY_DEFINES_64`." in markdown
    assert "[0x1000](binaryninja://?expr=0x1000) operand 1" in markdown and "## Kept" in markdown
    assert "problem \\*x\\*" in markdown and outcome.changed
    assert "(function" not in markdown  # an operand one function holds needs no function named
    text = apply_text(outcome)
    assert "1 applied, 1 already shown, 1 kept" in text and "2 not displayable at the cursor's line" in text
    assert "HKEY_DEFINES_64" in text


def test_an_operand_two_functions_hold_is_listed_for_each():
    outcome = ApplyOutcome("X", 1, 4, "USER", "user", "s", applied=((0x401000, 1, 0x401000), (0x401000, 1, 0x400FF0)))
    markdown = apply_report(outcome, "t")
    assert "| Operands now showing the name | 2 |" in markdown
    assert "(function [0x401000]" in markdown and "(function [0x400ff0]" in markdown


def test_apply_report_says_at_least_when_the_not_displayable_count_is_a_lower_bound():
    exact = ApplyOutcome("X", 1, 4, "USER", "user", "s", not_displayable=exactly(7))
    assert exact.not_displayable_text == "7" and "at least" not in apply_text(exact)
    assert "| 7 |" in apply_report(exact, "t") and "limits" not in apply_report(exact, "t")
    capped_count = ApplyOutcome("X", 1, 4, "USER", "user", "s", not_displayable=at_least(32768, "the IL was cut"))
    assert capped_count.not_displayable_text == "at least 32768"
    assert "at least 32768 not displayable at the cursor's line" in apply_text(capped_count)
    markdown = apply_report(capped_count, "t")
    assert "| at least 32768 |" in markdown and "read only up to its limits" in markdown
    assert "or a part of it could not be read" in markdown  # the other reason a count is a lower bound
    assert "could not be read" not in apply_report(exact, "t")


def test_a_count_the_command_did_not_take_is_never_printed_as_zero():
    """Name Constant in Selection never reads the IL at a cursor: its outcome has no not displayable count."""
    outcome = ApplyOutcome("X", 1, 4, "USER", "user", "Every matching operand in the selection",
                           applied=((0x1000, 1, 0x1000),))
    assert not outcome.not_displayable_count.counted
    assert "not displayable" not in apply_report(outcome, "t") and "not displayable" not in apply_text(outcome)
    with pytest.raises(TypeError):
        ApplyOutcome("X", 1, 4, "USER", "user", "s", not_displayable=0)


def test_apply_report_says_at_least_when_the_already_count_is_a_lower_bound():
    """An operand whose state could not be read may show the name: the already count is then a lower bound."""
    exact = ApplyOutcome("X", 1, 4, "USER", "user", "s", already=((0x1000, 1, 0x1000),), kept=((0x2000, 1, 0x2000),))
    assert exact.already_text == "1" and "| Already showing it | 1 |" in apply_report(exact, "t")
    assert "1 already shown, 1 kept" in apply_text(exact) and "at least" not in apply_text(exact)
    lower = ApplyOutcome("X", 1, 4, "USER", "user", "s", already=((0x1000, 1, 0x1000),), kept=((0x2000, 1, 0x2000),),
                         already_reasons=("an operand whose state could not be read may show the name",))
    assert lower.already_text == "at least 1" and "| Already showing it | at least 1 |" in apply_report(lower, "t")
    assert "at least 1 already shown, 1 kept" in apply_text(lower)


def test_a_scope_that_was_not_read_in_full_makes_already_and_kept_lower_bounds():
    """Operands in a part of the scope that could not be read were not found: whether they show the name or keep
    another display is unknown, so both counts read "at least"."""
    outcome = ApplyOutcome("X", 1, 4, "USER", "user", "program", applied=((0x1000, 1, 0x1000),))
    assert outcome.with_scope(()) == outcome
    gapped = outcome.with_scope(("1 function could not be read",), "1 function could not be read, so ...")
    assert gapped.already_text == "at least 0" and report.render(gapped.kept_count) == "at least 0"
    assert report.render(gapped.applied_count) == "1"  # what the command changed is known
    assert gapped.errors[-1].startswith("1 function could not be read")
    markdown = apply_report(gapped, "t")
    assert "| Already showing it | at least 0 |" in markdown and "| at least 0 |" in markdown.split("Kept unchanged")[1]
    assert "1 applied, at least 0 already shown, at least 0 kept" in apply_text(gapped)


def test_apply_report_of_a_truncated_scan_and_long_lists():
    outcome = ApplyOutcome("X", 1, 4, "USER", "user", "program", truncated=True)
    assert "stopped at its limit" in apply_report(outcome, "t") and "narrow the scope" in apply_text(outcome)
    many = ApplyOutcome("X", 1, 4, "USER", "user", "program", applied=tuple((i, 0, i) for i in range(250)))
    assert "and 50 more operands" in apply_report(many, "t") and not ApplyOutcome("X", 1, 4, "U", "user", "s").changed


def test_equates_table():
    equate = Equate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, "HKEY", "HKEY_DEFINES_64", 8, "bundled")
    state = State().with_applied(equate, [Site(0x1000 + i, 1, 0xFFFFFFFF80000002, "x86_64", 0, "", 0x1000)
                                          for i in range(7)])
    key = state.equates[0].key
    markdown = equates_table(state, {key: exactly(5)}, "Equates", unreadable="bad *data*")
    assert "| Name | Value | Family | Enumeration | Recorded operands | Still shown | First addresses |" in markdown
    assert "| HKEY\\_LOCAL\\_MACHINE | `0xffffffff80000002` | HKEY | `HKEY_DEFINES_64` | 7 | 5 |" in markdown
    assert markdown.count("binaryninja://?expr=") == report.FIRST_SITES and "bad \\*data\\*" in markdown
    assert "| ? |" in equates_table(state, {}, "Equates")
    assert "7 operands, 5 still shown" in equates_text(state, {key: exactly(5)})
    assert "No equates" in equates_table(State(), {}, "Equates") and "No equates" in equates_text(State(), {})
    # an enumeration renamed since (its type id, which the displays point to, stays): named as it is now
    renamed = {key: "REGISTRY_ROOTS"}
    assert "| `REGISTRY_ROOTS` (recorded as `HKEY_DEFINES_64`) | 7 | 5 |" in equates_table(
        state, {key: exactly(5)}, "Equates", renamed=renamed)
    assert "[HKEY; REGISTRY_ROOTS (recorded as HKEY_DEFINES_64)] 7 operands, 5 still shown" in equates_text(
        state, {key: exactly(5)}, renamed=renamed)


def test_every_count_of_the_equates_table_is_one_of_operands():
    """The one unit of every count over the record: an operand of one function, whatever raw values its displays key
    on; a site of a format-1 record stands for the operand of every function at its address, so without a listing
    of them it counts once, as a lower bound.  A count the caller took over the view is printed as it is, and one of
    another unit is refused, in both renderings."""
    equate = Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled")
    twins = State().with_applied(equate, [Site(0x1000, 1, 0x80000002, "x86_64", 0, "", 0x1000),
                                          Site(0x1000, 1, 0xFFFFFFFF80000002, "x86_64", 0, "", 0x1000)])
    key = twins.equates[0].key
    assert "| 1 | 1 | [0x1000]" in equates_table(twins, {key: exactly(1)}, "E")  # two displays, one operand
    assert "1 operand, 1 still shown" in equates_text(twins, {key: exactly(1)})
    shared = State().with_applied(equate, [Site(0x1000, 1, 0x80000002, "x86_64", 0, "", 0x1000),
                                           Site(0x1000, 1, 0x80000002, "x86_64", 0, "", 0x0FF0)])
    markdown = equates_table(shared, {key: exactly(2)}, "E")
    assert "| 2 | 2 |" in markdown and markdown.count("binaryninja://?expr=0x1000") == 1  # each address linked once
    legacy = State().with_applied(equate, [Site(0x1000, 1, 0x80000002, "x86_64")])
    assert "| at least 1 | 1 |" in equates_table(legacy, {key: exactly(1)}, "E")
    assert "at least 1 operand, 1 still shown" in equates_text(legacy, {key: exactly(1)})
    assert "so it counts once" in equates_table(legacy, {key: exactly(1)}, "E")
    counted = {key: exactly(2).of("operand")}
    assert "| 2 | 2 |" in equates_table(legacy, {key: exactly(2)}, "E", recorded=counted)
    assert "2 operands, 2 still shown" in equates_text(legacy, {key: exactly(2)}, recorded=counted)
    wrong = {key: exactly(2).of("site")}
    with pytest.raises(ValueError):
        equates_table(legacy, {key: exactly(2)}, "E", recorded=wrong)
    with pytest.raises(ValueError):
        equates_text(legacy, {key: exactly(2)}, recorded=wrong)
    with pytest.raises(ValueError):
        equates_table(legacy, wrong, "E")
    with pytest.raises(ValueError):
        equates_text(legacy, wrong)


@pytest.mark.parametrize("extra, note", [(0, None), (1, "| and 1 more equate, not listed |"),
                                         (3, "| and 3 more equates, not listed |")])
def test_the_equates_table_says_how_many_equates_it_leaves_out(extra, note):
    state = State(equates=tuple(Equate(f"N{index:05d}", index, "F", "F_DEFINES_32", 4, "user",
                                       (Site(0x1000 + index, 1, index, "x86_64"),))
                                for index in range(report.MAX_TABLE_ROWS + extra)))
    markdown = equates_table(state, {}, "Equates")
    assert markdown.count("| `F_DEFINES_32` |") == report.MAX_TABLE_ROWS
    assert ("more equate" in markdown) is (note is not None) and (note is None or note in markdown)
    assert len(equates_text(state, {}).splitlines()) == report.MAX_TABLE_ROWS + extra  # the plain text lists all


def test_lookup_report():
    found = [Candidate("HKEY_LOCAL_MACHINE", -2147483646, FAMILY, "bundled")]
    markdown = lookup_report(0x80000002, 4, found, "Look up", 3, ["note *one*"])
    assert "| HKEY\\_LOCAL\\_MACHINE | `0x80000002` | HKEY | bundled |" in markdown
    assert "2 more names are not listed" in markdown and "note \\*one\\*" in markdown
    assert "No known name" in lookup_report(5, 4, [], "Look up", 0)
    assert lookup_text(5, 4, []) == "0x5: no known name"
    assert lookup_text(0x80000002, 4, found) == "0x80000002: HKEY_LOCAL_MACHINE [HKEY; bundled]"


def test_lookup_lists_decompositions_as_information_and_counts_the_ones_it_cuts():
    flags = Family("bundled:linux:PROT", "PROT", "prot", "linux", True, "bundled")
    one = Candidate("PROT_READ|PROT_WRITE", 3, flags, "bundled", ("PROT_READ", "PROT_WRITE"))
    found = [Candidate("HKEY_LOCAL_MACHINE", -2147483646, FAMILY, "bundled")]
    markdown = lookup_report(3, 4, found, "Look up", 1, (), [one])
    assert "- a decomposition: `PROT_READ|PROT_WRITE` (PROT; bundled)" in markdown
    assert "not necessarily the only one" in markdown and "more decomposition" not in markdown
    assert lookup_text(3, 4, [], 0, (), [one]) == (
        "0x3: no known name; a decomposition: PROT_READ|PROT_WRITE [PROT; bundled]")
    many = [one] * (report.MAX_DECOMPOSITIONS + 2)
    markdown = lookup_report(3, 4, [], "Look up", 0, (), many)
    assert markdown.count("a decomposition:") == report.MAX_DECOMPOSITIONS and "and 2 more decompositions" in markdown
    text = lookup_text(3, 4, [], 0, ["note"], many)
    assert text.count("a decomposition:") == report.MAX_DECOMPOSITIONS
    assert text.endswith("; and 2 more decompositions; note")
    assert lookup_report(3, 4, found, "t", 1) == lookup_report(3, 4, found, "t", 1, (), ())  # none: unchanged


def test_lookup_names_a_mixed_flag_family_it_did_not_decompose():
    note = report.mixed_family_note("CRYPT", "its members are several unrelated flag sets")
    assert note == "The flag family CRYPT is not decomposed: its members are several unrelated flag sets."
    assert md_escape(note) in lookup_report(3, 4, [], "Look up", 0, (), (), [note])
    assert lookup_text(3, 4, [], 0, (), (), [note]) == f"0x3: no known name; {note}"


def test_lookup_names_the_flag_families_it_did_not_decompose():
    note = report.undecomposed_note("CRYPT", 5000, 4096)
    assert note == "The flag family CRYPT has 5,000 members, over the limit of 4,096: not decomposed."
    markdown = lookup_report(3, 4, [], "Look up", 0, (), (), [note])
    assert "The flag family CRYPT has 5,000 members, over the limit of 4,096: not decomposed\\." in markdown
    text = lookup_text(3, 4, [], 0, ["note"], (), [note])
    assert text == f"0x3: no name was found in what could be searched; {note}; note"
    assert lookup_text(3, 4, [], 0) == lookup_text(3, 4, [], 0, (), (), ())  # none: unchanged


def test_import_report():
    raw = b"#define A_ONE 1\n#define A_TWO 2\n#define BAD (1/0)\n#define X 1\n#define X 2\n"
    define_set = parse_defines(raw, "LP64")
    plans = [EnumPlan("A_DEFINES_32", 4, (("A_ONE", 1), ("A_TWO", 2)), True)]
    plans += [EnumPlan(f"P{i}_DEFINES_32", 4, (), False, existing=1) for i in range(report.MAX_LISTED + 1)]
    changes = {"A_DEFINES_32": EnumChange("id-a", 2, True, (("A_ONE", 1), ("A_TWO", 2)))}
    markdown = import_report(define_set, plans, "my*header.h", "Import", changes=changes)
    assert "Header: `my*header.h` (5 lines, 5 macro definitions)." in markdown  # X is defined twice
    assert "| `A_DEFINES_32` | 2 | 2 | yes |" in markdown and "| `P0_DEFINES_32` | 1 | 0 | no |" in markdown
    assert "division by zero" in markdown and "BAD (division by zero)" in markdown
    assert "1 name was defined again" in markdown and ": X." in markdown and "and 2 more enumerations" in markdown
    text = import_text(define_set, plans, "h.h", changes=changes)
    assert "3 constants in 2 families, 1 enumeration created or extended; skipped division by zero: 1" in text
    assert "1 name defined again with another value (the first definition was kept): X" in text
    empty = parse_defines(b"int x;\n", "LP64")
    assert "No integer #define was found" in import_report(empty, (), "e.h", "Import")
    assert "no integer #define found" in import_text(empty, (), "e.h")


def test_what_an_import_created_or_extended_comes_from_what_was_done_never_from_the_plan():
    """The enumeration planned for extension held the planned member already when it was changed (the user added it
    while the command ran): nothing was added to it, so it is neither counted nor shown as extended."""
    define_set = parse_defines(b"#define MY_NEW 8\n#define NET_ONE 1\n", "LLP64")
    plans = [EnumPlan("MY_DEFINES_32", 4, (("MY_NEW", 8),), False, existing=1),
             EnumPlan("NET_DEFINES_32", 4, (("NET_ONE", 1),), True)]
    changes = {"MY_DEFINES_32": EnumChange("id-my", 2), "NET_DEFINES_32": EnumChange("id-net", 1, True,
                                                                                      (("NET_ONE", 1),))}
    markdown = import_report(define_set, plans, "x.h", "Import", changes=changes)
    assert "1 enumeration created or extended" in markdown
    assert "| `MY_DEFINES_32` | 2 | 0 | no |" in markdown and "| `NET_DEFINES_32` | 1 | 1 | yes |" in markdown
    assert "1 enumeration created or extended" in import_text(define_set, plans, "x.h", changes=changes)
    assert "0 enumerations created or extended" in import_text(define_set, plans, "x.h")  # nothing done: nothing said


def test_the_import_counts_are_lower_bounds_when_a_definition_could_not_be_evaluated_in_full():
    define_set = parse_defines(b"#define WIDE_ALL (~0UL)\n#define A_ONE 1\n", ("LP64", "LLP64"))
    plans = [EnumPlan("A_DEFINES_32", 4, (("A_ONE", 1),), True)]
    changes = {"A_DEFINES_32": EnumChange("id-a", 1, True, (("A_ONE", 1),))}
    markdown = import_report(define_set, plans, "w.h", "Import", changes=changes)
    assert "at least 1 integer constant in at least 1 family; 1 enumeration created or extended." in markdown
    text = import_text(define_set, plans, "w.h", changes=changes)
    assert "at least 1 constant in at least 1 family" in text
    named = parse_defines(b"#define FOO_" + b"L" * 200 + b" 1\n#define FOO_SHORT 2\n", "LLP64")
    assert named.uncounted and "at least 1 constant in at least 1 family" in import_text(named, [], "n.h")


def test_remove_report():
    title, markdown, text = remove_report("NAME_X", exactly(3), exactly(1), "Menu")
    assert title == "Menu: removed NAME_X" and markdown.startswith("# Menu: removed NAME\\_X\n")
    assert "NAME\\_X" in markdown and "restored the previous display at 3 operands; 1 operand no longer showed" in text
    assert remove_title("Menu", "N", True) == "Menu: removed N"
    assert remove_title("Menu", "N", False) == "Menu: N stays recorded"


def test_the_equates_table_says_at_least_where_a_display_could_not_be_read():
    equate = Equate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, "HKEY", "HKEY_DEFINES_64", 8, "bundled")
    state = State().with_applied(equate, [Site(0x1000 + i, 1, 0xFFFFFFFF80000002, "x86_64", 0, "", 0x1000)
                                          for i in range(7)])
    key = state.equates[0].key
    unknown = {key: at_least(5, "2 operands could not be told")}
    markdown = equates_table(state, unknown, "Equates")
    assert "| 7 | at least 5 |" in markdown and "so they may show the name too" in markdown
    assert "now holds the value under another name too" in markdown  # an alias makes the shown member unknown
    assert "whose enumeration's type id could not be told" in markdown  # a format-1 record whose displays do not tell
    assert "under no other name, so the operand shows the name" in markdown
    assert "7 operands, at least 5 still shown" in equates_text(state, unknown)
    exact = equates_table(state, {key: exactly(5)}, "Equates")
    assert "| 7 | 5 |" in exact and "at least" not in exact and "at least" not in equates_text(state, {key: exactly(5)})
    assert "| ? |" in equates_table(state, {}, "Equates")  # not checked at all: unknown


def test_remove_report_counts_the_sites_it_could_not_read():
    """Operands that could not be told (an unreadable display, or which functions hold them could not be read) keep
    the equate recorded, so neither the title nor the text says it was removed; every count is one of operands, and
    the retry advice is given only for a read that failed."""
    title, markdown, text = remove_report("NAME_X", exactly(3), exactly(1), "Menu", exactly(2), removed=False,
                                          retry=True)
    assert title == "Menu: NAME_X stays recorded" and "removed" not in title
    assert markdown.startswith("# Menu: NAME\\_X stays recorded\n")
    assert "restored the previous display at 3 operands; 1 operand no longer showed it" in text
    assert text.startswith("The equate NAME_X stays recorded:") and "Removed the equate" not in text
    assert ("Whether 2 operands still show it could not be told (their display or the functions holding them "
            "could not be read), so they stay recorded; run Remove Equate... again to retry them.") in text
    assert "could not be read" in markdown and "could not be read" not in remove_report(
        "N", exactly(1), exactly(0), "R")[2]
    assert remove_report("N", exactly(1), exactly(0), "R")[2].startswith("Removed the equate N:")
    assert "at 1 operand;" in remove_report("N", exactly(1), exactly(0), "R")[2]
    # one operand is one operand: the sentences agree with the count
    assert "1 operand no longer showed it and was left as it is." in text
    assert "0 operands no longer showed it and were left as they are." in remove_report(
        "N", exactly(1), exactly(0), "R")[2]
    one = remove_report("N", exactly(0), exactly(0), "R", exactly(1), removed=False, retry=True)[2]
    assert ("Whether 1 operand still shows it could not be told (its display or the functions holding it could "
            "not be read), so it stays recorded; run Remove Equate... again to retry it.") in one
    # what the view holds (two enumerations show the name): a retry cannot change it, so it is not advised
    why = ("the type id of its enumeration E could not be told (its operands show the name through 2 enumerations)",)
    stuck_title, _stuck_markdown, stuck = remove_report("N", exactly(0), at_least(0, why[0]), "R", exactly(2), why,
                                                        removed=False, retry=False)
    assert stuck_title == "R: N stays recorded" and "run Remove Equate" not in stuck and "retry" not in stuck
    assert stuck.endswith(f"Whether 2 operands still show it could not be told ({why[0]}), so they stay recorded.")
    assert "at least 0 operands no longer showed it" in stuck
    # a count of another unit is never written as one of operands
    for restored, left, unknown in ((exactly(1).of("site"), exactly(0), exactly(0)),
                                    (exactly(1), exactly(0).of("site"), exactly(0)),
                                    (exactly(1), exactly(0), exactly(1).of("site"))):
        with pytest.raises(ValueError):
            remove_report("N", restored, left, "R", unknown, removed=False)


# --------------------------------------------------------------------------- unknowns are never stated as facts


def test_a_truncated_outcome_counts_no_operand_but_keeps_its_other_counts_and_problems():
    outcome = ApplyOutcome("X", 1, 4, "USER", "user", "program", not_displayable=at_least(3, "cut"), truncated=True,
                           errors=("1 function could not be read, so matching operands there were not found",))
    assert not outcome.already_count.counted and not outcome.kept_count.counted
    assert outcome.already_text == "not counted"
    markdown = apply_report(outcome, "t")
    assert "| Already showing it |" not in markdown and "| Kept unchanged" not in markdown
    assert "| Operands now showing the name | 0 |" in markdown and "(not displayable) | at least 3 |" in markdown
    assert "1 function could not be read" in markdown and "were not counted" in markdown
    text = apply_text(outcome)
    assert "narrow the scope" in text and "at least 3 not displayable" in text and "1 function could not" in text
    assert "already shown" not in text and " kept " not in text


def test_the_problems_beyond_the_listed_ones_are_counted():
    outcome = ApplyOutcome("X", 1, 4, "USER", "user", "s", errors=tuple(f"p{i}" for i in range(report.MAX_LISTED + 3)))
    assert "and 3 more problems" in apply_report(outcome, "t")
    assert f"p{report.MAX_LISTED + 2}" in apply_text(outcome)  # the plain text lists every one


def test_a_lookup_with_notes_never_says_that_no_name_has_the_value():
    notes = ["The bundled constants could not be loaded (OSError: gone), so their names are not listed."]
    markdown = lookup_report(5, 4, [], "Look up", 0, notes)
    assert "No known name" not in markdown and "No name of this value was found in what could be searched" in markdown
    assert "could not be loaded" in markdown
    assert lookup_text(5, 4, [], 0, notes) == ("0x5: no name was found in what could be searched; " + notes[0])
    found = [Candidate("HKEY_LOCAL_MACHINE", -2147483646, FAMILY, "bundled")]
    assert "at least 2 more names are not listed" in lookup_report(0x80000002, 4, found, "t", 3, notes)
    text = lookup_text(0x80000002, 4, found, 3)
    assert text == "0x80000002: HKEY_LOCAL_MACHINE [HKEY; bundled]; 2 more names are not listed (setting Names listed)"


def test_an_unreadable_record_is_never_reported_as_no_equates():
    markdown = equates_table(State(), {}, "Equates", unreadable="Binary Ninja could not give them")
    assert "The stored equates cannot be read: Binary Ninja could not give them" in markdown
    assert "No equates are recorded" not in markdown
    text = equates_text(State(), {}, unreadable="Binary Ninja could not give them")
    assert text == "The stored equates cannot be read: Binary Ninja could not give them"
    equate = Equate("HKEY_LOCAL_MACHINE", 0x80000002, "HKEY", "HKEY_DEFINES_32", 4, "bundled")
    state = State().with_applied(equate, [Site(0x1000, 1, 0x80000002, "x86_64", 0, "", 0x1000)])
    key = state.equates[0].key
    note = "The recorded operands could not be checked: the image base of the view could not be read."
    markdown = equates_table(state, {key: at_least(0, "not checked")}, "Equates", notes=[note])
    assert "| 1 | at least 0 |" in markdown and "could not be checked" in markdown
    assert equates_text(state, {key: at_least(0, "not checked")}, notes=[note]).splitlines() == [
        "HKEY_LOCAL_MACHINE = 0x80000002 [HKEY; HKEY_DEFINES_32] 1 operand, at least 0 still shown", note]
    # a site of a format-1 record names no function: without a listing of the functions there it counts once, as a
    # lower bound (it stands for the operand of every function at its address)
    legacy = State().with_applied(equate, [Site(0x1000, 1, 0x80000002, "x86_64")])
    assert "| at least 1 | at least 0 |" in equates_table(legacy, {key: at_least(0, "not checked")}, "Equates")
    assert equates_text(legacy, {key: at_least(0, "not checked")}).splitlines() == [
        "HKEY_LOCAL_MACHINE = 0x80000002 [HKEY; HKEY_DEFINES_32] at least 1 operand, at least 0 still shown"]


def test_the_import_report_lists_its_problems_and_the_names_it_passed_over():
    define_set = parse_defines(b"#define A_ONE 1\n", "LP64")
    plan = EnumPlan("A_DEFINES_32_2", 4, (("A_ONE", 1),), True, ("A_DEFINES_32 could not be read (busy)",))
    problems = ["the data model of the view could not be read (busy), so a definition whose value depends on it was "
                "skipped"]
    markdown = import_report(define_set, [plan], "a.h", "Import", problems)
    assert "## Names passed over" in markdown and md_escape("A_DEFINES_32 could not be read") in markdown
    assert "## Problems" in markdown and "whose value depends on it was skipped" in markdown
    assert import_text(define_set, [plan], "a.h", problems).endswith("whose value depends on it was skipped.")


def test_the_import_report_counts_the_names_passed_over_beyond_the_listed_ones():
    define_set = parse_defines(b"#define A_ONE 1\n", "LP64")
    plans = [EnumPlan(f"A{index}_DEFINES_32_2", 4, (("A_ONE", 1),), True,
                      (f"A{index}_DEFINES_32 is signed",)) for index in range(report.MAX_LISTED + 2)]
    markdown = import_report(define_set, plans, "a.h", "Import")
    assert "- and 2 more enumerations\n" in markdown and markdown.count("is signed") == report.MAX_LISTED


def test_the_import_report_says_how_many_problems_it_leaves_out():
    define_set = parse_defines(b"#define A_ONE 1\n", "LP64")
    problems = [f"problem {index}" for index in range(report.MAX_LISTED + 5)]
    markdown = import_report(define_set, [], "a.h", "Import", problems)
    assert markdown.count("- problem ") == report.MAX_LISTED
    assert "- and 5 more problems (the plain-text report lists them)" in markdown
    assert f"problem {report.MAX_LISTED + 4}" in import_text(define_set, [], "a.h", problems)
