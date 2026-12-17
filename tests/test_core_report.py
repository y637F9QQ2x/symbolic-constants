"""Markdown and plain-text reports: escaping, links and empty states."""

from __future__ import annotations

from symbolic_constants.core import report
from symbolic_constants.core.corpus import Family
from symbolic_constants.core.defines import parse_defines
from symbolic_constants.core.enumplan import EnumPlan
from symbolic_constants.core.rank import Candidate
from symbolic_constants.core.report import (ApplyOutcome, apply_report, apply_text, equates_table, equates_text,
                                            import_report, import_text, link, lookup_report, lookup_text, md_code,
                                            md_escape, remove_report)
from symbolic_constants.core.state import Equate, Site, State

FAMILY = Family("bundled:windows:HKEY", "HKEY", "keys", "windows", False, "bundled")


def test_code_spans():
    assert md_code("a`b\x01") == "`a'b\\x01`"
    assert md_code("a|b") == "`a|b`" and md_code("a|b", True) == "`a\\|b`"


def test_escaping_and_links():
    assert md_escape("a*b_[c](d)|e\n") == "a\\*b\\_\\[c\\]\\(d\\)\\|e\\x0a"
    assert md_escape("<script>") == "\\<script\\>" and md_escape("\x7f") == "\\x7f"
    assert link(0x401000) == "[0x401000](binaryninja://?expr=0x401000)"


def test_apply_report_lists_counts_and_sites():
    outcome = ApplyOutcome("HKEY_LOCAL_MACHINE", -2147483646, 8, "HKEY", "bundled", "This operand",
                           ("HKEY_DEFINES_64",), ("HKEY_DEFINES_64",), ((0x1000, 1),), ((0x2000, 0),), ((0x3000, 1),),
                           2, False, ("problem *x*",))
    markdown = apply_report(outcome, "Title [x]")
    assert "# Title \\[x\\]" in markdown and "`0xffffffff80000002`" in markdown
    assert "Enumerations: `HKEY_DEFINES_64`." in markdown
    assert "[0x1000](binaryninja://?expr=0x1000) operand 1" in markdown and "## Kept" in markdown
    assert "problem \\*x\\*" in markdown and outcome.changed
    text = apply_text(outcome)
    assert "1 applied, 1 already shown, 1 kept" in text and "2 not displayable" in text and "HKEY_DEFINES_64" in text


def test_apply_report_of_a_truncated_scan_and_long_lists():
    outcome = ApplyOutcome("X", 1, 4, "USER", "user", "program", truncated=True)
    assert "stopped at its limit" in apply_report(outcome, "t") and "narrow the scope" in apply_text(outcome)
    many = ApplyOutcome("X", 1, 4, "USER", "user", "program", applied=tuple((i, 0) for i in range(250)))
    assert "and 50 more" in apply_report(many, "t") and not ApplyOutcome("X", 1, 4, "U", "user", "s").changed


def test_equates_table():
    equate = Equate("HKEY_LOCAL_MACHINE", 0xFFFFFFFF80000002, "HKEY", "HKEY_DEFINES_64", 8, "bundled")
    state = State().with_applied(equate, [Site(0x1000 + i, 1, 0xFFFFFFFF80000002, "x86_64") for i in range(7)])
    key = state.equates[0].key
    markdown = equates_table(state, {key: 5}, "Equates", unreadable="bad *data*")
    assert "| HKEY\\_LOCAL\\_MACHINE | `0xffffffff80000002` | HKEY | `HKEY_DEFINES_64` | 7 | 5 |" in markdown
    assert markdown.count("binaryninja://?expr=") == report.FIRST_SITES and "bad \\*data\\*" in markdown
    assert "| ? |" in equates_table(state, {}, "Equates")
    assert "7 sites, 5 still shown" in equates_text(state, {key: 5})
    assert "No equates" in equates_table(State(), {}, "Equates") and "No equates" in equates_text(State(), {})


def test_lookup_report():
    found = [Candidate("HKEY_LOCAL_MACHINE", -2147483646, FAMILY, "bundled")]
    markdown = lookup_report(0x80000002, 4, found, "Look up", 3, ["note *one*"])
    assert "| HKEY\\_LOCAL\\_MACHINE | `0x80000002` | HKEY | bundled |" in markdown
    assert "2 more names are not listed" in markdown and "note \\*one\\*" in markdown
    assert "No known name" in lookup_report(5, 4, [], "Look up", 0)
    assert lookup_text(5, 4, []) == "0x5: no known name"
    assert lookup_text(0x80000002, 4, found) == "0x80000002: HKEY_LOCAL_MACHINE [HKEY; bundled]"


def test_import_report():
    raw = b"#define A_ONE 1\n#define A_TWO 2\n#define BAD (1/0)\n#define X 1\n#define X 2\n"
    define_set = parse_defines(raw, "LP64")
    plans = [EnumPlan("A_DEFINES_32", 4, (("A_ONE", 1), ("A_TWO", 2)), (("A_ONE", 1), ("A_TWO", 2)), True)]
    plans += [EnumPlan(f"P{i}_DEFINES_32", 4, (("Q", 1),), (), False) for i in range(report.MAX_LISTED + 1)]
    markdown = import_report(define_set, plans, "my*header.h", "Import")
    assert "Header: `my*header.h` (5 lines, 4 macro definitions)." in markdown
    assert "| `A_DEFINES_32` | 2 | 2 | yes |" in markdown
    assert "division by zero" in markdown and "BAD (division by zero)" in markdown
    assert "1 names were defined again" in markdown and ": X." in markdown and "and 2 more" in markdown
    text = import_text(define_set, plans, "h.h")
    assert "3 constants in 2 families, 1 enumerations created or extended; skipped division by zero: 1" in text
    empty = parse_defines(b"int x;\n", "LP64")
    assert "No integer #define was found" in import_report(empty, (), "e.h", "Import")
    assert "no integer #define found" in import_text(empty, (), "e.h")


def test_remove_report():
    markdown, text = remove_report("NAME_X", 3, 1, "Removed")
    assert "NAME\\_X" in markdown and "restored the previous display at 3 operands; 1 recorded" in text
