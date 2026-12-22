"""Counts: exact, a lower bound or not counted, built from what could be told."""

from __future__ import annotations

import pytest

from symbolic_constants.core.counts import Count, Tally, at_least, count_of, exactly, not_counted
from symbolic_constants.core.report import render


def test_the_three_kinds_and_their_text():
    assert render(exactly(3)) == "3" and exactly(3).is_exact and exactly(3).counted
    bound = at_least(2, "a display could not be read")
    assert render(bound) == "at least 2" and bound.lower_bound and not bound.is_exact
    assert bound.reasons == ("a display could not be read",)
    gone = not_counted("the scan stopped")
    assert render(gone) == "not counted" and not gone.counted and not gone.is_exact
    assert render(exactly(1), "operand") == "1 operand" and render(exactly(0), "operand") == "0 operands"
    assert render(at_least(2, "r"), "operand", "operands") == "at least 2 operands"
    assert render(not_counted(), "operand") == "operands not counted"
    assert render(exactly(2), "entry", "entries") == "2 entries"


def test_render_takes_only_counts():
    with pytest.raises(TypeError):
        render(3)  # a bare number cannot say whether it is exact


def test_a_lower_bound_says_why():
    with pytest.raises(ValueError):
        at_least(1)
    with pytest.raises(ValueError):
        Count(None, True)  # a count that was not taken is no lower bound
    with pytest.raises(ValueError):
        Count(-1)
    with pytest.raises(ValueError):
        Count(True)
    with pytest.raises(TypeError):
        Count(1, "yes")
    with pytest.raises(TypeError):
        Count(1, True, (5,))


def test_count_of_and_bounded():
    assert count_of(4, ()) == exactly(4)
    assert count_of(4, ["a", "", "a", "b"]) == Count(4, True, ("a", "b"))  # empty and repeated reasons are dropped
    assert exactly(4).bounded() == exactly(4)
    assert exactly(4).bounded("r") == at_least(4, "r")
    assert not_counted("x").bounded("r") == not_counted("x")


def test_sums_keep_the_bound():
    assert exactly(1) + exactly(2) == exactly(3)
    assert (exactly(1) + at_least(2, "r")) == at_least(3, "r")
    assert (exactly(1) + not_counted("s")).counted is False
    assert Count.__add__(exactly(1), 5) is NotImplemented


def test_a_tally_is_exact_until_something_is_unknown():
    tally = Tally()
    tally.add()
    tally.add(2)
    assert tally.count == exactly(3)
    tally.unknown("an operand whose display could not be read")
    tally.unknown("an operand whose display could not be read")
    assert tally.count == at_least(3, "an operand whose display could not be read")
    with pytest.raises(ValueError):
        tally.add(-1)
    with pytest.raises(ValueError):
        tally.add(True)
    with pytest.raises(ValueError):
        tally.unknown("")


def test_what_is_left_of_a_count_keeps_its_bound():
    """A list that stands for more than it shows says how many it leaves out from the count of all of them: what is
    left of a lower bound is a lower bound, never below 0, and a count that was not taken stays so."""
    assert exactly(7).less(2) == exactly(5) and exactly(2).less(5) == exactly(0)
    assert at_least(26, "r").less(20) == at_least(6, "r") and at_least(2, "r").less(5) == at_least(0, "r")
    assert not_counted("x").less(3) == not_counted("x")
    for amount in (-1, True, 1.5):
        with pytest.raises(ValueError):
            exactly(1).less(amount)


def test_a_tally_says_what_it_counted_and_whether_it_counted_anything():
    tally = Tally()
    assert not tally and tally.value == 0
    tally.unknown("a listing broke off")
    assert tally and tally.value == 0 and tally.count == at_least(0, "a listing broke off")
    tally.add(2)
    assert tally.value == 2
