"""Tri-state reads: found, absent or unreadable, and never a value for an unknown."""

from __future__ import annotations

import pytest

from symbolic_constants.core.reads import (ABSENT, FOUND, MAX_ERROR, STATUSES, UNREADABLE, Read, absent,
                                           describe_error, describe_value, found, unreadable)


def test_the_three_answers():
    assert STATUSES == (FOUND, ABSENT, UNREADABLE)
    read = found(5, "the width")
    assert read.is_found and not read.is_absent and not read.is_unreadable and read.get() == 5
    gone = absent("the type")
    assert gone.is_absent and gone.value is None and gone.source == "the type"
    broken = unreadable("the image base", RuntimeError("core busy"))
    assert broken.is_unreadable and broken.error == "RuntimeError: core busy"


def test_an_unknown_is_never_a_value():
    """There is no getter with a default: asking an absent or unreadable read for its value raises."""
    for read in (absent("the type"), unreadable("the type", "no answer")):
        with pytest.raises(ValueError, match="has no value"):
            read.get()
    assert not hasattr(Read, "get_or")


def test_a_read_is_consistent():
    with pytest.raises(ValueError):
        Read("maybe")
    with pytest.raises(ValueError):
        Read(ABSENT, 5)  # only a found read holds a value
    with pytest.raises(ValueError):
        Read(UNREADABLE, None, "x")  # an unreadable read says why
    assert Read(FOUND, None, "x").get() is None  # None can be what was found (an empty answer is the caller's call)


def test_map_keeps_unknowns():
    assert found(2, "n").map(lambda value: value * 3) == found(6, "n")
    broken = unreadable("n", "gone")
    assert broken.map(lambda value: value * 3) is broken
    assert absent("n").map(lambda value: value * 3) == absent("n")


def test_descriptions():
    assert unreadable("the image base", "None is no address").describe() == (
        "the image base could not be read (None is no address)")
    assert absent("the type KIND").describe() == "the type KIND is absent"
    assert found(1).describe() == "the read is found"
    assert describe_error(KeyError()) == "KeyError" and describe_error(ValueError("bad")) == "ValueError: bad"
    assert describe_error("") == "no reason given" and describe_error("why") == "why"


class _Hostile:
    """An object whose text cannot be made (as a fault, or a broken binding, can hand one over)."""

    def __str__(self):
        raise RuntimeError("no text")

    def __repr__(self):
        raise RuntimeError("no repr")


class _HostileError(Exception):
    def __str__(self):
        raise ValueError("no text")


def test_describing_never_raises():
    """The failure handlers describe what failed; that never fails itself."""
    assert describe_error(KeyError(_Hostile())) == "KeyError"
    assert describe_error(_HostileError("x")) == "_HostileError"
    assert describe_error(_Hostile()) == "_Hostile"
    assert describe_value(_Hostile()) == "<_Hostile>"
    assert describe_value("x" * 100) == repr("x" * 100)[:57] + "..."
    assert len(describe_error(RuntimeError("y" * 5000))) == MAX_ERROR
    assert unreadable("the type", _HostileError()).error == "_HostileError"


class _NamelessMeta(type):
    """A metaclass whose classes cannot give their name (a broken binding can hand one over)."""

    @property
    def __name__(cls):
        raise RuntimeError("no name")


class _Nameless(metaclass=_NamelessMeta):
    def __str__(self):
        raise RuntimeError("no text")

    def __repr__(self):
        raise RuntimeError("no repr")


class _NoText:
    def __str__(self):
        return 5  # not a text: str() refuses it

    def __repr__(self):
        return None  # not a text: repr() refuses it


def test_describing_an_object_that_cannot_even_name_its_type_never_raises():
    assert describe_error(_Nameless()) == "object" and describe_value(_Nameless()) == "<object>"
    assert describe_error(_NoText()) == "_NoText" and describe_value(_NoText()) == "<_NoText>"
