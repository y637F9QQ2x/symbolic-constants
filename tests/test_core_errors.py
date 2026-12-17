"""The core's exception types."""

from __future__ import annotations

import pytest

from symbolic_constants.core.errors import AnalysisCancelled, LimitError, ParseError


def test_parse_error_is_a_value_error_with_an_optional_offset():
    error = ParseError("bad input")
    assert isinstance(error, ValueError) and error.message == "bad input" and error.offset is None
    assert str(error) == "bad input"
    located = ParseError("bad byte", 17)
    assert located.offset == 17 and str(located) == "bad byte (at 17)"


def test_limit_error_is_a_parse_error():
    with pytest.raises(ParseError):
        raise LimitError("too many")
    assert issubclass(LimitError, ValueError)


def test_cancellation_is_not_a_parse_error():
    assert not issubclass(AnalysisCancelled, ParseError)
    assert not issubclass(AnalysisCancelled, ValueError)
