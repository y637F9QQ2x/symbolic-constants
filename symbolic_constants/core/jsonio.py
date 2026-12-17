"""Bounded JSON reading and deterministic JSON writing.

:func:`loads_bounded` first measures the bracket nesting of the text in one
linear pass that skips string literals, and only then hands it to
:func:`json.loads`.  With the depth capped at 64 the decoder cannot run out
of stack, so ``RecursionError`` is impossible; every decoding problem
becomes :class:`~.errors.ParseError`.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

from .errors import LimitError, ParseError

__all__ = ["MAX_DEPTH", "MAX_NUMBER_DIGITS", "dumps_compact", "loads_bounded", "nesting_depth"]

MAX_DEPTH = 64
#: Longest run of digits accepted in a number literal (2**64 has 20; 1e400 has 4).
MAX_NUMBER_DIGITS = 64


def nesting_depth(text: str, max_depth: int = MAX_DEPTH) -> int:
    """The deepest ``[``/``{`` nesting of ``text`` outside string literals.

    Stops with :class:`LimitError` as soon as ``max_depth`` is exceeded, or
    at a number literal of more than :data:`MAX_NUMBER_DIGITS` digits (whose
    conversion would take quadratic time on Python 3.10).  Unbalanced
    closing brackets are left to the decoder to report.
    """
    depth = deepest = 0
    digits = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if "0" <= char <= "9":
            digits += 1
            if digits > MAX_NUMBER_DIGITS:
                raise LimitError(f"a JSON number has more than {MAX_NUMBER_DIGITS} digits")
            continue
        digits = 0
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                raise LimitError(f"JSON nests deeper than {max_depth} levels")
            deepest = max(deepest, depth)
        elif char in "]}":
            depth = max(0, depth - 1)
    return deepest


def _no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate JSON key {key[:64]!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ParseError(f"JSON constant {name} is not allowed")


def loads_bounded(text: str, max_chars: int, max_depth: int = MAX_DEPTH) -> Any:
    """Decode ``text`` (at most ``max_chars`` characters, nesting at most ``max_depth``).

    Duplicate object keys and ``NaN``/``Infinity`` are rejected.
    """
    if not isinstance(text, str):
        raise TypeError(f"loads_bounded needs str, not {type(text).__name__}")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 0:
        raise ValueError("max_chars must be a non-negative int")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= MAX_DEPTH:
        raise ValueError(f"max_depth must be an int from 1 to {MAX_DEPTH}")
    if len(text) > max_chars:
        raise LimitError(f"JSON text is longer than {max_chars} characters")
    nesting_depth(text, max_depth)
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except ParseError:
        raise
    except ValueError as exc:  # JSONDecodeError, and ints longer than the interpreter's digit limit
        raise ParseError(f"invalid JSON: {exc}") from None


def dumps_compact(value: Any) -> str:
    """Deterministic compact JSON: sorted keys, no spaces, ASCII only, no NaN."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
