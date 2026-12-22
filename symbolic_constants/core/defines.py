"""Integer ``#define`` constants of a C header: a small preprocessor and a constant-expression evaluator.

:func:`parse_defines` reads a header line by line through
:class:`~.bytereader.ByteReader`, joins backslash continuations, removes
``/* */`` comments (also across lines) and ``//`` comments outside string
and character literals, and records every ``#define`` and ``#undef``.
Conditionals (``#if``, ``#ifdef``...) are ignored: the first definition of
a name wins and later different ones are counted as conflicts.  One lexer
reads every physical line, also one whose logical line is not read (its code
too long, or holding bytes that could not be decoded), so what a comment, a
literal or a continuation of such a line opens or closes is known after it;
the first bytes of a line that is not read tell which macro it may define,
and that name's first definition is never taken from a later line.

Every object-like macro is then expanded (function-like macros such as
``_HRESULT_TYPEDEF_``, ``CTL_CODE`` or ``MAKE_HRESULT`` included, with the
usual hide sets so ``#define A B`` / ``#define B A`` ends as *unresolved*)
and evaluated with C's integer rules: literal types and suffixes, integer
promotion, the usual arithmetic conversions, and casts whose widths follow
the data model (``LONG`` is a signed 32-bit int, ``ULONG_PTR`` and pointers
are pointer-sized, ``long`` is 64-bit only under LP64).  So
``((HKEY)(ULONG_PTR)((LONG)0x80000002))`` is ``0xffffffff80000002`` for
64-bit Windows and ``0x80000002`` for 32-bit targets.

When what decides a value is not known for the target (the view's data
model, or whether its plain ``char`` is signed, could not be read), the
caller gives every possibility: each name is evaluated under each of them,
and a value is kept only when they all agree; a name whose value depends on
what is not known is skipped as :data:`UNDECIDED`.  So no value is written
from a guess, and a header whose values do not depend on it imports as usual.

A name defined again with another body is a conflict only when the later
body gives another value (or is no object-like macro): ``#define A 1`` and
``#define A 0x1`` agree.  Conflicts are counted per name.

Everything is bounded: the file size, line length, line, definition,
body, token, expansion and nesting counts, and the total expansion work.
The tokenizer is linear (an unterminated string or character literal ends
at the end of its line), a function-like macro's substituted body is sized
before it is built, every expansion step and every literal parse is charged
to the work budget, and a cancellation callback is asked every 64 KiB of
input and every 65,536 units of work.  A name that cannot be evaluated is
skipped and counted under a reason; only an oversized input raises
:class:`~.errors.LimitError`.
"""

from __future__ import annotations

import codecs
import re
from bisect import bisect_left
from collections import deque
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Deque, Dict, FrozenSet, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

from .bytereader import ByteReader
from .corpus import MAX_NAME
from .counts import Count, count_of
from .errors import AnalysisCancelled, LimitError, ParseError

__all__ = [
    "CAPPED_REASONS",
    "EARLIER_UNREAD",
    "LATER_UNKNOWN",
    "QUIET_REASONS",
    "SKIP_REASONS",
    "SKIP_UNITS",
    "UNDECODABLE",
    "HeaderLine",
    "header_lines",
    "MAX_ALTERNATIVES",
    "MAX_BODY",
    "MAX_DEFINES",
    "MAX_DEPTH",
    "MAX_EXPANDED",
    "MAX_EXPR_TOKENS",
    "MAX_FILE",
    "MAX_LINE",
    "MAX_LINES",
    "UNDECIDED",
    "DefineSet",
    "MacroTable",
    "decode_header",
    "group_families",
    "logical_lines",
    "parse_defines",
    "sanitize_family",
    "skip_unit",
]

MAX_FILE = 16 * 1024 * 1024
MAX_LINE = 64 * 1024
MAX_LINES = 2_000_000
MAX_DEFINES = 200_000
MAX_EXPR_TOKENS = 512
#: Longest ``#define`` body (after the name and parameters) that is tokenized; longer ones are ``TOO_LONG``.
MAX_BODY = 8 * 1024
MAX_EXPANDED = 4096
MAX_DEPTH = 64
MAX_FAMILIES = 4096
MAX_EXAMPLES = 20
#: Later definitions of one name that are kept to compare with the first one (more make the comparison unknown).
MAX_ALTERNATIVES = 8
#: Most significant digits of an integer literal (2**64 has 64 binary digits, fewer in any other base).
MAX_LITERAL_DIGITS = 64
#: Total macro-expansion work one header may take before the remaining names are skipped.
WORK_BUDGET = 5_000_000
#: Characters of a literal that cost one unit of work when it is parsed (each distinct token once).
_LITERAL_CHARS_PER_UNIT = 8
#: Most parsed literals remembered per table (the memo is emptied when it is full).
_MAX_MEMO = 65_536
_POLL_LINES = 1024
_POLL_BYTES = 64 * 1024
_POLL_DEFINES = 64
_POLL_WORK = 65_536

DATA_MODELS = ("ILP32", "LP64", "LLP64")

# Skip reasons (keys of DefineSet.skipped).
LINE_TOO_LONG = "line too long"
#: A line that holds bytes the header's encoding cannot decode (a UTF-16 header cut in the middle of a character, an
#: unpaired UTF-16 surrogate, a byte no Windows-1252 character has): it is not read, so no value is taken from it.
UNDECODABLE = "holds bytes that could not be decoded"
UNTERMINATED_COMMENT = "unterminated comment"
MALFORMED = "malformed #define"
NO_VALUE = "no value"
RESERVED = "reserved name"
FUNCTION_LIKE = "function-like macro"
NOT_SELECTED = "not selected by the prefixes"
HASH_OPERATOR = "uses # or ##"
VARIADIC = "variadic macro"
TOO_LONG = "expression too long"
TOO_DEEP = "expansion too deep"
TOO_LARGE = "expansion too large"
UNKNOWN = "unknown identifier"
NOT_INTEGER = "not an integer"
FLOATING = "floating point"
BAD_NUMBER = "malformed number"
DIVISION = "division by zero"
SHIFT = "shift out of range"
OUT_OF_RANGE = "out of range"
BAD_CAST = "unsupported cast"
SIZEOF = "sizeof"
SYNTAX = "syntax error"
WORK_LIMIT = "work limit reached"
NAME_TOO_LONG = "name too long"
#: A character constant whose value depends on the compiler's character sets (see :func:`_char_value`).
CHARSET_DEPENDENT = "character constant depends on the character set"
#: A value that depends on the view's data model or plain ``char`` signedness, which the view does not decide (a raw
#: view has neither a platform nor an architecture) or Binary Ninja could not give.
UNDECIDED = "depends on what the view does not decide (data model or plain char signedness)"
#: A definition of a name that a line that could not be read may define first (that line's first bytes show a
#: ``#define`` of the name, or of a name they do not tell): the earliest definition of a name wins, so this one is
#: not taken for it.
EARLIER_UNREAD = "may be defined first in a line that could not be read"

#: The units a skip reason counts: a line of the header (a logical line that was not read), a comment, or a definition
#: (a ``#define`` directive, read and not imported: a name defined twice is two definitions, as the header's count of
#: macro definitions counts them).
LINE, COMMENT, DEFINITION = "line", "comment", "definition"
#: Every skip reason, declared once: ``(reason, whether it is a limit, the unit it counts)``.  A limit is a cap of
#: this plugin, or what could not be read or decided, rather than a rule of C: what was skipped for it was not read
#: or evaluated in full, so it may be (or hold) an integer constant, and the counts of the header's constants are
#: then lower bounds.  A quiet reason is no problem of the definition (it is no constant by design), so it gives no
#: example.  The count of each reason is of its own unit and is never added to another unit's: a line too long to be
#: read may hold no definition, and an unterminated comment is one comment, neither a definition.
SKIP_REASONS: Tuple[Tuple[str, bool, str], ...] = (
    (LINE_TOO_LONG, True, LINE), (UNDECODABLE, True, LINE), (UNTERMINATED_COMMENT, False, COMMENT),
    (MALFORMED, False, DEFINITION), (NO_VALUE, False, DEFINITION), (RESERVED, False, DEFINITION),
    (FUNCTION_LIKE, False, DEFINITION), (NOT_SELECTED, False, DEFINITION), (HASH_OPERATOR, False, DEFINITION),
    (VARIADIC, False, DEFINITION), (TOO_LONG, True, DEFINITION), (TOO_DEEP, True, DEFINITION),
    (TOO_LARGE, True, DEFINITION), (UNKNOWN, False, DEFINITION), (NOT_INTEGER, False, DEFINITION),
    (FLOATING, False, DEFINITION), (BAD_NUMBER, False, DEFINITION), (DIVISION, False, DEFINITION),
    (SHIFT, False, DEFINITION), (OUT_OF_RANGE, False, DEFINITION), (BAD_CAST, False, DEFINITION),
    (SIZEOF, False, DEFINITION), (SYNTAX, False, DEFINITION), (WORK_LIMIT, True, DEFINITION),
    (NAME_TOO_LONG, True, DEFINITION), (CHARSET_DEPENDENT, False, DEFINITION), (UNDECIDED, True, DEFINITION),
    (EARLIER_UNREAD, True, DEFINITION),
)
#: The unit each skip reason counts (see :data:`SKIP_REASONS`).
SKIP_UNITS: Mapping[str, str] = MappingProxyType({reason: unit for reason, _limit, unit in SKIP_REASONS})
QUIET_REASONS = frozenset({NO_VALUE, RESERVED, FUNCTION_LIKE, NOT_SELECTED})
_QUIET_REASONS = QUIET_REASONS  # the former private name
#: Skip reasons of what was not read or evaluated in full because of a limit or of what could not be read or decided
#: (derived from :data:`SKIP_REASONS`): it may be (or hold) an integer constant, so the number of the header's
#: constants is then a lower bound.
CAPPED_REASONS = frozenset(reason for reason, is_limit, _unit in SKIP_REASONS if is_limit)
#: Why the number of names defined again with another value is a lower bound when a later definition of a name could
#: not be compared with its first (it could not be evaluated, was malformed, or is in a line that could not be read).
LATER_UNKNOWN = "a later definition of a name could not be read or evaluated, so whether it gives another value is unknown"


def skip_unit(reason: str) -> Tuple[str, str]:
    """``(noun, plural)`` of the unit ``reason`` counts (see :data:`SKIP_REASONS`), for a count of it."""
    unit = SKIP_UNITS.get(reason, DEFINITION)
    return unit, unit + "s"

# A string or character literal without its closing quote takes the rest of the line (the closing quote is
# optional), so a failed literal never makes the scanner restart at every quote: tokenizing is linear.
_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<str>(?:u8|[LuU])?"(?:\\.|[^"\\])*"?)
  | (?P<chr>[LuU]?'(?:\\.|[^'\\])*'?)
  | (?P<num>\.?[0-9](?:[eEpP][+-]|[0-9A-Za-z_'.])*)
  | (?P<id>[A-Za-z_$][A-Za-z0-9_$]*)
  | (?P<punct><<=|>>=|\.\.\.|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\#\#|[-+*/%&|^~!<>=?:,;()\[\]{}.\#])
  | (?P<other>.)
""", re.VERBOSE)
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_INT_LITERAL = re.compile(r"(?P<digits>0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+)"
                          r"(?P<suffix>[uU]?(?:[lL]{1,2}|[iI](?:8|16|32|64))?[uU]?)")
_FLOAT_LITERAL = re.compile(r"(?:[0-9]*\.[0-9]*|[0-9]+[eE]|0[xX][0-9a-fA-F.]*[pP]).*")
_HEX_ESCAPE = re.compile(r"[0-9a-fA-F]{1,8}")
_OCTAL_ESCAPE = re.compile(r"[0-7]{1,3}")
_UNICODE_DIGITS = re.compile(r"[0-9a-fA-F]+")
#: An unknown name in parentheses before ``+`` or ``-`` is read as a cast only when it is spelled like a type.
_TYPE_SUFFIXES = ("_t", "_T", "_type", "_TYPE")


class _Unresolved(ParseError):
    """A name cannot be evaluated; ``reason`` is one of the skip reasons (caught inside this module)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _WorkLimit(LimitError):
    """The header used up its expansion budget (caught inside this module)."""

    def __init__(self) -> None:
        super().__init__(WORK_LIMIT)


# --------------------------------------------------------------------------- reading lines


#: A character no wide decoding leaves in its text: an unpaired surrogate that decoding passed through (and a UTF-32
#: unit that is no character, which :func:`_wide_text` writes as one).
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
#: What stands in the converted text for bytes that could not be decoded (its line is never read, see below).
_REPLACEMENT = "\ufffd"
#: The byte order marks of the wide encodings with the encoding and its code unit, the longest first (a UTF-32-LE
#: mark begins as a UTF-16-LE one does).
_WIDE_MARKS = ((b"\xff\xfe\x00\x00", "utf-32-le", 4), (b"\x00\x00\xfe\xff", "utf-32-be", 4),
               (b"\xff\xfe", "utf-16-le", 2), (b"\xfe\xff", "utf-16-be", 2))
#: Bytes of a header without a byte order mark that tell whether it is written in a wide encoding.
_SNIFF = 256
#: Bytes of UTF-32 decoded per call (a multiple of 4); a chunk that holds a unit no character has is decoded one unit
#: at a time, so a header full of such units costs no more than one pass over it.
_DECODE_CHUNK = 64 * 1024


def _sniffed(raw: bytes) -> Optional[Tuple[str, int]]:
    """``(encoding, code unit)`` of a header in UTF-16 or UTF-32 that has no byte order mark, told from its first
    bytes: every code unit of them must hold an ASCII character other than NUL (as a C header starts: ``#``, ``/``,
    a letter, a line end), its other bytes zero; None otherwise (a header of bytes, or one whose first characters do
    not tell it: its lines then hold NUL bytes, which are never read, see :func:`_decode_line`)."""
    for encoding, unit in (("utf-32-le", 4), ("utf-32-be", 4), ("utf-16-le", 2), ("utf-16-be", 2)):
        sample = raw[:_SNIFF]
        sample = sample[:len(sample) - len(sample) % unit]
        if len(sample) < 2 * unit:
            continue
        low = 0 if encoding.endswith("le") else unit - 1
        if all(0 < sample[index + low] < 0x80 and
               not any(sample[index + other] for other in range(unit) if other != low)
               for index in range(0, len(sample), unit)):
            return encoding, unit
    return None


def _wide_text(body: bytes, encoding: str, unit: int) -> str:
    """The text of ``body``, whole code units of ``encoding``: an unpaired surrogate stays in the text (decoding passes
    it through), and a UTF-32 unit that is no character (above U+10FFFF) becomes one too (U+DFFF), so the caller finds
    both with :data:`_LONE_SURROGATE`.  Linear in the size of ``body``."""
    if unit == 2:
        return body.decode(encoding, "surrogatepass")  # every 16-bit unit decodes so
    order = "little" if encoding.endswith("le") else "big"
    parts: List[str] = []
    for start in range(0, len(body), _DECODE_CHUNK):
        chunk = body[start:start + _DECODE_CHUNK]
        try:
            parts.append(chunk.decode(encoding, "surrogatepass"))
        except UnicodeDecodeError:  # a unit above U+10FFFF: this chunk one unit at a time
            codes = (int.from_bytes(chunk[index:index + 4], order) for index in range(0, len(chunk), 4))
            parts.append("".join(chr(code) if code <= 0x10FFFF else "\udfff" for code in codes))
    return "".join(parts)


def decode_header(raw: bytes) -> Tuple[bytes, Optional[str], Tuple[int, ...]]:
    """``raw`` as UTF-8-compatible bytes: a UTF-8 BOM is dropped, and a header in UTF-16 or UTF-32 is re-encoded (one
    with a byte order mark, or one without that :func:`_sniffed` tells from its first characters).

    Returns the bytes, the name of the encoding that was converted, if any (``utf-8-sig``, ``utf-16`` or ``utf-32``),
    and the offsets in the returned bytes of every character that stands for bytes of ``raw`` that could not be
    decoded: final bytes of a wide header that make no whole code unit (the file was cut), each unpaired surrogate
    and each UTF-32 unit that is no character.  No byte is dropped silently: the line that holds one is not read
    (:func:`header_lines` skips it as :data:`UNDECODABLE`), so no value is ever read from what is left of it.  The
    work is linear in the size of ``raw``.
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:], "utf-8-sig", ()
    wide = next(((encoding, unit, len(mark)) for mark, encoding, unit in _WIDE_MARKS if raw.startswith(mark)), None)
    if wide is None:
        sniffed = _sniffed(raw)
        if sniffed is None:
            return raw, None, ()
        wide = sniffed + (0,)
    encoding, unit, mark = wide
    body = raw[mark:]
    dangling = len(body) % unit
    text = _wide_text(body[:len(body) - dangling], encoding, unit)
    out: List[bytes] = []
    bad: List[int] = []
    size = 0
    position = 0
    for lone in _LONE_SURROGATE.finditer(text):
        piece = text[position:lone.start()].encode("utf-8")
        out.append(piece)
        size += len(piece)
        bad.append(size)
        out.append(_REPLACEMENT.encode("utf-8"))
        size += len(out[-1])
        position = lone.end()
    out.append(text[position:].encode("utf-8"))
    size += len(out[-1])
    if dangling:  # the last character was cut: what is left of its line is not read
        bad.append(size)
        out.append(_REPLACEMENT.encode("utf-8"))
    return b"".join(out), encoding[:6], tuple(bad)


def _decode_line(data: bytes) -> Tuple[str, bool]:
    """The code of a line as text, and whether every byte of it decoded (UTF-8, else Windows-1252; a byte that
    character set has no character for is replaced, and the line is then not read, see :data:`UNDECODABLE`).  A NUL
    byte is no character of C source text (it is a byte of a UTF-16 or UTF-32 header that neither a byte order mark
    nor its first characters told, or of binary data), so a line holding one is not read either."""
    if b"\x00" in data:
        return data.decode("cp1252", "replace"), False
    try:
        return data.decode("utf-8"), True
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("cp1252"), True
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace"), False


#: The bytes the lexer stops at in code: a quote, or a slash that may start a comment.
_CODE_STOP = re.compile(rb"[\"'/]")
#: The bytes it stops at inside a literal: its closing quote, or a backslash (which takes the byte after it along).
_LITERAL_STOP = MappingProxyType({0x22: re.compile(rb'[\\"]'), 0x27: re.compile(rb"[\\']")})
#: Bytes one search of the lexer looks at, at most: no single C-level call scans a whole long line.
_LEX_WINDOW = 64 * 1024
#: Bytes of the code of a logical line that is not read that are kept, to tell what directive it is.
_PREFIX = 4096


def _search(pattern: "re.Pattern[bytes]", data: bytes, start: int, end: int) -> int:
    """The offset of the first byte of ``data[start:end]`` that ``pattern`` (one byte) matches, or -1, searched one
    window of :data:`_LEX_WINDOW` bytes at a time."""
    while start < end:
        stop = min(end, start + _LEX_WINDOW)
        match = pattern.search(data, start, stop)
        if match is not None:
            return match.start()
        start = stop
    return -1


def _find(data: bytes, needle: bytes, start: int, end: int) -> int:
    """``data.find(needle, start, end)`` one window at a time (each window overlaps the next by ``len(needle) - 1``
    bytes, so a needle across two windows is found)."""
    while start < end:
        found = data.find(needle, start, min(end, start + _LEX_WINDOW + len(needle) - 1))
        if found >= 0:
            return found
        start += _LEX_WINDOW
    return -1


class _Code:
    """The code of one physical line as the lexer leaves it: spans of the header, each comment as one space.  The
    first ``limit`` bytes are kept and every byte is counted (``size``), so a line of any length costs bounded
    memory."""

    __slots__ = ("parts", "size", "limit")

    def __init__(self, limit: int) -> None:
        #: ``(start, end)`` of each span kept, ``(-1, -1)`` for the space a comment leaves.
        self.parts: List[Tuple[int, int]] = []
        self.size = 0
        self.limit = limit

    def add(self, start: int, end: int) -> None:
        if end <= start:
            return
        room = self.limit - self.size
        if room > 0:
            self.parts.append((start, min(end, start + room)))
        self.size += end - start

    def space(self) -> None:
        if self.size < self.limit:
            self.parts.append((-1, -1))
        self.size += 1

    def text(self, data: bytes) -> bytes:
        return b"".join(b" " if start < 0 else data[start:end] for start, end in self.parts)


#: A byte no character set a line is read with has a character for (Windows-1252 has none for these five), and NUL.
_NO_CHARACTER = re.compile(rb"[\x00\x81\x8d\x8f\x90\x9d]")


def _undecodable(data: bytes, start: int, end: int, bad: Sequence[int]) -> bool:
    """Whether the physical line ``data[start:end]``, comments included, holds bytes that could not be decoded: one at
    an offset of ``bad`` (the sorted offsets :func:`decode_header` gives), a NUL byte (no character of C source text:
    a byte of a UTF-16 or UTF-32 header that neither a byte order mark nor its first characters told, or of binary
    data), or a byte Windows-1252 has no character for in a line that is no UTF-8 either.  Such a line is in an
    encoding this plugin does not read, so not even where its comments end is trusted for it.  Each search looks at
    one window of :data:`_LEX_WINDOW` bytes at most."""
    index = bisect_left(bad, start)
    if index < len(bad) and bad[index] < end:
        return True
    if _search(_NO_CHARACTER, data, start, end) < 0:
        return False
    if _find(data, b"\x00", start, end) >= 0:
        return True
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        for piece in range(start, end, _LEX_WINDOW):
            decoder.decode(data[piece:min(end, piece + _LEX_WINDOW)])
        decoder.decode(b"", True)
    except UnicodeDecodeError:
        return True
    return False


class _Lexer:
    """The lexical state of a header at the end of a physical line, and the one reader of it.

    Every physical line passes through :meth:`scan`, whether its logical line is read or not (its code too long to
    be read, or holding bytes that could not be decoded), so a comment, a literal or a continuation that a line
    opens or closes is known after it, whatever its length: the scan is linear, its searches bounded by
    :data:`_LEX_WINDOW` bytes each, and ``should_cancel`` is asked every 64 KiB of a long line.  A string or
    character literal ends at the end of its logical line, as the tokenizer reads it (:data:`_TOKEN`).
    """

    __slots__ = ("block", "line_comment", "quote")

    def __init__(self) -> None:
        self.block = False
        self.line_comment = False
        self.quote = 0

    def scan(self, data: bytes, start: int, end: int, code: _Code,
             should_cancel: Optional[Callable[[], bool]] = None) -> None:
        """Run over ``data[start:end]``, one physical line without its terminator and without the backslash that
        continues it, keeping its code in ``code``."""
        pos = start
        next_poll = start + _POLL_BYTES
        while pos < end:
            if should_cancel is not None and pos >= next_poll:
                next_poll = pos + _POLL_BYTES
                if should_cancel():
                    raise AnalysisCancelled("cancelled while reading the header")
            if self.line_comment:
                return
            if self.block:
                close = _find(data, b"*/", pos, end)
                if close < 0:
                    return
                self.block = False
                code.space()
                pos = close + 2
            elif self.quote:
                stop = _search(_LITERAL_STOP[self.quote], data, pos, end)
                if stop < 0:
                    code.add(pos, end)
                    return
                after = min(stop + 2, end) if data[stop] == 0x5C else stop + 1
                if data[stop] != 0x5C:
                    self.quote = 0
                code.add(pos, after)
                pos = after
            else:
                stop = _search(_CODE_STOP, data, pos, end)
                if stop < 0:
                    code.add(pos, end)
                    return
                byte = data[stop]
                following = data[stop + 1] if stop + 1 < end else -1
                if byte == 0x2F and following in (0x2A, 0x2F):
                    code.add(pos, stop)
                    if following == 0x2F:
                        self.line_comment = True
                        return
                    self.block = True
                    pos = stop + 2
                    continue
                code.add(pos, stop + 1)
                if byte != 0x2F:
                    self.quote = byte
                pos = stop + 1

    def line_end(self, continued: bool) -> None:
        """A physical line ended: a ``//`` comment goes on only over a continuation."""
        if not continued:
            self.line_comment = False


#: What the first bytes of a logical line that could not be read show it to be (see :func:`_directive`).
DEFINE, UNDEF, OTHER, UNTOLD = "define", "undef", "other", "untold"


def _directive(text: str, whole: bool) -> Tuple[str, str]:
    """What the code of a logical line that could not be read is, from its first bytes (``text``, decoded as the
    line would be; ``whole`` when they are all of it), told as :func:`parse_defines` reads a line:
    ``(DEFINE, name)`` or ``(UNDEF, name)`` (``name`` empty when the directive names no macro), ``(OTHER, "")`` for
    any other line, and ``(UNTOLD, "")`` when those bytes end before they tell it."""
    stripped = text.lstrip()
    if not stripped or stripped == "#" or (stripped.startswith("#") and not stripped[1:].lstrip()):
        return (OTHER, "") if whole else (UNTOLD, "")
    if not stripped.startswith("#"):
        return OTHER, ""
    directive = stripped[1:].lstrip()
    for word in (DEFINE, UNDEF):
        if not directive.startswith(word):
            continue
        rest = directive[len(word):]
        if not rest:
            return (word, "") if whole else (UNTOLD, "")
        if not rest[0].isspace():
            return OTHER, ""
        rest = rest.lstrip()
        named = _IDENTIFIER.match(rest)
        if named is None:
            return (word, "") if (whole or rest) else (UNTOLD, "")
        if named.end() == len(rest) and not whole:
            return UNTOLD, ""
        return word, named.group()
    if not whole and any(word.startswith(directive) for word in (DEFINE, UNDEF)):
        return UNTOLD, ""
    return OTHER, ""


@dataclass(frozen=True)
class HeaderLine:
    """One logical line of a header: the number of its first physical line, and its code (comments removed,
    continuations joined) when it was read.  Otherwise ``text`` is None, ``skipped`` says why
    (:data:`LINE_TOO_LONG` or :data:`UNDECODABLE`: one line of that reason) and ``directive`` what its first bytes
    show it to be (see :func:`_directive`), so a definition it may hold is never taken from a later line."""

    number: int
    text: Optional[str]
    skipped: str = ""
    directive: Tuple[str, str] = ("", "")


def header_lines(raw: bytes, skipped: Dict[str, int], should_cancel: Optional[Callable[[], bool]] = None,
                 counter: Optional[List[int]] = None, bad: Sequence[int] = ()) -> Iterator[HeaderLine]:
    """Every logical line of a header (see :class:`HeaderLine`), comments removed and continuations joined.

    Every physical line, of any length, passes through the one lexer (:class:`_Lexer`), so the comments, literals
    and continuations of a line that is not read still open and close where they do.  A logical line whose code
    (comments removed) is longer than :data:`MAX_LINE` is not read (:data:`LINE_TOO_LONG`), and neither is one with
    a physical line that holds bytes that could not be decoded, in its code or in a comment (:data:`UNDECODABLE`, see
    :func:`_undecodable`: one at an offset of ``bad``, the sorted offsets :func:`decode_header` gives, a NUL byte, or
    one no character set the line is read with has a character for); each is counted in ``skipped`` as one line of
    its reason.  A comment line of any length whose bytes all decode is read (its code is short).  More than :data:`MAX_LINES`
    physical lines raise :class:`LimitError`.  ``counter[0]`` (when given) is kept equal to the number of physical
    lines read so far.  ``should_cancel`` is asked every 1024 lines and every 64 KiB of input, whichever comes first.
    """
    reader = ByteReader(raw)
    lexer = _Lexer()
    pieces: List[str] = []
    size = 0  # code bytes of the logical line so far
    prefix = bytearray()
    too_long = undecodable = False
    fresh = True
    start = number = 0
    next_poll = _POLL_BYTES

    def finish() -> HeaderLine:
        reason = LINE_TOO_LONG if too_long else UNDECODABLE if undecodable else ""
        if not reason:
            return HeaderLine(start, "".join(pieces))
        skipped[reason] = skipped.get(reason, 0) + 1
        return HeaderLine(start, None, reason, _directive(bytes(prefix).decode("utf-8", "replace"),
                                                          size <= len(prefix)))

    while True:
        if should_cancel is not None and reader.pos >= next_poll:
            next_poll = reader.pos + _POLL_BYTES
            if should_cancel():
                raise AnalysisCancelled("cancelled while reading the header")
        span = reader.span()
        if span is None:
            break
        line_start, line_end = span
        number += 1
        if counter is not None:
            counter[0] = number
        if number > MAX_LINES:
            raise LimitError(f"the header has more than {MAX_LINES} lines")
        if should_cancel is not None and number % _POLL_LINES == 0:
            next_poll = reader.pos + _POLL_BYTES
            if should_cancel():
                raise AnalysisCancelled("cancelled while reading the header")
        if fresh:
            start, fresh = number, False
        continued = line_end > line_start and raw[line_end - 1] == 0x5C
        code = _Code(max(0, MAX_LINE + 1 - size))
        lexer.scan(raw, line_start, line_end - 1 if continued else line_end, code, should_cancel)
        lexer.line_end(continued)
        size += code.size
        data = code.text(raw)
        if len(prefix) < _PREFIX:
            prefix += data[:_PREFIX - len(prefix)]
        if size > MAX_LINE:
            too_long = True
        elif not too_long and not undecodable:
            text, decoded = _decode_line(data)
            if decoded and not _undecodable(raw, line_start, line_end, bad):
                pieces.append(text)
            else:
                undecodable = True
        if continued or lexer.block:
            continue
        yield finish()
        pieces, size, prefix, too_long, undecodable, fresh = [], 0, bytearray(), False, False, True
        lexer.quote = 0  # a literal ends at the end of its logical line
    if lexer.block:
        skipped[UNTERMINATED_COMMENT] = skipped.get(UNTERMINATED_COMMENT, 0) + 1
    if not fresh:  # a logical line in progress at the end: continued, or in a comment never closed
        yield finish()


def logical_lines(raw: bytes, skipped: Dict[str, int], should_cancel: Optional[Callable[[], bool]] = None,
                  counter: Optional[List[int]] = None, bad: Sequence[int] = ()) -> Iterator[Tuple[int, str]]:
    """``(line number, text)`` of every logical line that is read (see :func:`header_lines`, which counts the others
    in ``skipped``)."""
    for line in header_lines(raw, skipped, should_cancel, counter, bad):
        if line.text is not None:
            yield line.number, line.text


# --------------------------------------------------------------------------- tokens


Token = Tuple[str, str]  # (kind, text): kind is num, id, str, chr, punct or other


def tokenize(text: str, limit: int = MAX_EXPR_TOKENS) -> Tuple[Token, ...]:
    """The preprocessing tokens of one line; :class:`_Unresolved` beyond ``limit`` tokens.

    Linear in the length of ``text``: an unterminated string or character
    literal is one token that runs to the end of the line.
    """
    tokens: List[Token] = []
    for match in _TOKEN.finditer(text):
        kind = match.lastgroup or "other"
        if kind == "ws":
            continue
        tokens.append((kind, match.group()))
        if len(tokens) > limit:
            raise _Unresolved(TOO_LONG)
    return tuple(tokens)


# --------------------------------------------------------------------------- C integer types


@dataclass(frozen=True)
class CType:
    bits: int
    signed: bool


@dataclass(frozen=True)
class CValue:
    value: int
    type: CType


_SCHAR = CType(8, True)
_INT = CType(32, True)
_UINT = CType(32, False)
_LLONG = CType(64, True)
_ULLONG = CType(64, False)

#: Type names a cast can use: ``(bits, signed)``; ``"long"`` and ``"ptr"`` widths follow the data model.
_NAMED_TYPES: Mapping[str, Tuple[object, bool]] = MappingProxyType({
    **{name: (8, False) for name in ("BYTE", "UCHAR", "BOOLEAN", "UINT8", "u8", "__u8", "uint8_t", "u_char")},
    **{name: (8, True) for name in ("CHAR", "CCHAR", "INT8", "s8", "__s8", "int8_t")},
    **{name: (16, False) for name in ("WORD", "USHORT", "UINT16", "WCHAR", "ATOM", "LANGID", "u16", "__u16",
                                      "uint16_t", "u_short", "sa_family_t", "in_port_t", "__le16", "__be16")},
    **{name: (16, True) for name in ("SHORT", "INT16", "s16", "__s16", "int16_t")},
    **{name: (32, False) for name in ("DWORD", "ULONG", "UINT", "UINT32", "DWORD32", "ULONG32", "ACCESS_MASK",
                                      "COLORREF", "LCID", "REGSAM", "ALG_ID", "SECURITY_INFORMATION",
                                      "EXECUTION_STATE", "u32", "__u32", "uint32_t", "u_int", "uid_t", "gid_t",
                                      "mode_t", "socklen_t", "in_addr_t", "__le32", "__be32", "tcflag_t",
                                      "speed_t", "nfds_t")},
    **{name: (32, True) for name in ("LONG", "INT", "INT32", "LONG32", "BOOL", "HRESULT", "NTSTATUS", "SCODE",
                                     "HFILE", "s32", "__s32", "int32_t", "pid_t", "key_t", "clockid_t")},
    **{name: (64, False) for name in ("DWORD64", "ULONG64", "UINT64", "ULONGLONG", "QWORD", "DWORDLONG", "u64",
                                      "__u64", "uint64_t", "dev_t", "ino_t", "__le64", "__be64", "rlim_t")},
    **{name: (64, True) for name in ("LONG64", "INT64", "LONGLONG", "USN", "s64", "__s64", "int64_t", "off_t",
                                     "off64_t", "time_t", "loff_t", "blkcnt_t")},
    **{name: ("ptr", False) for name in (
        "ULONG_PTR", "DWORD_PTR", "UINT_PTR", "SIZE_T", "WPARAM", "HANDLE", "HKEY", "HMODULE", "HINSTANCE", "HWND",
        "HDC", "HGLOBAL", "HLOCAL", "HICON", "HCURSOR", "HBRUSH", "HMENU", "HBITMAP", "HFONT", "HRSRC", "HDESK",
        "HWINSTA", "HHOOK", "HMONITOR", "HPEN", "HRGN", "HPALETTE", "SC_HANDLE", "SERVICE_STATUS_HANDLE",
        "HCRYPTPROV", "HCRYPTKEY", "HCRYPTHASH", "HCERTSTORE", "HINTERNET", "HDEVINFO", "HPCON", "PSID", "LPVOID",
        "PVOID", "LPCVOID", "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR", "LPTSTR", "LPCTSTR", "PSTR", "PCSTR", "PWSTR",
        "PCWSTR", "PCHAR", "PBYTE", "LPBYTE", "FARPROC", "DPI_AWARENESS_CONTEXT", "size_t", "uintptr_t",
        "caddr_t")},
    **{name: ("ptr", True) for name in ("LONG_PTR", "INT_PTR", "SSIZE_T", "LPARAM", "LRESULT", "ssize_t",
                                        "intptr_t", "ptrdiff_t")},
})
_TYPE_WORDS = frozenset({"int", "long", "short", "char", "signed", "unsigned", "void", "_Bool", "bool",
                         "__int8", "__int16", "__int32", "__int64", "__int3264", "float", "double"})
_QUALIFIERS = frozenset({"const", "volatile", "struct", "enum", "union", "__unaligned", "__ptr32", "__ptr64",
                         "restrict", "__restrict", "far", "near", "FAR", "NEAR", "CONST"})


def _wrap(value: int, ctype: CType) -> CValue:
    mask = (1 << ctype.bits) - 1
    value &= mask
    if ctype.signed and value >> (ctype.bits - 1):
        value -= 1 << ctype.bits
    return CValue(value, ctype)


def _promote(ctype: CType) -> CType:
    return _INT if ctype.bits < 32 else ctype


def _common(a: CType, b: CType) -> CType:
    a, b = _promote(a), _promote(b)
    if a.signed == b.signed:
        return CType(max(a.bits, b.bits), a.signed)
    unsigned, signed = (a, b) if not a.signed else (b, a)
    if unsigned.bits >= signed.bits:
        return CType(unsigned.bits, False)
    return CType(signed.bits, True)


#: The cast type ``(_Bool)`` / ``(bool)``: any nonzero value becomes 1 (C11 6.3.1.2).
_BOOL_CAST = "bool"
#: The cast type of an unknown type name: the value is kept.
_KEEP_CAST = "keep"


class _Model:
    """Widths of ``long`` and pointers for one data model, whether plain ``char`` is signed, and a memo of
    parsed literals."""

    def __init__(self, name: str, char_signed: bool = True) -> None:
        if name not in DATA_MODELS:
            raise ValueError(f"unknown data model {name!r}")
        self.name = name
        self.long_bits = 64 if name == "LP64" else 32
        self.ptr_bits = 32 if name == "ILP32" else 64
        self.char_signed = bool(char_signed)
        #: ``id(text) -> (text, value or skip reason)``; the entry keeps ``text`` alive, so its id stays unique.
        self._memo: Dict[int, Tuple[str, object]] = {}

    def constant(self, kind: str, text: str, tick: Optional[Callable[[int], None]] = None) -> CValue:
        """The value of a ``num`` or ``chr`` token, parsed once per token.

        An expansion can repeat one token thousands of times, and a literal can
        be as long as a line, so each distinct token is parsed once (and that
        parse is charged to ``tick`` by its length); later uses are a lookup.
        """
        entry = self._memo.get(id(text))
        if entry is None or entry[0] is not text:
            if tick is not None:
                tick(1 + len(text) // _LITERAL_CHARS_PER_UNIT)
            result: object
            try:
                result = self.literal(text) if kind == "num" else _char_value(text, self.char_signed)
            except _Unresolved as exc:
                result = exc.reason
            if len(self._memo) >= _MAX_MEMO:
                self._memo.clear()
            entry = (text, result)
            self._memo[id(text)] = entry
        if isinstance(entry[1], str):
            raise _Unresolved(entry[1])
        return entry[1]  # type: ignore[return-value]

    def named(self, name: str) -> Optional[CType]:
        entry = _NAMED_TYPES.get(name)
        if entry is None:
            return None
        bits, signed = entry
        if bits == "ptr":
            return CType(self.ptr_bits, signed)
        return CType(int(bits), signed)  # type: ignore[call-overload]

    def words(self, words: Sequence[str]) -> object:
        """The type of a list of C type keywords (``unsigned long long``); :data:`_BOOL_CAST` for ``_Bool``.

        Plain ``char`` (neither ``signed`` nor ``unsigned``) has the target's
        signedness (``char_signed``), as a one-character constant does:
        ``(char)0xff`` is -1 where ``char`` is signed and 255 where it is
        unsigned.  ``signed char``, ``unsigned char`` and ``__int8`` keep
        their own signedness on every target.
        """
        if any(w in ("float", "double") for w in words):
            raise _Unresolved(FLOATING)
        signed = "unsigned" not in words
        longs = words.count("long")
        if "char" in words and "signed" not in words and "unsigned" not in words:
            return CType(8, self.char_signed)
        if "char" in words or "__int8" in words:
            bits = 8
        elif "short" in words or "__int16" in words:
            bits = 16
        elif "_Bool" in words or "bool" in words:
            return _BOOL_CAST
        elif longs >= 2 or "__int64" in words:
            bits = 64
        elif longs == 1:
            bits = self.long_bits
        elif "__int3264" in words:
            bits = self.ptr_bits
        else:
            bits = 32
        return CType(bits, signed)

    def literal(self, text: str) -> CValue:
        """The value and type of an integer literal (C11 6.4.4.1, plus MSVC's ``i64`` suffixes)."""
        cleaned = text.replace("'", "")
        match = _INT_LITERAL.fullmatch(cleaned)
        if match is None:
            if _FLOAT_LITERAL.fullmatch(cleaned):
                raise _Unresolved(FLOATING)
            raise _Unresolved(BAD_NUMBER)
        digits = match.group("digits").lower()
        suffix = match.group("suffix").lower()
        if suffix.count("u") > 1:
            raise _Unresolved(BAD_NUMBER)
        body = digits[2:] if digits[:2] in ("0x", "0b") else digits
        if len(body.lstrip("0")) > MAX_LITERAL_DIGITS:
            raise _Unresolved(OUT_OF_RANGE)  # no 64-bit value needs more digits; int() would refuse or crawl
        if digits.startswith("0x"):
            value, decimal = int(digits[2:], 16), False
        elif digits.startswith("0b"):
            value, decimal = int(digits[2:], 2), False
        elif len(digits) > 1 and digits.startswith("0"):
            if "8" in digits or "9" in digits:
                raise _Unresolved(BAD_NUMBER)
            value, decimal = int(digits, 8), False
        else:
            value, decimal = int(digits, 10), True
        unsigned = "u" in suffix
        size = suffix.replace("u", "")
        long_t, ulong_t = CType(self.long_bits, True), CType(self.long_bits, False)
        if size.startswith("i"):  # MSVC: i8, i16, i32, i64
            bits = max(int(size[1:]), 32)
            if unsigned:
                options = [CType(bits, False), _ULLONG]
            else:
                options = [CType(bits, True)] + ([] if decimal else [CType(bits, False)]) + [_LLONG, _ULLONG]
        elif size == "ll":
            options = [_ULLONG] if unsigned else ([_LLONG] if decimal else [_LLONG, _ULLONG])
        elif size == "l":
            if unsigned:
                options = [ulong_t, _ULLONG]
            else:
                options = [long_t, _LLONG] if decimal else [long_t, ulong_t, _LLONG, _ULLONG]
        elif unsigned:
            options = [_UINT, ulong_t, _ULLONG]
        else:
            options = [_INT, long_t, _LLONG] if decimal else [_INT, _UINT, long_t, ulong_t, _LLONG, _ULLONG]
        if decimal and not unsigned:
            options.append(_ULLONG)  # a decimal too large for long long: GCC and MSVC make it unsigned
        for ctype in options:
            limit = 1 << (ctype.bits - 1 if ctype.signed else ctype.bits)
            if value < limit:
                return CValue(value, ctype)
        raise _Unresolved(OUT_OF_RANGE)


_ESCAPES = MappingProxyType({"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, "'": 39, '"': 34, "?": 63, "a": 7,
                             "b": 8, "f": 12, "v": 11, "e": 27})


def _escape(body: str, index: int, end: Optional[int] = None) -> Tuple[int, int]:
    """The code of the escape sequence at ``body[index]`` (a backslash) and the index after it.

    Only ``body[:end]`` is read, in place (no copy of the rest of the body).
    """
    end = len(body) if end is None else end
    if index + 1 >= end:
        raise _Unresolved(BAD_NUMBER)
    nxt = body[index + 1]
    if nxt in "xX":
        match = _HEX_ESCAPE.match(body, index + 2, end)
        if match is None:
            raise _Unresolved(BAD_NUMBER)
        return int(match.group(), 16), match.end()
    if nxt in "01234567":
        digits = _OCTAL_ESCAPE.match(body, index + 1, end)
        stop = digits.end() if digits is not None else index + 2
        return int(body[index + 1:stop], 8), stop
    if nxt in "uU":
        count = 4 if nxt == "u" else 8
        digits_text = body[index + 2:min(end, index + 2 + count)]
        if len(digits_text) != count or _UNICODE_DIGITS.fullmatch(digits_text) is None:
            raise _Unresolved(BAD_NUMBER)
        return int(digits_text, 16), index + 2 + count
    if nxt in _ESCAPES:
        return _ESCAPES[nxt], index + 2
    raise _Unresolved(BAD_NUMBER)


def _char_value(text: str, char_signed: bool = True) -> CValue:
    """A character constant: ``'A'`` is 65, ``'ABCD'`` packs big-endian as GCC and MSVC do (an int).

    A plain (not ``L``, ``u`` or ``U``) one-character constant is a ``char``
    converted to ``int`` (C11 6.4.4.4p10): where plain ``char`` is signed
    (``char_signed``: x86, x86_64 and Windows targets) ``'\\xff'`` is -1 and
    ``'\\x80'`` is -128, as GCC and MSVC give them; where it is unsigned
    (every ARM, AArch64, PowerPC, RISC-V and s390 variant on Linux and other
    ELF systems, see :func:`.context.char_signed`) they are 255 and 128.

    A plain constant takes only bytes: an ``\\x`` or octal escape above
    ``0xff`` is :data:`OUT_OF_RANGE` (C11 6.4.4.4p9), and a character outside
    ASCII, written as such or as a ``\\u``/``\\U`` escape, is
    :data:`CHARSET_DEPENDENT`: its bytes depend on the compiler's source and
    execution character sets (``'\\u00ff'`` is the two bytes ``c3 bf`` in
    UTF-8, which GCC makes the constant ``0xc3bf``, and ``ff`` in Latin-1).  ``L``, ``u``
    and ``U`` constants hold one character code: ``U`` is a 32-bit unsigned
    ``char32_t``; ``u`` is a 16-bit ``char16_t``, so an ``\\x`` or octal
    escape above ``0xffff`` is :data:`OUT_OF_RANGE` and a character above it
    (two UTF-16 units) is :data:`CHARSET_DEPENDENT`; ``L`` is a ``wchar_t``,
    16 bits wide on Windows and 32 on other targets, so any code above
    ``0xffff`` is :data:`CHARSET_DEPENDENT`.  Their multi-character forms are
    implementation-defined (:data:`CHARSET_DEPENDENT`).  An unterminated
    constant (the tokenizer lets it run to the end of the line) and one of
    more than four characters are malformed; the scan stops at the fifth
    character, so a long one costs no more than a short one.
    """
    open_quote = text.find("'")
    if open_quote < 0 or len(text) - open_quote < 2 or not text.endswith("'"):
        raise _Unresolved(BAD_NUMBER)
    prefix = text[:open_quote]
    body_end = len(text) - 1
    codes: List[int] = []
    numeric = False  # whether the last code came from an \x or octal escape
    index = open_quote + 1
    while index < body_end:
        if len(codes) == 4:
            raise _Unresolved(BAD_NUMBER)
        if text[index] == "\\":
            kind = text[index + 1] if index + 1 < body_end else ""
            code, index = _escape(text, index, body_end)
            numeric = kind in "xX01234567"  # never empty here: _escape refuses a backslash at the end
            if not prefix and kind in ("u", "U") and code > 0x7F:
                raise _Unresolved(CHARSET_DEPENDENT)
            if not prefix and code > 0xFF:
                raise _Unresolved(OUT_OF_RANGE)
        else:
            code, index, numeric = ord(text[index]), index + 1, False
            if not prefix and code > 0x7F:
                raise _Unresolved(CHARSET_DEPENDENT)
        codes.append(code)
    if not codes:
        raise _Unresolved(BAD_NUMBER)
    if prefix:
        if len(codes) > 1:
            raise _Unresolved(CHARSET_DEPENDENT)
        code = codes[0]
        if prefix == "U":
            return _wrap(code, _UINT)
        if code > 0xFFFF:  # a char16_t, or a wchar_t that is 16 bits wide on Windows
            raise _Unresolved(OUT_OF_RANGE if numeric and prefix == "u" else CHARSET_DEPENDENT)
        return CValue(code, _INT)
    if len(codes) == 1:
        if char_signed:  # a plain char, converted to int
            return _wrap(_wrap(codes[0], _SCHAR).value, _INT)
        return _wrap(codes[0], _INT)
    value = 0
    for code in codes:
        value = (value << 8) | code
    return _wrap(value, _INT)


# --------------------------------------------------------------------------- macro table and expansion


@dataclass(frozen=True)
class Macro:
    name: str
    params: Optional[Tuple[str, ...]]
    body: Tuple[Token, ...]
    problem: str = ""
    #: The body text as written (whitespace trimmed); compares bodies that were not tokenized.
    source: str = ""

    @property
    def object_like(self) -> bool:
        return self.params is None

    def same_as(self, other: "Macro") -> bool:
        if self.params != other.params or self.body != other.body:
            return False
        return bool(self.body) or self.source == other.source


_Hidden = FrozenSet[str]
_Pending = Deque[Tuple[Token, _Hidden]]


def _choices(given: object, kind: type, what: str) -> Tuple:
    """``given`` as a non-empty tuple of possibilities (one value, or a sequence of them), each checked."""
    values = (given,) if isinstance(given, (str, bool)) else tuple(given)  # type: ignore[arg-type]
    if not values:
        raise ValueError(f"no {what} given")
    for value in values:
        if not isinstance(value, kind):
            raise ValueError(f"{what} must be given as {kind.__name__}, not {type(value).__name__}")
    return tuple(dict.fromkeys(values))


class MacroTable:
    """The macros of one header (first definition wins) and their evaluation under the target's data model.

    ``data_model`` is one of :data:`DATA_MODELS` or a sequence of the ones
    the target may have; ``char_signed`` tells whether plain ``char`` is
    signed on the target (for character constants, see :func:`_char_value`,
    and casts to plain ``char`` alike), or is a sequence of the possibilities.
    A name is evaluated under every combination and gets a value only when
    they all agree (otherwise it is :data:`UNDECIDED`).
    ``should_cancel`` (optional) is asked every 65,536 units of expansion
    work and raises :class:`AnalysisCancelled` when it returns True.
    ``built`` counts the token entries the current evaluation materialized
    (pushed object-like bodies and substituted function-like bodies) and
    ``peak`` the most of any evaluation; neither ever exceeds
    :data:`MAX_EXPANDED`.

    A line that could not be read may define a macro (:func:`header_lines` tells which from its first bytes): a name
    it defines first is never taken from a later definition (:data:`EARLIER_UNREAD`), a name it defines again, and
    one whose later definition is malformed, has a later definition that could not be compared
    (:attr:`unsure`), and when it may define a name it does not tell, every name is so.
    """

    def __init__(self, data_model: Union[str, Sequence[str]], should_cancel: Optional[Callable[[], bool]] = None,
                 char_signed: Union[bool, Sequence[bool]] = True) -> None:
        models = _choices(data_model, str, "data model")
        chars = _choices(char_signed, bool, "plain char signedness")
        self.models = tuple(_Model(model, signed) for model in models for signed in chars)
        self.model = self.models[0]
        self.macros: Dict[str, Macro] = {}
        #: Names in the order they were (last) defined; a dict keeps insertion order and removes in O(1).
        self.order: Dict[str, None] = {}
        #: Later definitions of a name with another body, to be compared by value (at most MAX_ALTERNATIVES each).
        self.alternatives: Dict[str, List[Macro]] = {}
        #: Names with more later definitions than are kept.
        self.alternatives_cut: Dict[str, None] = {}
        #: The ``#define`` directives of each name since it was last defined anew (the unit of a skip count).
        self.directives: Dict[str, int] = {}
        #: Names a line that could not be read defines first: a later definition of one is not its first.
        self.unread: Dict[str, None] = {}
        #: Names with a later definition that could not be compared with the first (not read, or malformed).
        self.unsure: Dict[str, None] = {}
        #: Whether a line that could not be read may define a name it does not tell (every name may be so), and the
        #: names undefined since, which a later definition defines anew.
        self.blind = False
        self.cleared: Dict[str, None] = {}
        self.work = 0
        self.built = 0
        self.peak = 0
        self._expanded = 0
        self._should_cancel = should_cancel
        self._next_poll = _POLL_WORK

    # -- definitions

    def _malformed(self, name: str) -> Tuple[str, str]:
        """A malformed ``#define`` of ``name``: it defines nothing, and when it is a later definition of a macro the
        table holds, whether it gives that macro another value is unknown."""
        if name in self.macros:
            self.unsure[name] = None
        return name, MALFORMED

    def define(self, text: str) -> Tuple[Optional[str], str]:
        """Record ``#define`` with ``text`` the part after the directive name.

        Returns ``(name, "")`` when recorded (or the same definition was seen
        before) and ``(name or None, reason)`` otherwise.
        """
        match = _IDENTIFIER.match(text)
        if match is None:
            return None, MALFORMED
        name = match.group()
        rest = text[match.end():]
        params: Optional[Tuple[str, ...]] = None
        problem = ""
        if rest.startswith("("):
            close = rest.find(")")
            if close < 0:
                return self._malformed(name)
            raw = [p.strip() for p in rest[1:close].split(",")] if rest[1:close].strip() else []
            if raw and raw[-1].endswith("..."):
                problem = VARIADIC
                raw[-1] = raw[-1][:-3].strip() or "__VA_ARGS__"
            if any(_IDENTIFIER.fullmatch(p) is None for p in raw) or len(set(raw)) != len(raw):
                return self._malformed(name)
            params = tuple(raw)
            rest = rest[close + 1:]
        elif rest and not rest[0].isspace():
            return self._malformed(name)
        if name not in self.macros and (name in self.unread or (self.blind and name not in self.cleared)):
            return name, EARLIER_UNREAD
        source = rest.strip()
        known = self.macros.get(name)
        if known is not None and known.params == params and known.source == source:
            self.directives[name] = self.directives.get(name, 0) + 1
            return name, ""  # the same definition again: nothing to tokenize or compare
        body: Tuple[Token, ...] = ()
        if len(source) > MAX_BODY:
            problem = TOO_LONG
        else:
            try:
                body = tokenize(source)
            except _Unresolved as exc:
                body, problem = (), exc.reason
        if not problem and any(kind == "punct" and text_ in ("#", "##") for kind, text_ in body):
            problem = HASH_OPERATOR
        macro = Macro(name, params, body, problem, source)
        if known is not None:
            if not known.same_as(macro):  # compared by value once every macro is known (see conflicts())
                kept = self.alternatives.setdefault(name, [])
                if any(other.same_as(macro) for other in kept):
                    pass
                elif len(kept) < MAX_ALTERNATIVES:
                    kept.append(macro)
                else:
                    self.alternatives_cut[name] = None
            self.directives[name] = self.directives.get(name, 0) + 1
            return name, ""
        if len(self.macros) >= MAX_DEFINES:
            raise LimitError(f"more than {MAX_DEFINES} macro definitions")
        self.macros[name] = macro
        self.order[name] = None
        self.directives[name] = 1
        return name, ""

    def unread_define(self, name: str) -> None:
        """A line that could not be read defines ``name`` (from its first bytes): a later definition of a name the
        table does not hold yet is not its first, and whether one the table holds gets another value is unknown."""
        if not name:
            return  # a #define that names no macro defines nothing
        if name in self.macros:
            self.unsure[name] = None
        else:
            self.unread[name] = None
            self.cleared.pop(name, None)

    def unread_untold(self) -> None:
        """A line that could not be read may define a name its first bytes do not tell: every name may be one."""
        self.blind = True
        self.cleared.clear()
        self.unsure.update(dict.fromkeys(self.macros))

    def undef(self, text: str) -> None:
        """Forget a macro (``#undef``); a later ``#define`` of the name is a new definition."""
        match = _IDENTIFIER.match(text.strip())
        if match is None:
            return
        name = match.group()
        if self.macros.pop(name, None) is not None:
            self.order.pop(name, None)
            self.alternatives.pop(name, None)
            self.alternatives_cut.pop(name, None)
        self.directives.pop(name, None)
        self.unread.pop(name, None)
        self.unsure.pop(name, None)
        if self.blind:
            self.cleared[name] = None

    def defined(self, name: str) -> bool:
        return name in self.macros

    # -- expansion

    def _tick(self, count: int = 1) -> None:
        """Charge ``count`` units of work: :class:`_WorkLimit` past the budget; polls for cancellation."""
        self.work += count
        if self.work > WORK_BUDGET:
            raise _WorkLimit()
        if self._should_cancel is not None and self.work >= self._next_poll:
            self._next_poll = self.work + _POLL_WORK
            if self._should_cancel():
                raise AnalysisCancelled("cancelled while evaluating the header")

    def _reserve(self, count: int) -> None:
        """Account for ``count`` token entries about to be built: :data:`TOO_LARGE` before any is built."""
        if self._expanded + count > MAX_EXPANDED:
            raise _Unresolved(TOO_LARGE)
        self._expanded += count
        self.built = self._expanded
        self.peak = max(self.peak, self.built)

    def _push(self, pending: _Pending, tokens: List[Tuple[Token, _Hidden]]) -> None:
        self._tick(len(tokens))
        pending.extendleft(reversed(tokens))

    def _arguments(self, pending: _Pending) -> Tuple[List[List[Tuple[Token, _Hidden]]], _Hidden]:
        """The arguments of a function-like macro call; ``pending`` starts at its ``(``."""
        pending.popleft()
        args: List[List[Tuple[Token, _Hidden]]] = [[]]
        depth = 0
        while pending:
            item = pending.popleft()
            text = item[0][1] if item[0][0] == "punct" else ""
            if text == "(":
                depth += 1
                if depth > MAX_DEPTH:
                    raise _Unresolved(TOO_DEEP)
            elif text == ")":
                if depth == 0:
                    return args, item[1]
                depth -= 1
            elif text == "," and depth == 0:
                args.append([])
                continue
            args[-1].append(item)
        raise _Unresolved(SYNTAX)

    def expand(self, tokens: Sequence[Tuple[Token, _Hidden]], depth: int = 0) -> List[Tuple[Token, _Hidden]]:
        """Fully macro-expand ``tokens`` (each with its hide set)."""
        if depth > MAX_DEPTH:
            raise _Unresolved(TOO_DEEP)
        pending: _Pending = deque(tokens)
        out: List[Tuple[Token, _Hidden]] = []
        while pending:
            self._tick()
            token, hidden = pending.popleft()
            macro = self.macros.get(token[1]) if token[0] == "id" else None
            if macro is None or token[1] in hidden:
                out.append((token, hidden))
                continue
            if macro.object_like:
                if macro.problem:
                    raise _Unresolved(macro.problem)
                if len(hidden) >= MAX_DEPTH:
                    raise _Unresolved(TOO_DEEP)
                self._tick(len(macro.body))  # charged before the size check, so refused work counts too
                self._reserve(len(macro.body))
                inner = hidden | {macro.name}
                self._push(pending, [(t, inner) for t in macro.body])
                continue
            if not pending or pending[0][0] != ("punct", "("):
                out.append((token, hidden))
                continue
            if macro.problem:
                raise _Unresolved(macro.problem)
            args, close_hidden = self._arguments(pending)
            params = macro.params or ()
            if len(args) != len(params) and not (not params and args == [[]]):
                raise _Unresolved(SYNTAX)
            if len(hidden) >= MAX_DEPTH:
                raise _Unresolved(TOO_DEEP)
            inner = (hidden & close_hidden) | {macro.name}
            expanded = {param: self.expand(arg, depth + 1) for param, arg in zip(params, args)}
            # Size the substituted body before building it: one parameter used n times with a wide
            # argument would otherwise materialize n times that argument before any cap is checked.
            self._tick(len(macro.body))  # the sizing pass, charged also when the size is refused
            size = sum(len(expanded[item[1]]) if item[0] == "id" and item[1] in expanded else 1
                       for item in macro.body)
            self._reserve(size)
            self._tick(size)
            body: List[Tuple[Token, _Hidden]] = []
            for item in macro.body:
                if item[0] == "id" and item[1] in expanded:
                    body.extend((t, h | inner) for t, h in expanded[item[1]])
                else:
                    body.append((item, inner))
            self._push(pending, body)
        return out

    # -- evaluation

    def evaluate(self, name: str) -> CValue:
        """The value of the object-like macro ``name``; raises :class:`_Unresolved` or :class:`_WorkLimit`."""
        return self._evaluate_macro(self.macros[name])

    def _evaluate_macro(self, macro: Macro) -> CValue:
        """The value of an object-like ``macro`` (the one recorded, or a later definition of its name).

        Its body is expanded once (its own name hidden, as when the name is
        expanded) and evaluated under every possible model of the target; the
        value is the one they all give, :data:`UNDECIDED` when they differ.
        """
        if macro.problem:
            raise _Unresolved(macro.problem)
        if not macro.body:
            raise _Unresolved(NO_VALUE)
        self._expanded = self.built = 0
        self._tick(len(macro.body))
        self._reserve(len(macro.body))
        hidden = frozenset({macro.name})
        tokens = [t for t, _h in self.expand([(t, hidden) for t in macro.body])]
        results: List[object] = []
        for model in self.models:
            try:
                results.append(_Evaluator(tokens, model, conditional=False, tick=self._tick).run())
            except _Unresolved as exc:
                results.append(exc.reason)
        first = results[0]
        if all(isinstance(result, CValue) for result in results):
            if all(result.value == first.value for result in results):  # type: ignore[union-attr]
                return first  # type: ignore[return-value]
            raise _Unresolved(UNDECIDED)
        if all(result == first for result in results):  # the same reason under every model
            raise _Unresolved(first)  # type: ignore[arg-type]
        raise _Unresolved(UNDECIDED)

    def conflicts(self, evaluated: Mapping[str, int]) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
        """``(conflicting, unknown)``: the names of ``evaluated`` (name -> value of its first definition) that a
        later definition gives another value (or is no object-like macro), and those for which that could not be
        told (a later definition could not be evaluated, was malformed or is in a line that could not be read, or
        more were made than are kept), in definition order."""
        conflicting: List[str] = []
        unknown: List[str] = []
        for name in self.order:
            if name not in evaluated:
                continue
            later = self.alternatives.get(name, ())
            verdict = ""
            for macro in later:
                if not macro.object_like:
                    verdict = "conflict"
                    break
                try:
                    value = self._evaluate_macro(macro).value
                except _Unresolved:
                    verdict = verdict or "unknown"
                    continue
                except _WorkLimit:
                    verdict = verdict or "unknown"
                    break
                if value != evaluated[name]:
                    verdict = "conflict"
                    break
            if not verdict and (name in self.alternatives_cut or name in self.unsure):
                verdict = "unknown"
            if verdict == "conflict":
                conflicting.append(name)
            elif verdict == "unknown":
                unknown.append(name)
        return tuple(conflicting), tuple(unknown)

    def condition(self, text: str) -> bool:
        """The truth of an ``#if``/``#elif`` expression (``defined`` works; unknown names are 0).

        Raises :class:`ParseError` when the expression cannot be evaluated.
        """
        try:
            raw = tokenize(text, MAX_EXPANDED)
            resolved: List[Token] = []
            index = 0
            while index < len(raw):
                kind, word = raw[index]
                if kind == "id" and word == "defined":
                    if index + 1 < len(raw) and raw[index + 1] == ("punct", "("):
                        if index + 3 >= len(raw) or raw[index + 3] != ("punct", ")"):
                            raise _Unresolved(SYNTAX)
                        target, index = raw[index + 2], index + 4
                    elif index + 1 < len(raw):
                        target, index = raw[index + 1], index + 2
                    else:
                        raise _Unresolved(SYNTAX)
                    if target[0] != "id":
                        raise _Unresolved(SYNTAX)
                    resolved.append(("num", "1" if target[1] in self.macros else "0"))
                    continue
                resolved.append(raw[index])
                index += 1
            self._expanded = self.built = 0
            tokens = [t for t, _h in self.expand([(t, frozenset()) for t in resolved])]
            return _Evaluator(tokens, self.model, conditional=True, tick=self._tick).run().value != 0
        except (_Unresolved, _WorkLimit) as exc:
            raise ParseError(f"cannot evaluate #if {text[:80]!r}: {exc.message}") from None


# --------------------------------------------------------------------------- expression evaluation


_BINARY = MappingProxyType({
    "||": 4, "&&": 6, "|": 8, "^": 10, "&": 12, "==": 14, "!=": 14, "<": 16, "<=": 16, ">": 16, ">=": 16,
    "<<": 18, ">>": 18, "+": 20, "-": 20, "*": 22, "/": 22, "%": 22,
})
_TERNARY_BP = 2
_UNARY_BP = 24
_OPERAND_START = frozenset({"(", "~", "!", "-", "+"})


class _Evaluator:
    """A Pratt parser that evaluates a C integer constant expression over expanded tokens."""

    def __init__(self, tokens: Sequence[Token], model: _Model, conditional: bool,
                 tick: Optional[Callable[[int], None]] = None) -> None:
        if len(tokens) > MAX_EXPANDED:
            raise _Unresolved(TOO_LARGE)
        self.tokens = tokens
        self.model = model
        self.conditional = conditional
        self.tick = tick
        self.pos = 0
        self.depth = 0

    def run(self) -> CValue:
        if not self.tokens:
            raise _Unresolved(NO_VALUE)
        value = self.expr(0, True)
        if self.pos != len(self.tokens):
            raise _Unresolved(SYNTAX)
        return value

    def peek(self, offset: int = 0) -> Token:
        index = self.pos + offset
        return self.tokens[index] if index < len(self.tokens) else ("end", "")

    def take(self) -> Token:
        token = self.peek()
        if token[0] == "end":
            raise _Unresolved(SYNTAX)
        self.pos += 1
        return token

    def expect(self, text: str) -> None:
        if self.take() != ("punct", text):
            raise _Unresolved(SYNTAX)

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise _Unresolved(TOO_DEEP)

    def expr(self, min_bp: int, live: bool) -> CValue:
        self.enter()
        left = self.prefix(live)
        while True:
            kind, op = self.peek()
            if kind != "punct":
                break
            if op == "?":
                if _TERNARY_BP <= min_bp:
                    break
                self.pos += 1
                truth = left.value != 0
                first = self.expr(0, live and truth)
                self.expect(":")
                second = self.expr(_TERNARY_BP - 1, live and not truth)
                left = _wrap((first if truth else second).value, _common(first.type, second.type))
                continue
            bp = _BINARY.get(op)
            if bp is None or bp <= min_bp:
                break
            self.pos += 1
            if op in ("&&", "||"):
                decided = (left.value == 0) if op == "&&" else (left.value != 0)
                right = self.expr(bp, live and not decided)
                truth = (left.value != 0 and right.value != 0) if op == "&&" else (left.value != 0 or right.value != 0)
                left = CValue(int(truth), _INT)
                continue
            right = self.expr(bp, live)
            left = self.binary(op, left, right, live)
        self.depth -= 1
        return left

    def binary(self, op: str, left: CValue, right: CValue, live: bool) -> CValue:
        if op in ("<<", ">>"):
            ctype = _promote(left.type)
            count = right.value
            if not 0 <= count <= 63:
                if live:
                    raise _Unresolved(SHIFT)
                return CValue(0, ctype)
            if count >= ctype.bits:
                ctype = CType(64, ctype.signed)
            base = _wrap(left.value, ctype).value
            return _wrap(base << count if op == "<<" else base >> count, ctype)
        ctype = _common(left.type, right.type)
        a, b = _wrap(left.value, ctype).value, _wrap(right.value, ctype).value
        if op in ("==", "!=", "<", "<=", ">", ">="):
            result = {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
            return CValue(int(result), _INT)
        if op in ("/", "%"):
            if b == 0:
                if live:
                    raise _Unresolved(DIVISION)
                return CValue(0, ctype)
            quotient = abs(a) // abs(b)
            if (a < 0) != (b < 0):
                quotient = -quotient
            return _wrap(quotient if op == "/" else a - b * quotient, ctype)
        result = {"+": a + b, "-": a - b, "*": a * b, "&": a & b, "|": a | b, "^": a ^ b}[op]
        return _wrap(result, ctype)

    def prefix(self, live: bool) -> CValue:
        kind, text = self.take()
        if kind in ("num", "chr"):
            return self.model.constant(kind, text, self.tick)
        if kind == "str":
            raise _Unresolved(NOT_INTEGER)
        if kind == "id":
            if text == "sizeof":
                raise _Unresolved(SIZEOF)
            if self.conditional:
                if text in ("true", "false"):
                    return CValue(int(text == "true"), _INT)
                return CValue(0, _INT)  # #if: identifiers left after expansion are 0
            raise _Unresolved(UNKNOWN)
        if kind != "punct":
            raise _Unresolved(SYNTAX)
        if text == "(":
            ctype = self.cast_type()
            if ctype is not None:
                self.enter()
                operand = self.expr(_UNARY_BP, live)
                self.depth -= 1
                if ctype == _KEEP_CAST:
                    return operand
                if ctype == _BOOL_CAST:
                    return CValue(int(operand.value != 0), CType(8, False))
                return _wrap(operand.value, ctype)  # type: ignore[arg-type]
            value = self.expr(0, live)
            self.expect(")")
            return value
        if text in ("-", "+", "~", "!"):
            operand = self.expr(_UNARY_BP, live)
            ctype = _promote(operand.type)
            if text == "-":
                return _wrap(-operand.value, ctype)
            if text == "+":
                return _wrap(operand.value, ctype)
            if text == "~":
                return _wrap(~operand.value, ctype)
            return CValue(int(operand.value == 0), _INT)
        raise _Unresolved(SYNTAX)

    def cast_type(self) -> object:
        """After ``(``: the cast type and skip to after ``)``, or None when the parenthesis is no cast.

        The type is a :class:`CType`, :data:`_BOOL_CAST`, or :data:`_KEEP_CAST`
        for an unknown type name (the value is kept).  ``(NAME) + 1`` and
        ``(NAME) - 1`` are ambiguous when ``NAME`` is unknown (a cast of ``+1``,
        or a macro of another header plus 1), so they are read as a cast only
        when ``NAME`` is spelled like a type (``..._t``, ``..._T``,
        ``..._type``); otherwise ``NAME`` is evaluated and ends as unknown.
        """
        index = self.pos
        words: List[str] = []
        pointer = False
        while True:
            if index >= len(self.tokens) or index - self.pos > 16:
                return None
            kind, text = self.tokens[index]
            if kind == "id":
                if pointer:
                    if text in _QUALIFIERS:
                        index += 1
                        continue
                    return None
                words.append(text)
            elif (kind, text) == ("punct", "*"):
                if not words:
                    return None
                pointer = True
            elif (kind, text) == ("punct", ")"):
                break
            elif (kind, text) == ("punct", "(") and words:
                raise _Unresolved(BAD_CAST)  # a function pointer type
            else:
                return None
            index += 1
        meaningful = [w for w in words if w not in _QUALIFIERS]
        following = self.tokens[index + 1] if index + 1 < len(self.tokens) else ("end", "")
        starts_operand = following[0] in ("num", "chr", "id") or (following[0] == "punct" and
                                                                   following[1] in _OPERAND_START)
        if not words:
            return None
        if pointer:
            self.pos = index + 1
            return CType(self.model.ptr_bits, False)
        if meaningful and all(w in _TYPE_WORDS for w in meaningful):
            if meaningful == ["void"]:
                raise _Unresolved(BAD_CAST)
            self.pos = index + 1
            return self.model.words(meaningful)
        if len(meaningful) == 1 and self.model.named(meaningful[0]) is not None:
            self.pos = index + 1
            return self.model.named(meaningful[0])
        if len(meaningful) <= 1 and starts_operand and not self.conditional:
            if following in (("punct", "+"), ("punct", "-")) and meaningful and \
                    not meaningful[0].endswith(_TYPE_SUFFIXES):
                return None  # (VALUE) + 1: not a cast, VALUE is evaluated (and is unknown)
            self.pos = index + 1
            return _KEEP_CAST  # an unknown type name: the value is kept
        return None


# --------------------------------------------------------------------------- families and results


def sanitize_family(text: str) -> str:
    """``text`` as a C identifier of at most 64 characters (used for family names)."""
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", str(text))[:64] or "DEFINES"
    if cleaned[0].isdigit():
        cleaned = ("_" + cleaned)[:64]
    return cleaned


def group_families(names: Sequence[str], family: Optional[str] = None, stem: str = "IMPORT") -> Dict[str, List[str]]:
    """Family of each name: ``family`` when given, else the part before the first ``_`` (or ``HEADER_<stem>``)."""
    groups: Dict[str, List[str]] = {}
    fallback = sanitize_family(f"HEADER_{stem}")
    for name in names:
        if family is not None:
            key = sanitize_family(family)
        else:
            core = name.lstrip("_")
            head, sep, tail = core.partition("_")
            key = sanitize_family(head) if sep and head and tail else fallback
        groups.setdefault(key, []).append(name)
    return groups


@dataclass(frozen=True)
class DefineSet:
    """The integer constants of a header and why the other definitions were skipped.

    ``definitions`` is the number of ``#define`` directives the header holds that name a macro (a name defined twice
    counts twice, and so does a definition in a line that was not read whose first bytes show it).  ``conflicts`` is
    the number of names (of ``constants``) that a later definition gives another value, ``conflict_examples`` the
    first of them; ``conflicts_unknown`` the number of names for which that could not be told (a later definition
    could not be evaluated, was malformed or is in a line that could not be read).  ``unresolved_examples`` are the
    first of the definitions skipped for a reason that is not quiet (see :data:`QUIET_REASONS`);
    :attr:`unresolved_total` counts them all.

    What of the header could not be read or evaluated is recorded once, :attr:`unread`, and every count of its content
    is a :class:`~.counts.Count` that takes its lower-bound reasons from there alone (:attr:`definitions_count`,
    :attr:`constants_count`, :attr:`families_count`, :attr:`conflicts_count`, :attr:`undecided_count`): a report
    renders only those, so one line that could not be read never leaves one count of a report exact and another one
    a lower bound for the same reason.
    """

    constants: Tuple[Tuple[str, int], ...]
    families: Mapping[str, Tuple[Tuple[str, int], ...]]
    skipped: Mapping[str, int]
    unresolved_examples: Tuple[Tuple[str, str], ...]
    conflicts: int
    lines: int
    definitions: int
    conflict_examples: Tuple[str, ...] = ()
    conflicts_unknown: int = 0

    @property
    def empty(self) -> bool:
        """Whether no integer constant was imported (the count of them, :attr:`constants_count`, says whether that
        is all there are)."""
        return not self.constants

    def _unread_lines(self) -> Tuple[str, ...]:
        return tuple(f"{SKIP_UNITS[reason]}s skipped as {reason!r} may hold integer #define lines"
                     for reason in sorted(self.skipped)
                     if reason in CAPPED_REASONS and SKIP_UNITS[reason] != DEFINITION and self.skipped[reason])

    def _unevaluated(self, but: str = "") -> Tuple[str, ...]:
        return tuple(f"definitions skipped as {reason!r} may be integer constants" for reason in sorted(self.skipped)
                     if reason in CAPPED_REASONS and SKIP_UNITS[reason] == DEFINITION and self.skipped[reason] and
                     reason != but)

    def _uncompared(self) -> Tuple[str, ...]:
        return (LATER_UNKNOWN,) if self.conflicts_unknown else ()

    @property
    def unread(self) -> Tuple[str, ...]:
        """Everything of the header that could not be read or evaluated, one text per kind: the lines that were not
        read (they may hold ``#define`` lines), the definitions a limit of this plugin, or what the view does not
        decide, left unevaluated (they may be integer constants), and the later definitions that could not be
        compared with a first one.  The one source of the lower-bound reasons of every count of the header's
        content."""
        return self._unread_lines() + self._unevaluated() + self._uncompared()

    @property
    def uncounted(self) -> Tuple[str, ...]:
        """Why the number of the header's integer constants (and families) may be larger than counted: the lines
        that were not read and the definitions that were not evaluated (see :attr:`unread`)."""
        return self._unread_lines() + self._unevaluated()

    @property
    def constants_count(self) -> Count:
        """The number of the header's integer constants: those imported, a lower bound when something that may be one
        was not read or not evaluated (see :attr:`unread`)."""
        return count_of(len(self.constants), self.uncounted)

    @property
    def families_count(self) -> Count:
        """The number of families of the header's integer constants, a lower bound as :attr:`constants_count` is."""
        return count_of(len(self.families), self.uncounted)

    @property
    def conflicts_count(self) -> Count:
        """The number of names defined again with another value: a lower bound when a line that was not read may
        hold a later definition, or a later definition could not be compared (see :attr:`unread`)."""
        return count_of(self.conflicts, self._unread_lines() + self._uncompared())

    @property
    def undecided_count(self) -> Count:
        """The number of definitions skipped because their value depends on what the view does not decide: a lower
        bound when a line was not read, or a definition not evaluated for another reason (see :attr:`unread`)."""
        return count_of(self.skipped.get(UNDECIDED, 0), self._unread_lines() + self._unevaluated(but=UNDECIDED))

    @property
    def capped(self) -> Tuple[Tuple[str, int], ...]:
        """``(reason, count)`` of every skip reason of :data:`CAPPED_REASONS` that occurred (a limit or what could
        not be read skipped lines or definitions that may be, or hold, integer constants: the caller warns about
        each, counting it in its own unit, see :func:`skip_unit`)."""
        return tuple((reason, self.skipped[reason]) for reason in sorted(self.skipped)
                     if reason in CAPPED_REASONS and self.skipped[reason])

    @property
    def definitions_count(self) -> Count:
        """The number of ``#define`` directives: a lower bound when a line that could not be read may hold one (see
        :attr:`unread`)."""
        return count_of(self.definitions, self._unread_lines())

    @property
    def unresolved_total(self) -> int:
        """How many definitions were skipped for a reason that gives examples (every one that is not quiet, and that
        counts definitions: a line or a comment is no definition)."""
        return sum(count for reason, count in self.skipped.items()
                   if reason not in QUIET_REASONS and SKIP_UNITS.get(reason, DEFINITION) == DEFINITION)


def _reserved(name: str) -> bool:
    return name.startswith("__") or (len(name) > 1 and name[0] == "_" and name[1].isupper())


def collect(table: MacroTable, names: Sequence[str], prefixes: Sequence[str] = (), keep_reserved: bool = False,
            should_cancel: Optional[Callable[[], bool]] = None, skipped: Optional[Dict[str, int]] = None
            ) -> Tuple[List[Tuple[str, int]], Dict[str, int], List[Tuple[str, str]]]:
    """Evaluate the object-like macros ``names`` of ``table``: ``(constants, skipped, unresolved examples)``.

    A name longer than :data:`.corpus.MAX_NAME` characters is skipped as
    :data:`NAME_TOO_LONG` before it is evaluated, so every constant returned
    is a name the enumeration planner and the corpus accept.  A name that is
    skipped counts every ``#define`` directive of it under its reason (the
    unit of a skip count, see :data:`SKIP_REASONS`).
    """
    counts: Dict[str, int] = skipped if skipped is not None else {}
    constants: List[Tuple[str, int]] = []
    examples: List[Tuple[str, str]] = []

    def skip(name: str, reason: str) -> None:
        counts[reason] = counts.get(reason, 0) + table.directives.get(name, 1)
        if reason not in _QUIET_REASONS and len(examples) < MAX_EXAMPLES:
            examples.append((name, reason))

    out_of_budget = False
    for position, name in enumerate(names):
        if should_cancel is not None and position % _POLL_DEFINES == 0 and should_cancel():
            raise AnalysisCancelled("cancelled while evaluating the header")
        macro = table.macros.get(name)
        if macro is None:
            continue
        if not macro.object_like:
            counts[FUNCTION_LIKE] = counts.get(FUNCTION_LIKE, 0) + table.directives.get(name, 1)
            continue
        if not keep_reserved and _reserved(name):
            skip(name, RESERVED)
            continue
        if prefixes and not name.startswith(tuple(prefixes)):
            skip(name, NOT_SELECTED)
            continue
        if not macro.body and not macro.problem:
            skip(name, NO_VALUE)
            continue
        if len(name) > MAX_NAME:  # no enumeration member or corpus entry takes it, so it is never evaluated
            skip(name, NAME_TOO_LONG)
            continue
        if out_of_budget:
            skip(name, WORK_LIMIT)
            continue
        try:
            constants.append((name, table.evaluate(name).value))
        except _Unresolved as exc:
            skip(name, exc.reason)
        except _WorkLimit:
            out_of_budget = True
            skip(name, WORK_LIMIT)
    return constants, counts, examples


def parse_defines(raw: bytes, data_model: Union[str, Sequence[str]], prefixes: Sequence[str] = (),
                  should_cancel: Optional[Callable[[], bool]] = None, *, family: Optional[str] = None,
                  stem: str = "IMPORT", keep_reserved: bool = False,
                  char_signed: Union[bool, Sequence[bool]] = True) -> DefineSet:
    """The integer ``#define`` constants of the header ``raw`` (see the module documentation).

    ``prefixes`` keeps only names starting with one of them; ``family``
    puts every constant into one family instead of grouping by the part
    before the first ``_``; ``stem`` names the fallback family
    ``HEADER_<stem>``.  Names reserved for the implementation (``__x``,
    ``_X``) are skipped unless ``keep_reserved``.  ``data_model`` is the
    target's data model, or a sequence of the ones it may have;
    ``char_signed`` tells whether plain ``char`` is signed on the target
    (``'\\xff'`` and ``(char)0xff`` are -1 then, 255 otherwise; see
    :func:`.context.char_signed`), or is a sequence of the possibilities.  A
    name whose value differs between the possibilities is skipped as
    :data:`UNDECIDED`.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError(f"parse_defines needs bytes, not {type(raw).__name__}")
    if isinstance(prefixes, str) or any(not isinstance(p, str) or not p for p in prefixes):
        raise ValueError("prefixes must be a sequence of non-empty strings")
    raw = bytes(raw)
    if len(raw) > MAX_FILE:
        raise LimitError(f"the header is larger than {MAX_FILE} bytes")
    data, _encoding, bad = decode_header(raw)
    table = MacroTable(data_model, should_cancel, char_signed)
    skipped: Dict[str, int] = {}
    counter = [0]
    directives = 0  # every #define directive read (for the cancellation checks)
    seen_defines = 0  # the #define directives that name a macro (also a name defined again)
    for line in header_lines(data, skipped, should_cancel, counter, bad):
        if line.text is None:  # what a line that could not be read may define is never taken from a later line
            kind, name = line.directive
            if kind == DEFINE and name:
                table.unread_define(name)
                seen_defines += 1
            elif kind == UNDEF:
                table.undef(name)
            elif kind == UNTOLD:
                table.unread_untold()
            continue
        text = line.text
        stripped = text.lstrip()
        if not stripped.startswith("#"):
            continue
        directive = stripped[1:].lstrip()
        if directive.startswith("define") and (len(directive) == 6 or directive[6].isspace()):
            name, reason = table.define(directive[6:].lstrip())
            if reason:
                skipped[reason] = skipped.get(reason, 0) + 1
            if name is not None:
                seen_defines += 1
            directives += 1
            if should_cancel is not None and directives % _POLL_DEFINES == 0 and should_cancel():
                raise AnalysisCancelled("cancelled while reading the header")
        elif directive.startswith("undef") and (len(directive) == 5 or directive[5].isspace()):
            table.undef(directive[5:])
    constants, skipped, examples = collect(table, list(table.order), prefixes, keep_reserved, should_cancel, skipped)
    groups = group_families([name for name, _v in constants], family, stem)
    if len(groups) > MAX_FAMILIES:
        raise LimitError(f"the header's constants fall into more than {MAX_FAMILIES} families")
    values = dict(constants)
    conflicting, unknown = table.conflicts(values)
    families = MappingProxyType({key: tuple((name, values[name]) for name in members)
                                 for key, members in sorted(groups.items())})
    return DefineSet(tuple(constants), families, MappingProxyType(dict(sorted(skipped.items()))), tuple(examples),
                     len(conflicting), counter[0], seen_defines, conflicting[:MAX_EXAMPLES], len(unknown))
