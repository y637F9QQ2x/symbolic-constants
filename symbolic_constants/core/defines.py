"""Integer ``#define`` constants of a C header: a small preprocessor and a constant-expression evaluator.

:func:`parse_defines` reads a header line by line through
:class:`~.bytereader.ByteReader`, joins backslash continuations, removes
``/* */`` comments (also across lines) and ``//`` comments outside string
and character literals, and records every ``#define`` and ``#undef``.
Conditionals (``#if``, ``#ifdef``...) are ignored: the first definition of
a name wins and later different ones are counted as conflicts.

Every object-like macro is then expanded (function-like macros such as
``_HRESULT_TYPEDEF_``, ``CTL_CODE`` or ``MAKE_HRESULT`` included, with the
usual hide sets so ``#define A B`` / ``#define B A`` ends as *unresolved*)
and evaluated with C's integer rules: literal types and suffixes, integer
promotion, the usual arithmetic conversions, and casts whose widths follow
the data model (``LONG`` is a signed 32-bit int, ``ULONG_PTR`` and pointers
are pointer-sized, ``long`` is 64-bit only under LP64).  So
``((HKEY)(ULONG_PTR)((LONG)0x80000002))`` is ``0xffffffff80000002`` for
64-bit Windows and ``0x80000002`` for 32-bit targets.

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

import re
from collections import deque
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Deque, Dict, FrozenSet, Iterator, List, Mapping, Optional, Sequence, Tuple

from .bytereader import ByteReader
from .errors import AnalysisCancelled, LimitError, ParseError

__all__ = [
    "MAX_BODY",
    "MAX_DEFINES",
    "MAX_DEPTH",
    "MAX_EXPANDED",
    "MAX_EXPR_TOKENS",
    "MAX_FILE",
    "MAX_LINE",
    "MAX_LINES",
    "DefineSet",
    "MacroTable",
    "decode_header",
    "group_families",
    "logical_lines",
    "parse_defines",
    "sanitize_family",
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
_QUIET_REASONS = frozenset({NO_VALUE, RESERVED, FUNCTION_LIKE, NOT_SELECTED})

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


def decode_header(raw: bytes) -> Tuple[bytes, Optional[str]]:
    """``raw`` as UTF-8-compatible bytes: a UTF-8 BOM is dropped, UTF-16 (with BOM) is re-encoded.

    Returns the bytes and the name of the encoding that was converted, if any.
    """
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:], "utf-8-sig"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16-le" if raw.startswith(b"\xff\xfe") else "utf-16-be"
        text = raw[2:2 + (len(raw) - 2) // 2 * 2].decode(encoding, "replace")
        return text.encode("utf-8", "replace"), "utf-16"
    return raw, None


def _decode_line(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def logical_lines(raw: bytes, skipped: Dict[str, int], should_cancel: Optional[Callable[[], bool]] = None,
                  counter: Optional[List[int]] = None) -> Iterator[Tuple[int, str]]:
    """``(line number, text)`` of every logical line, comments removed and continuations joined.

    Over-long physical or logical lines are skipped and counted in
    ``skipped``; more than :data:`MAX_LINES` physical lines raise
    :class:`LimitError`.  ``counter[0]`` (when given) is kept equal to the
    number of physical lines read so far.  ``should_cancel`` is asked every
    1024 lines and every 64 KiB of input, whichever comes first.
    """
    reader = ByteReader(raw)
    out: List[str] = []
    out_len = 0
    in_block = in_line_comment = False
    quote = ""
    start = 0
    number = 0
    dropped = False
    next_poll = _POLL_BYTES
    while True:
        if should_cancel is not None and reader.pos >= next_poll:
            next_poll = reader.pos + _POLL_BYTES
            if should_cancel():
                raise AnalysisCancelled("cancelled while reading the header")
        try:
            data = reader.line(MAX_LINE)
        except LimitError:
            number += 1
            if counter is not None:
                counter[0] = number
            skipped[LINE_TOO_LONG] = skipped.get(LINE_TOO_LONG, 0) + 1
            out, out_len, quote, in_line_comment, dropped = [], 0, "", False, False
            continue
        if data is None:
            break
        number += 1
        if counter is not None:
            counter[0] = number
        if number > MAX_LINES:
            raise LimitError(f"the header has more than {MAX_LINES} lines")
        if should_cancel is not None and number % _POLL_LINES == 0:
            next_poll = reader.pos + _POLL_BYTES
            if should_cancel():
                raise AnalysisCancelled("cancelled while reading the header")
        text = _decode_line(data)
        if not out and not in_block:
            start = number
        continued = text.endswith("\\")
        if continued:
            text = text[:-1]
        if in_line_comment:
            in_line_comment = continued
            if continued:
                continue
            text = ""
        pieces: List[str] = []
        index = 0
        length = len(text)
        while index < length:
            if in_block:
                end = text.find("*/", index)
                if end < 0:
                    index = length
                    break
                in_block = False
                index = end + 2
                pieces.append(" ")
                continue
            char = text[index]
            if quote:
                pieces.append(char)
                if char == "\\" and index + 1 < length:
                    pieces.append(text[index + 1])
                    index += 2
                    continue
                if char == quote:
                    quote = ""
                index += 1
                continue
            if char in "\"'":
                quote = char
                pieces.append(char)
                index += 1
                continue
            if char == "/" and index + 1 < length and text[index + 1] in "*/":
                if text[index + 1] == "*":
                    in_block = True
                    index += 2
                    continue
                in_line_comment = continued
                break
            pieces.append(char)
            index += 1
        piece = "".join(pieces)
        out_len += len(piece)
        if out_len > MAX_LINE:
            dropped = True
        else:
            out.append(piece)
        if continued or in_block:
            continue
        if dropped:
            skipped[LINE_TOO_LONG] = skipped.get(LINE_TOO_LONG, 0) + 1
        else:
            yield start, "".join(out)
        out, out_len, quote, dropped = [], 0, "", False
    if in_block:
        skipped[UNTERMINATED_COMMENT] = skipped.get(UNTERMINATED_COMMENT, 0) + 1
    if out and not dropped:
        yield start, "".join(out)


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
    """Widths of ``long`` and pointers for one data model, and a memo of parsed literals."""

    def __init__(self, name: str) -> None:
        if name not in DATA_MODELS:
            raise ValueError(f"unknown data model {name!r}")
        self.name = name
        self.long_bits = 64 if name == "LP64" else 32
        self.ptr_bits = 32 if name == "ILP32" else 64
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
                result = self.literal(text) if kind == "num" else _char_value(text)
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
        """The type of a list of C type keywords (``unsigned long long``); :data:`_BOOL_CAST` for ``_Bool``."""
        if any(w in ("float", "double") for w in words):
            raise _Unresolved(FLOATING)
        signed = "unsigned" not in words
        longs = words.count("long")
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


def _char_value(text: str) -> CValue:
    """A character constant: ``'A'`` is 65, ``'ABCD'`` packs big-endian as GCC and MSVC do (an int).

    An unterminated constant (the tokenizer lets it run to the end of the
    line) and one of more than four characters are malformed; the scan stops
    at the fifth character, so a long one costs no more than a short one.
    """
    open_quote = text.find("'")
    if open_quote < 0 or len(text) - open_quote < 2 or not text.endswith("'"):
        raise _Unresolved(BAD_NUMBER)
    body_end = len(text) - 1
    codes: List[int] = []
    index = open_quote + 1
    while index < body_end:
        if len(codes) == 4:
            raise _Unresolved(BAD_NUMBER)
        if text[index] == "\\":
            code, index = _escape(text, index, body_end)
        else:
            code, index = ord(text[index]), index + 1
        codes.append(code)
    if not codes:
        raise _Unresolved(BAD_NUMBER)
    if len(codes) == 1:
        return _wrap(codes[0], _INT)
    value = 0
    for code in codes:
        value = (value << 8) | (code & 0xFF)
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


class MacroTable:
    """The macros of one header (first definition wins) and their evaluation under a data model.

    ``should_cancel`` (optional) is asked every 65,536 units of expansion
    work and raises :class:`AnalysisCancelled` when it returns True.
    ``built`` counts the token entries the current evaluation materialized
    (pushed object-like bodies and substituted function-like bodies) and
    ``peak`` the most of any evaluation; neither ever exceeds
    :data:`MAX_EXPANDED`.
    """

    def __init__(self, data_model: str, should_cancel: Optional[Callable[[], bool]] = None) -> None:
        self.model = _Model(data_model)
        self.macros: Dict[str, Macro] = {}
        #: Names in the order they were (last) defined; a dict keeps insertion order and removes in O(1).
        self.order: Dict[str, None] = {}
        self.conflicts = 0
        self.conflict_names: List[str] = []
        self.work = 0
        self.built = 0
        self.peak = 0
        self._expanded = 0
        self._should_cancel = should_cancel
        self._next_poll = _POLL_WORK

    # -- definitions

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
                return name, MALFORMED
            raw = [p.strip() for p in rest[1:close].split(",")] if rest[1:close].strip() else []
            if raw and raw[-1].endswith("..."):
                problem = VARIADIC
                raw[-1] = raw[-1][:-3].strip() or "__VA_ARGS__"
            if any(_IDENTIFIER.fullmatch(p) is None for p in raw) or len(set(raw)) != len(raw):
                return name, MALFORMED
            params = tuple(raw)
            rest = rest[close + 1:]
        elif rest and not rest[0].isspace():
            return name, MALFORMED
        source = rest.strip()
        known = self.macros.get(name)
        if known is not None and known.params == params and known.source == source:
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
            if not known.same_as(macro):
                self.conflicts += 1
                if len(self.conflict_names) < MAX_EXAMPLES:
                    self.conflict_names.append(name)
            return name, ""
        if len(self.macros) >= MAX_DEFINES:
            raise LimitError(f"more than {MAX_DEFINES} macro definitions")
        self.macros[name] = macro
        self.order[name] = None
        return name, ""

    def undef(self, text: str) -> None:
        """Forget a macro (``#undef``); a later ``#define`` of the name is a new definition."""
        match = _IDENTIFIER.match(text.strip())
        if match is not None and self.macros.pop(match.group(), None) is not None:
            self.order.pop(match.group(), None)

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
        macro = self.macros[name]
        if macro.problem:
            raise _Unresolved(macro.problem)
        if not macro.body:
            raise _Unresolved(NO_VALUE)
        self._expanded = self.built = 0
        tokens = [t for t, _h in self.expand([(("id", name), frozenset())])]
        return _Evaluator(tokens, self.model, conditional=False, tick=self._tick).run()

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
    """The integer constants of a header and why the other definitions were skipped."""

    constants: Tuple[Tuple[str, int], ...]
    families: Mapping[str, Tuple[Tuple[str, int], ...]]
    skipped: Mapping[str, int]
    unresolved_examples: Tuple[Tuple[str, str], ...]
    conflicts: int
    lines: int
    definitions: int
    conflict_examples: Tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not self.constants


def _reserved(name: str) -> bool:
    return name.startswith("__") or (len(name) > 1 and name[0] == "_" and name[1].isupper())


def collect(table: MacroTable, names: Sequence[str], prefixes: Sequence[str] = (), keep_reserved: bool = False,
            should_cancel: Optional[Callable[[], bool]] = None, skipped: Optional[Dict[str, int]] = None
            ) -> Tuple[List[Tuple[str, int]], Dict[str, int], List[Tuple[str, str]]]:
    """Evaluate the object-like macros ``names`` of ``table``: ``(constants, skipped, unresolved examples)``."""
    counts: Dict[str, int] = skipped if skipped is not None else {}
    constants: List[Tuple[str, int]] = []
    examples: List[Tuple[str, str]] = []

    def skip(name: str, reason: str) -> None:
        counts[reason] = counts.get(reason, 0) + 1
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
            counts[FUNCTION_LIKE] = counts.get(FUNCTION_LIKE, 0) + 1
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


def parse_defines(raw: bytes, data_model: str, prefixes: Sequence[str] = (),
                  should_cancel: Optional[Callable[[], bool]] = None, *, family: Optional[str] = None,
                  stem: str = "IMPORT", keep_reserved: bool = False) -> DefineSet:
    """The integer ``#define`` constants of the header ``raw`` (see the module documentation).

    ``prefixes`` keeps only names starting with one of them; ``family``
    puts every constant into one family instead of grouping by the part
    before the first ``_``; ``stem`` names the fallback family
    ``HEADER_<stem>``.  Names reserved for the implementation (``__x``,
    ``_X``) are skipped unless ``keep_reserved``.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError(f"parse_defines needs bytes, not {type(raw).__name__}")
    if isinstance(prefixes, str) or any(not isinstance(p, str) or not p for p in prefixes):
        raise ValueError("prefixes must be a sequence of non-empty strings")
    raw = bytes(raw)
    if len(raw) > MAX_FILE:
        raise LimitError(f"the header is larger than {MAX_FILE} bytes")
    data, _encoding = decode_header(raw)
    table = MacroTable(data_model, should_cancel)
    skipped: Dict[str, int] = {}
    counter = [0]
    seen_defines = 0
    for _number, text in logical_lines(data, skipped, should_cancel, counter):
        stripped = text.lstrip()
        if not stripped.startswith("#"):
            continue
        directive = stripped[1:].lstrip()
        if directive.startswith("define") and (len(directive) == 6 or directive[6].isspace()):
            name, reason = table.define(directive[6:].lstrip())
            if reason:
                skipped[reason] = skipped.get(reason, 0) + 1
            seen_defines += 1
            if should_cancel is not None and seen_defines % _POLL_DEFINES == 0 and should_cancel():
                raise AnalysisCancelled("cancelled while reading the header")
        elif directive.startswith("undef") and (len(directive) == 5 or directive[5].isspace()):
            table.undef(directive[5:])
    constants, skipped, examples = collect(table, list(table.order), prefixes, keep_reserved, should_cancel, skipped)
    groups = group_families([name for name, _v in constants], family, stem)
    if len(groups) > MAX_FAMILIES:
        raise LimitError(f"the header's constants fall into more than {MAX_FAMILIES} families")
    values = dict(constants)
    families = MappingProxyType({key: tuple((name, values[name]) for name in members)
                                 for key, members in sorted(groups.items())})
    return DefineSet(tuple(constants), families, MappingProxyType(dict(sorted(skipped.items()))), tuple(examples),
                     table.conflicts, counter[0], len(table.macros), tuple(table.conflict_names))
