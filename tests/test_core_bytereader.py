"""Bounds-checked reading and bounded gzip decoding."""

from __future__ import annotations

import gzip
import random
import zlib

import pytest

from symbolic_constants.core.bytereader import HARD_CEILING, ByteReader, gunzip_bounded
from symbolic_constants.core.errors import LimitError, ParseError


def test_sequential_reads_and_bounds():
    reader = ByteReader(b"\x01\x02\x03\x04")
    assert len(reader) == 4 and reader.remaining == 4 and not reader.at_end and reader.peek() == 1
    assert reader.u8() == 1 and reader.take(2) == b"\x02\x03" and reader.pos == 3
    reader.skip(1)
    assert reader.at_end and reader.peek() == -1 and reader.remaining == 0
    with pytest.raises(ParseError, match="no byte left"):
        reader.u8()
    with pytest.raises(ParseError, match="truncated"):
        reader.take(1)
    with pytest.raises(ParseError):
        reader.skip(1)
    with pytest.raises(ParseError):
        reader.take(-1)
    with pytest.raises(ParseError):
        reader.take(True)
    reader.pos = 1
    assert reader.u8() == 2
    for bad in (-1, 5, True, "1"):
        with pytest.raises(ParseError):
            reader.pos = bad


def test_accepts_bytes_like_objects_only():
    assert ByteReader(bytearray(b"ab")).take(2) == b"ab"
    assert ByteReader(memoryview(b"abcd")[1:3]).take(2) == b"bc"
    assert ByteReader(memoryview(b"abcd").cast("H")).take(4) == b"abcd"
    with pytest.raises(TypeError):
        ByteReader("text")


@pytest.mark.parametrize("data, expected", [
    (b"a\nb\r\nc\rd", [b"a", b"b", b"c", b"d"]),
    (b"a\n", [b"a"]),
    (b"\n\n", [b"", b""]),
    (b"", []),
    (b"last", [b"last"]),
    (b"x\r", [b"x"]),
    (b"x\r\r\ny", [b"x", b"", b"y"]),
])
def test_lines_split_on_lf_crlf_and_cr(data, expected):
    reader = ByteReader(data)
    out = []
    while True:
        line = reader.line(16)
        if line is None:
            break
        out.append(line)
    assert out == expected


def test_line_of_exactly_max_len_and_longer_lines_are_skipped():
    reader = ByteReader(b"12345\n123456\nok\n" + b"z" * 200 + b"\r\nend")
    assert reader.line(5) == b"12345"
    with pytest.raises(LimitError):
        reader.line(5)
    assert reader.line(5) == b"ok"
    with pytest.raises(LimitError):
        reader.line(5)
    assert reader.line(5) == b"end"
    assert reader.line(5) is None
    tail = ByteReader(b"y" * 10)
    with pytest.raises(LimitError):
        tail.line(4)
    assert tail.at_end
    with pytest.raises(ValueError):
        tail.line(-1)


def test_skipping_an_over_long_line_crosses_windows():
    reader = ByteReader(b"q" * (200 * 1024) + b"\rafter")
    with pytest.raises(LimitError):
        reader.line(10)
    assert reader.line(10) == b"after"
    crlf = ByteReader(b"q" * 70000 + b"\r\nnext")
    with pytest.raises(LimitError):
        crlf.line(10)
    assert crlf.line(10) == b"next"


def test_gunzip_round_trip_and_limits():
    payload = b"symbolic" * 1000
    packed = gzip.compress(payload, mtime=0)
    assert gunzip_bounded(packed, len(payload)) == payload
    assert gunzip_bounded(memoryview(packed)) == payload
    with pytest.raises(LimitError):
        gunzip_bounded(packed, len(payload) - 1)
    bomb = gzip.compress(b"\0" * (4 * 1024 * 1024), mtime=0)
    with pytest.raises(LimitError):
        gunzip_bounded(bomb, 1024 * 1024)
    assert gunzip_bounded(gzip.compress(b"", mtime=0), 0) == b""


@pytest.mark.parametrize("data, message", [
    (b"", "magic"),
    (b"PK\x03\x04", "magic"),
    (gzip.compress(b"abc", mtime=0)[:-3], "truncated"),
    (gzip.compress(b"abc", mtime=0) + b"junk", "trailing"),
    (gzip.compress(b"abc", mtime=0) + gzip.compress(b"def", mtime=0), "trailing"),
    (b"\x1f\x8b\x08\x00" + b"\xff" * 20, "corrupt"),
])
def test_gunzip_rejects_bad_streams(data, message):
    with pytest.raises(ParseError, match=message):
        gunzip_bounded(data, 1024)


def test_gunzip_rejects_raw_zlib_and_bad_arguments():
    with pytest.raises(ParseError):
        gunzip_bounded(zlib.compress(b"abc"), 1024)
    with pytest.raises(TypeError):
        gunzip_bounded("text", 10)
    for limit in (-1, HARD_CEILING + 1, True):
        with pytest.raises(ValueError):
            gunzip_bounded(b"\x1f\x8b", limit)


def test_gunzip_large_input_is_fed_in_chunks():
    payload = random.Random(7).randbytes(600 * 1024) if hasattr(random.Random, "randbytes") else \
        bytes(random.Random(7).getrandbits(8) for _ in range(600 * 1024))
    packed = gzip.compress(payload, compresslevel=1, mtime=0)
    assert len(packed) > 256 * 1024
    assert gunzip_bounded(packed, len(payload)) == payload
    with pytest.raises(ParseError, match="trailing"):
        gunzip_bounded(packed + b"\0" * (300 * 1024), len(payload))


class _CountingBytes(bytes):
    """bytes that record the span of every ``find`` (to prove the line search is linear)."""

    spans: list = []

    def find(self, sub, start=None, end=None):  # type: ignore[override]
        first = 0 if start is None else start
        last = len(self) if end is None else end
        _CountingBytes.spans.append((sub, max(0, last - first)))
        return super().find(sub, first, last)


def test_line_search_is_linear_in_the_input():
    """Short lines cost their own length: the CR search stops at the LF, and only the line is copied."""
    _CountingBytes.spans = []
    data = _CountingBytes(b"\n" * 5000 + b"ab\r\ncd\n" + b"x" * 100 + b"\n")
    reader = ByteReader(data)
    lines = []
    while True:
        line = reader.line(64 * 1024)
        if line is None:
            break
        lines.append(line)
    assert lines == [b""] * 5000 + [b"ab", b"cd", b"x" * 100]
    cr_spans = [span for sub, span in _CountingBytes.spans if sub == b"\r"]
    assert len(cr_spans) == len(lines) and max(cr_spans) <= 100  # never the 64 KiB window
    assert sum(cr_spans) <= len(data)


def test_other_buffers_are_read_like_bytes():
    raw = b"one\r\ntwo\rthree\n" + b"z" * 40 + b"\nend"
    for data in (raw, bytearray(raw), memoryview(raw), memoryview(b"__" + raw)[2:]):
        reader = ByteReader(data)
        out = []
        while True:
            try:
                line = reader.line(16)
            except LimitError:
                out.append(None)
                continue
            if line is None:
                break
            assert isinstance(line, bytes)
            out.append(line)
        assert out == [b"one", b"two", b"three", None, b"end"]
