"""A bounds-checked reader over a ``memoryview`` and a bounded gzip decoder.

Every parser of the core reads its input through :class:`ByteReader`: a read
past the end raises :class:`~.errors.ParseError`, never ``IndexError``, and
no size or offset taken from the input is trusted.  Searches for line ends
look at one window of at most ``max_len + 1`` bytes (64 KiB per step while an
over-long line is skipped, or while :meth:`ByteReader.span` finds the end of a
line of any length), so no single call scans a whole large buffer; the
search for a carriage return stops at the line feed that ends the line, and
only the line itself is copied, so reading a buffer line by line is linear.
"""

from __future__ import annotations

import zlib
from typing import List, Optional, Tuple, Union

from .errors import LimitError, ParseError

__all__ = ["CORPUS_LIMIT", "HARD_CEILING", "ByteReader", "gunzip_bounded"]

#: The most decompressed bytes the bundled corpus may expand to.
CORPUS_LIMIT = 16 * 1024 * 1024
#: The most decompressed bytes any caller may ask :func:`gunzip_bounded` for.
HARD_CEILING = 256 * 1024 * 1024
#: Bytes looked at per step while the rest of an over-long line is skipped.
_SKIP_WINDOW = 64 * 1024
#: Compressed bytes handed to the decompressor per call.
_INPUT_CHUNK = 256 * 1024

Buffer = Union[bytes, bytearray, memoryview]


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class ByteReader:
    """Sequential reads from a byte buffer; every read is checked against the end."""

    __slots__ = ("_view", "_raw", "_pos")

    def __init__(self, data: Buffer) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"ByteReader needs bytes, not {type(data).__name__}")
        view = memoryview(data)
        if view.ndim != 1 or view.format != "B":
            view = view.cast("B")
        self._view = view
        # bytes and bytearray are searched in place (find with bounds); another buffer is copied once.
        self._raw: Union[bytes, bytearray] = data if isinstance(data, (bytes, bytearray)) else view.tobytes()
        self._pos = 0

    def __len__(self) -> int:
        return len(self._view)

    @property
    def pos(self) -> int:
        """The offset of the next byte to read."""
        return self._pos

    @pos.setter
    def pos(self, value: int) -> None:
        if not _is_int(value) or not 0 <= value <= len(self._view):
            raise ParseError(f"position {value!r} is outside the buffer")
        self._pos = value

    @property
    def remaining(self) -> int:
        """Bytes left after :attr:`pos`."""
        return len(self._view) - self._pos

    @property
    def at_end(self) -> bool:
        return self._pos >= len(self._view)

    def take(self, count: int) -> bytes:
        """The next ``count`` bytes; :class:`ParseError` when fewer are left."""
        if not _is_int(count) or count < 0:
            raise ParseError(f"invalid read size {count!r}", self._pos)
        if count > self.remaining:
            raise ParseError(f"truncated: {count} bytes wanted, {self.remaining} left", self._pos)
        start = self._pos
        self._pos += count
        return bytes(self._view[start:self._pos])

    def skip(self, count: int) -> None:
        """Move past ``count`` bytes (checked like :meth:`take`)."""
        if not _is_int(count) or count < 0 or count > self.remaining:
            raise ParseError(f"cannot skip {count!r} bytes, {self.remaining} left", self._pos)
        self._pos += count

    def u8(self) -> int:
        """The next byte."""
        if self._pos >= len(self._view):
            raise ParseError("truncated: no byte left", self._pos)
        value = self._view[self._pos]
        self._pos += 1
        return value

    def peek(self) -> int:
        """The next byte without consuming it, or -1 at the end."""
        return self._view[self._pos] if self._pos < len(self._view) else -1

    def _line_end(self, start: int, end: int) -> int:
        """The offset of the first LF or CR in ``[start, end)``, or -1.

        The CR search is bounded by the LF found, so each byte is looked at
        about once however short the lines are.
        """
        raw = self._raw
        feed = raw.find(b"\n", start, end)
        ret = raw.find(b"\r", start, feed if feed >= 0 else end)
        return ret if ret >= 0 else feed

    def _after_terminator(self, end: int) -> int:
        """The offset after the line terminator at ``end`` (CRLF counts as one)."""
        if self._raw[end] == 0x0D and end + 1 < len(self._raw) and self._raw[end + 1] == 0x0A:
            return end + 2
        return end + 1

    def _skip_rest_of_line(self, pos: int) -> int:
        """The offset after the line end at or after ``pos`` (the buffer end when there is none)."""
        total = len(self._view)
        while pos < total:
            window_end = min(total, pos + _SKIP_WINDOW)
            end = self._line_end(pos, window_end)
            if end >= 0:
                return self._after_terminator(end)
            pos = window_end
        return total

    def span(self) -> Optional[Tuple[int, int]]:
        """``(start, end)`` of the next line without its terminator (LF, CRLF or CR), whatever its length, and the
        reader moves past it; ``None`` at the end of the buffer.  Nothing is copied: the line end is searched one
        window of 64 KiB at a time, so no single call scans more than that."""
        total = len(self._view)
        start = self._pos
        if start >= total:
            return None
        pos = start
        while pos < total:
            window_end = min(total, pos + _SKIP_WINDOW)
            end = self._line_end(pos, window_end)
            if end >= 0:
                self._pos = self._after_terminator(end)
                return start, end
            pos = window_end
        self._pos = total
        return start, total

    def line(self, max_len: int) -> Optional[bytes]:
        """The next line without its terminator (LF, CRLF or CR); ``None`` at the end of the buffer.

        A line longer than ``max_len`` bytes is skipped up to its terminator
        and :class:`LimitError` is raised, so the caller can count it and go
        on with the next line.
        """
        if not _is_int(max_len) or max_len < 0:
            raise ValueError("max_len must be a non-negative int")
        total = len(self._view)
        start = self._pos
        if start >= total:
            return None
        window_end = min(total, start + max_len + 1)
        end = self._line_end(start, window_end)  # at most start + max_len: the window holds max_len + 1 bytes
        if end >= 0:
            self._pos = self._after_terminator(end)
            return bytes(self._raw[start:end])
        if window_end == total and total - start <= max_len:
            self._pos = total
            return bytes(self._raw[start:total])
        self._pos = self._skip_rest_of_line(window_end)
        raise LimitError(f"line longer than {max_len} bytes", start)


def gunzip_bounded(raw: Buffer, limit: int = CORPUS_LIMIT) -> bytes:
    """Decompress one gzip member, refusing output larger than ``limit`` bytes.

    The decompressor is fed in chunks and asked for at most
    ``limit - produced + 1`` bytes per call, so a decompression bomb stops
    as soon as it passes ``limit``.  A truncated stream, a corrupt stream,
    trailing data and a missing gzip header raise :class:`ParseError`.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError(f"gunzip_bounded needs bytes, not {type(raw).__name__}")
    if not _is_int(limit) or not 0 <= limit <= HARD_CEILING:
        raise ValueError(f"limit must be an int from 0 to {HARD_CEILING}")
    data = bytes(raw)
    if data[:2] != b"\x1f\x8b":
        raise ParseError("not a gzip stream (bad magic)", 0)
    decompressor = zlib.decompressobj(31)
    parts: List[bytes] = []
    total = 0
    position = 0
    try:
        while position < len(data) and not decompressor.eof:
            piece = data[position:position + _INPUT_CHUNK]
            position += len(piece)
            while True:
                block = decompressor.decompress(piece, limit - total + 1)
                total += len(block)
                if total > limit:
                    raise LimitError(f"decompressed data is larger than {limit} bytes")
                parts.append(block)
                piece = decompressor.unconsumed_tail
                if decompressor.eof or (not piece and not block):
                    break
    except zlib.error as exc:
        raise ParseError(f"corrupt gzip stream: {exc}") from None
    if not decompressor.eof:
        raise ParseError("truncated gzip stream")
    if decompressor.unused_data or position < len(data):
        raise ParseError("trailing data after the gzip stream")
    return b"".join(parts)
