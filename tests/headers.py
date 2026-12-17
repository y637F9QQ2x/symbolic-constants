"""Synthetic C headers for the #define parser tests.

They are written here in their own layout and with their own helper macro
names, not copied from any SDK: only the constructs are the familiar ones
(a function-like typedef macro, a shift-built I/O control code, a signed
value widened to a pointer-sized handle), and the constant names and values
are the public facts the tests check.
"""

from __future__ import annotations

from typing import Sequence, Tuple

LF = "\n"


def lines(*items: str) -> bytes:
    return (LF.join(items) + LF).encode("utf-8")


def ntstatus_style(codes: Sequence[Tuple[str, int]] = (("STATUS_ACCESS_DENIED", 0xC0000022),
                                                     ("STATUS_FATAL_APP_EXIT", 0x40000015),
                                                     ("STATUS_SUCCESS", 0))) -> bytes:
    """``#define NAME ((NTSTATUS)0x...L)`` lines, as status headers write them."""
    return lines("#ifndef _STATUS_STYLE_", "#define _STATUS_STYLE_",
                 *[f"#define {name:<40} ((NTSTATUS)0x{value:08X}L)    // a comment" for name, value in codes],
                 "#endif")


def winerror_style() -> bytes:
    """HRESULTs through a function-like cast macro and a macro that builds one from its three fields."""
    return lines(
        "#define AS_RESULT(value) ((HRESULT)(value))",
        "#define FAC_W32 7",
        "#define SEV_FAIL 1",
        "#define BUILD_RESULT(s, f, c) \\",
        "  ((HRESULT)((((unsigned long)(s)) << 31) | \\",
        "             (((unsigned long)(f)) << 16) | ((unsigned long)(c))))",
        "#define E_FAIL AS_RESULT(0x80004005L)",
        "#define E_ACCESSDENIED AS_RESULT(0x80070005L)",
        "#define S_OK ((HRESULT)0L)",
        "#define MY_ERROR BUILD_RESULT(SEV_FAIL, FAC_W32, 5)",
    )


def ctl_code_style() -> bytes:
    """Device I/O control codes built by shifting four fields together, over continuation lines."""
    return lines(
        "#define IO_CODE(dev, fn, how, acc) \\",
        "  (((dev) << 16) | ((acc) << 14) | \\",
        "   ((fn) << 2) | (how))",
        "#define DEVICE_KIND 0x22",
        "#define BUFFERED_IO 0",
        "#define DIRECT_NONE 3",
        "#define ANY_RIGHTS 0",
        "#define FILE_READ_ACCESS (1)",
        "#define IOCTL_SAMPLE_READ IO_CODE(DEVICE_KIND, 0x800, BUFFERED_IO, FILE_READ_ACCESS)",
        "#define IOCTL_SAMPLE_RAW IO_CODE(DEVICE_KIND, 0x801, DIRECT_NONE, ANY_RIGHTS)",
    )


def registry_style() -> bytes:
    """Predefined keys: a signed 32-bit value converted to a pointer-sized handle."""
    return lines(
        "#define HKEY_CLASSES_ROOT ((HKEY)(ULONG_PTR)(LONG)0x80000000)",
        "#define HKEY_LOCAL_MACHINE ((HKEY)(ULONG_PTR)(LONG)0x80000002)",
        "#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)(-1))",
        "#define INFINITE 0xFFFFFFFF /* wait without a time limit */",
    )


def data_model_style() -> bytes:
    """Values whose width depends on the data model (long and pointers)."""
    return lines(
        "#define ALL_LONG_BITS (~0UL)",
        "#define MINUS_ONE_LONG ((long)-1)",
        "#define POINTER_MINUS_ONE ((void *)-1)",
        "#define LONG_SHIFT (1L << 40)",
        "#define FIXED_64 0xFFFFFFFFFFFFFFFFULL",
    )


def recursive_and_malformed() -> bytes:
    """Self-reference, mutual recursion, # and ##, variadic, unbalanced and empty macros."""
    return lines(
        "#define SELF SELF",
        "#define PING PONG",
        "#define PONG PING",
        "#define STRINGIFY(x) #x",
        "#define PASTE(a, b) a ## b",
        "#define USES_PASTE PASTE(1, 2)",
        "#define VARIADIC(...) __VA_ARGS__",
        "#define USES_VARIADIC VARIADIC(1)",
        "#define UNBALANCED (1 + 2",
        "#define EMPTY",
        "#define",
        "#define 9BAD 1",
        "#define BAD_PARAMS(a, a) a",
        "#define NOT_CLOSED(a 1",
        "#define GOOD 42",
    )
