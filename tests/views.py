"""Builders of fake views, functions, instructions and HLIL lines for the adapter and plugin tests."""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

import binaryninja as bn

TT = bn.InstructionTextTokenType
OP = bn.HighLevelILOperation
INSTRUCTION_LENGTH = 5


def token(kind: int, text: str, value: int = 0, size: int = 0, operand: int = 0xFFFFFFFF,
          address: int = 0) -> bn.InstructionTextToken:
    return bn.InstructionTextToken(kind, text, value, size, operand, 0, address)


def mnemonic(text: str) -> List[bn.InstructionTextToken]:
    return [token(TT.InstructionToken, text), token(TT.TextToken, " " * max(1, 8 - len(text)))]


def reg(name: str) -> bn.InstructionTextToken:
    return token(TT.RegisterToken, name)


def sep() -> bn.InstructionTextToken:
    return token(TT.OperandSeparatorToken, ", ")


def imm(value: int, size: int = 4, text: Optional[str] = None) -> bn.InstructionTextToken:
    return token(TT.IntegerToken, text if text is not None else hex(value), value, size)


def possible_address(value: int, size: int = 0) -> bn.InstructionTextToken:
    return token(TT.PossibleAddressToken, hex(value), value, size)


def signed_imm(value: int, size: int, address_size: int = 8) -> bn.InstructionTextToken:
    """A signed x86 immediate as Binary Ninja's x86 disassembler emits it.

    The token's value is the immediate sign-extended to 64 bits (``-1`` is
    ``0xffffffffffffffff``) while its size is the operand width; when that
    width is the address size the token is a ``PossibleAddressToken``.  The
    text shows the operand-width value (``0xffffffff``).
    """
    raw = value & 0xFFFFFFFFFFFFFFFF
    bits = 8 * size
    low = raw & ((1 << bits) - 1)
    extended = (low - (1 << bits)) & 0xFFFFFFFFFFFFFFFF if low >> (bits - 1) else low
    kind = TT.PossibleAddressToken if size == address_size else TT.IntegerToken
    return token(kind, hex(low), extended, size)


def mov(register: str, value: int, size: int = 4) -> List[bn.InstructionTextToken]:
    """``mov register, value``."""
    return mnemonic("mov") + [reg(register), sep(), imm(value, size)]


def push(value: int, size: int = 4) -> List[bn.InstructionTextToken]:
    return mnemonic("push") + [imm(value, size)]


def push_signed(value: int, address_size: int = 4) -> List[bn.InstructionTextToken]:
    """``push imm32`` in code of ``address_size``-byte addresses, with Binary Ninja's sign-extended token."""
    return mnemonic("push") + [signed_imm(value, 4, address_size)]


def cmp_signed(register: str, value: int, size: int = 4, address_size: int = 8) -> List[bn.InstructionTextToken]:
    """``cmp register, imm`` (``83 /7 ib`` or ``81 /7 id``) with Binary Ninja's sign-extended token."""
    return mnemonic("cmp") + [reg(register), sep(), signed_imm(value, size, address_size)]


def cmp_memory(base: str, displacement: int, value: int, size: int = 4) -> List[bn.InstructionTextToken]:
    """``cmp dword [base-displacement], value``: a memory displacement and an immediate.

    As Binary Ninja's x86 disassembler writes it: the displacement is an
    ``OperationToken`` ``-`` followed by the positive displacement as an
    integer token of the displacement's size (one byte here).
    """
    return mnemonic("cmp") + [token(TT.TextToken, "dword "), token(TT.BeginMemoryOperandToken, "["), reg(base),
                              token(TT.OperationToken, "-"), imm(displacement, 1, hex(displacement)),
                              token(TT.EndMemoryOperandToken, "]"), sep(), imm(value, size)]


def call(target: int) -> List[bn.InstructionTextToken]:
    return mnemonic("call") + [token(TT.CodeRelativeAddressToken, hex(target), target, 8)]


def two_immediates(first: int, second: int) -> List[bn.InstructionTextToken]:
    """``enter first, second``: two integer operands on one line."""
    return mnemonic("enter") + [imm(first, 2), sep(), imm(second, 1)]


def make_view(platform: str = "windows-x86_64", arch: str = "x86_64", address_size: int = 8,
              filename: str = "sample.exe", start: int = 0x1000) -> bn.BinaryView:
    architecture = bn.Architecture(arch, address_size)
    return bn.BinaryView(b"\x90" * 0x4000, start=start, arch=architecture,
                         platform=bn.Platform(platform, architecture), filename=filename)


def add_function(bv: bn.BinaryView, start: int, instructions: Sequence[List[bn.InstructionTextToken]],
                 arch: Optional[bn.Architecture] = None) -> bn.Function:
    """A function whose instructions follow each other every 5 bytes from ``start``."""
    lines: List[Tuple[int, List[bn.InstructionTextToken], int]] = []
    architecture = arch or bv.arch
    for index, tokens in enumerate(instructions):
        address = start + INSTRUCTION_LENGTH * index
        lines.append((address, tokens, INSTRUCTION_LENGTH))
        architecture.listing[address] = (tokens, INSTRUCTION_LENGTH)
    return bv.add_fake_function(start, arch, lines)


def address_of(function: bn.Function, index: int) -> int:
    return function.start + INSTRUCTION_LENGTH * index


def const(value: int, size: int = 4, operation: int = OP.HLIL_CONST) -> bn.HighLevelILInstruction:
    return bn.HighLevelILInstruction(operation, (), size=size, constant=value)


def hlil_call(function: bn.Function, address: int, callee: str, callee_address: int,
              args: Sequence[Tuple[int, int, int, int]], view: bn.BinaryView, tail: bool = False,
              import_dest: bool = False) -> bn.HighLevelILInstruction:
    """An HLIL call statement at ``address``; ``args`` are ``(value, size, il operand, source address)``.

    The line tokens carry the IL operand index and the address of the
    instruction each constant came from (an argument loaded by an earlier
    ``mov`` has that ``mov``'s address).  An operand index of 0xffffffff
    marks a constant that is no instruction operand.
    """
    view.add_symbol(callee_address, callee)
    dest = bn.HighLevelILInstruction(OP.HLIL_IMPORT if import_dest else OP.HLIL_CONST_PTR, (), size=8,
                                     constant=callee_address)
    params = [const(value, size) for value, size, _operand, _source in args]
    tokens = [token(TT.CodeSymbolToken, callee), token(TT.BraceToken, "(")]
    for index, (value, size, operand, source) in enumerate(args):
        if index:
            tokens.append(token(TT.TextToken, ", "))
        tokens.append(token(TT.IntegerToken, hex(value), value, size, operand, source))
    tokens.append(token(TT.BraceToken, ")"))
    line = bn.DisassemblyTextLine(tokens, address)
    operation = OP.HLIL_TAILCALL if tail else OP.HLIL_CALL
    call_expr = bn.HighLevelILInstruction(operation, (dest, params), address=address, lines=[line])
    statement = bn.HighLevelILInstruction(OP.HLIL_ASSIGN, (bn.HighLevelILInstruction(OP.HLIL_VAR, ()), call_expr),
                                          address=address, lines=[line])
    function.llil_at[address] = bn.LowLevelILInstruction(address, [statement])
    return call_expr


def hlil_statement(function: bn.Function, address: int,
                   lines: Sequence[Sequence[bn.InstructionTextToken]]) -> bn.HighLevelILInstruction:
    """An HLIL statement at ``address`` written over several lines (``lines`` holds their tokens).

    Binary Ninja writes a large array initializer this way, with one integer
    token per element and no operand index on any of them.
    """
    text_lines = [bn.DisassemblyTextLine(list(tokens), address) for tokens in lines]
    statement = bn.HighLevelILInstruction(OP.HLIL_ASSIGN, (bn.HighLevelILInstruction(OP.HLIL_VAR, ()),),
                                          address=address, lines=text_lines)
    function.llil_at[address] = bn.LowLevelILInstruction(address, [statement])
    return statement


def loose_constants(value: int, size: int, count: int) -> List[bn.InstructionTextToken]:
    """``count`` integer tokens of ``value`` that are no instruction operand (as in an array initializer)."""
    return [token(TT.IntegerToken, hex(value), value, size) for _ in range(count)]


def ops(where) -> tuple:
    """The ``(address, operand)`` of the operands of an outcome list (each entry also names its function)."""
    return tuple((address, operand) for address, operand, _function in where)
