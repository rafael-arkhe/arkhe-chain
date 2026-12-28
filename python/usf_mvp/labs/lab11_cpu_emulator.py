"""LAB-11: CPU Emulator determinístico com ISA fixa de 32 bits em little-endian (USF-RISC32-LE).

Especificação binária:
- Cabeçalho de 16 bytes (little-endian):
  - ``magic`` (4 bytes): ``b"USF1"``
  - ``isa_version`` (uint16 LE): ``1``
  - ``flags`` (uint16 LE): ``0`` (bit 0 = 0 indica little-endian)
  - ``code_len_words`` (uint32 LE): quantidade de instruções de 32 bits
  - ``entry_pc`` (uint32 LE): índice inicial de instrução (em palavras de 32 bits)
- Palavra de instrução fixa de 32 bits (``<I`` little-endian):
  - bits 31..24: ``opcode`` (8 bits)
  - bits 23..20: ``rd`` (4 bits, registrador destino 0..7)
  - bits 19..16: ``rs1`` (4 bits, registrador origem 1, 0..7)
  - bits 15..0:  ``imm16`` (16 bits; para instruções R-type, bits 3..0 codificam ``rs2``)
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import Enum, IntEnum

HEADER_MAGIC = b"USF1"
HEADER_FORMAT = "<4sHHII"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
NUM_REGISTERS = 8
MASK32 = 0xFFFFFFFF


class Opcode(IntEnum):
    """Tabela de opcodes da ISA fixa USF-RISC32-LE."""

    NOP = 0x00
    MOVI = 0x01  # rd = sign_extend_16(imm16) & 0xFFFFFFFF
    LUI = 0x02  # rd = (imm16 << 16) & 0xFFFFFFFF
    ORI = 0x03  # rd = (rd | (imm16 & 0xFFFF)) & 0xFFFFFFFF
    ADD = 0x10  # rd = (rs1 + rs2) & 0xFFFFFFFF
    SUB = 0x11  # rd = (rs1 - rs2) & 0xFFFFFFFF
    MUL = 0x12  # rd = (rs1 * rs2) & 0xFFFFFFFF
    DIV = 0x13  # rd = (rs1 // rs2) (unsigned 32-bit); trap DIV_BY_ZERO se rs2 == 0
    LOAD32 = 0x20  # rd = mem_le32[imm16] (alinhado a 4 bytes)
    STORE32 = 0x21  # mem_le32[imm16] = rs1 (alinhado a 4 bytes)
    CMP = 0x30  # atualiza flags Z e N comparando rs1 com rs2 (signed 32-bit)
    JMP = 0x31  # pc = imm16
    JZ = 0x32  # se Z == 1: pc = imm16
    JNZ = 0x33  # se Z == 0: pc = imm16
    JLT = 0x34  # se N == 1: pc = imm16
    JGE = 0x35  # se N == 0: pc = imm16
    OUT = 0x40  # emite valor de rs1 para a porta de saída estruturada
    HALT = 0xFF  # encerra execução normalmente


class CpuTrap(str, Enum):
    """Traps determinísticos emitidos pelo emulador LAB-11."""

    INVALID_HEADER = "TRAP_INVALID_HEADER"
    INVALID_OPCODE = "TRAP_INVALID_OPCODE"
    INVALID_REGISTER = "TRAP_INVALID_REGISTER"
    PC_OUT_OF_BOUNDS = "TRAP_PC_OUT_OF_BOUNDS"
    MEM_OUT_OF_BOUNDS = "TRAP_MEM_OUT_OF_BOUNDS"
    MEM_ALIGNMENT_FAULT = "TRAP_MEM_ALIGNMENT_FAULT"
    DIV_BY_ZERO = "TRAP_DIV_BY_ZERO"
    CYCLE_QUOTA_EXCEEDED = "TRAP_CYCLE_QUOTA_EXCEEDED"


def encode_instruction(opcode: Opcode, rd: int = 0, rs1: int = 0, imm16: int = 0) -> int:
    """Codifica uma instrução fixa de 32 bits."""
    if not (0 <= rd < NUM_REGISTERS and 0 <= rs1 < NUM_REGISTERS):
        raise ValueError(
            f"Registrador fora do intervalo 0..{NUM_REGISTERS - 1}: rd={rd}, rs1={rs1}"
        )
    word = (
        ((int(opcode) & 0xFF) << 24) | ((rd & 0xF) << 20) | ((rs1 & 0xF) << 16) | (imm16 & 0xFFFF)
    )
    return word


def decode_instruction(word: int) -> tuple[int, int, int, int]:
    """Decodifica uma palavra de 32 bits em (opcode, rd, rs1, imm16)."""
    opcode = (word >> 24) & 0xFF
    rd = (word >> 20) & 0xF
    rs1 = (word >> 16) & 0xF
    imm16 = word & 0xFFFF
    return opcode, rd, rs1, imm16


def pack_program(words: list[int], entry_pc: int = 0) -> bytes:
    """Empacota cabeçalho USF1 + palavras de 32 bits em little-endian."""
    header = struct.pack(HEADER_FORMAT, HEADER_MAGIC, 1, 0, len(words), entry_pc)
    body = b"".join(struct.pack("<I", w & MASK32) for w in words)
    return header + body


def _to_signed32(val: int) -> int:
    val &= MASK32
    return val - 0x100000000 if val & 0x80000000 else val


@dataclass(frozen=True)
class CpuExecutionTrace:
    """Snapshot determinístico completo da execução do LAB-11."""

    halted: bool
    trap: CpuTrap | None
    cycles: int
    pc: int
    registers: dict[str, int]
    flags: dict[str, bool]
    outputs: list[int]
    memory_digest: str
    memory_snapshot: bytes
    endianness: str = "little"

    def to_summary_dict(self) -> dict[str, object]:
        return {
            "halted": self.halted,
            "trap": self.trap.value if self.trap else None,
            "cycles": self.cycles,
            "pc": self.pc,
            "registers": dict(self.registers),
            "flags": dict(self.flags),
            "outputs": list(self.outputs),
            "memory_digest": self.memory_digest,
            "endianness": self.endianness,
        }


class Lab11CpuEmulator:
    """Emulador de CPU de 32 bits little-endian com quotas de ciclos e memória."""

    def execute(
        self,
        program_bytes: bytes,
        max_cycles: int = 10_000,
        memory_bytes: int = 4096,
    ) -> CpuExecutionTrace:
        regs = [0] * NUM_REGISTERS
        flag_z = False
        flag_n = False
        outputs: list[int] = []
        ram = bytearray(max(0, memory_bytes))

        def _snapshot(
            halted: bool, trap: CpuTrap | None, cycles: int, pc: int
        ) -> CpuExecutionTrace:
            mem_bytes = bytes(ram)
            return CpuExecutionTrace(
                halted=halted,
                trap=trap,
                cycles=cycles,
                pc=pc,
                registers={f"R{i}": regs[i] for i in range(NUM_REGISTERS)},
                flags={"Z": flag_z, "N": flag_n},
                outputs=list(outputs),
                memory_digest="sha256:" + hashlib.sha256(mem_bytes).hexdigest(),
                memory_snapshot=mem_bytes,
                endianness="little",
            )

        if len(program_bytes) < HEADER_SIZE:
            return _snapshot(False, CpuTrap.INVALID_HEADER, 0, 0)

        magic, isa_version, flags, code_len_words, entry_pc = struct.unpack(
            HEADER_FORMAT, program_bytes[:HEADER_SIZE]
        )
        expected_size = HEADER_SIZE + code_len_words * 4
        if (
            magic != HEADER_MAGIC
            or isa_version != 1
            or flags != 0
            or len(program_bytes) != expected_size
        ):
            return _snapshot(False, CpuTrap.INVALID_HEADER, 0, 0)

        code = [
            struct.unpack("<I", program_bytes[HEADER_SIZE + i * 4 : HEADER_SIZE + (i + 1) * 4])[0]
            for i in range(code_len_words)
        ]

        pc = entry_pc
        cycles = 0

        while True:
            if cycles >= max_cycles:
                return _snapshot(False, CpuTrap.CYCLE_QUOTA_EXCEEDED, cycles, pc)
            if pc < 0 or pc >= len(code):
                return _snapshot(False, CpuTrap.PC_OUT_OF_BOUNDS, cycles, pc)

            word = code[pc]
            opcode_raw, rd, rs1, imm16 = decode_instruction(word)
            cycles += 1
            next_pc = pc + 1

            if rd >= NUM_REGISTERS or rs1 >= NUM_REGISTERS:
                return _snapshot(False, CpuTrap.INVALID_REGISTER, cycles, pc)

            try:
                op = Opcode(opcode_raw)
            except ValueError:
                return _snapshot(False, CpuTrap.INVALID_OPCODE, cycles, pc)

            if op == Opcode.NOP:
                pass
            elif op == Opcode.MOVI:
                signed_imm = imm16 - 0x10000 if imm16 & 0x8000 else imm16
                regs[rd] = signed_imm & MASK32
            elif op == Opcode.LUI:
                regs[rd] = (imm16 << 16) & MASK32
            elif op == Opcode.ORI:
                regs[rd] = (regs[rd] | (imm16 & 0xFFFF)) & MASK32
            elif op in (Opcode.ADD, Opcode.SUB, Opcode.MUL, Opcode.DIV):
                rs2 = imm16 & 0xF
                if rs2 >= NUM_REGISTERS:
                    return _snapshot(False, CpuTrap.INVALID_REGISTER, cycles, pc)
                if op == Opcode.ADD:
                    regs[rd] = (regs[rs1] + regs[rs2]) & MASK32
                elif op == Opcode.SUB:
                    regs[rd] = (regs[rs1] - regs[rs2]) & MASK32
                elif op == Opcode.MUL:
                    regs[rd] = (regs[rs1] * regs[rs2]) & MASK32
                elif op == Opcode.DIV:
                    if regs[rs2] == 0:
                        return _snapshot(False, CpuTrap.DIV_BY_ZERO, cycles, pc)
                    regs[rd] = (regs[rs1] // regs[rs2]) & MASK32
            elif op == Opcode.LOAD32:
                addr = imm16
                if addr % 4 != 0:
                    return _snapshot(False, CpuTrap.MEM_ALIGNMENT_FAULT, cycles, pc)
                if addr + 4 > len(ram):
                    return _snapshot(False, CpuTrap.MEM_OUT_OF_BOUNDS, cycles, pc)
                regs[rd] = struct.unpack("<I", ram[addr : addr + 4])[0]
            elif op == Opcode.STORE32:
                addr = imm16
                if addr % 4 != 0:
                    return _snapshot(False, CpuTrap.MEM_ALIGNMENT_FAULT, cycles, pc)
                if addr + 4 > len(ram):
                    return _snapshot(False, CpuTrap.MEM_OUT_OF_BOUNDS, cycles, pc)
                ram[addr : addr + 4] = struct.pack("<I", regs[rs1] & MASK32)
            elif op == Opcode.CMP:
                rs2 = imm16 & 0xF
                if rs2 >= NUM_REGISTERS:
                    return _snapshot(False, CpuTrap.INVALID_REGISTER, cycles, pc)
                lhs = _to_signed32(regs[rs1])
                rhs = _to_signed32(regs[rs2])
                flag_z = lhs == rhs
                flag_n = lhs < rhs
            elif op == Opcode.JMP:
                next_pc = imm16
            elif op == Opcode.JZ:
                if flag_z:
                    next_pc = imm16
            elif op == Opcode.JNZ:
                if not flag_z:
                    next_pc = imm16
            elif op == Opcode.JLT:
                if flag_n:
                    next_pc = imm16
            elif op == Opcode.JGE:
                if not flag_n:
                    next_pc = imm16
            elif op == Opcode.OUT:
                outputs.append(regs[rs1] & MASK32)
            elif op == Opcode.HALT:
                return _snapshot(True, None, cycles, next_pc)

            pc = next_pc
