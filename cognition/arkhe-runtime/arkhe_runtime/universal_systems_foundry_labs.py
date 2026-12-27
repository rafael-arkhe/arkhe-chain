"""Três laboratórios reais heterogêneos da USF (MVP F5) e pipeline ponta a ponta.

Implementa os três laboratórios conectados exclusivamente por portas `PC`
validadas por `Compatible(A, B)` sob `ExecutionBroker` + `PolicyEngine`:
1. `LAB-06` (`CompilerLab`, `P3`, `Z4`): compilador determinístico real para
   linguagem mínima de expressões/pilha (`lexer -> parser -> IR/bytecode` em
   bytes canônicos `USFB` v1), exportando `OUT` `usf.bytecode.v1` com manifesto
   `usf.lab.manifest.v1` e `AC` SHA-256.
2. `LAB-03` (`VirtualMachineLab`, `P5`, `Z4`): máquina virtual de pilha com
   ciclo *fetch-decode-execute* determinístico, limite rígido de instruções
   (*gas/budget*), traps determinísticos (`DIV_BY_ZERO`, `STACK_UNDERFLOW`,
   `BUDGET_EXCEEDED`), consumindo `IN` `usf.bytecode.v1` de `LAB-06`.
3. `LAB-12` (`IsolatedFileSystemLab`, `P4`, `Z4`): sistema de arquivos isolado
   com escrita atômica (`temp + fsync + rename`), log/journal append-only,
   rejeição estrita de *symlinks* e *path traversal* (`..`), e recuperação
   determinística `Committed => Recoverable`.
"""

from __future__ import annotations

import base64
import errno
import json
import os
import stat
import struct
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from arkhe_runtime.universal_systems_foundry_mvp_contracts import (
    USF_BYTECODE_PORT_TYPE,
    USF_FS_COMMIT_PORT_TYPE,
    USF_SOURCE_CODE_PORT_TYPE,
    USF_VM_RESULT_PORT_TYPE,
    ArtifactContract,
    AuditEvent,
    DependencyEdge,
    DependencyKind,
    DeploymentEnvironment,
    EvidenceContract,
    EvidenceVerdict,
    ExecutionCapabilityToken,
    ExecutionContract,
    LabManifest,
    PortContract,
    PortDirection,
    UsfError,
    UsfFilesystemSecurityError,
    UsfResourceBudgetError,
    VmTrapCode,
    canonicalize_usf_canon_1,
    sha256_bytes,
)
from arkhe_runtime.universal_systems_foundry_platform import (
    ArtifactRegistry,
    DependencyResolver,
    EvidenceService,
    ExecutionBroker,
    PolicyEngine,
    PortCompatibilityChecker,
)

# =============================================================================
# Formato Binário Canônico `usf.bytecode.v1` (`USFB`)
# =============================================================================

BYTECODE_MAGIC: bytes = b"USFB"
BYTECODE_FORMAT_VERSION: int = 1

OP_PUSH_I64: int = 0x01
OP_LOAD_SLOT: int = 0x02
OP_STORE_SLOT: int = 0x03
OP_ADD: int = 0x10
OP_SUB: int = 0x11
OP_MUL: int = 0x12
OP_DIV: int = 0x13
OP_MOD: int = 0x14
OP_NEG: int = 0x15
OP_DUP: int = 0x20
OP_POP: int = 0x21
OP_HALT: int = 0xFF

INT64_MIN: int = -(1 << 63)
INT64_MAX: int = (1 << 63) - 1


class CompilerSyntaxError(UsfError):
    """Erro determinístico de análise léxica/sintática no `LAB-06`."""

    def __init__(self, message: str, *, reason_code: str = "COMPILER_SYNTAX_ERROR") -> None:
        super().__init__(message, reason_code=reason_code)


class VmTrapError(UsfError):
    """Trap determinístico da máquina virtual `LAB-03`."""

    def __init__(
        self,
        trap_code: VmTrapCode,
        message: str,
        *,
        pc: int,
        instructions_executed: int,
    ) -> None:
        super().__init__(message, reason_code=trap_code.value)
        self.trap_code = trap_code
        self.pc = pc
        self.instructions_executed = instructions_executed


class VmBudgetExceededError(UsfResourceBudgetError):
    """Trap determinístico `BUDGET_EXCEEDED` compatível com contenção de recursos."""

    def __init__(self, message: str, *, pc: int, instructions_executed: int) -> None:
        super().__init__(message, reason_code=VmTrapCode.BUDGET_EXCEEDED.value)
        self.trap_code = VmTrapCode.BUDGET_EXCEEDED
        self.pc = pc
        self.instructions_executed = instructions_executed


# =============================================================================
# LAB-06: Compiler (P3, Z4) — Lexer -> Parser -> IR/Bytecode Canônico
# =============================================================================


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    pos: int


def _tokenize(source: str) -> list[_Token]:
    tokens: list[_Token] = []
    i = 0
    length = len(source)
    single_char_kinds = {
        "+": "PLUS",
        "-": "MINUS",
        "*": "STAR",
        "/": "SLASH",
        "%": "PERCENT",
        "(": "LPAREN",
        ")": "RPAREN",
        "=": "EQ",
        ";": "SEMI",
    }
    while i < length:
        ch = source[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "#":
            while i < length and source[i] != "\n":
                i += 1
            continue
        if ch.isdigit():
            start = i
            while i < length and source[i].isdigit():
                i += 1
            tokens.append(_Token("INT", source[start:i], start))
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < length and (source[i].isalnum() or source[i] == "_"):
                i += 1
            word = source[start:i]
            if word == "let":
                tokens.append(_Token("LET", word, start))
            elif word == "return":
                tokens.append(_Token("RETURN", word, start))
            else:
                tokens.append(_Token("IDENT", word, start))
            continue
        if ch in single_char_kinds:
            tokens.append(_Token(single_char_kinds[ch], ch, i))
            i += 1
            continue
        raise CompilerSyntaxError(f"Caractere inesperado na posição {i}: {ch!r}")
    tokens.append(_Token("EOF", "", length))
    return tokens


@dataclass(frozen=True)
class _IntLit:
    value: int


@dataclass(frozen=True)
class _VarRef:
    name: str


@dataclass(frozen=True)
class _UnaryNeg:
    operand: _Expr


@dataclass(frozen=True)
class _BinOp:
    op: str
    left: _Expr
    right: _Expr


_Expr = _IntLit | _VarRef | _UnaryNeg | _BinOp


@dataclass(frozen=True)
class _LetStmt:
    name: str
    expr: _Expr


@dataclass(frozen=True)
class _ReturnStmt:
    expr: _Expr


class _Parser:
    def __init__(self, tokens: list[_Token]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> _Token:
        return self._tokens[self._pos]

    def _consume(self, expected_kind: str) -> _Token:
        tok = self._peek()
        if tok.kind != expected_kind:
            raise CompilerSyntaxError(
                f"Esperado token {expected_kind}, encontrado {tok.kind} ({tok.value!r}) na posição {tok.pos}."
            )
        self._pos += 1
        return tok

    def parse_program(self) -> tuple[list[_LetStmt], _ReturnStmt]:
        lets: list[_LetStmt] = []
        final_expr: _Expr | None = None

        while self._peek().kind != "EOF":
            tok = self._peek()
            if tok.kind == "LET":
                self._consume("LET")
                ident = self._consume("IDENT").value
                self._consume("EQ")
                expr = self._parse_additive()
                self._consume("SEMI")
                lets.append(_LetStmt(ident, expr))
            elif tok.kind == "RETURN":
                self._consume("RETURN")
                final_expr = self._parse_additive()
                if self._peek().kind == "SEMI":
                    self._consume("SEMI")
                break
            else:
                final_expr = self._parse_additive()
                if self._peek().kind == "SEMI":
                    self._consume("SEMI")
                break

        if self._peek().kind != "EOF":
            extra = self._peek()
            raise CompilerSyntaxError(
                f"Tokens inesperados após expressão final na posição {extra.pos}: {extra.value!r}"
            )
        if final_expr is None:
            raise CompilerSyntaxError("Programa vazio ou sem expressão final.")
        return lets, _ReturnStmt(final_expr)

    def _parse_additive(self) -> _Expr:
        node = self._parse_multiplicative()
        while self._peek().kind in ("PLUS", "MINUS"):
            op = self._tokens[self._pos].value
            self._pos += 1
            right = self._parse_multiplicative()
            node = _BinOp(op, node, right)
        return node

    def _parse_multiplicative(self) -> _Expr:
        node = self._parse_unary()
        while self._peek().kind in ("STAR", "SLASH", "PERCENT"):
            op = self._tokens[self._pos].value
            self._pos += 1
            right = self._parse_unary()
            node = _BinOp(op, node, right)
        return node

    def _parse_unary(self) -> _Expr:
        if self._peek().kind == "MINUS":
            self._pos += 1
            return _UnaryNeg(self._parse_unary())
        if self._peek().kind == "PLUS":
            self._pos += 1
            return self._parse_unary()
        return self._parse_primary()

    def _parse_primary(self) -> _Expr:
        tok = self._peek()
        if tok.kind == "INT":
            self._pos += 1
            val = int(tok.value)
            if val < INT64_MIN or val > INT64_MAX:
                raise CompilerSyntaxError(f"Literal inteiro fora do intervalo int64: {val}")
            return _IntLit(val)
        if tok.kind == "IDENT":
            self._pos += 1
            return _VarRef(tok.value)
        if tok.kind == "LPAREN":
            self._consume("LPAREN")
            node = self._parse_additive()
            self._consume("RPAREN")
            return node
        raise CompilerSyntaxError(
            f"Token inesperado {tok.kind} ({tok.value!r}) na posição {tok.pos}."
        )


def encode_usf_bytecode(instructions: list[tuple[int, int | None]]) -> bytes:
    """Codifica instruções IR em bytes canônicos `usf.bytecode.v1` (`USFB`)."""
    header = struct.pack(">4sBBH", BYTECODE_MAGIC, BYTECODE_FORMAT_VERSION, 0, len(instructions))
    body = bytearray()
    for opcode, arg in instructions:
        body.append(opcode)
        if opcode == OP_PUSH_I64:
            assert arg is not None
            body.extend(struct.pack(">q", arg))
        elif opcode in (OP_LOAD_SLOT, OP_STORE_SLOT):
            assert arg is not None
            if not (0 <= arg <= 255):
                raise CompilerSyntaxError(f"Índice de slot inválido: {arg}")
            body.append(arg)
    return header + bytes(body)


def _compile_expr_to_ir(
    expr: _Expr,
    slots: dict[str, int],
    ir: list[tuple[int, int | None]],
) -> None:
    if isinstance(expr, _IntLit):
        ir.append((OP_PUSH_I64, expr.value))
    elif isinstance(expr, _VarRef):
        if expr.name not in slots:
            raise CompilerSyntaxError(f"Variável não declarada: {expr.name!r}")
        ir.append((OP_LOAD_SLOT, slots[expr.name]))
    elif isinstance(expr, _UnaryNeg):
        _compile_expr_to_ir(expr.operand, slots, ir)
        ir.append((OP_NEG, None))
    elif isinstance(expr, _BinOp):
        _compile_expr_to_ir(expr.left, slots, ir)
        _compile_expr_to_ir(expr.right, slots, ir)
        op_map = {
            "+": OP_ADD,
            "-": OP_SUB,
            "*": OP_MUL,
            "/": OP_DIV,
            "%": OP_MOD,
        }
        ir.append((op_map[expr.op], None))


class CompilerLab:
    """`LAB-06` (Compiler, `P3`, `Z4`): compila expressões para `usf.bytecode.v1`."""

    LAB_ID: str = "LAB-06"
    PLANE: str = "P3"
    ZONE: str = "Z4"

    def __init__(self, broker: ExecutionBroker, artifact_registry: ArtifactRegistry) -> None:
        self._broker = broker
        self._artifact_registry = artifact_registry
        self.manifest = LabManifest(
            lab_id=self.LAB_ID,
            component_version="1.0.0",
            plane=self.PLANE,
            zone=self.ZONE,
            execution_profile="deterministic-build-sandbox",
            requested_permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
            ports=(
                PortContract(
                    port_id="source_in",
                    direction=PortDirection.INPUT,
                    data_type=USF_SOURCE_CODE_PORT_TYPE,
                    contract_version="1.0.0",
                    authorization_scope="usf.compile.execute",
                ),
                PortContract(
                    port_id="bytecode_out",
                    direction=PortDirection.OUTPUT,
                    data_type=USF_BYTECODE_PORT_TYPE,
                    contract_version="1.0.0",
                    authorization_scope="usf.port.bytecode.emit",
                ),
            ),
        )
        self.manifest.to_dict()

    def compile_source(
        self,
        source_code: str,
        *,
        capability_token: ExecutionCapabilityToken | None,
    ) -> tuple[bytes, ArtifactContract]:
        """Executa lexer -> parser -> IR/bytecode canônico sob token do ExecutionBroker."""
        self._broker.verify_capability_token(capability_token, expected_lab_id=self.LAB_ID)
        assert capability_token is not None

        tokens = _tokenize(source_code)
        lets, ret_stmt = _Parser(tokens).parse_program()

        slots: dict[str, int] = {}
        ir: list[tuple[int, int | None]] = []
        for stmt in lets:
            _compile_expr_to_ir(stmt.expr, slots, ir)
            if stmt.name not in slots:
                slots[stmt.name] = len(slots)
            ir.append((OP_STORE_SLOT, slots[stmt.name]))

        _compile_expr_to_ir(ret_stmt.expr, slots, ir)
        ir.append((OP_HALT, None))

        bytecode = encode_usf_bytecode(ir)
        source_digest = sha256_bytes(source_code.encode("utf-8"))
        artifact = self._artifact_registry.register(
            artifact_type=USF_BYTECODE_PORT_TYPE,
            producer_lab_id=self.LAB_ID,
            payload=bytecode,
            source_digest=source_digest,
            parent_revocation_ids=(capability_token.credential_id, capability_token.token_id),
        )
        return bytecode, artifact


# =============================================================================
# LAB-03: Virtual Machine (P5, Z4) — Fetch-Decode-Execute + Traps Determinísticos
# =============================================================================


@dataclass(frozen=True)
class VmExecutionResult:
    """Resultado determinístico da execução na VM de pilha `LAB-03`."""

    result_value: int
    instructions_executed: int
    final_stack_depth: int
    bytecode_sha256: str
    trace_sha256: str

    def to_canonical_bytes(self) -> bytes:
        return canonicalize_usf_canon_1(
            {
                "bytecode_sha256": self.bytecode_sha256,
                "final_stack_depth": self.final_stack_depth,
                "instructions_executed": self.instructions_executed,
                "result_value": self.result_value,
                "trace_sha256": self.trace_sha256,
            }
        )


class VirtualMachineLab:
    """`LAB-03` (Virtual Machine, `P5`, `Z4`): VM de pilha determinística com traps."""

    LAB_ID: str = "LAB-03"
    PLANE: str = "P5"
    ZONE: str = "Z4"

    def __init__(
        self,
        broker: ExecutionBroker,
        artifact_registry: ArtifactRegistry,
        *,
        max_stack_depth: int = 256,
    ) -> None:
        self._broker = broker
        self._artifact_registry = artifact_registry
        self._max_stack_depth = max_stack_depth
        self.manifest = LabManifest(
            lab_id=self.LAB_ID,
            component_version="1.0.0",
            plane=self.PLANE,
            zone=self.ZONE,
            execution_profile="deterministic-vm-sandbox",
            requested_permissions=(
                "usf.port.bytecode.consume",
                "usf.vm.execute",
                "usf.port.vm_result.emit",
            ),
            ports=(
                PortContract(
                    port_id="bytecode_in",
                    direction=PortDirection.INPUT,
                    data_type=USF_BYTECODE_PORT_TYPE,
                    contract_version="1.0.0",
                    authorization_scope="usf.port.bytecode.consume",
                ),
                PortContract(
                    port_id="result_out",
                    direction=PortDirection.OUTPUT,
                    data_type=USF_VM_RESULT_PORT_TYPE,
                    contract_version="1.0.0",
                    authorization_scope="usf.port.vm_result.emit",
                ),
            ),
        )
        self.manifest.to_dict()

    def _decode_bytecode(self, bytecode: bytes) -> list[tuple[int, int | None]]:
        if len(bytecode) < 8:
            raise VmTrapError(
                VmTrapCode.INVALID_BYTECODE,
                "Bytecode truncado (< 8 bytes de cabeçalho).",
                pc=0,
                instructions_executed=0,
            )
        magic, version, _flags, count = struct.unpack(">4sBBH", bytecode[:8])
        if magic != BYTECODE_MAGIC or version != BYTECODE_FORMAT_VERSION:
            raise VmTrapError(
                VmTrapCode.INVALID_BYTECODE,
                f"Cabeçalho de bytecode inválido: magic={magic!r} version={version}",
                pc=0,
                instructions_executed=0,
            )
        offset = 8
        instructions: list[tuple[int, int | None]] = []
        for idx in range(count):
            if offset >= len(bytecode):
                raise VmTrapError(
                    VmTrapCode.INVALID_BYTECODE,
                    f"Bytecode truncado na instrução {idx}.",
                    pc=idx,
                    instructions_executed=0,
                )
            opcode = bytecode[offset]
            offset += 1
            if opcode == OP_PUSH_I64:
                if offset + 8 > len(bytecode):
                    raise VmTrapError(
                        VmTrapCode.INVALID_BYTECODE,
                        f"Operando int64 truncado na instrução {idx}.",
                        pc=idx,
                        instructions_executed=0,
                    )
                (val,) = struct.unpack(">q", bytecode[offset : offset + 8])
                offset += 8
                instructions.append((opcode, val))
            elif opcode in (OP_LOAD_SLOT, OP_STORE_SLOT):
                if offset + 1 > len(bytecode):
                    raise VmTrapError(
                        VmTrapCode.INVALID_BYTECODE,
                        f"Operando de slot truncado na instrução {idx}.",
                        pc=idx,
                        instructions_executed=0,
                    )
                slot = bytecode[offset]
                offset += 1
                instructions.append((opcode, slot))
            elif opcode in (
                OP_ADD,
                OP_SUB,
                OP_MUL,
                OP_DIV,
                OP_MOD,
                OP_NEG,
                OP_DUP,
                OP_POP,
                OP_HALT,
            ):
                instructions.append((opcode, None))
            else:
                raise VmTrapError(
                    VmTrapCode.INVALID_OPCODE,
                    f"Opcode desconhecido 0x{opcode:02x} na instrução {idx}.",
                    pc=idx,
                    instructions_executed=0,
                )
        if offset != len(bytecode):
            raise VmTrapError(
                VmTrapCode.INVALID_BYTECODE,
                "Bytes excedentes após término do fluxo de instruções.",
                pc=count,
                instructions_executed=0,
            )
        return instructions

    def execute_bytecode(
        self,
        bytecode: bytes,
        *,
        capability_token: ExecutionCapabilityToken | None,
        gas_limit: int | None = None,
        source_artifact_id: str | None = None,
    ) -> tuple[VmExecutionResult, ArtifactContract]:
        """Executa ciclo fetch-decode-execute determinístico sob token do ExecutionBroker."""
        self._broker.verify_capability_token(capability_token, expected_lab_id=self.LAB_ID)
        assert capability_token is not None

        budget = capability_token.max_instructions
        if gas_limit is not None:
            budget = min(budget, gas_limit)

        instructions = self._decode_bytecode(bytecode)
        stack: list[int] = []
        slots: dict[int, int] = {}
        trace_entries: list[str] = []

        def pop_val(pc_now: int, executed: int) -> int:
            if not stack:
                raise VmTrapError(
                    VmTrapCode.STACK_UNDERFLOW,
                    f"STACK_UNDERFLOW em pc={pc_now}.",
                    pc=pc_now,
                    instructions_executed=executed,
                )
            return stack.pop()

        def push_val(val: int, pc_now: int, executed: int) -> None:
            if len(stack) >= self._max_stack_depth:
                raise VmTrapError(
                    VmTrapCode.STACK_OVERFLOW,
                    f"STACK_OVERFLOW em pc={pc_now}.",
                    pc=pc_now,
                    instructions_executed=executed,
                )
            stack.append(val)

        pc = 0
        executed = 0
        halted = False

        while pc < len(instructions):
            executed += 1
            if executed > budget:
                raise VmBudgetExceededError(
                    f"BUDGET_EXCEEDED: instruções executadas ({executed}) > limite ({budget}) em pc={pc}.",
                    pc=pc,
                    instructions_executed=executed,
                )
            opcode, arg = instructions[pc]
            trace_entries.append(f"{pc}:0x{opcode:02x}")

            if opcode == OP_PUSH_I64:
                assert arg is not None
                push_val(arg, pc, executed)
            elif opcode == OP_LOAD_SLOT:
                assert arg is not None
                if arg not in slots:
                    raise VmTrapError(
                        VmTrapCode.STACK_UNDERFLOW,
                        f"Slot {arg} não inicializado em pc={pc}.",
                        pc=pc,
                        instructions_executed=executed,
                    )
                push_val(slots[arg], pc, executed)
            elif opcode == OP_STORE_SLOT:
                assert arg is not None
                slots[arg] = pop_val(pc, executed)
            elif opcode == OP_ADD:
                rhs = pop_val(pc, executed)
                lhs = pop_val(pc, executed)
                push_val(lhs + rhs, pc, executed)
            elif opcode == OP_SUB:
                rhs = pop_val(pc, executed)
                lhs = pop_val(pc, executed)
                push_val(lhs - rhs, pc, executed)
            elif opcode == OP_MUL:
                rhs = pop_val(pc, executed)
                lhs = pop_val(pc, executed)
                push_val(lhs * rhs, pc, executed)
            elif opcode == OP_DIV:
                rhs = pop_val(pc, executed)
                lhs = pop_val(pc, executed)
                if rhs == 0:
                    raise VmTrapError(
                        VmTrapCode.DIV_BY_ZERO,
                        f"DIV_BY_ZERO em pc={pc}.",
                        pc=pc,
                        instructions_executed=executed,
                    )
                push_val(int(lhs / rhs), pc, executed)
            elif opcode == OP_MOD:
                rhs = pop_val(pc, executed)
                lhs = pop_val(pc, executed)
                if rhs == 0:
                    raise VmTrapError(
                        VmTrapCode.DIV_BY_ZERO,
                        f"DIV_BY_ZERO (módulo) em pc={pc}.",
                        pc=pc,
                        instructions_executed=executed,
                    )
                quotient = int(lhs / rhs)
                push_val(lhs - quotient * rhs, pc, executed)
            elif opcode == OP_NEG:
                val = pop_val(pc, executed)
                push_val(-val, pc, executed)
            elif opcode == OP_DUP:
                val = pop_val(pc, executed)
                push_val(val, pc, executed)
                push_val(val, pc, executed)
            elif opcode == OP_POP:
                pop_val(pc, executed)
            elif opcode == OP_HALT:
                halted = True
                break
            else:
                raise VmTrapError(
                    VmTrapCode.INVALID_OPCODE,
                    f"Opcode desconhecido 0x{opcode:02x} em pc={pc}.",
                    pc=pc,
                    instructions_executed=executed,
                )
            pc += 1

        if not halted:
            raise VmTrapError(
                VmTrapCode.INVALID_BYTECODE,
                "Fluxo de bytecode terminou sem instrução HALT.",
                pc=pc,
                instructions_executed=executed,
            )
        if not stack:
            raise VmTrapError(
                VmTrapCode.STACK_UNDERFLOW,
                "Pilha vazia no HALT (nenhum valor de retorno).",
                pc=pc,
                instructions_executed=executed,
            )

        bytecode_digest = sha256_bytes(bytecode)
        trace_digest = sha256_bytes(",".join(trace_entries).encode("utf-8"))
        vm_result = VmExecutionResult(
            result_value=stack[-1],
            instructions_executed=executed,
            final_stack_depth=len(stack),
            bytecode_sha256=bytecode_digest,
            trace_sha256=trace_digest,
        )
        payload_bytes = vm_result.to_canonical_bytes()
        deps = (bytecode_digest,)
        parents = [capability_token.credential_id, capability_token.token_id]
        if source_artifact_id:
            parents.append(source_artifact_id)

        artifact = self._artifact_registry.register(
            artifact_type=USF_VM_RESULT_PORT_TYPE,
            producer_lab_id=self.LAB_ID,
            payload=payload_bytes,
            source_digest=bytecode_digest,
            dependencies=deps,
            parent_revocation_ids=tuple(parents),
        )
        return vm_result, artifact


# =============================================================================
# LAB-12: Isolated File System (P4, Z4) — Escrita Atômica, Journal e Recovery
# =============================================================================


def _fsync_directory(directory: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    fd = os.open(directory, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class FsRecoveryReport:
    """Relatório determinístico da recuperação `Committed => Recoverable`."""

    committed_files: tuple[str, ...]
    restored_files: tuple[str, ...]
    cleaned_temp_files: tuple[str, ...]
    uncommitted_ignored: int


class IsolatedFileSystemLab:
    """`LAB-12` (File System, `P4`, `Z4`): FS isolado com escrita atômica e journal."""

    LAB_ID: str = "LAB-12"
    PLANE: str = "P4"
    ZONE: str = "Z4"
    JOURNAL_FILENAME: str = ".usf_journal.jsonl"
    _PREPARE_JOURNAL_KEYS: frozenset[str] = frozenset(
        {"phase", "payload_b64", "rel_path", "seq", "sha256"}
    )
    _COMMIT_JOURNAL_KEYS: frozenset[str] = frozenset({"phase", "rel_path", "seq", "sha256"})

    def __init__(
        self,
        root_dir: Path,
        broker: ExecutionBroker,
        artifact_registry: ArtifactRegistry,
    ) -> None:
        self._broker = broker
        self._artifact_registry = artifact_registry
        root_path = Path(root_dir)
        if root_path.is_symlink():
            raise UsfFilesystemSecurityError(
                "Diretório raiz do LAB-12 não pode ser symlink.",
                reason_code="SYMLINK_FORBIDDEN",
            )
        root_path.mkdir(parents=True, exist_ok=True)
        self.root_dir: Path = root_path.resolve(strict=True)
        self._journal_path: Path = self.root_dir / self.JOURNAL_FILENAME
        self._seq: int = self._load_last_seq()

        self.manifest = LabManifest(
            lab_id=self.LAB_ID,
            component_version="1.0.0",
            plane=self.PLANE,
            zone=self.ZONE,
            execution_profile="confined-fs-sandbox",
            requested_permissions=(
                "usf.port.vm_result.consume",
                "usf.fs.write_confined",
                "usf.fs.recover",
                "usf.port.fs_commit.emit",
            ),
            ports=(
                PortContract(
                    port_id="result_in",
                    direction=PortDirection.INPUT,
                    data_type=USF_VM_RESULT_PORT_TYPE,
                    contract_version="1.0.0",
                    authorization_scope="usf.port.vm_result.consume",
                ),
                PortContract(
                    port_id="commit_out",
                    direction=PortDirection.OUTPUT,
                    data_type=USF_FS_COMMIT_PORT_TYPE,
                    contract_version="1.0.0",
                    authorization_scope="usf.port.fs_commit.emit",
                ),
            ),
        )
        self.manifest.to_dict()

    def _read_journal_entries(self) -> list[dict[str, Any]]:
        """Lê e valida o journal `.usf_journal.jsonl` de forma fail-closed.

        Contrato de segurança e esquema fechado (AACA F0.1/F0.2):
        - Rejeita symlinks no diretório raiz e em `.usf_journal.jsonl` via
          `os.O_RDONLY | os.O_NOFOLLOW` + `stat.S_ISREG(os.fstat(fd).st_mode)`,
          levantando `UsfFilesystemSecurityError(..., reason_code="SYMLINK_FORBIDDEN")`.
        - Rejeita JSON não-canônico (chaves duplicadas, `NaN`/`Infinity`/`-Infinity`,
          linhas malformadas), fases desconhecidas, campos extras/ausentes, `seq <= 0`
          ou `bool` disfarçado de `int`, levantando
          `UsfFilesystemSecurityError(..., reason_code="JOURNAL_CORRUPTED")`.
        - Retorna `[]` quando `.usf_journal.jsonl` ainda não existe.
        """
        if os.path.islink(self.root_dir):
            raise UsfFilesystemSecurityError(
                "Diretório raiz do LAB-12 não pode ser symlink.",
                reason_code="SYMLINK_FORBIDDEN",
            )
        if os.path.islink(self._journal_path):
            raise UsfFilesystemSecurityError(
                f"Symlink estritamente rejeitado no journal do LAB-12: {self._journal_path}",
                reason_code="SYMLINK_FORBIDDEN",
            )

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._journal_path, flags)
        except FileNotFoundError:
            return []
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UsfFilesystemSecurityError(
                    f"Symlink estritamente rejeitado no journal do LAB-12: {self._journal_path}",
                    reason_code="SYMLINK_FORBIDDEN",
                ) from exc
            raise UsfFilesystemSecurityError(
                f"Falha ao abrir journal do LAB-12: {exc}",
                reason_code="JOURNAL_CORRUPTED",
            ) from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise UsfFilesystemSecurityError(
                    f"Journal do LAB-12 deve ser arquivo regular: {self._journal_path}",
                    reason_code="SYMLINK_FORBIDDEN",
                )
        except BaseException:
            os.close(fd)
            raise

        def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            obj: dict[str, Any] = {}
            for key, value in pairs:
                if key in obj:
                    raise UsfFilesystemSecurityError(
                        f"Chave JSON duplicada no journal do LAB-12: {key!r}",
                        reason_code="JOURNAL_CORRUPTED",
                    )
                obj[key] = value
            return obj

        def _reject_non_finite_constant(token: str) -> Any:
            raise UsfFilesystemSecurityError(
                f"Constante JSON não-finita proibida no journal do LAB-12: {token!r}",
                reason_code="JOURNAL_CORRUPTED",
            )

        entries: list[dict[str, Any]] = []
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            try:
                for line_no, raw_line in enumerate(fh, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        parsed = json.loads(
                            line,
                            object_pairs_hook=_reject_duplicate_keys,
                            parse_constant=_reject_non_finite_constant,
                        )
                    except UsfFilesystemSecurityError:
                        raise
                    except (json.JSONDecodeError, ValueError) as exc:
                        raise UsfFilesystemSecurityError(
                            f"JSON inválido no journal do LAB-12 (linha {line_no}): {exc}",
                            reason_code="JOURNAL_CORRUPTED",
                        ) from exc

                    if not isinstance(parsed, dict):
                        raise UsfFilesystemSecurityError(
                            f"Entrada de journal deve ser objeto JSON (linha {line_no}).",
                            reason_code="JOURNAL_CORRUPTED",
                        )

                    phase = parsed.get("phase")
                    if phase == "PREPARE":
                        expected_keys = self._PREPARE_JOURNAL_KEYS
                    elif phase == "COMMIT":
                        expected_keys = self._COMMIT_JOURNAL_KEYS
                    else:
                        raise UsfFilesystemSecurityError(
                            f"Fase desconhecida no journal do LAB-12 (linha {line_no}): {phase!r}",
                            reason_code="JOURNAL_CORRUPTED",
                        )

                    if frozenset(parsed.keys()) != expected_keys:
                        raise UsfFilesystemSecurityError(
                            f"Esquema de entrada inválido no journal do LAB-12 (linha {line_no}).",
                            reason_code="JOURNAL_CORRUPTED",
                        )

                    seq = parsed["seq"]
                    if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
                        raise UsfFilesystemSecurityError(
                            f"Sequência inválida no journal do LAB-12 (linha {line_no}): {seq!r}",
                            reason_code="JOURNAL_CORRUPTED",
                        )

                    rel_path = parsed["rel_path"]
                    sha256 = parsed["sha256"]
                    if not isinstance(rel_path, str) or not rel_path:
                        raise UsfFilesystemSecurityError(
                            f"rel_path inválido no journal do LAB-12 (linha {line_no}).",
                            reason_code="JOURNAL_CORRUPTED",
                        )
                    if not isinstance(sha256, str) or not sha256:
                        raise UsfFilesystemSecurityError(
                            f"sha256 inválido no journal do LAB-12 (linha {line_no}).",
                            reason_code="JOURNAL_CORRUPTED",
                        )
                    if phase == "PREPARE" and not isinstance(parsed["payload_b64"], str):
                        raise UsfFilesystemSecurityError(
                            f"payload_b64 inválido no journal do LAB-12 (linha {line_no}).",
                            reason_code="JOURNAL_CORRUPTED",
                        )

                    entries.append(parsed)
            except UnicodeDecodeError as exc:
                raise UsfFilesystemSecurityError(
                    f"Codificação UTF-8 inválida no journal do LAB-12: {exc}",
                    reason_code="JOURNAL_CORRUPTED",
                ) from exc

        return entries

    def _load_last_seq(self) -> int:
        last = 0
        for entry in self._read_journal_entries():
            last = max(last, entry["seq"])
        return last

    def _validate_confined_relative_path(self, rel_path: str) -> Path:
        """Valida estritamente ausência de path traversal (`..`) e symlinks em todo o caminho."""
        if not rel_path or "\x00" in rel_path or "\\" in rel_path:
            raise UsfFilesystemSecurityError(
                f"Caminho relativo inválido rejeitado pelo LAB-12: {rel_path!r}",
                reason_code="PATH_TRAVERSAL_DENIED",
            )
        if rel_path.startswith("/") or Path(rel_path).is_absolute():
            raise UsfFilesystemSecurityError(
                f"Caminho absoluto proibido no LAB-12: {rel_path!r}",
                reason_code="PATH_TRAVERSAL_DENIED",
            )
        parts = rel_path.split("/")
        for part in parts:
            if part in ("", ".", "..") or part == self.JOURNAL_FILENAME or ".usf.tmp." in part:
                raise UsfFilesystemSecurityError(
                    f"Segmento de caminho proibido no LAB-12: {rel_path!r}",
                    reason_code="PATH_TRAVERSAL_DENIED",
                )

        # Verifica symlinks em cada componente intermediário e no alvo final
        current = self.root_dir
        for part in parts:
            current = current / part
            if os.path.lexists(current) and os.path.islink(current):
                raise UsfFilesystemSecurityError(
                    f"Symlink estritamente rejeitado no LAB-12: {rel_path!r}",
                    reason_code="SYMLINK_FORBIDDEN",
                )

        resolved_parent = current.parent.resolve(strict=False)
        try:
            resolved_parent.relative_to(self.root_dir)
        except ValueError as exc:
            raise UsfFilesystemSecurityError(
                f"Escape de diretório raiz detectado no LAB-12: {rel_path!r}",
                reason_code="PATH_TRAVERSAL_DENIED",
            ) from exc

        return current

    def _append_journal(self, record: dict[str, Any]) -> None:
        line = canonicalize_usf_canon_1(record).decode("utf-8") + "\n"
        fd = os.open(
            self._journal_path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_directory(self.root_dir)

    def _atomic_write_bytes(self, target: Path, data: bytes, *, seq: int) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Revalida ausência de symlink após criação de diretórios
        if os.path.lexists(target) and os.path.islink(target):
            raise UsfFilesystemSecurityError(
                f"Symlink detectado no destino antes da escrita atômica: {target}",
                reason_code="SYMLINK_FORBIDDEN",
            )
        tmp_path = target.parent / f".{target.name}.usf.tmp.{seq}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_path, flags, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        _fsync_directory(target.parent)

    def write_atomic(
        self,
        rel_path: str,
        data: bytes,
        *,
        capability_token: ExecutionCapabilityToken | None,
        source_digest: str | None = None,
    ) -> ArtifactContract:
        """Grava arquivo atomicamente (`temp + fsync + rename`) com registro no journal."""
        self._broker.verify_capability_token(capability_token, expected_lab_id=self.LAB_ID)
        assert capability_token is not None

        target = self._validate_confined_relative_path(rel_path)
        content_sha256 = sha256_bytes(data)
        self._seq += 1
        seq = self._seq

        # 1. PREPARE durável no journal
        self._append_journal(
            {
                "phase": "PREPARE",
                "payload_b64": base64.b64encode(data).decode("ascii"),
                "rel_path": rel_path,
                "seq": seq,
                "sha256": content_sha256,
            }
        )

        # 2. Escrita atômica: temp + fsync + os.replace + dir fsync
        self._atomic_write_bytes(target, data, seq=seq)

        # 3. COMMIT durável no journal
        self._append_journal(
            {
                "phase": "COMMIT",
                "rel_path": rel_path,
                "seq": seq,
                "sha256": content_sha256,
            }
        )

        commit_record = canonicalize_usf_canon_1(
            {
                "content_sha256": content_sha256,
                "journal_seq": seq,
                "rel_path": rel_path,
                "size_bytes": len(data),
            }
        )
        return self._artifact_registry.register(
            artifact_type=USF_FS_COMMIT_PORT_TYPE,
            producer_lab_id=self.LAB_ID,
            payload=commit_record,
            source_digest=source_digest or content_sha256,
            dependencies=(content_sha256,),
            parent_revocation_ids=(capability_token.credential_id, capability_token.token_id),
        )

    def read_confined(
        self,
        rel_path: str,
        *,
        capability_token: ExecutionCapabilityToken | None,
    ) -> bytes:
        """Lê arquivo confinado rejeitando symlinks (`O_NOFOLLOW`) e traversal."""
        self._broker.verify_capability_token(capability_token, expected_lab_id=self.LAB_ID)
        target = self._validate_confined_relative_path(rel_path)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            raise UsfFilesystemSecurityError(
                f"Falha ao abrir arquivo confinado {rel_path!r}: {exc}",
                reason_code="CONFINED_READ_FAILED",
            ) from exc
        try:
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def recover(
        self,
        *,
        capability_token: ExecutionCapabilityToken | None,
    ) -> FsRecoveryReport:
        """Recupera estado determinístico impondo `Committed => Recoverable`."""
        self._broker.verify_capability_token(capability_token, expected_lab_id=self.LAB_ID)

        # 1. Remove arquivos temporários órfãos não commitados
        cleaned_temps: list[str] = []
        for path in sorted(self.root_dir.rglob("*.usf.tmp.*")):
            if path.is_symlink():
                raise UsfFilesystemSecurityError(
                    f"Symlink temporário proibido encontrado na recuperação: {path}",
                    reason_code="SYMLINK_FORBIDDEN",
                )
            rel = path.relative_to(self.root_dir).as_posix()
            path.unlink()
            cleaned_temps.append(rel)

        entries = self._read_journal_entries()
        if not entries:
            return FsRecoveryReport(
                committed_files=(),
                restored_files=(),
                cleaned_temp_files=tuple(cleaned_temps),
                uncommitted_ignored=0,
            )

        prepared: dict[int, dict[str, Any]] = {}
        committed_latest_by_path: dict[str, tuple[int, str, bytes]] = {}
        committed_seqs: set[int] = set()

        for entry in entries:
            phase = entry["phase"]
            seq = entry["seq"]
            if phase == "PREPARE":
                prepared[seq] = entry
            elif phase == "COMMIT":
                prep = prepared.get(seq)
                if (
                    prep is None
                    or prep["sha256"] != entry["sha256"]
                    or prep["rel_path"] != entry["rel_path"]
                ):
                    raise UsfFilesystemSecurityError(
                        f"Journal inconsistente no seq={seq}.",
                        reason_code="JOURNAL_CORRUPTED",
                    )
                try:
                    payload = base64.b64decode(prep["payload_b64"].encode("ascii"), validate=True)
                except (ValueError, UnicodeEncodeError) as exc:
                    raise UsfFilesystemSecurityError(
                        f"Payload base64 inválido no journal seq={seq}.",
                        reason_code="JOURNAL_CORRUPTED",
                    ) from exc
                if sha256_bytes(payload) != entry["sha256"]:
                    raise UsfFilesystemSecurityError(
                        f"Digest corrompido no journal seq={seq}.",
                        reason_code="JOURNAL_CORRUPTED",
                    )
                committed_seqs.add(seq)
                committed_latest_by_path[entry["rel_path"]] = (seq, entry["sha256"], payload)

        uncommitted_ignored = len(set(prepared.keys()) - committed_seqs)
        restored_files: list[str] = []
        committed_paths = sorted(committed_latest_by_path.keys())

        for rel_path in committed_paths:
            seq, expected_sha, payload = committed_latest_by_path[rel_path]
            target = self._validate_confined_relative_path(rel_path)
            needs_restore = True
            if target.exists():
                actual_sha = sha256_bytes(target.read_bytes())
                if actual_sha == expected_sha:
                    needs_restore = False
            if needs_restore:
                self._atomic_write_bytes(target, payload, seq=seq)
                restored_files.append(rel_path)
            # Invariante pós-recuperação: Committed => Recoverable
            verified_sha = sha256_bytes(target.read_bytes())
            if verified_sha != expected_sha:
                raise UsfFilesystemSecurityError(
                    f"Falha na invariante Committed => Recoverable para {rel_path!r}.",
                    reason_code="RECOVERY_INVARIANT_VIOLATED",
                )

        return FsRecoveryReport(
            committed_files=tuple(committed_paths),
            restored_files=tuple(restored_files),
            cleaned_temp_files=tuple(cleaned_temps),
            uncommitted_ignored=uncommitted_ignored,
        )


# =============================================================================
# Pipeline Ponta a Ponta MVP F5: LAB-06 -> LAB-03 -> LAB-12
# =============================================================================


@dataclass(frozen=True)
class MvpF5PipelineResult:
    """Resultado consolidado do pipeline ponta a ponta `LAB-06 -> LAB-03 -> LAB-12`."""

    compile_artifact: ArtifactContract
    vm_result: VmExecutionResult
    vm_artifact: ArtifactContract
    fs_commit_artifact: ArtifactContract
    evidence: EvidenceContract
    audit_events: tuple[AuditEvent, ...]


def run_mvp_f5_pipeline(
    *,
    source_code: str,
    output_rel_path: str,
    fs_root_dir: Path,
    principal_id: str = "usf://execution/COMPONENT/mvp-f5-runner",
    credential_id: str = "cred-mvp-f5-001",
    environment: DeploymentEnvironment = DeploymentEnvironment.SANDBOX,
    max_instructions: int = 1000,
    timeout_ms: int = 5000,
) -> MvpF5PipelineResult:
    """Executa pipeline ponta a ponta `LAB-06 -> LAB-03 -> LAB-12` sob Broker + PolicyEngine."""
    policy_engine = PolicyEngine()
    policy_engine.register_credential(credential_id, principal_id)
    policy_engine.approve_permissions(
        principal_id=principal_id,
        lab_id="LAB-06",
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
    )
    policy_engine.approve_permissions(
        principal_id=principal_id,
        lab_id="LAB-03",
        permissions=("usf.port.bytecode.consume", "usf.vm.execute", "usf.port.vm_result.emit"),
    )
    policy_engine.approve_permissions(
        principal_id=principal_id,
        lab_id="LAB-12",
        permissions=(
            "usf.port.vm_result.consume",
            "usf.fs.write_confined",
            "usf.fs.recover",
            "usf.port.fs_commit.emit",
        ),
    )

    broker = ExecutionBroker(policy_engine)
    artifact_registry = ArtifactRegistry(policy_engine)
    evidence_service = EvidenceService(policy_engine)
    port_checker = PortCompatibilityChecker(policy_engine)
    dep_resolver = DependencyResolver()

    compiler_lab = CompilerLab(broker, artifact_registry)
    vm_lab = VirtualMachineLab(broker, artifact_registry)
    fs_lab = IsolatedFileSystemLab(fs_root_dir, broker, artifact_registry)

    # 1. Validação do grafo de dependências acíclico G_build
    dep_resolver.validate_build_graph(
        (
            DependencyEdge("LAB-03", "LAB-06", DependencyKind.BUILD_HARD),
            DependencyEdge("LAB-12", "LAB-03", DependencyKind.BUILD_HARD),
        )
    )

    # 2. Validação estrita de portas PC: Compatible(LAB-06.OUT, LAB-03.IN) e Compatible(LAB-03.OUT, LAB-12.IN)
    port_checker.check(
        compiler_lab.manifest,
        compiler_lab.manifest.get_port("bytecode_out"),
        vm_lab.manifest,
        vm_lab.manifest.get_port("bytecode_in"),
        principal_id=principal_id,
        credential_id=credential_id,
        environment=environment,
    )
    port_checker.check(
        vm_lab.manifest,
        vm_lab.manifest.get_port("result_out"),
        fs_lab.manifest,
        fs_lab.manifest.get_port("result_in"),
        principal_id=principal_id,
        credential_id=credential_id,
        environment=environment,
    )

    # 3. Estágio 1 — LAB-06 (Compiler) sob ExecutionBroker
    compile_ec = ExecutionContract(
        lab_id="LAB-06",
        runtime="python-deterministic-compiler-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=environment,
        permissions=("usf.compile.execute", "usf.port.bytecode.emit"),
        max_instructions=max_instructions,
        max_memory_bytes=4 * 1024 * 1024,
        timeout_ms=timeout_ms,
    )
    _bytecode, compile_artifact = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=compile_ec,
        idempotency_key="mvp-f5-compile-1",
        sequence_no=1,
        channel_id="mvp-f5-pipeline",
        request_payload={"source_sha256": sha256_bytes(source_code.encode("utf-8"))},
        runner=lambda tok: compiler_lab.compile_source(source_code, capability_token=tok),
    )

    # Verificação de integridade do artefato antes do consumo (USF-I05)
    verified_compile_ac, verified_bytecode = artifact_registry.get_verified_payload(
        compile_artifact.artifact_id
    )

    # 4. Estágio 2 — LAB-03 (Virtual Machine) sob ExecutionBroker
    vm_ec = ExecutionContract(
        lab_id="LAB-03",
        runtime="usf-stack-vm-v1",
        target_arch="usf-stack-bytecode-v1",
        environment=environment,
        permissions=("usf.port.bytecode.consume", "usf.vm.execute", "usf.port.vm_result.emit"),
        max_instructions=max_instructions,
        max_memory_bytes=4 * 1024 * 1024,
        timeout_ms=timeout_ms,
    )
    vm_result, vm_artifact = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=vm_ec,
        idempotency_key="mvp-f5-vm-2",
        sequence_no=2,
        channel_id="mvp-f5-pipeline",
        request_payload={"bytecode_sha256": verified_compile_ac.sha256},
        runner=lambda tok: vm_lab.execute_bytecode(
            verified_bytecode,
            capability_token=tok,
            source_artifact_id=verified_compile_ac.artifact_id,
        ),
    )

    verified_vm_ac, verified_vm_payload = artifact_registry.get_verified_payload(
        vm_artifact.artifact_id
    )

    # 5. Estágio 3 — LAB-12 (File System) sob ExecutionBroker
    fs_ec = ExecutionContract(
        lab_id="LAB-12",
        runtime="usf-confined-fs-v1",
        target_arch="posix-isolated-dir",
        environment=environment,
        permissions=(
            "usf.port.vm_result.consume",
            "usf.fs.write_confined",
            "usf.fs.recover",
            "usf.port.fs_commit.emit",
        ),
        max_instructions=max_instructions,
        max_memory_bytes=4 * 1024 * 1024,
        timeout_ms=timeout_ms,
        filesystem_policy="CONFINED_ROOT_ONLY",
    )
    fs_commit_artifact = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=fs_ec,
        idempotency_key="mvp-f5-fs-3",
        sequence_no=3,
        channel_id="mvp-f5-pipeline",
        request_payload={
            "output_rel_path": output_rel_path,
            "vm_result_sha256": verified_vm_ac.sha256,
        },
        runner=lambda tok: fs_lab.write_atomic(
            output_rel_path,
            verified_vm_payload,
            capability_token=tok,
            source_digest=verified_vm_ac.sha256,
        ),
    )

    # 6. Verificação independente da persistência e emissão de EVC (`verdict: PASS`)
    persisted_bytes = broker.execute(
        principal_id=principal_id,
        credential_id=credential_id,
        execution_contract=fs_ec,
        idempotency_key="mvp-f5-fs-verify-4",
        sequence_no=4,
        channel_id="mvp-f5-pipeline",
        request_payload={"verify_rel_path": output_rel_path},
        runner=lambda tok: fs_lab.read_confined(output_rel_path, capability_token=tok),
    )
    if sha256_bytes(persisted_bytes) != verified_vm_ac.sha256:
        raise UsfFilesystemSecurityError(
            "Divergência de digest após escrita atômica no LAB-12.",
            reason_code="PERSISTED_DIGEST_MISMATCH",
        )

    inputs_digest = sha256_bytes(source_code.encode("utf-8"))
    outputs_digest = fs_commit_artifact.sha256
    now_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    evidence = EvidenceContract(
        evidence_id=f"evc-mvp-f5-{fs_commit_artifact.sha256[:16]}",
        subject_ref=fs_commit_artifact.artifact_id,
        artifact_digest=fs_commit_artifact.sha256,
        claim="Pipeline heterogêneo LAB-06 -> LAB-03 -> LAB-12 executado sob PC, Broker e PolicyEngine.",
        method="usf-mvp-f5-e2e-deterministic-verification",
        environment=environment.value,
        executor_identity=principal_id,
        independent_verifier="usf://verification/VERIFIER/usf-mvp-f5-auditor",
        inputs_digest=inputs_digest,
        outputs_digest=outputs_digest,
        timestamp_utc=now_utc,
        verdict=EvidenceVerdict.PASS,
        limitations=(
            "Execução em processo isolado local; não constitui prova de isolamento de kernel físico.",
        ),
    )
    evidence_service.record(
        evidence,
        parent_revocation_ids=(
            credential_id,
            compile_artifact.artifact_id,
            vm_artifact.artifact_id,
        ),
    )
    evidence_service.verify_valid_pass(
        evidence.evidence_id,
        expected_artifact_digest=fs_commit_artifact.sha256,
    )

    return MvpF5PipelineResult(
        compile_artifact=compile_artifact,
        vm_result=vm_result,
        vm_artifact=vm_artifact,
        fs_commit_artifact=fs_commit_artifact,
        evidence=evidence,
        audit_events=broker.audit_events,
    )
