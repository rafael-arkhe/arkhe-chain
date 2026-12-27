"""LAB-06: Compiler determinístico para a ISA USF-RISC32-LE (LAB-11).

Fases explícitas:
1. Lexer (análise léxica com posição de linha/coluna);
2. Parser recursivo descendente produzindo AST tipada;
3. Alocação determinística de registradores (``R0``–``R5`` para variáveis,
   ``R6`` e ``R7`` reservados como temporários de expressão);
4. Geração de código binário fixo de 32 bits em *little-endian* (``USF1``).

Gramática suportada:
- ``let <ident> = <expr>;``
- ``store [<int>] = <expr>;``
- ``out <expr>;``
- ``while <ident> < <int> { <stmt>* }``
- ``halt;``
Expressões: inteiro decimal/hexadecimal (32 bits), ``<ident>``, ``load [<int>]``,
e operações binárias ``+``, ``-``, ``*``, ``/``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from usf_mvp.labs.lab11_cpu_emulator import (
    MASK32,
    Opcode,
    encode_instruction,
    pack_program,
)


class CompilationError(ValueError):
    """Erro determinístico de compilação (léxico, sintático ou semântico)."""


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    pos: int


_TOKEN_SPEC: list[tuple[str, str]] = [
    ("COMMENT", r"//[^\n]*"),
    ("WS", r"[ \t\r\n]+"),
    ("HEX", r"0[xX][0-9a-fA-F]+"),
    ("INT", r"[0-9]+"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_]*"),
    ("LBRACKET", r"\["),
    ("RBRACKET", r"\]"),
    ("LBRACE", r"\{"),
    ("RBRACE", r"\}"),
    ("SEMI", r";"),
    ("EQ", r"="),
    ("LT", r"<"),
    ("PLUS", r"\+"),
    ("MINUS", r"-"),
    ("STAR", r"\*"),
    ("SLASH", r"/"),
]
_TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pattern})" for name, pattern in _TOKEN_SPEC))
_KEYWORDS = frozenset({"let", "store", "load", "out", "while", "halt"})


def tokenize(source: str) -> list[Token]:
    """Fase 1: análise léxica fail-closed."""
    tokens: list[Token] = []
    pos = 0
    while pos < len(source):
        match = _TOKEN_RE.match(source, pos)
        if not match:
            raise CompilationError(
                f"Caractere inválido na posição {pos}: {source[pos : pos + 8]!r}"
            )
        kind = match.lastgroup or ""
        text = match.group()
        if kind in ("WS", "COMMENT"):
            pos = match.end()
            continue
        if kind == "IDENT" and text in _KEYWORDS:
            kind = text.upper()
        tokens.append(Token(kind=kind, value=text, pos=pos))
        pos = match.end()
    tokens.append(Token(kind="EOF", value="", pos=len(source)))
    return tokens


# Nós da AST tipada
@dataclass(frozen=True)
class IntLit:
    value: int


@dataclass(frozen=True)
class VarRef:
    name: str


@dataclass(frozen=True)
class LoadExpr:
    address: int


@dataclass(frozen=True)
class BinOp:
    op: str
    left: Expr
    right: Expr


Expr = IntLit | VarRef | LoadExpr | BinOp


@dataclass(frozen=True)
class LetStmt:
    name: str
    expr: Expr


@dataclass(frozen=True)
class StoreStmt:
    address: int
    expr: Expr


@dataclass(frozen=True)
class OutStmt:
    expr: Expr


@dataclass(frozen=True)
class WhileLtStmt:
    var_name: str
    limit: int
    body: tuple[Stmt, ...]


@dataclass(frozen=True)
class HaltStmt:
    pass


Stmt = LetStmt | StoreStmt | OutStmt | WhileLtStmt | HaltStmt


class _Parser:
    """Fase 2: parser recursivo descendente."""

    def __init__(self, tokens: list[Token]):
        self._tokens = tokens
        self._idx = 0

    def _peek(self) -> Token:
        return self._tokens[self._idx]

    def _eat(self, expected: str) -> Token:
        tok = self._peek()
        if tok.kind != expected:
            raise CompilationError(
                f"Esperado token {expected}, encontrado {tok.kind} ({tok.value!r}) na posição {tok.pos}"
            )
        self._idx += 1
        return tok

    def parse_program(self) -> list[Stmt]:
        stmts: list[Stmt] = []
        while self._peek().kind != "EOF":
            stmts.append(self._parse_stmt())
        return stmts

    def _parse_stmt(self) -> Stmt:
        kind = self._peek().kind
        if kind == "LET":
            self._eat("LET")
            name = self._eat("IDENT").value
            self._eat("EQ")
            expr = self._parse_expr()
            self._eat("SEMI")
            return LetStmt(name=name, expr=expr)
        if kind == "STORE":
            self._eat("STORE")
            self._eat("LBRACKET")
            addr = self._parse_int_literal()
            self._eat("RBRACKET")
            self._eat("EQ")
            expr = self._parse_expr()
            self._eat("SEMI")
            return StoreStmt(address=addr, expr=expr)
        if kind == "OUT":
            self._eat("OUT")
            expr = self._parse_expr()
            self._eat("SEMI")
            return OutStmt(expr=expr)
        if kind == "WHILE":
            self._eat("WHILE")
            var_name = self._eat("IDENT").value
            self._eat("LT")
            limit = self._parse_int_literal()
            self._eat("LBRACE")
            body: list[Stmt] = []
            while self._peek().kind != "RBRACE":
                if self._peek().kind == "EOF":
                    raise CompilationError("Bloco while não fechado com '}'")
                body.append(self._parse_stmt())
            self._eat("RBRACE")
            return WhileLtStmt(var_name=var_name, limit=limit, body=tuple(body))
        if kind == "HALT":
            self._eat("HALT")
            self._eat("SEMI")
            return HaltStmt()
        tok = self._peek()
        raise CompilationError(
            f"Comando inesperado {tok.kind} ({tok.value!r}) na posição {tok.pos}"
        )

    def _parse_int_literal(self) -> int:
        tok = self._peek()
        if tok.kind == "HEX":
            self._idx += 1
            return int(tok.value, 16)
        if tok.kind == "INT":
            self._idx += 1
            return int(tok.value, 10)
        raise CompilationError(
            f"Esperado literal inteiro na posição {tok.pos}, encontrado {tok.kind}"
        )

    def _parse_expr(self) -> Expr:
        left = self._parse_term()
        while self._peek().kind in ("PLUS", "MINUS", "STAR", "SLASH"):
            op_tok = self._tokens[self._idx]
            self._idx += 1
            right = self._parse_term()
            left = BinOp(op=op_tok.value, left=left, right=right)
        return left

    def _parse_term(self) -> Expr:
        tok = self._peek()
        if tok.kind in ("INT", "HEX"):
            return IntLit(self._parse_int_literal())
        if tok.kind == "IDENT":
            self._idx += 1
            return VarRef(tok.value)
        if tok.kind == "LOAD":
            self._eat("LOAD")
            self._eat("LBRACKET")
            addr = self._parse_int_literal()
            self._eat("RBRACKET")
            return LoadExpr(address=addr)
        raise CompilationError(
            f"Expressão inválida na posição {tok.pos}: {tok.kind} ({tok.value!r})"
        )


class Lab06Compiler:
    """Compilador LAB-06 gerando bytecode determinístico USF-RISC32-LE."""

    MAX_USER_REGS = 6  # R0..R5 para variáveis; R6 e R7 para temporários
    TMP_LEFT = 6
    TMP_RIGHT = 7

    def compile_source(self, source: str) -> bytes:
        tokens = tokenize(source)
        stmts = _Parser(tokens).parse_program()
        if not stmts:
            raise CompilationError("Programa vazio não pode ser compilado.")

        reg_map: dict[str, int] = {}
        words: list[int] = []

        def _alloc_var(name: str) -> int:
            if name in reg_map:
                return reg_map[name]
            if len(reg_map) >= self.MAX_USER_REGS:
                raise CompilationError(
                    f"Limite de registradores excedido ao alocar variável {name!r} (máximo {self.MAX_USER_REGS})"
                )
            reg = len(reg_map)
            reg_map[name] = reg
            return reg

        def _emit_const(target_reg: int, value: int) -> None:
            u32 = value & MASK32
            if -32768 <= value <= 32767:
                words.append(encode_instruction(Opcode.MOVI, rd=target_reg, imm16=value & 0xFFFF))
            else:
                upper = (u32 >> 16) & 0xFFFF
                lower = u32 & 0xFFFF
                words.append(encode_instruction(Opcode.LUI, rd=target_reg, imm16=upper))
                if lower != 0:
                    words.append(encode_instruction(Opcode.ORI, rd=target_reg, imm16=lower))

        def _emit_expr(expr: Expr, target_reg: int) -> None:
            if isinstance(expr, IntLit):
                _emit_const(target_reg, expr.value)
            elif isinstance(expr, VarRef):
                if expr.name not in reg_map:
                    raise CompilationError(f"Variável não declarada: {expr.name!r}")
                src = reg_map[expr.name]
                if src != target_reg:
                    # Copia via MOVI 0 + ADD
                    words.append(encode_instruction(Opcode.MOVI, rd=self.TMP_RIGHT, imm16=0))
                    words.append(
                        encode_instruction(Opcode.ADD, rd=target_reg, rs1=src, imm16=self.TMP_RIGHT)
                    )
            elif isinstance(expr, LoadExpr):
                if not (0 <= expr.address <= 0xFFFF):
                    raise CompilationError(f"Endereço de memória fora de 16 bits: {expr.address}")
                words.append(encode_instruction(Opcode.LOAD32, rd=target_reg, imm16=expr.address))
            elif isinstance(expr, BinOp):
                _emit_expr(expr.left, self.TMP_LEFT)
                _emit_expr(expr.right, self.TMP_RIGHT)
                op_map = {
                    "+": Opcode.ADD,
                    "-": Opcode.SUB,
                    "*": Opcode.MUL,
                    "/": Opcode.DIV,
                }
                words.append(
                    encode_instruction(
                        op_map[expr.op], rd=target_reg, rs1=self.TMP_LEFT, imm16=self.TMP_RIGHT
                    )
                )

        def _emit_stmt(stmt: Stmt) -> None:
            if isinstance(stmt, LetStmt):
                # Avalia expressão antes de alocar se variável ainda não existir, evitando auto-referência inválida
                if stmt.name not in reg_map:
                    _emit_expr(stmt.expr, self.TMP_LEFT)
                    reg = _alloc_var(stmt.name)
                    words.append(encode_instruction(Opcode.MOVI, rd=self.TMP_RIGHT, imm16=0))
                    words.append(
                        encode_instruction(
                            Opcode.ADD, rd=reg, rs1=self.TMP_LEFT, imm16=self.TMP_RIGHT
                        )
                    )
                else:
                    reg = reg_map[stmt.name]
                    _emit_expr(stmt.expr, reg)
            elif isinstance(stmt, StoreStmt):
                if not (0 <= stmt.address <= 0xFFFF):
                    raise CompilationError(f"Endereço de escrita fora de 16 bits: {stmt.address}")
                _emit_expr(stmt.expr, self.TMP_LEFT)
                words.append(
                    encode_instruction(Opcode.STORE32, rs1=self.TMP_LEFT, imm16=stmt.address)
                )
            elif isinstance(stmt, OutStmt):
                _emit_expr(stmt.expr, self.TMP_LEFT)
                words.append(encode_instruction(Opcode.OUT, rs1=self.TMP_LEFT))
            elif isinstance(stmt, WhileLtStmt):
                if stmt.var_name not in reg_map:
                    raise CompilationError(f"Variável não declarada no while: {stmt.var_name!r}")
                var_reg = reg_map[stmt.var_name]
                loop_start_pc = len(words)
                _emit_const(self.TMP_RIGHT, stmt.limit)
                words.append(encode_instruction(Opcode.CMP, rs1=var_reg, imm16=self.TMP_RIGHT))
                jge_patch_idx = len(words)
                words.append(0)  # placeholder para JGE saída do loop
                for inner in stmt.body:
                    _emit_stmt(inner)
                words.append(encode_instruction(Opcode.JMP, imm16=loop_start_pc))
                loop_end_pc = len(words)
                words[jge_patch_idx] = encode_instruction(Opcode.JGE, imm16=loop_end_pc)
            elif isinstance(stmt, HaltStmt):
                words.append(encode_instruction(Opcode.HALT))

        for stmt in stmts:
            _emit_stmt(stmt)

        return pack_program(words, entry_pc=0)
