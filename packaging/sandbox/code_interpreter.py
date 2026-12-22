"""Contrato canônico e executor REPL Python/SQL efêmero com isolamento OS-level.

Reaproveita os perfis de sandbox auditados em `packaging/sandbox/` e
`scripts/export_sandbox_policy.mjs`, aplicando `CLONE_NEWNET` (egress zero),
`RLIMIT_AS`, `RLIMIT_CPU`, diretório temporário read-only e verificação
fail-closed de Landlock LSM (ABI >= 4) / Firecracker em produção.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

SANDBOX_EXEC_SPEC_SCHEMA: str = "arkhe-sandbox-exec-spec/v1"
SANDBOX_EXEC_RECEIPT_SCHEMA: str = "arkhe-sandbox-exec-receipt/v1"
SANDBOX_RECEIPT_DIGEST_DOMAIN: bytes = b"ARKHE:SANDBOX:EXEC_RECEIPT:v1\x00"

CODE_INTERPRETER_PYTHON_CAPABILITY: str = "code_interpreter:python"
CODE_INTERPRETER_SQL_CAPABILITY: str = "code_interpreter:sql"

MIN_LANDLOCK_ABI_VERSION: int = 4
ALLOWED_LANGUAGES: frozenset[str] = frozenset({"python", "sql"})
ALLOWED_ISOLATION_BACKENDS: frozenset[str] = frozenset({"landlock-lsm", "firecracker-microvm"})
ALLOWED_SPEC_BACKENDS: frozenset[str] = frozenset({"auto", "landlock-lsm", "firecracker-microvm"})
ALLOWED_RECEIPT_BACKENDS: frozenset[str] = frozenset(
    {"landlock-lsm", "firecracker-microvm", "linux-ns-rlimit-ci"}
)
ALLOWED_TARGET_ENVIRONMENTS: frozenset[str] = frozenset({"production", "ci"})

MAX_CODE_BYTES: int = 65_536
MIN_MEMORY_BYTES: int = 32 * 1024 * 1024
MAX_MEMORY_BYTES: int = 1024 * 1024 * 1024
MAX_TIMEOUT_SECONDS: float = 30.0
MAX_CPU_SECONDS: int = 30
MAX_OUTPUT_BYTES: int = 1_048_576


class SandboxContractError(ValueError):
    """Erro determinístico fail-closed do contrato de execução em sandbox."""


class SandboxUnavailableError(RuntimeError):
    """Erro fail-closed emitido quando Landlock/Firecracker não está disponível em produção."""


def canonical_json_dumps(payload: Any) -> str:
    """Serializa payload em JSON compacto e determinístico."""
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise SandboxContractError(
            f"FAIL_CLOSED: payload não é serializável em JSON canônico: {exc}"
        ) from exc


def sha256_text(text: str) -> str:
    """Calcula digest SHA-256 hexadecimal de texto UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_sha256_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise SandboxContractError(
            f"FAIL_CLOSED: campo {field_name} deve ser digest SHA-256 hexadecimal de 64 caracteres."
        )
    cleaned = value.strip().lower()
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise SandboxContractError(
            f"FAIL_CLOSED: campo {field_name} inválido: esperados 64 caracteres hexadecimais."
        )
    return cleaned


def _validate_positive_int(value: Any, field_name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SandboxContractError(f"FAIL_CLOSED: campo {field_name} deve ser inteiro.")
    if value < minimum or value > maximum:
        raise SandboxContractError(
            f"FAIL_CLOSED: campo {field_name}={value} fora do intervalo [{minimum}, {maximum}]."
        )
    return value


def _validate_positive_float(
    value: Any, field_name: str, *, minimum: float, maximum: float
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SandboxContractError(f"FAIL_CLOSED: campo {field_name} deve ser numérico.")
    numeric = float(value)
    if numeric <= minimum or numeric > maximum:
        raise SandboxContractError(
            f"FAIL_CLOSED: campo {field_name}={numeric} fora do intervalo ({minimum}, {maximum}]."
        )
    return numeric


def compute_sandbox_receipt_digest(payload: Mapping[str, Any]) -> str:
    """Calcula digest SHA-256 com separação de domínio do recibo de execução em sandbox."""
    encoded = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha256(SANDBOX_RECEIPT_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class SandboxExecSpec:
    """Especificação imutável e fail-closed para execução REPL Python/SQL em sandbox."""

    code: str
    language: str = "python"
    timeout_seconds: float = 5.0
    max_memory_bytes: int = 256 * 1024 * 1024
    max_cpu_seconds: int = 5
    max_output_bytes: int = 65_536
    read_only_fs: bool = True
    allow_network: bool = False
    isolation_backend: str = "auto"
    target_environment: str = "production"
    sql_schema_statements: tuple[str, ...] = ()
    schema: str = SANDBOX_EXEC_SPEC_SCHEMA

    def __post_init__(self) -> None:
        if not isinstance(self.code, str) or not self.code.strip():
            raise SandboxContractError("FAIL_CLOSED: campo code deve ser string não vazia.")
        if len(self.code.encode("utf-8")) > MAX_CODE_BYTES:
            raise SandboxContractError(
                f"FAIL_CLOSED: campo code excede limite máximo de {MAX_CODE_BYTES} bytes."
            )

        if not isinstance(self.language, str):
            raise SandboxContractError("FAIL_CLOSED: campo language deve ser string.")
        lang = self.language.strip().lower()
        if lang not in ALLOWED_LANGUAGES:
            raise SandboxContractError(
                f"FAIL_CLOSED: language inválida {self.language!r}; permitido: {sorted(ALLOWED_LANGUAGES)}."
            )
        object.__setattr__(self, "language", lang)

        timeout = _validate_positive_float(
            self.timeout_seconds, "timeout_seconds", minimum=0.0, maximum=MAX_TIMEOUT_SECONDS
        )
        object.__setattr__(self, "timeout_seconds", timeout)

        mem = _validate_positive_int(
            self.max_memory_bytes,
            "max_memory_bytes",
            minimum=MIN_MEMORY_BYTES,
            maximum=MAX_MEMORY_BYTES,
        )
        object.__setattr__(self, "max_memory_bytes", mem)

        cpu = _validate_positive_int(
            self.max_cpu_seconds, "max_cpu_seconds", minimum=1, maximum=MAX_CPU_SECONDS
        )
        object.__setattr__(self, "max_cpu_seconds", cpu)

        out_cap = _validate_positive_int(
            self.max_output_bytes, "max_output_bytes", minimum=1, maximum=MAX_OUTPUT_BYTES
        )
        object.__setattr__(self, "max_output_bytes", out_cap)

        if self.read_only_fs is not True:
            raise SandboxContractError(
                "FAIL_CLOSED: read_only_fs deve ser True; escrita em filesystem é proibida."
            )
        if self.allow_network is not False:
            raise SandboxContractError(
                "FAIL_CLOSED: allow_network deve ser False; egress de rede é proibido."
            )

        if not isinstance(self.isolation_backend, str):
            raise SandboxContractError("FAIL_CLOSED: isolation_backend deve ser string.")
        backend = self.isolation_backend.strip().lower()
        if backend not in ALLOWED_SPEC_BACKENDS:
            raise SandboxContractError(
                f"FAIL_CLOSED: isolation_backend inválido {self.isolation_backend!r}; "
                f"permitido: {sorted(ALLOWED_SPEC_BACKENDS)}."
            )
        object.__setattr__(self, "isolation_backend", backend)

        if not isinstance(self.target_environment, str):
            raise SandboxContractError("FAIL_CLOSED: target_environment deve ser string.")
        env_name = self.target_environment.strip().lower()
        if env_name not in ALLOWED_TARGET_ENVIRONMENTS:
            raise SandboxContractError(
                f"FAIL_CLOSED: target_environment inválido {self.target_environment!r}; "
                f"permitido: {sorted(ALLOWED_TARGET_ENVIRONMENTS)}."
            )
        object.__setattr__(self, "target_environment", env_name)

        raw_stmts = self.sql_schema_statements
        if isinstance(raw_stmts, (str, bytes)) or not isinstance(raw_stmts, Iterable):
            raise SandboxContractError(
                "FAIL_CLOSED: sql_schema_statements deve ser sequência de strings SQL."
            )
        cleaned_stmts: list[str] = []
        for stmt in raw_stmts:
            if not isinstance(stmt, str) or not stmt.strip():
                raise SandboxContractError(
                    "FAIL_CLOSED: cada instrução em sql_schema_statements deve ser string não vazia."
                )
            cleaned_stmts.append(stmt.strip())
        object.__setattr__(self, "sql_schema_statements", tuple(cleaned_stmts))

        if self.schema != SANDBOX_EXEC_SPEC_SCHEMA:
            raise SandboxContractError(
                f"FAIL_CLOSED: schema divergente em SandboxExecSpec: {self.schema!r}."
            )

    @property
    def code_sha256(self) -> str:
        """Digest SHA-256 determinístico do código submetido."""
        return sha256_text(self.code)

    @property
    def required_capability(self) -> str:
        """Capability mínima exigida na `ToolCapabilityPolicy` para esta execução."""
        if self.language == "sql":
            return CODE_INTERPRETER_SQL_CAPABILITY
        return CODE_INTERPRETER_PYTHON_CAPABILITY

    def limits_dict(self) -> dict[str, Any]:
        """Retorna mapa canônico de limites aplicados ao subprocesso isolado."""
        return {
            "allow_network": False,
            "max_cpu_seconds": self.max_cpu_seconds,
            "max_memory_bytes": self.max_memory_bytes,
            "max_output_bytes": self.max_output_bytes,
            "read_only_fs": True,
            "timeout_seconds": self.timeout_seconds,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da especificação."""
        return {
            "code_sha256": self.code_sha256,
            "isolation_backend": self.isolation_backend,
            "language": self.language,
            "limits": self.limits_dict(),
            "required_capability": self.required_capability,
            "schema": self.schema,
            "sql_schema_count": len(self.sql_schema_statements),
            "target_environment": self.target_environment,
        }


@dataclass(frozen=True)
class SandboxExecReceipt:
    """Recibo imutável e determinístico emitido após execução em sandbox isolada."""

    code_sha256: str
    stdout_sha256: str
    stderr_sha256: str
    limits: dict[str, Any]
    isolation_backend: str
    exit_code: int
    timed_out: bool
    stdout: str
    stderr: str
    policy_digest_sha256: str
    receipt_digest_sha256: str = ""
    schema: str = SANDBOX_EXEC_RECEIPT_SCHEMA

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "code_sha256", _validate_sha256_hex(self.code_sha256, "code_sha256")
        )
        object.__setattr__(
            self, "stdout_sha256", _validate_sha256_hex(self.stdout_sha256, "stdout_sha256")
        )
        object.__setattr__(
            self, "stderr_sha256", _validate_sha256_hex(self.stderr_sha256, "stderr_sha256")
        )
        object.__setattr__(
            self,
            "policy_digest_sha256",
            _validate_sha256_hex(self.policy_digest_sha256, "policy_digest_sha256"),
        )
        if not isinstance(self.limits, Mapping):
            raise SandboxContractError("FAIL_CLOSED: campo limits deve ser um Mapping.")
        normalized_limits = dict(self.limits)
        canonical_json_dumps(normalized_limits)
        object.__setattr__(self, "limits", normalized_limits)

        if not isinstance(self.isolation_backend, str):
            raise SandboxContractError("FAIL_CLOSED: isolation_backend deve ser string.")
        backend = self.isolation_backend.strip().lower()
        if backend not in ALLOWED_RECEIPT_BACKENDS:
            raise SandboxContractError(
                f"FAIL_CLOSED: isolation_backend inválido no recibo: {self.isolation_backend!r}."
            )
        object.__setattr__(self, "isolation_backend", backend)

        if isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int):
            raise SandboxContractError("FAIL_CLOSED: exit_code deve ser inteiro.")
        object.__setattr__(self, "timed_out", bool(self.timed_out))

        if not isinstance(self.stdout, str) or not isinstance(self.stderr, str):
            raise SandboxContractError("FAIL_CLOSED: stdout e stderr devem ser strings.")
        if sha256_text(self.stdout) != self.stdout_sha256:
            raise SandboxContractError("FAIL_CLOSED: stdout_sha256 diverge do conteúdo de stdout.")
        if sha256_text(self.stderr) != self.stderr_sha256:
            raise SandboxContractError("FAIL_CLOSED: stderr_sha256 diverge do conteúdo de stderr.")

        if self.schema != SANDBOX_EXEC_RECEIPT_SCHEMA:
            raise SandboxContractError(
                f"FAIL_CLOSED: schema divergente em SandboxExecReceipt: {self.schema!r}."
            )

        expected_digest = compute_sandbox_receipt_digest(self._digest_payload())
        if not self.receipt_digest_sha256:
            object.__setattr__(self, "receipt_digest_sha256", expected_digest)
        else:
            cleaned = _validate_sha256_hex(self.receipt_digest_sha256, "receipt_digest_sha256")
            if cleaned != expected_digest:
                raise SandboxContractError(
                    "FAIL_CLOSED: receipt_digest_sha256 diverge do payload canônico do recibo."
                )
            object.__setattr__(self, "receipt_digest_sha256", cleaned)

    def _digest_payload(self) -> dict[str, Any]:
        return {
            "code_sha256": self.code_sha256,
            "exit_code": self.exit_code,
            "isolation_backend": self.isolation_backend,
            "limits": self.limits,
            "policy_digest_sha256": self.policy_digest_sha256,
            "schema": self.schema,
            "stderr_sha256": self.stderr_sha256,
            "stdout_sha256": self.stdout_sha256,
            "timed_out": self.timed_out,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do recibo de execução."""
        return {
            **self._digest_payload(),
            "receipt_digest_sha256": self.receipt_digest_sha256,
            "stderr": self.stderr,
            "stdout": self.stdout,
        }


@runtime_checkable
class SandboxExecutor(Protocol):
    """Protocolo de execução efêmera em sandbox isolada."""

    def execute(self, spec: SandboxExecSpec) -> SandboxExecReceipt:
        """Executa a especificação de código isolada e retorna recibo determinístico."""
        ...


__all__ = [
    "ALLOWED_ISOLATION_BACKENDS",
    "ALLOWED_LANGUAGES",
    "ALLOWED_RECEIPT_BACKENDS",
    "ALLOWED_SPEC_BACKENDS",
    "ALLOWED_TARGET_ENVIRONMENTS",
    "CODE_INTERPRETER_PYTHON_CAPABILITY",
    "CODE_INTERPRETER_SQL_CAPABILITY",
    "MIN_LANDLOCK_ABI_VERSION",
    "SANDBOX_EXEC_RECEIPT_SCHEMA",
    "SANDBOX_EXEC_SPEC_SCHEMA",
    "SANDBOX_RECEIPT_DIGEST_DOMAIN",
    "SandboxContractError",
    "SandboxExecReceipt",
    "SandboxExecSpec",
    "SandboxExecutor",
    "SandboxUnavailableError",
    "canonical_json_dumps",
    "compute_sandbox_receipt_digest",
    "sha256_text",
]
