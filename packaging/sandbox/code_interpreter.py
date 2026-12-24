"""Contrato canônico e executor REPL Python/SQL efêmero com isolamento OS-level.

Reaproveita os perfis de sandbox auditados em `packaging/sandbox/` e
`scripts/export_sandbox_policy.mjs`, aplicando `CLONE_NEWNET` (egress zero),
`RLIMIT_AS`, `RLIMIT_CPU`, diretório temporário read-only e verificação
fail-closed de Landlock LSM (ABI >= 4) / Firecracker em produção.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

REPO_ROOT: Path = Path(__file__).resolve().parents[2]
EXPORT_SANDBOX_POLICY_SCRIPT: Path = REPO_ROOT / "scripts" / "export_sandbox_policy.mjs"
PINNED_SECCOMP_PROFILE_RELPATH: str = "config/seccomp/arkhe-unified-x86_64-v1/profile.json"
PINNED_SECCOMP_PROFILE_SHA256: str = (
    "fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f"
)
DEFAULT_POLICY_IMAGE_ID: str = "sha256:" + ("a" * 64)
REQUIRED_SANDBOX_POLICY_FLAGS: tuple[str, ...] = (
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
)

_SYS_LANDLOCK_CREATE_RULESET: int = 444
_LANDLOCK_CREATE_RULESET_VERSION: int = 1 << 0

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


def _normalize_nfc(value: Any) -> Any:
    """Normaliza recursivamente strings e chaves de dicionários para UTF-8 NFC (F0.1/F0.2)."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Mapping):
        normalized: dict[Any, Any] = {}
        for key, item in value.items():
            norm_key = _normalize_nfc(key)
            if norm_key in normalized:
                raise SandboxContractError(
                    f"FAIL_CLOSED: colisão de chaves após normalização NFC: {norm_key!r}."
                )
            normalized[norm_key] = _normalize_nfc(item)
        return normalized
    if isinstance(value, list):
        return [_normalize_nfc(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_normalize_nfc(item) for item in value)
    return value


def canonical_json_dumps(payload: Any) -> str:
    """Serializa payload em JSON canônico UTF-8 -> NFC -> JCS compacto e determinístico."""
    try:
        normalized_payload = _normalize_nfc(payload)
        return json.dumps(
            normalized_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except SandboxContractError:
        raise
    except (TypeError, ValueError) as exc:
        raise SandboxContractError(
            f"FAIL_CLOSED: payload não é serializável em JSON canônico: {exc}"
        ) from exc


def sha256_text(text: str) -> str:
    """Calcula digest SHA-256 hexadecimal de texto normalizado em UTF-8 NFC."""
    return hashlib.sha256(unicodedata.normalize("NFC", text).encode("utf-8")).hexdigest()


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


@runtime_checkable
class FirecrackerRunner(Protocol):
    """Protocolo explícito para executor dedicado em microVM Firecracker (KVM + jailer)."""

    def __call__(self, spec: SandboxExecSpec) -> SandboxExecReceipt:
        """Executa a especificação em microVM Firecracker real e retorna recibo determinístico."""
        ...


_CHILD_BOOTSTRAP_SCRIPT: str = r"""
import ctypes
import json
import os
import resource
import signal
import sqlite3
import sys

payload = json.loads(sys.stdin.read())
workspace_dir = payload["workspace_dir"]
max_memory_bytes = int(payload["max_memory_bytes"])
max_cpu_seconds = int(payload["max_cpu_seconds"])
apply_landlock = bool(payload["apply_landlock"])
language = payload["language"]
code = payload["code"]
sql_schema_statements = payload.get("sql_schema_statements", [])

libc = ctypes.CDLL("libc.so.6", use_errno=True)

PR_SET_NO_NEW_PRIVS = 38
if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
    raise SystemExit(f"FAIL_CLOSED: prctl(PR_SET_NO_NEW_PRIVS) falhou errno={ctypes.get_errno()}")

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
CLONE_NEWNS = 0x00020000
if libc.unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS) != 0:
    raise SystemExit(f"FAIL_CLOSED: unshare(USER|NET|NS) falhou errno={ctypes.get_errno()}")

MS_BIND = 4096
MS_REMOUNT = 32
MS_RDONLY = 1
for idx, target in enumerate((workspace_dir, "/tmp", "/var/tmp", "/dev/shm")):
    if not os.path.isdir(target):
        continue
    bpath = target.encode("utf-8")
    r1 = libc.mount(bpath, bpath, None, MS_BIND, None)
    r2 = libc.mount(None, bpath, None, MS_BIND | MS_REMOUNT | MS_RDONLY, None)
    if idx < 2 and (r1 != 0 or r2 != 0):
        raise SystemExit(
            f"FAIL_CLOSED: remount read-only falhou para {target} errno={ctypes.get_errno()}"
        )

if apply_landlock:
    class LandlockRulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]

    class LandlockPathBeneathAttr(ctypes.Structure):
        _fields_ = [
            ("allowed_access", ctypes.c_uint64),
            ("parent_fd", ctypes.c_int32),
        ]

    SYS_LANDLOCK_CREATE_RULESET = 444
    SYS_LANDLOCK_ADD_RULE = 445
    SYS_LANDLOCK_RESTRICT_SELF = 446
    LANDLOCK_RULE_PATH_BENEATH = 1

    ACCESS_EXECUTE = 1 << 0
    ACCESS_WRITE_FILE = 1 << 1
    ACCESS_READ_FILE = 1 << 2
    ACCESS_READ_DIR = 1 << 3
    ACCESS_REMOVE_DIR = 1 << 4
    ACCESS_REMOVE_FILE = 1 << 5
    ACCESS_MAKE_CHAR = 1 << 6
    ACCESS_MAKE_DIR = 1 << 7
    ACCESS_MAKE_REG = 1 << 8
    ACCESS_MAKE_SOCK = 1 << 9
    ACCESS_MAKE_FIFO = 1 << 10
    ACCESS_MAKE_BLOCK = 1 << 11
    ACCESS_MAKE_SYM = 1 << 12
    ACCESS_REFER = 1 << 13
    ACCESS_TRUNCATE = 1 << 14

    HANDLED_FS = (
        ACCESS_EXECUTE
        | ACCESS_WRITE_FILE
        | ACCESS_READ_FILE
        | ACCESS_READ_DIR
        | ACCESS_REMOVE_DIR
        | ACCESS_REMOVE_FILE
        | ACCESS_MAKE_CHAR
        | ACCESS_MAKE_DIR
        | ACCESS_MAKE_REG
        | ACCESS_MAKE_SOCK
        | ACCESS_MAKE_FIFO
        | ACCESS_MAKE_BLOCK
        | ACCESS_MAKE_SYM
        | ACCESS_REFER
        | ACCESS_TRUNCATE
    )
    READ_ONLY_ACCESS = ACCESS_EXECUTE | ACCESS_READ_FILE | ACCESS_READ_DIR

    attr = LandlockRulesetAttr(handled_access_fs=HANDLED_FS)
    ruleset_fd = libc.syscall(
        SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.sizeof(attr), 0
    )
    if ruleset_fd < 0:
        raise SystemExit(
            f"FAIL_CLOSED: landlock_create_ruleset falhou errno={ctypes.get_errno()}"
        )
    try:
        ro_paths = {
            "/usr",
            "/lib",
            "/lib64",
            "/bin",
            "/etc",
            "/opt",
            sys.prefix,
            sys.base_prefix,
            workspace_dir,
        }
        for path in sorted(ro_paths):
            if not os.path.exists(path):
                continue
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = LandlockPathBeneathAttr(allowed_access=READ_ONLY_ACCESS, parent_fd=fd)
                rc = libc.syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    ctypes.byref(rule),
                    0,
                )
                if rc != 0:
                    raise SystemExit(
                        f"FAIL_CLOSED: landlock_add_rule falhou para {path} errno={ctypes.get_errno()}"
                    )
            finally:
                os.close(fd)
        if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0) != 0:
            raise SystemExit(
                f"FAIL_CLOSED: landlock_restrict_self falhou errno={ctypes.get_errno()}"
            )
    finally:
        os.close(ruleset_fd)

signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_CPU, (max_cpu_seconds, max_cpu_seconds))
resource.setrlimit(resource.RLIMIT_AS, (max_memory_bytes, max_memory_bytes))
resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))

if language == "python":
    exec(compile(code, "<arkhe-sandbox>", "exec"), {"__name__": "__main__"})
elif language == "sql":
    conn = sqlite3.connect(":memory:")
    try:
        cur = conn.cursor()
        for stmt in sql_schema_statements:
            cur.execute(stmt)
        cur.execute(code)
        if cur.description is not None:
            columns = [desc[0] for desc in cur.description]
            rows = [list(row) for row in cur.fetchall()]
            print(json.dumps({"columns": columns, "rows": rows}, sort_keys=True))
        else:
            conn.commit()
            print(json.dumps({"rowcount": cur.rowcount}, sort_keys=True))
    finally:
        conn.close()
else:
    raise SystemExit(f"FAIL_CLOSED: linguagem não suportada: {language!r}")
"""


@dataclass(frozen=True)
class ExportedSandboxPolicy:
    """Política canônica exportada diretamente de `scripts/export_sandbox_policy.mjs`."""

    arguments: tuple[str, ...]
    seccomp_profile: str
    seccomp_sha256: str
    policy_digest_sha256: str


@dataclass(frozen=True)
class KernelSandboxCapabilities:
    """Capacidades reais de isolamento reportadas pelo kernel Linux do host."""

    landlock_abi_version: int | None
    landlock_supported: bool
    firecracker_available: bool
    linux_namespaces_supported: bool


def load_exported_sandbox_policy(
    *,
    repo_root: Path | None = None,
    image_id: str = DEFAULT_POLICY_IMAGE_ID,
    name: str = "arkhe-code-interpreter",
    snapshot: str = "/input",
) -> ExportedSandboxPolicy:
    """Reaproveita `scripts/export_sandbox_policy.mjs` sem criar um segundo gerenciador de políticas."""
    root = repo_root or REPO_ROOT
    export_script = root / "scripts" / "export_sandbox_policy.mjs"
    seccomp_path = root / PINNED_SECCOMP_PROFILE_RELPATH
    if not export_script.is_file():
        raise SandboxUnavailableError(
            f"FAIL_CLOSED: script canônico de política ausente: {export_script}"
        )
    if not seccomp_path.is_file():
        raise SandboxUnavailableError(f"FAIL_CLOSED: perfil seccomp fixado ausente: {seccomp_path}")
    actual_seccomp_sha256 = hashlib.sha256(seccomp_path.read_bytes()).hexdigest()
    if actual_seccomp_sha256 != PINNED_SECCOMP_PROFILE_SHA256:
        raise SandboxUnavailableError(
            "FAIL_CLOSED: digest SHA-256 do perfil seccomp diverge do valor fixado."
        )

    payload = json.dumps(
        {
            "connection": "arkhe-runtime",
            "image": image_id,
            "name": name,
            "seccompProfile": PINNED_SECCOMP_PROFILE_RELPATH,
            "seccompSha256": actual_seccomp_sha256,
            "snapshot": snapshot,
        }
    )
    proc = subprocess.run(
        ["node", str(export_script)],
        input=payload,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise SandboxUnavailableError(
            f"FAIL_CLOSED: falha ao exportar política de sandbox via export_sandbox_policy.mjs: "
            f"{proc.stderr.strip()}"
        )
    raw_args = json.loads(proc.stdout)
    if not isinstance(raw_args, list) or not all(isinstance(arg, str) for arg in raw_args):
        raise SandboxUnavailableError(
            "FAIL_CLOSED: saída inválida de scripts/export_sandbox_policy.mjs."
        )

    expected_seccomp_flag = f"--security-opt=seccomp={PINNED_SECCOMP_PROFILE_RELPATH}"
    for flag in (*REQUIRED_SANDBOX_POLICY_FLAGS, expected_seccomp_flag):
        if flag not in raw_args:
            raise SandboxUnavailableError(
                f"FAIL_CLOSED: política exportada omitiu flag obrigatória de hardening: {flag}"
            )

    policy_digest = hashlib.sha256(
        canonical_json_dumps(
            {
                "arguments": raw_args,
                "seccomp_profile": PINNED_SECCOMP_PROFILE_RELPATH,
                "seccomp_sha256": actual_seccomp_sha256,
            }
        ).encode("utf-8")
    ).hexdigest()
    return ExportedSandboxPolicy(
        arguments=tuple(raw_args),
        seccomp_profile=PINNED_SECCOMP_PROFILE_RELPATH,
        seccomp_sha256=actual_seccomp_sha256,
        policy_digest_sha256=policy_digest,
    )


def probe_kernel_sandbox_capabilities() -> KernelSandboxCapabilities:
    """Inspeciona o kernel atual para suporte a Landlock LSM (ABI >= 4), Firecracker e namespaces."""
    is_linux = sys.platform.startswith("linux")
    landlock_abi: int | None = None
    landlock_supported = False
    firecracker_available = False

    if is_linux:
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            abi = int(
                libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, 0, 0, _LANDLOCK_CREATE_RULESET_VERSION)
            )
            if abi > 0:
                landlock_abi = abi
                landlock_supported = abi >= MIN_LANDLOCK_ABI_VERSION
        except OSError:
            landlock_abi = None
            landlock_supported = False

        firecracker_available = (
            os.access("/dev/kvm", os.R_OK | os.W_OK)
            and shutil.which("firecracker") is not None
            and shutil.which("jailer") is not None
        )

    return KernelSandboxCapabilities(
        landlock_abi_version=landlock_abi,
        landlock_supported=landlock_supported,
        firecracker_available=firecracker_available,
        linux_namespaces_supported=is_linux,
    )


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


class LandlockCodeInterpreter:
    """Executor REPL Python/SQL efêmero baseado nos perfis auditados de `packaging/sandbox/`."""

    def __init__(
        self,
        *,
        exported_policy: ExportedSandboxPolicy | None = None,
        capability_probe: Callable[[], KernelSandboxCapabilities] | None = None,
        firecracker_runner: FirecrackerRunner | None = None,
        repo_root: Path | None = None,
        python_executable: str | None = None,
    ) -> None:
        if firecracker_runner is not None and not callable(firecracker_runner):
            raise SandboxContractError(
                "FAIL_CLOSED: firecracker_runner deve ser callable compatível com FirecrackerRunner."
            )
        self._exported_policy = exported_policy or load_exported_sandbox_policy(repo_root=repo_root)
        self._capability_probe = capability_probe or probe_kernel_sandbox_capabilities
        self._firecracker_runner: FirecrackerRunner | None = firecracker_runner
        self._python_executable = python_executable or sys.executable

    @property
    def exported_policy(self) -> ExportedSandboxPolicy:
        """Retorna a política canônica exportada de `scripts/export_sandbox_policy.mjs`."""
        return self._exported_policy

    def _resolve_isolation_backend(self, spec: SandboxExecSpec) -> str:
        caps = self._capability_probe()
        if spec.target_environment == "production":
            if spec.isolation_backend == "landlock-lsm":
                if caps.landlock_supported:
                    return "landlock-lsm"
                raise SandboxUnavailableError(
                    "FAIL_CLOSED: Landlock LSM (ABI >= 4) indisponível no kernel em produção; "
                    f"ABI detectada={caps.landlock_abi_version!r}; fallback permissivo proibido."
                )
            if spec.isolation_backend == "firecracker-microvm":
                if not caps.firecracker_available:
                    raise SandboxUnavailableError(
                        "FAIL_CLOSED: Firecracker microVM (KVM + jailer) indisponível em produção; "
                        "fallback permissivo proibido."
                    )
                if self._firecracker_runner is None:
                    raise SandboxUnavailableError(
                        "FAIL_CLOSED: executor Firecracker microVM (KVM + jailer) não configurado; "
                        "fallback para subprocesso no host proibido."
                    )
                return "firecracker-microvm"
            if caps.landlock_supported:
                return "landlock-lsm"
            if caps.firecracker_available:
                if self._firecracker_runner is not None:
                    return "firecracker-microvm"
                raise SandboxUnavailableError(
                    "FAIL_CLOSED: executor Firecracker microVM (KVM + jailer) não configurado; "
                    "fallback para subprocesso no host proibido."
                )
            raise SandboxUnavailableError(
                "FAIL_CLOSED: kernel sem suporte qualificado a Landlock LSM (ABI >= 4) ou "
                "Firecracker microVM (KVM + jailer) em produção; fallback permissivo proibido."
            )

        if spec.isolation_backend == "landlock-lsm" and caps.landlock_supported:
            return "landlock-lsm"
        if spec.isolation_backend == "firecracker-microvm":
            if self._firecracker_runner is None:
                raise SandboxUnavailableError(
                    "FAIL_CLOSED: executor Firecracker microVM (KVM + jailer) não configurado; "
                    "fallback para subprocesso no host proibido."
                )
            if caps.firecracker_available:
                return "firecracker-microvm"
        if spec.isolation_backend == "auto":
            if caps.landlock_supported:
                return "landlock-lsm"
            if caps.firecracker_available and self._firecracker_runner is not None:
                return "firecracker-microvm"
        if caps.linux_namespaces_supported:
            return "linux-ns-rlimit-ci"
        raise SandboxUnavailableError(
            "FAIL_CLOSED: isolamento OS-level por namespaces Linux indisponível neste host."
        )

    def execute(self, spec: SandboxExecSpec) -> SandboxExecReceipt:
        """Executa código Python ou SQL em subprocesso efêmero isolado e emite recibo determinístico."""
        if not isinstance(spec, SandboxExecSpec):
            raise SandboxContractError("FAIL_CLOSED: spec deve ser instância de SandboxExecSpec.")
        backend = self._resolve_isolation_backend(spec)
        if backend == "firecracker-microvm":
            if self._firecracker_runner is None:
                raise SandboxUnavailableError(
                    "FAIL_CLOSED: executor Firecracker microVM (KVM + jailer) não configurado; "
                    "fallback para subprocesso no host proibido."
                )
            receipt = self._firecracker_runner(spec)
            if not isinstance(receipt, SandboxExecReceipt):
                raise SandboxContractError(
                    "FAIL_CLOSED: executor Firecracker deve retornar SandboxExecReceipt."
                )
            if receipt.isolation_backend != "firecracker-microvm":
                raise SandboxContractError(
                    "FAIL_CLOSED: recibo do executor Firecracker deve declarar "
                    "isolation_backend='firecracker-microvm'."
                )
            return receipt

        apply_landlock = backend == "landlock-lsm"
        if spec.target_environment == "production" and not apply_landlock:
            raise SandboxUnavailableError(
                "FAIL_CLOSED: execução em produção sem Landlock LSM ativo ou executor "
                "Firecracker dedicado é proibida."
            )

        with tempfile.TemporaryDirectory(prefix="arkhe-repl-sandbox-") as td:
            workspace_path = Path(td)
            os.chmod(workspace_path, 0o500)
            try:
                child_payload = json.dumps(
                    {
                        "apply_landlock": apply_landlock,
                        "code": spec.code,
                        "language": spec.language,
                        "max_cpu_seconds": spec.max_cpu_seconds,
                        "max_memory_bytes": spec.max_memory_bytes,
                        "sql_schema_statements": list(spec.sql_schema_statements),
                        "workspace_dir": str(workspace_path),
                    },
                    sort_keys=True,
                )
                child_env = {
                    "HOME": str(workspace_path),
                    "LC_ALL": "C.UTF-8",
                    "PATH": "/usr/bin:/bin",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "TMPDIR": str(workspace_path),
                }
                timed_out = False
                try:
                    completed = subprocess.run(
                        [self._python_executable, "-I", "-c", _CHILD_BOOTSTRAP_SCRIPT],
                        input=child_payload,
                        capture_output=True,
                        text=True,
                        cwd=str(workspace_path),
                        env=child_env,
                        timeout=spec.timeout_seconds,
                        check=False,
                    )
                    stdout = _truncate_utf8(completed.stdout, spec.max_output_bytes)
                    stderr = _truncate_utf8(completed.stderr, spec.max_output_bytes)
                    exit_code = int(completed.returncode)
                except subprocess.TimeoutExpired as exc:
                    timed_out = True
                    raw_out = (
                        exc.stdout.decode("utf-8", errors="replace")
                        if isinstance(exc.stdout, bytes)
                        else (exc.stdout or "")
                    )
                    raw_err = (
                        exc.stderr.decode("utf-8", errors="replace")
                        if isinstance(exc.stderr, bytes)
                        else (exc.stderr or "")
                    )
                    stdout = _truncate_utf8(raw_out, spec.max_output_bytes)
                    stderr = _truncate_utf8(
                        (raw_err + "\n" if raw_err else "")
                        + "FAIL_CLOSED: timeout rígido excedido.",
                        spec.max_output_bytes,
                    )
                    exit_code = -9
            finally:
                os.chmod(workspace_path, 0o700)

        return SandboxExecReceipt(
            code_sha256=spec.code_sha256,
            stdout_sha256=sha256_text(stdout),
            stderr_sha256=sha256_text(stderr),
            limits=spec.limits_dict(),
            isolation_backend=backend,
            exit_code=exit_code,
            timed_out=timed_out,
            stdout=stdout,
            stderr=stderr,
            policy_digest_sha256=self._exported_policy.policy_digest_sha256,
        )


__all__ = [
    "ALLOWED_ISOLATION_BACKENDS",
    "ALLOWED_LANGUAGES",
    "ALLOWED_RECEIPT_BACKENDS",
    "ALLOWED_SPEC_BACKENDS",
    "ALLOWED_TARGET_ENVIRONMENTS",
    "CODE_INTERPRETER_PYTHON_CAPABILITY",
    "CODE_INTERPRETER_SQL_CAPABILITY",
    "DEFAULT_POLICY_IMAGE_ID",
    "EXPORT_SANDBOX_POLICY_SCRIPT",
    "MIN_LANDLOCK_ABI_VERSION",
    "PINNED_SECCOMP_PROFILE_RELPATH",
    "PINNED_SECCOMP_PROFILE_SHA256",
    "REQUIRED_SANDBOX_POLICY_FLAGS",
    "SANDBOX_EXEC_RECEIPT_SCHEMA",
    "SANDBOX_EXEC_SPEC_SCHEMA",
    "SANDBOX_RECEIPT_DIGEST_DOMAIN",
    "ExportedSandboxPolicy",
    "FirecrackerRunner",
    "KernelSandboxCapabilities",
    "LandlockCodeInterpreter",
    "SandboxContractError",
    "SandboxExecReceipt",
    "SandboxExecSpec",
    "SandboxExecutor",
    "SandboxUnavailableError",
    "canonical_json_dumps",
    "compute_sandbox_receipt_digest",
    "load_exported_sandbox_policy",
    "probe_kernel_sandbox_capabilities",
    "sha256_text",
]
