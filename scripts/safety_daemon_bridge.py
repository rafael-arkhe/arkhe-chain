#!/usr/bin/env python3
"""Bridge síncrona puro-stdlib NDJSON para o `arkhe-safety-daemon sim-bridge`.

Define constantes de limite IPC/timeout, `SafetyLimitsConfig`, o parser JSON estrito
AACA/F0.1 (`parse_strict_json_object`), a resolução do binário `arkhe-safety-daemon`
(`resolve_safety_daemon_binary`) com suporte a `CARGO_TARGET_DIR` e o cliente
`SafetyDaemonBridge` com leitura limitada por bytes e timeout, reutilizável por
runners HIL (MuJoCo, Isaac Sim, Gazebo) sem dependências externas.
"""

from __future__ import annotations

import json
import math
import os
import select
import subprocess
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_STEP_TIMEOUT_SECS: float = 5.0
DEFAULT_MAX_RESPONSE_BYTES: int = 256 * 1024
DEFAULT_MAX_STDERR_BYTES: int = 16 * 1024
DEFAULT_STDERR_READ_TIMEOUT_SECS: float = 0.5
DEFAULT_SHUTDOWN_TIMEOUT_SECS: float = 5.0
DEFAULT_KILL_TIMEOUT_SECS: float = 2.0

# Aliases retrocompatíveis com o contrato IPC anterior de `scripts/sim_mujoco_hil.py`.
DEFAULT_IPC_STEP_TIMEOUT_S: float = DEFAULT_STEP_TIMEOUT_SECS
MAX_IPC_LINE_BYTES: int = DEFAULT_MAX_RESPONSE_BYTES
MAX_IPC_STDERR_BYTES: int = DEFAULT_MAX_STDERR_BYTES

__all__ = [
    "DEFAULT_IPC_STEP_TIMEOUT_S",
    "DEFAULT_KILL_TIMEOUT_SECS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_STDERR_BYTES",
    "DEFAULT_SHUTDOWN_TIMEOUT_SECS",
    "DEFAULT_STDERR_READ_TIMEOUT_SECS",
    "DEFAULT_STEP_TIMEOUT_SECS",
    "MAX_IPC_LINE_BYTES",
    "MAX_IPC_STDERR_BYTES",
    "REPO_ROOT",
    "SafetyDaemonBridge",
    "SafetyLimitsConfig",
    "parse_strict_json_object",
    "resolve_safety_daemon_binary",
]


@dataclass(frozen=True)
class SafetyLimitsConfig:
    """Limites físicos imutáveis aplicados pelo `arkhe-safety-daemon sim-bridge`."""

    max_torque_nm: float = 60.0
    max_velocity_radps: float = 6.0
    min_position_rad: float = -2.5
    max_position_rad: float = 2.5

    def __post_init__(self) -> None:
        max_torque = _require_finite_positive("max_torque_nm", self.max_torque_nm)
        max_velocity = _require_finite_positive("max_velocity_radps", self.max_velocity_radps)
        min_pos = _require_finite_float("min_position_rad", self.min_position_rad)
        max_pos = _require_finite_float("max_position_rad", self.max_position_rad)
        if min_pos >= max_pos:
            raise ValueError(
                f"min_position_rad ({min_pos!r}) deve ser estritamente menor que "
                f"max_position_rad ({max_pos!r})"
            )
        object.__setattr__(self, "max_torque_nm", max_torque)
        object.__setattr__(self, "max_velocity_radps", max_velocity)
        object.__setattr__(self, "min_position_rad", min_pos)
        object.__setattr__(self, "max_position_rad", max_pos)


def _reject_non_finite_constant(constant: str) -> Any:
    raise ValueError(f"Constante numérica não finita proibida em JSON (AACA/F0.1): {constant!r}.")


def _parse_finite_float(raw_number: str) -> float:
    value = float(raw_number)
    if not math.isfinite(value):
        raise ValueError(f"Número de ponto flutuante não finito proibido em JSON: {raw_number!r}.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        norm_key = unicodedata.normalize("NFC", key)
        if key in result or norm_key in seen_nfc:
            raise ValueError(f"Chave JSON duplicada detectada (AACA/F0.1): {key!r}.")
        seen_nfc.add(norm_key)
        result[key] = value
    return result


def _assert_no_surrogates(value: Any, *, source: str) -> None:
    """Rejeita surrogates UTF-16 isolados em qualquer nó decodificado (travessia iterativa O(n))."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    f"Surrogate UTF-16 isolado detectado após decodificação JSON em '{source}': {exc}"
                ) from exc
        elif isinstance(current, dict):
            for key, item in current.items():
                stack.append(key)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)


def parse_strict_json_object(raw: str | bytes, *, source: str = "sim-bridge") -> dict[str, Any]:
    """Analisa um objeto JSON raiz em modo estrito AACA/F0.1 (fail-closed).

    Rejeita:
    - UTF-8 inválido ou surrogates UTF-16 isolados (brutos ou escapados via ``\\uD800``..``\\uDFFF``);
    - Constantes não finitas (``NaN``, ``Infinity``, ``-Infinity``) e overflow de float;
    - Chaves duplicadas (literais ou equivalentes em normalização Unicode NFC) em qualquer nível;
    - Qualquer raiz JSON que não seja um objeto (``dict``).
    """
    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"UTF-8 inválido em '{source}': {exc}") from exc
    elif isinstance(raw, str):
        try:
            raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Sequência UTF-8/surrogate inválida em '{source}': {exc}") from exc
        text = raw
    else:
        raise ValueError(
            f"Entrada incompatível para parsing JSON estrito em '{source}': {type(raw).__name__}."
        )

    try:
        decoded = json.loads(
            text,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except ValueError:
        raise

    _assert_no_surrogates(decoded, source=source)

    if not isinstance(decoded, dict):
        raise ValueError(
            f"Raiz JSON inválida em '{source}': esperado objeto (dict), "
            f"recebido {type(decoded).__name__}."
        )
    return decoded


def _resolve_cargo_target_dir(repo_root: Path) -> Path:
    """Resolve o diretório alvo do Cargo respeitando `CARGO_TARGET_DIR` (absoluto ou relativo)."""
    raw_target_dir = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if not raw_target_dir:
        return repo_root / "target"
    target_path = Path(raw_target_dir)
    return target_path if target_path.is_absolute() else (repo_root / target_path)


def resolve_safety_daemon_binary(
    explicit_path: Path | None = None,
    *,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Localiza ou compila o binário `arkhe-safety-daemon` respeitando `CARGO_TARGET_DIR`."""
    target_root = _resolve_cargo_target_dir(repo_root)
    default_target_root = repo_root / "target"

    candidates: list[Path] = []
    if explicit_path is not None:
        candidates.append(explicit_path)
    env_bin = os.environ.get("ARKHE_SAFETY_DAEMON_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin))

    for root in (target_root, default_target_root):
        for profile in ("release", "debug"):
            candidate = root / profile / "arkhe-safety-daemon"
            if candidate not in candidates:
                candidates.append(candidate)

    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    env = os.environ.copy()
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            str(repo_root / "Cargo.toml"),
            "-p",
            "arkhe-safety-daemon",
            "--bin",
            "arkhe-safety-daemon",
        ],
        cwd=repo_root,
        env=env,
        check=True,
    )
    built = target_root / "debug" / "arkhe-safety-daemon"
    if not built.is_file() or not os.access(built, os.X_OK):
        raise FileNotFoundError(f"binário arkhe-safety-daemon não encontrado após build: {built}")
    return built


def _require_finite_float(name: str, value: float) -> float:
    """Garante em O(1) que `value` é um número finito (`int`/`float`) e não `bool`."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} deve ser um número finito, recebido {value!r}")
    return float(value)


def _require_finite_positive(name: str, value: float) -> float:
    """Garante em O(1) que `value` é um número finito estritamente positivo (`> 0.0`)."""
    num = _require_finite_float(name, value)
    if num <= 0.0:
        raise ValueError(f"{name} deve ser > 0.0, recebido {value!r}")
    return num


def _require_non_negative_int(name: str, value: int) -> int:
    """Garante em O(1) que `value` é um inteiro não negativo (`>= 0`) e não `bool`."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} deve ser um inteiro >= 0, recebido {value!r}")
    return value


def _validate_positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} deve ser um inteiro > 0, recebido {value!r}")
    return value


class SafetyDaemonBridge:
    """Cliente síncrono NDJSON sobre `stdin`/`stdout` do `arkhe-safety-daemon sim-bridge`."""

    def __init__(
        self,
        daemon_bin: Path,
        limits: SafetyLimitsConfig | None = None,
        *,
        step_timeout_secs: float = DEFAULT_STEP_TIMEOUT_SECS,
        step_timeout_s: float | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
        stderr_read_timeout_secs: float = DEFAULT_STDERR_READ_TIMEOUT_SECS,
    ) -> None:
        self._daemon_bin = Path(daemon_bin)
        self._limits = limits or SafetyLimitsConfig()
        effective_timeout = step_timeout_s if step_timeout_s is not None else step_timeout_secs
        timeout_name = "step_timeout_s" if step_timeout_s is not None else "step_timeout_secs"
        self._step_timeout_secs = _require_finite_positive(timeout_name, effective_timeout)
        self._max_response_bytes = _validate_positive_int("max_response_bytes", max_response_bytes)
        self._max_stderr_bytes = _validate_positive_int("max_stderr_bytes", max_stderr_bytes)
        self._stderr_read_timeout_secs = _require_finite_positive(
            "stderr_read_timeout_secs", stderr_read_timeout_secs
        )
        self._proc: subprocess.Popen[bytes] | None = None
        self._stdout_buf = bytearray()

    def __enter__(self) -> SafetyDaemonBridge:
        cmd = [
            str(self._daemon_bin),
            "sim-bridge",
            f"--max-torque-nm={self._limits.max_torque_nm}",
            f"--max-velocity-radps={self._limits.max_velocity_radps}",
            f"--min-position-rad={self._limits.min_position_rad}",
            f"--max-position-rad={self._limits.max_position_rad}",
        ]
        self._stdout_buf.clear()
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        return self

    def _kill_proc(self) -> None:
        """Encerra imediatamente o subprocesso do daemon (fail-closed)."""
        if self._proc is None:
            return
        if self._proc.poll() is None:
            self._proc.kill()
            try:
                self._proc.wait(timeout=DEFAULT_KILL_TIMEOUT_SECS)
            except subprocess.TimeoutExpired:
                pass

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin is not None and not self._proc.stdin.closed:
                self._proc.stdin.close()
            self._proc.wait(timeout=DEFAULT_SHUTDOWN_TIMEOUT_SECS)
        except subprocess.TimeoutExpired:
            self._kill_proc()
        finally:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            self._stdout_buf.clear()
            self._proc = None

    def _read_stderr_bounded(self) -> str:
        """Lê `stderr` do subprocesso com teto estrito de bytes e timeout."""
        if self._proc is None or self._proc.stderr is None or self._proc.stderr.closed:
            return ""
        try:
            fd = self._proc.stderr.fileno()
        except (OSError, ValueError):
            return ""

        collected = bytearray()
        deadline = time.monotonic() + self._stderr_read_timeout_secs
        while len(collected) < self._max_stderr_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            try:
                ready, _, _ = select.select([fd], [], [], remaining)
            except InterruptedError:
                continue
            except (OSError, ValueError):
                break
            if not ready:
                break
            to_read = min(4096, self._max_stderr_bytes - len(collected))
            try:
                chunk = os.read(fd, to_read)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            collected.extend(chunk)
        return collected.decode("utf-8", errors="replace")

    def _read_line_bounded(self) -> bytes:
        """Lê uma linha NDJSON de `stdout` com teto estrito de bytes e timeout."""
        if self._proc is None or self._proc.stdout is None:
            raise RuntimeError("SafetyDaemonBridge não foi iniciado via context manager")

        nl = self._stdout_buf.find(b"\n")
        if nl != -1:
            if nl + 1 > self._max_response_bytes:
                self._kill_proc()
                raise RuntimeError(
                    f"Resposta do arkhe-safety-daemon sim-bridge excedeu o limite de "
                    f"{self._max_response_bytes} bytes."
                )
            line = bytes(self._stdout_buf[: nl + 1])
            del self._stdout_buf[: nl + 1]
            return line

        if len(self._stdout_buf) >= self._max_response_bytes:
            self._kill_proc()
            raise RuntimeError(
                f"Resposta do arkhe-safety-daemon sim-bridge excedeu o limite de "
                f"{self._max_response_bytes} bytes sem delimitador de linha."
            )

        fd = self._proc.stdout.fileno()
        deadline = time.monotonic() + self._step_timeout_secs

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                self._kill_proc()
                raise TimeoutError(
                    f"Timeout ({self._step_timeout_secs:.3f}s) aguardando resposta do "
                    f"arkhe-safety-daemon sim-bridge."
                )
            try:
                ready, _, _ = select.select([fd], [], [], remaining)
            except InterruptedError:
                continue
            if not ready:
                self._kill_proc()
                raise TimeoutError(
                    f"Timeout ({self._step_timeout_secs:.3f}s) aguardando resposta do "
                    f"arkhe-safety-daemon sim-bridge."
                )

            budget = self._max_response_bytes - len(self._stdout_buf) + 1
            chunk = os.read(fd, min(4096, budget))
            if not chunk:
                if self._stdout_buf:
                    self._stdout_buf.clear()
                    stderr = self._read_stderr_bounded()
                    raise RuntimeError(
                        "arkhe-safety-daemon sim-bridge encerrou com frame NDJSON truncado: "
                        f"{stderr.strip()}"
                    )
                return b""

            self._stdout_buf.extend(chunk)
            nl = self._stdout_buf.find(b"\n")
            if nl != -1:
                if nl + 1 > self._max_response_bytes:
                    self._kill_proc()
                    raise RuntimeError(
                        f"Resposta do arkhe-safety-daemon sim-bridge excedeu o limite de "
                        f"{self._max_response_bytes} bytes."
                    )
                line = bytes(self._stdout_buf[: nl + 1])
                del self._stdout_buf[: nl + 1]
                return line

            if len(self._stdout_buf) >= self._max_response_bytes:
                self._kill_proc()
                raise RuntimeError(
                    f"Resposta do arkhe-safety-daemon sim-bridge excedeu o limite de "
                    f"{self._max_response_bytes} bytes sem delimitador de linha."
                )

    def step(self, request: dict[str, Any]) -> dict[str, Any]:
        """Envia um `SimTickRequest` e aguarda o `SimTickResponse` correspondente."""
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("SafetyDaemonBridge não foi iniciado via context manager")

        payload = (
            json.dumps(request, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
        )
        try:
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            stderr = self._read_stderr_bounded()
            raise RuntimeError(
                f"arkhe-safety-daemon sim-bridge encerrou inesperadamente durante envio: "
                f"{stderr.strip()}"
            ) from exc

        line = self._read_line_bounded()
        if not line:
            stderr = self._read_stderr_bounded()
            raise RuntimeError(
                f"arkhe-safety-daemon sim-bridge encerrou inesperadamente: {stderr.strip()}"
            )
        return parse_strict_json_object(line, source="arkhe-safety-daemon sim-bridge")
