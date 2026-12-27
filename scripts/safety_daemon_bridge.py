#!/usr/bin/env python3
"""Bridge síncrona puro-stdlib NDJSON para o `arkhe-safety-daemon sim-bridge`.

Define constantes de limite IPC/timeout, `SafetyLimitsConfig`, o parser JSON estrito
AACA/F0.1 (`parse_strict_json_object`), a resolução do binário `arkhe-safety-daemon`
(`resolve_safety_daemon_binary`) e o cliente `SafetyDaemonBridge`, reutilizável por
runners HIL (MuJoCo, Isaac Sim, Gazebo) sem dependências externas.
"""

from __future__ import annotations

import json
import os
import subprocess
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

__all__ = [
    "DEFAULT_KILL_TIMEOUT_SECS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_STDERR_BYTES",
    "DEFAULT_SHUTDOWN_TIMEOUT_SECS",
    "DEFAULT_STDERR_READ_TIMEOUT_SECS",
    "DEFAULT_STEP_TIMEOUT_SECS",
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


def parse_strict_json_object(raw: str | bytes, *, source: str = "sim-bridge") -> dict[str, Any]:
    """Analisa um objeto JSON raiz em modo estrito AACA/F0.1 (fail-closed)."""
    text = raw.decode("utf-8", errors="strict") if isinstance(raw, bytes) else raw
    decoded = json.loads(text)
    if not isinstance(decoded, dict):
        raise ValueError(f"Raiz JSON inválida em '{source}': esperado objeto (dict).")
    return decoded


def resolve_safety_daemon_binary(
    explicit_path: Path | None = None,
    *,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Localiza ou compila o binário `arkhe-safety-daemon` no workspace Cargo."""
    candidates: list[Path] = []
    if explicit_path is not None:
        candidates.append(explicit_path)
    env_bin = os.environ.get("ARKHE_SAFETY_DAEMON_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin))
    candidates.extend(
        [
            repo_root / "target" / "debug" / "arkhe-safety-daemon",
            repo_root / "target" / "release" / "arkhe-safety-daemon",
        ]
    )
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
    built = repo_root / "target" / "debug" / "arkhe-safety-daemon"
    if not built.is_file():
        raise FileNotFoundError(f"binário arkhe-safety-daemon não encontrado após build: {built}")
    return built


class SafetyDaemonBridge:
    """Cliente síncrono NDJSON sobre `stdin`/`stdout` do `arkhe-safety-daemon sim-bridge`."""

    def __init__(
        self,
        daemon_bin: Path,
        limits: SafetyLimitsConfig | None = None,
        *,
        step_timeout_secs: float = DEFAULT_STEP_TIMEOUT_SECS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
        stderr_read_timeout_secs: float = DEFAULT_STDERR_READ_TIMEOUT_SECS,
    ) -> None:
        self._daemon_bin = daemon_bin
        self._limits = limits or SafetyLimitsConfig()
        self._step_timeout_secs = step_timeout_secs
        self._max_response_bytes = max_response_bytes
        self._max_stderr_bytes = max_stderr_bytes
        self._stderr_read_timeout_secs = stderr_read_timeout_secs
        self._proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> SafetyDaemonBridge:
        cmd = [
            str(self._daemon_bin),
            "sim-bridge",
            f"--max-torque-nm={self._limits.max_torque_nm}",
            f"--max-velocity-radps={self._limits.max_velocity_radps}",
            f"--min-position-rad={self._limits.min_position_rad}",
            f"--max-position-rad={self._limits.max_position_rad}",
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin is not None and not self._proc.stdin.closed:
                self._proc.stdin.close()
            self._proc.wait(timeout=DEFAULT_SHUTDOWN_TIMEOUT_SECS)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=DEFAULT_KILL_TIMEOUT_SECS)
        finally:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            self._proc = None

    def step(self, request: dict[str, Any]) -> dict[str, Any]:
        """Envia um `SimTickRequest` e aguarda o `SimTickResponse` correspondente."""
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("SafetyDaemonBridge não foi iniciado via context manager")
        payload = (
            json.dumps(request, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
        )
        self._proc.stdin.write(payload)
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            stderr = (
                self._proc.stderr.read().decode("utf-8", errors="replace")
                if self._proc.stderr is not None
                else ""
            )
            raise RuntimeError(
                f"arkhe-safety-daemon sim-bridge encerrou inesperadamente: {stderr.strip()}"
            )
        return parse_strict_json_object(line, source="arkhe-safety-daemon sim-bridge")
