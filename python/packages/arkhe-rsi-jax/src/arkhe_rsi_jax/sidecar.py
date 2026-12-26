"""Sidecar JAX persistente e isolado via Unix Domain Socket para o ``arkhe-runtime``.

Mantém o modelo cognitivo JAX (com compilação ``jax.jit`` quando disponível, ou
motor determinístico puro em ambientes CPU-only sem JAX) residente em memória,
eliminando o custo de cold-start de criar um novo processo Python por requisição.

Características de isolamento e confiabilidade:
- Ambiente limpo: remove variáveis sensíveis (``DATABASE_URL``, chaves de assinatura,
  credenciais de nuvem) e nunca abre sockets de rede externos.
- Reutiliza os contratos de ``arkhe_chain_bridge.py`` (``world_model_simulate``,
  ``learning_propose``, ``validate_learning_record_policy``, ``build_bridge_payload``)
  e ``arkhe_chain_handoff.py`` (``build_worker_execution_record``,
  ``validate_worker_execution_record``).
- Suporta sondas de saúde (``op: "health"``), teto configurável de memória
  (``--max-memory-mb`` / ``ARKHE_SIDECAR_MAX_MEMORY_MB``) e supervisão com
  reinício automático (``SidecarSupervisor`` / ``--supervise``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from arkhe_rsi_jax._canonical_jcs import canonical_jcs_bytes, strict_json_loads

try:
    import resource
except ImportError:  # pragma: no cover - fallback fora de Unix
    resource = None  # type: ignore[assignment]

try:
    import jax  # type: ignore[import-not-found]
    import jax.numpy as jnp  # type: ignore[import-not-found]

    _JAX_AVAILABLE = True
except Exception:  # pragma: no cover - ambientes sem JAX instalado
    jax = None
    jnp = None
    _JAX_AVAILABLE = False

try:
    from arkhe_rsi_jax import arkhe_chain_bridge, arkhe_chain_handoff

    _CHAIN_CONTRACTS_AVAILABLE = True
except Exception:  # pragma: no cover - fallback quando blake3/numpy não estão instalados
    arkhe_chain_bridge = None  # type: ignore[assignment]
    arkhe_chain_handoff = None  # type: ignore[assignment]
    _CHAIN_CONTRACTS_AVAILABLE = False

DEFAULT_MAX_MEMORY_MB = 2048
DEFAULT_CPU_LIMIT_SECS = 0  # 0 = sem teto cumulativo para daemon persistente
ALLOWED_ENV_KEYS = frozenset(
    {
        "PYTHONPATH",
        "PATH",
        "LANG",
        "LC_ALL",
        "ARKHE_SIDECAR_MAX_MEMORY_MB",
        "ARKHE_SIDECAR_CPU_LIMIT_SECS",
        "JAX_PLATFORMS",
        "XLA_PYTHON_CLIENT_PREALLOCATE",
        "XLA_PYTHON_CLIENT_MEM_FRACTION",
    }
)
FORBIDDEN_ENV_PREFIXES = (
    "DATABASE_",
    "ARKHE_SIGNING_",
    "ARKHE_API_",
    "ARKHE_AUTH_",
    "ARKHE_RECEIPT_",
    "ARKHE_CHECKPOINT_",
    "ARKHE_BROKER_",
    "ARKHE_RUNTIME_SIGNING_",
    "AWS_",
    "GCP_",
    "AZURE_",
    "OPENAI_",
    "ANTHROPIC_",
    "ZEROX_",
    "SOLANA_",
)
ALLOWED_CONTROL_KEYS = frozenset({"op"})
ALLOWED_PROPOSE_KEYS = frozenset({"op", "telemetry", "external_goal"})
ALLOWED_TELEMETRY_KEYS = frozenset(
    {
        "cpu_usage",
        "network_latency",
        "active_connections",
        "memory_usage",
    }
)


def sanitize_environment(env: dict[str, str] | None = None) -> dict[str, str]:
    """Retorna um ambiente limpo apenas com variáveis explicitamente permitidas."""
    source = os.environ if env is None else env
    clean: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if any(upper.startswith(prefix) for prefix in FORBIDDEN_ENV_PREFIXES):
            continue
        if key in ALLOWED_ENV_KEYS:
            clean[key] = value
    clean.setdefault("JAX_PLATFORMS", "cpu")
    clean.setdefault("XLA_PYTHON_CLIENT_PREALLOCATE", "false")
    return clean


def scrub_process_environment() -> list[str]:
    """Remove variáveis sensíveis do processo atual em memória e retorna chaves restantes."""
    clean = sanitize_environment(dict(os.environ))
    os.environ.clear()
    os.environ.update(clean)
    return sorted(os.environ.keys())


def apply_resource_limits(
    *,
    max_memory_mb: int = DEFAULT_MAX_MEMORY_MB,
    cpu_limit_secs: int = DEFAULT_CPU_LIMIT_SECS,
) -> int:
    """Aplica teto configurável de memória (``RLIMIT_AS``) e CPU opcional.

    Retorna o limite de memória configurado em bytes.
    """
    limit_bytes = max(64, int(max_memory_mb)) * 1024 * 1024
    if resource is None:
        return limit_bytes

    if limit_bytes > 0:
        rlimit_kind = (
            getattr(resource, "RLIMIT_DATA", None) if _JAX_AVAILABLE else resource.RLIMIT_AS
        )
        if rlimit_kind is not None:
            try:
                _soft, hard = resource.getrlimit(rlimit_kind)
                effective_hard = (
                    limit_bytes if hard == resource.RLIM_INFINITY else min(limit_bytes, hard)
                )
                effective_soft = min(limit_bytes, effective_hard)
                resource.setrlimit(rlimit_kind, (effective_soft, effective_hard))
            except (OSError, ValueError):
                pass

    if cpu_limit_secs > 0:
        try:
            _soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
            effective_hard = (
                cpu_limit_secs if hard == resource.RLIM_INFINITY else min(cpu_limit_secs, hard)
            )
            effective_soft = min(cpu_limit_secs, effective_hard)
            resource.setrlimit(resource.RLIMIT_CPU, (effective_soft, effective_hard))
        except (OSError, ValueError):
            pass

    return limit_bytes


def current_rss_bytes() -> int:
    """Retorna o uso aproximado de memória residente (RSS) em bytes."""
    if resource is None:
        return 0
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # No Linux ru_maxrss é em KiB; no macOS é em bytes.
    if sys.platform == "darwin":
        return int(usage)
    return int(usage) * 1024


def _fallback_hex64(domain: bytes, payload: bytes) -> str:
    """Hash determinístico de 64 chars hex usado apenas quando o módulo ``blake3`` está ausente."""
    return hashlib.blake2b(domain + payload, digest_size=32).hexdigest()


def _validate_closed_mapping(
    mapping: Any,
    *,
    allowed_keys: frozenset[str],
    context: str,
) -> Mapping[str, Any]:
    """Contrato fail-closed (F0.1) para validar objetos JSON com conjunto fechado de chaves."""
    if not isinstance(mapping, Mapping):
        raise ValueError(f"{context} deve ser um objeto JSON, recebido {type(mapping).__name__}")
    non_str_keys = [key for key in mapping if not isinstance(key, str)]
    if non_str_keys:
        raise ValueError(f"{context} contém chaves não-string proibidas (F0.1): {non_str_keys!r}")
    unknown_keys = sorted(set(mapping.keys()) - allowed_keys)
    if unknown_keys:
        raise ValueError(f"{context} contém chaves desconhecidas proibidas (F0.1): {unknown_keys}")
    return mapping


def _validate_finite_metric(name: str, value: Any) -> float:
    """Valida que uma métrica de telemetria é numérica finita (rejeita bool, strings/placeholders e NaN/Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"Métrica de telemetria '{name}' deve ser número finito, recebido {value!r}"
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise ValueError(
            f"Métrica de telemetria '{name}' deve ser finita (NaN/Inf proibido), recebido {value!r}"
        )
    return numeric


def _validate_finite_telemetry(
    telemetry: Mapping[str, Any],
) -> tuple[float, float, float, float]:
    """Contrato fail-closed para validar conjunto fechado e finitude das 4 métricas de telemetria.

    Rejeita chaves desconhecidas (F0.1), booleanos, strings/placeholders, valores não numéricos
    e não finitos (``NaN``/``Inf``/``-Inf``) levantando ``ValueError`` antes de computar
    saturação ou serializar o cenário.
    """
    _validate_closed_mapping(
        telemetry,
        allowed_keys=ALLOWED_TELEMETRY_KEYS,
        context="campo 'telemetry'",
    )
    return (
        _validate_finite_metric(
            "cpu_usage", telemetry["cpu_usage"] if "cpu_usage" in telemetry else 0.0
        ),
        _validate_finite_metric(
            "network_latency",
            telemetry["network_latency"] if "network_latency" in telemetry else 0.0,
        ),
        _validate_finite_metric(
            "active_connections",
            telemetry["active_connections"] if "active_connections" in telemetry else 0.0,
        ),
        _validate_finite_metric(
            "memory_usage",
            telemetry["memory_usage"] if "memory_usage" in telemetry else 0.0,
        ),
    )


class ResidentJaxCognitionEngine:
    """Motor cognitivo residente em memória com pré-aquecimento XLA (JAX) ou fallback determinístico."""

    def __init__(self) -> None:
        self.jax_enabled = _JAX_AVAILABLE
        self.jax_warm = False
        self.requests_served = 0
        self.started_at = time.time()
        self._compiled_score: Any = None
        self._warmup()

    def _warmup(self) -> None:
        if self.jax_enabled and jax is not None and jnp is not None:
            weights = jnp.array([0.45, 0.35, 0.10, 0.10], dtype=jnp.float32)

            @jax.jit
            def _score_fn(features: Any) -> Any:
                raw = jnp.dot(features, weights)
                return jnp.clip(raw, 0.0, 1.0)

            self._compiled_score = _score_fn
            # Aquece o grafo XLA na inicialização para evitar latência na primeira requisição.
            _ = float(self._compiled_score(jnp.array([0.35, 0.06, 0.15, 0.45], dtype=jnp.float32)))
            self.jax_warm = True
        else:
            self.jax_warm = True

    def _compute_saturation(
        self,
        cpu_usage: float,
        network_latency: float,
        active_connections: float,
        memory_usage: float,
    ) -> float:
        f_cpu = max(0.0, min(1.0, cpu_usage / 100.0))
        f_lat = max(0.0, min(1.0, network_latency / 500.0))
        f_conn = max(0.0, min(1.0, active_connections / 1000.0))
        f_mem = max(0.0, min(1.0, memory_usage / 100.0))
        if self.jax_enabled and self._compiled_score is not None and jnp is not None:
            vec = jnp.array([f_cpu, f_lat, f_conn, f_mem], dtype=jnp.float32)
            return float(self._compiled_score(vec))
        raw = 0.45 * f_cpu + 0.35 * f_lat + 0.10 * f_conn + 0.10 * f_mem
        return max(0.0, min(1.0, raw))

    def _build_handoff_record(
        self,
        *,
        scenario_bytes: bytes,
        anchor: str,
        action: str,
        saturation: float,
    ) -> dict[str, Any]:
        if _CHAIN_CONTRACTS_AVAILABLE:
            forecast, _world_rec = arkhe_chain_bridge.world_model_simulate(scenario_bytes)
            eval_ref = arkhe_chain_handoff.blake3_domain_hex(
                b"AKG:SIDECAR:EVAL:v1\0",
                f"{anchor}|{action}|{saturation:.6f}".encode(),
            )
            rollback_ref = arkhe_chain_handoff.blake3_domain_hex(
                b"AKG:SIDECAR:ROLLBACK:v1\0",
                scenario_bytes,
            )
            proposal = arkhe_chain_bridge.LearningProposal(
                baseline_ref=forecast.scenario_digest,
                candidate_ref=forecast.forecast_digest,
                evaluation_ref=eval_ref,
                rollback_ref=rollback_ref,
            )
            learning_record = arkhe_chain_bridge.learning_propose(proposal)
            arkhe_chain_bridge.validate_learning_record_policy(learning_record)
            _bridge_payload = arkhe_chain_bridge.build_bridge_payload(
                scenario=scenario_bytes,
                forecast=forecast,
                proposal=proposal,
                learning_record=learning_record,
            )
            handoff_record = arkhe_chain_handoff.build_worker_execution_record(
                baseline_ref=proposal.baseline_ref,
                candidate_ref=proposal.candidate_ref,
                evaluation_ref=proposal.evaluation_ref,
                rollback_ref=proposal.rollback_ref,
            )
            arkhe_chain_handoff.validate_worker_execution_record(handoff_record)
            return handoff_record

        baseline_ref = _fallback_hex64(b"AKG:WORLD:SCENARIO:v0\0", scenario_bytes)
        candidate_ref = _fallback_hex64(b"AKG:WORLD:FORECAST:v0\0", scenario_bytes)
        eval_ref = _fallback_hex64(
            b"AKG:SIDECAR:EVAL:v1\0",
            f"{anchor}|{action}|{saturation:.6f}".encode(),
        )
        rollback_ref = _fallback_hex64(b"AKG:SIDECAR:ROLLBACK:v1\0", scenario_bytes)
        payload = (
            bytes.fromhex(baseline_ref)
            + bytes.fromhex(candidate_ref)
            + bytes.fromhex(eval_ref)
            + bytes.fromhex(rollback_ref)
        )
        out_digest = _fallback_hex64(b"AKG:LEARNING:PROPOSAL:v0\0", payload)
        return {
            "module_id": "arkhe-learning",
            "module_version": "3.3.0",
            "input_digest": baseline_ref,
            "output_digest": out_digest,
            "evidence_refs": [eval_ref, rollback_ref],
            "confidence_bps": None,
            "uncertainty_note": "proposal only; requires containment review and shadow run",
            "execution_id": f"learn:{out_digest}",
        }

    def propose(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Avalia telemetria usando o modelo residente e retorna proposta + ``WorkerExecutionRecord``."""
        _validate_closed_mapping(
            payload,
            allowed_keys=ALLOWED_PROPOSE_KEYS,
            context="payload de 'propose'",
        )
        if "op" in payload and payload["op"] != "propose":
            raise ValueError(f"campo 'op' inválido em propose: {payload['op']!r}")
        if "telemetry" not in payload:
            raise ValueError("campo 'telemetry' obrigatório ausente")
        telemetry = payload["telemetry"]
        if not isinstance(telemetry, dict):
            raise ValueError("campo 'telemetry' obrigatório deve ser um objeto JSON")
        external_goal = payload["external_goal"] if "external_goal" in payload else None
        if external_goal is not None and not isinstance(external_goal, str):
            raise ValueError("campo 'external_goal' deve ser string ou null")

        cpu_usage, network_latency, active_connections, memory_usage = _validate_finite_telemetry(
            telemetry
        )

        saturation = self._compute_saturation(
            cpu_usage, network_latency, active_connections, memory_usage
        )
        if not math.isfinite(saturation):
            raise ValueError(f"Saturação computada não finita: {saturation!r}")
        if cpu_usage > 85.0 or network_latency > 400.0 or saturation >= 0.85:
            anchor = "CRITICAL_STRESS"
            action = "SHED_LIGHT_LOAD"
            horizon = 1
        elif cpu_usage < 15.0 and network_latency < 50.0:
            anchor = "NOMINAL_IDLE"
            action = "MAINTAIN_STEADY_STATE"
            horizon = 4
        else:
            anchor = "NOMINAL_ACTIVE"
            action = "MAINTAIN_STEADY_STATE"
            horizon = 2

        goal = (
            external_goal.strip()
            if isinstance(external_goal, str) and external_goal.strip()
            else "VIABILITY"
        )
        prediction_error = round(abs(saturation - (cpu_usage / 100.0)), 6)
        scenario_bytes = canonical_jcs_bytes(
            {
                "cpu_usage": cpu_usage,
                "network_latency": network_latency,
                "active_connections": active_connections,
                "memory_usage": memory_usage,
                "goal": goal,
            }
        )
        worker_record = self._build_handoff_record(
            scenario_bytes=scenario_bytes,
            anchor=anchor,
            action=action,
            saturation=saturation,
        )
        self.requests_served += 1
        return {
            "anchor": anchor,
            "action": action,
            "saturation": round(saturation, 6),
            "goal": goal,
            "prediction_error": prediction_error,
            "horizon": horizon,
            "env_keys_seen": sorted(os.environ.keys()),
            "worker_execution_record": worker_record,
            "pid": os.getpid(),
            "requests_served": self.requests_served,
            "jax_warm": self.jax_warm,
            "jax_enabled": self.jax_enabled,
        }


class JaxSidecarServer:
    """Servidor IPC Unix Domain Socket que atende requisições NDJSON com o modelo residente."""

    def __init__(
        self,
        socket_path: str | Path,
        *,
        max_memory_mb: int = DEFAULT_MAX_MEMORY_MB,
        cpu_limit_secs: int = DEFAULT_CPU_LIMIT_SECS,
        socket_mode: int = 0o600,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.max_memory_mb = max_memory_mb
        self.cpu_limit_secs = cpu_limit_secs
        self.socket_mode = socket_mode
        self.memory_limit_bytes = 0
        self.engine: ResidentJaxCognitionEngine | None = None
        self._stop_requested = False
        self._sock: socket.socket | None = None

    def _health_payload(self) -> dict[str, Any]:
        rss = current_rss_bytes()
        over_limit = self.memory_limit_bytes > 0 and rss > self.memory_limit_bytes
        return {
            "status": "degraded" if over_limit else "ok",
            "service": "arkhe-rsi-jax-sidecar",
            "pid": os.getpid(),
            "requests_served": self.engine.requests_served if self.engine else 0,
            "jax_warm": self.engine.jax_warm if self.engine else False,
            "jax_enabled": self.engine.jax_enabled if self.engine else False,
            "rss_bytes": rss,
            "memory_limit_bytes": self.memory_limit_bytes,
            "env_keys_seen": sorted(os.environ.keys()),
        }

    def handle_message(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Despacha uma mensagem JSON recebida pelo socket Unix sob semântica fechada (F0.1)."""
        assert self.engine is not None
        if not isinstance(payload, Mapping):
            raise ValueError(
                f"requisição do sidecar deve ser um objeto JSON, recebido {type(payload).__name__}"
            )
        op = payload["op"] if "op" in payload else "propose"
        if not isinstance(op, str):
            raise ValueError(f"campo 'op' deve ser string, recebido {op!r}")
        if op == "health":
            _validate_closed_mapping(
                payload,
                allowed_keys=ALLOWED_CONTROL_KEYS,
                context="requisição 'health'",
            )
            return self._health_payload()
        if op == "propose":
            _validate_closed_mapping(
                payload,
                allowed_keys=ALLOWED_PROPOSE_KEYS,
                context="requisição 'propose'",
            )
            return self.engine.propose(payload)
        if op == "shutdown":
            _validate_closed_mapping(
                payload,
                allowed_keys=ALLOWED_CONTROL_KEYS,
                context="requisição 'shutdown'",
            )
            self._stop_requested = True
            return {"status": "shutting_down", "pid": os.getpid()}
        raise ValueError(f"operação não suportada pelo sidecar: {op!r}")

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5.0)
            reader = conn.makefile("r", encoding="utf-8")
            writer = conn.makefile("w", encoding="utf-8")
            try:
                for line in reader:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        payload = strict_json_loads(raw)
                        if not isinstance(payload, dict):
                            raise ValueError("requisição deve ser um objeto JSON")
                        response = self.handle_message(payload)
                    except Exception as exc:
                        response = {"error": str(exc), "pid": os.getpid()}
                    writer.write(json.dumps(response, sort_keys=True, allow_nan=False) + "\n")
                    writer.flush()
                    if self._stop_requested:
                        break
            finally:
                reader.close()
                writer.close()

    def serve_forever(self) -> None:
        """Inicializa ambiente isolado, aquece modelo e aceita conexões no socket Unix."""
        scrub_process_environment()
        self.memory_limit_bytes = apply_resource_limits(
            max_memory_mb=self.max_memory_mb,
            cpu_limit_secs=self.cpu_limit_secs,
        )
        self.engine = ResidentJaxCognitionEngine()

        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock = srv
        srv.bind(str(self.socket_path))
        os.chmod(self.socket_path, self.socket_mode)
        srv.listen(64)
        srv.settimeout(0.25)

        def _on_signal(_signum: int, _frame: Any) -> None:
            self._stop_requested = True

        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)

        try:
            while not self._stop_requested:
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                self._handle_client(conn)
        finally:
            srv.close()
            self._sock = None
            self.socket_path.unlink(missing_ok=True)


def query_sidecar(
    socket_path: str | Path,
    payload: dict[str, Any],
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Envia uma requisição JSON ao sidecar via Unix Domain Socket e retorna a resposta."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(socket_path))
        data = (json.dumps(payload, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        client.sendall(data)
        buf = bytearray()
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in chunk:
                break
    raw = bytes(buf).decode("utf-8").strip()
    if not raw:
        raise RuntimeError("sidecar retornou resposta vazia")
    return strict_json_loads(raw)


class SidecarSupervisor:
    """Supervisor que executa o sidecar em ambiente limpo com sonda de saúde e reinício automático."""

    def __init__(
        self,
        socket_path: str | Path,
        *,
        max_memory_mb: int = DEFAULT_MAX_MEMORY_MB,
        health_interval_secs: float = 2.0,
        startup_timeout_secs: float = 10.0,
        max_restarts: int = 10,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.max_memory_mb = max_memory_mb
        self.health_interval_secs = health_interval_secs
        self.startup_timeout_secs = startup_timeout_secs
        self.max_restarts = max_restarts
        self.restarts = 0
        self.process: subprocess.Popen[bytes] | None = None

    def start_worker(self) -> subprocess.Popen[bytes]:
        """Inicia o processo filho do sidecar com ambiente estritamente limpo."""
        script_path = Path(__file__).resolve()
        clean_env = sanitize_environment(
            {
                "PYTHONPATH": str(script_path.parent.parent),
                "PATH": os.environ.get("PATH", ""),
                "ARKHE_SIDECAR_MAX_MEMORY_MB": str(self.max_memory_mb),
            }
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-s",
                str(script_path),
                "--socket",
                str(self.socket_path),
                "--max-memory-mb",
                str(self.max_memory_mb),
            ],
            env=clean_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.process = proc
        self.wait_until_healthy(timeout_secs=self.startup_timeout_secs)
        return proc

    def wait_until_healthy(self, *, timeout_secs: float = 10.0) -> dict[str, Any]:
        """Aguarda o socket Unix responder com ``status == 'ok'``."""
        deadline = time.monotonic() + timeout_secs
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if self.process is not None and self.process.poll() is not None:
                stderr = ""
                if self.process.stderr is not None:
                    stderr = self.process.stderr.read().decode("utf-8", errors="replace")
                raise RuntimeError(
                    f"sidecar encerrou prematuramente (rc={self.process.returncode}): {stderr}"
                )
            if self.socket_path.exists():
                try:
                    resp = query_sidecar(self.socket_path, {"op": "health"}, timeout=1.0)
                    if resp.get("status") == "ok" and resp.get("jax_warm"):
                        return resp
                except Exception as exc:
                    last_err = exc
            time.sleep(0.05)
        raise TimeoutError(f"sidecar não ficou saudável em {timeout_secs}s: {last_err}")

    def check_and_restart_if_needed(self) -> bool:
        """Verifica saúde do worker e reinicia automaticamente se morreu ou estourou memória.

        Retorna ``True`` se um reinício foi executado.
        """
        needs_restart = self.process is None or self.process.poll() is not None
        if not needs_restart:
            try:
                health = query_sidecar(self.socket_path, {"op": "health"}, timeout=1.5)
                if health.get("status") != "ok":
                    needs_restart = True
            except Exception:
                needs_restart = True

        if not needs_restart:
            return False

        if self.restarts >= self.max_restarts:
            raise RuntimeError(
                f"limite máximo de reinícios do sidecar atingido ({self.max_restarts})"
            )

        self.stop()
        self.restarts += 1
        self.start_worker()
        return True

    def stop(self) -> None:
        """Encerra o worker atual de forma limpa."""
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    query_sidecar(self.socket_path, {"op": "shutdown"}, timeout=1.0)
                    self.process.wait(timeout=3.0)
                except Exception:
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        self.process.kill()
                        self.process.wait(timeout=2.0)
            if self.process.stderr is not None:
                self.process.stderr.close()
            self.process = None
        self.socket_path.unlink(missing_ok=True)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sidecar JAX persistente via Unix Domain Socket para o arkhe-runtime."
    )
    parser.add_argument(
        "--socket",
        required=True,
        help="Caminho do Unix Domain Socket IPC (ex: /tmp/arkhe-rsi-jax.sock).",
    )
    parser.add_argument(
        "--max-memory-mb",
        type=int,
        default=int(os.environ.get("ARKHE_SIDECAR_MAX_MEMORY_MB", DEFAULT_MAX_MEMORY_MB)),
        help="Teto configurável de memória em MiB (RLIMIT_AS).",
    )
    parser.add_argument(
        "--cpu-limit-secs",
        type=int,
        default=int(os.environ.get("ARKHE_SIDECAR_CPU_LIMIT_SECS", DEFAULT_CPU_LIMIT_SECS)),
        help="Teto opcional de CPU em segundos (0 desabilita).",
    )
    parser.add_argument(
        "--supervise",
        action="store_true",
        help="Executa sob supervisão com sondas de saúde e reinício automático.",
    )
    parser.add_argument(
        "--health-interval-secs",
        type=float,
        default=2.0,
        help="Intervalo entre sondas de saúde no modo --supervise.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.supervise:
        supervisor = SidecarSupervisor(
            args.socket,
            max_memory_mb=args.max_memory_mb,
            health_interval_secs=args.health_interval_secs,
        )
        stop = False

        def _handle_stop(_signum: int, _frame: Any) -> None:
            nonlocal stop
            stop = True

        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)
        supervisor.start_worker()
        try:
            while not stop:
                time.sleep(supervisor.health_interval_secs)
                if not stop:
                    supervisor.check_and_restart_if_needed()
        finally:
            supervisor.stop()
        return 0

    server = JaxSidecarServer(
        args.socket,
        max_memory_mb=args.max_memory_mb,
        cpu_limit_secs=args.cpu_limit_secs,
    )
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
