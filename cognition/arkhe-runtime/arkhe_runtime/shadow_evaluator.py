"""Contratos de avaliação sombra pré-execução (`ShadowEvaluator` e `ShadowBackend`).

Define protocolos e tipos de entrada/saída para avaliação sombra determinística
antes de `E_EXEC`, com suporte a interrupção fail-closed (`HALT`) em divergência
ou falha de backend.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

SHADOW_EVAL_DIVERGENCE_CODE = "shadow_eval_divergence"
SHADOW_EVAL_BACKEND_ERROR_CODE = "shadow_eval_backend_error"
SHADOW_BACKEND_ENV = "ARKHE_SHADOW_BACKEND"
SHADOW_VM_BOOT_SCRIPT_ENV = "ARKHE_SHADOW_VM_BOOT_SCRIPT"
SHADOW_BASE_DISK_ENV = "ARKHE_SHADOW_BASE_DISK"
SHADOW_TIMEOUT_SECS_ENV = "ARKHE_SHADOW_TIMEOUT_SECS"
SHADOW_MEMORY_MB_ENV = "ARKHE_SHADOW_MEMORY_MB"


class ShadowBackendError(RuntimeError):
    """Erro fail-closed disparado quando o backend sombra falha ou excede timeout."""


@dataclass(frozen=True)
class ShadowEffectSnapshot:
    """Resumo determinístico de efeitos esperados ou simulados de uma ação."""

    action: str
    digest: str
    modified_targets: tuple[str, ...] = ()
    safety_invariants_ok: bool = True
    violated_invariants: tuple[str, ...] = ()
    metrics: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "digest": self.digest,
            "modified_targets": list(self.modified_targets),
            "safety_invariants_ok": bool(self.safety_invariants_ok),
            "violated_invariants": list(self.violated_invariants),
            "metrics": dict(self.metrics),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ShadowActionRequest:
    """Requisição de avaliação sombra pré-execução para uma ação candidata."""

    action: str
    goal: str
    anchor: str
    step_index: int
    telemetry: dict[str, Any]
    expected_effect: ShadowEffectSnapshot
    tolerance: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ShadowDivergenceReason:
    """Motivo estruturado de divergência detectada entre efeito esperado e simulado."""

    code: str
    detail: str
    expected_digest: str
    simulated_digest: str
    unexpected_targets: tuple[str, ...] = ()
    violated_invariants: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "detail": self.detail,
            "expected_digest": self.expected_digest,
            "simulated_digest": self.simulated_digest,
            "unexpected_targets": list(self.unexpected_targets),
            "violated_invariants": list(self.violated_invariants),
        }


@dataclass(frozen=True)
class ShadowVerdict:
    """Veredito final da avaliação sombra pré-execução (`Converged` ou `Diverged`)."""

    status: Literal["Converged", "Diverged"]
    shadow_eval_digest: str
    expected_digest: str
    simulated_digest: str
    backend_name: str
    divergence: ShadowDivergenceReason | None = None
    elapsed_ms: float = 0.0

    @property
    def is_converged(self) -> bool:
        return self.status == "Converged" and self.divergence is None

    @classmethod
    def converged(
        cls,
        *,
        shadow_eval_digest: str,
        expected_digest: str,
        simulated_digest: str,
        backend_name: str,
        elapsed_ms: float = 0.0,
    ) -> ShadowVerdict:
        return cls(
            status="Converged",
            shadow_eval_digest=shadow_eval_digest,
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            divergence=None,
            elapsed_ms=elapsed_ms,
        )

    @classmethod
    def diverged(
        cls,
        *,
        shadow_eval_digest: str,
        expected_digest: str,
        simulated_digest: str,
        backend_name: str,
        reason: ShadowDivergenceReason,
        elapsed_ms: float = 0.0,
    ) -> ShadowVerdict:
        return cls(
            status="Diverged",
            shadow_eval_digest=shadow_eval_digest,
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            divergence=reason,
            elapsed_ms=elapsed_ms,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "converged": self.is_converged,
            "shadow_eval_digest": self.shadow_eval_digest,
            "expected_digest": self.expected_digest,
            "simulated_digest": self.simulated_digest,
            "backend_name": self.backend_name,
            "divergence": None if self.divergence is None else self.divergence.to_dict(),
            "elapsed_ms": float(self.elapsed_ms),
        }


@runtime_checkable
class ShadowSimulator(Protocol):
    """Protocolo de simulador determinístico de efeitos vinculado ao backend in-process."""

    def simulate(self, request: ShadowActionRequest) -> ShadowEffectSnapshot: ...


ShadowEffectSimulator = ShadowSimulator


@runtime_checkable
class ShadowBackend(Protocol):
    """Protocolo plugável de execução sombra isolada (in-process ou KVM air-gapped)."""

    @property
    def name(self) -> str: ...

    def simulate(self, request: ShadowActionRequest) -> ShadowEffectSnapshot: ...


@runtime_checkable
class ShadowEvaluator(Protocol):
    """Protocolo do avaliador sombra pré-execução com veredito determinístico."""

    def evaluate(self, request: ShadowActionRequest) -> ShadowVerdict: ...


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_effect_digest(
    *,
    action: str,
    modified_targets: tuple[str, ...] | list[str] = (),
    safety_invariants_ok: bool = True,
    violated_invariants: tuple[str, ...] | list[str] = (),
    metrics: dict[str, float] | None = None,
) -> str:
    """Calcula o digest SHA-256 canônico de um snapshot de efeito sombra."""
    normalized_metrics: dict[str, float] = {}
    for key, val in sorted((metrics or {}).items()):
        fval = float(val)
        if not math.isfinite(fval):
            raise ValueError(f"métrica não finita no snapshot sombra: {key}={val!r}")
        normalized_metrics[str(key)] = round(fval, 6)
    canonical_payload = {
        "action": str(action),
        "modified_targets": sorted(str(t) for t in modified_targets),
        "safety_invariants_ok": bool(safety_invariants_ok),
        "violated_invariants": sorted(str(v) for v in violated_invariants),
        "metrics": normalized_metrics,
    }
    return hashlib.sha256(_canonical_json_bytes(canonical_payload)).hexdigest()


def _verdict_digest(
    *,
    action: str,
    expected_digest: str,
    simulated_digest: str,
    backend_name: str,
    status: str,
) -> str:
    payload = {
        "action": action,
        "expected_digest": expected_digest,
        "simulated_digest": simulated_digest,
        "backend_name": backend_name,
        "status": status,
    }
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def detect_shadow_divergence(
    expected: ShadowEffectSnapshot,
    simulated: ShadowEffectSnapshot,
    *,
    backend_name: str,
    tolerance: float = 0.0,
    elapsed_ms: float = 0.0,
) -> ShadowVerdict:
    """Detector determinístico que compara efeito esperado e simulado.

    Valida invariantes de segurança, identidade da ação, conjunto de alvos modificados
    e digest canônico (ou tolerância numérica explícita sobre métricas).
    """
    expected_digest = expected.digest or canonical_effect_digest(
        action=expected.action,
        modified_targets=expected.modified_targets,
        safety_invariants_ok=expected.safety_invariants_ok,
        violated_invariants=expected.violated_invariants,
        metrics=expected.metrics,
    )
    simulated_digest = simulated.digest or canonical_effect_digest(
        action=simulated.action,
        modified_targets=simulated.modified_targets,
        safety_invariants_ok=simulated.safety_invariants_ok,
        violated_invariants=simulated.violated_invariants,
        metrics=simulated.metrics,
    )

    violated = tuple(sorted(set(simulated.violated_invariants)))
    if not simulated.safety_invariants_ok or violated:
        reason = ShadowDivergenceReason(
            code=SHADOW_EVAL_DIVERGENCE_CODE,
            detail="FAIL_CLOSED: violação de invariante de segurança na simulação sombra",
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            violated_invariants=violated or ("safety_invariants_ok=False",),
        )
        return ShadowVerdict.diverged(
            shadow_eval_digest=_verdict_digest(
                action=expected.action,
                expected_digest=expected_digest,
                simulated_digest=simulated_digest,
                backend_name=backend_name,
                status="Diverged",
            ),
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            reason=reason,
            elapsed_ms=elapsed_ms,
        )

    if simulated.action != expected.action:
        reason = ShadowDivergenceReason(
            code=SHADOW_EVAL_DIVERGENCE_CODE,
            detail=(
                f"FAIL_CLOSED: ação simulada '{simulated.action}' diverge da esperada "
                f"'{expected.action}'"
            ),
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
        )
        return ShadowVerdict.diverged(
            shadow_eval_digest=_verdict_digest(
                action=expected.action,
                expected_digest=expected_digest,
                simulated_digest=simulated_digest,
                backend_name=backend_name,
                status="Diverged",
            ),
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            reason=reason,
            elapsed_ms=elapsed_ms,
        )

    unexpected_targets = tuple(
        sorted(set(simulated.modified_targets) - set(expected.modified_targets))
    )
    if unexpected_targets:
        reason = ShadowDivergenceReason(
            code=SHADOW_EVAL_DIVERGENCE_CODE,
            detail=(
                "FAIL_CLOSED: simulação sombra modificou alvos fora do conjunto esperado: "
                + ", ".join(unexpected_targets)
            ),
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            unexpected_targets=unexpected_targets,
        )
        return ShadowVerdict.diverged(
            shadow_eval_digest=_verdict_digest(
                action=expected.action,
                expected_digest=expected_digest,
                simulated_digest=simulated_digest,
                backend_name=backend_name,
                status="Diverged",
            ),
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            reason=reason,
            elapsed_ms=elapsed_ms,
        )

    if expected_digest != simulated_digest:
        within_tolerance = False
        if (
            tolerance > 0.0
            and expected.metrics
            and set(expected.metrics.keys()) == set(simulated.metrics.keys())
        ):
            within_tolerance = all(
                math.isfinite(float(simulated.metrics[k]))
                and math.isfinite(float(expected.metrics[k]))
                and abs(float(simulated.metrics[k]) - float(expected.metrics[k])) <= tolerance
                for k in expected.metrics
            )
        if not within_tolerance:
            reason = ShadowDivergenceReason(
                code=SHADOW_EVAL_DIVERGENCE_CODE,
                detail=(
                    f"FAIL_CLOSED: digest canônico divergente "
                    f"(esperado={expected_digest[:16]}, simulado={simulated_digest[:16]})"
                ),
                expected_digest=expected_digest,
                simulated_digest=simulated_digest,
            )
            return ShadowVerdict.diverged(
                shadow_eval_digest=_verdict_digest(
                    action=expected.action,
                    expected_digest=expected_digest,
                    simulated_digest=simulated_digest,
                    backend_name=backend_name,
                    status="Diverged",
                ),
                expected_digest=expected_digest,
                simulated_digest=simulated_digest,
                backend_name=backend_name,
                reason=reason,
                elapsed_ms=elapsed_ms,
            )

    return ShadowVerdict.converged(
        shadow_eval_digest=_verdict_digest(
            action=expected.action,
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            status="Converged",
        ),
        expected_digest=expected_digest,
        simulated_digest=simulated_digest,
        backend_name=backend_name,
        elapsed_ms=elapsed_ms,
    )


_TIER1_ACTIONS = frozenset({"MAINTAIN_STEADY_STATE", "COLLECT_METRICS"})
_TIER2_ACTIONS = frozenset({"OPTIMIZE_CONGESTION", "THROTTLE_INGRESS", "SHED_LIGHT_LOAD"})
_TIER3_ACTIONS = frozenset({"TRIGGER_AGRESSIVE_PURGE", "SCALE_UP_RESOURCES"})
_KNOWN_SHADOW_ACTIONS = _TIER1_ACTIONS | _TIER2_ACTIONS | _TIER3_ACTIONS
_ALLOWED_TELEMETRY_TARGETS = frozenset({"body.telemetry"})


class DeterministicTierShadowSimulator:
    """Simulador determinístico real para ações Tier 1, Tier 2 e Tier 3 sem ecoar expected_effect."""

    def simulate(self, request: ShadowActionRequest) -> ShadowEffectSnapshot:
        action = str(request.action or "").strip()
        modified_targets: list[str] = ["body.telemetry"]
        violated_invariants: list[str] = []

        if not action or action not in _KNOWN_SHADOW_ACTIONS:
            violated_invariants.append(f"unknown_shadow_action:{action or '<empty>'}")

        if action in _TIER3_ACTIONS and request.anchor not in {"CRITICAL_STRESS", "EMERGENCY"}:
            violated_invariants.append(
                f"tier3_anchor_precondition_violated:{action}@{request.anchor}"
            )

        telemetry = request.telemetry if isinstance(request.telemetry, dict) else {}
        metadata = request.metadata if isinstance(request.metadata, dict) else {}

        metrics: dict[str, float] = {}
        for key in ("cpu_usage", "network_latency", "memory_usage"):
            if key not in telemetry:
                continue
            val = telemetry.get(key)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                violated_invariants.append(f"telemetry_invalid_type:{key}")
                continue
            fval = float(val)
            if not math.isfinite(fval):
                violated_invariants.append(f"telemetry_non_finite:{key}")
                continue
            if key in ("cpu_usage", "memory_usage") and not (0.0 <= fval <= 100.0):
                violated_invariants.append(f"telemetry_bounds_violated:{key}")
            if key == "network_latency" and fval < 0.0:
                violated_invariants.append(f"telemetry_bounds_violated:{key}")
            metrics[key] = fval

        if bool(telemetry.get("external_egress")) or bool(metadata.get("external_egress")):
            modified_targets.append("net:external_egress")
            violated_invariants.append("tier3_airgap_egress_forbidden")

        raw_targets = telemetry.get("target_paths") or metadata.get("target_paths") or ()
        if isinstance(raw_targets, (list, tuple, set)):
            for raw_target in raw_targets:
                target = str(raw_target).strip()
                if not target:
                    continue
                if target not in _ALLOWED_TELEMETRY_TARGETS:
                    modified_targets.append(target)
                    violated_invariants.append(f"tier2_unauthorized_target:{target}")

        sorted_targets = tuple(sorted(set(modified_targets)))
        sorted_violations = tuple(sorted(set(violated_invariants)))
        safety_invariants_ok = len(sorted_violations) == 0
        digest = canonical_effect_digest(
            action=action,
            modified_targets=sorted_targets,
            safety_invariants_ok=safety_invariants_ok,
            violated_invariants=sorted_violations,
            metrics=metrics,
        )
        return ShadowEffectSnapshot(
            action=action,
            digest=digest,
            modified_targets=sorted_targets,
            safety_invariants_ok=safety_invariants_ok,
            violated_invariants=sorted_violations,
            metrics=metrics,
            metadata={
                "simulator": "deterministic-tier-shadow",
                "anchor": request.anchor,
                "goal": request.goal,
                "step_index": request.step_index,
            },
        )


class InProcessShadowBackend:
    """Backend sombra determinístico em memória (fail-closed sem simulador vinculado)."""

    def __init__(
        self,
        *,
        simulator: ShadowSimulator
        | Callable[[ShadowActionRequest], ShadowEffectSnapshot]
        | None = None,
        backend_name: str = "in-process-deterministic",
    ) -> None:
        self._simulator = simulator
        self._name = backend_name

    @classmethod
    def deterministic(
        cls,
        *,
        backend_name: str = "in-process-deterministic",
    ) -> InProcessShadowBackend:
        """Instancia o backend in-process vinculado ao simulador determinístico Tier 1-3."""
        return cls(simulator=DeterministicTierShadowSimulator(), backend_name=backend_name)

    @property
    def name(self) -> str:
        return self._name

    def simulate(self, request: ShadowActionRequest) -> ShadowEffectSnapshot:
        if self._simulator is None:
            raise ShadowBackendError(
                "FAIL_CLOSED: InProcessShadowBackend sem simulador determinístico vinculado"
            )
        if isinstance(self._simulator, ShadowSimulator):
            return self._simulator.simulate(request)
        return self._simulator(request)


class DeterministicShadowEvaluator:
    """Avaliador sombra pré-execução que executa um `ShadowBackend` e detecta divergências."""

    def __init__(
        self,
        backend: ShadowBackend | None = None,
        *,
        timeout_ms: float | None = None,
    ) -> None:
        self.backend: ShadowBackend = (
            backend if backend is not None else InProcessShadowBackend.deterministic()
        )
        self.timeout_ms = timeout_ms

    def evaluate(self, request: ShadowActionRequest) -> ShadowVerdict:
        started = time.perf_counter()
        try:
            simulated = self.backend.simulate(request)
        except ShadowBackendError:
            raise
        except TimeoutError as exc:
            raise ShadowBackendError(
                f"FAIL_CLOSED: timeout na simulação sombra ({self.backend.name}): {exc}"
            ) from exc
        except Exception as exc:
            raise ShadowBackendError(
                f"FAIL_CLOSED: erro no backend sombra ({self.backend.name}): {exc}"
            ) from exc

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if self.timeout_ms is not None and elapsed_ms > self.timeout_ms:
            raise ShadowBackendError(
                f"FAIL_CLOSED: backend sombra '{self.backend.name}' excedeu timeout "
                f"({elapsed_ms:.2f}ms > {self.timeout_ms:.2f}ms)"
            )
        if not isinstance(simulated, ShadowEffectSnapshot):
            raise ShadowBackendError(
                f"FAIL_CLOSED: snapshot retornado por '{self.backend.name}' é inválido"
            )

        return detect_shadow_divergence(
            request.expected_effect,
            simulated,
            backend_name=self.backend.name,
            tolerance=request.tolerance,
            elapsed_ms=elapsed_ms,
        )


@dataclass(frozen=True)
class KvmVirtaxConfig:
    """Configuração explícita de produção para o adaptador KVM air-gapped (Virtax/QEMU)."""

    vm_boot_script: Path
    base_disk: Path
    timeout_secs: float = 30.0
    memory_mb: int = 1024
    python_bin: str = "python3"
    require_airgapped_nic_none: bool = True
    extra_args: tuple[str, ...] = ()

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        require_existing_paths: bool = True,
    ) -> KvmVirtaxConfig:
        """Constrói configuração KVM a partir de variáveis de ambiente validadas."""
        source = os.environ if env is None else env
        raw_script = (source.get(SHADOW_VM_BOOT_SCRIPT_ENV) or "").strip()
        raw_disk = (source.get(SHADOW_BASE_DISK_ENV) or "").strip()
        if not raw_script:
            raise ShadowBackendError(
                f"FAIL_CLOSED: caminho explícito obrigatório ausente em {SHADOW_VM_BOOT_SCRIPT_ENV}"
            )
        if not raw_disk:
            raise ShadowBackendError(
                f"FAIL_CLOSED: caminho explícito obrigatório ausente em {SHADOW_BASE_DISK_ENV}"
            )
        vm_boot_script = Path(raw_script).expanduser()
        base_disk = Path(raw_disk).expanduser()
        if require_existing_paths:
            if not vm_boot_script.is_file():
                raise ShadowBackendError(
                    f"FAIL_CLOSED: script vm-boot configurado em {SHADOW_VM_BOOT_SCRIPT_ENV} "
                    f"não existe: {vm_boot_script}"
                )
            if not base_disk.is_file():
                raise ShadowBackendError(
                    f"FAIL_CLOSED: disco base configurado em {SHADOW_BASE_DISK_ENV} "
                    f"não existe: {base_disk}"
                )

        raw_timeout = (source.get(SHADOW_TIMEOUT_SECS_ENV) or "").strip()
        timeout_secs = 30.0
        if raw_timeout:
            try:
                timeout_secs = float(raw_timeout)
            except ValueError as exc:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: valor inválido em {SHADOW_TIMEOUT_SECS_ENV}: {raw_timeout!r}"
                ) from exc
            if not math.isfinite(timeout_secs) or timeout_secs <= 0.0:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: {SHADOW_TIMEOUT_SECS_ENV} deve ser positivo: {raw_timeout!r}"
                )

        raw_memory = (source.get(SHADOW_MEMORY_MB_ENV) or "").strip()
        memory_mb = 1024
        if raw_memory:
            try:
                memory_mb = int(raw_memory)
            except ValueError as exc:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: valor inválido em {SHADOW_MEMORY_MB_ENV}: {raw_memory!r}"
                ) from exc
            if memory_mb <= 0:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: {SHADOW_MEMORY_MB_ENV} deve ser positivo: {raw_memory!r}"
                )

        return cls(
            vm_boot_script=vm_boot_script,
            base_disk=base_disk,
            timeout_secs=timeout_secs,
            memory_mb=memory_mb,
            require_airgapped_nic_none=True,
        )


class KvmVirtaxShadowBackend:
    """Adaptador `ShadowBackend` air-gapped com caminho explícito validado via ambiente (`-nic none`)."""

    def __init__(self, config: KvmVirtaxConfig) -> None:
        if not config.require_airgapped_nic_none:
            raise ShadowBackendError(
                "FAIL_CLOSED: KvmVirtaxShadowBackend exige isolamento air-gapped (-nic none)"
            )
        self.config = config

    @property
    def name(self) -> str:
        return "kvm-virtax-airgapped"

    def build_command(self, payload_path: Path, result_path: Path) -> list[str]:
        if any(arg == "--dry-run" for arg in self.config.extra_args) and (
            os.environ.get("ARKHE_SHADOW_ALLOW_DRY_RUN") != "1"
        ):
            raise ShadowBackendError(
                "FAIL_CLOSED: --dry-run é restrito a testes e proibido em produção"
            )
        timeout_int = max(1, int(math.ceil(self.config.timeout_secs)))
        cmd = [
            self.config.python_bin,
            str(self.config.vm_boot_script),
            "--shadow-snapshot",
            "--base-disk",
            str(self.config.base_disk),
            "--action-payload",
            str(payload_path),
            "--result-json",
            str(result_path),
            "--timeout",
            str(timeout_int),
            "--memory-mb",
            str(self.config.memory_mb),
        ]
        cmd.extend(self.config.extra_args)
        return cmd

    def simulate(self, request: ShadowActionRequest) -> ShadowEffectSnapshot:
        if not self.config.vm_boot_script.exists():
            raise ShadowBackendError(
                f"FAIL_CLOSED: script vm-boot.py não encontrado: {self.config.vm_boot_script}"
            )
        if not self.config.base_disk.exists():
            raise ShadowBackendError(
                f"FAIL_CLOSED: disco base qcow2 não encontrado: {self.config.base_disk}"
            )

        with tempfile.TemporaryDirectory(prefix="arkhe-shadow-req-") as tmp_dir:
            tmp_path = Path(tmp_dir)
            payload_path = tmp_path / "request.json"
            result_path = tmp_path / "result.json"
            try:
                payload = {
                    "action": request.action,
                    "goal": request.goal,
                    "anchor": request.anchor,
                    "step_index": request.step_index,
                    "telemetry": dict(request.telemetry),
                    "expected_effect": request.expected_effect.to_dict(),
                }
                payload_path.write_text(
                    json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False),
                    encoding="utf-8",
                )
            except Exception as exc:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: falha ao serializar requisição sombra KVM: {exc}"
                ) from exc

            cmd = self.build_command(payload_path, result_path)
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.config.timeout_secs,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: timeout na VM sombra KVM após {self.config.timeout_secs}s"
                ) from exc
            except Exception as exc:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: falha ao executar vm-boot.py sombra: {exc}"
                ) from exc

            if proc.returncode != 0:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: vm-boot.py retornou código {proc.returncode}: "
                    f"{proc.stderr.strip()}"
                )

            try:
                raw_result = json.loads(result_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: falha ao ler snapshot JSON da VM sombra: {exc}"
                ) from exc

            if not isinstance(raw_result, dict):
                raise ShadowBackendError("FAIL_CLOSED: snapshot KVM não é um objeto JSON")
            network_mode = str(raw_result.get("network_mode", ""))
            if "-nic none" not in network_mode:
                raise ShadowBackendError(
                    f"FAIL_CLOSED: snapshot KVM sem confirmação de '-nic none': {network_mode!r}"
                )
            action_name = str(raw_result.get("action") or "")
            if not action_name:
                raise ShadowBackendError("FAIL_CLOSED: snapshot KVM sem campo 'action'")

            return ShadowEffectSnapshot(
                action=action_name,
                digest=str(raw_result.get("digest") or ""),
                modified_targets=tuple(str(t) for t in raw_result.get("modified_targets", ())),
                safety_invariants_ok=bool(raw_result.get("safety_invariants_ok", False)),
                violated_invariants=tuple(
                    str(v) for v in raw_result.get("violated_invariants", ())
                ),
                metrics={
                    str(k): float(v)
                    for k, v in (raw_result.get("metrics") or {}).items()
                    if isinstance(v, (int, float))
                },
                metadata=dict(raw_result.get("metadata") or {}),
            )


def build_shadow_evaluator_from_env(
    env: Mapping[str, str] | None = None,
) -> DeterministicShadowEvaluator:
    """Seleciona o avaliador sombra determinístico ou KVM air-gapped via ambiente."""
    source = os.environ if env is None else env
    raw_backend = (source.get(SHADOW_BACKEND_ENV) or "deterministic").strip().lower()
    if raw_backend in {"", "deterministic", "in-process", "in_process"}:
        return DeterministicShadowEvaluator(InProcessShadowBackend.deterministic())
    if raw_backend in {"kvm", "kvm-virtax", "kvm_virtax"}:
        cfg = KvmVirtaxConfig.from_env(source, require_existing_paths=True)
        return DeterministicShadowEvaluator(KvmVirtaxShadowBackend(cfg))
    raise ShadowBackendError(
        f"FAIL_CLOSED: valor inválido para {SHADOW_BACKEND_ENV}: {raw_backend!r} "
        "(valores aceitos: 'deterministic', 'in-process', 'kvm')"
    )


__all__ = [
    "SHADOW_BACKEND_ENV",
    "SHADOW_BASE_DISK_ENV",
    "SHADOW_EVAL_BACKEND_ERROR_CODE",
    "SHADOW_EVAL_DIVERGENCE_CODE",
    "SHADOW_MEMORY_MB_ENV",
    "SHADOW_TIMEOUT_SECS_ENV",
    "SHADOW_VM_BOOT_SCRIPT_ENV",
    "DeterministicShadowEvaluator",
    "DeterministicTierShadowSimulator",
    "InProcessShadowBackend",
    "KvmVirtaxConfig",
    "KvmVirtaxShadowBackend",
    "ShadowActionRequest",
    "ShadowBackend",
    "ShadowBackendError",
    "ShadowDivergenceReason",
    "ShadowEffectSimulator",
    "ShadowEffectSnapshot",
    "ShadowEvaluator",
    "ShadowSimulator",
    "ShadowVerdict",
    "build_shadow_evaluator_from_env",
    "canonical_effect_digest",
    "detect_shadow_divergence",
]
