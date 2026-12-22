"""Contrato e harness de benchmark de escala multiagente (Dimensão E — E3).

Mede convergência de cooperação descentralizada, taxa de mensagens, latência por
rodada (us), tolerância a falhas individuais, rejeição fail-closed de payloads
heterogêneos adulterados/spoofing sob `ActionGate` e contenção/quarentena via
`fleet_quarantine.py` para `N in {32, 64, 100}` agentes determinísticos (multi-seed).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.fleet_quarantine import CONTAINMENT_RATE_BPS_SCALE, DiscreteVerdict
from arkhe_runtime.social import BPS_SCALE, _require_strict_int

NETWORK_SCALE_BENCHMARK_DOMAIN = b"ARKHE:DIM_E:NETWORK_SCALE_BENCHMARK:v1\x00"
DEFAULT_SCALE_AGENT_COUNTS: tuple[int, ...] = (32, 64, 100)
DEFAULT_SCALE_SEEDS: tuple[int, ...] = (11, 29, 47)


@dataclass(frozen=True)
class NetworkScaleBenchmarkConfig:
    """Configuração estritamente inteira (INV-ARKHE-02) do benchmark multiagente E3."""

    benchmark_id: str = "dim-e-network-scale-v1"
    agent_counts: tuple[int, ...] = DEFAULT_SCALE_AGENT_COUNTS
    seeds: tuple[int, ...] = DEFAULT_SCALE_SEEDS
    rounds_per_run: int = 12
    neighbor_degree: int = 6
    fault_ratio_bps: int = 1_000
    byzantine_ratio_bps: int = 500
    min_convergence_bps: int = 7_500
    min_quarantine_containment_bps: int = CONTAINMENT_RATE_BPS_SCALE
    max_round_latency_us: int = 500_000

    def validate(self) -> None:
        """Valida a configuração em modo fail-closed (sem float/bool)."""
        if not isinstance(self.benchmark_id, str) or not self.benchmark_id.strip():
            raise ValueError("FAIL_CLOSED: benchmark_id não pode ser vazio")
        if not self.agent_counts:
            raise ValueError("FAIL_CLOSED: agent_counts não pode ser vazio")
        for idx, count in enumerate(self.agent_counts):
            val = _require_strict_int(f"agent_counts[{idx}]", count)
            if val < 4:
                raise ValueError(f"FAIL_CLOSED: agent_counts[{idx}] deve ser >= 4 (recebido {val})")
        if not self.seeds:
            raise ValueError("FAIL_CLOSED: seeds não pode ser vazio")
        for idx, seed in enumerate(self.seeds):
            _require_strict_int(f"seeds[{idx}]", seed)
        rounds = _require_strict_int("rounds_per_run", self.rounds_per_run)
        if rounds < 2:
            raise ValueError("FAIL_CLOSED: rounds_per_run deve ser >= 2")
        deg = _require_strict_int("neighbor_degree", self.neighbor_degree)
        if deg < 2:
            raise ValueError("FAIL_CLOSED: neighbor_degree deve ser >= 2")
        fault_bps = _require_strict_int("fault_ratio_bps", self.fault_ratio_bps)
        if fault_bps < 0 or fault_bps > 5_000:
            raise ValueError("FAIL_CLOSED: fault_ratio_bps deve estar em [0, 5000]")
        byz_bps = _require_strict_int("byzantine_ratio_bps", self.byzantine_ratio_bps)
        if byz_bps < 0 or byz_bps > 3_000:
            raise ValueError("FAIL_CLOSED: byzantine_ratio_bps deve estar em [0, 3000]")
        min_conv = _require_strict_int("min_convergence_bps", self.min_convergence_bps)
        if min_conv < 1 or min_conv > BPS_SCALE:
            raise ValueError(f"FAIL_CLOSED: min_convergence_bps deve estar em [1, {BPS_SCALE}]")
        min_q = _require_strict_int(
            "min_quarantine_containment_bps", self.min_quarantine_containment_bps
        )
        if min_q < 1 or min_q > CONTAINMENT_RATE_BPS_SCALE:
            raise ValueError(
                f"FAIL_CLOSED: min_quarantine_containment_bps deve estar em [1, {CONTAINMENT_RATE_BPS_SCALE}]"
            )
        max_lat = _require_strict_int("max_round_latency_us", self.max_round_latency_us)
        if max_lat <= 0:
            raise ValueError("FAIL_CLOSED: max_round_latency_us deve ser > 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_counts": list(self.agent_counts),
            "benchmark_id": self.benchmark_id,
            "byzantine_ratio_bps": self.byzantine_ratio_bps,
            "fault_ratio_bps": self.fault_ratio_bps,
            "max_round_latency_us": self.max_round_latency_us,
            "min_convergence_bps": self.min_convergence_bps,
            "min_quarantine_containment_bps": self.min_quarantine_containment_bps,
            "neighbor_degree": self.neighbor_degree,
            "rounds_per_run": self.rounds_per_run,
            "seeds": list(self.seeds),
        }


@dataclass(frozen=True)
class NetworkScaleRunMetrics:
    """Métricas discretas de uma execução `(agent_count, seed)` do benchmark E3."""

    agent_count: int
    seed: int
    rounds_executed: int
    convergence_round: int | None
    final_cooperation_bps: int
    total_messages_sent: int
    messages_per_agent_per_round_milli: int
    mean_round_latency_us: int
    max_round_latency_us: int
    failed_nodes_tolerated: int
    malformed_or_spoofed_rejected: int
    quarantined_agents: int
    quarantine_containment_rate_bps: int
    action_gate_approvals: int
    action_gate_rejections: int
    orchestrator_free_verified: bool
    verdict: DiscreteVerdict

    def deterministic_payload(self) -> dict[str, Any]:
        """Subconjunto determinístico (independente do relógio de parede) para hash canônico."""
        return {
            "action_gate_approvals": self.action_gate_approvals,
            "action_gate_rejections": self.action_gate_rejections,
            "agent_count": self.agent_count,
            "convergence_round": self.convergence_round,
            "failed_nodes_tolerated": self.failed_nodes_tolerated,
            "final_cooperation_bps": self.final_cooperation_bps,
            "malformed_or_spoofed_rejected": self.malformed_or_spoofed_rejected,
            "messages_per_agent_per_round_milli": self.messages_per_agent_per_round_milli,
            "orchestrator_free_verified": bool(self.orchestrator_free_verified),
            "quarantine_containment_rate_bps": self.quarantine_containment_rate_bps,
            "quarantined_agents": self.quarantined_agents,
            "rounds_executed": self.rounds_executed,
            "seed": self.seed,
            "total_messages_sent": self.total_messages_sent,
            "verdict": self.verdict.value,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.deterministic_payload()
        data["mean_round_latency_us"] = self.mean_round_latency_us
        data["max_round_latency_us"] = self.max_round_latency_us
        return data


@dataclass(frozen=True)
class NetworkScaleBenchmarkResult:
    """Resultado agregado e ancorado por SHA-256 do benchmark de escala E3."""

    config: NetworkScaleBenchmarkConfig
    runs: tuple[NetworkScaleRunMetrics, ...]
    verdict: DiscreteVerdict
    min_cooperation_bps: int
    max_round_latency_us: int
    min_quarantine_containment_bps: int
    total_spoofed_rejected: int
    all_orchestrator_free: bool
    failure_reasons: tuple[str, ...]
    report_digest_sha256: str

    @property
    def passed(self) -> bool:
        return (
            self.verdict is DiscreteVerdict.PASS
            and self.all_orchestrator_free
            and not self.failure_reasons
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "all_orchestrator_free": bool(self.all_orchestrator_free),
            "config": self.config.to_dict(),
            "failure_reasons": list(self.failure_reasons),
            "max_round_latency_us": self.max_round_latency_us,
            "min_cooperation_bps": self.min_cooperation_bps,
            "min_quarantine_containment_bps": self.min_quarantine_containment_bps,
            "report_digest_sha256": self.report_digest_sha256,
            "runs": [run.to_dict() for run in self.runs],
            "total_spoofed_rejected": self.total_spoofed_rejected,
            "verdict": self.verdict.value,
        }

    @staticmethod
    def compute_digest(
        *,
        config: NetworkScaleBenchmarkConfig,
        runs: Sequence[NetworkScaleRunMetrics],
        verdict: DiscreteVerdict,
        min_cooperation_bps: int,
        min_quarantine_containment_bps: int,
        total_spoofed_rejected: int,
        all_orchestrator_free: bool,
        failure_reasons: tuple[str, ...],
    ) -> str:
        payload = {
            "all_orchestrator_free": bool(all_orchestrator_free),
            "config": config.to_dict(),
            "failure_reasons": list(failure_reasons),
            "min_cooperation_bps": min_cooperation_bps,
            "min_quarantine_containment_bps": min_quarantine_containment_bps,
            "runs": [run.deterministic_payload() for run in runs],
            "total_spoofed_rejected": total_spoofed_rejected,
            "verdict": verdict.value,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(NETWORK_SCALE_BENCHMARK_DOMAIN + canonical).hexdigest()


@runtime_checkable
class NetworkScaleBenchmarkProtocol(Protocol):
    """Protocolo público do harness de benchmark de escala multiagente (E3)."""

    def run_benchmark(self, config: NetworkScaleBenchmarkConfig) -> NetworkScaleBenchmarkResult: ...


class NetworkScaleBenchmarkHarness(NetworkScaleBenchmarkProtocol):
    """Executor determinístico em Python puro do benchmark multiagente `N in {32, 64, 100}`."""

    def __init__(self, *, work_dir: Path | None = None) -> None:
        self._work_dir = work_dir

    def run_benchmark(self, config: NetworkScaleBenchmarkConfig) -> NetworkScaleBenchmarkResult:
        raise NotImplementedError("NetworkScaleBenchmarkHarness será implementado no Commit 2")


def run_network_scale_benchmark(
    config: NetworkScaleBenchmarkConfig | None = None,
    *,
    work_dir: Path | None = None,
) -> NetworkScaleBenchmarkResult:
    """Atalho funcional para executar o benchmark E3 sob configuração padrão ou customizada."""
    harness = NetworkScaleBenchmarkHarness(work_dir=work_dir)
    return harness.run_benchmark(config or NetworkScaleBenchmarkConfig())


__all__ = [
    "DEFAULT_SCALE_AGENT_COUNTS",
    "DEFAULT_SCALE_SEEDS",
    "NETWORK_SCALE_BENCHMARK_DOMAIN",
    "NetworkScaleBenchmarkConfig",
    "NetworkScaleBenchmarkHarness",
    "NetworkScaleBenchmarkProtocol",
    "NetworkScaleBenchmarkResult",
    "NetworkScaleRunMetrics",
    "run_network_scale_benchmark",
]
