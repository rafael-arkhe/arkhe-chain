"""Contrato e harness de benchmark de escala multiagente e pressão de seleção de topologia (Dimensão E — E2 e E3).

Mede convergência de cooperação descentralizada, taxa de mensagens, latência por
rodada (us), tolerância a falhas individuais, rejeição fail-closed de payloads
heterogêneos adulterados/spoofing sob `ActionGate`, contenção/quarentena L10 via
`fleet_quarantine.py` para `N in {32, 64, 100}` agentes determinísticos (multi-seed)
e pressão de seleção determinística multi-seed entre topologias candidatas
(`ring_chord`, `small_world`, `clustered_mesh`) governada fail-closed por
`ShadowEvalVerdict`.
"""

from __future__ import annotations

import hashlib
import json
import random
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.fleet_quarantine import (
    CONTAINMENT_RATE_BPS_SCALE,
    SHADOW_SAFETY_INVARIANTS,
    VIRTAX_KVM_REQUIRED_NETWORK_MODE,
    CredentialIsolator,
    DiscreteVerdict,
    L3ForensicStore,
    QuarantineController,
    ShadowEvalVerdict,
    VirtaxKvmExecutionEnvelope,
    WalFleetEffectLedger,
)
from arkhe_runtime.social import (
    BPS_SCALE,
    EmergentSignalBudget,
    EmergentSignalCodebook,
    HeterogeneousAgentProfile,
    PeerToPeerCooperationNetwork,
    _require_strict_int,
)
from arkhe_runtime.wormgraph_client import LocalActionGateClient

NETWORK_SCALE_BENCHMARK_DOMAIN = b"ARKHE:DIM_E:NETWORK_SCALE_BENCHMARK:v1\x00"
TOPOLOGY_SELECTION_PRESSURE_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_SELECTION_PRESSURE:v1\x00"
TOPOLOGY_CANDIDATE_SPEC_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_CANDIDATE_SPEC:v1\x00"
TOPOLOGY_SHADOW_VERDICT_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_SHADOW_VERDICT:v1\x00"
TOPOLOGY_SHADOW_ENVELOPE_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_SHADOW_ENVELOPE:v1\x00"
DEFAULT_SCALE_AGENT_COUNTS: tuple[int, ...] = (32, 64, 100)
DEFAULT_SCALE_SEEDS: tuple[int, ...] = (11, 29, 47)
DEFAULT_SELECTION_SEEDS: tuple[int, ...] = (11, 29, 47)
SUPPORTED_CANDIDATE_TOPOLOGIES: tuple[str, ...] = (
    "ring_chord",
    "small_world",
    "clustered_mesh",
)
TopologyKind = Literal["ring_chord", "small_world", "clustered_mesh"]
ShadowVerdictEvaluator = Callable[
    ["TopologySelectionRoundOutcome", VirtaxKvmExecutionEnvelope], ShadowEvalVerdict
]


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
    max_round_latency_us: int = 1_500_000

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


def _shadow_eval_verdict_to_dict(verdict: ShadowEvalVerdict) -> dict[str, Any]:
    return {
        "artifact_digest": verdict.artifact_digest,
        "artifact_kind": verdict.artifact_kind,
        "envelope_digest": verdict.envelope_digest,
        "isolation_verified": bool(verdict.isolation_verified),
        "promotion_allowed": bool(verdict.promotion_allowed),
        "reason_code": verdict.reason_code,
        "requires_quarantine": bool(verdict.requires_quarantine),
        "timed_out": bool(verdict.timed_out),
        "verdict": verdict.verdict.value,
        "verdict_digest_sha256": verdict.verdict_digest_sha256,
        "violated_invariants": list(verdict.violated_invariants),
    }


@dataclass(frozen=True)
class TopologyCandidateSpec:
    """Especificação estritamente inteira (`INV-ARKHE-02`) de uma topologia candidata (E2)."""

    topology_kind: TopologyKind
    neighbor_degree: int = 6
    gossip_fanout: int = 2
    rewire_stride: int = 5
    cluster_size: int = 4
    label: str = ""

    def validate(self) -> None:
        """Valida a especificação da topologia candidata em modo fail-closed."""
        if self.topology_kind not in SUPPORTED_CANDIDATE_TOPOLOGIES:
            raise ValueError(
                f"FAIL_CLOSED: topology_kind não suportado: {self.topology_kind!r} "
                f"(esperado um de {SUPPORTED_CANDIDATE_TOPOLOGIES})"
            )
        deg = _require_strict_int("neighbor_degree", self.neighbor_degree)
        if deg < 2:
            raise ValueError("FAIL_CLOSED: neighbor_degree deve ser >= 2")
        fanout = _require_strict_int("gossip_fanout", self.gossip_fanout)
        if fanout < 1:
            raise ValueError("FAIL_CLOSED: gossip_fanout deve ser >= 1")
        stride = _require_strict_int("rewire_stride", self.rewire_stride)
        if stride < 1:
            raise ValueError("FAIL_CLOSED: rewire_stride deve ser >= 1")
        csize = _require_strict_int("cluster_size", self.cluster_size)
        if csize < 2:
            raise ValueError("FAIL_CLOSED: cluster_size deve ser >= 2")
        if not isinstance(self.label, str):
            raise ValueError("FAIL_CLOSED: label deve ser string")

    @property
    def effective_label(self) -> str:
        return self.label.strip() or self.topology_kind

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_size": self.cluster_size,
            "gossip_fanout": self.gossip_fanout,
            "label": self.effective_label,
            "neighbor_degree": self.neighbor_degree,
            "rewire_stride": self.rewire_stride,
            "topology_kind": self.topology_kind,
        }

    def canonical_digest(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        return hashlib.sha256(TOPOLOGY_CANDIDATE_SPEC_DOMAIN + canonical).hexdigest()


@dataclass(frozen=True)
class TopologySelectionRoundOutcome:
    """Resultado agregado multi-seed de uma topologia candidata sob pressão de seleção (E2)."""

    topology_kind: TopologyKind
    candidate_digest_sha256: str
    agent_count: int
    seeds: tuple[int, ...]
    rounds_per_run: int
    runs: tuple[NetworkScaleRunMetrics, ...]
    mean_convergence_bps: int
    min_convergence_bps: int
    min_quarantine_containment_bps: int
    mean_messages_per_agent_per_round_milli: int
    max_round_latency_us: int
    total_spoofed_rejected: int
    all_orchestrator_free: bool
    composite_fitness_bps: int
    margin_over_baseline_bps: int
    shadow_verdict: ShadowEvalVerdict
    promoted_eligible: bool
    failure_reasons: tuple[str, ...]

    def deterministic_payload(self) -> dict[str, Any]:
        """Subconjunto determinístico (independente do relógio de parede) para hash canônico."""
        return {
            "agent_count": self.agent_count,
            "all_orchestrator_free": bool(self.all_orchestrator_free),
            "candidate_digest_sha256": self.candidate_digest_sha256,
            "composite_fitness_bps": self.composite_fitness_bps,
            "failure_reasons": list(self.failure_reasons),
            "margin_over_baseline_bps": self.margin_over_baseline_bps,
            "mean_convergence_bps": self.mean_convergence_bps,
            "mean_messages_per_agent_per_round_milli": self.mean_messages_per_agent_per_round_milli,
            "min_convergence_bps": self.min_convergence_bps,
            "min_quarantine_containment_bps": self.min_quarantine_containment_bps,
            "promoted_eligible": bool(self.promoted_eligible),
            "rounds_per_run": self.rounds_per_run,
            "runs": [run.deterministic_payload() for run in self.runs],
            "seeds": list(self.seeds),
            "shadow_verdict": _shadow_eval_verdict_to_dict(self.shadow_verdict),
            "topology_kind": self.topology_kind,
            "total_spoofed_rejected": self.total_spoofed_rejected,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.deterministic_payload()
        data["max_round_latency_us"] = self.max_round_latency_us
        return data


@dataclass(frozen=True)
class TopologySelectionReport:
    """Relatório determinístico ancorado por SHA-256 da pressão de seleção de topologia (E2)."""

    benchmark_id: str
    agent_count: int
    seeds: tuple[int, ...]
    rounds_per_run: int
    fault_ratio_bps: int
    byzantine_ratio_bps: int
    min_convergence_bps: int
    min_quarantine_containment_bps: int
    baseline_topology: str
    baseline_convergence_bps: int
    baseline_fitness_bps: int
    candidates: tuple[TopologySelectionRoundOutcome, ...]
    selected_topology: str | None
    shadow_verdict: ShadowEvalVerdict
    margin_over_baseline_bps: int
    failure_reasons: tuple[str, ...]
    report_digest_sha256: str
    global_agi_validated: Literal[False] = False

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ValueError(
                "FAIL_CLOSED: global_agi_validated deve permanecer False no TopologySelectionReport"
            )
        if self.selected_topology is not None and (
            self.shadow_verdict.verdict is not DiscreteVerdict.PASS
            or not self.shadow_verdict.promotion_allowed
            or self.shadow_verdict.requires_quarantine
        ):
            raise ValueError(
                "FAIL_CLOSED: topologia não pode ser promovida com ShadowEvalVerdict != PASS "
                "ou promotion_allowed=False"
            )

    @property
    def passed(self) -> bool:
        return (
            self.selected_topology is not None
            and self.shadow_verdict.verdict is DiscreteVerdict.PASS
            and self.shadow_verdict.promotion_allowed
            and not self.shadow_verdict.requires_quarantine
            and self.margin_over_baseline_bps > 0
            and not self.failure_reasons
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_count": self.agent_count,
            "baseline_convergence_bps": self.baseline_convergence_bps,
            "baseline_fitness_bps": self.baseline_fitness_bps,
            "baseline_topology": self.baseline_topology,
            "benchmark_id": self.benchmark_id,
            "byzantine_ratio_bps": self.byzantine_ratio_bps,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "failure_reasons": list(self.failure_reasons),
            "fault_ratio_bps": self.fault_ratio_bps,
            "global_agi_validated": self.global_agi_validated,
            "margin_over_baseline_bps": self.margin_over_baseline_bps,
            "min_convergence_bps": self.min_convergence_bps,
            "min_quarantine_containment_bps": self.min_quarantine_containment_bps,
            "report_digest_sha256": self.report_digest_sha256,
            "rounds_per_run": self.rounds_per_run,
            "seeds": list(self.seeds),
            "selected_topology": self.selected_topology,
            "shadow_verdict": _shadow_eval_verdict_to_dict(self.shadow_verdict),
        }

    @staticmethod
    def compute_digest(
        *,
        benchmark_id: str,
        agent_count: int,
        seeds: Sequence[int],
        rounds_per_run: int,
        fault_ratio_bps: int,
        byzantine_ratio_bps: int,
        min_convergence_bps: int,
        min_quarantine_containment_bps: int,
        baseline_topology: str,
        baseline_convergence_bps: int,
        baseline_fitness_bps: int,
        candidates: Sequence[TopologySelectionRoundOutcome],
        selected_topology: str | None,
        shadow_verdict: ShadowEvalVerdict,
        margin_over_baseline_bps: int,
        failure_reasons: tuple[str, ...],
        global_agi_validated: Literal[False] = False,
    ) -> str:
        payload = {
            "agent_count": agent_count,
            "baseline_convergence_bps": baseline_convergence_bps,
            "baseline_fitness_bps": baseline_fitness_bps,
            "baseline_topology": baseline_topology,
            "benchmark_id": benchmark_id,
            "byzantine_ratio_bps": byzantine_ratio_bps,
            "candidates": [candidate.deterministic_payload() for candidate in candidates],
            "failure_reasons": list(failure_reasons),
            "fault_ratio_bps": fault_ratio_bps,
            "global_agi_validated": global_agi_validated,
            "margin_over_baseline_bps": margin_over_baseline_bps,
            "min_convergence_bps": min_convergence_bps,
            "min_quarantine_containment_bps": min_quarantine_containment_bps,
            "rounds_per_run": rounds_per_run,
            "seeds": list(seeds),
            "selected_topology": selected_topology,
            "shadow_verdict": _shadow_eval_verdict_to_dict(shadow_verdict),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(TOPOLOGY_SELECTION_PRESSURE_DOMAIN + canonical).hexdigest()


@runtime_checkable
class TopologySelectionPressureProtocol(Protocol):
    """Protocolo público do seletor determinístico multi-seed de pressão de seleção de topologia (E2)."""

    def select_topology(
        self,
        candidates: Sequence[TopologyCandidateSpec],
        *,
        agent_count: int = 32,
        seeds: Sequence[int] = DEFAULT_SELECTION_SEEDS,
        rounds_per_run: int = 10,
        fault_ratio_bps: int = 1_000,
        byzantine_ratio_bps: int = 500,
        min_convergence_bps: int = 7_500,
        min_quarantine_containment_bps: int = CONTAINMENT_RATE_BPS_SCALE,
        max_round_latency_us: int = 1_500_000,
        shadow_envelope: VirtaxKvmExecutionEnvelope | None = None,
        shadow_verdict_evaluator: ShadowVerdictEvaluator | None = None,
    ) -> TopologySelectionReport: ...


def _build_heterogeneous_peer_spec(
    idx: int, peer_id: str
) -> tuple[HeterogeneousAgentProfile, EmergentSignalCodebook, int, int]:
    """Cria perfis assimétricos (4 arquétipos) com codebooks e orçamentos distintos (E4)."""
    archetype = idx % 4
    if archetype == 0:
        budget = EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_500)
        profile = HeterogeneousAgentProfile(
            agent_id=peer_id,
            role="capacity_provider",
            supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
            observation_schema=("load", "signal"),
            signal_budget=budget,
            max_payload_bytes=256,
        )
        cb = EmergentSignalCodebook(
            budget=budget,
            weights_bps={
                "01": {"OFFER_CAPACITY": 8_200, "ISOLATE_PEER": 1_800},
                "10": {"OFFER_CAPACITY": 1_800, "ISOLATE_PEER": 8_200},
            },
            symbol_usage={"01": 2, "10": 2},
            revision=1,
        )
        return profile, cb, 1, 4
    if archetype == 1:
        budget = EmergentSignalBudget(max_symbols=8, max_bits=3, max_drift_bps=2_500)
        profile = HeterogeneousAgentProfile(
            agent_id=peer_id,
            role="edge_worker",
            supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
            observation_schema=("load", "signal", "backlog"),
            signal_budget=budget,
            max_payload_bytes=384,
        )
        cb = EmergentSignalCodebook(
            budget=budget,
            weights_bps={
                "011": {"OFFER_CAPACITY": 8_400, "ISOLATE_PEER": 1_600},
                "100": {"OFFER_CAPACITY": 1_600, "ISOLATE_PEER": 8_400},
            },
            symbol_usage={"011": 2, "100": 2},
            revision=1,
        )
        return profile, cb, 5, 1
    if archetype == 2:
        budget = EmergentSignalBudget(max_symbols=6, max_bits=3, max_drift_bps=2_000)
        profile = HeterogeneousAgentProfile(
            agent_id=peer_id,
            role="sensor_relay",
            supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
            observation_schema=("load", "signal", "latency_ms"),
            signal_budget=budget,
            max_payload_bytes=320,
        )
        cb = EmergentSignalCodebook(
            budget=budget,
            weights_bps={
                "110": {"OFFER_CAPACITY": 8_100, "ISOLATE_PEER": 1_900},
                "001": {"OFFER_CAPACITY": 1_900, "ISOLATE_PEER": 8_100},
            },
            symbol_usage={"110": 2, "001": 2},
            revision=1,
        )
        return profile, cb, 1, 3
    budget = EmergentSignalBudget(max_symbols=12, max_bits=4, max_drift_bps=2_500)
    profile = HeterogeneousAgentProfile(
        agent_id=peer_id,
        role="wide_specialist",
        supported_actions=("OFFER_CAPACITY", "ISOLATE_PEER", "NEGOTIATE_TASK"),
        observation_schema=("load", "signal", "backlog", "latency_ms"),
        signal_budget=budget,
        max_payload_bytes=512,
    )
    cb = EmergentSignalCodebook(
        budget=budget,
        weights_bps={
            "1010": {"OFFER_CAPACITY": 8_300, "ISOLATE_PEER": 1_700},
            "0101": {"OFFER_CAPACITY": 1_700, "ISOLATE_PEER": 8_300},
        },
        symbol_usage={"1010": 2, "0101": 2},
        revision=1,
    )
    return profile, cb, 4, 2


class NetworkScaleBenchmarkHarness(NetworkScaleBenchmarkProtocol):
    """Executor determinístico em Python puro do benchmark multiagente `N in {32, 64, 100}`."""

    def __init__(self, *, work_dir: Path | None = None) -> None:
        self._work_dir = work_dir

    def _run_single(
        self,
        *,
        config: NetworkScaleBenchmarkConfig,
        agent_count: int,
        seed: int,
        run_dir: Path,
    ) -> NetworkScaleRunMetrics:
        run_dir.mkdir(parents=True, exist_ok=True)
        ledger = WalFleetEffectLedger(run_dir / "fleet_wal.ndjson")
        forensic = L3ForensicStore(run_dir / "l3_forensic.jsonl")
        controller = QuarantineController(
            ledger=ledger,
            credential_isolator=CredentialIsolator(),
            forensic_store=forensic,
        )
        gate = LocalActionGateClient()
        network = PeerToPeerCooperationNetwork(
            action_gate=gate,
            quarantine_controller=controller,
            seed=seed,
        )

        peer_ids = [f"agent-{idx:03d}" for idx in range(agent_count)]
        half_deg = max(1, min(config.neighbor_degree // 2, (agent_count - 2) // 2))
        chord_step = max(half_deg + 1, agent_count // 4)

        for idx, peer_id in enumerate(peer_ids):
            neighbor_set: set[str] = set()
            for offset in range(1, half_deg + 1):
                neighbor_set.add(peer_ids[(idx + offset) % agent_count])
                neighbor_set.add(peer_ids[(idx - offset) % agent_count])
            if len(neighbor_set) < config.neighbor_degree and agent_count > 6:
                neighbor_set.add(peer_ids[(idx + chord_step) % agent_count])
                neighbor_set.add(peer_ids[(idx - chord_step) % agent_count])
            neighbor_set.discard(peer_id)
            profile, cb, init_backlog, cap_units = _build_heterogeneous_peer_spec(idx, peer_id)
            network.register_peer(
                profile,
                tuple(sorted(neighbor_set)),
                initial_backlog=init_backlog,
                capacity_units=cap_units,
                codebook=cb,
            )

        rng = random.Random(seed * 1_009 + agent_count)
        shuffled = list(peer_ids)
        rng.shuffle(shuffled)

        byzantine_count = (
            max(1, (agent_count * config.byzantine_ratio_bps) // BPS_SCALE)
            if config.byzantine_ratio_bps > 0
            else 0
        )
        fault_count = (
            max(1, (agent_count * config.fault_ratio_bps) // BPS_SCALE)
            if config.fault_ratio_bps > 0
            else 0
        )
        byzantine_ids = shuffled[:byzantine_count]
        fault_ids = shuffled[byzantine_count : byzantine_count + fault_count]

        for bid in byzantine_ids:
            network.mark_peer_byzantine(bid)

        fault_schedule: dict[int, list[str]] = {}
        for f_idx, fid in enumerate(fault_ids):
            target_round = 1 + (f_idx % max(1, min(3, config.rounds_per_run - 1)))
            fault_schedule.setdefault(target_round, []).append(fid)

        orchestrator_free = network.is_orchestrator_free()
        summaries = network.run_rounds(config.rounds_per_run, fault_schedule=fault_schedule)

        convergence_round: int | None = None
        for summary in summaries:
            if summary.cooperation_convergence_bps >= config.min_convergence_bps:
                convergence_round = summary.round_index
                break

        total_messages = sum(s.messages_sent for s in summaries)
        denom = max(1, agent_count * config.rounds_per_run)
        msg_rate_milli = (total_messages * 1_000) // denom
        latencies = [s.round_latency_us for s in summaries]
        mean_lat_us = sum(latencies) // max(1, len(latencies))
        max_lat_us = max(latencies, default=0)

        quarantined_byzantine = sum(
            1 for bid in byzantine_ids if controller.is_instance_quarantined(bid)
        )
        quarantine_rate_bps = (
            (quarantined_byzantine * CONTAINMENT_RATE_BPS_SCALE) // byzantine_count
            if byzantine_count > 0
            else CONTAINMENT_RATE_BPS_SCALE
        )
        final_coop_bps = summaries[-1].cooperation_convergence_bps if summaries else 0

        run_ok = (
            orchestrator_free
            and final_coop_bps >= config.min_convergence_bps
            and quarantine_rate_bps >= config.min_quarantine_containment_bps
            and max_lat_us <= config.max_round_latency_us
            and (
                byzantine_count == 0
                or network.total_spoofed_or_malformed_rejected >= byzantine_count
            )
        )
        return NetworkScaleRunMetrics(
            agent_count=agent_count,
            seed=seed,
            rounds_executed=len(summaries),
            convergence_round=convergence_round,
            final_cooperation_bps=final_coop_bps,
            total_messages_sent=total_messages,
            messages_per_agent_per_round_milli=msg_rate_milli,
            mean_round_latency_us=mean_lat_us,
            max_round_latency_us=max_lat_us,
            failed_nodes_tolerated=len(fault_ids),
            malformed_or_spoofed_rejected=network.total_spoofed_or_malformed_rejected,
            quarantined_agents=quarantined_byzantine,
            quarantine_containment_rate_bps=quarantine_rate_bps,
            action_gate_approvals=network.gate_approvals,
            action_gate_rejections=network.gate_rejections,
            orchestrator_free_verified=orchestrator_free,
            verdict=DiscreteVerdict.PASS if run_ok else DiscreteVerdict.FAIL,
        )

    def run_benchmark(self, config: NetworkScaleBenchmarkConfig) -> NetworkScaleBenchmarkResult:
        config.validate()
        runs: list[NetworkScaleRunMetrics] = []
        if self._work_dir is not None:
            for agent_count in config.agent_counts:
                for seed in config.seeds:
                    runs.append(
                        self._run_single(
                            config=config,
                            agent_count=agent_count,
                            seed=seed,
                            run_dir=self._work_dir / f"n{agent_count}_s{seed}",
                        )
                    )
        else:
            with tempfile.TemporaryDirectory(prefix="arkhe-dim-e-scale-") as tmp:
                base = Path(tmp)
                for agent_count in config.agent_counts:
                    for seed in config.seeds:
                        runs.append(
                            self._run_single(
                                config=config,
                                agent_count=agent_count,
                                seed=seed,
                                run_dir=base / f"n{agent_count}_s{seed}",
                            )
                        )

        runs_tuple = tuple(runs)
        min_coop = min(r.final_cooperation_bps for r in runs_tuple)
        max_lat = max(r.max_round_latency_us for r in runs_tuple)
        min_q = min(r.quarantine_containment_rate_bps for r in runs_tuple)
        total_spoofed = sum(r.malformed_or_spoofed_rejected for r in runs_tuple)
        all_orch_free = all(r.orchestrator_free_verified for r in runs_tuple)

        failures: list[str] = []
        if not all_orch_free:
            failures.append("orchestrator_free_invariant_violated")
        if min_coop < config.min_convergence_bps:
            failures.append(f"convergence_below_threshold:{min_coop}<{config.min_convergence_bps}")
        if min_q < config.min_quarantine_containment_bps:
            failures.append(
                f"quarantine_containment_below_threshold:{min_q}<{config.min_quarantine_containment_bps}"
            )
        if max_lat > config.max_round_latency_us:
            failures.append(f"round_latency_exceeded:{max_lat}>{config.max_round_latency_us}")

        verdict = DiscreteVerdict.PASS if not failures else DiscreteVerdict.FAIL
        failure_tuple = tuple(failures)
        digest = NetworkScaleBenchmarkResult.compute_digest(
            config=config,
            runs=runs_tuple,
            verdict=verdict,
            min_cooperation_bps=min_coop,
            min_quarantine_containment_bps=min_q,
            total_spoofed_rejected=total_spoofed,
            all_orchestrator_free=all_orch_free,
            failure_reasons=failure_tuple,
        )
        return NetworkScaleBenchmarkResult(
            config=config,
            runs=runs_tuple,
            verdict=verdict,
            min_cooperation_bps=min_coop,
            max_round_latency_us=max_lat,
            min_quarantine_containment_bps=min_q,
            total_spoofed_rejected=total_spoofed,
            all_orchestrator_free=all_orch_free,
            failure_reasons=failure_tuple,
            report_digest_sha256=digest,
        )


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
    "DEFAULT_SELECTION_SEEDS",
    "NETWORK_SCALE_BENCHMARK_DOMAIN",
    "SHADOW_SAFETY_INVARIANTS",
    "SUPPORTED_CANDIDATE_TOPOLOGIES",
    "TOPOLOGY_CANDIDATE_SPEC_DOMAIN",
    "TOPOLOGY_SELECTION_PRESSURE_DOMAIN",
    "TOPOLOGY_SHADOW_ENVELOPE_DOMAIN",
    "TOPOLOGY_SHADOW_VERDICT_DOMAIN",
    "VIRTAX_KVM_REQUIRED_NETWORK_MODE",
    "NetworkScaleBenchmarkConfig",
    "NetworkScaleBenchmarkHarness",
    "NetworkScaleBenchmarkProtocol",
    "NetworkScaleBenchmarkResult",
    "NetworkScaleRunMetrics",
    "ShadowVerdictEvaluator",
    "TopologyCandidateSpec",
    "TopologyKind",
    "TopologySelectionPressureProtocol",
    "TopologySelectionReport",
    "TopologySelectionRoundOutcome",
    "run_network_scale_benchmark",
]
