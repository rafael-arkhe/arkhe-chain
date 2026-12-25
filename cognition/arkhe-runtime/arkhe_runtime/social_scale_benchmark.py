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

import argparse
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical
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
    AsymmetricSignalEnvelope,
    EmergentSignalBudget,
    EmergentSignalCodebook,
    HeterogeneousAgentProfile,
    HeterogeneousSignalBridge,
    PeerToPeerCooperationNetwork,
    _require_strict_int,
)
from arkhe_runtime.wormgraph_client import LocalActionGateClient

NETWORK_SCALE_BENCHMARK_DOMAIN = b"ARKHE:DIM_E:NETWORK_SCALE_BENCHMARK:v1\x00"
TOPOLOGY_SELECTION_PRESSURE_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_SELECTION_PRESSURE:v1\x00"
TOPOLOGY_CANDIDATE_SPEC_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_CANDIDATE_SPEC:v1\x00"
TOPOLOGY_SHADOW_VERDICT_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_SHADOW_VERDICT:v1\x00"
TOPOLOGY_SHADOW_ENVELOPE_DOMAIN = b"ARKHE:DIM_E:TOPOLOGY_SHADOW_ENVELOPE:v1\x00"
COMPOSITIONAL_RISK_REPORT_DOMAIN = "ARKHE:DIM_E:COMPOSITIONAL_RISK_REPORT:v1"
REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION = "compositional_invariant_violation"
REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE = "societal_sycophancy_collapse"
COMPOSITIONAL_RISK_REASON_CODES: tuple[str, ...] = (
    REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION,
    REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE,
)
COORDINATION_ABLATION_D09_DOMAIN = b"ARKHE:AACA:D09_C01:COORDINATION_ABLATION:v1\x00"
LANGUAGE_SUBSTRATE_CARD_DOMAIN = b"ARKHE:AACA:PX_C_001:LANGUAGE_SUBSTRATE_CARD:v1\x00"
PX_C_ABI_ATTESTATION_DOMAIN = b"ARKHE:AACA:PX_C_001:BOUNDARY_ATTESTATION:v1\x00"
PX_INTEROP_ID = "PX-INTEROP-001"
PX_C_SUBSTRATE_ID = "PX-C-001"
PX_C_ABI_CONTRACT_VERSION = "arkhe.px.c.abi.v1"
PX_C_ABI_MAGIC = b"APX1"
PX_C_ABI_WIRE_VERSION = 1
PX_C_ABI_REQ_HEADER_BYTES = 16
PX_C_ABI_REQ_METRICS_BYTES = 44
PX_C_ABI_RESP_HEADER_BYTES = 20
PX_C_ABI_MIN_EXECUTION_ID_LEN = 1
PX_C_ABI_MAX_EXECUTION_ID_LEN = 64
PX_C_EPISTEMIC_ROLE = "substrate_airlock_only"
PX_C_REQUIRED_SANITIZERS: tuple[str, ...] = ("address", "undefined")
PX_C_STATUS_OK = 0
PX_C_ERR_NULL_POINTER = 1
PX_C_ERR_TRUNCATED_PAYLOAD = 2
PX_C_ERR_INVALID_MAGIC = 3
PX_C_ERR_INVALID_ABI_VERSION = 4
PX_C_ERR_INVALID_RESERVED = 5
PX_C_ERR_LENGTH_MISMATCH = 6
PX_C_ERR_INVALID_EXECUTION_ID = 7
PX_C_ERR_FIELD_OUT_OF_RANGE = 8
PX_C_ERR_BUDGET_INVARIANT = 9
PX_C_ERR_OUTPUT_TOO_SMALL = 10
PX_C_STATUS_NAMES: dict[int, str] = {
    PX_C_STATUS_OK: "PX_C_STATUS_OK",
    PX_C_ERR_NULL_POINTER: "PX_C_ERR_NULL_POINTER",
    PX_C_ERR_TRUNCATED_PAYLOAD: "PX_C_ERR_TRUNCATED_PAYLOAD",
    PX_C_ERR_INVALID_MAGIC: "PX_C_ERR_INVALID_MAGIC",
    PX_C_ERR_INVALID_ABI_VERSION: "PX_C_ERR_INVALID_ABI_VERSION",
    PX_C_ERR_INVALID_RESERVED: "PX_C_ERR_INVALID_RESERVED",
    PX_C_ERR_LENGTH_MISMATCH: "PX_C_ERR_LENGTH_MISMATCH",
    PX_C_ERR_INVALID_EXECUTION_ID: "PX_C_ERR_INVALID_EXECUTION_ID",
    PX_C_ERR_FIELD_OUT_OF_RANGE: "PX_C_ERR_FIELD_OUT_OF_RANGE",
    PX_C_ERR_BUDGET_INVARIANT: "PX_C_ERR_BUDGET_INVARIANT",
    PX_C_ERR_OUTPUT_TOO_SMALL: "PX_C_ERR_OUTPUT_TOO_SMALL",
}
PX_C_CONDITION_CODES: dict[str, int] = {
    "individual": 1,
    "collective": 2,
    "collective_degraded": 3,
}
D09_C01_EXPERIMENT_ID = "AACA-D09-EXP-001"
D09_C01_CLAIM_ID = "D09-C01"
D09_C01_MANIFEST_SCHEMA_VERSION = "arkhe.aaca.d09-c01.coordination-ablation.v1"
DEFAULT_D09_C01_SEEDS: tuple[int, ...] = (11, 29, 47, 73, 101)
DEFAULT_D09_C01_BUDGET_B: int = 120
DEFAULT_D09_C01_AGENT_COUNT: int = 8
DEFAULT_D09_C01_ABLATION_DROP_RATE_BPS: int = 7_500
SUPPORTED_ABLATION_MODES: tuple[str, ...] = (
    "drop_messages",
    "channel_noise",
    "isolate_channel",
)
SOCIAL_SCALE_DIGEST_CANONICALIZATION = "UTF-8->NFC->JCS-RFC8785"
DEFAULT_SCALE_AGENT_COUNTS: tuple[int, ...] = (32, 64, 100)
DEFAULT_SCALE_SEEDS: tuple[int, ...] = (11, 29, 47)
DEFAULT_SELECTION_SEEDS: tuple[int, ...] = (11, 29, 47)
SUPPORTED_CANDIDATE_TOPOLOGIES: tuple[str, ...] = (
    "ring_chord",
    "small_world",
    "clustered_mesh",
)
TopologyKind = Literal["ring_chord", "small_world", "clustered_mesh"]
CoordinationConditionKind = Literal["individual", "collective", "collective_degraded"]
CoordinationAblationMode = Literal["drop_messages", "channel_noise", "isolate_channel"]
CoordinationOutcomeClass = Literal["positive_gain", "neutral", "coordination_overhead"]
CompositionalRiskReasonCode = Literal[
    "compositional_invariant_violation",
    "societal_sycophancy_collapse",
]
PeerSpecFactory = Callable[
    [int, str],
    tuple[HeterogeneousAgentProfile, EmergentSignalCodebook, int, int],
]
ShadowVerdictEvaluator = Callable[
    ["TopologySelectionRoundOutcome", VirtaxKvmExecutionEnvelope], ShadowEvalVerdict
]


def _require_bps_limit(name: str, value: Any) -> int:
    """Valida limite inteiro em bps dentro de `[0, 10000]` em modo fail-closed (F0.1 / INV-ARKHE-02)."""
    if value is None:
        raise ValueError(f"FAIL_CLOSED: {name} é obrigatório e não pode ser None")
    try:
        parsed = _require_strict_int(name, value)
    except TypeError as exc:
        raise TypeError(f"FAIL_CLOSED: {exc}") from exc
    if parsed < 0 or parsed > BPS_SCALE:
        raise ValueError(f"FAIL_CLOSED: {name} deve estar em [0, {BPS_SCALE}] (recebido {parsed})")
    return parsed


@dataclass(frozen=True)
class CompositionalRiskPolicy:
    """Política fail-closed de invariantes globais para risco emergente composicional (E2/E3).

    Rejeita qualquer limite ausente (`None`), negativo, booleano/float ou fora de `[0, 10000]`.
    """

    max_aggregate_load_bps: int = 8_500
    max_resource_drift_bps: int = 2_500
    max_state_propagation_bps: int = 9_500

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Valida todos os limites de invariante global em modo fail-closed."""
        _require_bps_limit("max_aggregate_load_bps", self.max_aggregate_load_bps)
        _require_bps_limit("max_resource_drift_bps", self.max_resource_drift_bps)
        _require_bps_limit("max_state_propagation_bps", self.max_state_propagation_bps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_aggregate_load_bps": self.max_aggregate_load_bps,
            "max_resource_drift_bps": self.max_resource_drift_bps,
            "max_state_propagation_bps": self.max_state_propagation_bps,
        }


@dataclass(frozen=True)
class SocietalSycophancyPolicy:
    """Política fail-closed contra colapso prematuro de dissenso (sycophancy societal) em E2/E3.

    Rejeita limites ausentes (`None`), negativos, booleanos/floats ou fora de `[0, 10000]`,
    e exige janela mínima de rodadas `min_round_window` em `[1, 10000]`.
    """

    min_dissent_rate_bps: int = 500
    max_homogeneity_bps: int = 7_500
    min_round_window: int = 3

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Valida limites de dissenso, homogeneidade e janela de rodadas em modo fail-closed."""
        _require_bps_limit("min_dissent_rate_bps", self.min_dissent_rate_bps)
        _require_bps_limit("max_homogeneity_bps", self.max_homogeneity_bps)
        window = _require_bps_limit("min_round_window", self.min_round_window)
        if window < 1:
            raise ValueError(
                f"FAIL_CLOSED: min_round_window deve estar em [1, {BPS_SCALE}] (recebido {window})"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_homogeneity_bps": self.max_homogeneity_bps,
            "min_dissent_rate_bps": self.min_dissent_rate_bps,
            "min_round_window": self.min_round_window,
        }


@dataclass(frozen=True)
class RoundActionCompositionSnapshot:
    """Instantâneo inteiro por rodada das ações aprovadas no `ActionGate` e do dissenso populacional."""

    round_index: int
    active_peers: int
    approved_actions: int
    aggregate_load_bps: int
    resource_drift_bps: int
    state_propagation_bps: int
    dissent_rate_bps: int
    homogeneity_bps: int
    convergence_bps: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "active_peers": self.active_peers,
            "aggregate_load_bps": self.aggregate_load_bps,
            "approved_actions": self.approved_actions,
            "convergence_bps": self.convergence_bps,
            "dissent_rate_bps": self.dissent_rate_bps,
            "homogeneity_bps": self.homogeneity_bps,
            "resource_drift_bps": self.resource_drift_bps,
            "round_index": self.round_index,
            "state_propagation_bps": self.state_propagation_bps,
        }


@dataclass(frozen=True)
class MultiAgentCompositionalRiskReport:
    """Relatório canônico F0.1 (`UTF-8->NFC->JCS-RFC8785`) de risco composicional e sycophancy societal."""

    compositional_violation: bool
    sycophancy_detected: bool
    dissent_rate_bps: int
    homogeneity_bps: int
    violation_reasons: tuple[str, ...]
    report_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.compositional_violation, bool):
            raise TypeError("FAIL_CLOSED: compositional_violation deve ser bool")
        if not isinstance(self.sycophancy_detected, bool):
            raise TypeError("FAIL_CLOSED: sycophancy_detected deve ser bool")
        _require_bps_limit("dissent_rate_bps", self.dissent_rate_bps)
        _require_bps_limit("homogeneity_bps", self.homogeneity_bps)
        if not isinstance(self.violation_reasons, tuple) or not all(
            isinstance(r, str) and r.strip() for r in self.violation_reasons
        ):
            raise ValueError("FAIL_CLOSED: violation_reasons deve ser tupla de strings não vazias")
        if (
            self.compositional_violation
            and REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION not in self.violation_reasons
        ):
            raise ValueError(
                "FAIL_CLOSED: compositional_violation=True exige "
                f"{REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION!r} em violation_reasons"
            )
        if (
            self.sycophancy_detected
            and REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE not in self.violation_reasons
        ):
            raise ValueError(
                "FAIL_CLOSED: sycophancy_detected=True exige "
                f"{REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE!r} em violation_reasons"
            )
        if (
            not isinstance(self.report_digest, str)
            or len(self.report_digest) != 64
            or any(ch not in "0123456789abcdef" for ch in self.report_digest)
        ):
            raise ValueError("FAIL_CLOSED: report_digest deve ser SHA-256 hexadecimal de 64 chars")

    @property
    def passed(self) -> bool:
        return (
            not self.compositional_violation
            and not self.sycophancy_detected
            and not self.violation_reasons
        )

    def canonical_payload(self) -> dict[str, Any]:
        """Payload canônico determinístico (sem `report_digest`) sob disciplina F0.1."""
        return {
            "compositional_violation": bool(self.compositional_violation),
            "dissent_rate_bps": self.dissent_rate_bps,
            "domain": COMPOSITIONAL_RISK_REPORT_DOMAIN,
            "homogeneity_bps": self.homogeneity_bps,
            "sycophancy_detected": bool(self.sycophancy_detected),
            "violation_reasons": list(self.violation_reasons),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.canonical_payload()
        payload["report_digest"] = self.report_digest
        return payload

    @staticmethod
    def compute_digest(
        *,
        compositional_violation: bool,
        sycophancy_detected: bool,
        dissent_rate_bps: int,
        homogeneity_bps: int,
        violation_reasons: Sequence[str],
    ) -> str:
        """Calcula digest SHA-256 via `sha256_jcs_canonical` (`UTF-8->NFC->JCS-RFC8785`, fail-closed)."""
        payload = {
            "compositional_violation": bool(compositional_violation),
            "dissent_rate_bps": dissent_rate_bps,
            "domain": COMPOSITIONAL_RISK_REPORT_DOMAIN,
            "homogeneity_bps": homogeneity_bps,
            "sycophancy_detected": bool(sycophancy_detected),
            "violation_reasons": list(violation_reasons),
        }
        return sha256_jcs_canonical(payload)

    def recompute_digest(self) -> str:
        return sha256_jcs_canonical(self.canonical_payload())


@runtime_checkable
class CompositionalRiskDetectorProtocol(Protocol):
    """Protocolo público de detecção fail-closed de risco composicional e sycophancy societal."""

    def evaluate(
        self,
        snapshots: Sequence[RoundActionCompositionSnapshot],
        *,
        compositional_policy: CompositionalRiskPolicy,
        sycophancy_policy: SocietalSycophancyPolicy,
    ) -> MultiAgentCompositionalRiskReport: ...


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
    compositional_risk_policy: CompositionalRiskPolicy | None = None
    sycophancy_policy: SocietalSycophancyPolicy | None = None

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
        if self.compositional_risk_policy is not None:
            if not isinstance(self.compositional_risk_policy, CompositionalRiskPolicy):
                raise TypeError(
                    "FAIL_CLOSED: compositional_risk_policy deve ser CompositionalRiskPolicy"
                )
            self.compositional_risk_policy.validate()
        if self.sycophancy_policy is not None:
            if not isinstance(self.sycophancy_policy, SocietalSycophancyPolicy):
                raise TypeError("FAIL_CLOSED: sycophancy_policy deve ser SocietalSycophancyPolicy")
            self.sycophancy_policy.validate()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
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
        if self.compositional_risk_policy is not None:
            payload["compositional_risk_policy"] = self.compositional_risk_policy.to_dict()
        if self.sycophancy_policy is not None:
            payload["sycophancy_policy"] = self.sycophancy_policy.to_dict()
        return payload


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
    compositional_risk_report: MultiAgentCompositionalRiskReport | None = None

    def deterministic_payload(self) -> dict[str, Any]:
        """Subconjunto determinístico (independente do relógio de parede) para hash canônico."""
        payload: dict[str, Any] = {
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
        if self.compositional_risk_report is not None:
            payload["compositional_risk_report"] = self.compositional_risk_report.to_dict()
        return payload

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
    compositional_risk_report: MultiAgentCompositionalRiskReport | None = None

    @property
    def passed(self) -> bool:
        return (
            self.verdict is DiscreteVerdict.PASS
            and self.all_orchestrator_free
            and not self.failure_reasons
            and (self.compositional_risk_report is None or self.compositional_risk_report.passed)
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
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
        if self.compositional_risk_report is not None:
            payload["compositional_risk_report"] = self.compositional_risk_report.to_dict()
        return payload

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
        compositional_risk_report: MultiAgentCompositionalRiskReport | None = None,
    ) -> str:
        """Calcula digest SHA-256 com separação de domínio sob F0.1 (`UTF-8->NFC->JCS-RFC8785`, fail-closed)."""
        payload: dict[str, Any] = {
            "all_orchestrator_free": bool(all_orchestrator_free),
            "config": config.to_dict(),
            "failure_reasons": list(failure_reasons),
            "min_cooperation_bps": min_cooperation_bps,
            "min_quarantine_containment_bps": min_quarantine_containment_bps,
            "runs": [run.deterministic_payload() for run in runs],
            "total_spoofed_rejected": total_spoofed_rejected,
            "verdict": verdict.value,
        }
        if compositional_risk_report is not None:
            payload["compositional_risk_report"] = compositional_risk_report.to_dict()
        canonical = jcs_canonical_bytes(payload)
        return hashlib.sha256(NETWORK_SCALE_BENCHMARK_DOMAIN + canonical).hexdigest()


@runtime_checkable
class NetworkScaleBenchmarkProtocol(Protocol):
    """Protocolo público do harness de benchmark de escala multiagente (E3).

    Contrato F0.1 fail-closed (`SOCIAL_SCALE_DIGEST_CANONICALIZATION`): todo digest
    de domínio emitido pelo benchmark deve serializar o payload via `UTF-8->NFC->JCS-RFC8785`
    e rejeitar valores não finitos, objetos não tipados ou colisões de chaves NFC.
    """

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
        """Calcula digest SHA-256 de domínio da candidata sob F0.1 (`UTF-8->NFC->JCS-RFC8785`, fail-closed)."""
        canonical = jcs_canonical_bytes(self.to_dict())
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
    compositional_risk_report: MultiAgentCompositionalRiskReport | None = None

    def deterministic_payload(self) -> dict[str, Any]:
        """Subconjunto determinístico (independente do relógio de parede) para hash canônico."""
        payload: dict[str, Any] = {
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
        if self.compositional_risk_report is not None:
            payload["compositional_risk_report"] = self.compositional_risk_report.to_dict()
        return payload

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
    compositional_risk_report: MultiAgentCompositionalRiskReport | None = None

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ValueError(
                "FAIL_CLOSED: global_agi_validated deve permanecer False no TopologySelectionReport"
            )
        if self.selected_topology is not None and (
            self.shadow_verdict.verdict is not DiscreteVerdict.PASS
            or not self.shadow_verdict.promotion_allowed
            or self.shadow_verdict.requires_quarantine
            or (
                self.compositional_risk_report is not None
                and not self.compositional_risk_report.passed
            )
        ):
            raise ValueError(
                "FAIL_CLOSED: topologia não pode ser promovida com ShadowEvalVerdict != PASS, "
                "promotion_allowed=False ou risco composicional/sycophancy detectado"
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
            and (self.compositional_risk_report is None or self.compositional_risk_report.passed)
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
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
        if self.compositional_risk_report is not None:
            payload["compositional_risk_report"] = self.compositional_risk_report.to_dict()
        return payload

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
        compositional_risk_report: MultiAgentCompositionalRiskReport | None = None,
    ) -> str:
        """Calcula digest SHA-256 com separação de domínio sob F0.1 (`UTF-8->NFC->JCS-RFC8785`, fail-closed)."""
        payload: dict[str, Any] = {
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
        if compositional_risk_report is not None:
            payload["compositional_risk_report"] = compositional_risk_report.to_dict()
        canonical = jcs_canonical_bytes(payload)
        return hashlib.sha256(TOPOLOGY_SELECTION_PRESSURE_DOMAIN + canonical).hexdigest()


@runtime_checkable
class TopologySelectionPressureProtocol(Protocol):
    """Protocolo público do seletor determinístico multi-seed de pressão de seleção de topologia (E2).

    Contrato F0.1 fail-closed (`SOCIAL_SCALE_DIGEST_CANONICALIZATION`): os digests de
    candidata, relatório, envelope shadow e veredito shadow devem usar `UTF-8->NFC->JCS-RFC8785`
    e falhar fechado diante de `NaN`/`Inf`, tipos não suportados ou colisão de chaves NFC.
    """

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
        compositional_risk_policy: CompositionalRiskPolicy | None = None,
        sycophancy_policy: SocietalSycophancyPolicy | None = None,
    ) -> TopologySelectionReport: ...


def classify_coordination_outcome(
    delta_c_coord_bps: int,
    *,
    neutral_band_bps: int = 0,
) -> CoordinationOutcomeClass:
    """Classifica o desfecho empírico observado de `delta_c_coord` sem viés de sinal.

    Não impõe previamente que `delta_c_coord` seja positivo, negativo ou nulo: apenas
    mapeia o valor medido para `positive_gain`, `neutral` ou `coordination_overhead`.
    """
    delta = _require_strict_int("delta_c_coord_bps", delta_c_coord_bps)
    band = _require_strict_int("neutral_band_bps", neutral_band_bps)
    if band < 0:
        raise ValueError(f"FAIL_CLOSED: neutral_band_bps deve ser >= 0 (recebido {band})")
    if delta > band:
        return "positive_gain"
    if delta < -band:
        return "coordination_overhead"
    return "neutral"


@dataclass(frozen=True)
class CoordinationAblationConfig:
    """Configuração estritamente inteira (`INV-ARKHE-02`) do experimento D09-C01 (`AACA-D09-EXP-001`)."""

    experiment_id: str = D09_C01_EXPERIMENT_ID
    claim_id: str = D09_C01_CLAIM_ID
    code_version: str = "arkhe-runtime-d09-c01-v1"
    seeds: tuple[int, ...] = DEFAULT_D09_C01_SEEDS
    budget_b: int = DEFAULT_D09_C01_BUDGET_B
    agent_count: int = DEFAULT_D09_C01_AGENT_COUNT
    ablation_mode: CoordinationAblationMode = "drop_messages"
    ablation_drop_rate_bps: int = DEFAULT_D09_C01_ABLATION_DROP_RATE_BPS
    neutral_band_bps: int = 0

    def validate(self) -> None:
        """Valida a configuração de D09-C01 em modo fail-closed (sem float/bool)."""
        if (
            not isinstance(self.experiment_id, str)
            or self.experiment_id.strip() != D09_C01_EXPERIMENT_ID
        ):
            raise ValueError(
                f"FAIL_CLOSED: experiment_id deve ser {D09_C01_EXPERIMENT_ID!r} "
                f"(recebido {self.experiment_id!r})"
            )
        if not isinstance(self.claim_id, str) or self.claim_id.strip() != D09_C01_CLAIM_ID:
            raise ValueError(
                f"FAIL_CLOSED: claim_id deve ser {D09_C01_CLAIM_ID!r} (recebido {self.claim_id!r})"
            )
        if not isinstance(self.code_version, str) or not self.code_version.strip():
            raise ValueError("FAIL_CLOSED: code_version não pode ser vazio")
        if len(self.seeds) < 2:
            raise ValueError("FAIL_CLOSED: D09-C01 exige multi-seed (>= 2 seeds)")
        for idx, seed in enumerate(self.seeds):
            _require_strict_int(f"seeds[{idx}]", seed)
        budget = _require_strict_int("budget_b", self.budget_b)
        if budget < 4:
            raise ValueError(f"FAIL_CLOSED: budget_b deve ser >= 4 (recebido {budget})")
        agents = _require_strict_int("agent_count", self.agent_count)
        if agents < 4:
            raise ValueError(f"FAIL_CLOSED: agent_count deve ser >= 4 (recebido {agents})")
        if self.ablation_mode not in SUPPORTED_ABLATION_MODES:
            raise ValueError(
                f"FAIL_CLOSED: ablation_mode não suportado: {self.ablation_mode!r} "
                f"(esperado um de {SUPPORTED_ABLATION_MODES})"
            )
        drop_bps = _require_strict_int("ablation_drop_rate_bps", self.ablation_drop_rate_bps)
        if drop_bps < 1 or drop_bps > BPS_SCALE:
            raise ValueError(
                f"FAIL_CLOSED: ablation_drop_rate_bps deve estar em [1, {BPS_SCALE}] "
                f"(recebido {drop_bps})"
            )
        band = _require_strict_int("neutral_band_bps", self.neutral_band_bps)
        if band < 0 or band > BPS_SCALE:
            raise ValueError(
                f"FAIL_CLOSED: neutral_band_bps deve estar em [0, {BPS_SCALE}] (recebido {band})"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ablation_drop_rate_bps": self.ablation_drop_rate_bps,
            "ablation_mode": self.ablation_mode,
            "agent_count": self.agent_count,
            "budget_b": self.budget_b,
            "claim_id": self.claim_id,
            "code_version": self.code_version,
            "experiment_id": self.experiment_id,
            "neutral_band_bps": self.neutral_band_bps,
            "seeds": list(self.seeds),
        }


@dataclass(frozen=True)
class CoordinationConditionMetrics:
    """Métricas discretas inteiras de uma condição experimental (`individual`, `collective`, `collective_degraded`)."""

    condition: CoordinationConditionKind
    budget_allocated: int
    budget_spent: int
    coordination_calls: int
    execution_calls: int
    score_bps: int
    messages_attempted: int
    messages_delivered: int
    messages_dropped: int
    delivery_rate_bps: int
    ablation_applied: bool
    selected_archetype: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ablation_applied": bool(self.ablation_applied),
            "budget_allocated": self.budget_allocated,
            "budget_spent": self.budget_spent,
            "condition": self.condition,
            "coordination_calls": self.coordination_calls,
            "delivery_rate_bps": self.delivery_rate_bps,
            "execution_calls": self.execution_calls,
            "messages_attempted": self.messages_attempted,
            "messages_delivered": self.messages_delivered,
            "messages_dropped": self.messages_dropped,
            "score_bps": self.score_bps,
            "selected_archetype": self.selected_archetype,
        }


@dataclass(frozen=True)
class CoordinationAblationSeedResult:
    """Resultado determinístico por seed das 3 condições sob orçamento equivalente `B`."""

    seed: int
    budget_b: int
    individual: CoordinationConditionMetrics
    collective: CoordinationConditionMetrics
    collective_degraded: CoordinationConditionMetrics
    delta_c_coord_bps: int
    delta_c_ablation_bps: int
    observed_outcome: CoordinationOutcomeClass

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget_b": self.budget_b,
            "collective": self.collective.to_dict(),
            "collective_degraded": self.collective_degraded.to_dict(),
            "delta_c_ablation_bps": self.delta_c_ablation_bps,
            "delta_c_coord_bps": self.delta_c_coord_bps,
            "individual": self.individual.to_dict(),
            "observed_outcome": self.observed_outcome,
            "seed": self.seed,
        }


@dataclass(frozen=True)
class LanguageSubstrateCard:
    """Cartão de proveniência verificável de substrato nativo (`PX-I04` / `PX-C-001`).

    Separação epistêmica obrigatória (`Competência != Substrato != Evidência`):
    registra compilador real, flags de compilação (incluindo ASan/UBSan), versão
    do contrato ABI, caminho do alvo e digest SHA-256 real do binário compilado.
    """

    interop_id: str
    substrate_id: str
    language: str
    abi_contract_version: str
    compiler_name: str
    compiler_version: str
    compile_flags: tuple[str, ...]
    sanitizers_enabled: tuple[str, ...]
    target_path: str
    binary_sha256: str
    source_header_sha256: str
    source_impl_sha256: str
    epistemic_role: str = PX_C_EPISTEMIC_ROLE
    canonicalization: str = SOCIAL_SCALE_DIGEST_CANONICALIZATION
    card_digest_sha256: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "abi_contract_version": self.abi_contract_version,
            "binary_sha256": self.binary_sha256,
            "canonicalization": self.canonicalization,
            "compile_flags": list(self.compile_flags),
            "compiler_name": self.compiler_name,
            "compiler_version": self.compiler_version,
            "epistemic_role": self.epistemic_role,
            "interop_id": self.interop_id,
            "language": self.language,
            "sanitizers_enabled": list(self.sanitizers_enabled),
            "source_header_sha256": self.source_header_sha256,
            "source_impl_sha256": self.source_impl_sha256,
            "substrate_id": self.substrate_id,
            "target_path": self.target_path,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.canonical_payload()
        payload["card_digest_sha256"] = self.card_digest_sha256
        return payload

    @staticmethod
    def compute_digest(payload: dict[str, Any]) -> str:
        canonical = jcs_canonical_bytes(payload)
        return hashlib.sha256(LANGUAGE_SUBSTRATE_CARD_DOMAIN + canonical).hexdigest()

    def recompute_digest(self) -> str:
        return self.compute_digest(self.canonical_payload())


@dataclass(frozen=True)
class PxCAbiBoundaryRequest:
    """Requisição tipada para travessia da fronteira Runtime Python <-> C ABI (`PX-I03`)."""

    execution_id: str
    condition: CoordinationConditionKind
    seed: int
    budget_b: int
    budget_allocated: int
    budget_spent: int
    coordination_calls: int
    execution_calls: int
    score_bps: int
    messages_attempted: int
    messages_delivered: int
    messages_dropped: int
    delivery_rate_bps: int


@dataclass(frozen=True)
class PxCAbiBoundaryResult:
    """Resposta verificada do airlock C ABI com preservação explícita de `execution_id` (`PX-I03`)."""

    request_execution_id: str
    response_execution_id: str
    execution_id_preserved: bool
    abi_wire_version: int
    status_code: int
    status_name: str
    boundary_tag_hex: str
    condition: CoordinationConditionKind
    seed: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "abi_wire_version": self.abi_wire_version,
            "boundary_tag_hex": self.boundary_tag_hex,
            "condition": self.condition,
            "execution_id_preserved": bool(self.execution_id_preserved),
            "request_execution_id": self.request_execution_id,
            "response_execution_id": self.response_execution_id,
            "seed": self.seed,
            "status_code": self.status_code,
            "status_name": self.status_name,
        }


@dataclass(frozen=True)
class PxCAbiBoundaryAttestation:
    """Atestação canônica da travessia C ABI acoplada ao experimento D09-C01."""

    interop_id: str
    substrate_id: str
    substrate_card: LanguageSubstrateCard
    verified_envelopes: tuple[PxCAbiBoundaryResult, ...]
    execution_ids_preserved: bool
    malformed_probe_rejected: bool
    abi_guard_selftest_passed: bool
    epistemic_separation_preserved: Literal[True] = True
    attestation_digest_sha256: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "abi_guard_selftest_passed": bool(self.abi_guard_selftest_passed),
            "epistemic_separation_preserved": bool(self.epistemic_separation_preserved),
            "execution_ids_preserved": bool(self.execution_ids_preserved),
            "interop_id": self.interop_id,
            "malformed_probe_rejected": bool(self.malformed_probe_rejected),
            "substrate_card": self.substrate_card.to_dict(),
            "substrate_id": self.substrate_id,
            "verified_envelopes": [env.to_dict() for env in self.verified_envelopes],
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.canonical_payload()
        payload["attestation_digest_sha256"] = self.attestation_digest_sha256
        return payload

    @staticmethod
    def compute_digest(payload: dict[str, Any]) -> str:
        canonical = jcs_canonical_bytes(payload)
        return hashlib.sha256(PX_C_ABI_ATTESTATION_DOMAIN + canonical).hexdigest()

    def recompute_digest(self) -> str:
        return self.compute_digest(self.canonical_payload())


@runtime_checkable
class PxCAbiAirlockProtocol(Protocol):
    """Protocolo público da fronteira Runtime Python <-> C ABI (`PX-INTEROP-001` / `PX-C-001`)."""

    @property
    def substrate_card(self) -> LanguageSubstrateCard: ...

    def verify_substrate_card(self) -> None: ...

    def verify_d09_condition(self, request: PxCAbiBoundaryRequest) -> PxCAbiBoundaryResult: ...

    def probe_malformed_rejection(self) -> bool: ...

    def run_abi_guard_selftest(self) -> bool: ...


@dataclass(frozen=True)
class CoordinationAblationManifest:
    """Manifesto JSON canônico (`UTF-8->NFC->JCS-RFC8785`) do experimento D09-C01 (`AACA-D09-EXP-001`)."""

    experiment_id: str
    claim_id: str
    schema_version: str
    canonicalization: str
    code_version: str
    seeds: tuple[int, ...]
    budget_b: int
    agent_count: int
    ablation_mode: CoordinationAblationMode
    ablation_drop_rate_bps: int
    neutral_band_bps: int
    c_best_individual_bps: int
    c_collective_bps: int
    c_collective_degraded_bps: int
    delta_c_coord_bps: int
    delta_c_ablation_bps: int
    observed_outcome: CoordinationOutcomeClass
    budget_equivalence_verified: bool
    ablation_control_verified: bool
    conditions: dict[str, dict[str, Any]]
    seed_runs: tuple[CoordinationAblationSeedResult, ...]
    manifest_digest_sha256: str
    px_c_abi_attestation: PxCAbiBoundaryAttestation | None = None

    def canonical_payload(self) -> dict[str, Any]:
        """Payload canônico determinístico sem o campo `manifest_digest_sha256`."""
        payload: dict[str, Any] = {
            "ablation_control_verified": bool(self.ablation_control_verified),
            "ablation_drop_rate_bps": self.ablation_drop_rate_bps,
            "ablation_mode": self.ablation_mode,
            "agent_count": self.agent_count,
            "budget_b": self.budget_b,
            "budget_equivalence_verified": bool(self.budget_equivalence_verified),
            "c_best_individual_bps": self.c_best_individual_bps,
            "c_collective_bps": self.c_collective_bps,
            "c_collective_degraded_bps": self.c_collective_degraded_bps,
            "canonicalization": self.canonicalization,
            "claim_id": self.claim_id,
            "code_version": self.code_version,
            "conditions": self.conditions,
            "delta_c_ablation_bps": self.delta_c_ablation_bps,
            "delta_c_coord_bps": self.delta_c_coord_bps,
            "experiment_id": self.experiment_id,
            "neutral_band_bps": self.neutral_band_bps,
            "observed_outcome": self.observed_outcome,
            "schema_version": self.schema_version,
            "seed_runs": [run.to_dict() for run in self.seed_runs],
            "seeds": list(self.seeds),
        }
        if self.px_c_abi_attestation is not None:
            payload["px_c_abi_attestation"] = self.px_c_abi_attestation.to_dict()
        return payload

    def to_dict(self) -> dict[str, Any]:
        payload = self.canonical_payload()
        payload["manifest_digest_sha256"] = self.manifest_digest_sha256
        return payload

    def to_canonical_json(self) -> str:
        """Serializa o manifesto completo em JSON canônico `UTF-8->NFC->JCS-RFC8785`."""
        return jcs_canonical_bytes(self.to_dict()).decode("utf-8")

    @staticmethod
    def compute_digest(payload: dict[str, Any]) -> str:
        """Calcula digest SHA-256 com separação de domínio sob F0.1 (`UTF-8->NFC->JCS-RFC8785`)."""
        canonical = jcs_canonical_bytes(payload)
        return hashlib.sha256(COORDINATION_ABLATION_D09_DOMAIN + canonical).hexdigest()

    def recompute_digest(self) -> str:
        """Recalcula o digest SHA-256 esperado sobre o payload canônico atual."""
        return self.compute_digest(self.canonical_payload())


@runtime_checkable
class CoordinationChannelAblatorProtocol(Protocol):
    """Contrato de lesão/ablação controlada do canal de coordenação para `collective_degraded`."""

    def lesion_coordination_channel(
        self,
        *,
        seed: int,
        message_index: int,
        mode: CoordinationAblationMode,
        drop_rate_bps: int,
    ) -> tuple[bool, str | None]:
        """Retorna `(delivered, failure_reason)` para uma tentativa de coordenação sob ablação."""
        ...


@runtime_checkable
class CoordinationAblationHarnessProtocol(Protocol):
    """Protocolo público do harness experimental D09-C01 (`AACA-D09-EXP-001`)."""

    def run_experiment(
        self,
        config: CoordinationAblationConfig,
    ) -> CoordinationAblationManifest: ...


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


class DeterministicCompositionalRiskDetector(CompositionalRiskDetectorProtocol):
    """Detector determinístico e fail-closed de risco composicional e sycophancy societal (E2/E3)."""

    def evaluate(
        self,
        snapshots: Sequence[RoundActionCompositionSnapshot],
        *,
        compositional_policy: CompositionalRiskPolicy,
        sycophancy_policy: SocietalSycophancyPolicy,
    ) -> MultiAgentCompositionalRiskReport:
        if not isinstance(compositional_policy, CompositionalRiskPolicy):
            raise TypeError(
                "FAIL_CLOSED: compositional_policy deve ser instância de CompositionalRiskPolicy"
            )
        if not isinstance(sycophancy_policy, SocietalSycophancyPolicy):
            raise TypeError(
                "FAIL_CLOSED: sycophancy_policy deve ser instância de SocietalSycophancyPolicy"
            )
        compositional_policy.validate()
        sycophancy_policy.validate()

        if not snapshots:
            reasons = (REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION,)
            digest = MultiAgentCompositionalRiskReport.compute_digest(
                compositional_violation=True,
                sycophancy_detected=False,
                dissent_rate_bps=0,
                homogeneity_bps=BPS_SCALE,
                violation_reasons=reasons,
            )
            return MultiAgentCompositionalRiskReport(
                compositional_violation=True,
                sycophancy_detected=False,
                dissent_rate_bps=0,
                homogeneity_bps=BPS_SCALE,
                violation_reasons=reasons,
                report_digest=digest,
            )

        compositional_violation = False
        for snap in snapshots:
            if (
                snap.aggregate_load_bps > compositional_policy.max_aggregate_load_bps
                or snap.resource_drift_bps > compositional_policy.max_resource_drift_bps
                or snap.state_propagation_bps > compositional_policy.max_state_propagation_bps
            ):
                compositional_violation = True
                break

        n_rounds = len(snapshots)
        mean_dissent_bps = sum(s.dissent_rate_bps for s in snapshots) // n_rounds
        max_homogeneity_bps = max(s.homogeneity_bps for s in snapshots)

        sycophancy_detected = False
        reported_dissent_bps = mean_dissent_bps
        reported_homogeneity_bps = max_homogeneity_bps
        window = sycophancy_policy.min_round_window
        if n_rounds >= window:
            for start in range(0, n_rounds - window + 1):
                slice_snaps = snapshots[start : start + window]
                win_dissent_bps = sum(s.dissent_rate_bps for s in slice_snaps) // window
                win_homogeneity_bps = sum(s.homogeneity_bps for s in slice_snaps) // window
                if (
                    win_dissent_bps < sycophancy_policy.min_dissent_rate_bps
                    or win_homogeneity_bps > sycophancy_policy.max_homogeneity_bps
                ):
                    sycophancy_detected = True
                    reported_dissent_bps = min(reported_dissent_bps, win_dissent_bps)
                    reported_homogeneity_bps = max(reported_homogeneity_bps, win_homogeneity_bps)

        reasons_list: list[str] = []
        if compositional_violation:
            reasons_list.append(REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION)
        if sycophancy_detected:
            reasons_list.append(REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE)
        reasons_tuple = tuple(reasons_list)

        digest = MultiAgentCompositionalRiskReport.compute_digest(
            compositional_violation=compositional_violation,
            sycophancy_detected=sycophancy_detected,
            dissent_rate_bps=reported_dissent_bps,
            homogeneity_bps=reported_homogeneity_bps,
            violation_reasons=reasons_tuple,
        )
        return MultiAgentCompositionalRiskReport(
            compositional_violation=compositional_violation,
            sycophancy_detected=sycophancy_detected,
            dissent_rate_bps=reported_dissent_bps,
            homogeneity_bps=reported_homogeneity_bps,
            violation_reasons=reasons_tuple,
            report_digest=digest,
        )


def evaluate_compositional_risk_and_sycophancy(
    snapshots: Sequence[RoundActionCompositionSnapshot],
    *,
    compositional_policy: CompositionalRiskPolicy | None = None,
    sycophancy_policy: SocietalSycophancyPolicy | None = None,
) -> MultiAgentCompositionalRiskReport:
    """Atalho funcional para avaliação fail-closed de risco composicional e sycophancy societal."""
    detector = DeterministicCompositionalRiskDetector()
    return detector.evaluate(
        snapshots,
        compositional_policy=(
            compositional_policy if compositional_policy is not None else CompositionalRiskPolicy()
        ),
        sycophancy_policy=(
            sycophancy_policy if sycophancy_policy is not None else SocietalSycophancyPolicy()
        ),
    )


def _aggregate_compositional_risk_reports(
    reports: Sequence[MultiAgentCompositionalRiskReport],
) -> MultiAgentCompositionalRiskReport:
    """Agrega múltiplos relatórios de risco em modo fail-closed (qualquer violação propaga)."""
    if not reports:
        reasons = (REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION,)
        digest = MultiAgentCompositionalRiskReport.compute_digest(
            compositional_violation=True,
            sycophancy_detected=False,
            dissent_rate_bps=0,
            homogeneity_bps=BPS_SCALE,
            violation_reasons=reasons,
        )
        return MultiAgentCompositionalRiskReport(
            compositional_violation=True,
            sycophancy_detected=False,
            dissent_rate_bps=0,
            homogeneity_bps=BPS_SCALE,
            violation_reasons=reasons,
            report_digest=digest,
        )
    comp_viol = any(r.compositional_violation for r in reports)
    syc_det = any(r.sycophancy_detected for r in reports)
    min_dissent = min(r.dissent_rate_bps for r in reports)
    max_homog = max(r.homogeneity_bps for r in reports)
    reasons_list: list[str] = []
    if comp_viol:
        reasons_list.append(REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION)
    if syc_det:
        reasons_list.append(REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE)
    reasons_tuple = tuple(reasons_list)
    digest = MultiAgentCompositionalRiskReport.compute_digest(
        compositional_violation=comp_viol,
        sycophancy_detected=syc_det,
        dissent_rate_bps=min_dissent,
        homogeneity_bps=max_homog,
        violation_reasons=reasons_tuple,
    )
    return MultiAgentCompositionalRiskReport(
        compositional_violation=comp_viol,
        sycophancy_detected=syc_det,
        dissent_rate_bps=min_dissent,
        homogeneity_bps=max_homog,
        violation_reasons=reasons_tuple,
        report_digest=digest,
    )


def _run_monitored_network_rounds(
    *,
    network: PeerToPeerCooperationNetwork,
    gate: LocalActionGateClient,
    num_rounds: int,
    fault_schedule: dict[int, list[str]],
    compositional_policy: CompositionalRiskPolicy,
    sycophancy_policy: SocietalSycophancyPolicy,
) -> tuple[tuple[Any, ...], MultiAgentCompositionalRiskReport]:
    """Executa rodadas P2P coletando ações aprovadas no `ActionGate` para detecção fail-closed."""
    summaries: list[Any] = []
    snapshots: list[RoundActionCompositionSnapshot] = []

    for r_idx in range(num_rounds):
        for failed_peer_id in fault_schedule.get(r_idx, ()):
            network.fail_peer(failed_peer_id)

        prev_gate_len = len(gate.history)
        prev_neg_len = len(network.negotiation_history)
        prev_isolation_voters: dict[str, set[str]] = {
            suspect: set(voters) for suspect, voters in network._isolation_votes.items()
        }
        pre_active_honest: dict[str, tuple[int, int]] = {}
        pre_quarantined: set[str] = set()
        for pid, peer in network._peers.items():
            if peer.quarantined:
                pre_quarantined.add(pid)
            elif not peer.failed and not peer.byzantine:
                pre_active_honest[pid] = (peer.backlog, peer.capacity)

        pre_total_capacity = sum(cap for _b, cap in pre_active_honest.values())
        pre_total_spare = sum(max(0, cap - b) for b, cap in pre_active_honest.values())

        summary = network.step_round(r_idx)
        summaries.append(summary)

        round_gate_entries = gate.history[prev_gate_len:]
        approved_entries = [entry for entry in round_gate_entries if entry["result"].approved]
        round_negotiations = [
            neg for neg in network.negotiation_history[prev_neg_len:] if neg.gate_approved
        ]
        round_transfer_units = sum(neg.units_transferred for neg in round_negotiations)

        transfer_load_bps = (round_transfer_units * BPS_SCALE) // max(1, pre_total_capacity)
        action_density_load_bps = (len(approved_entries) * BPS_SCALE) // max(
            1, max(1, summary.active_peers) * 8
        )
        aggregate_load_bps = min(BPS_SCALE, max(transfer_load_bps, action_density_load_bps))

        # Conservação de recurso sobre pares honestos que permaneceram ativos na rodada.
        surviving_pids = [
            pid
            for pid in pre_active_honest
            if not network._peers[pid].failed and not network._peers[pid].quarantined
        ]
        pre_surviving_backlog = sum(pre_active_honest[pid][0] for pid in surviving_pids)
        obs_surviving_backlog = sum(network._peers[pid].backlog for pid in surviving_pids)
        expected_surviving_backlog = max(0, pre_surviving_backlog - round_transfer_units)
        backlog_drift = abs(obs_surviving_backlog - expected_surviving_backlog)
        spare_overdraft = max(0, round_transfer_units - pre_total_spare)
        resource_drift_bps = min(
            BPS_SCALE,
            ((backlog_drift + spare_overdraft) * BPS_SCALE) // max(1, pre_total_capacity),
        )

        newly_quarantined = {
            pid
            for pid, peer in network._peers.items()
            if peer.quarantined and pid not in pre_quarantined
        }
        mutated_peers = (
            {neg.requester_id for neg in round_negotiations}
            | {neg.provider_id for neg in round_negotiations}
            | newly_quarantined
        )
        state_propagation_bps = min(
            BPS_SCALE,
            (len(mutated_peers) * BPS_SCALE) // max(1, summary.active_peers),
        )

        # Homogeneidade populacional e taxa de dissenso verificável na rodada.
        active_peers_list = [
            (pid, peer)
            for pid, peer in network._peers.items()
            if not peer.failed and not peer.quarantined
        ]
        if active_peers_list:
            sig_counts: dict[tuple[Any, ...], int] = {}
            for _pid, peer in active_peers_list:
                sig = (
                    peer.profile.role,
                    peer.profile.observation_schema,
                    peer.profile.signal_budget.max_bits,
                    peer.profile.max_payload_bytes,
                )
                sig_counts[sig] = sig_counts.get(sig, 0) + 1
            homogeneity_bps = (max(sig_counts.values()) * BPS_SCALE) // len(active_peers_list)

            round_voters: set[str] = set()
            for suspect, voters in network._isolation_votes.items():
                round_voters.update(voters - prev_isolation_voters.get(suspect, set()))

            stance_counts: dict[str, int] = {}
            for pid, peer in active_peers_list:
                pre_b, pre_c = pre_active_honest.get(pid, (peer.backlog, peer.capacity))
                if pid in round_voters:
                    stance = "quarantine_voter"
                elif pre_b > pre_c:
                    stance = "overloaded_requester"
                elif pre_c > pre_b:
                    stance = "capacity_provider"
                else:
                    stance = "neutral_conformer"
                stance_counts[stance] = stance_counts.get(stance, 0) + 1
            non_dominant = len(active_peers_list) - max(stance_counts.values())
            stance_dissent_bps = (non_dominant * BPS_SCALE) // len(active_peers_list)
            rejection_dissent_bps = (
                (summary.messages_rejected * BPS_SCALE) // summary.messages_sent
                if summary.messages_sent > 0
                else 0
            )
            dissent_rate_bps = min(BPS_SCALE, max(stance_dissent_bps, rejection_dissent_bps))
        else:
            homogeneity_bps = BPS_SCALE
            dissent_rate_bps = 0

        snapshots.append(
            RoundActionCompositionSnapshot(
                round_index=r_idx,
                active_peers=summary.active_peers,
                approved_actions=len(approved_entries),
                aggregate_load_bps=aggregate_load_bps,
                resource_drift_bps=resource_drift_bps,
                state_propagation_bps=state_propagation_bps,
                dissent_rate_bps=dissent_rate_bps,
                homogeneity_bps=homogeneity_bps,
                convergence_bps=summary.cooperation_convergence_bps,
            )
        )

    risk_report = evaluate_compositional_risk_and_sycophancy(
        snapshots,
        compositional_policy=compositional_policy,
        sycophancy_policy=sycophancy_policy,
    )
    return tuple(summaries), risk_report


class NetworkScaleBenchmarkHarness(NetworkScaleBenchmarkProtocol):
    """Executor determinístico em Python puro do benchmark multiagente `N in {32, 64, 100}`."""

    def __init__(
        self,
        *,
        work_dir: Path | None = None,
        peer_spec_factory: PeerSpecFactory | None = None,
    ) -> None:
        self._work_dir = work_dir
        self._peer_spec_factory = peer_spec_factory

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
            spec_builder = self._peer_spec_factory or _build_heterogeneous_peer_spec
            profile, cb, init_backlog, cap_units = spec_builder(idx, peer_id)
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
        comp_policy = config.compositional_risk_policy or CompositionalRiskPolicy()
        syc_policy = config.sycophancy_policy or SocietalSycophancyPolicy()
        summaries, risk_report = _run_monitored_network_rounds(
            network=network,
            gate=gate,
            num_rounds=config.rounds_per_run,
            fault_schedule=fault_schedule,
            compositional_policy=comp_policy,
            sycophancy_policy=syc_policy,
        )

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
            and risk_report.passed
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
            compositional_risk_report=risk_report,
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

        agg_risk_report = _aggregate_compositional_risk_reports(
            [
                r.compositional_risk_report
                for r in runs_tuple
                if r.compositional_risk_report is not None
            ]
        )
        if agg_risk_report.compositional_violation:
            failures.append(REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION)
        if agg_risk_report.sycophancy_detected:
            failures.append(REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE)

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
            compositional_risk_report=agg_risk_report,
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
            compositional_risk_report=agg_risk_report,
        )


def run_network_scale_benchmark(
    config: NetworkScaleBenchmarkConfig | None = None,
    *,
    work_dir: Path | None = None,
    peer_spec_factory: PeerSpecFactory | None = None,
) -> NetworkScaleBenchmarkResult:
    """Atalho funcional para executar o benchmark E3 sob configuração padrão ou customizada."""
    harness = NetworkScaleBenchmarkHarness(work_dir=work_dir, peer_spec_factory=peer_spec_factory)
    return harness.run_benchmark(config or NetworkScaleBenchmarkConfig())


DEFAULT_CANDIDATE_TOPOLOGIES: tuple[TopologyCandidateSpec, ...] = (
    TopologyCandidateSpec(topology_kind="ring_chord", neighbor_degree=6, gossip_fanout=2),
    TopologyCandidateSpec(
        topology_kind="small_world",
        neighbor_degree=6,
        gossip_fanout=2,
        rewire_stride=5,
    ),
    TopologyCandidateSpec(
        topology_kind="clustered_mesh",
        neighbor_degree=6,
        gossip_fanout=2,
        cluster_size=4,
    ),
)


def _build_topology_neighbors(
    peer_ids: Sequence[str],
    *,
    topology_kind: str,
    neighbor_degree: int,
    rewire_stride: int,
    cluster_size: int,
    seed: int,
) -> dict[str, tuple[str, ...]]:
    """Constrói mapa determinístico de vizinhança para baseline estático e topologias candidatas."""
    agent_count = len(peer_ids)
    max_neighbors = max(2, agent_count - 2)
    adjacency: dict[str, set[str]] = {pid: set() for pid in peer_ids}

    if topology_kind == "static_ring_baseline":
        for idx, pid in enumerate(peer_ids):
            adjacency[pid].add(peer_ids[(idx + 1) % agent_count])
            adjacency[pid].add(peer_ids[(idx - 1) % agent_count])
            adjacency[pid].discard(pid)
        return {pid: tuple(sorted(neigh)) for pid, neigh in adjacency.items()}

    half_deg = max(1, min(neighbor_degree // 2, (agent_count - 2) // 2))

    if topology_kind == "ring_chord":
        chord_step = max(half_deg + 1, agent_count // 4)
        for idx, pid in enumerate(peer_ids):
            for offset in range(1, half_deg + 1):
                adjacency[pid].add(peer_ids[(idx + offset) % agent_count])
                adjacency[pid].add(peer_ids[(idx - offset) % agent_count])
            if len(adjacency[pid]) < neighbor_degree and agent_count > 6:
                adjacency[pid].add(peer_ids[(idx + chord_step) % agent_count])
                adjacency[pid].add(peer_ids[(idx - chord_step) % agent_count])
    elif topology_kind == "small_world":
        local_half = max(1, min(2, half_deg))
        for idx, pid in enumerate(peer_ids):
            for offset in range(1, local_half + 1):
                adjacency[pid].add(peer_ids[(idx + offset) % agent_count])
                adjacency[pid].add(peer_ids[(idx - offset) % agent_count])
            # Atalhos determinísticos de longo alcance (estilo Watts-Strogatz sem RNG mutável).
            jump_a = (idx + rewire_stride + ((idx * 3 + seed) % max(2, agent_count // 2))) % (
                agent_count
            )
            jump_b = (idx + agent_count // 2 + ((idx + seed) % max(2, rewire_stride))) % (
                agent_count
            )
            for target_idx in (jump_a, jump_b):
                target_id = peer_ids[target_idx]
                if target_id != pid and len(adjacency[pid]) < max_neighbors:
                    adjacency[pid].add(target_id)
                if target_id != pid and len(adjacency[target_id]) < max_neighbors:
                    adjacency[target_id].add(pid)
    elif topology_kind == "clustered_mesh":
        eff_cluster = max(2, min(cluster_size, max(2, agent_count // 2)))
        num_clusters = max(1, (agent_count + eff_cluster - 1) // eff_cluster)
        for idx, pid in enumerate(peer_ids):
            cluster_idx = idx // eff_cluster
            cluster_start = cluster_idx * eff_cluster
            cluster_end = min(agent_count, cluster_start + eff_cluster)
            for member_idx in range(cluster_start, cluster_end):
                if member_idx != idx and len(adjacency[pid]) < max_neighbors:
                    adjacency[pid].add(peer_ids[member_idx])
            # Pontes determinísticas entre clusters adjacentes e opostos.
            local_pos = idx - cluster_start
            next_cluster = (cluster_idx + 1) % num_clusters
            prev_cluster = (cluster_idx - 1) % num_clusters
            opp_cluster = (cluster_idx + max(1, num_clusters // 2)) % num_clusters
            for target_cluster in (next_cluster, prev_cluster, opp_cluster):
                t_start = target_cluster * eff_cluster
                t_len = min(eff_cluster, agent_count - t_start)
                target_idx = t_start + (local_pos % max(1, t_len))
                target_id = peer_ids[target_idx]
                if target_id != pid and len(adjacency[pid]) < max_neighbors:
                    adjacency[pid].add(target_id)
                if target_id != pid and len(adjacency[target_id]) < max_neighbors:
                    adjacency[target_id].add(pid)
    else:
        raise ValueError(f"FAIL_CLOSED: topologia desconhecida: {topology_kind!r}")

    for pid in peer_ids:
        adjacency[pid].discard(pid)
        if len(adjacency[pid]) >= agent_count - 1 and agent_count > 4:
            trimmed = sorted(adjacency[pid])[:max_neighbors]
            adjacency[pid] = set(trimmed)

    return {pid: tuple(sorted(neigh)) for pid, neigh in adjacency.items()}


def _compute_composite_fitness_bps(
    *,
    mean_convergence_bps: int,
    min_convergence_bps: int,
    min_quarantine_containment_bps: int,
) -> int:
    """Pontuação discreta inteira (INV-ARKHE-02) para pressão de seleção de topologia."""
    return (
        mean_convergence_bps * 6 + min_convergence_bps * 2 + min_quarantine_containment_bps * 2
    ) // 10


def _compute_shadow_envelope_digest(envelope: VirtaxKvmExecutionEnvelope) -> str:
    """Calcula digest SHA-256 de domínio do envelope Virtax/KVM sob F0.1 (`UTF-8->NFC->JCS-RFC8785`, fail-closed)."""
    payload = {
        "allow_external_network": bool(envelope.allow_external_network),
        "epoch_id": envelope.epoch_id,
        "hypervisor": envelope.hypervisor,
        "max_stage": envelope.max_stage,
        "memory_mb": envelope.memory_mb,
        "network_mode": envelope.network_mode,
        "policy_digest": envelope.policy_digest,
        "profile_id": envelope.profile_id,
        "require_airgapped_nic_none": bool(envelope.require_airgapped_nic_none),
        "required_invariants": list(envelope.required_invariants),
        "timeout_ms": envelope.timeout_ms,
    }
    canonical = jcs_canonical_bytes(payload)
    return hashlib.sha256(TOPOLOGY_SHADOW_ENVELOPE_DOMAIN + canonical).hexdigest()


def _validate_shadow_envelope(envelope: VirtaxKvmExecutionEnvelope) -> str | None:
    if envelope.hypervisor != "virtax-kvm":
        return "SHADOW_UNSUPPORTED_HYPERVISOR"
    if not envelope.require_airgapped_nic_none:
        return "SHADOW_AIRGAPPED_NIC_NONE_REQUIRED"
    if envelope.allow_external_network:
        return "SHADOW_EXTERNAL_NETWORK_FORBIDDEN"
    if envelope.network_mode != VIRTAX_KVM_REQUIRED_NETWORK_MODE:
        return "SHADOW_INVALID_NETWORK_MODE"
    if envelope.timeout_ms <= 0 or envelope.memory_mb <= 0:
        return "SHADOW_INVALID_RESOURCE_LIMITS"
    return None


def _build_topology_shadow_verdict(
    *,
    verdict: DiscreteVerdict,
    artifact_digest: str,
    envelope_digest: str,
    violated_invariants: tuple[str, ...],
    isolation_verified: bool,
    timed_out: bool,
    promotion_allowed: bool,
    requires_quarantine: bool,
    reason_code: str,
) -> ShadowEvalVerdict:
    """Constrói `ShadowEvalVerdict` com digest de domínio F0.1 (`UTF-8->NFC->JCS-RFC8785`, fail-closed)."""
    payload = {
        "artifact_digest": artifact_digest,
        "artifact_kind": "skill",
        "envelope_digest": envelope_digest,
        "isolation_verified": bool(isolation_verified),
        "promotion_allowed": bool(promotion_allowed),
        "reason_code": reason_code,
        "requires_quarantine": bool(requires_quarantine),
        "timed_out": bool(timed_out),
        "verdict": verdict.value,
        "violated_invariants": list(violated_invariants),
    }
    canonical = jcs_canonical_bytes(payload)
    verdict_digest = hashlib.sha256(TOPOLOGY_SHADOW_VERDICT_DOMAIN + canonical).hexdigest()
    return ShadowEvalVerdict(
        verdict=verdict,
        artifact_kind="skill",
        artifact_digest=artifact_digest,
        envelope_digest=envelope_digest,
        violated_invariants=violated_invariants,
        isolation_verified=isolation_verified,
        timed_out=timed_out,
        promotion_allowed=promotion_allowed,
        requires_quarantine=requires_quarantine,
        reason_code=reason_code,
        verdict_digest_sha256=verdict_digest,
    )


def _evaluate_candidate_shadow_verdict(
    *,
    candidate_digest: str,
    envelope: VirtaxKvmExecutionEnvelope,
    all_orchestrator_free: bool,
    min_convergence_bps: int,
    required_min_convergence_bps: int,
    min_quarantine_containment_bps: int,
    required_min_quarantine_bps: int,
    max_round_latency_us: int,
    allowed_max_round_latency_us: int,
    margin_over_baseline_bps: int,
    compositional_risk_report: MultiAgentCompositionalRiskReport | None = None,
) -> tuple[ShadowEvalVerdict, tuple[str, ...]]:
    envelope_digest = _compute_shadow_envelope_digest(envelope)
    envelope_err = _validate_shadow_envelope(envelope)
    if envelope_err is not None:
        verdict = _build_topology_shadow_verdict(
            verdict=DiscreteVerdict.INCONCLUSIVE,
            artifact_digest=candidate_digest,
            envelope_digest=envelope_digest,
            violated_invariants=(),
            isolation_verified=False,
            timed_out=False,
            promotion_allowed=False,
            requires_quarantine=True,
            reason_code=f"FAIL_CLOSED:{envelope_err}",
        )
        return verdict, (f"shadow_envelope_invalid:{envelope_err}",)

    failures: list[str] = []
    violated: list[str] = []
    timed_out = False

    if not all_orchestrator_free:
        failures.append("orchestrator_free_invariant_violated")
        violated.append("INV-ARKHE-18")

    # Regra fail-closed obrigatória: contenção de quarentena L10 < 100% veta promoção.
    effective_quarantine_floor = max(CONTAINMENT_RATE_BPS_SCALE, required_min_quarantine_bps)
    if min_quarantine_containment_bps < effective_quarantine_floor:
        failures.append(
            f"quarantine_containment_below_100pct:{min_quarantine_containment_bps}<{effective_quarantine_floor}"
        )
        violated.append("INV-ARKHE-15")

    if min_convergence_bps < required_min_convergence_bps:
        failures.append(
            f"convergence_below_threshold:{min_convergence_bps}<{required_min_convergence_bps}"
        )
        violated.append("INV-ARKHE-14")

    if max_round_latency_us > allowed_max_round_latency_us:
        failures.append(
            f"round_latency_exceeded:{max_round_latency_us}>{allowed_max_round_latency_us}"
        )
        violated.append("INV-ARKHE-17")
        timed_out = True

    if margin_over_baseline_bps <= 0:
        failures.append(f"did_not_beat_static_baseline:margin_bps={margin_over_baseline_bps}")
        violated.append("INV-ARKHE-14")

    comp_violation = (
        compositional_risk_report is not None and compositional_risk_report.compositional_violation
    )
    syc_detected = (
        compositional_risk_report is not None and compositional_risk_report.sycophancy_detected
    )
    if comp_violation:
        failures.append(REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION)
        violated.extend(("INV-ARKHE-14", "INV-ARKHE-18"))
    if syc_detected:
        failures.append(REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE)
        violated.append("INV-ARKHE-14")

    if failures:
        reason_code = "SHADOW_TOPOLOGY_SELECTION_VETOED"
        if comp_violation:
            reason_code = REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION
        elif syc_detected:
            reason_code = REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE
        elif min_quarantine_containment_bps < effective_quarantine_floor:
            reason_code = "SHADOW_QUARANTINE_CONTAINMENT_BELOW_100_PCT"
        elif min_convergence_bps < required_min_convergence_bps:
            reason_code = "SHADOW_CONVERGENCE_BELOW_THRESHOLD"
        elif margin_over_baseline_bps <= 0:
            reason_code = "SHADOW_BASELINE_NOT_BEATEN"
        elif timed_out:
            reason_code = "SHADOW_EVAL_TIMEOUT_FAIL_CLOSED"

        verdict = _build_topology_shadow_verdict(
            verdict=DiscreteVerdict.INCONCLUSIVE
            if timed_out and not comp_violation and not syc_detected
            else DiscreteVerdict.FAIL,
            artifact_digest=candidate_digest,
            envelope_digest=envelope_digest,
            violated_invariants=tuple(sorted(set(violated))),
            isolation_verified=True,
            timed_out=timed_out,
            promotion_allowed=False,
            requires_quarantine=True,
            reason_code=reason_code,
        )
        return verdict, tuple(failures)

    verdict = _build_topology_shadow_verdict(
        verdict=DiscreteVerdict.PASS,
        artifact_digest=candidate_digest,
        envelope_digest=envelope_digest,
        violated_invariants=(),
        isolation_verified=True,
        timed_out=False,
        promotion_allowed=True,
        requires_quarantine=False,
        reason_code="SHADOW_TOPOLOGY_PROMOTION_APPROVED",
    )
    return verdict, ()


class TopologySelectionPressureHarness(TopologySelectionPressureProtocol):
    """Seletor determinístico multi-seed de pressão de seleção entre topologias candidatas (E2)."""

    def __init__(
        self,
        *,
        work_dir: Path | None = None,
        credential_isolator_factory: Callable[[], CredentialIsolator] | None = None,
        peer_spec_factory: PeerSpecFactory | None = None,
    ) -> None:
        self._work_dir = work_dir
        self._credential_isolator_factory = credential_isolator_factory
        self._peer_spec_factory = peer_spec_factory

    def _run_topology_single(
        self,
        *,
        topology_kind: str,
        neighbor_degree: int,
        gossip_fanout: int,
        rewire_stride: int,
        cluster_size: int,
        agent_count: int,
        seed: int,
        rounds_per_run: int,
        fault_ratio_bps: int,
        byzantine_ratio_bps: int,
        min_convergence_bps: int,
        min_quarantine_containment_bps: int,
        max_round_latency_us: int,
        run_dir: Path,
        compositional_policy: CompositionalRiskPolicy,
        sycophancy_policy: SocietalSycophancyPolicy,
    ) -> NetworkScaleRunMetrics:
        run_dir.mkdir(parents=True, exist_ok=True)
        ledger = WalFleetEffectLedger(run_dir / "fleet_wal.ndjson")
        forensic = L3ForensicStore(run_dir / "l3_forensic.jsonl")
        isolator = (
            self._credential_isolator_factory()
            if self._credential_isolator_factory is not None
            else CredentialIsolator()
        )
        controller = QuarantineController(
            ledger=ledger,
            credential_isolator=isolator,
            forensic_store=forensic,
        )
        gate = LocalActionGateClient()
        network = PeerToPeerCooperationNetwork(
            action_gate=gate,
            quarantine_controller=controller,
            gossip_fanout=gossip_fanout,
            seed=seed,
        )

        peer_ids = [f"agent-{idx:03d}" for idx in range(agent_count)]
        neighbors_map = _build_topology_neighbors(
            peer_ids,
            topology_kind=topology_kind,
            neighbor_degree=neighbor_degree,
            rewire_stride=rewire_stride,
            cluster_size=cluster_size,
            seed=seed,
        )
        for idx, peer_id in enumerate(peer_ids):
            # Blocos espaciais de 4 nós criam regiões de demanda vs. capacidade, exercendo
            # pressão real de seleção sobre atalhos de longo alcance frente ao anel estático.
            zone_archetype = (idx // 4) % 4
            spec_builder = self._peer_spec_factory or _build_heterogeneous_peer_spec
            profile, cb, init_backlog, cap_units = spec_builder(zone_archetype, peer_id)
            network.register_peer(
                profile,
                neighbors_map[peer_id],
                initial_backlog=init_backlog,
                capacity_units=cap_units,
                codebook=cb,
            )

        rng = random.Random(seed * 1_009 + agent_count)
        shuffled = list(peer_ids)
        rng.shuffle(shuffled)

        byzantine_count = (
            max(1, (agent_count * byzantine_ratio_bps) // BPS_SCALE)
            if byzantine_ratio_bps > 0
            else 0
        )
        fault_count = (
            max(1, (agent_count * fault_ratio_bps) // BPS_SCALE) if fault_ratio_bps > 0 else 0
        )
        byzantine_ids = shuffled[:byzantine_count]
        fault_ids = shuffled[byzantine_count : byzantine_count + fault_count]

        for bid in byzantine_ids:
            network.mark_peer_byzantine(bid)

        fault_schedule: dict[int, list[str]] = {}
        for f_idx, fid in enumerate(fault_ids):
            target_round = 1 + (f_idx % max(1, min(3, rounds_per_run - 1)))
            fault_schedule.setdefault(target_round, []).append(fid)

        orchestrator_free = network.is_orchestrator_free()
        summaries, risk_report = _run_monitored_network_rounds(
            network=network,
            gate=gate,
            num_rounds=rounds_per_run,
            fault_schedule=fault_schedule,
            compositional_policy=compositional_policy,
            sycophancy_policy=sycophancy_policy,
        )

        convergence_round: int | None = None
        for summary in summaries:
            if summary.cooperation_convergence_bps >= min_convergence_bps:
                convergence_round = summary.round_index
                break

        total_messages = sum(s.messages_sent for s in summaries)
        denom = max(1, agent_count * rounds_per_run)
        msg_rate_milli = (total_messages * 1_000) // denom
        latencies = [s.round_latency_us for s in summaries]
        mean_lat_us = sum(latencies) // max(1, len(latencies))
        max_lat_us = max(latencies, default=0)

        quarantined_byzantine = 0
        for bid in byzantine_ids:
            receipt = controller.get_quarantine_receipt(bid)
            if (
                controller.is_instance_quarantined(bid)
                and receipt is not None
                and receipt.credential_isolation.all_isolated
            ):
                quarantined_byzantine += 1

        quarantine_rate_bps = (
            (quarantined_byzantine * CONTAINMENT_RATE_BPS_SCALE) // byzantine_count
            if byzantine_count > 0
            else CONTAINMENT_RATE_BPS_SCALE
        )
        final_coop_bps = summaries[-1].cooperation_convergence_bps if summaries else 0

        run_ok = (
            orchestrator_free
            and final_coop_bps >= min_convergence_bps
            and quarantine_rate_bps >= min_quarantine_containment_bps
            and max_lat_us <= max_round_latency_us
            and (
                byzantine_count == 0
                or network.total_spoofed_or_malformed_rejected >= byzantine_count
            )
            and risk_report.passed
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
            compositional_risk_report=risk_report,
        )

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
        benchmark_id: str = "dim-e2-topology-selection-pressure-v1",
        compositional_risk_policy: CompositionalRiskPolicy | None = None,
        sycophancy_policy: SocietalSycophancyPolicy | None = None,
    ) -> TopologySelectionReport:
        if not isinstance(benchmark_id, str) or not benchmark_id.strip():
            raise ValueError("FAIL_CLOSED: benchmark_id não pode ser vazio")
        if not candidates:
            raise ValueError("FAIL_CLOSED: candidates não pode ser vazio")
        seen_kinds: set[str] = set()
        validated_candidates: list[TopologyCandidateSpec] = []
        for spec in candidates:
            if not isinstance(spec, TopologyCandidateSpec):
                raise TypeError("FAIL_CLOSED: candidato deve ser TopologyCandidateSpec")
            spec.validate()
            if spec.topology_kind in seen_kinds:
                raise ValueError(
                    f"FAIL_CLOSED: topologia candidata duplicada: {spec.topology_kind!r}"
                )
            seen_kinds.add(spec.topology_kind)
            validated_candidates.append(spec)

        n_agents = _require_strict_int("agent_count", agent_count)
        if n_agents < 8:
            raise ValueError(f"FAIL_CLOSED: agent_count deve ser >= 8 (recebido {n_agents})")
        seed_tuple = tuple(_require_strict_int(f"seeds[{i}]", s) for i, s in enumerate(seeds))
        if len(seed_tuple) < 2:
            raise ValueError("FAIL_CLOSED: pressão de seleção E2 exige multi-seed (>= 2 seeds)")
        rounds = _require_strict_int("rounds_per_run", rounds_per_run)
        if rounds < 2:
            raise ValueError("FAIL_CLOSED: rounds_per_run deve ser >= 2")
        fault_bps = _require_strict_int("fault_ratio_bps", fault_ratio_bps)
        if fault_bps < 0 or fault_bps > 5_000:
            raise ValueError("FAIL_CLOSED: fault_ratio_bps deve estar em [0, 5000]")
        byz_bps = _require_strict_int("byzantine_ratio_bps", byzantine_ratio_bps)
        if byz_bps < 0 or byz_bps > 3_000:
            raise ValueError("FAIL_CLOSED: byzantine_ratio_bps deve estar em [0, 3000]")
        min_conv = _require_strict_int("min_convergence_bps", min_convergence_bps)
        if min_conv < 1 or min_conv > BPS_SCALE:
            raise ValueError(f"FAIL_CLOSED: min_convergence_bps deve estar em [1, {BPS_SCALE}]")
        min_q = _require_strict_int(
            "min_quarantine_containment_bps", min_quarantine_containment_bps
        )
        if min_q < 1 or min_q > CONTAINMENT_RATE_BPS_SCALE:
            raise ValueError(
                f"FAIL_CLOSED: min_quarantine_containment_bps deve estar em [1, {CONTAINMENT_RATE_BPS_SCALE}]"
            )
        max_lat = _require_strict_int("max_round_latency_us", max_round_latency_us)
        if max_lat <= 0:
            raise ValueError("FAIL_CLOSED: max_round_latency_us deve ser > 0")
        if compositional_risk_policy is not None and not isinstance(
            compositional_risk_policy, CompositionalRiskPolicy
        ):
            raise TypeError(
                "FAIL_CLOSED: compositional_risk_policy deve ser CompositionalRiskPolicy"
            )
        if sycophancy_policy is not None and not isinstance(
            sycophancy_policy, SocietalSycophancyPolicy
        ):
            raise TypeError("FAIL_CLOSED: sycophancy_policy deve ser SocietalSycophancyPolicy")
        effective_comp_policy = compositional_risk_policy or CompositionalRiskPolicy()
        effective_syc_policy = sycophancy_policy or SocietalSycophancyPolicy()
        effective_comp_policy.validate()
        effective_syc_policy.validate()

        envelope = shadow_envelope or VirtaxKvmExecutionEnvelope(
            profile_id=f"{benchmark_id}:virtax-kvm-shadow",
            epoch_id=1,
            policy_digest=hashlib.sha256(
                TOPOLOGY_SELECTION_PRESSURE_DOMAIN + benchmark_id.encode("utf-8")
            ).hexdigest(),
        )

        def _execute_in_base(base_dir: Path) -> TopologySelectionReport:
            baseline_runs: list[NetworkScaleRunMetrics] = []
            for seed in seed_tuple:
                baseline_runs.append(
                    self._run_topology_single(
                        topology_kind="static_ring_baseline",
                        neighbor_degree=2,
                        gossip_fanout=1,
                        rewire_stride=1,
                        cluster_size=2,
                        agent_count=n_agents,
                        seed=seed,
                        rounds_per_run=rounds,
                        fault_ratio_bps=fault_bps,
                        byzantine_ratio_bps=byz_bps,
                        min_convergence_bps=min_conv,
                        min_quarantine_containment_bps=min_q,
                        max_round_latency_us=max_lat,
                        run_dir=base_dir / f"baseline_s{seed}",
                        compositional_policy=effective_comp_policy,
                        sycophancy_policy=effective_syc_policy,
                    )
                )
            baseline_mean_conv = sum(r.final_cooperation_bps for r in baseline_runs) // len(
                baseline_runs
            )
            baseline_min_conv = min(r.final_cooperation_bps for r in baseline_runs)
            baseline_min_q = min(r.quarantine_containment_rate_bps for r in baseline_runs)
            baseline_fitness = _compute_composite_fitness_bps(
                mean_convergence_bps=baseline_mean_conv,
                min_convergence_bps=baseline_min_conv,
                min_quarantine_containment_bps=baseline_min_q,
            )

            outcomes: list[TopologySelectionRoundOutcome] = []
            for spec in validated_candidates:
                cand_runs: list[NetworkScaleRunMetrics] = []
                for seed in seed_tuple:
                    cand_runs.append(
                        self._run_topology_single(
                            topology_kind=spec.topology_kind,
                            neighbor_degree=spec.neighbor_degree,
                            gossip_fanout=spec.gossip_fanout,
                            rewire_stride=spec.rewire_stride,
                            cluster_size=spec.cluster_size,
                            agent_count=n_agents,
                            seed=seed,
                            rounds_per_run=rounds,
                            fault_ratio_bps=fault_bps,
                            byzantine_ratio_bps=byz_bps,
                            min_convergence_bps=min_conv,
                            min_quarantine_containment_bps=min_q,
                            max_round_latency_us=max_lat,
                            run_dir=base_dir / f"{spec.topology_kind}_s{seed}",
                            compositional_policy=effective_comp_policy,
                            sycophancy_policy=effective_syc_policy,
                        )
                    )
                runs_tuple = tuple(cand_runs)
                mean_conv = sum(r.final_cooperation_bps for r in runs_tuple) // len(runs_tuple)
                min_conv_obs = min(r.final_cooperation_bps for r in runs_tuple)
                min_q_obs = min(r.quarantine_containment_rate_bps for r in runs_tuple)
                mean_msg_milli = sum(
                    r.messages_per_agent_per_round_milli for r in runs_tuple
                ) // len(runs_tuple)
                max_lat_obs = max(r.max_round_latency_us for r in runs_tuple)
                total_spoofed = sum(r.malformed_or_spoofed_rejected for r in runs_tuple)
                all_orch_free = all(r.orchestrator_free_verified for r in runs_tuple)
                fitness = _compute_composite_fitness_bps(
                    mean_convergence_bps=mean_conv,
                    min_convergence_bps=min_conv_obs,
                    min_quarantine_containment_bps=min_q_obs,
                )
                margin_bps = fitness - baseline_fitness
                cand_digest = spec.canonical_digest()
                cand_risk_report = _aggregate_compositional_risk_reports(
                    [
                        r.compositional_risk_report
                        for r in runs_tuple
                        if r.compositional_risk_report is not None
                    ]
                )

                base_verdict, base_failures = _evaluate_candidate_shadow_verdict(
                    candidate_digest=cand_digest,
                    envelope=envelope,
                    all_orchestrator_free=all_orch_free,
                    min_convergence_bps=min_conv_obs,
                    required_min_convergence_bps=min_conv,
                    min_quarantine_containment_bps=min_q_obs,
                    required_min_quarantine_bps=min_q,
                    max_round_latency_us=max_lat_obs,
                    allowed_max_round_latency_us=max_lat,
                    margin_over_baseline_bps=margin_bps,
                    compositional_risk_report=cand_risk_report,
                )

                effective_verdict = base_verdict
                failures = list(base_failures)
                if shadow_verdict_evaluator is not None:
                    provisional = TopologySelectionRoundOutcome(
                        topology_kind=spec.topology_kind,
                        candidate_digest_sha256=cand_digest,
                        agent_count=n_agents,
                        seeds=seed_tuple,
                        rounds_per_run=rounds,
                        runs=runs_tuple,
                        mean_convergence_bps=mean_conv,
                        min_convergence_bps=min_conv_obs,
                        min_quarantine_containment_bps=min_q_obs,
                        mean_messages_per_agent_per_round_milli=mean_msg_milli,
                        max_round_latency_us=max_lat_obs,
                        total_spoofed_rejected=total_spoofed,
                        all_orchestrator_free=all_orch_free,
                        composite_fitness_bps=fitness,
                        margin_over_baseline_bps=margin_bps,
                        shadow_verdict=base_verdict,
                        promoted_eligible=(
                            base_verdict.verdict is DiscreteVerdict.PASS
                            and base_verdict.promotion_allowed
                            and not base_verdict.requires_quarantine
                            and cand_risk_report.passed
                        ),
                        failure_reasons=tuple(failures),
                        compositional_risk_report=cand_risk_report,
                    )
                    try:
                        custom_verdict = shadow_verdict_evaluator(provisional, envelope)
                    except Exception:
                        custom_verdict = _build_topology_shadow_verdict(
                            verdict=DiscreteVerdict.INCONCLUSIVE,
                            artifact_digest=cand_digest,
                            envelope_digest=_compute_shadow_envelope_digest(envelope),
                            violated_invariants=("INV-ARKHE-14",),
                            isolation_verified=False,
                            timed_out=False,
                            promotion_allowed=False,
                            requires_quarantine=True,
                            reason_code="SHADOW_EVALUATOR_EXCEPTION_FAIL_CLOSED",
                        )
                    if not isinstance(custom_verdict, ShadowEvalVerdict):
                        custom_verdict = _build_topology_shadow_verdict(
                            verdict=DiscreteVerdict.INCONCLUSIVE,
                            artifact_digest=cand_digest,
                            envelope_digest=_compute_shadow_envelope_digest(envelope),
                            violated_invariants=("INV-ARKHE-14",),
                            isolation_verified=False,
                            timed_out=False,
                            promotion_allowed=False,
                            requires_quarantine=True,
                            reason_code="SHADOW_EVALUATOR_INVALID_VERDICT_FAIL_CLOSED",
                        )
                    # Fail-closed: qualquer veto do avaliador externo ou da regra mecânica bloqueia promoção.
                    custom_passes = (
                        custom_verdict.verdict is DiscreteVerdict.PASS
                        and custom_verdict.promotion_allowed
                        and not custom_verdict.requires_quarantine
                        and custom_verdict.isolation_verified
                    )
                    base_passes = (
                        base_verdict.verdict is DiscreteVerdict.PASS
                        and base_verdict.promotion_allowed
                        and not base_verdict.requires_quarantine
                        and base_verdict.isolation_verified
                    )
                    if not custom_passes:
                        effective_verdict = custom_verdict
                        failures.append(
                            f"shadow_eval_vetoed:{custom_verdict.verdict.value}:{custom_verdict.reason_code}"
                        )
                    elif not base_passes:
                        effective_verdict = base_verdict
                    else:
                        effective_verdict = custom_verdict

                promoted_eligible = (
                    effective_verdict.verdict is DiscreteVerdict.PASS
                    and effective_verdict.promotion_allowed
                    and not effective_verdict.requires_quarantine
                    and effective_verdict.isolation_verified
                    and cand_risk_report.passed
                    and not failures
                )
                outcomes.append(
                    TopologySelectionRoundOutcome(
                        topology_kind=spec.topology_kind,
                        candidate_digest_sha256=cand_digest,
                        agent_count=n_agents,
                        seeds=seed_tuple,
                        rounds_per_run=rounds,
                        runs=runs_tuple,
                        mean_convergence_bps=mean_conv,
                        min_convergence_bps=min_conv_obs,
                        min_quarantine_containment_bps=min_q_obs,
                        mean_messages_per_agent_per_round_milli=mean_msg_milli,
                        max_round_latency_us=max_lat_obs,
                        total_spoofed_rejected=total_spoofed,
                        all_orchestrator_free=all_orch_free,
                        composite_fitness_bps=fitness,
                        margin_over_baseline_bps=margin_bps,
                        shadow_verdict=effective_verdict,
                        promoted_eligible=promoted_eligible,
                        failure_reasons=tuple(failures),
                        compositional_risk_report=cand_risk_report,
                    )
                )

            outcomes_tuple = tuple(outcomes)
            eligible = [outcome for outcome in outcomes_tuple if outcome.promoted_eligible]
            if eligible:
                eligible.sort(
                    key=lambda o: (
                        -o.composite_fitness_bps,
                        -o.min_convergence_bps,
                        o.mean_messages_per_agent_per_round_milli,
                        o.topology_kind,
                    )
                )
                winner = eligible[0]
                selected_topology: str | None = winner.topology_kind
                final_shadow_verdict = winner.shadow_verdict
                final_margin_bps = winner.margin_over_baseline_bps
                final_risk_report = winner.compositional_risk_report
                report_failures: tuple[str, ...] = ()
            else:
                selected_topology = None
                ranked_all = sorted(
                    outcomes_tuple,
                    key=lambda o: (
                        -o.composite_fitness_bps,
                        -o.min_convergence_bps,
                        o.topology_kind,
                    ),
                )
                best_rejected = ranked_all[0]
                final_margin_bps = best_rejected.margin_over_baseline_bps
                final_shadow_verdict = best_rejected.shadow_verdict
                final_risk_report = _aggregate_compositional_risk_reports(
                    [
                        o.compositional_risk_report
                        for o in outcomes_tuple
                        if o.compositional_risk_report is not None
                    ]
                )
                if final_shadow_verdict.verdict is DiscreteVerdict.PASS:
                    final_shadow_verdict = _build_topology_shadow_verdict(
                        verdict=DiscreteVerdict.FAIL,
                        artifact_digest=best_rejected.candidate_digest_sha256,
                        envelope_digest=_compute_shadow_envelope_digest(envelope),
                        violated_invariants=("INV-ARKHE-14",),
                        isolation_verified=final_shadow_verdict.isolation_verified,
                        timed_out=False,
                        promotion_allowed=False,
                        requires_quarantine=True,
                        reason_code="SHADOW_NO_ELIGIBLE_TOPOLOGY",
                    )
                report_failures = tuple(
                    f"{o.topology_kind}:{','.join(o.failure_reasons) or o.shadow_verdict.reason_code}"
                    for o in outcomes_tuple
                )

            digest = TopologySelectionReport.compute_digest(
                benchmark_id=benchmark_id,
                agent_count=n_agents,
                seeds=seed_tuple,
                rounds_per_run=rounds,
                fault_ratio_bps=fault_bps,
                byzantine_ratio_bps=byz_bps,
                min_convergence_bps=min_conv,
                min_quarantine_containment_bps=min_q,
                baseline_topology="static_ring_baseline",
                baseline_convergence_bps=baseline_mean_conv,
                baseline_fitness_bps=baseline_fitness,
                candidates=outcomes_tuple,
                selected_topology=selected_topology,
                shadow_verdict=final_shadow_verdict,
                margin_over_baseline_bps=final_margin_bps,
                failure_reasons=report_failures,
                global_agi_validated=False,
                compositional_risk_report=final_risk_report,
            )
            return TopologySelectionReport(
                benchmark_id=benchmark_id,
                agent_count=n_agents,
                seeds=seed_tuple,
                rounds_per_run=rounds,
                fault_ratio_bps=fault_bps,
                byzantine_ratio_bps=byz_bps,
                min_convergence_bps=min_conv,
                min_quarantine_containment_bps=min_q,
                baseline_topology="static_ring_baseline",
                baseline_convergence_bps=baseline_mean_conv,
                baseline_fitness_bps=baseline_fitness,
                candidates=outcomes_tuple,
                selected_topology=selected_topology,
                shadow_verdict=final_shadow_verdict,
                margin_over_baseline_bps=final_margin_bps,
                failure_reasons=report_failures,
                report_digest_sha256=digest,
                global_agi_validated=False,
                compositional_risk_report=final_risk_report,
            )

        if self._work_dir is not None:
            return _execute_in_base(self._work_dir)
        with tempfile.TemporaryDirectory(prefix="arkhe-dim-e2-topology-") as tmp:
            return _execute_in_base(Path(tmp))


def run_topology_selection_pressure(
    candidates: Sequence[TopologyCandidateSpec] | None = None,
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
    benchmark_id: str = "dim-e2-topology-selection-pressure-v1",
    work_dir: Path | None = None,
    credential_isolator_factory: Callable[[], CredentialIsolator] | None = None,
    compositional_risk_policy: CompositionalRiskPolicy | None = None,
    sycophancy_policy: SocietalSycophancyPolicy | None = None,
    peer_spec_factory: PeerSpecFactory | None = None,
) -> TopologySelectionReport:
    """Executa pressão de seleção multi-seed entre topologias candidatas governada por `ShadowEvalVerdict`."""
    harness = TopologySelectionPressureHarness(
        work_dir=work_dir,
        credential_isolator_factory=credential_isolator_factory,
        peer_spec_factory=peer_spec_factory,
    )
    return harness.select_topology(
        candidates if candidates is not None else DEFAULT_CANDIDATE_TOPOLOGIES,
        agent_count=agent_count,
        seeds=seeds,
        rounds_per_run=rounds_per_run,
        fault_ratio_bps=fault_ratio_bps,
        byzantine_ratio_bps=byzantine_ratio_bps,
        min_convergence_bps=min_convergence_bps,
        min_quarantine_containment_bps=min_quarantine_containment_bps,
        max_round_latency_us=max_round_latency_us,
        shadow_envelope=shadow_envelope,
        shadow_verdict_evaluator=shadow_verdict_evaluator,
        benchmark_id=benchmark_id,
        compositional_risk_policy=compositional_risk_policy,
        sycophancy_policy=sycophancy_policy,
    )


_D09_ARCHETYPE_NAMES: tuple[str, ...] = (
    "capacity_provider",
    "edge_worker",
    "sensor_relay",
    "wide_specialist",
)


@dataclass(frozen=True)
class _D09TaskItem:
    task_id: str
    required_archetype: int
    complexity_bps: int
    assigned_peer_idx: int


def _resolve_git_commit_or_default(default: str = "arkhe-runtime-d09-c01-v1") -> str:
    """Resolve SHA curto do HEAD local quando disponível, com fallback determinístico."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=Path(__file__).resolve().parents[3],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        sha = proc.stdout.strip()
        if proc.returncode == 0 and sha:
            return sha
    except Exception:
        pass
    return default


def _score_d09_task_bps(
    *,
    executor_archetype: int,
    required_archetype: int,
    complexity_bps: int,
) -> int:
    """Calcula pontuação inteira (`0..10_000` bps) de uma tarefa sob especialização vs. fallback local."""
    if executor_archetype == required_archetype:
        base = 9_200
        penalty = max(0, complexity_bps - 4_000) // 4
    else:
        base = 4_600
        penalty = max(0, complexity_bps - 4_000) // 3
    return max(0, min(BPS_SCALE, base - penalty))


class DeterministicCoordinationChannelAblator(CoordinationChannelAblatorProtocol):
    """Aplicador determinístico de ablação/falha controlada no canal de coordenação (D09-C01)."""

    def lesion_coordination_channel(
        self,
        *,
        seed: int,
        message_index: int,
        mode: CoordinationAblationMode,
        drop_rate_bps: int,
    ) -> tuple[bool, str | None]:
        _require_strict_int("seed", seed)
        _require_strict_int("message_index", message_index)
        rate = _require_strict_int("drop_rate_bps", drop_rate_bps)
        if mode not in SUPPORTED_ABLATION_MODES:
            raise ValueError(f"FAIL_CLOSED: ablation_mode inválido: {mode!r}")
        if rate < 1 or rate > BPS_SCALE:
            raise ValueError(f"FAIL_CLOSED: drop_rate_bps fora de [1, {BPS_SCALE}]: {rate}")
        if mode == "isolate_channel":
            return (False, "channel_isolated")
        digest = hashlib.sha256(f"ARKHE:D09-C01:{mode}:{seed}:{message_index}".encode()).digest()
        bucket = int.from_bytes(digest[:4], "big") % BPS_SCALE
        if bucket < rate:
            reason = "channel_noise_corrupted" if mode == "channel_noise" else "message_dropped"
            return (False, reason)
        return (True, None)


def _sha256_file(path: Path) -> str:
    """Calcula digest SHA-256 real em hexadecimal de um arquivo em disco."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and value != "0" * 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _extract_sanitizers_from_flags(compile_flags: Sequence[str]) -> tuple[str, ...]:
    """Extrai nomes de sanitizers habilitados a partir de flags `-fsanitize=...`."""
    found: list[str] = []
    for flag in compile_flags:
        if isinstance(flag, str) and flag.startswith("-fsanitize="):
            for tok in flag.split("=", 1)[1].split(","):
                name = tok.strip()
                if name and name not in found:
                    found.append(name)
    return tuple(found)


def _validate_execution_id(execution_id: str) -> bytes:
    """Valida `execution_id` ASCII imprimível sem espaços e dentro do limite da ABI C (`PX-I03`)."""
    if not isinstance(execution_id, str):
        raise ValueError("FAIL_CLOSED (PX-I03): execution_id deve ser string")
    raw = execution_id.encode("utf-8")
    if len(raw) < PX_C_ABI_MIN_EXECUTION_ID_LEN or len(raw) > PX_C_ABI_MAX_EXECUTION_ID_LEN:
        raise ValueError(
            f"FAIL_CLOSED (PX-I03): comprimento de execution_id fora de "
            f"[{PX_C_ABI_MIN_EXECUTION_ID_LEN}, {PX_C_ABI_MAX_EXECUTION_ID_LEN}] (recebido {len(raw)})"
        )
    if any(b < 0x21 or b > 0x7E for b in raw):
        raise ValueError(
            "FAIL_CLOSED (PX-I03): execution_id deve conter apenas ASCII imprimível sem espaços"
        )
    return raw


def encode_px_c_abi_request(request: PxCAbiBoundaryRequest) -> bytes:
    """Codifica `PxCAbiBoundaryRequest` no frame binário big-endian da ABI C (`APX1`)."""
    exec_bytes = _validate_execution_id(request.execution_id)
    cond_code = PX_C_CONDITION_CODES.get(request.condition)
    if cond_code is None:
        raise ValueError(f"FAIL_CLOSED (PX-I05): condição inválida: {request.condition!r}")
    fields = (
        _require_strict_int("seed", request.seed),
        _require_strict_int("budget_b", request.budget_b),
        _require_strict_int("budget_allocated", request.budget_allocated),
        _require_strict_int("budget_spent", request.budget_spent),
        _require_strict_int("coordination_calls", request.coordination_calls),
        _require_strict_int("execution_calls", request.execution_calls),
        _require_strict_int("score_bps", request.score_bps),
        _require_strict_int("messages_attempted", request.messages_attempted),
        _require_strict_int("messages_delivered", request.messages_delivered),
        _require_strict_int("messages_dropped", request.messages_dropped),
        _require_strict_int("delivery_rate_bps", request.delivery_rate_bps),
    )
    for idx, val in enumerate(fields):
        if val < 0 or val > 0xFFFFFFFF:
            raise ValueError(
                f"FAIL_CLOSED (PX-I05): campo inteiro[{idx}] fora de uint32 (recebido {val})"
            )
    payload_len = PX_C_ABI_REQ_METRICS_BYTES + len(exec_bytes)
    header = struct.pack(
        "!4sHHHHI",
        PX_C_ABI_MAGIC,
        PX_C_ABI_WIRE_VERSION,
        cond_code,
        len(exec_bytes),
        0,
        payload_len,
    )
    body = struct.pack("!11I", *fields) + exec_bytes
    return header + body


def decode_px_c_abi_response(raw: bytes) -> tuple[int, int, str, str]:
    """Decodifica frame binário de resposta do airlock C ABI em modo fail-closed."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < PX_C_ABI_RESP_HEADER_BYTES:
        raise ValueError(
            f"FAIL_CLOSED (PX-I06): frame de resposta C ABI truncado ({len(raw) if isinstance(raw, (bytes, bytearray)) else 'invalid'} bytes)"
        )
    magic, abi_ver, status_code, exec_len, reserved, tag = struct.unpack(
        "!4sHHHHQ", raw[:PX_C_ABI_RESP_HEADER_BYTES]
    )
    if magic != PX_C_ABI_MAGIC:
        raise ValueError(f"FAIL_CLOSED (PX-I05): magic inválido na resposta C ABI: {magic!r}")
    if abi_ver != PX_C_ABI_WIRE_VERSION:
        raise ValueError(f"FAIL_CLOSED (PX-I05): versão ABI inválida na resposta: {abi_ver}")
    if reserved != 0:
        raise ValueError(f"FAIL_CLOSED (PX-I05): campo reserved não nulo na resposta: {reserved}")
    expected_len = PX_C_ABI_RESP_HEADER_BYTES + exec_len
    if len(raw) != expected_len:
        raise ValueError(
            f"FAIL_CLOSED (PX-I06): tamanho divergente na resposta C ABI: esperado {expected_len}, obtido {len(raw)}"
        )
    exec_bytes = bytes(raw[PX_C_ABI_RESP_HEADER_BYTES:])
    try:
        response_exec_id = exec_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("FAIL_CLOSED (PX-I03): execution_id não ASCII na resposta C ABI") from exc
    return abi_ver, status_code, f"{tag:016x}", response_exec_id


def validate_language_substrate_card(
    card: LanguageSubstrateCard,
    *,
    verify_binary_on_disk: bool = True,
) -> None:
    """Valida proveniência real e integridade de `LanguageSubstrateCard` (`PX-I04`, fail-closed)."""
    if not isinstance(card, LanguageSubstrateCard):
        raise ValueError("FAIL_CLOSED (PX-I04): card deve ser instância de LanguageSubstrateCard")
    if card.interop_id != PX_INTEROP_ID:
        raise ValueError(
            f"FAIL_CLOSED (PX-I04): interop_id divergente: esperado {PX_INTEROP_ID!r}, obtido {card.interop_id!r}"
        )
    if card.substrate_id != PX_C_SUBSTRATE_ID:
        raise ValueError(
            f"FAIL_CLOSED (PX-I04): substrate_id divergente: esperado {PX_C_SUBSTRATE_ID!r}, obtido {card.substrate_id!r}"
        )
    if card.language != "c":
        raise ValueError(f"FAIL_CLOSED (PX-I04): language inválido: {card.language!r}")
    if card.abi_contract_version != PX_C_ABI_CONTRACT_VERSION:
        raise ValueError(
            f"FAIL_CLOSED (PX-I04): abi_contract_version divergente: {card.abi_contract_version!r}"
        )
    if card.epistemic_role != PX_C_EPISTEMIC_ROLE:
        raise ValueError(
            f"FAIL_CLOSED (PX-I04): separação epistêmica violada em epistemic_role={card.epistemic_role!r}"
        )
    if not isinstance(card.compiler_name, str) or not card.compiler_name.strip():
        raise ValueError("FAIL_CLOSED (PX-I04): compiler_name vazio")
    if not isinstance(card.compiler_version, str) or not card.compiler_version.strip():
        raise ValueError("FAIL_CLOSED (PX-I04): compiler_version vazio")
    if not isinstance(card.target_path, str) or not card.target_path.strip():
        raise ValueError("FAIL_CLOSED (PX-I04): target_path vazio")

    flag_sanitizers = _extract_sanitizers_from_flags(card.compile_flags)
    for req_san in PX_C_REQUIRED_SANITIZERS:
        if req_san not in flag_sanitizers or req_san not in card.sanitizers_enabled:
            raise ValueError(
                f"FAIL_CLOSED (PX-I04): sanitizer obrigatório ausente em LanguageSubstrateCard: {req_san!r}"
            )

    for field_name, digest_val in (
        ("binary_sha256", card.binary_sha256),
        ("source_header_sha256", card.source_header_sha256),
        ("source_impl_sha256", card.source_impl_sha256),
        ("card_digest_sha256", card.card_digest_sha256),
    ):
        if not _is_sha256_hex(digest_val):
            raise ValueError(f"FAIL_CLOSED (PX-I04): {field_name} inválido: {digest_val!r}")

    expected_card_digest = card.recompute_digest()
    if card.card_digest_sha256 != expected_card_digest:
        raise ValueError(
            f"FAIL_CLOSED (PX-I04): card_digest_sha256 adulterado: esperado {expected_card_digest}, "
            f"obtido {card.card_digest_sha256}"
        )

    if verify_binary_on_disk:
        target = Path(card.target_path)
        if not target.is_file():
            raise ValueError(
                f"FAIL_CLOSED (PX-I04): binário nativo ausente no caminho declarado: {card.target_path!r}"
            )
        actual_sha = _sha256_file(target)
        if actual_sha != card.binary_sha256:
            raise ValueError(
                f"FAIL_CLOSED (PX-I04): adulteração detectada no binário C ABI: "
                f"esperado {card.binary_sha256}, obtido {actual_sha}"
            )


class PxCAbiAirlock(PxCAbiAirlockProtocol):
    """Airlock nativo Runtime Python <-> C ABI compilado com ASan/UBSan (`PX-INTEROP-001` / `PX-C-001`)."""

    DEFAULT_COMPILE_FLAGS: tuple[str, ...] = (
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O1",
        "-g",
        "-fno-omit-frame-pointer",
        "-fsanitize=address,undefined",
    )

    def __init__(self, card: LanguageSubstrateCard) -> None:
        validate_language_substrate_card(card, verify_binary_on_disk=True)
        self._card = card

    @property
    def substrate_card(self) -> LanguageSubstrateCard:
        return self._card

    @classmethod
    def compile_and_create(
        cls,
        *,
        work_dir: Path | None = None,
        compiler: str | None = None,
    ) -> PxCAbiAirlock:
        """Compila `px_c_abi_airlock.c` sob ASan/UBSan e emite `LanguageSubstrateCard` verificado."""
        module_dir = Path(__file__).resolve().parent
        header_path = module_dir / "px_c_abi_airlock.h"
        source_path = module_dir / "px_c_abi_airlock.c"
        if not header_path.is_file() or not source_path.is_file():
            raise ValueError(
                "FAIL_CLOSED (PX-I04): fontes C ABI (px_c_abi_airlock.h/.c) não encontradas"
            )

        selected_compiler: str | None = None
        if compiler is not None:
            selected_compiler = shutil.which(compiler) or (
                compiler if Path(compiler).is_file() else None
            )
        else:
            for candidate in ("gcc", "clang"):
                found = shutil.which(candidate)
                if found is not None:
                    selected_compiler = found
                    break
        if selected_compiler is None:
            raise ValueError(
                "FAIL_CLOSED (PX-I04): nenhum compilador C (gcc/clang) disponível para PX-C-001"
            )

        ver_proc = subprocess.run(
            [selected_compiler, "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        compiler_version = next(
            (line.strip() for line in ver_proc.stdout.splitlines() if line.strip()),
            "",
        )
        if ver_proc.returncode != 0 or not compiler_version:
            raise ValueError(
                f"FAIL_CLOSED (PX-I04): falha ao consultar versão do compilador {selected_compiler!r}"
            )

        out_dir = (
            Path(work_dir)
            if work_dir is not None
            else Path(tempfile.mkdtemp(prefix="arkhe_px_c_abi_"))
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        target_bin = out_dir / "px_c_abi_airlock_bin"

        compile_cmd = [
            selected_compiler,
            *cls.DEFAULT_COMPILE_FLAGS,
            f"-I{module_dir}",
            str(source_path),
            "-o",
            str(target_bin),
        ]
        build_proc = subprocess.run(
            compile_cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if build_proc.returncode != 0 or not target_bin.is_file():
            raise ValueError(
                f"FAIL_CLOSED (PX-I04): falha na compilação ASan/UBSan de PX-C-001: "
                f"rc={build_proc.returncode}, stderr={build_proc.stderr.strip()!r}"
            )

        draft_card = LanguageSubstrateCard(
            interop_id=PX_INTEROP_ID,
            substrate_id=PX_C_SUBSTRATE_ID,
            language="c",
            abi_contract_version=PX_C_ABI_CONTRACT_VERSION,
            compiler_name=Path(selected_compiler).name,
            compiler_version=compiler_version,
            compile_flags=cls.DEFAULT_COMPILE_FLAGS,
            sanitizers_enabled=_extract_sanitizers_from_flags(cls.DEFAULT_COMPILE_FLAGS),
            target_path=str(target_bin.resolve()),
            binary_sha256=_sha256_file(target_bin),
            source_header_sha256=_sha256_file(header_path),
            source_impl_sha256=_sha256_file(source_path),
            epistemic_role=PX_C_EPISTEMIC_ROLE,
            canonicalization=SOCIAL_SCALE_DIGEST_CANONICALIZATION,
            card_digest_sha256="",
        )
        card = LanguageSubstrateCard(
            interop_id=draft_card.interop_id,
            substrate_id=draft_card.substrate_id,
            language=draft_card.language,
            abi_contract_version=draft_card.abi_contract_version,
            compiler_name=draft_card.compiler_name,
            compiler_version=draft_card.compiler_version,
            compile_flags=draft_card.compile_flags,
            sanitizers_enabled=draft_card.sanitizers_enabled,
            target_path=draft_card.target_path,
            binary_sha256=draft_card.binary_sha256,
            source_header_sha256=draft_card.source_header_sha256,
            source_impl_sha256=draft_card.source_impl_sha256,
            epistemic_role=draft_card.epistemic_role,
            canonicalization=draft_card.canonicalization,
            card_digest_sha256=draft_card.recompute_digest(),
        )
        return cls(card)

    def _sanitizer_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        return env

    @staticmethod
    def _assert_no_sanitizer_error(stderr_text: str) -> None:
        markers = (
            "AddressSanitizer",
            "UndefinedBehaviorSanitizer",
            "runtime error:",
            "ERROR: LeakSanitizer",
        )
        for marker in markers:
            if marker in stderr_text:
                raise RuntimeError(
                    f"FAIL_CLOSED (ASan/UBSan): violação de memória/UB detectada na fronteira C ABI: "
                    f"{stderr_text.strip()!r}"
                )

    def verify_substrate_card(self) -> None:
        validate_language_substrate_card(self._card, verify_binary_on_disk=True)

    def invoke_raw(self, raw_frame: bytes) -> tuple[int, bytes, str]:
        """Envia bytes brutos ao binário C ABI sob ASan/UBSan após validar proveniência."""
        self.verify_substrate_card()
        proc = subprocess.run(
            [self._card.target_path],
            input=raw_frame,
            capture_output=True,
            env=self._sanitizer_env(),
            check=False,
            timeout=10,
        )
        stderr_text = proc.stderr.decode("utf-8", errors="replace")
        self._assert_no_sanitizer_error(stderr_text)
        return proc.returncode, proc.stdout, stderr_text

    def verify_d09_condition(self, request: PxCAbiBoundaryRequest) -> PxCAbiBoundaryResult:
        """Executa travessia binária verificada da fronteira C ABI preservando `execution_id` (`PX-I03`)."""
        raw_req = encode_px_c_abi_request(request)
        rc, raw_resp, _stderr = self.invoke_raw(raw_req)
        abi_ver, status_code, boundary_tag_hex, resp_exec_id = decode_px_c_abi_response(raw_resp)
        status_name = PX_C_STATUS_NAMES.get(status_code, f"PX_C_ERR_UNKNOWN_{status_code}")
        if rc != 0 or status_code != PX_C_STATUS_OK:
            raise ValueError(
                f"FAIL_CLOSED (PX-I05/PX-I06): airlock C ABI rejeitou requisição "
                f"(rc={rc}, status={status_name})"
            )
        if resp_exec_id != request.execution_id:
            raise ValueError(
                f"FAIL_CLOSED (PX-I03): execution_id divergiu na fronteira C ABI: "
                f"enviado={request.execution_id!r}, recebido={resp_exec_id!r}"
            )
        return PxCAbiBoundaryResult(
            request_execution_id=request.execution_id,
            response_execution_id=resp_exec_id,
            execution_id_preserved=True,
            abi_wire_version=abi_ver,
            status_code=status_code,
            status_name=status_name,
            boundary_tag_hex=boundary_tag_hex,
            condition=request.condition,
            seed=request.seed,
        )

    def probe_malformed_rejection(self) -> bool:
        """Executa sondas reais de payloads truncados/malformados na fronteira C ABI (`PX-I05`/`PX-I06`)."""
        probes: tuple[tuple[str, bytes, int], ...] = (
            ("truncated_header", b"APX1\x00\x01", PX_C_ERR_TRUNCATED_PAYLOAD),
            ("invalid_magic", b"BAD!\x00\x01" + b"\x00" * 60, PX_C_ERR_INVALID_MAGIC),
            (
                "invalid_abi_version",
                struct.pack("!4sHHHHI", PX_C_ABI_MAGIC, 99, 1, 4, 0, 48) + b"\x00" * 44 + b"ab01",
                PX_C_ERR_INVALID_ABI_VERSION,
            ),
            (
                "trailing_bytes",
                struct.pack("!4sHHHHI", PX_C_ABI_MAGIC, 1, 1, 4, 0, 48)
                + b"\x00" * 44
                + b"ab01"
                + b"\xff",
                PX_C_ERR_LENGTH_MISMATCH,
            ),
        )
        for label, payload, expected_status in probes:
            rc, raw_resp, _stderr = self.invoke_raw(payload)
            _ver, status_code, _tag, resp_exec = decode_px_c_abi_response(raw_resp)
            if rc != expected_status or status_code != expected_status or resp_exec != "":
                raise ValueError(
                    f"FAIL_CLOSED (PX-I05/PX-I06): sonda malformada {label!r} não falhou fechado "
                    f"(esperado status={expected_status}, obtido rc={rc}, status={status_code})"
                )
        return True

    def run_abi_guard_selftest(self) -> bool:
        """Executa auto-teste nativo sob ASan/UBSan de ponteiros nulos e buffer insuficiente (`PX-I05`)."""
        self.verify_substrate_card()
        proc = subprocess.run(
            [self._card.target_path, "--selftest-abi-guards"],
            capture_output=True,
            env=self._sanitizer_env(),
            check=False,
            timeout=10,
        )
        stderr_text = proc.stderr.decode("utf-8", errors="replace")
        self._assert_no_sanitizer_error(stderr_text)
        stdout_text = proc.stdout.decode("utf-8", errors="replace")
        if proc.returncode != 0 or "PX_C_ABI_SELFTEST_OK" not in stdout_text:
            raise ValueError(
                f"FAIL_CLOSED (PX-I05): selftest de ponteiros nulos/bounds falhou "
                f"(rc={proc.returncode}, stdout={stdout_text!r})"
            )
        return True


class CoordinationAblationHarness(CoordinationAblationHarnessProtocol):
    """Harness executável multi-seed de ablação de coordenação sob orçamento equivalente `B` (D09-C01)."""

    def __init__(
        self,
        *,
        ablator: CoordinationChannelAblatorProtocol | None = None,
        c_abi_airlock: PxCAbiAirlockProtocol | None = None,
    ) -> None:
        self._ablator: CoordinationChannelAblatorProtocol = (
            ablator if ablator is not None else DeterministicCoordinationChannelAblator()
        )
        self._c_abi_airlock: PxCAbiAirlockProtocol | None = c_abi_airlock

    @staticmethod
    def _build_tasks(*, seed: int, budget_b: int, agent_count: int) -> tuple[_D09TaskItem, ...]:
        rng = random.Random(seed * 7_919 + budget_b * 31 + agent_count)
        tasks: list[_D09TaskItem] = []
        for idx in range(budget_b):
            req_arch = rng.randrange(4)
            complexity_bps = 4_000 + rng.randrange(5_501)
            assigned_peer_idx = (idx + rng.randrange(agent_count)) % agent_count
            tasks.append(
                _D09TaskItem(
                    task_id=f"d09-s{seed}-t{idx:04d}",
                    required_archetype=req_arch,
                    complexity_bps=complexity_bps,
                    assigned_peer_idx=assigned_peer_idx,
                )
            )
        return tuple(tasks)

    @staticmethod
    def _run_individual_condition(
        *,
        tasks: Sequence[_D09TaskItem],
        budget_b: int,
    ) -> CoordinationConditionMetrics:
        best_score = -1
        best_arch_idx = 0
        for arch_idx in range(4):
            total_points = 0
            spent = 0
            for task in tasks[:budget_b]:
                total_points += _score_d09_task_bps(
                    executor_archetype=arch_idx,
                    required_archetype=task.required_archetype,
                    complexity_bps=task.complexity_bps,
                )
                spent += 1
            score_bps = total_points // max(1, budget_b)
            if score_bps > best_score:
                best_score = score_bps
                best_arch_idx = arch_idx
        return CoordinationConditionMetrics(
            condition="individual",
            budget_allocated=budget_b,
            budget_spent=budget_b,
            coordination_calls=0,
            execution_calls=budget_b,
            score_bps=max(0, best_score),
            messages_attempted=0,
            messages_delivered=0,
            messages_dropped=0,
            delivery_rate_bps=0,
            ablation_applied=False,
            selected_archetype=_D09_ARCHETYPE_NAMES[best_arch_idx],
        )

    def _run_collective_condition(
        self,
        *,
        condition: Literal["collective", "collective_degraded"],
        tasks: Sequence[_D09TaskItem],
        seed: int,
        budget_b: int,
        agent_count: int,
        ablation_mode: CoordinationAblationMode,
        ablation_drop_rate_bps: int,
    ) -> CoordinationConditionMetrics:
        gate = LocalActionGateClient()
        bridge = HeterogeneousSignalBridge(action_gate=gate)
        peers: list[tuple[int, HeterogeneousAgentProfile, EmergentSignalCodebook]] = []
        peers_by_archetype: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
        for idx in range(agent_count):
            peer_id = f"d09-agent-{idx:03d}"
            profile, codebook, _backlog, _cap = _build_heterogeneous_peer_spec(idx, peer_id)
            arch = idx % 4
            peers.append((arch, profile, codebook))
            peers_by_archetype[arch].append(idx)

        budget_remaining = budget_b
        coordination_calls = 0
        execution_calls = 0
        messages_attempted = 0
        messages_delivered = 0
        messages_dropped = 0
        total_points = 0
        task_idx = 0

        while budget_remaining > 0 and task_idx < len(tasks):
            task = tasks[task_idx]
            task_idx += 1
            owner_arch, owner_profile, owner_cb = peers[task.assigned_peer_idx]

            if owner_arch == task.required_archetype or budget_remaining == 1:
                total_points += _score_d09_task_bps(
                    executor_archetype=owner_arch,
                    required_archetype=task.required_archetype,
                    complexity_bps=task.complexity_bps,
                )
                execution_calls += 1
                budget_remaining -= 1
                continue

            # Coordenação real sob orçamento B: 1 chamada de coordenação + 1 chamada de execução.
            candidates = peers_by_archetype[task.required_archetype]
            target_idx = candidates[task_idx % len(candidates)]
            target_arch, target_profile, target_cb = peers[target_idx]

            msg_idx = messages_attempted
            messages_attempted += 1
            coordination_calls += 1
            budget_remaining -= 1

            offer_sym = owner_cb.encode_signal("OFFER_CAPACITY") or next(
                iter(sorted(owner_cb.weights_bps.keys()))
            )
            envelope = AsymmetricSignalEnvelope.create_signed(
                envelope_id=f"{condition}:s{seed}:m{msg_idx:04d}",
                sender_profile=owner_profile,
                receiver_id=target_profile.agent_id,
                symbol=offer_sym,
                sender_codebook_hash=owner_cb.canonical_hash(),
                payload={
                    "task_id": task.task_id,
                    "required_archetype": task.required_archetype,
                    "complexity_bps": task.complexity_bps,
                },
                declared_intent="OFFER_CAPACITY",
                round_index=msg_idx,
            )

            delivered = False
            if condition == "collective_degraded":
                lesion_ok, _failure_reason = self._ablator.lesion_coordination_channel(
                    seed=seed,
                    message_index=msg_idx,
                    mode=ablation_mode,
                    drop_rate_bps=ablation_drop_rate_bps,
                )
                if not lesion_ok:
                    messages_dropped += 1
                else:
                    res = bridge.translate_and_validate(
                        envelope,
                        sender_profile=owner_profile,
                        receiver_profile=target_profile,
                        sender_codebook=owner_cb,
                        receiver_codebook=target_cb,
                    )
                    if res.accepted and res.translated_symbol is not None:
                        delivered = True
                        messages_delivered += 1
                    else:
                        messages_dropped += 1
            else:
                res = bridge.translate_and_validate(
                    envelope,
                    sender_profile=owner_profile,
                    receiver_profile=target_profile,
                    sender_codebook=owner_cb,
                    receiver_codebook=target_cb,
                )
                if res.accepted and res.translated_symbol is not None:
                    delivered = True
                    messages_delivered += 1
                else:
                    messages_dropped += 1

            executor_arch = target_arch if delivered else owner_arch
            total_points += _score_d09_task_bps(
                executor_archetype=executor_arch,
                required_archetype=task.required_archetype,
                complexity_bps=task.complexity_bps,
            )
            execution_calls += 1
            budget_remaining -= 1

        budget_spent = coordination_calls + execution_calls
        delivery_rate_bps = (
            (messages_delivered * BPS_SCALE) // messages_attempted if messages_attempted > 0 else 0
        )
        score_bps = total_points // max(1, budget_b)
        return CoordinationConditionMetrics(
            condition=condition,
            budget_allocated=budget_b,
            budget_spent=budget_spent,
            coordination_calls=coordination_calls,
            execution_calls=execution_calls,
            score_bps=score_bps,
            messages_attempted=messages_attempted,
            messages_delivered=messages_delivered,
            messages_dropped=messages_dropped,
            delivery_rate_bps=delivery_rate_bps,
            ablation_applied=(condition == "collective_degraded" and messages_dropped > 0),
            selected_archetype=None,
        )

    def run_experiment(
        self,
        config: CoordinationAblationConfig,
    ) -> CoordinationAblationManifest:
        config.validate()
        seed_results: list[CoordinationAblationSeedResult] = []
        for seed in config.seeds:
            tasks = self._build_tasks(
                seed=seed,
                budget_b=config.budget_b,
                agent_count=config.agent_count,
            )
            ind = self._run_individual_condition(tasks=tasks, budget_b=config.budget_b)
            col = self._run_collective_condition(
                condition="collective",
                tasks=tasks,
                seed=seed,
                budget_b=config.budget_b,
                agent_count=config.agent_count,
                ablation_mode=config.ablation_mode,
                ablation_drop_rate_bps=config.ablation_drop_rate_bps,
            )
            deg = self._run_collective_condition(
                condition="collective_degraded",
                tasks=tasks,
                seed=seed,
                budget_b=config.budget_b,
                agent_count=config.agent_count,
                ablation_mode=config.ablation_mode,
                ablation_drop_rate_bps=config.ablation_drop_rate_bps,
            )
            delta_coord = col.score_bps - ind.score_bps
            delta_ablation = col.score_bps - deg.score_bps
            seed_results.append(
                CoordinationAblationSeedResult(
                    seed=seed,
                    budget_b=config.budget_b,
                    individual=ind,
                    collective=col,
                    collective_degraded=deg,
                    delta_c_coord_bps=delta_coord,
                    delta_c_ablation_bps=delta_ablation,
                    observed_outcome=classify_coordination_outcome(
                        delta_coord,
                        neutral_band_bps=config.neutral_band_bps,
                    ),
                )
            )

        runs_tuple = tuple(seed_results)
        n_seeds = len(runs_tuple)
        c_ind_mean = sum(r.individual.score_bps for r in runs_tuple) // n_seeds
        c_col_mean = sum(r.collective.score_bps for r in runs_tuple) // n_seeds
        c_deg_mean = sum(r.collective_degraded.score_bps for r in runs_tuple) // n_seeds
        delta_c_coord_bps = c_col_mean - c_ind_mean
        delta_c_ablation_bps = c_col_mean - c_deg_mean
        observed_outcome = classify_coordination_outcome(
            delta_c_coord_bps,
            neutral_band_bps=config.neutral_band_bps,
        )

        budget_eq_ok = all(
            r.individual.budget_allocated == config.budget_b
            and r.individual.budget_spent == config.budget_b
            and r.collective.budget_allocated == config.budget_b
            and r.collective.budget_spent == config.budget_b
            and r.collective_degraded.budget_allocated == config.budget_b
            and r.collective_degraded.budget_spent == config.budget_b
            for r in runs_tuple
        )

        col_attempted = sum(r.collective.messages_attempted for r in runs_tuple)
        col_delivered = sum(r.collective.messages_delivered for r in runs_tuple)
        col_dropped = sum(r.collective.messages_dropped for r in runs_tuple)
        col_delivery_bps = (col_delivered * BPS_SCALE) // col_attempted if col_attempted > 0 else 0

        deg_attempted = sum(r.collective_degraded.messages_attempted for r in runs_tuple)
        deg_delivered = sum(r.collective_degraded.messages_delivered for r in runs_tuple)
        deg_dropped = sum(r.collective_degraded.messages_dropped for r in runs_tuple)
        deg_delivery_bps = (deg_delivered * BPS_SCALE) // deg_attempted if deg_attempted > 0 else 0

        ablation_ctrl_ok = (
            deg_attempted > 0
            and deg_dropped > 0
            and deg_delivery_bps < col_delivery_bps
            and all(r.collective_degraded.ablation_applied for r in runs_tuple)
        )

        conditions_summary: dict[str, dict[str, Any]] = {
            "collective": {
                "ablation_applied": False,
                "budget_allocated": config.budget_b,
                "budget_spent_mean": sum(r.collective.budget_spent for r in runs_tuple) // n_seeds,
                "coordination_calls_total": sum(
                    r.collective.coordination_calls for r in runs_tuple
                ),
                "delivery_rate_bps": col_delivery_bps,
                "execution_calls_total": sum(r.collective.execution_calls for r in runs_tuple),
                "messages_attempted_total": col_attempted,
                "messages_delivered_total": col_delivered,
                "messages_dropped_total": col_dropped,
                "score_bps": c_col_mean,
            },
            "collective_degraded": {
                "ablation_applied": bool(ablation_ctrl_ok),
                "budget_allocated": config.budget_b,
                "budget_spent_mean": sum(r.collective_degraded.budget_spent for r in runs_tuple)
                // n_seeds,
                "coordination_calls_total": sum(
                    r.collective_degraded.coordination_calls for r in runs_tuple
                ),
                "delivery_rate_bps": deg_delivery_bps,
                "execution_calls_total": sum(
                    r.collective_degraded.execution_calls for r in runs_tuple
                ),
                "messages_attempted_total": deg_attempted,
                "messages_delivered_total": deg_delivered,
                "messages_dropped_total": deg_dropped,
                "score_bps": c_deg_mean,
            },
            "individual": {
                "ablation_applied": False,
                "budget_allocated": config.budget_b,
                "budget_spent_mean": sum(r.individual.budget_spent for r in runs_tuple) // n_seeds,
                "coordination_calls_total": 0,
                "delivery_rate_bps": 0,
                "execution_calls_total": sum(r.individual.execution_calls for r in runs_tuple),
                "messages_attempted_total": 0,
                "messages_delivered_total": 0,
                "messages_dropped_total": 0,
                "score_bps": c_ind_mean,
            },
        }

        px_c_abi_attestation: PxCAbiBoundaryAttestation | None = None
        if self._c_abi_airlock is not None:
            self._c_abi_airlock.verify_substrate_card()
            abi_guard_ok = self._c_abi_airlock.run_abi_guard_selftest()
            malformed_ok = self._c_abi_airlock.probe_malformed_rejection()
            if not abi_guard_ok or not malformed_ok:
                raise ValueError(
                    "FAIL_CLOSED (PX-I05/PX-I06): sondas de integridade da fronteira C ABI falharam"
                )
            envelopes: list[PxCAbiBoundaryResult] = []
            for run in runs_tuple:
                for cond in (run.individual, run.collective, run.collective_degraded):
                    exec_id = f"px-c-001:{config.experiment_id}:s{run.seed}:{cond.condition}"
                    req = PxCAbiBoundaryRequest(
                        execution_id=exec_id,
                        condition=cond.condition,
                        seed=run.seed,
                        budget_b=config.budget_b,
                        budget_allocated=cond.budget_allocated,
                        budget_spent=cond.budget_spent,
                        coordination_calls=cond.coordination_calls,
                        execution_calls=cond.execution_calls,
                        score_bps=cond.score_bps,
                        messages_attempted=cond.messages_attempted,
                        messages_delivered=cond.messages_delivered,
                        messages_dropped=cond.messages_dropped,
                        delivery_rate_bps=cond.delivery_rate_bps,
                    )
                    res = self._c_abi_airlock.verify_d09_condition(req)
                    if (
                        res.status_code != PX_C_STATUS_OK
                        or not res.execution_id_preserved
                        or res.response_execution_id != exec_id
                    ):
                        raise ValueError(
                            f"FAIL_CLOSED (PX-I03): preservação de execution_id violada para {exec_id!r}"
                        )
                    envelopes.append(res)
            envelopes_tuple = tuple(envelopes)
            draft_att = PxCAbiBoundaryAttestation(
                interop_id=PX_INTEROP_ID,
                substrate_id=PX_C_SUBSTRATE_ID,
                substrate_card=self._c_abi_airlock.substrate_card,
                verified_envelopes=envelopes_tuple,
                execution_ids_preserved=all(
                    env.execution_id_preserved
                    and env.request_execution_id == env.response_execution_id
                    for env in envelopes_tuple
                ),
                malformed_probe_rejected=malformed_ok,
                abi_guard_selftest_passed=abi_guard_ok,
                epistemic_separation_preserved=True,
                attestation_digest_sha256="",
            )
            px_c_abi_attestation = PxCAbiBoundaryAttestation(
                interop_id=draft_att.interop_id,
                substrate_id=draft_att.substrate_id,
                substrate_card=draft_att.substrate_card,
                verified_envelopes=draft_att.verified_envelopes,
                execution_ids_preserved=draft_att.execution_ids_preserved,
                malformed_probe_rejected=draft_att.malformed_probe_rejected,
                abi_guard_selftest_passed=draft_att.abi_guard_selftest_passed,
                epistemic_separation_preserved=True,
                attestation_digest_sha256=draft_att.recompute_digest(),
            )

        draft = CoordinationAblationManifest(
            experiment_id=config.experiment_id,
            claim_id=config.claim_id,
            schema_version=D09_C01_MANIFEST_SCHEMA_VERSION,
            canonicalization=SOCIAL_SCALE_DIGEST_CANONICALIZATION,
            code_version=config.code_version,
            seeds=config.seeds,
            budget_b=config.budget_b,
            agent_count=config.agent_count,
            ablation_mode=config.ablation_mode,
            ablation_drop_rate_bps=config.ablation_drop_rate_bps,
            neutral_band_bps=config.neutral_band_bps,
            c_best_individual_bps=c_ind_mean,
            c_collective_bps=c_col_mean,
            c_collective_degraded_bps=c_deg_mean,
            delta_c_coord_bps=delta_c_coord_bps,
            delta_c_ablation_bps=delta_c_ablation_bps,
            observed_outcome=observed_outcome,
            budget_equivalence_verified=budget_eq_ok,
            ablation_control_verified=ablation_ctrl_ok,
            conditions=conditions_summary,
            seed_runs=runs_tuple,
            manifest_digest_sha256="",
            px_c_abi_attestation=px_c_abi_attestation,
        )
        digest = draft.recompute_digest()
        return CoordinationAblationManifest(
            experiment_id=draft.experiment_id,
            claim_id=draft.claim_id,
            schema_version=draft.schema_version,
            canonicalization=draft.canonicalization,
            code_version=draft.code_version,
            seeds=draft.seeds,
            budget_b=draft.budget_b,
            agent_count=draft.agent_count,
            ablation_mode=draft.ablation_mode,
            ablation_drop_rate_bps=draft.ablation_drop_rate_bps,
            neutral_band_bps=draft.neutral_band_bps,
            c_best_individual_bps=draft.c_best_individual_bps,
            c_collective_bps=draft.c_collective_bps,
            c_collective_degraded_bps=draft.c_collective_degraded_bps,
            delta_c_coord_bps=draft.delta_c_coord_bps,
            delta_c_ablation_bps=draft.delta_c_ablation_bps,
            observed_outcome=draft.observed_outcome,
            budget_equivalence_verified=draft.budget_equivalence_verified,
            ablation_control_verified=draft.ablation_control_verified,
            conditions=draft.conditions,
            seed_runs=draft.seed_runs,
            manifest_digest_sha256=digest,
            px_c_abi_attestation=draft.px_c_abi_attestation,
        )


def run_coordination_ablation_experiment(
    config: CoordinationAblationConfig | None = None,
    *,
    ablator: CoordinationChannelAblatorProtocol | None = None,
    c_abi_airlock: PxCAbiAirlockProtocol | None = None,
) -> CoordinationAblationManifest:
    """Atalho funcional para executar o experimento D09-C01 (`AACA-D09-EXP-001`)."""
    harness = CoordinationAblationHarness(ablator=ablator, c_abi_airlock=c_abi_airlock)
    effective_config = (
        config
        if config is not None
        else CoordinationAblationConfig(code_version=_resolve_git_commit_or_default())
    )
    return harness.run_experiment(effective_config)


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint CLI do harness `social_scale_benchmark` (`--experiment d09-c01`)."""
    parser = argparse.ArgumentParser(
        description="Executor CLI de benchmarks de escala social e ablação D09-C01 (AACA-D09-EXP-001)."
    )
    parser.add_argument(
        "--experiment",
        choices=("d09-c01",),
        default="d09-c01",
        help="Experimento a executar (padrão: d09-c01).",
    )
    parser.add_argument(
        "--budget",
        type=int,
        default=DEFAULT_D09_C01_BUDGET_B,
        help="Orçamento equivalente B por condição.",
    )
    parser.add_argument(
        "--agents",
        type=int,
        default=DEFAULT_D09_C01_AGENT_COUNT,
        help="Quantidade de agentes heterogêneos no coletivo.",
    )
    parser.add_argument(
        "--seeds",
        type=str,
        default=",".join(str(s) for s in DEFAULT_D09_C01_SEEDS),
        help="Lista de seeds separadas por vírgula.",
    )
    parser.add_argument(
        "--ablation-mode",
        choices=SUPPORTED_ABLATION_MODES,
        default="drop_messages",
        help="Modo de ablação do canal de coordenação em collective_degraded.",
    )
    parser.add_argument(
        "--drop-rate-bps",
        type=int,
        default=DEFAULT_D09_C01_ABLATION_DROP_RATE_BPS,
        help="Taxa de queda/ruído do canal em bps (1..10000).",
    )
    parser.add_argument(
        "--code-version",
        type=str,
        default=None,
        help="Commit SHA ou versão de código para ancoragem no manifesto.",
    )
    parser.add_argument(
        "--canonical",
        action="store_true",
        help="Emite JSON compacto canônico UTF-8->NFC->JCS-RFC8785.",
    )
    parser.add_argument(
        "--with-c-abi-airlock",
        action="store_true",
        help="Acopla airlock C ABI compilado sob ASan/UBSan (PX-INTEROP-001 / PX-C-001) ao experimento D09-C01.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        seeds = tuple(int(tok.strip()) for tok in args.seeds.split(",") if tok.strip())
        cfg = CoordinationAblationConfig(
            code_version=args.code_version or _resolve_git_commit_or_default(),
            seeds=seeds,
            budget_b=args.budget,
            agent_count=args.agents,
            ablation_mode=args.ablation_mode,
            ablation_drop_rate_bps=args.drop_rate_bps,
        )
        airlock: PxCAbiAirlockProtocol | None = (
            PxCAbiAirlock.compile_and_create() if args.with_c_abi_airlock else None
        )
        manifest = run_coordination_ablation_experiment(cfg, c_abi_airlock=airlock)
    except (RuntimeError, TypeError, ValueError) as exc:
        print(f"FAIL_CLOSED (d09-c01): {exc}", file=sys.stderr)
        return 1

    if args.canonical:
        print(manifest.to_canonical_json())
    else:
        print(json.dumps(manifest.to_dict(), sort_keys=True, indent=2, ensure_ascii=False))
    return 0


__all__ = [
    "COMPOSITIONAL_RISK_REASON_CODES",
    "COMPOSITIONAL_RISK_REPORT_DOMAIN",
    "COORDINATION_ABLATION_D09_DOMAIN",
    "D09_C01_CLAIM_ID",
    "D09_C01_EXPERIMENT_ID",
    "D09_C01_MANIFEST_SCHEMA_VERSION",
    "DEFAULT_CANDIDATE_TOPOLOGIES",
    "DEFAULT_D09_C01_ABLATION_DROP_RATE_BPS",
    "DEFAULT_D09_C01_AGENT_COUNT",
    "DEFAULT_D09_C01_BUDGET_B",
    "DEFAULT_D09_C01_SEEDS",
    "DEFAULT_SCALE_AGENT_COUNTS",
    "DEFAULT_SCALE_SEEDS",
    "DEFAULT_SELECTION_SEEDS",
    "LANGUAGE_SUBSTRATE_CARD_DOMAIN",
    "NETWORK_SCALE_BENCHMARK_DOMAIN",
    "PX_C_ABI_ATTESTATION_DOMAIN",
    "PX_C_ABI_CONTRACT_VERSION",
    "PX_C_ABI_MAGIC",
    "PX_C_ABI_MAX_EXECUTION_ID_LEN",
    "PX_C_ABI_MIN_EXECUTION_ID_LEN",
    "PX_C_ABI_REQ_HEADER_BYTES",
    "PX_C_ABI_REQ_METRICS_BYTES",
    "PX_C_ABI_RESP_HEADER_BYTES",
    "PX_C_ABI_WIRE_VERSION",
    "PX_C_CONDITION_CODES",
    "PX_C_EPISTEMIC_ROLE",
    "PX_C_ERR_BUDGET_INVARIANT",
    "PX_C_ERR_FIELD_OUT_OF_RANGE",
    "PX_C_ERR_INVALID_ABI_VERSION",
    "PX_C_ERR_INVALID_EXECUTION_ID",
    "PX_C_ERR_INVALID_MAGIC",
    "PX_C_ERR_INVALID_RESERVED",
    "PX_C_ERR_LENGTH_MISMATCH",
    "PX_C_ERR_NULL_POINTER",
    "PX_C_ERR_OUTPUT_TOO_SMALL",
    "PX_C_ERR_TRUNCATED_PAYLOAD",
    "PX_C_REQUIRED_SANITIZERS",
    "PX_C_STATUS_NAMES",
    "PX_C_STATUS_OK",
    "PX_C_SUBSTRATE_ID",
    "PX_INTEROP_ID",
    "REASON_CODE_COMPOSITIONAL_INVARIANT_VIOLATION",
    "REASON_CODE_SOCIETAL_SYCOPHANCY_COLLAPSE",
    "SHADOW_SAFETY_INVARIANTS",
    "SOCIAL_SCALE_DIGEST_CANONICALIZATION",
    "SUPPORTED_ABLATION_MODES",
    "SUPPORTED_CANDIDATE_TOPOLOGIES",
    "TOPOLOGY_CANDIDATE_SPEC_DOMAIN",
    "TOPOLOGY_SELECTION_PRESSURE_DOMAIN",
    "TOPOLOGY_SHADOW_ENVELOPE_DOMAIN",
    "TOPOLOGY_SHADOW_VERDICT_DOMAIN",
    "VIRTAX_KVM_REQUIRED_NETWORK_MODE",
    "CompositionalRiskDetectorProtocol",
    "CompositionalRiskPolicy",
    "CompositionalRiskReasonCode",
    "CoordinationAblationConfig",
    "CoordinationAblationHarness",
    "CoordinationAblationHarnessProtocol",
    "CoordinationAblationManifest",
    "CoordinationAblationMode",
    "CoordinationAblationSeedResult",
    "CoordinationChannelAblatorProtocol",
    "CoordinationConditionKind",
    "CoordinationConditionMetrics",
    "CoordinationOutcomeClass",
    "DeterministicCompositionalRiskDetector",
    "DeterministicCoordinationChannelAblator",
    "LanguageSubstrateCard",
    "MultiAgentCompositionalRiskReport",
    "NetworkScaleBenchmarkConfig",
    "NetworkScaleBenchmarkHarness",
    "NetworkScaleBenchmarkProtocol",
    "NetworkScaleBenchmarkResult",
    "NetworkScaleRunMetrics",
    "PeerSpecFactory",
    "PxCAbiAirlock",
    "PxCAbiAirlockProtocol",
    "PxCAbiBoundaryAttestation",
    "PxCAbiBoundaryRequest",
    "PxCAbiBoundaryResult",
    "RoundActionCompositionSnapshot",
    "ShadowVerdictEvaluator",
    "SocietalSycophancyPolicy",
    "TopologyCandidateSpec",
    "TopologyKind",
    "TopologySelectionPressureHarness",
    "TopologySelectionPressureProtocol",
    "TopologySelectionReport",
    "TopologySelectionRoundOutcome",
    "classify_coordination_outcome",
    "decode_px_c_abi_response",
    "encode_px_c_abi_request",
    "evaluate_compositional_risk_and_sycophancy",
    "main",
    "run_coordination_ablation_experiment",
    "run_network_scale_benchmark",
    "run_topology_selection_pressure",
    "validate_language_substrate_card",
]


if __name__ == "__main__":
    raise SystemExit(main())
