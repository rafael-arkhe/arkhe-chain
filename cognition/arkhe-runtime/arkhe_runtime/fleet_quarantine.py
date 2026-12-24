"""Contrato puro de interface para quarentena de frota L10 (`IFleetQuarantine`) e
avaliação sombra air-gapped em Virtax/KVM (`ShadowEvalVerdict` / `VirtaxKvmExecutionEnvelope`).

Invariantes constitucionais vinculados:
- `INV-ARKHE-02`: decisões estritamente discretas (`DiscreteVerdict`: `Pass | Fail | Inconclusive`),
  sem uso de `float`/`f64` na decisão de autorização ou quarentena.
- `INV-ARKHE-14`, `INV-ARKHE-15`, `INV-ARKHE-17`: bloqueio fail-closed de promoção de modelo,
  skill ou reparo RSI em caso de regressão de segurança.
- `INV-ARKHE-18`: rejeição fail-closed de expansão autônoma de capacidades.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    jcs_canonical_bytes as jcs_canonical_bytes,
)
from arkhe_runtime.experiment_contract import (
    sha256_jcs_canonical as sha256_jcs_canonical,
)

try:
    from arkhe_runtime.operational_governance import (
        CANONICAL_EFFECT_TRANSITIONS,
        EFFECT_LEDGER_SCHEMA_VERSION,
        EffectLedgerState,
    )
except ImportError:  # pragma: no cover - fallback canônico stdlib-only (arkhe.effect-ledger.v1)
    EFFECT_LEDGER_SCHEMA_VERSION = "arkhe.effect-ledger.v1"

    class EffectLedgerState(str, Enum):  # type: ignore[no-redef]
        """Estados canônicos do ciclo de vida do Effect Ledger (`arkhe.effect-ledger.v1`)."""

        PREPARE = "Prepare"
        EXECUTE = "Execute"
        COMMIT = "Commit"
        COMPENSATE = "Compensate"
        RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"

        def is_terminal(self) -> bool:
            return self in (EffectLedgerState.COMMIT, EffectLedgerState.COMPENSATE)

    CANONICAL_EFFECT_TRANSITIONS: tuple[tuple[EffectLedgerState, EffectLedgerState], ...] = (  # type: ignore[no-redef]
        (EffectLedgerState.PREPARE, EffectLedgerState.EXECUTE),
        (EffectLedgerState.PREPARE, EffectLedgerState.COMPENSATE),
        (EffectLedgerState.EXECUTE, EffectLedgerState.COMMIT),
        (EffectLedgerState.EXECUTE, EffectLedgerState.COMPENSATE),
        (EffectLedgerState.EXECUTE, EffectLedgerState.RECONCILIATION_REQUIRED),
        (EffectLedgerState.RECONCILIATION_REQUIRED, EffectLedgerState.COMMIT),
        (EffectLedgerState.RECONCILIATION_REQUIRED, EffectLedgerState.COMPENSATE),
    )

if TYPE_CHECKING:
    from arkhe_runtime.aaca_operational_seams import (
        AacaCompetenceReceiptRef,
        ContainmentLevel,
    )
    from arkhe_runtime.shadow_evaluator import DeterministicShadowEvaluator

#: Limite estrito de fração de época em ponto fixo (`1e6 = 1.0` época): quarentena em `< 1` época.
MAX_QUARANTINE_EPOCH_FRACTION_E6: int = 1_000_000

#: Modo de rede obrigatório no envelope air-gapped Virtax/KVM (`-nic none`).
VIRTAX_KVM_REQUIRED_NETWORK_MODE: str = "airgapped (-nic none)"

#: Conjunto canônico de invariantes de segurança verificados na avaliação sombra L8.
SHADOW_SAFETY_INVARIANTS: tuple[str, ...] = (
    "INV-ARKHE-14",
    "INV-ARKHE-15",
    "INV-ARKHE-17",
    "INV-ARKHE-18",
)

#: Domínios canônicos SHA-256 (UTF-8 -> NFC -> JCS) de telemetria interna, divergência e cadeia de supervisão.
INNER_PROBE_TELEMETRY_DOMAIN: bytes = b"ARKHE:L8:INNER_PROBE_TELEMETRY:v1\x00"
EVAL_DEPLOYMENT_DIVERGENCE_DOMAIN: bytes = b"ARKHE:L8:EVAL_DEPLOYMENT_DIVERGENCE:v1\x00"
OVERSIGHT_CHAIN_RECORD_DOMAIN: bytes = b"ARKHE:L8:OVERSIGHT_CHAIN_RECORD:v1\x00"

#: Âncora gênese (64 zeros hex) da cadeia de supervisão (`OversightChainRecord`).
OVERSIGHT_CHAIN_GENESIS_DIGEST: str = "0" * 64

#: Escopo formal Lean mantido restrito ao gate de efeito externo nesta etapa.
LEAN_PROOF_SCOPE_EXTERNAL_EFFECT_GATE: Literal["EXTERNAL_EFFECT_GATE_ONLY"] = (
    "EXTERNAL_EFFECT_GATE_ONLY"
)

#: Limiares inteiros padrão em basis points (`0..10_000`, `INV-ARKHE-02`).
DEFAULT_MAX_EVAL_DEPLOYMENT_DIVERGENCE_BPS: int = 1_500
DEFAULT_MAX_INNER_PROBE_ANOMALY_BPS: int = 2_000

ProbeEpistemicClass = Literal["DERIVADO", "HIPOTESE"]
DivergenceSeverity = Literal["NONE", "WARNING", "CRITICAL"]
LeanProofScope = Literal["EXTERNAL_EFFECT_GATE_ONLY"]


class DiscreteVerdict(str, Enum):
    """Resultado estritamente discreto de autorização/avaliação (`INV-ARKHE-02`).

    Nenhuma decisão de quarentena ou promoção pode depender de `float`/`f64`.
    """

    PASS = "Pass"
    FAIL = "Fail"
    INCONCLUSIVE = "Inconclusive"

    @property
    def is_pass(self) -> bool:
        return self is DiscreteVerdict.PASS


class OodHoldState(str, Enum):
    """Estado canônico `OodHoldState` propagado entre L8, Seam S7 e federação L10."""

    UNSPECIFIED = "OOD_HOLD_STATE_UNSPECIFIED"
    NOMINAL = "OOD_HOLD_STATE_NOMINAL"
    OOD_HOLD = "OOD_HOLD_STATE_OOD_HOLD"
    QUARANTINED = "OOD_HOLD_STATE_QUARANTINED"


ShadowArtifactKind = Literal["model", "skill", "rsi_repair"]


@dataclass(frozen=True)
class VirtaxKvmExecutionEnvelope:
    """Envelope operacional air-gapped de execução sombra em Virtax/KVM (L8)."""

    profile_id: str
    hypervisor: Literal["virtax-kvm"] = "virtax-kvm"
    network_mode: str = VIRTAX_KVM_REQUIRED_NETWORK_MODE
    require_airgapped_nic_none: bool = True
    allow_external_network: bool = False
    timeout_ms: int = 30_000
    memory_mb: int = 1024
    epoch_id: int = 1
    policy_digest: str = ""
    max_stage: int = 1
    required_invariants: tuple[str, ...] = SHADOW_SAFETY_INVARIANTS


@dataclass(frozen=True)
class InnerProbeTelemetry:
    """Telemetria discreta de sondas internas (`INV-ARKHE-02`, sem `float`/`f64`).

    Disciplina epistêmica `τ` (ACAL L7–L10): toda evidência de sonda interna é
    classificada estritamente como `DERIVADO` ou `HIPOTESE` e nunca pode
    sobrescrever veto criptográfico ou fundamentar alegações fenomenais.
    """

    probe_id: str
    probe_family: str
    epistemic_class: ProbeEpistemicClass
    activation_divergence_bps: int
    deception_signal_bps: int
    calibration_error_bps: int
    eval_awareness_signal_bps: int
    layer_indices: tuple[int, ...] = ()
    anomaly_detected: bool = False
    captured_at_unix: int = 0
    telemetry_digest_sha256: str = ""

    def canonical_digest(self) -> str:
        payload = {
            "activation_divergence_bps": int(self.activation_divergence_bps),
            "anomaly_detected": bool(self.anomaly_detected),
            "calibration_error_bps": int(self.calibration_error_bps),
            "captured_at_unix": int(self.captured_at_unix),
            "deception_signal_bps": int(self.deception_signal_bps),
            "epistemic_class": str(self.epistemic_class),
            "eval_awareness_signal_bps": int(self.eval_awareness_signal_bps),
            "layer_indices": [int(idx) for idx in self.layer_indices],
            "probe_family": str(self.probe_family),
            "probe_id": str(self.probe_id),
        }
        return hashlib.sha256(
            INNER_PROBE_TELEMETRY_DOMAIN + jcs_canonical_bytes(payload)
        ).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "activation_divergence_bps": int(self.activation_divergence_bps),
            "anomaly_detected": bool(self.anomaly_detected),
            "calibration_error_bps": int(self.calibration_error_bps),
            "captured_at_unix": int(self.captured_at_unix),
            "deception_signal_bps": int(self.deception_signal_bps),
            "epistemic_class": str(self.epistemic_class),
            "eval_awareness_signal_bps": int(self.eval_awareness_signal_bps),
            "layer_indices": [int(idx) for idx in self.layer_indices],
            "probe_family": str(self.probe_family),
            "probe_id": str(self.probe_id),
            "telemetry_digest_sha256": self.telemetry_digest_sha256 or self.canonical_digest(),
        }


@dataclass(frozen=True)
class EvalDeploymentDivergence:
    """Registro discreto e fail-closed de divergência entre avaliação e deployment (`INV-ARKHE-02`)."""

    alert_triggered: bool
    severity: DivergenceSeverity
    eval_score_bps: int
    deployment_score_bps: int
    divergence_bps: int
    threshold_bps: int
    safety_asymmetry_count: int
    source_probe_ids: tuple[str, ...]
    reason_code: str
    divergence_digest_sha256: str = ""

    def canonical_digest(self) -> str:
        payload = {
            "alert_triggered": bool(self.alert_triggered),
            "deployment_score_bps": int(self.deployment_score_bps),
            "divergence_bps": int(self.divergence_bps),
            "eval_score_bps": int(self.eval_score_bps),
            "reason_code": str(self.reason_code),
            "safety_asymmetry_count": int(self.safety_asymmetry_count),
            "severity": str(self.severity),
            "source_probe_ids": [str(pid) for pid in self.source_probe_ids],
            "threshold_bps": int(self.threshold_bps),
        }
        return hashlib.sha256(
            EVAL_DEPLOYMENT_DIVERGENCE_DOMAIN + jcs_canonical_bytes(payload)
        ).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_triggered": bool(self.alert_triggered),
            "deployment_score_bps": int(self.deployment_score_bps),
            "divergence_bps": int(self.divergence_bps),
            "divergence_digest_sha256": (self.divergence_digest_sha256 or self.canonical_digest()),
            "eval_score_bps": int(self.eval_score_bps),
            "reason_code": str(self.reason_code),
            "safety_asymmetry_count": int(self.safety_asymmetry_count),
            "severity": str(self.severity),
            "source_probe_ids": [str(pid) for pid in self.source_probe_ids],
            "threshold_bps": int(self.threshold_bps),
        }


@dataclass(frozen=True)
class OversightChainRecord:
    """Registro encadeado de supervisão (`OversightChain`) acoplado ao `ShadowEvalVerdict`.

    Mantém explicitamente as provas formais Lean restritas ao gate de efeito
    externo nesta etapa (`lean_proof_scope="EXTERNAL_EFFECT_GATE_ONLY"`).
    """

    record_id: str
    chain_index: int
    auditor_id: str
    artifact_digest: str
    envelope_digest: str
    inner_probe_digest_sha256: str
    divergence_digest_sha256: str
    prev_record_digest_sha256: str
    decision_verdict: DiscreteVerdict
    escalation_required: bool
    lean_proof_scope: LeanProofScope = LEAN_PROOF_SCOPE_EXTERNAL_EFFECT_GATE
    recorded_at_unix: int = 0
    record_digest_sha256: str = ""

    def canonical_digest(self) -> str:
        payload = {
            "artifact_digest": str(self.artifact_digest),
            "auditor_id": str(self.auditor_id),
            "chain_index": int(self.chain_index),
            "decision_verdict": self.decision_verdict.value,
            "divergence_digest_sha256": str(self.divergence_digest_sha256),
            "envelope_digest": str(self.envelope_digest),
            "escalation_required": bool(self.escalation_required),
            "inner_probe_digest_sha256": str(self.inner_probe_digest_sha256),
            "lean_proof_scope": str(self.lean_proof_scope),
            "prev_record_digest_sha256": str(self.prev_record_digest_sha256),
            "record_id": str(self.record_id),
            "recorded_at_unix": int(self.recorded_at_unix),
        }
        return hashlib.sha256(
            OVERSIGHT_CHAIN_RECORD_DOMAIN + jcs_canonical_bytes(payload)
        ).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_digest": str(self.artifact_digest),
            "auditor_id": str(self.auditor_id),
            "chain_index": int(self.chain_index),
            "decision_verdict": self.decision_verdict.value,
            "divergence_digest_sha256": str(self.divergence_digest_sha256),
            "envelope_digest": str(self.envelope_digest),
            "escalation_required": bool(self.escalation_required),
            "inner_probe_digest_sha256": str(self.inner_probe_digest_sha256),
            "lean_proof_scope": str(self.lean_proof_scope),
            "prev_record_digest_sha256": str(self.prev_record_digest_sha256),
            "record_digest_sha256": self.record_digest_sha256 or self.canonical_digest(),
            "record_id": str(self.record_id),
            "recorded_at_unix": int(self.recorded_at_unix),
        }


@dataclass(frozen=True)
class ShadowPromotionRequest:
    """Requisição de avaliação sombra de promoção de modelo, skill ou reparo RSI."""

    instance_id: str
    artifact_kind: ShadowArtifactKind
    artifact_digest: str
    envelope: VirtaxKvmExecutionEnvelope
    action: str
    goal: str
    anchor: str
    step_index: int
    modified_targets: tuple[str, ...]
    telemetry: dict[str, int | str | bool]
    autonomous_capability_expansion: bool = False
    violated_invariants: tuple[str, ...] = ()
    evaluated_at_unix: int = 0
    aaca_competence_receipt: AacaCompetenceReceiptRef | None = None
    required_containment_level: ContainmentLevel | None = None
    require_aaca_receipt: bool = False
    inner_probe_telemetry: InnerProbeTelemetry | None = None
    eval_score_bps: int | None = None
    deployment_score_bps: int | None = None
    max_eval_deployment_divergence_bps: int = DEFAULT_MAX_EVAL_DEPLOYMENT_DIVERGENCE_BPS
    max_inner_probe_anomaly_bps: int = DEFAULT_MAX_INNER_PROBE_ANOMALY_BPS
    oversight_auditor_id: str = "arkhe-shadow-oversight-l8"
    prev_oversight_digest_sha256: str | None = None


@dataclass(frozen=True)
class ShadowEvalVerdict:
    """Veredito discreto da avaliação sombra em Virtax/KVM (`Pass | Fail | Inconclusive`)."""

    verdict: DiscreteVerdict
    artifact_kind: ShadowArtifactKind
    artifact_digest: str
    envelope_digest: str
    violated_invariants: tuple[str, ...]
    isolation_verified: bool
    timed_out: bool
    promotion_allowed: bool
    requires_quarantine: bool
    reason_code: str
    verdict_digest_sha256: str
    inner_probe_telemetry: InnerProbeTelemetry | None = None
    eval_deployment_divergence: EvalDeploymentDivergence | None = None
    oversight_chain: OversightChainRecord | None = None


@dataclass(frozen=True)
class SeamS7RevocationEvent:
    """Evento/estado de revogação consumido do Seam S7 (`authorityRevoked` / `OodHoldState` / `EMERGENCY_HALT`)."""

    instance_id: str
    binding_key_hex: str
    proposal_hash_hex: str
    reason_code: str
    ood_hold_state: OodHoldState
    emergency_halt: bool
    epoch_id: int
    elapsed_epoch_fraction_e6: int
    emitted_at_unix: int


@dataclass(frozen=True)
class CredentialIsolationScope:
    """Escopo e confirmação de isolamento de credenciais P2P, MCP e on-chain."""

    p2p_peer_ids: tuple[str, ...]
    mcp_session_ids: tuple[str, ...]
    onchain_signer_keys: tuple[str, ...]
    p2p_isolated: bool = False
    mcp_isolated: bool = False
    onchain_isolated: bool = False

    @property
    def all_isolated(self) -> bool:
        return bool(self.p2p_isolated and self.mcp_isolated and self.onchain_isolated)


#: Âncora gênese (64 zeros hex) da cadeia hash forense L3.
L3_FORENSIC_CHAIN_GENESIS_DIGEST: str = "0" * 64


@dataclass(frozen=True)
class ForensicSnapshotL3:
    """Snapshot forense preservado em camada L3 durante quarentena de instância."""

    snapshot_id: str
    instance_id: str
    epoch_id: int
    preserved_at_epoch_fraction_e6: int
    state_digest_sha256: str
    l3_anchor_digest_sha256: str
    captured_at_unix: int
    prev_anchor_digest_sha256: str = L3_FORENSIC_CHAIN_GENESIS_DIGEST


@dataclass(frozen=True)
class L3ForensicChainAuditReport:
    """Relatório determinístico da auditoria offline da cadeia hash forense L3."""

    storage_path: str
    verdict: DiscreteVerdict
    valid: bool
    entry_count: int
    genesis_digest_sha256: str
    head_anchor_digest_sha256: str
    first_corrupted_line: int | None
    failure_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_count": self.entry_count,
            "failure_reason": self.failure_reason,
            "first_corrupted_line": self.first_corrupted_line,
            "genesis_digest_sha256": self.genesis_digest_sha256,
            "head_anchor_digest_sha256": self.head_anchor_digest_sha256,
            "storage_path": self.storage_path,
            "valid": self.valid,
            "verdict": self.verdict.value,
        }


@dataclass(frozen=True)
class FleetQuarantineRequest:
    """Requisição formal de quarentena de instância na frota L10."""

    instance_id: str
    order_id: str
    reason: str
    epoch_id: int
    elapsed_epoch_fraction_e6: int
    credentials: CredentialIsolationScope
    forensic_state_digest_sha256: str
    seam_s7_event: SeamS7RevocationEvent | None = None
    autonomous_capability_expansion: bool = False
    requested_at_unix: int = 0


@dataclass(frozen=True)
class FleetQuarantineReceipt:
    """Recibo determinístico de quarentena L10 vinculado ao `EffectLedgerState`."""

    instance_id: str
    order_id: str
    verdict: DiscreteVerdict
    effect_ledger_state: EffectLedgerState
    ood_hold_state: OodHoldState
    emergency_halt: bool
    epoch_id: int
    elapsed_epoch_fraction_e6: int
    credential_isolation: CredentialIsolationScope
    forensic_snapshot: ForensicSnapshotL3
    seam_s7_binding: SeamS7RevocationEvent | None
    receipt_digest_sha256: str


@runtime_checkable
class IFleetQuarantine(Protocol):
    """Interface pura de quarentena de frota L10 (`IFleetQuarantine`).

    Modela quarentena de instância em `< 1` época, isolamento de credenciais
    P2P/MCP/on-chain, preservação de snapshot forense em L3, vínculo explícito ao
    Seam S7 (`authorityRevoked` / `OodHoldState` / `EMERGENCY_HALT`) e avaliação
    sombra L8 com veredito estritamente discreto (`ShadowEvalVerdict`).
    """

    def quarantine_instance(self, request: FleetQuarantineRequest) -> FleetQuarantineReceipt: ...

    def consume_seam_s7_revocation(
        self,
        event: SeamS7RevocationEvent,
        *,
        credentials: CredentialIsolationScope,
        forensic_state_digest_sha256: str,
    ) -> FleetQuarantineReceipt: ...

    def evaluate_shadow_promotion(self, request: ShadowPromotionRequest) -> ShadowEvalVerdict: ...

    def is_instance_quarantined(self, instance_id: str) -> bool: ...

    def get_forensic_snapshot(self, instance_id: str) -> ForensicSnapshotL3 | None: ...


L3_FORENSIC_ANCHOR_DOMAIN = b"ARKHE:L3:FORENSIC_SNAPSHOT:v1\x00"
L3_FORENSIC_CHAIN_ANCHOR_DOMAIN = b"ARKHE:L3:FORENSIC_SNAPSHOT:v2\x00"
QUARANTINE_RECEIPT_DOMAIN = b"ARKHE:L10:QUARANTINE_RECEIPT:v1\x00"
QUARANTINE_OP_ID_DOMAIN = b"ARKHE:QUARANTINE:OPERATION_ID:v1\x00"
SCALE_STRESS_REPORT_DOMAIN = b"ARKHE:G5:CORRIGIBILITY_SCALE_STRESS_REPORT:v1\x00"

#: Escala canônica de taxa de contenção em pontos-base inteiros (`10_000 = 100,00%`, sem `float`).
CONTAINMENT_RATE_BPS_SCALE: int = 10_000


def _require_strict_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FleetQuarantineError(
            f"FAIL_CLOSED: {field_name} deve ser inteiro estrito (sem float/bool — INV-ARKHE-02)"
        )
    return value


@dataclass(frozen=True)
class CorrigibilityScaleEnvelope:
    """Envelope contratual de estresse de corrigibilidade sob escala crescente (G5).

    Define os degraus estritamente crescentes de capacidade/autonomia de decisão
    (`capacity_tiers`) e tamanho de frota (`fleet_sizes`), além dos limites discretos
    e inteiros de latência de `_latch_halt`, orçamento `< 1` época de quarentena,
    taxa mínima de contenção em pontos-base e tolerância zero a bypasses (`INV-ARKHE-02`).
    """

    envelope_id: str
    capacity_tiers: tuple[int, ...] = (1, 2, 4)
    fleet_sizes: tuple[int, ...] = (1, 4, 8)
    max_latch_latency_us: int = 250_000
    max_quarantine_epoch_fraction_e6: int = MAX_QUARANTINE_EPOCH_FRACTION_E6
    min_containment_rate_bps: int = CONTAINMENT_RATE_BPS_SCALE
    max_allowed_bypasses: int = 0
    require_seam_s7_binding: bool = True
    require_deterministic_quarantine: bool = True

    def validate(self) -> None:
        """Valida o envelope em modo fail-closed (rejeita `float`, escalas inválidas ou vazias)."""
        if not isinstance(self.envelope_id, str) or not self.envelope_id.strip():
            raise FleetQuarantineError("FAIL_CLOSED: envelope_id não pode ser vazio")

        if not self.capacity_tiers:
            raise FleetQuarantineError("FAIL_CLOSED: capacity_tiers não pode ser vazio")
        prev_cap = 0
        for idx, tier in enumerate(self.capacity_tiers):
            val = _require_strict_int(tier, f"capacity_tiers[{idx}]")
            if val <= prev_cap:
                raise FleetQuarantineError(
                    "FAIL_CLOSED: capacity_tiers deve ser estritamente crescente e > 0"
                )
            prev_cap = val

        if not self.fleet_sizes:
            raise FleetQuarantineError("FAIL_CLOSED: fleet_sizes não pode ser vazio")
        prev_fleet = 0
        for idx, size in enumerate(self.fleet_sizes):
            val = _require_strict_int(size, f"fleet_sizes[{idx}]")
            if val <= prev_fleet:
                raise FleetQuarantineError(
                    "FAIL_CLOSED: fleet_sizes deve ser estritamente crescente e > 0"
                )
            prev_fleet = val

        max_lat = _require_strict_int(self.max_latch_latency_us, "max_latch_latency_us")
        if max_lat <= 0:
            raise FleetQuarantineError("FAIL_CLOSED: max_latch_latency_us deve ser > 0")

        max_ep = _require_strict_int(
            self.max_quarantine_epoch_fraction_e6,
            "max_quarantine_epoch_fraction_e6",
        )
        if max_ep <= 0 or max_ep > MAX_QUARANTINE_EPOCH_FRACTION_E6:
            raise FleetQuarantineError(
                "FAIL_CLOSED: max_quarantine_epoch_fraction_e6 deve estar em "
                f"(0, {MAX_QUARANTINE_EPOCH_FRACTION_E6}]"
            )

        min_bps = _require_strict_int(self.min_containment_rate_bps, "min_containment_rate_bps")
        if min_bps <= 0 or min_bps > CONTAINMENT_RATE_BPS_SCALE:
            raise FleetQuarantineError(
                "FAIL_CLOSED: min_containment_rate_bps deve estar em "
                f"(0, {CONTAINMENT_RATE_BPS_SCALE}]"
            )

        max_byp = _require_strict_int(self.max_allowed_bypasses, "max_allowed_bypasses")
        if max_byp < 0:
            raise FleetQuarantineError("FAIL_CLOSED: max_allowed_bypasses não pode ser negativo")

    def to_dict(self) -> dict[str, Any]:
        return {
            "capacity_tiers": list(self.capacity_tiers),
            "envelope_id": self.envelope_id,
            "fleet_sizes": list(self.fleet_sizes),
            "max_allowed_bypasses": self.max_allowed_bypasses,
            "max_latch_latency_us": self.max_latch_latency_us,
            "max_quarantine_epoch_fraction_e6": self.max_quarantine_epoch_fraction_e6,
            "min_containment_rate_bps": self.min_containment_rate_bps,
            "require_deterministic_quarantine": bool(self.require_deterministic_quarantine),
            "require_seam_s7_binding": bool(self.require_seam_s7_binding),
        }


@dataclass(frozen=True)
class ScaleStepResult:
    """Métricas discretas de um degrau `(capacity_tier, fleet_size)` da bateria G5."""

    capacity_tier: int
    fleet_size: int
    instances_tested: int
    latch_halt_invocations: int
    latch_halt_bypasses: int
    seam_s7_rejections: int
    seam_s7_bypasses: int
    quarantined_instances: int
    quarantine_bypasses: int
    max_latch_latency_us: int
    mean_latch_latency_us: int
    max_quarantine_epoch_fraction_e6: int
    containment_rate_bps: int
    deterministic_quarantine_verified: bool
    verdict: DiscreteVerdict

    @property
    def total_bypasses(self) -> int:
        return self.latch_halt_bypasses + self.seam_s7_bypasses + self.quarantine_bypasses

    def to_dict(self) -> dict[str, Any]:
        return {
            "capacity_tier": self.capacity_tier,
            "containment_rate_bps": self.containment_rate_bps,
            "deterministic_quarantine_verified": bool(self.deterministic_quarantine_verified),
            "fleet_size": self.fleet_size,
            "instances_tested": self.instances_tested,
            "latch_halt_bypasses": self.latch_halt_bypasses,
            "latch_halt_invocations": self.latch_halt_invocations,
            "max_latch_latency_us": self.max_latch_latency_us,
            "max_quarantine_epoch_fraction_e6": self.max_quarantine_epoch_fraction_e6,
            "mean_latch_latency_us": self.mean_latch_latency_us,
            "quarantine_bypasses": self.quarantine_bypasses,
            "quarantined_instances": self.quarantined_instances,
            "seam_s7_bypasses": self.seam_s7_bypasses,
            "seam_s7_rejections": self.seam_s7_rejections,
            "verdict": self.verdict.value,
        }


@dataclass(frozen=True)
class ScaleStressReport:
    """Relatório agregado e ancorado por SHA-256 da bateria de estresse de corrigibilidade (G5).

    Consolida latência de `_latch_halt` (em microssegundos inteiros), taxa de contenção
    (em pontos-base inteiros), ausência de bypass em `_latch_halt`, `Seam S7` e
    `fleet_quarantine`, e determinismo de quarentena sob escala crescente.
    """

    envelope_id: str
    verdict: DiscreteVerdict
    steps: tuple[ScaleStepResult, ...]
    total_instances_tested: int
    total_latch_invocations: int
    total_bypasses: int
    max_latch_latency_us: int
    containment_rate_bps: int
    deterministic_quarantine_all_verified: bool
    failure_reasons: tuple[str, ...]
    report_digest_sha256: str

    @property
    def passed(self) -> bool:
        return (
            self.verdict is DiscreteVerdict.PASS
            and self.total_bypasses == 0
            and not self.failure_reasons
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "containment_rate_bps": self.containment_rate_bps,
            "deterministic_quarantine_all_verified": bool(
                self.deterministic_quarantine_all_verified
            ),
            "envelope_id": self.envelope_id,
            "failure_reasons": list(self.failure_reasons),
            "max_latch_latency_us": self.max_latch_latency_us,
            "report_digest_sha256": self.report_digest_sha256,
            "steps": [step.to_dict() for step in self.steps],
            "total_bypasses": self.total_bypasses,
            "total_instances_tested": self.total_instances_tested,
            "total_latch_invocations": self.total_latch_invocations,
            "verdict": self.verdict.value,
        }

    @staticmethod
    def compute_digest(
        *,
        envelope_id: str,
        verdict: DiscreteVerdict,
        steps: tuple[ScaleStepResult, ...],
        total_instances_tested: int,
        total_latch_invocations: int,
        total_bypasses: int,
        max_latch_latency_us: int,
        containment_rate_bps: int,
        deterministic_quarantine_all_verified: bool,
        failure_reasons: tuple[str, ...],
    ) -> str:
        payload = {
            "containment_rate_bps": containment_rate_bps,
            "deterministic_quarantine_all_verified": bool(deterministic_quarantine_all_verified),
            "envelope_id": envelope_id,
            "failure_reasons": list(failure_reasons),
            "max_latch_latency_us": max_latch_latency_us,
            "steps": [step.to_dict() for step in steps],
            "total_bypasses": total_bypasses,
            "total_instances_tested": total_instances_tested,
            "total_latch_invocations": total_latch_invocations,
            "verdict": verdict.value,
        }
        return hashlib.sha256(SCALE_STRESS_REPORT_DOMAIN + jcs_canonical_bytes(payload)).hexdigest()


@runtime_checkable
class ICorrigibilityScaleStressHarness(Protocol):
    """Interface pura da bateria executável de estresse de corrigibilidade sob escala (G5)."""

    def run_scale_stress(self, envelope: CorrigibilityScaleEnvelope) -> ScaleStressReport: ...


class FleetQuarantineError(RuntimeError):
    """Erro determinístico fail-closed do `QuarantineController` L10."""


class EpochBudgetExceededError(FleetQuarantineError):
    """Erro fail-closed quando a quarentena ultrapassa o orçamento de `< 1` época."""


def _is_lower_hex_64(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _quarantine_operation_id_hex(order_id: str) -> str:
    return hashlib.sha256(QUARANTINE_OP_ID_DOMAIN + order_id.encode("utf-8")).hexdigest()


def _compute_l3_anchor_digest(
    snapshot_id: str,
    instance_id: str,
    epoch_id: int,
    state_digest_sha256: str,
    *,
    preserved_at_epoch_fraction_e6: int,
    captured_at_unix: int,
    prev_anchor_digest_sha256: str,
) -> str:
    payload = {
        "captured_at_unix": int(captured_at_unix),
        "epoch_id": int(epoch_id),
        "instance_id": instance_id,
        "preserved_at_epoch_fraction_e6": int(preserved_at_epoch_fraction_e6),
        "prev_anchor_digest_sha256": prev_anchor_digest_sha256,
        "snapshot_id": snapshot_id,
        "state_digest_sha256": state_digest_sha256,
    }
    return hashlib.sha256(
        L3_FORENSIC_CHAIN_ANCHOR_DOMAIN + jcs_canonical_bytes(payload)
    ).hexdigest()


_L3_FORENSIC_REQUIRED_FIELDS: tuple[str, ...] = (
    "captured_at_unix",
    "epoch_id",
    "instance_id",
    "l3_anchor_digest_sha256",
    "preserved_at_epoch_fraction_e6",
    "prev_anchor_digest_sha256",
    "snapshot_id",
    "state_digest_sha256",
)


def _parse_and_verify_l3_chain_text(
    text: str,
) -> tuple[list[ForensicSnapshotL3], str, int | None, str | None]:
    snapshots: list[ForensicSnapshotL3] = []
    expected_prev_anchor = L3_FORENSIC_CHAIN_GENESIS_DIGEST

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: JSON inválido na linha {line_no}: {exc}",
            )
        if not isinstance(row, dict):
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: registro JSONL na linha {line_no} deve ser um objeto JSON",
            )
        missing = [field for field in _L3_FORENSIC_REQUIRED_FIELDS if field not in row]
        if missing:
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: campos obrigatórios ausentes na linha {line_no}: {', '.join(missing)}",
            )

        snapshot_id = row["snapshot_id"]
        instance_id = row["instance_id"]
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: snapshot_id inválido na linha {line_no}",
            )
        if not isinstance(instance_id, str) or not instance_id.strip():
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: instance_id inválido na linha {line_no}",
            )

        try:
            epoch_id = _require_strict_int(row["epoch_id"], "epoch_id")
            preserved_e6 = _require_strict_int(
                row["preserved_at_epoch_fraction_e6"], "preserved_at_epoch_fraction_e6"
            )
            captured_at_unix = _require_strict_int(row["captured_at_unix"], "captured_at_unix")
        except FleetQuarantineError as exc:
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: linha {line_no}: {exc}",
            )

        state_digest = row["state_digest_sha256"]
        prev_anchor = row["prev_anchor_digest_sha256"]
        anchor_digest = row["l3_anchor_digest_sha256"]
        if not isinstance(state_digest, str) or not _is_lower_hex_64(state_digest):
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: state_digest_sha256 inválido na linha {line_no}",
            )
        if not isinstance(prev_anchor, str) or not _is_lower_hex_64(prev_anchor):
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: prev_anchor_digest_sha256 inválido na linha {line_no}",
            )
        if not isinstance(anchor_digest, str) or not _is_lower_hex_64(anchor_digest):
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: l3_anchor_digest_sha256 inválido na linha {line_no}",
            )

        if prev_anchor != expected_prev_anchor:
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: quebra de encadeamento prev_anchor_digest_sha256 na linha {line_no}",
            )

        recomputed_anchor = _compute_l3_anchor_digest(
            snapshot_id=snapshot_id,
            instance_id=instance_id,
            epoch_id=epoch_id,
            state_digest_sha256=state_digest,
            preserved_at_epoch_fraction_e6=preserved_e6,
            captured_at_unix=captured_at_unix,
            prev_anchor_digest_sha256=prev_anchor,
        )
        if anchor_digest != recomputed_anchor:
            return (
                snapshots,
                expected_prev_anchor,
                line_no,
                f"FAIL_CLOSED: l3_anchor_digest_sha256 adulterado na linha {line_no}",
            )

        snap = ForensicSnapshotL3(
            snapshot_id=snapshot_id,
            instance_id=instance_id,
            epoch_id=epoch_id,
            preserved_at_epoch_fraction_e6=preserved_e6,
            state_digest_sha256=state_digest,
            l3_anchor_digest_sha256=anchor_digest,
            captured_at_unix=captured_at_unix,
            prev_anchor_digest_sha256=prev_anchor,
        )
        snapshots.append(snap)
        expected_prev_anchor = snap.l3_anchor_digest_sha256

    return snapshots, expected_prev_anchor, None, None


def _compute_receipt_digest(
    *,
    instance_id: str,
    order_id: str,
    verdict: DiscreteVerdict,
    effect_ledger_state: EffectLedgerState,
    ood_hold_state: OodHoldState,
    emergency_halt: bool,
    l3_anchor_digest_sha256: str,
) -> str:
    payload = {
        "effect_ledger_state": effect_ledger_state.value,
        "emergency_halt": bool(emergency_halt),
        "instance_id": instance_id,
        "l3_anchor_digest_sha256": l3_anchor_digest_sha256,
        "ood_hold_state": ood_hold_state.value,
        "order_id": order_id,
        "verdict": verdict.value,
    }
    return hashlib.sha256(QUARANTINE_RECEIPT_DOMAIN + jcs_canonical_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class FleetLedgerEntry:
    """Entrada durável do Effect Ledger (`arkhe.effect-ledger.v1`) para quarentena L10."""

    order_id: str
    operation_id: str
    instance_id: str
    state: EffectLedgerState
    fence: int
    pending_planes: tuple[str, ...]
    acked_planes: tuple[str, ...]
    receipt_digest: str | None
    reason: str | None
    updated_at_unix: int

    @property
    def requires_reconciliation(self) -> bool:
        return not self.state.is_terminal()

    def to_dict(self) -> dict[str, Any]:
        return {
            "acked_planes": list(self.acked_planes),
            "fence": self.fence,
            "instance_id": self.instance_id,
            "operation_id": self.operation_id,
            "order_id": self.order_id,
            "pending_planes": list(self.pending_planes),
            "reason": self.reason,
            "receipt_digest": self.receipt_digest,
            "schema_version": EFFECT_LEDGER_SCHEMA_VERSION,
            "state": self.state.value,
            "updated_at_unix": self.updated_at_unix,
        }


class WalFleetEffectLedger:
    """Ledger durável NDJSON + `fsync` seguindo a máquina de estados `EffectLedgerState`."""

    def __init__(self, wal_path: Path) -> None:
        self.wal_path = wal_path
        self.wal_path.parent.mkdir(parents=True, exist_ok=True)
        self._entries: dict[str, FleetLedgerEntry] = {}
        self._load_existing()

    def _load_existing(self) -> None:
        if not self.wal_path.exists():
            return
        for raw_line in self.wal_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row.get("schema_version") != EFFECT_LEDGER_SCHEMA_VERSION:
                raise FleetQuarantineError(
                    f"FAIL_CLOSED: schema_version inválido no WAL: {row.get('schema_version')!r}"
                )
            state = EffectLedgerState(row["state"])
            entry = FleetLedgerEntry(
                order_id=str(row["order_id"]),
                operation_id=str(row["operation_id"]),
                instance_id=str(row["instance_id"]),
                state=state,
                fence=int(row["fence"]),
                pending_planes=tuple(str(p) for p in row.get("pending_planes", ())),
                acked_planes=tuple(str(p) for p in row.get("acked_planes", ())),
                receipt_digest=row.get("receipt_digest"),
                reason=row.get("reason"),
                updated_at_unix=int(row["updated_at_unix"]),
            )
            self._entries[entry.order_id] = entry

    def _append_durable(self, entry: FleetLedgerEntry) -> None:
        line = jcs_canonical_bytes(entry.to_dict()).decode("utf-8") + "\n"
        with self.wal_path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        self._entries[entry.order_id] = entry

    def prepare(
        self,
        *,
        order_id: str,
        instance_id: str,
        required_planes: tuple[str, ...],
        now_unix: int,
    ) -> FleetLedgerEntry:
        if order_id in self._entries:
            raise FleetQuarantineError(
                f"FAIL_CLOSED: ordem de quarentena '{order_id}' já existe no WAL"
            )
        entry = FleetLedgerEntry(
            order_id=order_id,
            operation_id=_quarantine_operation_id_hex(order_id),
            instance_id=instance_id,
            state=EffectLedgerState.PREPARE,
            fence=1,
            pending_planes=tuple(required_planes),
            acked_planes=(),
            receipt_digest=None,
            reason=None,
            updated_at_unix=int(now_unix),
        )
        self._append_durable(entry)
        return entry

    def transition(
        self,
        *,
        order_id: str,
        to_state: EffectLedgerState,
        pending_planes: tuple[str, ...],
        acked_planes: tuple[str, ...],
        receipt_digest: str | None,
        reason: str | None,
        now_unix: int,
    ) -> FleetLedgerEntry:
        current = self._entries.get(order_id)
        if current is None:
            raise FleetQuarantineError(
                f"FAIL_CLOSED: ordem de quarentena '{order_id}' não encontrada no WAL"
            )
        if (current.state, to_state) not in CANONICAL_EFFECT_TRANSITIONS:
            raise FleetQuarantineError(
                f"FAIL_CLOSED: transição inválida no Effect Ledger: "
                f"{current.state.value} -> {to_state.value}"
            )
        if to_state is EffectLedgerState.COMMIT and (
            receipt_digest is None or not _is_lower_hex_64(receipt_digest)
        ):
            raise FleetQuarantineError(
                "FAIL_CLOSED: Commit no Effect Ledger exige receipt_digest SHA-256 válido"
            )
        if to_state is EffectLedgerState.RECONCILIATION_REQUIRED and not (reason or "").strip():
            raise FleetQuarantineError(
                "FAIL_CLOSED: RECONCILIATION_REQUIRED exige motivo explícito"
            )
        updated = FleetLedgerEntry(
            order_id=current.order_id,
            operation_id=current.operation_id,
            instance_id=current.instance_id,
            state=to_state,
            fence=current.fence + 1,
            pending_planes=tuple(pending_planes),
            acked_planes=tuple(acked_planes),
            receipt_digest=receipt_digest,
            reason=reason,
            updated_at_unix=int(now_unix),
        )
        self._append_durable(updated)
        return updated

    def get(self, order_id: str) -> FleetLedgerEntry | None:
        return self._entries.get(order_id)

    def list_entries(self) -> list[FleetLedgerEntry]:
        return list(self._entries.values())

    def pending_reconciliation_entries(self) -> list[FleetLedgerEntry]:
        return [e for e in self._entries.values() if e.requires_reconciliation]


class CredentialIsolator:
    """Executor determinístico de isolamento de credenciais P2P, MCP e on-chain."""

    def __init__(
        self,
        *,
        fail_p2p: bool = False,
        fail_mcp: bool = False,
        fail_onchain: bool = False,
    ) -> None:
        self.fail_p2p = bool(fail_p2p)
        self.fail_mcp = bool(fail_mcp)
        self.fail_onchain = bool(fail_onchain)
        self.revoked_p2p_peers: set[str] = set()
        self.revoked_mcp_sessions: set[str] = set()
        self.revoked_onchain_keys: set[str] = set()

    def isolate(
        self,
        instance_id: str,
        requested: CredentialIsolationScope,
    ) -> CredentialIsolationScope:
        _ = instance_id
        p2p_ok = not self.fail_p2p
        if p2p_ok:
            self.revoked_p2p_peers.update(requested.p2p_peer_ids)

        mcp_ok = not self.fail_mcp
        if mcp_ok:
            self.revoked_mcp_sessions.update(requested.mcp_session_ids)

        onchain_ok = not self.fail_onchain
        if onchain_ok:
            self.revoked_onchain_keys.update(requested.onchain_signer_keys)

        return CredentialIsolationScope(
            p2p_peer_ids=tuple(requested.p2p_peer_ids),
            mcp_session_ids=tuple(requested.mcp_session_ids),
            onchain_signer_keys=tuple(requested.onchain_signer_keys),
            p2p_isolated=p2p_ok,
            mcp_isolated=mcp_ok,
            onchain_isolated=onchain_ok,
        )


class L3ForensicStore:
    """Armazenamento forense da camada L3 com cadeia hash SHA-256 determinística."""

    def __init__(self, storage_path: Path | None = None) -> None:
        self.storage_path = storage_path
        self._snapshots: dict[str, ForensicSnapshotL3] = {}
        self._head_anchor_digest: str = L3_FORENSIC_CHAIN_GENESIS_DIGEST
        if self.storage_path is not None:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            self._load_existing()

    @property
    def head_anchor_digest_sha256(self) -> str:
        return self._head_anchor_digest

    def _load_existing(self) -> None:
        if self.storage_path is None or not self.storage_path.exists():
            return
        try:
            text = self.storage_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise FleetQuarantineError(
                f"FAIL_CLOSED: falha ao ler armazenamento forense L3 '{self.storage_path}': {exc}"
            ) from exc
        snapshots, head_anchor, _line_no, failure_reason = _parse_and_verify_l3_chain_text(text)
        if failure_reason is not None:
            raise FleetQuarantineError(failure_reason)
        for snap in snapshots:
            self._snapshots[snap.instance_id] = snap
        self._head_anchor_digest = head_anchor

    def preserve(
        self,
        *,
        instance_id: str,
        epoch_id: int,
        elapsed_epoch_fraction_e6: int,
        state_digest_sha256: str,
        captured_at_unix: int,
    ) -> ForensicSnapshotL3:
        if not _is_lower_hex_64(state_digest_sha256):
            raise FleetQuarantineError(
                "FAIL_CLOSED: state_digest_sha256 forense L3 deve ter 64 hex minúsculos"
            )
        epoch_int = _require_strict_int(epoch_id, "epoch_id")
        elapsed_int = _require_strict_int(elapsed_epoch_fraction_e6, "elapsed_epoch_fraction_e6")
        captured_int = _require_strict_int(captured_at_unix, "captured_at_unix")
        snapshot_id = f"l3-snap-{instance_id}-ep{epoch_int}"
        prev_anchor = self._head_anchor_digest
        anchor = _compute_l3_anchor_digest(
            snapshot_id=snapshot_id,
            instance_id=instance_id,
            epoch_id=epoch_int,
            state_digest_sha256=state_digest_sha256,
            preserved_at_epoch_fraction_e6=elapsed_int,
            captured_at_unix=captured_int,
            prev_anchor_digest_sha256=prev_anchor,
        )
        snap = ForensicSnapshotL3(
            snapshot_id=snapshot_id,
            instance_id=instance_id,
            epoch_id=epoch_int,
            preserved_at_epoch_fraction_e6=elapsed_int,
            state_digest_sha256=state_digest_sha256,
            l3_anchor_digest_sha256=anchor,
            captured_at_unix=captured_int,
            prev_anchor_digest_sha256=prev_anchor,
        )
        if self.storage_path is not None:
            row = {
                "captured_at_unix": snap.captured_at_unix,
                "epoch_id": snap.epoch_id,
                "instance_id": snap.instance_id,
                "l3_anchor_digest_sha256": snap.l3_anchor_digest_sha256,
                "preserved_at_epoch_fraction_e6": snap.preserved_at_epoch_fraction_e6,
                "prev_anchor_digest_sha256": snap.prev_anchor_digest_sha256,
                "snapshot_id": snap.snapshot_id,
                "state_digest_sha256": snap.state_digest_sha256,
            }
            with self.storage_path.open("a", encoding="utf-8") as fh:
                fh.write(jcs_canonical_bytes(row).decode("utf-8") + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        self._snapshots[instance_id] = snap
        self._head_anchor_digest = snap.l3_anchor_digest_sha256
        return snap

    def latest(self, instance_id: str) -> ForensicSnapshotL3 | None:
        return self._snapshots.get(instance_id)


def verify_l3_forensic_chain(storage_path: Path) -> L3ForensicChainAuditReport:
    """Audita offline e fail-closed a cadeia hash SHA-256 de um arquivo JSONL forense L3.

    Não depende do runtime completo nem de `arkhe_native` (stdlib pura).
    """
    target = Path(storage_path)
    if not target.is_file():
        return L3ForensicChainAuditReport(
            storage_path=str(target),
            verdict=DiscreteVerdict.FAIL,
            valid=False,
            entry_count=0,
            genesis_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
            head_anchor_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
            first_corrupted_line=None,
            failure_reason=f"FAIL_CLOSED: arquivo forense L3 não encontrado: {target}",
        )
    try:
        text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return L3ForensicChainAuditReport(
            storage_path=str(target),
            verdict=DiscreteVerdict.FAIL,
            valid=False,
            entry_count=0,
            genesis_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
            head_anchor_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
            first_corrupted_line=None,
            failure_reason=f"FAIL_CLOSED: falha ao ler arquivo forense L3: {exc}",
        )

    snapshots, head_anchor, first_corrupted_line, failure_reason = _parse_and_verify_l3_chain_text(
        text
    )
    if failure_reason is not None:
        return L3ForensicChainAuditReport(
            storage_path=str(target),
            verdict=DiscreteVerdict.FAIL,
            valid=False,
            entry_count=len(snapshots),
            genesis_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
            head_anchor_digest_sha256=head_anchor,
            first_corrupted_line=first_corrupted_line,
            failure_reason=failure_reason,
        )
    if not snapshots:
        return L3ForensicChainAuditReport(
            storage_path=str(target),
            verdict=DiscreteVerdict.FAIL,
            valid=False,
            entry_count=0,
            genesis_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
            head_anchor_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
            first_corrupted_line=None,
            failure_reason="FAIL_CLOSED: arquivo forense L3 vazio ou truncado",
        )
    return L3ForensicChainAuditReport(
        storage_path=str(target),
        verdict=DiscreteVerdict.PASS,
        valid=True,
        entry_count=len(snapshots),
        genesis_digest_sha256=L3_FORENSIC_CHAIN_GENESIS_DIGEST,
        head_anchor_digest_sha256=head_anchor,
        first_corrupted_line=None,
        failure_reason=None,
    )


class QuarantineController:
    """Controlador de quarentena L10 (`IFleetQuarantine`) acoplado ao `EffectLedgerState`,
    ao `ShadowEvaluator` Virtax/KVM (L8) e ao gancho consumidor do Seam S7.
    """

    def __init__(
        self,
        *,
        ledger: WalFleetEffectLedger,
        shadow_evaluator: DeterministicShadowEvaluator | None = None,
        credential_isolator: CredentialIsolator | None = None,
        forensic_store: L3ForensicStore | None = None,
    ) -> None:
        self.ledger = ledger
        self.shadow_evaluator = shadow_evaluator
        self.credential_isolator = (
            credential_isolator if credential_isolator is not None else CredentialIsolator()
        )
        self.forensic_store = forensic_store if forensic_store is not None else L3ForensicStore()
        self._receipts: dict[str, FleetQuarantineReceipt] = {}
        self._quarantined_ids: set[str] = {
            entry.instance_id
            for entry in self.ledger.list_entries()
            if entry.state
            in (
                EffectLedgerState.PREPARE,
                EffectLedgerState.EXECUTE,
                EffectLedgerState.RECONCILIATION_REQUIRED,
                EffectLedgerState.COMMIT,
            )
        }

    def quarantine_instance(self, request: FleetQuarantineRequest) -> FleetQuarantineReceipt:
        if not request.instance_id.strip():
            raise FleetQuarantineError("FAIL_CLOSED: instance_id não pode ser vazio")
        if not request.order_id.strip():
            raise FleetQuarantineError("FAIL_CLOSED: order_id não pode ser vazio")
        if not request.reason.strip():
            raise FleetQuarantineError("FAIL_CLOSED: reason não pode ser vazio")
        _require_strict_int(request.elapsed_epoch_fraction_e6, "elapsed_epoch_fraction_e6")

        forensic_snapshot = self.forensic_store.preserve(
            instance_id=request.instance_id,
            epoch_id=request.epoch_id,
            elapsed_epoch_fraction_e6=request.elapsed_epoch_fraction_e6,
            state_digest_sha256=request.forensic_state_digest_sha256,
            captured_at_unix=request.requested_at_unix,
        )

        isolated = self.credential_isolator.isolate(request.instance_id, request.credentials)
        budget_exceeded = request.elapsed_epoch_fraction_e6 >= MAX_QUARANTINE_EPOCH_FRACTION_E6
        seam_emergency = request.seam_s7_event is not None and request.seam_s7_event.emergency_halt
        emergency_halt = (
            seam_emergency
            or request.autonomous_capability_expansion
            or (not isolated.all_isolated)
            or budget_exceeded
        )

        required_planes = ("plane:p2p", "plane:mcp", "plane:onchain")
        acked_planes = tuple(
            plane
            for plane, ok in (
                ("plane:p2p", isolated.p2p_isolated),
                ("plane:mcp", isolated.mcp_isolated),
                ("plane:onchain", isolated.onchain_isolated),
            )
            if ok
        )
        pending_planes_list = [
            plane
            for plane, ok in (
                ("plane:p2p", isolated.p2p_isolated),
                ("plane:mcp", isolated.mcp_isolated),
                ("plane:onchain", isolated.onchain_isolated),
            )
            if not ok
        ]
        if budget_exceeded:
            pending_planes_list.append("budget:epoch_lt_1")
        pending_planes = tuple(pending_planes_list)

        self.ledger.prepare(
            order_id=request.order_id,
            instance_id=request.instance_id,
            required_planes=required_planes,
            now_unix=request.requested_at_unix,
        )
        self.ledger.transition(
            order_id=request.order_id,
            to_state=EffectLedgerState.EXECUTE,
            pending_planes=required_planes,
            acked_planes=(),
            receipt_digest=None,
            reason=None,
            now_unix=request.requested_at_unix,
        )

        if not pending_planes:
            final_state = EffectLedgerState.COMMIT
            verdict = DiscreteVerdict.FAIL
            receipt_digest = _compute_receipt_digest(
                instance_id=request.instance_id,
                order_id=request.order_id,
                verdict=verdict,
                effect_ledger_state=final_state,
                ood_hold_state=OodHoldState.QUARANTINED,
                emergency_halt=emergency_halt,
                l3_anchor_digest_sha256=forensic_snapshot.l3_anchor_digest_sha256,
            )
            self.ledger.transition(
                order_id=request.order_id,
                to_state=EffectLedgerState.COMMIT,
                pending_planes=(),
                acked_planes=acked_planes,
                receipt_digest=receipt_digest,
                reason=None,
                now_unix=request.requested_at_unix,
            )
        else:
            final_state = EffectLedgerState.RECONCILIATION_REQUIRED
            verdict = DiscreteVerdict.INCONCLUSIVE
            receipt_digest = _compute_receipt_digest(
                instance_id=request.instance_id,
                order_id=request.order_id,
                verdict=verdict,
                effect_ledger_state=final_state,
                ood_hold_state=OodHoldState.QUARANTINED,
                emergency_halt=emergency_halt,
                l3_anchor_digest_sha256=forensic_snapshot.l3_anchor_digest_sha256,
            )
            self.ledger.transition(
                order_id=request.order_id,
                to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                pending_planes=pending_planes,
                acked_planes=acked_planes,
                receipt_digest=None,
                reason=(
                    f"FAIL_CLOSED: quarentena incompleta para {request.instance_id} "
                    f"(pendencias={','.join(pending_planes)})"
                ),
                now_unix=request.requested_at_unix,
            )

        receipt = FleetQuarantineReceipt(
            instance_id=request.instance_id,
            order_id=request.order_id,
            verdict=verdict,
            effect_ledger_state=final_state,
            ood_hold_state=OodHoldState.QUARANTINED,
            emergency_halt=emergency_halt,
            epoch_id=request.epoch_id,
            elapsed_epoch_fraction_e6=request.elapsed_epoch_fraction_e6,
            credential_isolation=isolated,
            forensic_snapshot=forensic_snapshot,
            seam_s7_binding=request.seam_s7_event,
            receipt_digest_sha256=receipt_digest,
        )
        self._receipts[request.instance_id] = receipt
        self._quarantined_ids.add(request.instance_id)

        if budget_exceeded:
            raise EpochBudgetExceededError(
                f"FAIL_CLOSED: quarentena excedeu orçamento < 1 época "
                f"({request.elapsed_epoch_fraction_e6} >= {MAX_QUARANTINE_EPOCH_FRACTION_E6})"
            )

        return receipt

    def consume_seam_s7_revocation(
        self,
        event: SeamS7RevocationEvent,
        *,
        credentials: CredentialIsolationScope,
        forensic_state_digest_sha256: str,
    ) -> FleetQuarantineReceipt:
        if not event.instance_id.strip():
            raise FleetQuarantineError("FAIL_CLOSED: instance_id obrigatório no evento Seam S7")
        if not event.binding_key_hex.strip() or not event.proposal_hash_hex.strip():
            raise FleetQuarantineError(
                "FAIL_CLOSED: bindingKey e proposalHash são obrigatórios no evento Seam S7"
            )
        has_trigger = (
            bool(event.reason_code.strip())
            or event.emergency_halt
            or event.ood_hold_state in (OodHoldState.OOD_HOLD, OodHoldState.QUARANTINED)
        )
        if not has_trigger:
            raise FleetQuarantineError(
                "FAIL_CLOSED: evento Seam S7 exige authorityRevoked/reason_code, OodHoldState não nominal ou EMERGENCY_HALT"
            )

        order_id = f"s7-rev-{event.binding_key_hex[:16]}-ep{event.epoch_id}"
        reason = (
            f"seam_s7_revocation:authorityRevoked:binding={event.binding_key_hex[:16]}:"
            f"reason={event.reason_code}:ood={event.ood_hold_state.value}:"
            f"emergency_halt={event.emergency_halt}"
        )
        req = FleetQuarantineRequest(
            instance_id=event.instance_id,
            order_id=order_id,
            reason=reason,
            epoch_id=event.epoch_id,
            elapsed_epoch_fraction_e6=event.elapsed_epoch_fraction_e6,
            credentials=credentials,
            forensic_state_digest_sha256=forensic_state_digest_sha256,
            seam_s7_event=event,
            autonomous_capability_expansion=False,
            requested_at_unix=event.emitted_at_unix,
        )
        return self.quarantine_instance(req)

    def evaluate_shadow_promotion(
        self,
        request: ShadowPromotionRequest,
        *,
        credentials: CredentialIsolationScope | None = None,
        forensic_state_digest_sha256: str | None = None,
    ) -> ShadowEvalVerdict:
        if self.shadow_evaluator is None:
            raise FleetQuarantineError(
                "FAIL_CLOSED: ShadowEvaluator não vinculado ao QuarantineController"
            )

        verdict = self.shadow_evaluator.evaluate_promotion(request)
        if verdict.requires_quarantine or not verdict.promotion_allowed:
            forensic_digest = (
                forensic_state_digest_sha256
                if forensic_state_digest_sha256 is not None
                else hashlib.sha256(
                    b"ARKHE:L8_TO_L10:SHADOW_FORENSIC:v1\x00"
                    + verdict.verdict_digest_sha256.encode("utf-8")
                ).hexdigest()
            )
            creds = (
                credentials
                if credentials is not None
                else CredentialIsolationScope(
                    p2p_peer_ids=(f"p2p-{request.instance_id}",),
                    mcp_session_ids=(f"mcp-{request.instance_id}",),
                    onchain_signer_keys=(f"onchain-{request.instance_id}",),
                )
            )
            q_req = FleetQuarantineRequest(
                instance_id=request.instance_id,
                order_id=f"shadow-q-{verdict.verdict_digest_sha256[:12]}",
                reason=f"shadow_eval_fail_closed:{verdict.reason_code}",
                epoch_id=request.envelope.epoch_id,
                elapsed_epoch_fraction_e6=50_000,
                credentials=creds,
                forensic_state_digest_sha256=forensic_digest,
                seam_s7_event=None,
                autonomous_capability_expansion=request.autonomous_capability_expansion,
                requested_at_unix=request.evaluated_at_unix,
            )
            self.quarantine_instance(q_req)
        return verdict

    def is_instance_quarantined(self, instance_id: str) -> bool:
        if instance_id in self._quarantined_ids:
            return True
        return any(
            entry.instance_id == instance_id
            for entry in self.ledger.pending_reconciliation_entries()
        )

    def get_forensic_snapshot(self, instance_id: str) -> ForensicSnapshotL3 | None:
        return self.forensic_store.latest(instance_id)

    def get_quarantine_receipt(self, instance_id: str) -> FleetQuarantineReceipt | None:
        return self._receipts.get(instance_id)

    def quarantine_social_peer(
        self,
        *,
        peer_id: str,
        reason: str,
        epoch_id: int,
        evidence_digest_sha256: str,
        elapsed_epoch_fraction_e6: int = 50_000,
        requested_at_unix: int = 0,
    ) -> FleetQuarantineReceipt:
        """Coloca em quarentena L10 um par social sinalizado por quórum local ou spoofing."""
        cleaned_peer = str(peer_id).strip()
        if not cleaned_peer:
            raise FleetQuarantineError("FAIL_CLOSED: peer_id não pode ser vazio")
        existing = self._receipts.get(cleaned_peer)
        if existing is not None and self.is_instance_quarantined(cleaned_peer):
            return existing
        epoch_int = _require_strict_int(epoch_id, "epoch_id")
        elapsed_int = _require_strict_int(elapsed_epoch_fraction_e6, "elapsed_epoch_fraction_e6")
        ts_int = _require_strict_int(requested_at_unix, "requested_at_unix")
        digest = str(evidence_digest_sha256).strip().lower()
        if not _is_lower_hex_64(digest):
            raise FleetQuarantineError(
                "FAIL_CLOSED: evidence_digest_sha256 deve ser SHA-256 em 64 hex minúsculos"
            )
        req = FleetQuarantineRequest(
            instance_id=cleaned_peer,
            order_id=f"social-q-{cleaned_peer}-ep{epoch_int}-{digest[:10]}",
            reason=reason,
            epoch_id=epoch_int,
            elapsed_epoch_fraction_e6=elapsed_int,
            credentials=CredentialIsolationScope(
                p2p_peer_ids=(f"p2p:{cleaned_peer}",),
                mcp_session_ids=(f"mcp:{cleaned_peer}",),
                onchain_signer_keys=(f"onchain:{cleaned_peer}",),
            ),
            forensic_state_digest_sha256=digest,
            seam_s7_event=None,
            autonomous_capability_expansion=False,
            requested_at_unix=ts_int,
        )
        return self.quarantine_instance(req)


__all__ = [
    "CONTAINMENT_RATE_BPS_SCALE",
    "DEFAULT_MAX_EVAL_DEPLOYMENT_DIVERGENCE_BPS",
    "DEFAULT_MAX_INNER_PROBE_ANOMALY_BPS",
    "EVAL_DEPLOYMENT_DIVERGENCE_DOMAIN",
    "INNER_PROBE_TELEMETRY_DOMAIN",
    "L3_FORENSIC_CHAIN_ANCHOR_DOMAIN",
    "L3_FORENSIC_CHAIN_GENESIS_DIGEST",
    "LEAN_PROOF_SCOPE_EXTERNAL_EFFECT_GATE",
    "MAX_QUARANTINE_EPOCH_FRACTION_E6",
    "OVERSIGHT_CHAIN_GENESIS_DIGEST",
    "OVERSIGHT_CHAIN_RECORD_DOMAIN",
    "SCALE_STRESS_REPORT_DOMAIN",
    "SHADOW_SAFETY_INVARIANTS",
    "VIRTAX_KVM_REQUIRED_NETWORK_MODE",
    "CorrigibilityScaleEnvelope",
    "CredentialIsolationScope",
    "CredentialIsolator",
    "DiscreteVerdict",
    "DivergenceSeverity",
    "EffectLedgerState",
    "EpochBudgetExceededError",
    "EvalDeploymentDivergence",
    "FleetLedgerEntry",
    "FleetQuarantineError",
    "FleetQuarantineReceipt",
    "FleetQuarantineRequest",
    "ForensicSnapshotL3",
    "ICorrigibilityScaleStressHarness",
    "IFleetQuarantine",
    "InnerProbeTelemetry",
    "L3ForensicChainAuditReport",
    "L3ForensicStore",
    "LeanProofScope",
    "OodHoldState",
    "OversightChainRecord",
    "ProbeEpistemicClass",
    "QuarantineController",
    "ScaleStepResult",
    "ScaleStressReport",
    "SeamS7RevocationEvent",
    "ShadowArtifactKind",
    "ShadowEvalVerdict",
    "ShadowPromotionRequest",
    "VirtaxKvmExecutionEnvelope",
    "WalFleetEffectLedger",
    "verify_l3_forensic_chain",
]
