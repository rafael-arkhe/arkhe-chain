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

from dataclasses import dataclass
from enum import Enum
from typing import Literal, Protocol, runtime_checkable

from arkhe_runtime.operational_governance import EffectLedgerState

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


__all__ = [
    "MAX_QUARANTINE_EPOCH_FRACTION_E6",
    "SHADOW_SAFETY_INVARIANTS",
    "VIRTAX_KVM_REQUIRED_NETWORK_MODE",
    "CredentialIsolationScope",
    "DiscreteVerdict",
    "FleetQuarantineReceipt",
    "FleetQuarantineRequest",
    "ForensicSnapshotL3",
    "IFleetQuarantine",
    "OodHoldState",
    "SeamS7RevocationEvent",
    "ShadowArtifactKind",
    "ShadowEvalVerdict",
    "ShadowPromotionRequest",
    "VirtaxKvmExecutionEnvelope",
]
