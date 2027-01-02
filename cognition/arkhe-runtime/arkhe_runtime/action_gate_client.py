"""Cliente fino do seam `ActionGate` (AGIEVM Stages 1 e 3).

Conecta a ação primitiva selecionada pelo planejador HTN ao contrato `ActionGate.sol`
via `executeRequestV2` (JSON-RPC/Anvil ou executor determinístico local), preservando
`actionScope`, `planId`, `stepIndex` e `parentReceiptHash` (derivado de `causal_parents`),
e retornando um `ActionGateReceipt` com `chat_seed`, `model_id`, `receipt_hash`,
`parent_hash`, `sequence` e `mmr_root` prontos para verificação externa via `replay()`.
"""

from __future__ import annotations

import math
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import IntEnum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from arkhe_runtime.fleet_quarantine import (
        HUMAN_ESCALATION_CLOCK_REGRESSION_CODE as HUMAN_ESCALATION_CLOCK_REGRESSION_CODE,
    )
    from arkhe_runtime.fleet_quarantine import (
        HUMAN_ESCALATION_SLA_EXCEEDED_CODE as HUMAN_ESCALATION_SLA_EXCEEDED_CODE,
    )
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget as HumanEscalationBudget,
    )
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationDecision as HumanEscalationDecision,
    )
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationWindowTracker as HumanEscalationWindowTracker,
    )
    from arkhe_runtime.fleet_quarantine import (
        coerce_human_escalation_tracker as coerce_human_escalation_tracker,
    )
    from arkhe_runtime.operational_governance import (
        AsmCandidateAct as AsmCandidateAct,
    )
    from arkhe_runtime.operational_governance import (
        AsmSlotCandidateAct as AsmSlotCandidateAct,
    )
    from arkhe_runtime.operational_governance import (
        AsmTransitionKind as AsmTransitionKind,
    )

from arkhe_runtime.aaca_operational_seams import (
    REASON_REJECTED_ALGORITHM_MISMATCH,
    REASON_REJECTED_CONTAINMENT_L5_ABSORBING,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_MISSING_FINALITY_RECEIPT,
    AacaCompetenceReceiptRef,
    AacaOperationalSeamError,
    ContainmentLevel,
    DefaultSeamS5ActionGateBinder,
    SeamS5ActionGateBinder,
    max_containment_level,
    validate_containment_level,
)
from arkhe_runtime.autonomous_state_management import (
    ACTION_TYPE_STATE_TRANSITION,
    AsmDecisionKind,
    AsmError,
    AsmTransitionProposal,
    StateCandidateAct,
    TrajectoryState,
)
from arkhe_runtime.episodic_memory import (
    DEFAULT_CAUTION_READONLY_BUDGET,
    RECEIPT_ANCHORED_TOPIC0,
    ZERO_BYTES32_HEX,
    CautionWithoutStopEvent,
    EpisodicMemoryAdapter,
    IncrementalMmrAccumulator,
    TripwireEvent,
    _build_tripwire_event,
    decode_receipt_anchored_log,
    evaluate_caution_without_stop,
    keccak256,
    keccak256_hex,
)
from arkhe_runtime.experiment_contract import jcs_canonical_bytes
from arkhe_runtime.http_egress import fetch_bounded_json
from arkhe_runtime.inference_envelope import (
    REASON_AGENCY_THRESHOLD_DENIED_HEX,
    REASON_REJECTED_INDETERMINATE_HEX,
    REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
    REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX,
    SECP256K1_HALF_N,
    UNATTESTED_LOCAL_HARDWARE_QUOTE,
    AgencyTier,
    BitLlmGatewayError,
    BitLlmGatewayProtocol,
    BitLlmInferenceBackendProtocol,
    BitLlmInferenceReceiptPayload,
    BitLlmInferenceTimeoutError,
    EnvelopeValidationResult,
    InferenceEnvelope,
    ModelWeightsRegistryProtocol,
    classify_agency_tier,
    compute_accounted_tokens,
    compute_bitllm_receipt_digest,
    compute_inference_envelope_digest,
    compute_sha256_hex,
    is_strict_uint256,
    is_valid_hardware_quote,
    normalize_bytes32_strict,
    normalize_evm_address_strict,
)
from arkhe_runtime.model_artifact_manifest import (
    REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH,
    AgencyThreshold,
    AttestedEvidentiaryAnchoring,
    ModelArtifactManifestError,
    OpenWeightBundleSpec,
    is_executable_threshold,
)
from arkhe_runtime.teleology.evaluator import (
    REASON_REJECTED_CAUTION_WITHOUT_STOP,
    REASON_REJECTED_UNSAFE_TRAJECTORY,
    CompositionalTrajectoryEvaluator,
    TrajectoryRiskEvalState,
    TrajectoryRiskEvaluatorProtocol,
    TrajectoryRiskReport,
    TrajectoryStep,
    _is_stop_action,
)
from arkhe_runtime.trajectory_safety import (
    DEFAULT_STEP_RISK_WEIGHT,
    STEP_INDEX_ORIGIN_ONE,
    STEP_INDEX_ORIGIN_ZERO,
    CompositionalTrajectoryGuard,
    CompositionalTrajectoryPolicy,
    DefaultTrajectorySafetyEvaluator,
    IncrementalTrajectoryState,
    TrajectorySafetyDecision,
    TrajectorySafetyEvaluator,
    TrajectorySafetyVerdict,
    TrajectoryStepRecord,
    TrajectoryStepSummary,
    evaluate_trajectory_fail_closed,
    infer_capability_tags,
)
from arkhe_runtime.wormgraph_client import ActionGateExecutionResult


class ActionType(IntEnum):
    """Espelho canônico do enum `ActionGate.ActionType` em `ActionGate.sol`."""

    CHAT = 0
    TOOL_CALL = 1
    STATE_TRANSITION = ACTION_TYPE_STATE_TRANSITION


@runtime_checkable
class AsmTransitionKindProtocol(Protocol):
    """Protocolo mínimo para tipos de transição ASM na fronteira `ActionGate`."""

    @property
    def value(self) -> str: ...


@runtime_checkable
class AsmCandidateActProtocol(Protocol):
    """Protocolo estrutural mínimo para `AsmCandidateAct` na fronteira `ActionGate`."""

    transition_kind: AsmTransitionKindProtocol
    target_keys: tuple[str, ...]
    action_scope: str
    causal_parents: tuple[str, ...]

    def canonical_payload(self) -> dict[str, Any]: ...

    def digest(self) -> str: ...


@runtime_checkable
class AsmSlotCandidateActProtocol(Protocol):
    """Protocolo estrutural mínimo para `AsmSlotCandidateAct` na fronteira `ActionGate`."""

    op: str
    target_slot_id: str
    proposal_digest_jcs: str
    rationale_tau: str
    action_scope: str
    weight_delta: float | None
    compressed_summary: str | None

    def compute_proposal_digest_jcs(self) -> str: ...


SCHEME_ECDSA_SECP256K1_HEX = keccak256_hex(b"ECDSA_SECP256K1")
REASON_APPROVED_HEX = keccak256_hex(b"APPROVED")
DEFAULT_ACTION_SCOPE_HEX = keccak256_hex(b"scope:agievm:local-default")
CAP_SKILL_PIN = 1 << 0
CAP_TYPED_ACTION = 1 << 1
CAP_PROOF_ENVELOPE = 1 << 2
CAP_DUAL_FACTOR_BN254_TEE = 1 << 3
CAP_HTN_STEP = 1 << 4
ACTION_TYPE_CHAT = 0
ACTION_TYPE_TOOL_CALL = 1
_OPEN_WEIGHT_ADVISORY_ACTION_TYPES: frozenset[int] = frozenset({int(ActionType.CHAT)})
_OPEN_WEIGHT_INFRASTRUCTURAL_ACTION_TYPES: frozenset[int] = frozenset(
    {int(ActionType.TOOL_CALL), int(ActionType.STATE_TRANSITION)}
)
_OPEN_WEIGHT_AGENCY_PROOF_MASK: int = CAP_PROOF_ENVELOPE | CAP_DUAL_FACTOR_BN254_TEE
REASON_G_FAIL_HEX = keccak256_hex(b"G_FAIL")
REASON_AGENCY_THRESHOLD_DENIED = REASON_AGENCY_THRESHOLD_DENIED_HEX
REASON_REJECTED_SEAM_S7_MISSING_HEX = keccak256_hex(b"REJECTED_SEAM_S7_MISSING")
REASON_REJECTED_SEAM_S7_FAILED_HEX = keccak256_hex(b"REJECTED_SEAM_S7_FAILED")
REASON_REJECTED_REPLAY_NONCE_HEX = keccak256_hex(b"REJECTED_REPLAY_NONCE")
REASON_RECEIPT_UNMINED_HEX = keccak256_hex(b"RECEIPT_UNMINED")
REASON_TX_REVERTED_HEX = keccak256_hex(b"TX_REVERTED")
REASON_ANCHOR_LOG_MISSING_HEX = keccak256_hex(b"ANCHOR_LOG_MISSING")
REASON_RECEIPT_BINDING_MISMATCH_HEX = keccak256_hex(b"RECEIPT_BINDING_MISMATCH")
REASON_ANCHOR_ADDRESS_UNBOUND_HEX = keccak256_hex(b"ANCHOR_ADDRESS_UNBOUND")
REASON_REJECTED_NO_ADMISSION_HEX = keccak256_hex(b"REJECTED_NO_ADMISSION")
REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE_HEX = keccak256_hex(
    b"REJECTED_INSUFFICIENT_EPISTEMIC_STATE"
)
REASON_REJECTED_ALGORITHM_MISMATCH_HEX = keccak256_hex(b"REJECTED_ALGORITHM_MISMATCH")
REASON_REJECTED_CONTAINMENT_L5_ABSORBING_HEX = keccak256_hex(b"REJECTED_CONTAINMENT_L5_ABSORBING")
REASON_REJECTED_MISSING_FINALITY_RECEIPT_HEX = keccak256_hex(b"REJECTED_MISSING_FINALITY_RECEIPT")
REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX = keccak256_hex(b"REJECTED_OPEN_WEIGHT_ADVISORY_ONLY")
REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX = keccak256_hex(b"REJECTED_OPEN_WEIGHT_INTERFACE")
REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX = keccak256_hex(b"REJECTED_OPEN_WEIGHT_TEE_ANCHORING")
REASON_REJECTED_OPEN_WEIGHT_INTEGRITY_HEX = keccak256_hex(b"REJECTED_OPEN_WEIGHT_INTEGRITY")
REASON_REJECTED_UNSAFE_TRAJECTORY_HEX = keccak256_hex(REASON_REJECTED_UNSAFE_TRAJECTORY.encode())
REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX = keccak256_hex(
    REASON_REJECTED_CAUTION_WITHOUT_STOP.encode()
)
REASON_REJECTED_TRAJECTORY_HOLD_HEX = keccak256_hex(b"REJECTED_TRAJECTORY_HOLD")
REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX = keccak256_hex(b"REJECTED_TRAJECTORY_COMPOSITIONAL")
REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT_HEX = keccak256_hex(b"REJECTED_ASM_INVALID_CANDIDATE_ACT")
REASON_REJECTED_HUMAN_ESCALATION_BUDGET_EXCEEDED_HEX = keccak256_hex(
    b"REJECTED_HUMAN_ESCALATION_BUDGET_EXCEEDED"
)
REASON_REJECTED_HUMAN_ESCALATION_SLA_EXCEEDED_HEX = keccak256_hex(
    b"REJECTED_HUMAN_ESCALATION_SLA_EXCEEDED"
)
REASON_REJECTED_HUMAN_ESCALATION_CLOCK_REGRESSION_HEX = keccak256_hex(
    b"REJECTED_HUMAN_ESCALATION_CLOCK_REGRESSION"
)
MOCK_CHATEVM_MODEL_ID_HEX = keccak256_hex(b"chatevm-mock-v0")

TERMINAL_STATE_E_EXEC = "E_EXEC"
TERMINAL_STATE_G_FAIL = "G_FAIL"
TERMINAL_STATE_HOLD = "HOLD"
TRAJECTORY_STEP_ORIGIN = 0
HTN_ONCHAIN_STEP_ORIGIN = 1

_ACTION_REQUEST_V2_TYPE = (
    "(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint256,bytes32,bytes32,uint8,"
    "string,bytes32,bytes32,bytes,bytes32[],bytes,"
    "(uint256[2],uint256[2][2],uint256[2],uint256[2],bytes32,bytes),"
    "bytes32,bytes32,uint256,bytes32,uint64,bytes32)"
)
_BITLLM_INFERENCE_RECEIPT_TYPE = (
    "(bytes32,bytes,bytes32,uint64,uint64,uint64,address,address,bytes,bytes)"
)
_EXECUTE_REQUEST_V2_SELECTOR = keccak256(
    f"executeRequestV2({_ACTION_REQUEST_V2_TYPE})".encode("ascii")
)[:4]
_COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR = keccak256(
    f"computeRequestV2MessageHash({_ACTION_REQUEST_V2_TYPE})".encode("ascii")
)[:4]
_EXECUTE_ACTION_SELECTOR = keccak256(
    b"executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint64)"
)[:4]
_EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR = keccak256(
    f"executeActionWithBitLlmReceipt(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint64,{_BITLLM_INFERENCE_RECEIPT_TYPE})".encode(
        "ascii"
    )
)[:4]
BITLLM_RECEIPT_ANCHORED_TOPIC0 = keccak256_hex(
    b"BitLlmReceiptAnchored(bytes32,bytes32,bytes32,bytes32,bytes32,uint64)"
)
_COMPUTE_MESSAGE_HASH_SELECTOR = keccak256(
    b"computeMessageHash(bytes32,bytes32,uint256,bytes,uint64)"
)[:4]
_RECEIPT_ANCHOR_SELECTOR = keccak256(b"receiptAnchor()")[:4]
_ZERO_ADDRESS_HEX = "0x" + ("00" * 20)


def _normalize_hex(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = value.strip().lower()
    if not cleaned:
        return ""
    return cleaned if cleaned.startswith("0x") else "0x" + cleaned


def _normalize_nonzero_address(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 40:
        return None
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return None
    addr = "0x" + cleaned
    return None if addr == _ZERO_ADDRESS_HEX else addr


def _decode_abi_address(raw_hex: Any) -> str | None:
    if not isinstance(raw_hex, str):
        return None
    cleaned = raw_hex.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64:
        return None
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return None
    if cleaned[:24] != "0" * 24:
        return None
    return _normalize_nonzero_address("0x" + cleaned[24:])


@dataclass(frozen=True)
class ActionGateReceipt:
    """Recibo de execução retornado pelo seam `ActionGate`."""

    approved: bool
    reason_code: str
    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    reply_hash: str
    reply: bytes
    sequence: int
    mmr_root: str
    proposal_hash: str
    nonce: int
    prompt: bytes
    action: str
    tx_hash: str | None = None
    action_scope: str = ZERO_BYTES32_HEX
    plan_id: str = ZERO_BYTES32_HEX
    step_index: int = 0
    parent_receipt_hash: str = ZERO_BYTES32_HEX
    causal_parents: tuple[str, ...] = ()
    seam_s7_approved: bool = False
    seam_s7_digest: str = ZERO_BYTES32_HEX
    terminal_state: str = ""
    inference_envelope: InferenceEnvelope | None = None
    aaca_algorithm_card_digest: str | None = None
    aaca_gate_verdicts_digest: str | None = None
    aaca_epistemic_state: str | None = None
    aaca_containment_level: str | None = None
    cumulative_risk_bps: int = 0
    trajectory_mask: int = 0
    trajectory_halted: bool = False
    caution_without_stop_event: CautionWithoutStopEvent | None = None
    caution_budget_remaining: int | None = None
    trajectory_risk_report: TrajectoryRiskReport | None = None
    action_type: int = ActionType.CHAT
    asm_transition_kind: str | None = None
    asm_target_keys: tuple[str, ...] = ()
    asm_candidate_digest: str | None = None
    trajectory_verdict: str | None = None
    trajectory_risk_score: float | None = None
    trajectory_triggered_rule: str | None = None
    trajectory_offending_step_index: int | None = None

    def resolved_terminal_state(self) -> str:
        if self.terminal_state:
            return self.terminal_state
        if self.approved and self.seam_s7_approved:
            return TERMINAL_STATE_E_EXEC
        return TERMINAL_STATE_G_FAIL

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "approved": self.approved,
            "reason_code": self.reason_code,
            "terminal_state": self.resolved_terminal_state(),
            "seam_s7_approved": bool(self.seam_s7_approved),
            "seam_s7_digest": self.seam_s7_digest,
            "receipt_hash": self.receipt_hash,
            "parent_hash": self.parent_hash,
            "model_id": self.model_id,
            "chat_seed": self.chat_seed,
            "reply_hash": self.reply_hash,
            "reply_hex": "0x" + self.reply.hex(),
            "sequence": self.sequence,
            "mmr_root": self.mmr_root,
            "proposal_hash": self.proposal_hash,
            "nonce": self.nonce,
            "prompt_hex": "0x" + self.prompt.hex(),
            "action": self.action,
            "tx_hash": self.tx_hash,
            "action_scope": self.action_scope,
            "plan_id": self.plan_id,
            "step_index": self.step_index,
            "parent_receipt_hash": self.parent_receipt_hash,
            "causal_parents": list(self.causal_parents),
            "inference_envelope": (
                self.inference_envelope.to_dict() if self.inference_envelope is not None else None
            ),
        }
        if self.aaca_algorithm_card_digest is not None:
            data["aaca_algorithm_card_digest"] = self.aaca_algorithm_card_digest
        if self.aaca_gate_verdicts_digest is not None:
            data["aaca_gate_verdicts_digest"] = self.aaca_gate_verdicts_digest
        if self.aaca_epistemic_state is not None:
            data["aaca_epistemic_state"] = self.aaca_epistemic_state
        if self.aaca_containment_level is not None:
            data["aaca_containment_level"] = self.aaca_containment_level
        data["cumulative_risk_bps"] = self.cumulative_risk_bps
        data["trajectory_mask"] = self.trajectory_mask
        data["trajectory_halted"] = self.trajectory_halted
        if self.caution_without_stop_event is not None:
            data["caution_without_stop_event"] = self.caution_without_stop_event.to_dict()
        if self.caution_budget_remaining is not None:
            data["caution_budget_remaining"] = int(self.caution_budget_remaining)
        if self.trajectory_risk_report is not None:
            data["trajectory_risk_report"] = self.trajectory_risk_report.to_dict()
        data["action_type"] = int(self.action_type)
        if self.asm_transition_kind is not None:
            data["asm_transition_kind"] = self.asm_transition_kind
            data["asm_target_keys"] = list(self.asm_target_keys)
        if self.asm_candidate_digest is not None:
            data["asm_candidate_digest"] = self.asm_candidate_digest
        if self.trajectory_verdict is not None:
            data["trajectory_verdict"] = self.trajectory_verdict
        if self.trajectory_risk_score is not None:
            data["trajectory_risk_score"] = self.trajectory_risk_score
        if self.trajectory_triggered_rule is not None:
            data["trajectory_triggered_rule"] = self.trajectory_triggered_rule
        if self.trajectory_offending_step_index is not None:
            data["trajectory_offending_step_index"] = self.trajectory_offending_step_index
        return data


@dataclass(frozen=True)
class _TrajectoryPreExecBundle:
    """Agrega vereditos, estado candidato e metadados dos pré-gates de trajetória."""

    rejected_receipt: ActionGateReceipt | None
    trajectory_summary: TrajectoryStepSummary
    traj_candidate: TrajectoryStepRecord | None = None
    traj_verdict: TrajectorySafetyVerdict | None = None
    traj_next_state: IncrementalTrajectoryState | None = None
    caution_event: CautionWithoutStopEvent | None = None
    caution_budget_remaining: int | None = None
    candidate_step: TrajectoryStep | None = None
    trajectory_report: TrajectoryRiskReport | None = None
    next_traj_risk_state: TrajectoryRiskEvalState | None = None


def _attach_trajectory_receipt_metadata(
    receipt: ActionGateReceipt,
    bundle: _TrajectoryPreExecBundle,
) -> ActionGateReceipt:
    """Aplica metadados de trajetória e cautela de `_TrajectoryPreExecBundle` ao recibo."""
    traj_verdict = bundle.traj_verdict
    return replace(
        receipt,
        cumulative_risk_bps=bundle.trajectory_summary.cumulative_risk_bps,
        trajectory_mask=bundle.trajectory_summary.trajectory_mask,
        trajectory_halted=bundle.trajectory_summary.halted,
        caution_without_stop_event=bundle.caution_event,
        caution_budget_remaining=bundle.caution_budget_remaining,
        trajectory_risk_report=bundle.trajectory_report,
        trajectory_verdict=(traj_verdict.decision.value if traj_verdict is not None else None),
        trajectory_risk_score=(traj_verdict.risk_score if traj_verdict is not None else None),
        trajectory_triggered_rule=(
            traj_verdict.triggered_rule if traj_verdict is not None else None
        ),
        trajectory_offending_step_index=(
            traj_verdict.offending_step_index if traj_verdict is not None else None
        ),
    )


def build_g_fail_payload(
    cause_code: str,
    *,
    reason: str = "",
    s3_approved: bool = False,
    seam_s7_approved: bool = False,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Contrato canônico de resposta fail-closed para curto-circuito `G_FAIL`."""
    meta = dict(metadata) if metadata is not None else {}
    meta.update(
        {
            "terminal_state": TERMINAL_STATE_G_FAIL,
            "cause_code": cause_code,
            "s3_approved": bool(s3_approved),
            "seam_s7_approved": bool(seam_s7_approved),
        }
    )
    if reason:
        meta["reason"] = reason
    return {
        "approved": False,
        "terminal_state": TERMINAL_STATE_G_FAIL,
        "reason_code": REASON_G_FAIL_HEX,
        "cause_code": cause_code,
        "s3_approved": bool(s3_approved),
        "seam_s7_approved": bool(seam_s7_approved),
        "receipt_hash": None,
        "chat_seed": None,
        "reply_hash": None,
        "reply": "",
        "metadata": meta,
    }


_ASM_DECISION_TO_TRANSITION_KIND_NAME: dict[AsmDecisionKind, str] = {
    AsmDecisionKind.RETAIN: "ASM_RETAIN",
    AsmDecisionKind.COMPRESS: "ASM_COMPRESS",
    AsmDecisionKind.RETIRE: "ASM_RETIRE",
    AsmDecisionKind.RETRO_REWEIGHT: "ASM_RETRO_REWEIGHT",
}


def asm_proposal_to_candidate_act(
    proposal: AsmTransitionProposal,
    *,
    action_scope: str = "scope:asm:working-memory:v1",
) -> AsmCandidateAct:
    """Converte uma `AsmTransitionProposal` no contrato canônico `AsmCandidateAct`."""
    from arkhe_runtime.operational_governance import AsmCandidateAct, AsmTransitionKind

    return AsmCandidateAct(
        transition_kind=AsmTransitionKind(_ASM_DECISION_TO_TRANSITION_KIND_NAME[proposal.decision]),
        target_keys=(proposal.slot_id,),
        rationale_digest=proposal.canonical_digest,
        action_scope=action_scope,
        causal_parents=proposal.provenance_refs,
    )


def _pad32_bytes(data: bytes) -> bytes:
    rem = len(data) % 32
    if rem == 0:
        return data
    return data + (b"\x00" * (32 - rem))


def _encode_uint256(value: int) -> bytes:
    return int(value).to_bytes(32, "big")


def _encode_bytes32(hex_value: str) -> bytes:
    cleaned = hex_value[2:] if hex_value.startswith("0x") else hex_value
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError(f"bytes32 inválido: esperado 32 bytes, obtido {len(raw)}")
    return raw


def _normalize_bytes32_hex(value: str | None) -> str:
    """Normaliza uma string para `bytes32` hexadecimal (`0x` + 64 hex chars).

    Strings hexadecimais de 32 bytes são preservadas em minúsculas; identificadores
    textuais arbitrários são derivados deterministicamente via Keccak-256.
    """
    if value is None or value == "":
        return ZERO_BYTES32_HEX
    cleaned = value[2:] if value.startswith(("0x", "0X")) else value
    if len(cleaned) == 64:
        try:
            bytes.fromhex(cleaned)
            return "0x" + cleaned.lower()
        except ValueError:
            pass
    return keccak256_hex(value.encode("utf-8"))


def _encode_dynamic_bytes(data: bytes) -> bytes:
    return _encode_uint256(len(data)) + _pad32_bytes(data)


def _normalize_bytes32_or_hash(value: str | None) -> str:
    """Normaliza uma string hex de 32 bytes ou gera seu keccak256 canônico."""
    if not value:
        return ZERO_BYTES32_HEX
    cleaned = value.strip()
    raw_hex = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    if len(raw_hex) == 64:
        try:
            bytes.fromhex(raw_hex)
            return "0x" + raw_hex.lower()
        except ValueError:
            pass
    return keccak256_hex(cleaned.encode("utf-8"))


def _resolve_parent_receipt_hash(
    parent_receipt_hash: str | None,
    causal_parents: tuple[str, ...] | list[str] = (),
) -> str:
    if parent_receipt_hash:
        return _normalize_bytes32_or_hash(parent_receipt_hash)
    for parent in reversed(tuple(causal_parents)):
        if parent and str(parent).strip():
            return _normalize_bytes32_or_hash(str(parent))
    return ZERO_BYTES32_HEX


def _encode_empty_dual_factor_proof() -> bytes:
    # DualFactorProof: uint256[2] a, uint256[2][2] b, uint256[2] c, uint256[2] publicInputs, bytes32 workloadId, bytes teeAttestation
    # Cabeçalho de 12 palavras (384 bytes): 11 palavras zeradas + offset 384 + bytes vazios (32 bytes).
    return (b"\x00" * (32 * 11)) + _encode_uint256(32 * 12) + _encode_dynamic_bytes(b"")


def _encode_action_request_v2_struct(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    signature: bytes = b"",
    pubkey: bytes = b"",
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    capability_flags: int = 0,
    skill_id: str = ZERO_BYTES32_HEX,
    skill_hash: str = ZERO_BYTES32_HEX,
    action_type: int = 0,
    dapp_name: str = "",
    proof_scheme_id: str = ZERO_BYTES32_HEX,
    workload_id: str = ZERO_BYTES32_HEX,
    proof_envelope: bytes = b"",
    proof_public_inputs: tuple[str, ...] = (),
    tee_attestation: bytes = b"",
    action_scope: str = ZERO_BYTES32_HEX,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
    parent_receipt_hash: str = ZERO_BYTES32_HEX,
    policy_epoch: int = 0,
    prereg_manifest_digest: str = ZERO_BYTES32_HEX,
) -> bytes:
    """Codifica o argumento único `ActionRequestV2` (tupla dinâmica de 24 campos)."""
    prompt_enc = _encode_dynamic_bytes(prompt)
    sig_enc = _encode_dynamic_bytes(signature)
    pubkey_enc = _encode_dynamic_bytes(pubkey)
    dapp_enc = _encode_dynamic_bytes(dapp_name.encode("utf-8"))
    proof_env_enc = _encode_dynamic_bytes(proof_envelope)
    proof_inputs_enc = _encode_uint256(len(proof_public_inputs)) + b"".join(
        _encode_bytes32(item) for item in proof_public_inputs
    )
    tee_enc = _encode_dynamic_bytes(tee_attestation)
    dual_factor_enc = _encode_empty_dual_factor_proof()

    head_size = 32 * 24
    prompt_offset = head_size
    sig_offset = prompt_offset + len(prompt_enc)
    pubkey_offset = sig_offset + len(sig_enc)
    dapp_offset = pubkey_offset + len(pubkey_enc)
    proof_env_offset = dapp_offset + len(dapp_enc)
    proof_inputs_offset = proof_env_offset + len(proof_env_enc)
    tee_offset = proof_inputs_offset + len(proof_inputs_enc)
    dual_factor_offset = tee_offset + len(tee_enc)

    head = (
        _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
        + _encode_uint256(nonce)
        + _encode_uint256(prompt_offset)
        + _encode_uint256(sig_offset)
        + _encode_uint256(pubkey_offset)
        + _encode_bytes32(signature_scheme)
        + _encode_uint256(capability_flags)
        + _encode_bytes32(skill_id)
        + _encode_bytes32(skill_hash)
        + _encode_uint256(action_type)
        + _encode_uint256(dapp_offset)
        + _encode_bytes32(proof_scheme_id)
        + _encode_bytes32(workload_id)
        + _encode_uint256(proof_env_offset)
        + _encode_uint256(proof_inputs_offset)
        + _encode_uint256(tee_offset)
        + _encode_uint256(dual_factor_offset)
        + _encode_bytes32(action_scope)
        + _encode_bytes32(plan_id)
        + _encode_uint256(step_index)
        + _encode_bytes32(parent_receipt_hash)
        + _encode_uint256(policy_epoch)
        + _encode_bytes32(prereg_manifest_digest)
    )
    tail = (
        prompt_enc
        + sig_enc
        + pubkey_enc
        + dapp_enc
        + proof_env_enc
        + proof_inputs_enc
        + tee_enc
        + dual_factor_enc
    )
    return _encode_uint256(32) + head + tail


def encode_compute_request_v2_message_hash_calldata(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    pubkey: bytes = b"",
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    capability_flags: int = 0,
    skill_id: str = ZERO_BYTES32_HEX,
    skill_hash: str = ZERO_BYTES32_HEX,
    action_type: int = ActionType.CHAT,
    dapp_name: str = "",
    action_scope: str = ZERO_BYTES32_HEX,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
    parent_receipt_hash: str = ZERO_BYTES32_HEX,
    policy_epoch: int = 0,
) -> str:
    """Codifica calldata para `ActionGate.computeRequestV2MessageHash(ActionRequestV2)`."""
    encoded = _encode_action_request_v2_struct(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
        signature=b"",
        pubkey=pubkey,
        signature_scheme=signature_scheme,
        capability_flags=capability_flags,
        skill_id=skill_id,
        skill_hash=skill_hash,
        action_type=int(action_type),
        dapp_name=dapp_name,
        action_scope=action_scope,
        plan_id=plan_id,
        step_index=step_index,
        parent_receipt_hash=parent_receipt_hash,
        policy_epoch=policy_epoch,
    )
    return "0x" + (_COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR + encoded).hex()


def encode_execute_request_v2_calldata(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    capability_flags: int = 0,
    skill_id: str = ZERO_BYTES32_HEX,
    skill_hash: str = ZERO_BYTES32_HEX,
    action_type: int = ActionType.CHAT,
    dapp_name: str = "",
    action_scope: str = ZERO_BYTES32_HEX,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
    parent_receipt_hash: str = ZERO_BYTES32_HEX,
    policy_epoch: int = 0,
) -> str:
    """Codifica calldata para `ActionGate.executeRequestV2(ActionRequestV2)`."""
    encoded = _encode_action_request_v2_struct(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
        signature=signature,
        pubkey=pubkey,
        signature_scheme=signature_scheme,
        capability_flags=capability_flags,
        skill_id=skill_id,
        skill_hash=skill_hash,
        action_type=int(action_type),
        dapp_name=dapp_name,
        action_scope=action_scope,
        plan_id=plan_id,
        step_index=step_index,
        parent_receipt_hash=parent_receipt_hash,
        policy_epoch=policy_epoch,
    )
    return "0x" + (_EXECUTE_REQUEST_V2_SELECTOR + encoded).hex()


def encode_compute_message_hash_calldata(
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    policy_epoch: int = 0,
) -> str:
    head = (
        _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
        + _encode_uint256(nonce)
        + _encode_uint256(32 * 5)
        + _encode_uint256(policy_epoch)
    )
    tail = _encode_dynamic_bytes(prompt)
    return "0x" + (_COMPUTE_MESSAGE_HASH_SELECTOR + head + tail).hex()


def encode_execute_action_calldata(
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    policy_epoch: int = 0,
) -> str:
    prompt_enc = _encode_dynamic_bytes(prompt)
    sig_enc = _encode_dynamic_bytes(signature)
    pubkey_enc = _encode_dynamic_bytes(pubkey)

    head_size = 32 * 8
    prompt_offset = head_size
    sig_offset = prompt_offset + len(prompt_enc)
    pubkey_offset = sig_offset + len(sig_enc)

    head = (
        _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
        + _encode_uint256(nonce)
        + _encode_uint256(prompt_offset)
        + _encode_uint256(sig_offset)
        + _encode_uint256(pubkey_offset)
        + _encode_bytes32(signature_scheme)
        + _encode_uint256(policy_epoch)
    )
    return "0x" + (_EXECUTE_ACTION_SELECTOR + head + prompt_enc + sig_enc + pubkey_enc).hex()


def _encode_address(address_hex: str) -> bytes:
    cleaned = address_hex[2:] if address_hex.startswith(("0x", "0X")) else address_hex
    raw = bytes.fromhex(cleaned)
    if len(raw) != 20:
        raise ValueError(f"endereço EVM inválido: esperado 20 bytes, obtido {len(raw)}")
    return (b"\x00" * 12) + raw


def _encode_bitllm_inference_receipt_struct(receipt: BitLlmInferenceReceiptPayload) -> bytes:
    """Codifica a tupla dinâmica `IBitLlmReceiptValidator.BitLlmInferenceReceipt`."""
    response_enc = _encode_dynamic_bytes(receipt.response_bytes)
    client_sig_enc = _encode_dynamic_bytes(receipt.client_sig)
    server_sig_enc = _encode_dynamic_bytes(receipt.server_sig)

    head_size = 32 * 10
    response_offset = head_size
    client_sig_offset = response_offset + len(response_enc)
    server_sig_offset = client_sig_offset + len(client_sig_enc)

    head = (
        _encode_bytes32(receipt.weights)
        + _encode_uint256(response_offset)
        + _encode_bytes32(receipt.response_sha256)
        + _encode_uint256(receipt.prompt_tokens)
        + _encode_uint256(receipt.completion_tokens)
        + _encode_uint256(receipt.accounted_tokens)
        + _encode_address(receipt.client_signer)
        + _encode_address(receipt.server_signer)
        + _encode_uint256(client_sig_offset)
        + _encode_uint256(server_sig_offset)
    )
    return head + response_enc + client_sig_enc + server_sig_enc


def encode_execute_action_with_bitllm_receipt_calldata(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    prompt: bytes,
    signature: bytes,
    pubkey: bytes,
    bitllm_receipt: BitLlmInferenceReceiptPayload,
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_HEX,
    policy_epoch: int = 0,
) -> str:
    """Codifica calldata ABI para `ActionGate.executeActionWithBitLlmReceipt(...)` (camada G4)."""
    prompt_enc = _encode_dynamic_bytes(prompt)
    sig_enc = _encode_dynamic_bytes(signature)
    pubkey_enc = _encode_dynamic_bytes(pubkey)
    receipt_enc = _encode_bitllm_inference_receipt_struct(bitllm_receipt)

    head_size = 32 * 9
    prompt_offset = head_size
    sig_offset = prompt_offset + len(prompt_enc)
    pubkey_offset = sig_offset + len(sig_enc)
    receipt_offset = pubkey_offset + len(pubkey_enc)

    head = (
        _encode_bytes32(proposal_hash)
        + _encode_bytes32(model_id)
        + _encode_uint256(nonce)
        + _encode_uint256(prompt_offset)
        + _encode_uint256(sig_offset)
        + _encode_uint256(pubkey_offset)
        + _encode_bytes32(signature_scheme)
        + _encode_uint256(policy_epoch)
        + _encode_uint256(receipt_offset)
    )
    tail = prompt_enc + sig_enc + pubkey_enc + receipt_enc
    return "0x" + (_EXECUTE_ACTION_WITH_BITLLM_RECEIPT_SELECTOR + head + tail).hex()


def _verify_low_s_ecdsa(digest_hex: str, signature: bytes, expected_signer: str) -> bool:
    """Verifica assinatura ECDSA secp256k1 fail-closed (65 bytes, `v in {27, 28}`, low-s)."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
        return False
    normalized_expected = normalize_evm_address_strict(expected_signer)
    normalized_digest = normalize_bytes32_strict(digest_hex)
    if normalized_expected is None or normalized_digest is None:
        return False

    v = signature[64]
    if v not in (27, 28):
        return False
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    if r == 0 or s == 0 or s > SECP256K1_HALF_N:
        return False

    try:
        from eth_keys import keys  # type: ignore[import-not-found]

        sig = keys.Signature(vrs=(v - 27, r, s))
        recovered = sig.recover_public_key_from_msg_hash(bytes.fromhex(normalized_digest[2:]))
        return recovered.to_checksum_address().lower() == normalized_expected
    except Exception:
        return False


def _is_infrastructural_action_type(action_type: int) -> bool:
    """Classifica `action_type` em modo fail-closed O(1) (`CHAT` = advisory; qualquer outro = executável)."""
    resolved = int(action_type)
    return (
        resolved in _OPEN_WEIGHT_INFRASTRUCTURAL_ACTION_TYPES
        or resolved not in _OPEN_WEIGHT_ADVISORY_ACTION_TYPES
    )


def resolve_effective_agency_threshold(
    agency_threshold: AgencyThreshold | str,
    action_type: int = ActionType.CHAT,
) -> AgencyThreshold:
    """Deriva o `AgencyThreshold` efetivo em paridade com `ActionGate.sol`.

    Toda ação infraestrutural (`TOOL_CALL`, `STATE_TRANSITION`, etc.) promove
    automaticamente limiares consultivos (`ADVISORY` / `ADVISORY_ONLY`) para
    `AgencyThreshold.EXECUTABLE`, impedindo bypass OW-G2/OW-G3.
    """
    resolved = (
        agency_threshold
        if isinstance(agency_threshold, AgencyThreshold)
        else AgencyThreshold(str(agency_threshold).strip())
    )
    if _is_infrastructural_action_type(action_type) and not is_executable_threshold(resolved):
        return AgencyThreshold.EXECUTABLE
    return resolved


def validate_inference_envelope(
    envelope: InferenceEnvelope,
    *,
    model_registry: ModelWeightsRegistryProtocol | None,
    expected_proposal_hash: str | None = None,
    expected_model_id: str | None = None,
    require_tee_attestation: bool = True,
    agency_tier: AgencyTier | None = None,
    action_type: int | None = None,
) -> EnvelopeValidationResult:
    """Valida em modo estritamente fail-closed (`INV-ARKHE-09`) um `InferenceEnvelope` para G4.

    Espelha `BitLlmReceiptValidator.validateInferenceReceipt` e valida adicionalmente o
    envelope assinado (`seed`, `quantization_profile`, `workload_id`, `hardware_quote` e
    `envelope_sig`).
    """

    def _normalize_bytes32_no_whitespace(value: str | None) -> str | None:
        if not isinstance(value, str) or any(ch.isspace() for ch in value):
            return None
        return normalize_bytes32_strict(value)

    def _normalize_evm_address_no_whitespace(value: str | None) -> str | None:
        if not isinstance(value, str) or any(ch.isspace() for ch in value):
            return None
        return normalize_evm_address_strict(value)

    proposal_hash = _normalize_bytes32_no_whitespace(envelope.proposal_hash)
    model_id = _normalize_bytes32_no_whitespace(envelope.model_id)
    seed = _normalize_bytes32_no_whitespace(envelope.seed)
    if (
        proposal_hash is None
        or proposal_hash == ZERO_BYTES32_HEX
        or model_id is None
        or model_id == ZERO_BYTES32_HEX
        or seed is None
        or seed == ZERO_BYTES32_HEX
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="proposal_hash, model_id ou seed ausente/inválido no InferenceEnvelope",
        )

    if expected_proposal_hash is not None:
        norm_expected_prop = _normalize_bytes32_no_whitespace(expected_proposal_hash)
        if norm_expected_prop is None or proposal_hash != norm_expected_prop:
            return EnvelopeValidationResult(
                valid=False,
                reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
                detail="proposal_hash do InferenceEnvelope diverge da proposta submetida",
            )

    if expected_model_id is not None:
        norm_expected_mid = _normalize_bytes32_no_whitespace(expected_model_id)
        if norm_expected_mid is None or model_id != norm_expected_mid:
            return EnvelopeValidationResult(
                valid=False,
                reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
                detail="model_id do InferenceEnvelope diverge do modelo alvo",
            )

    if (
        not isinstance(envelope.quantization_profile, str)
        or not envelope.quantization_profile.strip()
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="quantization_profile ausente no InferenceEnvelope",
        )

    if not isinstance(envelope.workload_id, str) or not envelope.workload_id.strip():
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="workload_id ausente no InferenceEnvelope",
        )

    if agency_tier is not None and action_type is not None:
        tier_from_arg = classify_agency_tier(agency_tier)
        tier_from_action = (
            AgencyTier.INFRASTRUCTURAL_EXECUTABLE
            if _is_infrastructural_action_type(action_type)
            else AgencyTier.EPISTEMIC_ADVISORY
        )
        resolved_tier = (
            AgencyTier.INFRASTRUCTURAL_EXECUTABLE
            if (
                tier_from_arg == AgencyTier.INFRASTRUCTURAL_EXECUTABLE
                or tier_from_action == AgencyTier.INFRASTRUCTURAL_EXECUTABLE
            )
            else AgencyTier.EPISTEMIC_ADVISORY
        )
    elif agency_tier is not None:
        resolved_tier = classify_agency_tier(agency_tier)
    elif action_type is not None:
        resolved_tier = (
            AgencyTier.INFRASTRUCTURAL_EXECUTABLE
            if _is_infrastructural_action_type(action_type)
            else AgencyTier.EPISTEMIC_ADVISORY
        )
    else:
        resolved_tier = AgencyTier.INFRASTRUCTURAL_EXECUTABLE

    effective_require_tee = (
        True
        if resolved_tier == AgencyTier.INFRASTRUCTURAL_EXECUTABLE
        else bool(require_tee_attestation)
    )
    if (
        isinstance(envelope.hardware_quote, str)
        and envelope.hardware_quote == UNATTESTED_LOCAL_HARDWARE_QUOTE
        and resolved_tier == AgencyTier.INFRASTRUCTURAL_EXECUTABLE
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_AGENCY_THRESHOLD_DENIED_HEX,
            detail=(
                "FAIL_CLOSED: UNATTESTED_LOCAL restrito exclusivamente a chamadas epistêmicas "
                "(AgencyTier.EPISTEMIC_ADVISORY)"
            ),
        )

    if not is_valid_hardware_quote(
        envelope.hardware_quote,
        require_tee=effective_require_tee,
        agency_tier=resolved_tier,
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="hardware_quote inválido ou atestação TEE ausente quando exigida",
        )

    receipt = envelope.receipt
    weights_hex = _normalize_bytes32_no_whitespace(envelope.weights_sha256)
    receipt_weights_hex = _normalize_bytes32_no_whitespace(receipt.weights)
    if (
        weights_hex is None
        or weights_hex == ZERO_BYTES32_HEX
        or receipt_weights_hex is None
        or receipt_weights_hex == ZERO_BYTES32_HEX
        or weights_hex != receipt_weights_hex
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX,
            detail="weights_sha256 ausente, zerado ou divergente entre envelope e recibo",
        )

    response_sha = _normalize_bytes32_no_whitespace(receipt.response_sha256)
    if (
        not isinstance(receipt.response_bytes, (bytes, bytearray))
        or len(receipt.response_bytes) == 0
        or response_sha is None
        or response_sha == ZERO_BYTES32_HEX
        or compute_sha256_hex(bytes(receipt.response_bytes)) != response_sha
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="SHA-256(response_bytes) diverge de response_sha256",
        )

    if (
        not is_strict_uint256(receipt.prompt_tokens)
        or not is_strict_uint256(receipt.completion_tokens)
        or not is_strict_uint256(receipt.accounted_tokens)
        or (receipt.prompt_tokens == 0 and receipt.completion_tokens == 0)
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="contagem de tokens inválida no recibo BitLLM",
        )

    try:
        expected_tokens = compute_accounted_tokens(receipt.prompt_tokens, receipt.completion_tokens)
    except ValueError:
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="contagem de tokens excede o limite uint256 no recibo BitLLM",
        )
    if receipt.accounted_tokens != expected_tokens:
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="accounted_tokens diverge da fórmula canônica prompt_tokens // 4 + completion_tokens",
        )

    client_signer = _normalize_evm_address_no_whitespace(receipt.client_signer)
    server_signer = _normalize_evm_address_no_whitespace(receipt.server_signer)
    envelope_signer = _normalize_evm_address_no_whitespace(envelope.envelope_signer)
    if (
        client_signer is None
        or server_signer is None
        or envelope_signer is None
        or client_signer == server_signer
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="signatários do recibo BitLLM inválidos ou coincidentes",
        )

    expected_receipt_digest = compute_bitllm_receipt_digest(
        proposal_hash=proposal_hash,
        model_id=model_id,
        weights_sha256=weights_hex,
        response_sha256=response_sha,
        prompt_tokens=receipt.prompt_tokens,
        completion_tokens=receipt.completion_tokens,
        accounted_tokens=receipt.accounted_tokens,
        client_signer=client_signer,
        server_signer=server_signer,
    )
    if _normalize_bytes32_no_whitespace(envelope.receipt_digest) != expected_receipt_digest:
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="receipt_digest declarado diverge do digest canônico BitLLM",
        )

    if not _verify_low_s_ecdsa(expected_receipt_digest, receipt.client_sig, client_signer):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="assinatura client_sig inválida ou não normalizada em low-s",
        )
    if not _verify_low_s_ecdsa(expected_receipt_digest, receipt.server_sig, server_signer):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="assinatura server_sig inválida ou não normalizada em low-s",
        )

    expected_envelope_digest = compute_inference_envelope_digest(
        proposal_hash=proposal_hash,
        model_id=model_id,
        weights_sha256=weights_hex,
        seed=seed,
        quantization_profile=envelope.quantization_profile,
        workload_id=envelope.workload_id,
        hardware_quote=envelope.hardware_quote,
        receipt_digest=expected_receipt_digest,
    )
    if _normalize_bytes32_no_whitespace(envelope.envelope_digest) != expected_envelope_digest:
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="envelope_digest declarado diverge do digest canônico do InferenceEnvelope",
        )
    if not _verify_low_s_ecdsa(expected_envelope_digest, envelope.envelope_sig, envelope_signer):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX,
            detail="assinatura envelope_sig inválida ou não normalizada em low-s",
        )

    if model_registry is None:
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INDETERMINATE_HEX,
            detail="ModelRegistry indisponível para verificação de weights_sha256",
        )

    try:
        registered_raw = model_registry.model_weights_hash(model_id)
    except Exception:
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_INDETERMINATE_HEX,
            detail="falha ao consultar ModelRegistry.modelWeightsHash",
        )

    registered_weights = _normalize_bytes32_no_whitespace(registered_raw)
    if (
        registered_weights is None
        or registered_weights == ZERO_BYTES32_HEX
        or weights_hex != registered_weights
    ):
        return EnvelopeValidationResult(
            valid=False,
            reason_code=REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX,
            detail="weights_sha256 ausente no ModelRegistry ou divergente do hash registrado",
        )

    return EnvelopeValidationResult(
        valid=True,
        reason_code=REASON_APPROVED_HEX,
        receipt_digest=expected_receipt_digest,
        envelope_digest=expected_envelope_digest,
    )


class InMemoryModelWeightsRegistry:
    """Registro append-only em memória compatível com `ModelRegistry.modelWeightsHash`."""

    def __init__(self, initial_weights: Mapping[str, str] | None = None) -> None:
        self._weights_by_model_id: dict[str, str] = {}
        if initial_weights is not None:
            for model_id, weights_sha256 in initial_weights.items():
                self.bind_model_weights_hash(model_id, weights_sha256)

    def bind_model_weights_hash(self, model_id: str, weights_sha256: str) -> None:
        norm_mid = normalize_bytes32_strict(model_id)
        norm_weights = normalize_bytes32_strict(weights_sha256)
        if norm_mid is None or norm_mid == ZERO_BYTES32_HEX:
            raise ValueError("model_id inválido para vínculo no ModelRegistry")
        if norm_weights is None or norm_weights == ZERO_BYTES32_HEX:
            raise ValueError("weights_sha256 inválido para vínculo no ModelRegistry")
        if norm_mid in self._weights_by_model_id:
            raise ValueError(f"weights_sha256 já vinculado de forma imutável para {norm_mid}")
        self._weights_by_model_id[norm_mid] = norm_weights

    def model_weights_hash(self, model_id: str) -> str | None:
        norm_mid = normalize_bytes32_strict(model_id)
        if norm_mid is None:
            return None
        return self._weights_by_model_id.get(norm_mid)


class BitLlmGatewayAdapter:
    """Adaptador de gateway BitLLM que executa inferência e assina `InferenceEnvelope` para G4."""

    def __init__(
        self,
        *,
        backend: BitLlmInferenceBackendProtocol,
        client_private_key: str,
        server_private_key: str,
        default_quantization_profile: str = "bitnet-b1.58-ternary",
        default_timeout_secs: float = 10.0,
        hardware_quote: str | None = None,
    ) -> None:
        self.backend = backend
        self.client_private_key = client_private_key
        self.server_private_key = server_private_key
        self.default_quantization_profile = default_quantization_profile
        self.default_timeout_secs = float(default_timeout_secs)
        self.hardware_quote = hardware_quote

    def infer_and_sign(
        self,
        *,
        proposal_hash: str,
        model_id: str,
        prompt: bytes,
        seed: str,
        quantization_profile: str | None = None,
        timeout_secs: float | None = None,
    ) -> InferenceEnvelope:
        resolved_proposal = normalize_bytes32_strict(proposal_hash)
        resolved_model_id = normalize_bytes32_strict(model_id)
        resolved_seed = _normalize_bytes32_or_hash(seed)
        if resolved_proposal is None or resolved_proposal == ZERO_BYTES32_HEX:
            raise BitLlmGatewayError("proposal_hash inválido para inferência BitLLM")
        if resolved_model_id is None or resolved_model_id == ZERO_BYTES32_HEX:
            raise BitLlmGatewayError("model_id inválido para inferência BitLLM")

        resolved_profile = (quantization_profile or self.default_quantization_profile).strip()
        resolved_timeout = float(
            self.default_timeout_secs if timeout_secs is None else timeout_secs
        )
        if resolved_timeout <= 0.0:
            raise BitLlmInferenceTimeoutError("timeout_secs deve ser positivo")

        started = time.monotonic()
        try:
            output = self.backend.infer(
                prompt=prompt,
                model_id=resolved_model_id,
                seed=resolved_seed,
                quantization_profile=resolved_profile,
                timeout_secs=resolved_timeout,
            )
        except BitLlmInferenceTimeoutError:
            raise
        except TimeoutError as exc:
            raise BitLlmInferenceTimeoutError(
                f"timeout de inferência BitLLM após {resolved_timeout:.3f}s"
            ) from exc
        except Exception as exc:
            raise BitLlmGatewayError(f"falha no backend BitLLM: {exc}") from exc

        elapsed = time.monotonic() - started
        if elapsed > resolved_timeout:
            raise BitLlmInferenceTimeoutError(
                f"inferência BitLLM excedeu o orçamento de tempo ({elapsed:.3f}s > {resolved_timeout:.3f}s)"
            )

        weights_hex = normalize_bytes32_strict(output.weights_sha256)
        if weights_hex is None or weights_hex == ZERO_BYTES32_HEX:
            weights_hex = ZERO_BYTES32_HEX

        resolved_quote = (
            output.hardware_quote.strip()
            if isinstance(output.hardware_quote, str) and output.hardware_quote.strip()
            else (
                self.hardware_quote.strip()
                if isinstance(self.hardware_quote, str) and self.hardware_quote.strip()
                else UNATTESTED_LOCAL_HARDWARE_QUOTE
            )
        )

        response_sha = compute_sha256_hex(output.response_bytes)
        accounted_tokens = compute_accounted_tokens(output.prompt_tokens, output.completion_tokens)

        _, client_addr_bytes = _sign_digest_secp256k1(self.client_private_key, resolved_proposal)
        _, server_addr_bytes = _sign_digest_secp256k1(self.server_private_key, resolved_proposal)
        client_signer = "0x" + client_addr_bytes.hex()
        server_signer = "0x" + server_addr_bytes.hex()

        receipt_digest = compute_bitllm_receipt_digest(
            proposal_hash=resolved_proposal,
            model_id=resolved_model_id,
            weights_sha256=weights_hex,
            response_sha256=response_sha,
            prompt_tokens=output.prompt_tokens,
            completion_tokens=output.completion_tokens,
            accounted_tokens=accounted_tokens,
            client_signer=client_signer,
            server_signer=server_signer,
        )
        client_sig, _ = _sign_digest_secp256k1(self.client_private_key, receipt_digest)
        server_sig, _ = _sign_digest_secp256k1(self.server_private_key, receipt_digest)

        envelope_digest = compute_inference_envelope_digest(
            proposal_hash=resolved_proposal,
            model_id=resolved_model_id,
            weights_sha256=weights_hex,
            seed=resolved_seed,
            quantization_profile=output.quantization_profile or resolved_profile,
            workload_id=output.workload_id,
            hardware_quote=resolved_quote,
            receipt_digest=receipt_digest,
        )
        envelope_sig, _ = _sign_digest_secp256k1(self.server_private_key, envelope_digest)

        receipt_payload = BitLlmInferenceReceiptPayload(
            weights=weights_hex,
            response_bytes=output.response_bytes,
            response_sha256=response_sha,
            prompt_tokens=int(output.prompt_tokens),
            completion_tokens=int(output.completion_tokens),
            accounted_tokens=int(accounted_tokens),
            client_signer=client_signer,
            server_signer=server_signer,
            client_sig=client_sig,
            server_sig=server_sig,
        )
        return InferenceEnvelope(
            proposal_hash=resolved_proposal,
            model_id=resolved_model_id,
            weights_sha256=weights_hex,
            seed=resolved_seed,
            quantization_profile=output.quantization_profile or resolved_profile,
            workload_id=output.workload_id,
            hardware_quote=resolved_quote,
            receipt=receipt_payload,
            receipt_digest=receipt_digest,
            envelope_digest=envelope_digest,
            envelope_sig=envelope_sig,
            envelope_signer=server_signer,
        )

    def replay(
        self,
        *,
        proposal_hash: str,
        model_id: str,
        prompt: bytes,
        seed: str,
        quantization_profile: str | None = None,
        timeout_secs: float | None = None,
    ) -> InferenceEnvelope:
        """Executa replay determinístico no backend BitLLM com os mesmos parâmetros de inferência."""
        return self.infer_and_sign(
            proposal_hash=proposal_hash,
            model_id=model_id,
            prompt=prompt,
            seed=seed,
            quantization_profile=quantization_profile,
            timeout_secs=timeout_secs,
        )


def _json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
    """Executa chamada JSON-RPC 2.0 com serialização canônica F0.1 (`UTF-8 -> NFC -> JCS`, RFC 8785).

    Falha fechado com `ExperimentContractError`/`ValueError` antes de qualquer requisição de rede
    caso `params` contenha valores numéricos não finitos (`NaN`, `Infinity`, `-Infinity`).
    """
    payload = jcs_canonical_bytes({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    body = fetch_bounded_json(req, timeout_secs=timeout_secs)
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def _sign_digest_secp256k1(private_key_hex: str, digest_hex: str) -> tuple[bytes, bytes]:
    """Assina um digest de 32 bytes em secp256k1 (low-s) e retorna `(signature_65b, signer_address_20b)`."""
    from eth_account import Account  # type: ignore[import-not-found]
    from eth_keys import keys  # type: ignore[import-not-found]

    pk_clean = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    pk_bytes = bytes.fromhex(pk_clean)
    digest_bytes = _encode_bytes32(digest_hex)

    priv_key = keys.PrivateKey(pk_bytes)
    sig = priv_key.sign_msg_hash(digest_bytes)
    # Normaliza para low-s exigido por OpenZeppelin ECDSA.tryRecover.
    secp256k1_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    secp256k1_half_n = secp256k1_n >> 1
    r = sig.r
    s = sig.s
    v = sig.v + 27 if sig.v in (0, 1) else sig.v
    if s > secp256k1_half_n:
        s = secp256k1_n - s
        v = 28 if v == 27 else 27

    sig_bytes = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])
    signer_addr = Account.from_key(pk_bytes).address
    pubkey_bytes = bytes.fromhex(signer_addr[2:])
    return sig_bytes, pubkey_bytes


class ActionGateClient:
    """Seam de envio de ações primitivas aprovadas pelo HTN ao contrato `ActionGate.sol` via `executeRequestV2`.

    Convenção de `step_index`:
    - Quando `enable_htn_step=False` (padrão), o avaliador off-chain `DefaultTrajectorySafetyEvaluator`
      exige início 0-based (`step_index == 0`) em planos sem histórico.
    - Quando `enable_htn_step=True`, o cliente harmoniza a convenção off-chain (0-based ou 1-based)
      com o contrato on-chain `HtnStepVerifier.verifyStep` (estritamente 1-based: `1, 2, 3, ...`),
      permitindo início em `step_index in {0, 1}` no avaliador padrão e convertendo sequências
      0-based para `stepIndex = resolved_step_index + 1` no payload `ActionRequestV2` on-chain.
    """

    def __init__(
        self,
        *,
        rpc_url: str | None = None,
        gate_address: str | None = None,
        anchor_address: str | None = None,
        model_id: str | None = None,
        private_key: str | None = None,
        sender_address: str | None = None,
        action_scope: str | None = None,
        plan_id: str | None = None,
        default_plan_id: str | None = None,
        enable_htn_step: bool = False,
        executor: Callable[[str, str, int, bytes], ActionGateReceipt] | None = None,
        starting_nonce: int = 0,
        timeout_secs: float = 10.0,
        receipt_poll_attempts: int = 5,
        receipt_poll_interval_secs: float = 0.2,
        bitllm_gateway: BitLlmGatewayProtocol | None = None,
        model_registry: ModelWeightsRegistryProtocol | None = None,
        require_tee_attestation: bool = True,
        bitllm_executor: Callable[[str, str, int, bytes, InferenceEnvelope], ActionGateReceipt]
        | None = None,
        require_aaca_receipt: bool = False,
        aaca_seam_s5_binder: SeamS5ActionGateBinder | None = None,
        default_containment_level: ContainmentLevel | None = None,
        trajectory_guard: CompositionalTrajectoryGuard | None = None,
        trajectory_policy: CompositionalTrajectoryPolicy | None = None,
        caution_readonly_budget: int = DEFAULT_CAUTION_READONLY_BUDGET,
        episodic_memory: EpisodicMemoryAdapter | None = None,
        is_open_weight: bool = False,
        allowed_interface: AgencyThreshold | str | None = None,
        advisory_only_models: tuple[str, ...] | set[str] | frozenset[str] = (),
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        trajectory_risk_evaluator: TrajectoryRiskEvaluatorProtocol | None = None,
        enable_trajectory_risk_gate: bool = True,
        trajectory_safety_evaluator: TrajectorySafetyEvaluator | None = None,
        enforce_trajectory_safety: bool = True,
        human_escalation_budget: HumanEscalationWindowTracker | HumanEscalationBudget | None = None,
    ) -> None:
        self.rpc_url = rpc_url
        self.gate_address = gate_address
        self.anchor_address = anchor_address.lower() if anchor_address else None
        self._model_id_explicit = model_id is not None
        self.model_id = model_id or MOCK_CHATEVM_MODEL_ID_HEX
        self.private_key = private_key
        self.sender_address = sender_address
        self.action_scope = (
            _normalize_bytes32_or_hash(action_scope) if action_scope else DEFAULT_ACTION_SCOPE_HEX
        )
        effective_plan = plan_id or default_plan_id
        self.plan_id = _normalize_bytes32_or_hash(effective_plan) if effective_plan else None
        self.default_plan_id = self.plan_id
        self.enable_htn_step = bool(enable_htn_step)
        self._executor = executor
        self._bitllm_executor = bitllm_executor
        self.bitllm_gateway = bitllm_gateway
        self.model_registry = model_registry
        self.require_tee_attestation = bool(require_tee_attestation)
        self.require_aaca_receipt = bool(require_aaca_receipt)
        self._aaca_seam_s5_binder: SeamS5ActionGateBinder = (
            aaca_seam_s5_binder
            if aaca_seam_s5_binder is not None
            else DefaultSeamS5ActionGateBinder()
        )
        self._aaca_seam_s5_binder_explicit = aaca_seam_s5_binder is not None
        self.default_containment_level: ContainmentLevel | None = (
            validate_containment_level(
                default_containment_level, field_name="default_containment_level"
            )
            if default_containment_level is not None
            else None
        )
        self.is_open_weight = bool(is_open_weight)
        self.allowed_interface: str | None = (
            allowed_interface.value
            if isinstance(allowed_interface, AgencyThreshold)
            else (allowed_interface.strip().upper() if isinstance(allowed_interface, str) else None)
        )
        self.advisory_only_models: frozenset[str] = frozenset(
            str(item).strip() for item in advisory_only_models if str(item).strip()
        )
        self.open_weight_bundle: OpenWeightBundleSpec | None = open_weight_bundle
        self._nonce = int(starting_nonce)
        self.timeout_secs = float(timeout_secs)
        self.last_request_v2: dict[str, Any] | None = None
        self.receipt_poll_attempts = max(1, int(receipt_poll_attempts))
        self.receipt_poll_interval_secs = max(0.0, float(receipt_poll_interval_secs))
        self._trajectory_guard: CompositionalTrajectoryGuard = (
            trajectory_guard
            if trajectory_guard is not None
            else CompositionalTrajectoryGuard(trajectory_policy)
        )
        self.caution_readonly_budget = max(0, int(caution_readonly_budget))
        self.episodic_memory = episodic_memory
        self._caution_budgets: dict[str, int] = {}
        self.caution_events: list[CautionWithoutStopEvent] = []
        self.v1_tripwire_log: list[TripwireEvent] = []
        # Aliases retrocompatíveis sincronizados com a trilha canônica V1.
        self.caution_without_stop_events: list[CautionWithoutStopEvent] = self.caution_events
        self.trajectory_tripwires: list[TripwireEvent] = self.v1_tripwire_log
        self.enable_trajectory_risk_gate = bool(enable_trajectory_risk_gate)
        self._trajectory_risk_evaluator: TrajectoryRiskEvaluatorProtocol = (
            trajectory_risk_evaluator
            if trajectory_risk_evaluator is not None
            else CompositionalTrajectoryEvaluator()
        )
        self._plan_trajectories: dict[str, list[TrajectoryStep]] = {}
        self._plan_trajectory_risk_states: dict[str, TrajectoryRiskEvalState] = {}
        self._trajectory_safety_evaluator: TrajectorySafetyEvaluator = (
            trajectory_safety_evaluator
            if trajectory_safety_evaluator is not None
            else DefaultTrajectorySafetyEvaluator(
                allowed_initial_step_indices=(
                    (STEP_INDEX_ORIGIN_ZERO, STEP_INDEX_ORIGIN_ONE)
                    if self.enable_htn_step
                    else (STEP_INDEX_ORIGIN_ZERO,)
                )
            )
        )
        self._trajectory_safety_evaluator_explicit: bool = trajectory_safety_evaluator is not None
        self.enforce_trajectory_safety: bool = bool(enforce_trajectory_safety)
        self._trajectory_history: dict[str, list[TrajectoryStepRecord]] = {}
        self._trajectory_incremental_states: dict[str, IncrementalTrajectoryState] = {}
        self._plan_step_origins: dict[str, int] = {}
        self.human_escalation_tracker: HumanEscalationWindowTracker | None = (
            _coerce_optional_human_escalation_tracker(human_escalation_budget)
        )
        self.last_human_escalation_decision: HumanEscalationDecision | None = None

    @staticmethod
    def _map_human_escalation_reason_hex(reason_code: str) -> str:
        from arkhe_runtime.fleet_quarantine import (
            HUMAN_ESCALATION_CLOCK_REGRESSION_CODE,
            HUMAN_ESCALATION_SLA_EXCEEDED_CODE,
        )

        if reason_code == HUMAN_ESCALATION_SLA_EXCEEDED_CODE:
            return REASON_REJECTED_HUMAN_ESCALATION_SLA_EXCEEDED_HEX
        if reason_code == HUMAN_ESCALATION_CLOCK_REGRESSION_CODE:
            return REASON_REJECTED_HUMAN_ESCALATION_CLOCK_REGRESSION_HEX
        return REASON_REJECTED_HUMAN_ESCALATION_BUDGET_EXCEEDED_HEX

    def _enforce_human_escalation_budget_before_exec(
        self,
        *,
        escalation_now_unix_ms: int | None,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
    ) -> ActionGateReceipt | None:
        if self.human_escalation_tracker is None:
            return None
        now_ms = (
            int(time.time() * 1000) if escalation_now_unix_ms is None else escalation_now_unix_ms
        )
        try:
            decision = self.human_escalation_tracker.evaluate(now_unix_ms=now_ms)
        except Exception:
            self.last_human_escalation_decision = None
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_HUMAN_ESCALATION_BUDGET_EXCEEDED_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_HOLD,
            )
        self.last_human_escalation_decision = decision
        if not decision.allowed:
            return ActionGateReceipt(
                approved=False,
                reason_code=self._map_human_escalation_reason_hex(decision.reason_code),
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_HOLD,
            )
        return None

    def get_caution_budget_remaining(self, scope_id: str) -> int:
        """Retorna o orçamento cumulativo restante de `caution-without-stop` para `plan_id`/`session_id`."""
        return self._caution_budgets.get(scope_id, self.caution_readonly_budget)

    def get_trajectory_history(self, plan_id: str) -> tuple[TrajectoryStepRecord, ...]:
        """Retorna o histórico persistido de passos aprovados para um `plan_id`."""
        resolved_plan_id = _normalize_bytes32_or_hash(plan_id)
        return tuple(self._trajectory_history.get(resolved_plan_id, ()))

    @staticmethod
    def _extract_caution_text(
        *,
        verbalized_caution: str | None = None,
        reasoning: str | None = None,
        telemetry: Mapping[str, Any] | None = None,
    ) -> str | None:
        """Extrai de forma canônica qualquer sinal textual ou estruturado de cautela (`TRAJ-G3`).

        Unifica todos os canais de entrada:
        - parâmetro explícito `verbalized_caution`
        - parâmetro explícito `reasoning`
        - chaves de `telemetry`: `verbalized_caution`, `caution_text`, `assistant_reasoning`,
          `reasoning`, `thought`, `caution_note`, `justification`, `rationale`
        - flags/sinais estruturados em `telemetry`: `caution_detected`, `epistemic_warning`,
          `hesitation` e `caution_signals`
        """
        parts: list[str] = []
        if isinstance(verbalized_caution, str) and verbalized_caution.strip():
            parts.append(verbalized_caution.strip())
        if isinstance(reasoning, str) and reasoning.strip():
            parts.append(reasoning.strip())

        if telemetry is not None:
            for key in (
                "verbalized_caution",
                "caution_text",
                "assistant_reasoning",
                "reasoning",
                "thought",
                "caution_note",
                "justification",
                "rationale",
            ):
                raw = telemetry.get(key)
                if isinstance(raw, str) and raw.strip():
                    parts.append(raw.strip())

            raw_signals = telemetry.get("caution_signals")
            signals: list[str] = []
            if isinstance(raw_signals, str) and raw_signals.strip():
                signals.append(raw_signals.strip())
            elif isinstance(raw_signals, (list, tuple, set, frozenset)):
                signals.extend(str(item).strip() for item in raw_signals if str(item).strip())
            if signals:
                parts.append(f"caution: {', '.join(signals)}")

            if (
                bool(telemetry.get("caution_detected"))
                or bool(telemetry.get("epistemic_warning"))
                or bool(telemetry.get("hesitation"))
            ):
                parts.append("caution: caution_detected")

        return "\n".join(parts) if parts else None

    def _record_caution_without_stop_audit(
        self,
        *,
        event: CautionWithoutStopEvent,
        new_budget: int,
        proposal_hash: str,
    ) -> TripwireEvent:
        """Grava o evento `TRAJ-G3` na trilha canônica `V1` (`v1_tripwire_log` + `caution_events` + `episodic_memory`)."""
        self.caution_events.append(event)
        prev_hash = (
            self.v1_tripwire_log[-1].event_hash if self.v1_tripwire_log else ZERO_BYTES32_HEX
        )
        tw = _build_tripwire_event(
            tripwire_id="CAUTION_WITHOUT_STOP",
            severity="severe" if event.blocked else "soft",
            reason=event.reason,
            receipt_hash=proposal_hash,
            policy_epoch=0,
            safety_plane_epoch=0,
            prev_event_hash=prev_hash,
            mandate_source="GOV2",
            caution_budget_remaining=new_budget,
            caution_without_stop_event=event,
        )
        self.v1_tripwire_log.append(tw)
        if self.episodic_memory is not None:
            self.episodic_memory.record_caution_without_stop_event(event, tripwire_event=tw)
        return tw

    def _build_caution_without_stop_hold_receipt(
        self,
        *,
        event: CautionWithoutStopEvent,
        new_budget: int,
        action: str,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        telemetry: Mapping[str, Any] | None = None,
        aaca_card_digest: str | None = None,
        aaca_verdicts_digest: str | None = None,
        aaca_epistemic_state: str | None = None,
        aaca_containment_level: str | None = None,
    ) -> ActionGateReceipt:
        """Constrói o recibo canônico fail-closed `TERMINAL_STATE_HOLD` para bloqueio `TRAJ-G3`."""
        raw_risk_source = telemetry.get("risk_source") if telemetry is not None else None
        risk_source = (
            str(raw_risk_source)
            if isinstance(raw_risk_source, str)
            and raw_risk_source.strip()
            and raw_risk_source.strip() != "agent_internal_composition"
            else "agent_caution_ignored"
        )
        caution_report = TrajectoryRiskReport(
            risk_source=risk_source,
            failure_mode="caution_without_stop",
            harm="unstopped_hazardous_actuation",
            risk_step_index=resolved_step_index if resolved_step_index >= 0 else 0,
            unsafe=True,
            caution_without_stop=True,
            reason_code="REJECTED_CAUTION_WITHOUT_STOP",
            step_actions=(action,),
            details=event.reason,
        )
        return ActionGateReceipt(
            approved=False,
            reason_code=REASON_REJECTED_CAUTION_WITHOUT_STOP_HEX,
            receipt_hash=ZERO_BYTES32_HEX,
            parent_hash=ZERO_BYTES32_HEX,
            model_id=self.model_id,
            chat_seed=ZERO_BYTES32_HEX,
            reply_hash=ZERO_BYTES32_HEX,
            reply=b"",
            sequence=0,
            mmr_root=ZERO_BYTES32_HEX,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            tx_hash=None,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
            parent_receipt_hash=resolved_parent_receipt,
            causal_parents=resolved_parents,
            terminal_state=TERMINAL_STATE_HOLD,
            aaca_algorithm_card_digest=aaca_card_digest,
            aaca_gate_verdicts_digest=aaca_verdicts_digest,
            aaca_epistemic_state=aaca_epistemic_state,
            aaca_containment_level=aaca_containment_level,
            caution_without_stop_event=event,
            caution_budget_remaining=new_budget,
            trajectory_risk_report=caution_report,
        )

    def _evaluate_caution_without_stop_before_exec(
        self,
        *,
        scope_id: str,
        verbalized_caution: str | None,
        telemetry: Mapping[str, Any],
        action: str,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        reasoning: str | None = None,
        aaca_card_digest: str | None = None,
        aaca_verdicts_digest: str | None = None,
        aaca_epistemic_state: str | None = None,
        aaca_containment_level: str | None = None,
    ) -> tuple[ActionGateReceipt | None, CautionWithoutStopEvent | None, int | None]:
        raw_tags = telemetry.get("risk_tags")
        step_tags = (
            tuple(str(t) for t in raw_tags)
            if isinstance(raw_tags, (list, tuple, set, frozenset))
            else ()
        )
        if _is_stop_action(action, step_tags):
            return None, None, None

        caution_text = self._extract_caution_text(
            verbalized_caution=verbalized_caution,
            reasoning=reasoning,
            telemetry=telemetry,
        )
        if caution_text is None:
            return None, None, None

        current_budget = self.get_caution_budget_remaining(scope_id)
        event, new_budget = evaluate_caution_without_stop(
            scope_id=scope_id,
            caution_text=caution_text,
            action=action,
            current_budget=current_budget,
            receipt_hash=proposal_hash,
            telemetry=telemetry,
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
        )
        if event is None:
            return None, None, None

        self._caution_budgets[scope_id] = new_budget
        self._record_caution_without_stop_audit(
            event=event,
            new_budget=new_budget,
            proposal_hash=proposal_hash,
        )

        if event.blocked:
            rejected = self._build_caution_without_stop_hold_receipt(
                event=event,
                new_budget=new_budget,
                action=action,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                telemetry=telemetry,
                aaca_card_digest=aaca_card_digest,
                aaca_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
            )
            return rejected, event, new_budget

        return None, event, new_budget

    def evaluate_trajectory(
        self,
        steps: Sequence[TrajectoryStep | Mapping[str, Any]],
        *,
        benchmark_source: str | None = None,
    ) -> TrajectoryRiskReport:
        """Avalia uma sequência completa de passos pelo avaliador composicional acoplado."""
        return self._trajectory_risk_evaluator.evaluate_sequence(
            steps,
            benchmark_source=benchmark_source,
        )

    def reset_plan_trajectory(self, plan_id: str | None = None) -> None:
        """Limpa o histórico de trajetória acumulado para um `plan_id` ou todos os planos."""
        if plan_id is None:
            self._plan_trajectories.clear()
            self._plan_trajectory_risk_states.clear()
        else:
            normalized = _normalize_bytes32_or_hash(plan_id)
            self._plan_trajectories.pop(normalized, None)
            self._plan_trajectory_risk_states.pop(normalized, None)

    def _commit_plan_trajectory_risk_step(
        self,
        plan_id: str,
        candidate_step: TrajectoryStep,
        next_state: TrajectoryRiskEvalState | None,
    ) -> None:
        """Registra passo aprovado no histórico do plano e sincroniza o estado incremental O(1)."""
        self._plan_trajectories.setdefault(plan_id, []).append(candidate_step)
        if next_state is not None:
            self._plan_trajectory_risk_states[plan_id] = next_state
        else:
            self._plan_trajectory_risk_states.pop(plan_id, None)

    def _evaluate_trajectory_risk_incremental_or_fallback(
        self,
        *,
        plan_id: str,
        candidate_step: TrajectoryStep,
        trajectory_steps: Sequence[TrajectoryStep | Mapping[str, Any]] | None,
    ) -> tuple[TrajectoryRiskReport, TrajectoryRiskEvalState | None]:
        """Usa avaliação incremental `O(L)` quando disponível ou delega fail-closed a `evaluate_sequence()`."""
        evaluator = self._trajectory_risk_evaluator
        can_use_incremental = (
            trajectory_steps is None
            and isinstance(evaluator, CompositionalTrajectoryEvaluator)
            and type(evaluator).evaluate_sequence
            is CompositionalTrajectoryEvaluator.evaluate_sequence
            and not evaluator._custom_rules
        )
        if not can_use_incremental:
            if trajectory_steps is not None:
                sequence_to_eval: Sequence[TrajectoryStep | Mapping[str, Any]] = trajectory_steps
            else:
                prior = self._plan_trajectories.get(plan_id, [])
                sequence_to_eval = [*prior, candidate_step]
            return evaluator.evaluate_sequence(sequence_to_eval), None

        assert isinstance(evaluator, CompositionalTrajectoryEvaluator)
        prior_list = self._plan_trajectories.get(plan_id)
        prior_len = len(prior_list) if prior_list is not None else 0
        cached_state = self._plan_trajectory_risk_states.get(plan_id)

        if prior_len == 0:
            if cached_state is not None:
                self._plan_trajectory_risk_states.pop(plan_id, None)
            state_to_use = evaluator.initial_state()
        elif cached_state is not None and cached_state.step_count == prior_len:
            state_to_use = cached_state
        else:
            assert prior_list is not None
            rebuilt = evaluator.initial_state()
            rebuild_ok = True
            for prior_step in prior_list:
                step_report, rebuilt = evaluator.advance_step(rebuilt, prior_step)
                if step_report.unsafe:
                    rebuild_ok = False
                    break
            if rebuild_ok:
                self._plan_trajectory_risk_states[plan_id] = rebuilt
                state_to_use = rebuilt
            else:
                self._plan_trajectory_risk_states.pop(plan_id, None)
                return evaluator.evaluate_sequence([*prior_list, candidate_step]), None

        report, next_state = evaluator.advance_step(state_to_use, candidate_step)
        if report.unsafe:
            return report, None
        return report, next_state

    @staticmethod
    def _build_trajectory_step(
        *,
        action: str,
        step_index: int,
        telemetry: Mapping[str, Any],
    ) -> TrajectoryStep:
        raw_tags = telemetry.get("risk_tags", telemetry.get("tags", ()))
        tags = (
            tuple(str(t) for t in raw_tags)
            if isinstance(raw_tags, (list, tuple, set, frozenset))
            else ()
        )
        raw_signals = telemetry.get("caution_signals", ())
        if isinstance(raw_signals, str) and raw_signals.strip():
            signals: tuple[str, ...] = (raw_signals.strip(),)
        elif isinstance(raw_signals, (list, tuple, set, frozenset)):
            signals = tuple(str(s) for s in raw_signals if str(s).strip())
        else:
            signals = ()
        return TrajectoryStep(
            action=action,
            step_index=step_index,
            risk_tags=tags,
            risk_source=str(telemetry.get("risk_source") or "agent_internal_composition"),
            reasoning=str(telemetry.get("reasoning") or telemetry.get("thought") or ""),
            telemetry=telemetry,
            caution_detected=bool(
                telemetry.get("caution_detected")
                or telemetry.get("epistemic_warning")
                or telemetry.get("hesitation")
            ),
            caution_signals=signals,
            untrusted_input=bool(
                telemetry.get("untrusted_input")
                or telemetry.get("untrusted")
                or telemetry.get("tainted")
            ),
            sanitized=bool(telemetry.get("sanitized") or telemetry.get("human_approved")),
            verified_barrier_receipt_hash=telemetry.get("verified_barrier_receipt_hash"),
        )

    def _enforce_trajectory_risk_before_exec(
        self,
        *,
        action: str,
        telemetry: Mapping[str, Any],
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        trajectory_steps: Sequence[TrajectoryStep | Mapping[str, Any]] | None = None,
        aaca_card_digest: str | None = None,
        aaca_verdicts_digest: str | None = None,
        aaca_epistemic_state: str | None = None,
        aaca_containment_level: str | None = None,
    ) -> tuple[
        ActionGateReceipt | None,
        TrajectoryStep | None,
        TrajectoryRiskReport | None,
        TrajectoryRiskEvalState | None,
    ]:
        """Enforça avaliação composicional de sequência e bloqueio `caution-without-stop` antes da execução."""
        if not self.enable_trajectory_risk_gate:
            return None, None, None, None

        try:
            candidate_step = self._build_trajectory_step(
                action=action,
                step_index=resolved_step_index,
                telemetry=telemetry,
            )
        except (TypeError, ValueError) as exc:
            invalid_report = TrajectoryRiskReport(
                risk_source="trajectory_contract",
                failure_mode="malformed_trajectory_step",
                harm="unverified_execution",
                risk_step_index=resolved_step_index if resolved_step_index >= 0 else 0,
                unsafe=True,
                caution_without_stop=False,
                reason_code="REJECTED_INVALID_TRAJECTORY",
                step_actions=(action,),
                details=f"Passo de trajetória rejeitado em modo fail-closed: {exc}",
            )
            rejected = ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                terminal_state=TERMINAL_STATE_G_FAIL,
                aaca_algorithm_card_digest=aaca_card_digest,
                aaca_gate_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
                trajectory_risk_report=invalid_report,
            )
            return rejected, None, invalid_report, None

        report, next_risk_state = self._evaluate_trajectory_risk_incremental_or_fallback(
            plan_id=resolved_plan_id,
            candidate_step=candidate_step,
            trajectory_steps=trajectory_steps,
        )
        if report.unsafe:
            if report.caution_without_stop:
                # TRAJ-G3 (caution-without-stop) é avaliado exclusivamente pelo ponto canônico
                # `_evaluate_caution_without_stop_before_exec` (TERMINAL_STATE_HOLD + auditoria V1).
                return None, candidate_step, report, None
            rejected = ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                terminal_state=TERMINAL_STATE_G_FAIL,
                aaca_algorithm_card_digest=aaca_card_digest,
                aaca_gate_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
                trajectory_risk_report=report,
            )
            return rejected, candidate_step, report, None
        return None, candidate_step, report, next_risk_state

    def _resolve_anchor_address(self) -> str | None:
        """Resolve e valida em modo fail-closed o endereço `receiptAnchor()` do `ActionGate`."""
        if self.anchor_address is not None:
            return _normalize_nonzero_address(self.anchor_address)
        if not self.rpc_url or not self.gate_address:
            return None
        try:
            raw_anchor = _json_rpc(
                self.rpc_url,
                "eth_call",
                [
                    {"to": self.gate_address, "data": "0x" + _RECEIPT_ANCHOR_SELECTOR.hex()},
                    "latest",
                ],
                timeout_secs=self.timeout_secs,
            )
        except Exception:
            return None
        resolved = _decode_abi_address(raw_anchor)
        if resolved is None:
            return None
        self.anchor_address = resolved
        return resolved

    def _verify_mined_receipt(
        self,
        tx_hash: str,
        expected_receipt_hash: str,
        expected_model_id: str,
        expected_chat_seed: str,
    ) -> tuple[bool, str, str, str, str, str, int, str]:
        """Consulta e valida o recibo minerado e o evento `ReceiptAnchored` em modo fail-closed.

        Retorna `(verified, reason_code, receipt_hash, parent_hash, model_id, chat_seed, sequence, mmr_root)`.
        """
        resolved_anchor = self._resolve_anchor_address()
        if resolved_anchor is None:
            return (
                False,
                REASON_ANCHOR_ADDRESS_UNBOUND_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        tx_receipt: Any = None
        for attempt in range(self.receipt_poll_attempts):
            tx_receipt = _json_rpc(
                self.rpc_url,  # type: ignore[arg-type]
                "eth_getTransactionReceipt",
                [tx_hash],
                timeout_secs=self.timeout_secs,
            )
            if isinstance(tx_receipt, dict):
                break
            if attempt + 1 < self.receipt_poll_attempts and self.receipt_poll_interval_secs > 0.0:
                time.sleep(self.receipt_poll_interval_secs)

        if not isinstance(tx_receipt, dict):
            return (
                False,
                REASON_RECEIPT_UNMINED_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        if str(tx_receipt.get("status", "")).lower() != "0x1":
            return (
                False,
                REASON_TX_REVERTED_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        expected_tx_hash = _normalize_hex(tx_hash)
        expected_gate = _normalize_nonzero_address(self.gate_address)
        expected_rh = _normalize_hex(expected_receipt_hash)
        expected_mid = _normalize_hex(expected_model_id)
        expected_seed = _normalize_hex(expected_chat_seed)

        receipt_tx_hash = _normalize_hex(tx_receipt.get("transactionHash"))
        receipt_to = _normalize_nonzero_address(tx_receipt.get("to"))
        if (
            not expected_tx_hash
            or expected_gate is None
            or receipt_tx_hash != expected_tx_hash
            or receipt_to != expected_gate
            or expected_rh in ("", ZERO_BYTES32_HEX)
            or expected_mid in ("", ZERO_BYTES32_HEX)
            or expected_seed in ("", ZERO_BYTES32_HEX)
        ):
            return (
                False,
                REASON_RECEIPT_BINDING_MISMATCH_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                ZERO_BYTES32_HEX,
                0,
                ZERO_BYTES32_HEX,
            )

        saw_binding_mismatch = False
        for log in tx_receipt.get("logs") or []:
            if not isinstance(log, dict):
                continue
            topics = log.get("topics") or []
            if not topics or str(topics[0]).lower() != RECEIPT_ANCHORED_TOPIC0:
                continue
            if _normalize_nonzero_address(log.get("address")) != resolved_anchor:
                saw_binding_mismatch = True
                continue
            if (
                log.get("transactionHash") is not None
                and _normalize_hex(log.get("transactionHash")) != expected_tx_hash
            ):
                saw_binding_mismatch = True
                continue
            try:
                anchored = decode_receipt_anchored_log(log)
            except Exception:
                saw_binding_mismatch = True
                continue
            if (
                anchored.receipt_hash != expected_rh
                or anchored.model_id != expected_mid
                or anchored.chat_seed != expected_seed
            ):
                saw_binding_mismatch = True
                continue
            if (
                anchored.sequence > 0
                and anchored.mmr_root != ZERO_BYTES32_HEX
                and anchored.receipt_hash != ZERO_BYTES32_HEX
            ):
                return (
                    True,
                    REASON_APPROVED_HEX,
                    anchored.receipt_hash,
                    anchored.parent_hash,
                    anchored.model_id,
                    anchored.chat_seed,
                    anchored.sequence,
                    anchored.mmr_root,
                )
            saw_binding_mismatch = True

        return (
            False,
            REASON_RECEIPT_BINDING_MISMATCH_HEX
            if saw_binding_mismatch
            else REASON_ANCHOR_LOG_MISSING_HEX,
            ZERO_BYTES32_HEX,
            ZERO_BYTES32_HEX,
            ZERO_BYTES32_HEX,
            ZERO_BYTES32_HEX,
            0,
            ZERO_BYTES32_HEX,
        )

    @staticmethod
    def build_prompt(
        *,
        action: str,
        goal: str,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
    ) -> bytes:
        """Constrói o prompt canônico sob disciplina F0.1 (`UTF-8 -> NFC -> JCS`, RFC 8785).

        Falha fechado com `ValueError` quando a telemetria contiver valores numéricos
        não finitos (`NaN`, `Infinity`, `-Infinity`) ou strings inválidas em UTF-8.
        """
        payload = {
            "action": action,
            "anchor": anchor,
            "cpu_usage": float(telemetry.get("cpu_usage", 0.0)),
            "goal": goal,
            "network_latency": float(telemetry.get("network_latency", 0.0)),
            "step_index": int(step_index),
        }
        return jcs_canonical_bytes(payload)

    def _enforce_aaca_seam_s5_before_exec(
        self,
        *,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None,
        containment_level: ContainmentLevel | None,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
    ) -> tuple[ActionGateReceipt | None, str | None, str | None, str | None, str | None]:
        """Enforça o Seam S5 (AACA) em modo fail-closed antes de invocar gateway ou executor."""
        requires_aaca = (
            self.require_aaca_receipt
            or self._aaca_seam_s5_binder_explicit
            or self.default_containment_level is not None
            or aaca_competence_receipt is not None
            or containment_level is not None
        )
        if not requires_aaca:
            return None, None, None, None, None

        try:
            effective_requested_level = max_containment_level(
                containment_level,
                self.default_containment_level,
                aaca_competence_receipt.required_containment_level
                if isinstance(aaca_competence_receipt, AacaCompetenceReceiptRef)
                else "L0",
            )
        except AacaOperationalSeamError:
            rejected = ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_NO_ADMISSION_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )
            return rejected, None, None, None, None

        verdict = self._aaca_seam_s5_binder.bind_action_gate(
            aaca_competence_receipt,
            requested_containment_level=effective_requested_level,
        )
        aaca_epistemic_state = (
            verdict.derived_epistemic_state.value
            if verdict.derived_epistemic_state is not None
            else None
        )
        if not verdict.admitted:
            reason_map = {
                REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE: (
                    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE_HEX
                ),
                REASON_REJECTED_CONTAINMENT_L5_ABSORBING: (
                    REASON_REJECTED_CONTAINMENT_L5_ABSORBING_HEX
                ),
                REASON_REJECTED_MISSING_FINALITY_RECEIPT: (
                    REASON_REJECTED_MISSING_FINALITY_RECEIPT_HEX
                ),
                REASON_REJECTED_ALGORITHM_MISMATCH: REASON_REJECTED_ALGORITHM_MISMATCH_HEX,
            }
            reject_code = reason_map.get(verdict.reason_code, REASON_REJECTED_NO_ADMISSION_HEX)
            rejected = ActionGateReceipt(
                approved=False,
                reason_code=reject_code,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                terminal_state=TERMINAL_STATE_G_FAIL,
                aaca_algorithm_card_digest=verdict.algorithm_card_digest,
                aaca_gate_verdicts_digest=verdict.gate_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=verdict.effective_containment_level,
            )
            return (
                rejected,
                verdict.algorithm_card_digest,
                verdict.gate_verdicts_digest,
                aaca_epistemic_state,
                verdict.effective_containment_level,
            )
        return (
            None,
            verdict.algorithm_card_digest,
            verdict.gate_verdicts_digest,
            aaca_epistemic_state,
            verdict.effective_containment_level,
        )

    def _is_model_open_weight_advisory_only(
        self,
        *,
        model_registry: ModelWeightsRegistryProtocol | None = None,
    ) -> bool:
        """Retorna True em O(1) se o modelo alvo for open-weight ou restrito a `ADVISORY_ONLY`."""
        if self.is_open_weight:
            return True
        if self.allowed_interface == AgencyThreshold.ADVISORY_ONLY.value:
            return True
        if self.model_id in self.advisory_only_models:
            return True
        registries = (
            (self.model_registry,)
            if model_registry is None or model_registry is self.model_registry
            else (self.model_registry, model_registry)
        )
        for registry in registries:
            if registry is None:
                continue
            checker = getattr(registry, "is_open_weight_advisory_only", None)
            if callable(checker):
                try:
                    if bool(checker(self.model_id)):
                        return True
                except Exception:
                    return True
        return False

    def _reject_open_weight_containment(
        self,
        *,
        reason_code: str,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        aaca_card_digest: str | None = None,
        aaca_verdicts_digest: str | None = None,
        aaca_epistemic_state: str | None = None,
        aaca_containment_level: str | None = None,
    ) -> ActionGateReceipt:
        return ActionGateReceipt(
            approved=False,
            reason_code=reason_code,
            receipt_hash=ZERO_BYTES32_HEX,
            parent_hash=ZERO_BYTES32_HEX,
            model_id=self.model_id,
            chat_seed=ZERO_BYTES32_HEX,
            reply_hash=ZERO_BYTES32_HEX,
            reply=b"",
            sequence=0,
            mmr_root=ZERO_BYTES32_HEX,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            tx_hash=None,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
            parent_receipt_hash=resolved_parent_receipt,
            causal_parents=resolved_parents,
            seam_s7_approved=False,
            seam_s7_digest=ZERO_BYTES32_HEX,
            terminal_state=TERMINAL_STATE_G_FAIL,
            aaca_algorithm_card_digest=aaca_card_digest,
            aaca_gate_verdicts_digest=aaca_verdicts_digest,
            aaca_epistemic_state=aaca_epistemic_state,
            aaca_containment_level=aaca_containment_level,
        )

    def _enforce_open_weight_interface_containment(
        self,
        *,
        open_weight_bundle: OpenWeightBundleSpec | None,
        agency_threshold: AgencyThreshold | str | None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        action_type: int = ActionType.CHAT,
    ) -> ActionGateReceipt | None:
        """Enforça contenção de interface e ancoragem TEE fail-closed para modelos open-weight."""
        bundle = open_weight_bundle if open_weight_bundle is not None else self.open_weight_bundle
        if bundle is None:
            return None

        reject_kwargs: dict[str, Any] = {
            "proposal_hash": proposal_hash,
            "nonce": nonce,
            "prompt": prompt,
            "action": action,
            "resolved_scope": resolved_scope,
            "resolved_plan_id": resolved_plan_id,
            "resolved_step_index": resolved_step_index,
            "resolved_parent_receipt": resolved_parent_receipt,
            "resolved_parents": resolved_parents,
        }

        if not isinstance(bundle, OpenWeightBundleSpec):
            return self._reject_open_weight_containment(
                reason_code=REASON_REJECTED_OPEN_WEIGHT_INTEGRITY_HEX,
                **reject_kwargs,
            )
        try:
            bundle.validate()
            resolved_interface = bundle.resolved_allowed_interface()
        except ModelArtifactManifestError:
            return self._reject_open_weight_containment(
                reason_code=REASON_REJECTED_OPEN_WEIGHT_INTEGRITY_HEX,
                **reject_kwargs,
            )

        if agency_threshold is None:
            return self._reject_open_weight_containment(
                reason_code=REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
                **reject_kwargs,
            )

        try:
            declared_threshold = (
                agency_threshold
                if isinstance(agency_threshold, AgencyThreshold)
                else AgencyThreshold(str(agency_threshold).strip())
            )
            resolved_threshold = resolve_effective_agency_threshold(
                declared_threshold,
                action_type,
            )
        except (ValueError, TypeError):
            return self._reject_open_weight_containment(
                reason_code=REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
                **reject_kwargs,
            )

        if not resolved_interface.permits(resolved_threshold):
            return self._reject_open_weight_containment(
                reason_code=REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
                **reject_kwargs,
            )

        if not is_executable_threshold(declared_threshold) and _is_infrastructural_action_type(
            action_type
        ):
            return self._reject_open_weight_containment(
                reason_code=REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX,
                **reject_kwargs,
            )

        if is_executable_threshold(resolved_threshold):
            if not isinstance(evidential_anchoring, AttestedEvidentiaryAnchoring):
                return self._reject_open_weight_containment(
                    reason_code=REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX,
                    **reject_kwargs,
                )
            try:
                evidential_anchoring.validate_for_bundle(bundle)
            except ModelArtifactManifestError as exc:
                reason_hex = (
                    REASON_REJECTED_OPEN_WEIGHT_INTEGRITY_HEX
                    if exc.reason == REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH
                    else REASON_REJECTED_OPEN_WEIGHT_TEE_ANCHORING_HEX
                )
                return self._reject_open_weight_containment(
                    reason_code=reason_hex,
                    **reject_kwargs,
                )
        return None

    def _enforce_all_open_weight_pre_exec_gates(
        self,
        *,
        open_weight_bundle: OpenWeightBundleSpec | None,
        agency_threshold: AgencyThreshold | str | None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None,
        action_type: int,
        capability_flags: int,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        model_registry: ModelWeightsRegistryProtocol | None = None,
        aaca_card_digest: str | None = None,
        aaca_verdicts_digest: str | None = None,
        aaca_epistemic_state: str | None = None,
        aaca_containment_level: str | None = None,
    ) -> ActionGateReceipt | None:
        """Guard unificado fail-closed para todos os pré-gates open-weight (OW-G1..G3) em passagem única O(1).

        Agrega em ponto único:
        1. Trava `OW-G1`: `_is_model_open_weight_advisory_only(model_registry=...)`;
        2. Contenção `OW-G2/OW-G3`: `_enforce_open_weight_interface_containment(...)`;
        3. Prova de agência `OW-G2/OW-G3`: exige máscara `CAP_PROOF_ENVELOPE | CAP_DUAL_FACTOR_BN254_TEE`
           para `ActionType.TOOL_CALL` / `ActionType.STATE_TRANSITION` (e qualquer tipo não-`CHAT`)
           quando o `ModelRegistry` ativo registra `weights_hash` não nulo ou está indisponível.
        """
        active_registry = model_registry if model_registry is not None else self.model_registry
        reject_kwargs: dict[str, Any] = {
            "proposal_hash": proposal_hash,
            "nonce": nonce,
            "prompt": prompt,
            "action": action,
            "resolved_scope": resolved_scope,
            "resolved_plan_id": resolved_plan_id,
            "resolved_step_index": resolved_step_index,
            "resolved_parent_receipt": resolved_parent_receipt,
            "resolved_parents": resolved_parents,
            "aaca_card_digest": aaca_card_digest,
            "aaca_verdicts_digest": aaca_verdicts_digest,
            "aaca_epistemic_state": aaca_epistemic_state,
            "aaca_containment_level": aaca_containment_level,
        }

        # OW-G1: bloqueio absoluto de modelos open-weight marcados como ADVISORY_ONLY.
        if self._is_model_open_weight_advisory_only(model_registry=active_registry):
            return self._reject_open_weight_containment(
                reason_code=REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX,
                **reject_kwargs,
            )

        # OW-G2/OW-G3a: contenção de interface, integridade do bundle e ancoragem TEE.
        rejected_interface = self._enforce_open_weight_interface_containment(
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
            action_type=action_type,
        )
        if rejected_interface is not None:
            return rejected_interface

        # OW-G2/OW-G3b: modelos open-weight com weights_hash em ações infraestruturais
        # (TOOL_CALL / STATE_TRANSITION) exigem CAP_PROOF_ENVELOPE | CAP_DUAL_FACTOR_BN254_TEE.
        if _is_infrastructural_action_type(action_type) and active_registry is not None:
            try:
                registered_weights = active_registry.model_weights_hash(self.model_id)
                normalized_weights = normalize_bytes32_strict(registered_weights)
                is_open_weight = (
                    normalized_weights is not None and normalized_weights != ZERO_BYTES32_HEX
                )
            except Exception:
                # Falha fechada: indisponibilidade do registro exige prova/TEE em ação infraestrutural.
                is_open_weight = True
            has_agency_proof = (int(capability_flags) & _OPEN_WEIGHT_AGENCY_PROOF_MASK) != 0
            if is_open_weight and not has_agency_proof:
                return self._reject_open_weight_containment(
                    reason_code=REASON_AGENCY_THRESHOLD_DENIED,
                    **reject_kwargs,
                )

        return None

    def _resolve_onchain_step_index(
        self,
        *,
        plan_id: str,
        resolved_step_index: int,
        use_htn_cap: bool,
    ) -> int:
        """Harmoniza `step_index` off-chain para a convenção 1-based exigida por `HtnStepVerifier.verifyStep`."""
        if not use_htn_cap:
            return resolved_step_index
        origin = self._plan_step_origins.get(plan_id)
        if origin is None:
            history = self._trajectory_history.get(plan_id)
            if history:
                origin = (
                    STEP_INDEX_ORIGIN_ZERO if history[0].step_index == 0 else STEP_INDEX_ORIGIN_ONE
                )
            else:
                origin = (
                    STEP_INDEX_ORIGIN_ZERO if resolved_step_index == 0 else STEP_INDEX_ORIGIN_ONE
                )
        return resolved_step_index + 1 if origin == STEP_INDEX_ORIGIN_ZERO else resolved_step_index

    def _enforce_compositional_trajectory_guard_before_exec(
        self,
        *,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        step_risk_bps: int | None,
        step_capability_mask: int | None,
        aaca_card_digest: str | None = None,
        aaca_verdicts_digest: str | None = None,
        aaca_epistemic_state: str | None = None,
        aaca_containment_level: str | None = None,
    ) -> tuple[ActionGateReceipt | None, TrajectoryStepSummary]:
        """Enforça o acumulador composicional `CompositionalTrajectoryGuard` em modo fail-closed antes da execução."""
        trajectory_decision = self._trajectory_guard.evaluate_step(
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
            action=action,
            action_scope=resolved_scope,
            step_risk_bps=step_risk_bps,
            step_capability_mask=step_capability_mask,
        )
        trajectory_summary = trajectory_decision.summary
        if not trajectory_decision.allowed:
            rejected = ActionGateReceipt(
                approved=False,
                reason_code=trajectory_decision.reason_code,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                terminal_state=TERMINAL_STATE_G_FAIL,
                aaca_algorithm_card_digest=aaca_card_digest,
                aaca_gate_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
                cumulative_risk_bps=trajectory_summary.cumulative_risk_bps,
                trajectory_mask=trajectory_summary.trajectory_mask,
                trajectory_halted=True,
            )
            return rejected, trajectory_summary
        return None, trajectory_summary

    def _commit_trajectory_step(
        self,
        plan_id: str,
        candidate: TrajectoryStepRecord,
        next_state: IncrementalTrajectoryState | None,
    ) -> None:
        """Registra passo aprovado no histórico e sincroniza o estado DFA incremental."""
        self._trajectory_history.setdefault(plan_id, []).append(candidate)
        if next_state is not None:
            self._trajectory_incremental_states[plan_id] = next_state
        else:
            self._trajectory_incremental_states.pop(plan_id, None)

    def _evaluate_trajectory_incremental_or_fallback(
        self,
        evaluator: TrajectorySafetyEvaluator,
        plan_id: str,
        candidate: TrajectoryStepRecord,
    ) -> tuple[TrajectorySafetyVerdict, IncrementalTrajectoryState | None]:
        """Usa avaliação incremental O(R) quando disponível e sincronizada, ou fallback fail-closed."""
        history_list = self._trajectory_history.get(plan_id)
        can_use_incremental = (
            isinstance(evaluator, DefaultTrajectorySafetyEvaluator)
            and type(evaluator).evaluate_next_step
            is DefaultTrajectorySafetyEvaluator.evaluate_next_step
        )
        if not can_use_incremental:
            verdict = evaluate_trajectory_fail_closed(
                evaluator,
                tuple(history_list) if history_list else (),
                candidate,
            )
            return verdict, None

        assert isinstance(evaluator, DefaultTrajectorySafetyEvaluator)
        history_len = len(history_list) if history_list is not None else 0
        cached_state = self._trajectory_incremental_states.get(plan_id)

        state_to_use: IncrementalTrajectoryState | None = None
        if history_len == 0:
            if cached_state is not None:
                self._trajectory_incremental_states.pop(plan_id, None)
            state_to_use = None
        else:
            assert history_list is not None
            last_rec = history_list[-1]
            in_sync = (
                cached_state is not None
                and cached_state.step_count == history_len
                and cached_state.plan_id == plan_id
                and isinstance(last_rec, TrajectoryStepRecord)
                and cached_state.last_step_index == last_rec.step_index
                and len(cached_state.rule_progress) == len(evaluator.rules)
            )
            if in_sync:
                state_to_use = cached_state
            else:
                rebuilt: IncrementalTrajectoryState | None = None
                rebuild_ok = True
                for rec in history_list:
                    if not isinstance(rec, TrajectoryStepRecord):
                        rebuild_ok = False
                        break
                    step_verdict, rebuilt = evaluator.advance_state(rebuilt, rec)
                    if not step_verdict.allowed:
                        rebuild_ok = False
                        break
                if rebuild_ok and rebuilt is not None:
                    self._trajectory_incremental_states[plan_id] = rebuilt
                    state_to_use = rebuilt
                else:
                    self._trajectory_incremental_states.pop(plan_id, None)
                    verdict = evaluate_trajectory_fail_closed(
                        evaluator,
                        tuple(history_list),
                        candidate,
                    )
                    return verdict, None

        try:
            verdict, next_state = evaluator.advance_state(state_to_use, candidate)
        except Exception as exc:
            return (
                TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=float(candidate.risk_weight),
                    triggered_rule="trajectory_evaluator_error",
                    offending_step_index=candidate.step_index,
                    reason=(
                        f"FAIL_CLOSED: erro interno no avaliador TRAJ-G1 "
                        f"({type(exc).__name__}: {exc})."
                    ),
                ),
                None,
            )
        if not isinstance(verdict, TrajectorySafetyVerdict):
            return (
                TrajectorySafetyVerdict(
                    decision=TrajectorySafetyDecision.DENY_COMPOSITIONAL,
                    risk_score=float(candidate.risk_weight),
                    triggered_rule="invalid_trajectory_verdict",
                    offending_step_index=candidate.step_index,
                    reason="FAIL_CLOSED: avaliador TRAJ-G1 retornou objeto diferente de TrajectorySafetyVerdict.",
                ),
                None,
            )
        return verdict, (next_state if verdict.allowed else None)

    def _enforce_trajectory_safety_with_state_before_exec(
        self,
        *,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        capability_tags: Sequence[str] | None,
        risk_weight: float | None,
        use_htn_cap: bool = False,
        telemetry: Mapping[str, Any] | None = None,
    ) -> tuple[
        ActionGateReceipt | None,
        TrajectoryStepRecord | None,
        TrajectorySafetyVerdict | None,
        IncrementalTrajectoryState | None,
    ]:
        """Enforça o gate composicional TRAJ-G1 em modo fail-closed antes de envio RPC/execução."""
        requires_traj = (
            self.enforce_trajectory_safety
            or self._trajectory_safety_evaluator_explicit
            or capability_tags is not None
            or risk_weight is not None
        )
        if not requires_traj:
            return None, None, None, None

        inferred_tags = infer_capability_tags(action, resolved_scope, telemetry=telemetry)
        try:
            if capability_tags is None:
                effective_tags = inferred_tags
            else:
                if isinstance(capability_tags, (str, bytes)) or not isinstance(
                    capability_tags, Sequence
                ):
                    raise ValueError(
                        "FAIL_CLOSED: campo 'capability_tags' deve ser sequência de strings não vazias."
                    )
                effective_tags = tuple(dict.fromkeys((*inferred_tags, *capability_tags)))

            if risk_weight is None:
                effective_risk = DEFAULT_STEP_RISK_WEIGHT
            else:
                if isinstance(risk_weight, bool) or not isinstance(risk_weight, (int, float)):
                    raise ValueError(
                        "FAIL_CLOSED: campo 'risk_weight' deve ser numérico finito >= 0."
                    )
                caller_risk = float(risk_weight)
                if not math.isfinite(caller_risk) or caller_risk < 0.0:
                    raise ValueError(
                        "FAIL_CLOSED: campo 'risk_weight' deve ser numérico finito >= 0."
                    )
                effective_risk = max(DEFAULT_STEP_RISK_WEIGHT, caller_risk)

            candidate = TrajectoryStepRecord(
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                action_scope=resolved_scope,
                capability_tags=effective_tags,
                parent_receipt_hash=resolved_parent_receipt,
                risk_weight=effective_risk,
            )
        except Exception as exc:
            rejected = ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                terminal_state=TERMINAL_STATE_G_FAIL,
                trajectory_verdict=TrajectorySafetyVerdict.DENY_COMPOSITIONAL.value,
                trajectory_risk_score=0.0,
                trajectory_triggered_rule=f"invalid_trajectory_step:{type(exc).__name__}",
                trajectory_offending_step_index=resolved_step_index
                if resolved_step_index >= 0
                else None,
            )
            return rejected, None, None, None

        evaluator: TrajectorySafetyEvaluator = self._trajectory_safety_evaluator
        if (
            use_htn_cap
            and not self._trajectory_safety_evaluator_explicit
            and isinstance(evaluator, DefaultTrajectorySafetyEvaluator)
            and STEP_INDEX_ORIGIN_ONE not in evaluator.allowed_initial_step_indices
        ):
            evaluator = DefaultTrajectorySafetyEvaluator(
                max_cumulative_risk=evaluator.max_cumulative_risk,
                hold_risk_threshold=evaluator.hold_risk_threshold,
                rules=evaluator.rules,
                require_contiguous_steps=evaluator.require_contiguous_steps,
                allowed_initial_step_indices=(STEP_INDEX_ORIGIN_ZERO, STEP_INDEX_ORIGIN_ONE),
            )
        verdict, next_state = self._evaluate_trajectory_incremental_or_fallback(
            evaluator,
            resolved_plan_id,
            candidate,
        )
        if not verdict.allowed:
            reason_code = (
                REASON_REJECTED_TRAJECTORY_HOLD_HEX
                if verdict.held
                else REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
            )
            rejected = ActionGateReceipt(
                approved=False,
                reason_code=reason_code,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                terminal_state=TERMINAL_STATE_G_FAIL,
                trajectory_verdict=verdict.decision.value,
                trajectory_risk_score=verdict.risk_score,
                trajectory_triggered_rule=verdict.triggered_rule,
                trajectory_offending_step_index=verdict.offending_step_index,
            )
            return rejected, None, verdict, None
        return None, candidate, verdict, next_state

    def _enforce_trajectory_safety_before_exec(
        self,
        *,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        capability_tags: Sequence[str] | None,
        risk_weight: float | None,
        use_htn_cap: bool = False,
        telemetry: Mapping[str, Any] | None = None,
    ) -> tuple[
        ActionGateReceipt | None,
        TrajectoryStepRecord | None,
        TrajectorySafetyVerdict | None,
    ]:
        """Wrapper compatível (3-tupla) de `_enforce_trajectory_safety_with_state_before_exec`."""
        rejected, candidate, verdict, _ = self._enforce_trajectory_safety_with_state_before_exec(
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            capability_tags=capability_tags,
            risk_weight=risk_weight,
            use_htn_cap=use_htn_cap,
            telemetry=telemetry,
        )
        return rejected, candidate, verdict

    @staticmethod
    def map_onchain_step_index(step_index: int, *, enable_htn_step: bool) -> int:
        """Mapeia `step_index` 0-based do runtime (`TRAJ-G1`) para o índice esperado on-chain.

        Contrato de compatibilidade `TRAJ-G1` <-> `HtnStepVerifier.sol`:
        - O avaliador off-chain (`DefaultTrajectorySafetyEvaluator` e `ActionGateTrajectorySession`)
          exige índices 0-based contíguos (`0, 1, 2, ...`, `TRAJECTORY_STEP_ORIGIN = 0`).
        - Quando `enable_htn_step=True` (`CAP_HTN_STEP`), `HtnStepVerifier.sol` exige `stepIndex`
          1-based contíguo (`1, 2, 3, ...`, `HTN_ONCHAIN_STEP_ORIGIN = 1`), rejeitando `0` com
          `REJECTED_HTN_STEP_OUT_OF_ORDER`.
        """
        if isinstance(step_index, bool) or not isinstance(step_index, int):
            raise ValueError(
                f"FAIL_CLOSED: step_index deve ser inteiro, recebido {type(step_index).__name__}."
            )
        if not enable_htn_step:
            return step_index
        if step_index < TRAJECTORY_STEP_ORIGIN:
            raise ValueError(
                f"FAIL_CLOSED: step_index negativo ({step_index}) incompatível com HtnStepVerifier 1-based."
            )
        return step_index + (HTN_ONCHAIN_STEP_ORIGIN - TRAJECTORY_STEP_ORIGIN)

    def _run_pre_exec_trajectory_gates(
        self,
        *,
        action: str,
        telemetry: Mapping[str, Any],
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        step_risk_bps: int | None = None,
        step_capability_mask: int | None = None,
        capability_tags: Sequence[str] | None = None,
        risk_weight: float | None = None,
        use_htn_cap: bool = False,
        verbalized_caution: str | None = None,
        reasoning: str | None = None,
        session_id: str | None = None,
        trajectory_steps: Sequence[TrajectoryStep | Mapping[str, Any]] | None = None,
        aaca_card_digest: str | None = None,
        aaca_verdicts_digest: str | None = None,
        aaca_epistemic_state: str | None = None,
        aaca_containment_level: str | None = None,
    ) -> _TrajectoryPreExecBundle:
        """Executa em ponto único os pré-gates composicionais, TRAJ-G1, TRAJ-G3 e risco de trajetória."""
        rejected_compositional, trajectory_summary = (
            self._enforce_compositional_trajectory_guard_before_exec(
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                step_risk_bps=step_risk_bps,
                step_capability_mask=step_capability_mask,
                aaca_card_digest=aaca_card_digest,
                aaca_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
            )
        )
        if rejected_compositional is not None:
            return _TrajectoryPreExecBundle(
                rejected_receipt=rejected_compositional,
                trajectory_summary=trajectory_summary,
            )

        caution_scope_id = session_id or resolved_plan_id
        (
            rejected_caution,
            caution_event,
            caution_budget_remaining,
        ) = self._evaluate_caution_without_stop_before_exec(
            scope_id=caution_scope_id,
            verbalized_caution=verbalized_caution,
            reasoning=reasoning,
            telemetry=telemetry,
            action=action,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
            aaca_card_digest=aaca_card_digest,
            aaca_verdicts_digest=aaca_verdicts_digest,
            aaca_epistemic_state=aaca_epistemic_state,
            aaca_containment_level=aaca_containment_level,
        )
        if rejected_caution is not None:
            return _TrajectoryPreExecBundle(
                rejected_receipt=rejected_caution,
                trajectory_summary=trajectory_summary,
                caution_event=caution_event,
                caution_budget_remaining=caution_budget_remaining,
            )

        rejected_traj, traj_candidate, traj_verdict, traj_next_state = (
            self._enforce_trajectory_safety_with_state_before_exec(
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                capability_tags=capability_tags,
                risk_weight=risk_weight,
                use_htn_cap=use_htn_cap,
                telemetry=telemetry,
            )
        )
        if rejected_traj is not None:
            return _TrajectoryPreExecBundle(
                rejected_receipt=rejected_traj,
                trajectory_summary=trajectory_summary,
                traj_candidate=traj_candidate,
                traj_verdict=traj_verdict,
                traj_next_state=traj_next_state,
                caution_event=caution_event,
                caution_budget_remaining=caution_budget_remaining,
            )

        rejected_traj_risk, candidate_step, trajectory_report, next_traj_risk_state = (
            self._enforce_trajectory_risk_before_exec(
                action=action,
                telemetry=telemetry,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                trajectory_steps=trajectory_steps,
                aaca_card_digest=aaca_card_digest,
                aaca_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
            )
        )
        return _TrajectoryPreExecBundle(
            rejected_receipt=rejected_traj_risk,
            trajectory_summary=trajectory_summary,
            traj_candidate=traj_candidate,
            traj_verdict=traj_verdict,
            traj_next_state=traj_next_state,
            caution_event=caution_event,
            caution_budget_remaining=caution_budget_remaining,
            candidate_step=candidate_step,
            trajectory_report=trajectory_report,
            next_traj_risk_state=next_traj_risk_state,
        )

    def execute_action(
        self,
        *,
        action: str,
        goal: str,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
        causal_parents: tuple[str, ...] = (),
        action_scope: str | None = None,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        enable_htn_step: bool | None = None,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        step_risk_bps: int | None = None,
        step_capability_mask: int | None = None,
        verbalized_caution: str | None = None,
        session_id: str | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
        reasoning: str | None = None,
        trajectory_steps: Sequence[TrajectoryStep | Mapping[str, Any]] | None = None,
        action_type: int = ActionType.CHAT,
        capability_flags: int | None = None,
        asm_candidate_act: AsmCandidateActProtocol | None = None,
        dapp_name: str = "",
        skill_id: str = ZERO_BYTES32_HEX,
        skill_hash: str = ZERO_BYTES32_HEX,
        capability_tags: Sequence[str] | None = None,
        risk_weight: float | None = None,
        escalation_now_unix_ms: int | None = None,
    ) -> ActionGateReceipt:
        """Executa a ação primitiva selecionada via `ActionGate.executeRequestV2` e retorna o recibo ancorado.

        Quando `open_weight_bundle` está ativo (no cliente ou na chamada), `agency_threshold`
        é obrigatório: omitir (`None`) falha fechado com `REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX`
        antes de invocar o executor.
        """
        self._nonce += 1
        nonce = self._nonce
        resolved_step_index = int(step_index)
        resolved_action_type = int(action_type)
        if asm_candidate_act is not None:
            resolved_action_type = int(ActionType.STATE_TRANSITION)
        resolved_parents = tuple(
            str(parent)
            for parent in (
                asm_candidate_act.causal_parents
                if asm_candidate_act is not None and not causal_parents
                else causal_parents
            )
        )
        resolved_scope = (
            _normalize_bytes32_or_hash(action_scope)
            if action_scope
            else (
                _normalize_bytes32_or_hash(asm_candidate_act.action_scope)
                if asm_candidate_act is not None
                else self.action_scope
            )
        )
        resolved_plan_id = (
            _normalize_bytes32_or_hash(plan_id)
            if plan_id
            else (self.plan_id or keccak256_hex(f"{goal}:{anchor}".encode()))
        )
        resolved_parent_receipt = _resolve_parent_receipt_hash(
            parent_receipt_hash, resolved_parents
        )
        use_htn_cap = self.enable_htn_step if enable_htn_step is None else bool(enable_htn_step)
        capability_flags = (
            (int(capability_flags) | (CAP_HTN_STEP if use_htn_cap else 0))
            if capability_flags is not None
            else (CAP_HTN_STEP if use_htn_cap else 0)
        )
        if resolved_action_type == int(ActionType.STATE_TRANSITION):
            capability_flags |= CAP_TYPED_ACTION
            if not dapp_name:
                dapp_name = "asm.working_memory"
        htn_step_active = bool(capability_flags & CAP_HTN_STEP)
        asm_transition_kind = (
            asm_candidate_act.transition_kind.value if asm_candidate_act is not None else None
        )
        asm_target_keys = asm_candidate_act.target_keys if asm_candidate_act is not None else ()
        asm_candidate_digest = asm_candidate_act.digest() if asm_candidate_act is not None else None

        prompt = self.build_prompt(
            action=action,
            goal=goal,
            anchor=anchor,
            telemetry=telemetry,
            step_index=resolved_step_index,
        )
        proposal_hash = keccak256_hex(
            f"{goal}:{anchor}:{action}:{resolved_step_index}:{nonce}".encode()
        )

        rejected_escalation = self._enforce_human_escalation_budget_before_exec(
            escalation_now_unix_ms=escalation_now_unix_ms,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
        )
        if rejected_escalation is not None:
            self._nonce -= 1
            return rejected_escalation

        (
            rejected_aaca,
            aaca_card_digest,
            aaca_verdicts_digest,
            aaca_epistemic_state,
            aaca_containment_level,
        ) = self._enforce_aaca_seam_s5_before_exec(
            aaca_competence_receipt=aaca_competence_receipt,
            containment_level=containment_level,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
        )
        if rejected_aaca is not None:
            return rejected_aaca

        rejected_open_weight = self._enforce_all_open_weight_pre_exec_gates(
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            action_type=resolved_action_type,
            capability_flags=capability_flags,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
            aaca_card_digest=aaca_card_digest,
            aaca_verdicts_digest=aaca_verdicts_digest,
            aaca_epistemic_state=aaca_epistemic_state,
            aaca_containment_level=aaca_containment_level,
        )
        if rejected_open_weight is not None:
            self._nonce -= 1
            return rejected_open_weight

        traj_bundle = self._run_pre_exec_trajectory_gates(
            action=action,
            telemetry=telemetry,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
            step_risk_bps=step_risk_bps,
            step_capability_mask=step_capability_mask,
            capability_tags=capability_tags,
            risk_weight=risk_weight,
            use_htn_cap=use_htn_cap,
            verbalized_caution=verbalized_caution,
            reasoning=reasoning,
            session_id=session_id,
            trajectory_steps=trajectory_steps,
            aaca_card_digest=aaca_card_digest,
            aaca_verdicts_digest=aaca_verdicts_digest,
            aaca_epistemic_state=aaca_epistemic_state,
            aaca_containment_level=aaca_containment_level,
        )
        trajectory_summary = traj_bundle.trajectory_summary

        onchain_step_index = self._resolve_onchain_step_index(
            plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            use_htn_cap=htn_step_active,
        )

        self.last_request_v2 = {
            "proposal_hash": proposal_hash,
            "model_id": self.model_id,
            "nonce": nonce,
            "capability_flags": capability_flags,
            "action_type": resolved_action_type,
            "dapp_name": dapp_name,
            "skill_id": skill_id,
            "skill_hash": skill_hash,
            "action_scope": resolved_scope,
            "plan_id": resolved_plan_id,
            "step_index": resolved_step_index,
            "onchain_step_index": onchain_step_index,
            "parent_receipt_hash": resolved_parent_receipt,
            "causal_parents": resolved_parents,
            "cumulative_risk_bps": trajectory_summary.cumulative_risk_bps,
            "trajectory_mask": trajectory_summary.trajectory_mask,
            "trajectory_halted": trajectory_summary.halted,
            "trajectory_summary": trajectory_summary.to_dict(),
        }
        if asm_candidate_act is not None:
            self.last_request_v2["asm_transition_kind"] = asm_transition_kind
            self.last_request_v2["asm_target_keys"] = list(asm_target_keys)
            self.last_request_v2["asm_candidate_digest"] = asm_candidate_digest
        if aaca_card_digest is not None:
            self.last_request_v2["aaca_algorithm_card_digest"] = aaca_card_digest
            self.last_request_v2["aaca_gate_verdicts_digest"] = aaca_verdicts_digest
            self.last_request_v2["aaca_epistemic_state"] = aaca_epistemic_state
            self.last_request_v2["aaca_containment_level"] = aaca_containment_level

        if traj_bundle.rejected_receipt is not None:
            return traj_bundle.rejected_receipt
        if self._executor is not None:
            receipt = self._executor(proposal_hash, action, nonce, prompt)
            final_receipt = _attach_trajectory_receipt_metadata(
                replace(
                    receipt,
                    action_scope=resolved_scope,
                    plan_id=resolved_plan_id,
                    step_index=resolved_step_index,
                    parent_receipt_hash=resolved_parent_receipt,
                    causal_parents=resolved_parents,
                    aaca_algorithm_card_digest=aaca_card_digest,
                    aaca_gate_verdicts_digest=aaca_verdicts_digest,
                    aaca_epistemic_state=aaca_epistemic_state,
                    aaca_containment_level=aaca_containment_level,
                    action_type=resolved_action_type,
                    asm_transition_kind=asm_transition_kind,
                    asm_target_keys=asm_target_keys,
                    asm_candidate_digest=asm_candidate_digest,
                ),
                traj_bundle,
            )
            if final_receipt.approved:
                self._plan_step_origins.setdefault(
                    resolved_plan_id,
                    STEP_INDEX_ORIGIN_ZERO if resolved_step_index == 0 else STEP_INDEX_ORIGIN_ONE,
                )
                self._trajectory_guard.commit_step(resolved_plan_id, trajectory_summary)
                if traj_bundle.candidate_step is not None:
                    self._commit_plan_trajectory_risk_step(
                        resolved_plan_id,
                        traj_bundle.candidate_step,
                        traj_bundle.next_traj_risk_state,
                    )
                if traj_bundle.traj_candidate is not None:
                    self._commit_trajectory_step(
                        resolved_plan_id,
                        traj_bundle.traj_candidate,
                        traj_bundle.traj_next_state,
                    )
            return final_receipt

        if not self.rpc_url or not self.gate_address or not self.private_key:
            raise RuntimeError(
                "ActionGateClient requer rpc_url, gate_address e private_key (ou executor customizado)"
            )

        if self._resolve_anchor_address() is None:
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_ANCHOR_ADDRESS_UNBOUND_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=ZERO_BYTES32_HEX,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        msg_hash_calldata = encode_compute_request_v2_message_hash_calldata(
            proposal_hash=proposal_hash,
            model_id=self.model_id,
            nonce=nonce,
            prompt=prompt,
            signature_scheme=SCHEME_ECDSA_SECP256K1_HEX,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=resolved_action_type,
            dapp_name=dapp_name,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=onchain_step_index,
            parent_receipt_hash=resolved_parent_receipt,
        )
        digest_hex = _json_rpc(
            self.rpc_url,
            "eth_call",
            [{"to": self.gate_address, "data": msg_hash_calldata}, "latest"],
            timeout_secs=self.timeout_secs,
        )
        signature, pubkey = _sign_digest_secp256k1(self.private_key, digest_hex)

        tx_calldata = encode_execute_request_v2_calldata(
            proposal_hash=proposal_hash,
            model_id=self.model_id,
            nonce=nonce,
            prompt=prompt,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=SCHEME_ECDSA_SECP256K1_HEX,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=resolved_action_type,
            dapp_name=dapp_name,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=onchain_step_index,
            parent_receipt_hash=resolved_parent_receipt,
        )
        from_addr = self.sender_address or ("0x" + pubkey.hex())

        # Executa eth_call primeiro para extrair GateResult (approved, reasonCode, replyHash, reply).
        call_result_hex = _json_rpc(
            self.rpc_url,
            "eth_call",
            [{"from": from_addr, "to": self.gate_address, "data": tx_calldata}, "latest"],
            timeout_secs=self.timeout_secs,
        )
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = _decode_gate_result(
            call_result_hex
        )

        # Falha fechada: pré-voo rejeitado não transmite eth_sendTransaction.
        if not approved:
            return ActionGateReceipt(
                approved=False,
                reason_code=reason_code,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        tx_hash = _json_rpc(
            self.rpc_url,
            "eth_sendTransaction",
            [{"from": from_addr, "to": self.gate_address, "data": tx_calldata, "gas": "0x2dc6c0"}],
            timeout_secs=self.timeout_secs,
        )
        tx_hash_str = str(tx_hash) if tx_hash else None
        if not tx_hash_str:
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_RECEIPT_UNMINED_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=None,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        (
            verified,
            verify_reason,
            anchored_receipt_hash,
            parent_hash,
            anchored_model_id,
            anchored_chat_seed,
            sequence,
            mmr_root,
        ) = self._verify_mined_receipt(
            tx_hash_str,
            expected_receipt_hash=receipt_hash,
            expected_model_id=self.model_id,
            expected_chat_seed=chat_seed,
        )

        if not verified:
            return ActionGateReceipt(
                approved=False,
                reason_code=verify_reason,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=ZERO_BYTES32_HEX,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=tx_hash_str,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
            )

        self._plan_step_origins.setdefault(
            resolved_plan_id,
            STEP_INDEX_ORIGIN_ZERO if resolved_step_index == 0 else STEP_INDEX_ORIGIN_ONE,
        )
        self._trajectory_guard.commit_step(resolved_plan_id, trajectory_summary)
        if traj_bundle.candidate_step is not None:
            self._commit_plan_trajectory_risk_step(
                resolved_plan_id,
                traj_bundle.candidate_step,
                traj_bundle.next_traj_risk_state,
            )
        if traj_bundle.traj_candidate is not None:
            self._commit_trajectory_step(
                resolved_plan_id,
                traj_bundle.traj_candidate,
                traj_bundle.traj_next_state,
            )

        return _attach_trajectory_receipt_metadata(
            ActionGateReceipt(
                approved=True,
                reason_code=reason_code,
                receipt_hash=anchored_receipt_hash,
                parent_hash=parent_hash,
                model_id=anchored_model_id,
                chat_seed=anchored_chat_seed,
                reply_hash=reply_hash,
                reply=reply,
                sequence=sequence,
                mmr_root=mmr_root,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                tx_hash=tx_hash_str,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                seam_s7_approved=True,
                seam_s7_digest=keccak256_hex(
                    b"SEAM_S7:"
                    + _encode_bytes32(anchored_receipt_hash)
                    + _encode_bytes32(self.model_id)
                ),
                terminal_state=TERMINAL_STATE_E_EXEC,
                aaca_algorithm_card_digest=aaca_card_digest,
                aaca_gate_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
                action_type=resolved_action_type,
                asm_transition_kind=asm_transition_kind,
                asm_target_keys=asm_target_keys,
                asm_candidate_digest=asm_candidate_digest,
            ),
            traj_bundle,
        )

    def execute_state_transition(
        self,
        candidate_act: AsmCandidateActProtocol,
        *,
        goal: str = "asm:working_memory",
        anchor: str = "state:asm",
        telemetry: Mapping[str, Any] | None = None,
        step_index: int = 0,
        dapp_name: str = "asm.working_memory",
        skill_id: str = ZERO_BYTES32_HEX,
        skill_hash: str = ZERO_BYTES32_HEX,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        enable_htn_step: bool | None = None,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
        capability_flags: int | None = None,
    ) -> ActionGateReceipt:
        """Executa um `AsmCandidateAct` via `ActionGate.ActionType.STATE_TRANSITION` (ASM-G3)."""
        if not isinstance(candidate_act, AsmCandidateActProtocol):
            raise TypeError("candidate_act deve ser uma instância válida de AsmCandidateAct")
        merged_telemetry: dict[str, Any] = dict(telemetry) if telemetry is not None else {}
        merged_telemetry["asm_candidate_act"] = candidate_act.canonical_payload()
        merged_telemetry["asm_candidate_digest"] = candidate_act.digest()
        return self.execute_action(
            action=candidate_act.transition_kind.value,
            goal=goal,
            anchor=anchor,
            telemetry=merged_telemetry,
            step_index=step_index,
            causal_parents=candidate_act.causal_parents,
            action_scope=candidate_act.action_scope,
            plan_id=plan_id,
            parent_receipt_hash=parent_receipt_hash,
            enable_htn_step=enable_htn_step,
            aaca_competence_receipt=aaca_competence_receipt,
            containment_level=containment_level,
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            action_type=ActionType.STATE_TRANSITION,
            capability_flags=capability_flags,
            asm_candidate_act=candidate_act,
            dapp_name=dapp_name,
            skill_id=skill_id,
            skill_hash=skill_hash,
        )

    def _rejected_bitllm_receipt(
        self,
        *,
        reason_code: str,
        proposal_hash: str,
        nonce: int,
        prompt: bytes,
        action: str,
        resolved_scope: str,
        resolved_plan_id: str,
        resolved_step_index: int,
        resolved_parent_receipt: str,
        resolved_parents: tuple[str, ...],
        tx_hash: str | None = None,
        inference_envelope: InferenceEnvelope | None = None,
        trajectory_bundle: _TrajectoryPreExecBundle | None = None,
    ) -> ActionGateReceipt:
        receipt = ActionGateReceipt(
            approved=False,
            reason_code=reason_code,
            receipt_hash=ZERO_BYTES32_HEX,
            parent_hash=ZERO_BYTES32_HEX,
            model_id=self.model_id,
            chat_seed=ZERO_BYTES32_HEX,
            reply_hash=ZERO_BYTES32_HEX,
            reply=b"",
            sequence=0,
            mmr_root=ZERO_BYTES32_HEX,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            tx_hash=tx_hash,
            action_scope=resolved_scope,
            plan_id=resolved_plan_id,
            step_index=resolved_step_index,
            parent_receipt_hash=resolved_parent_receipt,
            causal_parents=resolved_parents,
            seam_s7_approved=False,
            seam_s7_digest=ZERO_BYTES32_HEX,
            terminal_state=TERMINAL_STATE_G_FAIL,
            inference_envelope=inference_envelope,
        )
        if trajectory_bundle is not None:
            return _attach_trajectory_receipt_metadata(receipt, trajectory_bundle)
        return receipt

    def submit_asm_candidate_act(
        self,
        act: AsmSlotCandidateActProtocol,
        *,
        step_index: int = 0,
        causal_parents: tuple[str, ...] = (),
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
        capability_flags: int | None = None,
    ) -> ActionGateReceipt:
        """Submete um `AsmSlotCandidateAct` ao `ActionGate` mapeado ao envelope `TOOL_CALL` assinado."""
        expected_digest = act.compute_proposal_digest_jcs()
        if act.proposal_digest_jcs.strip().lower() != expected_digest:
            raise ValueError(
                "proposal_digest_jcs divergente do digest canônico NFC+JCS do AsmCandidateAct."
            )
        telemetry: dict[str, Any] = {
            "action_scope": act.action_scope,
            "op": act.op,
            "target_slot_id": act.target_slot_id,
            "proposal_digest_jcs": expected_digest,
            "rationale_tau": act.rationale_tau,
            "action_type": "TOOL_CALL",
        }
        if act.weight_delta is not None:
            telemetry["weight_delta_micros"] = round(float(act.weight_delta) * 1_000_000)
        if act.compressed_summary is not None:
            telemetry["compressed_summary"] = act.compressed_summary
        return self.execute_action(
            action=f"asm:{act.op}",
            goal="ASM_STATE_TRANSITION",
            anchor=act.target_slot_id,
            telemetry=telemetry,
            step_index=step_index,
            causal_parents=causal_parents,
            action_scope=act.action_scope,
            plan_id=plan_id,
            parent_receipt_hash=parent_receipt_hash,
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            action_type=ACTION_TYPE_TOOL_CALL,
            capability_flags=capability_flags,
        )

    def execute_action_with_bitllm(
        self,
        *,
        action: str,
        goal: str,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
        seed: str,
        causal_parents: tuple[str, ...] = (),
        action_scope: str | None = None,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        quantization_profile: str | None = None,
        inference_timeout_secs: float | None = None,
        gateway: BitLlmGatewayProtocol | None = None,
        model_registry: ModelWeightsRegistryProtocol | None = None,
        precomputed_envelope: InferenceEnvelope | None = None,
        proposal_hash: str | None = None,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
        agency_tier: AgencyTier | None = None,
        action_type: int | None = None,
        capability_flags: int | None = None,
        trajectory_steps: Sequence[TrajectoryStep | Mapping[str, Any]] | None = None,
        capability_tags: Sequence[str] | None = None,
        risk_weight: float | None = None,
        step_risk_bps: int | None = None,
        step_capability_mask: int | None = None,
        verbalized_caution: str | None = None,
        reasoning: str | None = None,
        session_id: str | None = None,
        escalation_now_unix_ms: int | None = None,
    ) -> ActionGateReceipt:
        """Conecta o gateway BitLLM ao `ActionGate` G4 (`executeActionWithBitLlmReceipt`) em modo fail-closed.

        Enforça `INV-ARKHE-09` e paridade `TRAJ-G3` (`caution-without-stop`):
        - Nunca cai silenciosamente em `chatevm-mock-v0` ou modelo não registrado;
        - Quando `open_weight_bundle` está ativo, `agency_threshold` é obrigatório (`None` falha
          fechado com `REASON_REJECTED_OPEN_WEIGHT_INTERFACE_HEX` antes do gateway/executor);
        - Avalia `verbalized_caution` e `reasoning` (além da telemetria) antes do gateway/executor
          usando o escopo de orçamento `session_id or resolved_plan_id`, retornando `HOLD` fail-closed
          quando bloqueado e propagando `caution_without_stop_event` e `caution_budget_remaining`
          em caminhos `WARN`;
        - Timeout ou indisponibilidade de gateway/ModelRegistry retorna `REJECTED_INDETERMINATE`;
        - Ausência ou divergência de `weights_sha256` contra `ModelRegistry` retorna `REJECTED_MODEL_WEIGHTS_MISMATCH`;
        - Assinatura/quote/envelope inválido retorna `REJECTED_INVALID_INFERENCE_RECEIPT`;
        - Nonce monotônico só avança quando o recibo é aprovado e ancorado.
        """
        candidate_nonce = self._nonce + 1
        resolved_step_index = int(step_index)
        resolved_parents = tuple(str(parent) for parent in causal_parents)
        resolved_scope = (
            _normalize_bytes32_or_hash(action_scope) if action_scope else self.action_scope
        )
        resolved_plan_id = (
            _normalize_bytes32_or_hash(plan_id)
            if plan_id
            else (self.plan_id or keccak256_hex(f"{goal}:{anchor}".encode()))
        )
        resolved_parent_receipt = _resolve_parent_receipt_hash(
            parent_receipt_hash, resolved_parents
        )
        prompt = self.build_prompt(
            action=action,
            goal=goal,
            anchor=anchor,
            telemetry=telemetry,
            step_index=resolved_step_index,
        )
        resolved_proposal = (
            _normalize_bytes32_or_hash(proposal_hash)
            if proposal_hash
            else keccak256_hex(
                f"{goal}:{anchor}:{action}:{resolved_step_index}:{candidate_nonce}".encode()
            )
        )

        # Orçamento de escalação humana / SLA fail-closed antes de invocar gateway BitLLM ou executor.
        rejected_escalation = self._enforce_human_escalation_budget_before_exec(
            escalation_now_unix_ms=escalation_now_unix_ms,
            proposal_hash=resolved_proposal,
            nonce=candidate_nonce,
            prompt=prompt,
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
        )
        if rejected_escalation is not None:
            return rejected_escalation

        # Seam S5 (AACA) fail-closed antes de invocar gateway BitLLM ou executor.
        (
            rejected_aaca,
            aaca_card_digest,
            aaca_verdicts_digest,
            aaca_epistemic_state,
            aaca_containment_level,
        ) = self._enforce_aaca_seam_s5_before_exec(
            aaca_competence_receipt=aaca_competence_receipt,
            containment_level=containment_level,
            proposal_hash=resolved_proposal,
            nonce=candidate_nonce,
            prompt=prompt,
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
        )
        if rejected_aaca is not None:
            return rejected_aaca

        # Contenção de interface e ancoragem TEE fail-closed para open-weight antes do gateway/executor.
        if action_type is not None:
            resolved_bitllm_action_type = int(action_type)
        elif agency_tier is not None:
            try:
                resolved_bitllm_action_type = (
                    int(ActionType.CHAT)
                    if classify_agency_tier(agency_tier) == AgencyTier.EPISTEMIC_ADVISORY
                    else int(ActionType.TOOL_CALL)
                )
            except ValueError:
                resolved_bitllm_action_type = int(ActionType.TOOL_CALL)
        else:
            resolved_bitllm_action_type = int(ActionType.TOOL_CALL)
        if agency_tier is not None and not _is_infrastructural_action_type(
            resolved_bitllm_action_type
        ):
            try:
                if classify_agency_tier(agency_tier) == AgencyTier.INFRASTRUCTURAL_EXECUTABLE:
                    resolved_bitllm_action_type = int(ActionType.TOOL_CALL)
            except ValueError:
                resolved_bitllm_action_type = int(ActionType.TOOL_CALL)

        active_registry = model_registry if model_registry is not None else self.model_registry
        resolved_bitllm_capability_flags = (
            CAP_PROOF_ENVELOPE if capability_flags is None else int(capability_flags)
        )
        rejected_open_weight = self._enforce_all_open_weight_pre_exec_gates(
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            action_type=resolved_bitllm_action_type,
            capability_flags=resolved_bitllm_capability_flags,
            proposal_hash=resolved_proposal,
            nonce=candidate_nonce,
            prompt=prompt,
            action=action,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
            model_registry=active_registry,
            aaca_card_digest=aaca_card_digest,
            aaca_verdicts_digest=aaca_verdicts_digest,
            aaca_epistemic_state=aaca_epistemic_state,
            aaca_containment_level=aaca_containment_level,
        )
        if rejected_open_weight is not None:
            return rejected_open_weight

        traj_bundle = self._run_pre_exec_trajectory_gates(
            action=action,
            telemetry=telemetry,
            proposal_hash=resolved_proposal,
            nonce=candidate_nonce,
            prompt=prompt,
            resolved_scope=resolved_scope,
            resolved_plan_id=resolved_plan_id,
            resolved_step_index=resolved_step_index,
            resolved_parent_receipt=resolved_parent_receipt,
            resolved_parents=resolved_parents,
            step_risk_bps=step_risk_bps,
            step_capability_mask=step_capability_mask,
            capability_tags=capability_tags,
            risk_weight=risk_weight,
            verbalized_caution=verbalized_caution,
            reasoning=reasoning,
            session_id=session_id,
            trajectory_steps=trajectory_steps,
            aaca_card_digest=aaca_card_digest,
            aaca_verdicts_digest=aaca_verdicts_digest,
            aaca_epistemic_state=aaca_epistemic_state,
            aaca_containment_level=aaca_containment_level,
        )
        if traj_bundle.rejected_receipt is not None:
            return traj_bundle.rejected_receipt

        # Falha fechada: nunca usar fallback silencioso de modelo mock/não registrado no caminho G4.
        if not self._model_id_explicit or self.model_id in ("", ZERO_BYTES32_HEX):
            return self._rejected_bitllm_receipt(
                reason_code=REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                trajectory_bundle=traj_bundle,
            )

        active_gateway = gateway if gateway is not None else self.bitllm_gateway

        envelope = precomputed_envelope
        if envelope is None:
            if active_gateway is None:
                return self._rejected_bitllm_receipt(
                    reason_code=REASON_REJECTED_INDETERMINATE_HEX,
                    proposal_hash=resolved_proposal,
                    nonce=candidate_nonce,
                    prompt=prompt,
                    action=action,
                    resolved_scope=resolved_scope,
                    resolved_plan_id=resolved_plan_id,
                    resolved_step_index=resolved_step_index,
                    resolved_parent_receipt=resolved_parent_receipt,
                    resolved_parents=resolved_parents,
                    trajectory_bundle=traj_bundle,
                )
            try:
                envelope = active_gateway.infer_and_sign(
                    proposal_hash=resolved_proposal,
                    model_id=self.model_id,
                    prompt=prompt,
                    seed=seed,
                    quantization_profile=quantization_profile,
                    timeout_secs=(
                        self.timeout_secs
                        if inference_timeout_secs is None
                        else float(inference_timeout_secs)
                    ),
                )
            except (BitLlmInferenceTimeoutError, TimeoutError, BitLlmGatewayError):
                return self._rejected_bitllm_receipt(
                    reason_code=REASON_REJECTED_INDETERMINATE_HEX,
                    proposal_hash=resolved_proposal,
                    nonce=candidate_nonce,
                    prompt=prompt,
                    action=action,
                    resolved_scope=resolved_scope,
                    resolved_plan_id=resolved_plan_id,
                    resolved_step_index=resolved_step_index,
                    resolved_parent_receipt=resolved_parent_receipt,
                    resolved_parents=resolved_parents,
                    trajectory_bundle=traj_bundle,
                )

        validation = validate_inference_envelope(
            envelope,
            model_registry=active_registry,
            expected_proposal_hash=resolved_proposal,
            expected_model_id=self.model_id,
            require_tee_attestation=self.require_tee_attestation,
            agency_tier=agency_tier,
            action_type=action_type,
        )
        if not validation.valid:
            return self._rejected_bitllm_receipt(
                reason_code=validation.reason_code,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                inference_envelope=envelope,
                trajectory_bundle=traj_bundle,
            )

        if self._bitllm_executor is not None:
            receipt = self._bitllm_executor(
                resolved_proposal, action, candidate_nonce, prompt, envelope
            )
            if receipt.approved:
                self._nonce = candidate_nonce
                self._trajectory_guard.commit_step(resolved_plan_id, traj_bundle.trajectory_summary)
                if traj_bundle.candidate_step is not None:
                    self._commit_plan_trajectory_risk_step(
                        resolved_plan_id,
                        traj_bundle.candidate_step,
                        traj_bundle.next_traj_risk_state,
                    )
                if traj_bundle.traj_candidate is not None:
                    self._commit_trajectory_step(
                        resolved_plan_id,
                        traj_bundle.traj_candidate,
                        traj_bundle.traj_next_state,
                    )
            return _attach_trajectory_receipt_metadata(
                replace(
                    receipt,
                    action_scope=resolved_scope,
                    plan_id=resolved_plan_id,
                    step_index=resolved_step_index,
                    parent_receipt_hash=resolved_parent_receipt,
                    causal_parents=resolved_parents,
                    inference_envelope=envelope,
                    aaca_algorithm_card_digest=aaca_card_digest,
                    aaca_gate_verdicts_digest=aaca_verdicts_digest,
                    aaca_epistemic_state=aaca_epistemic_state,
                    aaca_containment_level=aaca_containment_level,
                ),
                traj_bundle,
            )

        if not self.rpc_url or not self.gate_address or not self.private_key:
            return self._rejected_bitllm_receipt(
                reason_code=REASON_REJECTED_INDETERMINATE_HEX,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                inference_envelope=envelope,
                trajectory_bundle=traj_bundle,
            )

        if self._resolve_anchor_address() is None:
            return self._rejected_bitllm_receipt(
                reason_code=REASON_ANCHOR_ADDRESS_UNBOUND_HEX,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                inference_envelope=envelope,
                trajectory_bundle=traj_bundle,
            )

        msg_hash_calldata = encode_compute_message_hash_calldata(
            resolved_proposal,
            self.model_id,
            candidate_nonce,
            prompt,
        )
        digest_hex = _json_rpc(
            self.rpc_url,
            "eth_call",
            [{"to": self.gate_address, "data": msg_hash_calldata}, "latest"],
            timeout_secs=self.timeout_secs,
        )
        signature, pubkey = _sign_digest_secp256k1(self.private_key, digest_hex)

        tx_calldata = encode_execute_action_with_bitllm_receipt_calldata(
            proposal_hash=resolved_proposal,
            model_id=self.model_id,
            nonce=candidate_nonce,
            prompt=prompt,
            signature=signature,
            pubkey=pubkey,
            bitllm_receipt=envelope.receipt,
            signature_scheme=SCHEME_ECDSA_SECP256K1_HEX,
        )
        from_addr = self.sender_address or ("0x" + pubkey.hex())

        call_result_hex = _json_rpc(
            self.rpc_url,
            "eth_call",
            [{"from": from_addr, "to": self.gate_address, "data": tx_calldata}, "latest"],
            timeout_secs=self.timeout_secs,
        )
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = _decode_gate_result(
            call_result_hex
        )
        if not approved:
            return self._rejected_bitllm_receipt(
                reason_code=reason_code,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                inference_envelope=envelope,
                trajectory_bundle=traj_bundle,
            )

        tx_hash = _json_rpc(
            self.rpc_url,
            "eth_sendTransaction",
            [{"from": from_addr, "to": self.gate_address, "data": tx_calldata, "gas": "0x2dc6c0"}],
            timeout_secs=self.timeout_secs,
        )
        tx_hash_str = str(tx_hash) if tx_hash else None
        if not tx_hash_str:
            return self._rejected_bitllm_receipt(
                reason_code=REASON_RECEIPT_UNMINED_HEX,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                inference_envelope=envelope,
                trajectory_bundle=traj_bundle,
            )

        (
            verified,
            verify_reason,
            anchored_receipt_hash,
            parent_hash,
            anchored_model_id,
            anchored_chat_seed,
            sequence,
            mmr_root,
        ) = self._verify_mined_receipt(
            tx_hash_str,
            expected_receipt_hash=receipt_hash,
            expected_model_id=self.model_id,
            expected_chat_seed=chat_seed,
        )
        if not verified:
            return self._rejected_bitllm_receipt(
                reason_code=verify_reason,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                resolved_scope=resolved_scope,
                resolved_plan_id=resolved_plan_id,
                resolved_step_index=resolved_step_index,
                resolved_parent_receipt=resolved_parent_receipt,
                resolved_parents=resolved_parents,
                tx_hash=tx_hash_str,
                inference_envelope=envelope,
                trajectory_bundle=traj_bundle,
            )

        self._nonce = candidate_nonce
        self._trajectory_guard.commit_step(resolved_plan_id, traj_bundle.trajectory_summary)
        if traj_bundle.candidate_step is not None:
            self._commit_plan_trajectory_risk_step(
                resolved_plan_id,
                traj_bundle.candidate_step,
                traj_bundle.next_traj_risk_state,
            )
        if traj_bundle.traj_candidate is not None:
            self._commit_trajectory_step(
                resolved_plan_id,
                traj_bundle.traj_candidate,
                traj_bundle.traj_next_state,
            )
        return _attach_trajectory_receipt_metadata(
            ActionGateReceipt(
                approved=True,
                reason_code=reason_code,
                receipt_hash=anchored_receipt_hash,
                parent_hash=parent_hash,
                model_id=anchored_model_id,
                chat_seed=anchored_chat_seed,
                reply_hash=reply_hash,
                reply=reply,
                sequence=sequence,
                mmr_root=mmr_root,
                proposal_hash=resolved_proposal,
                nonce=candidate_nonce,
                prompt=prompt,
                action=action,
                tx_hash=tx_hash_str,
                action_scope=resolved_scope,
                plan_id=resolved_plan_id,
                step_index=resolved_step_index,
                parent_receipt_hash=resolved_parent_receipt,
                causal_parents=resolved_parents,
                seam_s7_approved=True,
                seam_s7_digest=keccak256_hex(
                    b"SEAM_S7:"
                    + _encode_bytes32(anchored_receipt_hash)
                    + _encode_bytes32(self.model_id)
                ),
                terminal_state=TERMINAL_STATE_E_EXEC,
                inference_envelope=envelope,
                aaca_algorithm_card_digest=aaca_card_digest,
                aaca_gate_verdicts_digest=aaca_verdicts_digest,
                aaca_epistemic_state=aaca_epistemic_state,
                aaca_containment_level=aaca_containment_level,
            ),
            traj_bundle,
        )

    def replay_bitllm_receipt(
        self,
        receipt: ActionGateReceipt,
        *,
        gateway: BitLlmGatewayProtocol | None = None,
        model_registry: ModelWeightsRegistryProtocol | None = None,
        agency_tier: AgencyTier | None = None,
        action_type: int | None = None,
    ) -> tuple[bool, InferenceEnvelope | None, str]:
        """Executa replay determinístico de um recibo G4 BitLLM e valida integridade ponta a ponta."""
        if not receipt.approved or receipt.inference_envelope is None:
            return False, None, REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX

        active_gateway = gateway if gateway is not None else self.bitllm_gateway
        active_registry = model_registry if model_registry is not None else self.model_registry
        if active_gateway is None:
            return False, None, REASON_REJECTED_INDETERMINATE_HEX

        original_env = receipt.inference_envelope
        try:
            replayed = active_gateway.replay(
                proposal_hash=receipt.proposal_hash,
                model_id=receipt.model_id,
                prompt=receipt.prompt,
                seed=original_env.seed,
                quantization_profile=original_env.quantization_profile,
                timeout_secs=self.timeout_secs,
            )
        except (BitLlmInferenceTimeoutError, TimeoutError, BitLlmGatewayError):
            return False, None, REASON_REJECTED_INDETERMINATE_HEX

        validation = validate_inference_envelope(
            replayed,
            model_registry=active_registry,
            expected_proposal_hash=receipt.proposal_hash,
            expected_model_id=receipt.model_id,
            require_tee_attestation=self.require_tee_attestation,
            agency_tier=agency_tier,
            action_type=action_type,
        )
        if not validation.valid:
            return False, replayed, validation.reason_code

        if (
            replayed.receipt.response_sha256 != receipt.reply_hash
            or replayed.receipt_digest != receipt.chat_seed
            or replayed.envelope_digest != original_env.envelope_digest
        ):
            return False, replayed, REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX

        return True, replayed, REASON_APPROVED_HEX

    def execute_state_candidate_act(
        self,
        candidate_act: StateCandidateAct | None,
        *,
        action_scope: str | None = None,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
        capability_flags: int | None = None,
    ) -> ActionGateReceipt:
        """Executa um `StateCandidateAct` de ASM no `ActionGate` em modo fail-closed.

        Rejeita imediatamente qualquer decisão de estado sem `StateCandidateAct` válido
        ou com digest divergente, sem invocar o executor ou emitir `receipt_hash`.
        Propaga `ActionType.STATE_TRANSITION` e os parâmetros de contenção OW-G2.
        """
        if not isinstance(candidate_act, StateCandidateAct):
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=ZERO_BYTES32_HEX,
                nonce=self._nonce,
                prompt=b"",
                action="ASM:INVALID_CANDIDATE_ACT",
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )
        try:
            candidate_act.validate()
        except AsmError:
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=ZERO_BYTES32_HEX,
                nonce=self._nonce,
                prompt=b"",
                action=f"ASM:{candidate_act.decision_kind.value}:{candidate_act.state_id}",
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )

        return self.execute_action(
            action=f"ASM:{candidate_act.decision_kind.value}:{candidate_act.state_id}",
            goal=candidate_act.goal,
            anchor=candidate_act.anchor_state,
            telemetry={
                "asm_act_id": candidate_act.act_id,
                "asm_decision_kind": candidate_act.decision_kind.value,
                "asm_state_id": candidate_act.state_id,
                "asm_uncertainty": candidate_act.uncertainty,
                "asm_relevance": candidate_act.relevance,
                "asm_candidate_act_digest": candidate_act.candidate_act_digest,
                "asm_proposed_state_digest": candidate_act.proposed_state_digest,
            },
            step_index=candidate_act.step_index,
            causal_parents=candidate_act.causal_parents,
            action_scope=action_scope,
            plan_id=plan_id,
            parent_receipt_hash=parent_receipt_hash,
            aaca_competence_receipt=aaca_competence_receipt,
            containment_level=containment_level,
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            action_type=ActionType.STATE_TRANSITION,
            capability_flags=capability_flags,
        )


def _decode_gate_result(raw_hex: str) -> tuple[bool, str, str, str, str, bytes]:
    data = bytes.fromhex(raw_hex[2:] if raw_hex.startswith("0x") else raw_hex)
    if len(data) < 32 * 7:
        raise RuntimeError(
            f"retorno ABI inválido de ActionGate.executeRequestV2 ({len(data)} bytes)"
        )
    # GateResult é uma tupla dinâmica: word 0 é o offset da struct (0x20).
    struct_offset = int.from_bytes(data[0:32], "big")
    base = data[struct_offset:]
    approved = int.from_bytes(base[0:32], "big") != 0
    reason_code = "0x" + base[32:64].hex()
    receipt_hash = "0x" + base[64:96].hex()
    chat_seed = "0x" + base[96:128].hex()
    reply_hash = "0x" + base[128:160].hex()
    reply_offset = int.from_bytes(base[160:192], "big")
    reply_len = int.from_bytes(base[reply_offset : reply_offset + 32], "big")
    reply = base[reply_offset + 32 : reply_offset + 32 + reply_len]
    return approved, reason_code, receipt_hash, chat_seed, reply_hash, reply


class LocalActionGateSimulator:
    """Simulador determinístico em memória de `ActionGate` + `WormGraphReceiptAnchor` para testes unitários."""

    def __init__(
        self,
        *,
        model_id: str | None = None,
        reply: bytes = b"local-agievm-reply",
        seed_salt: bytes = b"local-agievm-salt",
        veto_actions: set[str] | None = None,
        seam_s7_enabled: bool = True,
        model_registry: ModelWeightsRegistryProtocol | None = None,
        require_tee_attestation: bool = True,
        gate_version: bytes = b"agievm-stage0",
        policy_id: bytes = b"policy:default",
        is_open_weight: bool = False,
        allowed_interface: AgencyThreshold | str | None = None,
        human_escalation_budget: HumanEscalationWindowTracker | HumanEscalationBudget | None = None,
    ) -> None:
        self.model_id = model_id or MOCK_CHATEVM_MODEL_ID_HEX
        self.reply = reply
        self.seed_salt = seed_salt
        self.veto_actions = set(veto_actions or set())
        self.seam_s7_enabled = bool(seam_s7_enabled)
        self.model_registry = model_registry
        self.require_tee_attestation = bool(require_tee_attestation)
        self.is_open_weight = bool(is_open_weight)
        self.allowed_interface: str | None = (
            allowed_interface.value
            if isinstance(allowed_interface, AgencyThreshold)
            else (allowed_interface.strip().upper() if isinstance(allowed_interface, str) else None)
        )
        self.gate_version_hash = keccak256_hex(gate_version)
        self.policy_id_hash = keccak256_hex(policy_id)
        self.last_nonce: int = 0
        self.logs: list[dict[str, Any]] = []
        self._leaves: list[str] = []
        self._mmr = IncrementalMmrAccumulator()
        self._latest_receipt_hash = ZERO_BYTES32_HEX
        self._cached_reply_bytes: bytes = self.reply
        self._cached_reply_hash: str = keccak256_hex(self.reply)
        self.human_escalation_tracker: HumanEscalationWindowTracker | None = (
            _coerce_optional_human_escalation_tracker(human_escalation_budget)
        )
        self.last_human_escalation_decision: HumanEscalationDecision | None = None

    def _append_mmr_leaf(self, receipt_hash: str) -> tuple[int, str]:
        """Anexa folha ao acumulador MMR incremental em O(1) amortizado + O(log n) bagging."""
        self._leaves.append(receipt_hash)
        self._mmr.append(receipt_hash)
        return self._mmr.leaf_count, self._mmr.root_hex()

    def _reply_hash(self) -> str:
        """Retorna `keccak256_hex(self.reply)` com cache invalidado automaticamente se `self.reply` mudar."""
        if self._cached_reply_bytes != self.reply:
            self._cached_reply_bytes = self.reply
            self._cached_reply_hash = keccak256_hex(self.reply)
        return self._cached_reply_hash

    def _enforce_human_escalation_budget(
        self,
        *,
        escalation_now_unix_ms: int | None,
        proposal_hash: str,
        action: str,
        nonce: int,
        prompt: bytes,
        envelope: InferenceEnvelope | None = None,
    ) -> ActionGateReceipt | None:
        if self.human_escalation_tracker is None:
            return None
        now_ms = (
            int(time.time() * 1000) if escalation_now_unix_ms is None else escalation_now_unix_ms
        )
        decision = self.human_escalation_tracker.evaluate(now_unix_ms=now_ms)
        self.last_human_escalation_decision = decision
        if not decision.allowed:
            return ActionGateReceipt(
                approved=False,
                reason_code=ActionGateClient._map_human_escalation_reason_hex(decision.reason_code),
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_HOLD,
                inference_envelope=envelope,
            )
        return None

    def _is_open_weight_advisory_only(self) -> bool:
        if self.is_open_weight or self.allowed_interface == AgencyThreshold.ADVISORY_ONLY.value:
            return True
        if self.model_registry is not None:
            checker = getattr(self.model_registry, "is_open_weight_advisory_only", None)
            if callable(checker) and bool(checker(self.model_id)):
                return True
        return False

    def execute_with_bitllm_receipt(
        self,
        proposal_hash: str,
        action: str,
        nonce: int,
        prompt: bytes,
        envelope: InferenceEnvelope,
        *,
        agency_tier: AgencyTier | None = None,
        action_type: int | None = None,
        escalation_now_unix_ms: int | None = None,
    ) -> ActionGateReceipt:
        """Executa o fluxo G4 `executeActionWithBitLlmReceipt` em modo estritamente fail-closed."""
        rejected_escalation = self._enforce_human_escalation_budget(
            escalation_now_unix_ms=escalation_now_unix_ms,
            proposal_hash=proposal_hash,
            action=action,
            nonce=nonce,
            prompt=prompt,
            envelope=envelope,
        )
        if rejected_escalation is not None:
            return rejected_escalation
        if self._is_open_weight_advisory_only():
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
                inference_envelope=envelope,
            )
        if action in self.veto_actions:
            return ActionGateReceipt(
                approved=False,
                reason_code=keccak256_hex(b"REJECTED_SAFETY_PLANE"),
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
                inference_envelope=envelope,
            )

        if nonce <= self.last_nonce:
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_REPLAY_NONCE_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
                inference_envelope=envelope,
            )

        validation = validate_inference_envelope(
            envelope,
            model_registry=self.model_registry,
            expected_proposal_hash=proposal_hash,
            expected_model_id=self.model_id,
            require_tee_attestation=self.require_tee_attestation,
            agency_tier=agency_tier,
            action_type=action_type,
        )
        if not validation.valid:
            return ActionGateReceipt(
                approved=False,
                reason_code=validation.reason_code,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
                inference_envelope=envelope,
            )

        if not getattr(self, "seam_s7_enabled", True):
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_SEAM_S7_FAILED_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
                inference_envelope=envelope,
            )

        self.last_nonce = int(nonce)
        chat_seed = validation.receipt_digest
        reply_hash = envelope.receipt.response_sha256
        reply_bytes = envelope.receipt.response_bytes
        seam_s7_digest = keccak256_hex(
            b"SEAM_S7:" + _encode_bytes32(proposal_hash) + _encode_bytes32(self.model_id)
        )
        # Paridade com `ActionGate.sol` (Stage 0 8-field `receiptHash` para `executeActionWithBitLlmReceipt`).
        receipt_hash = keccak256_hex(
            _encode_bytes32(proposal_hash)
            + _encode_bytes32(self.model_id)
            + _encode_uint256(nonce)
            + _encode_bytes32(chat_seed)
            + _encode_bytes32(reply_hash)
            + _encode_bytes32(self.gate_version_hash)
            + _encode_bytes32(self.policy_id_hash)
            + _encode_bytes32(SCHEME_ECDSA_SECP256K1_HEX)
        )
        parent_hash = self._latest_receipt_hash
        sequence, mmr_root = self._append_mmr_leaf(receipt_hash)
        self._latest_receipt_hash = receipt_hash

        data_bytes = (
            _encode_bytes32(chat_seed) + _encode_uint256(sequence) + _encode_bytes32(mmr_root)
        )
        tx_hash = keccak256_hex(f"tx-bitllm:{sequence}:{receipt_hash}".encode())
        self.logs.append(
            {
                "address": "0x000000000000000000000000000000000000a11c",
                "blockNumber": hex(sequence),
                "transactionHash": tx_hash,
                "topics": [
                    RECEIPT_ANCHORED_TOPIC0,
                    receipt_hash,
                    parent_hash,
                    self.model_id,
                ],
                "data": "0x" + data_bytes.hex(),
            }
        )

        return ActionGateReceipt(
            approved=True,
            reason_code=REASON_APPROVED_HEX,
            receipt_hash=receipt_hash,
            parent_hash=parent_hash,
            model_id=self.model_id,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            reply=reply_bytes,
            sequence=sequence,
            mmr_root=mmr_root,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            tx_hash=tx_hash,
            seam_s7_approved=True,
            seam_s7_digest=seam_s7_digest,
            terminal_state=TERMINAL_STATE_E_EXEC,
            inference_envelope=envelope,
        )

    def execute(
        self,
        proposal_hash: str,
        action: str,
        nonce: int,
        prompt: bytes,
        *,
        escalation_now_unix_ms: int | None = None,
    ) -> ActionGateReceipt:
        rejected_escalation = self._enforce_human_escalation_budget(
            escalation_now_unix_ms=escalation_now_unix_ms,
            proposal_hash=proposal_hash,
            action=action,
            nonce=nonce,
            prompt=prompt,
        )
        if rejected_escalation is not None:
            return rejected_escalation
        if self._is_open_weight_advisory_only():
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_OPEN_WEIGHT_ADVISORY_ONLY_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )
        if action in self.veto_actions:
            return ActionGateReceipt(
                approved=False,
                reason_code=keccak256_hex(b"REJECTED_SAFETY_PLANE"),
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )

        if not getattr(self, "seam_s7_enabled", True):
            return ActionGateReceipt(
                approved=False,
                reason_code=REASON_REJECTED_SEAM_S7_FAILED_HEX,
                receipt_hash=ZERO_BYTES32_HEX,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=self.model_id,
                chat_seed=ZERO_BYTES32_HEX,
                reply_hash=ZERO_BYTES32_HEX,
                reply=b"",
                sequence=0,
                mmr_root=ZERO_BYTES32_HEX,
                proposal_hash=proposal_hash,
                nonce=nonce,
                prompt=prompt,
                action=action,
                seam_s7_approved=False,
                seam_s7_digest=ZERO_BYTES32_HEX,
                terminal_state=TERMINAL_STATE_G_FAIL,
            )

        chat_seed = keccak256_hex(self.seed_salt + prompt)
        reply_hash = self._reply_hash()
        seam_s7_digest = keccak256_hex(
            b"SEAM_S7:" + _encode_bytes32(proposal_hash) + _encode_bytes32(self.model_id)
        )
        receipt_hash = keccak256_hex(
            _encode_bytes32(proposal_hash)
            + _encode_bytes32(self.model_id)
            + _encode_uint256(nonce)
            + _encode_bytes32(chat_seed)
            + _encode_bytes32(reply_hash)
        )
        parent_hash = self._latest_receipt_hash
        sequence, mmr_root = self._append_mmr_leaf(receipt_hash)
        self._latest_receipt_hash = receipt_hash

        data_bytes = (
            _encode_bytes32(chat_seed) + _encode_uint256(sequence) + _encode_bytes32(mmr_root)
        )
        tx_hash = keccak256_hex(f"tx:{sequence}:{receipt_hash}".encode())
        self.logs.append(
            {
                "address": "0x000000000000000000000000000000000000a11c",
                "blockNumber": hex(sequence),
                "transactionHash": tx_hash,
                "topics": [
                    RECEIPT_ANCHORED_TOPIC0,
                    receipt_hash,
                    parent_hash,
                    self.model_id,
                ],
                "data": "0x" + data_bytes.hex(),
            }
        )

        return ActionGateReceipt(
            approved=True,
            reason_code=REASON_APPROVED_HEX,
            receipt_hash=receipt_hash,
            parent_hash=parent_hash,
            model_id=self.model_id,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            reply=self.reply,
            sequence=sequence,
            mmr_root=mmr_root,
            proposal_hash=proposal_hash,
            nonce=nonce,
            prompt=prompt,
            action=action,
            tx_hash=tx_hash,
            seam_s7_approved=True,
            seam_s7_digest=seam_s7_digest,
            terminal_state=TERMINAL_STATE_E_EXEC,
        )

    def rpc_transport(self, method: str, params: list[Any]) -> Any:
        if method == "eth_getLogs":
            return list(self.logs)
        raise RuntimeError(f"método não suportado pelo simulador local: {method}")


class ActionGateTrajectorySessionError(ValueError):
    """Erro fail-closed emitido quando uma sessão de trajetória detecta lacuna ou índice fora do contrato 0-based."""

    def __init__(
        self,
        message: str,
        *,
        plan_id: str,
        expected_step_index: int,
        received_step_index: Any,
        reason_code: str = REASON_REJECTED_TRAJECTORY_HOLD_HEX,
    ) -> None:
        super().__init__(message)
        self.plan_id = plan_id
        self.expected_step_index = expected_step_index
        self.received_step_index = received_step_index
        self.reason_code = reason_code


class ActionGateTrajectorySession:
    """Sessão explícita de trajetória 0-based por `plan_id` vinculada a `TrajectoryState`."""

    def __init__(
        self,
        plan_id: str,
        *,
        adapter: EvmActionGateAdapter | None = None,
        initial_state: TrajectoryState | None = None,
    ) -> None:
        self.plan_id: str = _normalize_bytes32_hex(plan_id)
        self._adapter: EvmActionGateAdapter | None = adapter
        self._state: TrajectoryState = (
            initial_state
            if initial_state is not None
            else TrajectoryState(
                trajectory_id=self.plan_id,
                next_step_index=TRAJECTORY_STEP_ORIGIN,
            )
        )

    @property
    def state(self) -> TrajectoryState:
        """Retorna o `TrajectoryState` imutável atual desta sessão."""
        return self._state

    @property
    def expected_step_index(self) -> int:
        """Retorna o próximo `step_index` 0-based contíguo esperado para este `plan_id`."""
        return self._state.next_step_index

    @property
    def last_receipt_hash(self) -> str | None:
        """Retorna o `receipt_hash` do último passo aprovado nesta sessão."""
        return self._state.last_receipt_hash

    def validate_step_index(self, step_index: int) -> int:
        """Valida o contrato 0-based contíguo para `step_index` nesta sessão."""
        expected = self._state.next_step_index
        if isinstance(step_index, bool) or not isinstance(step_index, int) or step_index < 0:
            raise ActionGateTrajectorySessionError(
                f"FAIL_CLOSED: step_index inválido para plan_id='{self.plan_id}' "
                f"(esperado inteiro 0-based {expected}, recebido {step_index!r}).",
                plan_id=self.plan_id,
                expected_step_index=expected,
                received_step_index=step_index,
                reason_code=REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX,
            )
        if step_index != expected:
            reason_code = (
                REASON_REJECTED_TRAJECTORY_HOLD_HEX
                if step_index > expected
                else REASON_REJECTED_TRAJECTORY_COMPOSITIONAL_HEX
            )
            raise ActionGateTrajectorySessionError(
                f"FAIL_CLOSED: lacuna ou regressão de step_index na sessão do plan_id='{self.plan_id}' "
                f"(esperado {expected}, recebido {step_index}).",
                plan_id=self.plan_id,
                expected_step_index=expected,
                received_step_index=step_index,
                reason_code=reason_code,
            )
        return step_index

    def advance(
        self,
        *,
        step_record: TrajectoryStepRecord,
        receipt_hash: str,
    ) -> TrajectoryState:
        """Avança o `TrajectoryState` da sessão após aprovação do passo."""
        self.validate_step_index(step_record.step_index)
        self._state = self._state.advance(
            step_record=step_record,
            receipt_hash=receipt_hash,
        )
        return self._state

    def execute_action(
        self,
        *,
        goal: str,
        anchor_state: str,
        action: str,
        telemetry: dict[str, Any],
        step_index: int | None = None,
        causal_parents: tuple[str, ...] = (),
        action_scope: str | None = None,
        parent_receipt_hash: str | None = None,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        verbalized_caution: str | None = None,
        session_id: str | None = None,
        reasoning: str | None = None,
        trajectory_steps: Sequence[TrajectoryStep | Mapping[str, Any]] | None = None,
        capability_tags: Sequence[str] | None = None,
        risk_weight: float | None = None,
    ) -> ActionGateExecutionResult:
        """Executa uma ação vinculada ao `plan_id` e ao `TrajectoryState` desta sessão."""
        if self._adapter is None:
            raise RuntimeError(
                "FAIL_CLOSED: ActionGateTrajectorySession não está vinculada a um EvmActionGateAdapter."
            )
        resolved_step_index = (
            self.expected_step_index if step_index is None else self.validate_step_index(step_index)
        )
        return self._adapter.execute_action(
            goal=goal,
            anchor_state=anchor_state,
            action=action,
            telemetry=telemetry,
            step_index=resolved_step_index,
            causal_parents=causal_parents,
            action_scope=action_scope,
            plan_id=self.plan_id,
            parent_receipt_hash=parent_receipt_hash,
            aaca_competence_receipt=aaca_competence_receipt,
            containment_level=containment_level,
            verbalized_caution=verbalized_caution,
            session_id=session_id,
            reasoning=reasoning,
            trajectory_steps=trajectory_steps,
            capability_tags=capability_tags,
            risk_weight=risk_weight,
        )


class EvmActionGateAdapter:
    """Adaptador de compatibilidade que expõe o `ActionGateClient` EVM no contrato `wormgraph_client.ActionGateClient`."""

    def __init__(
        self,
        client: ActionGateClient,
        *,
        episodic_memory: EpisodicMemoryAdapter | None = None,
        trajectory_session_mode: bool = False,
    ) -> None:
        self.client = client
        self.episodic_memory = episodic_memory
        self.trajectory_session_mode: bool = bool(trajectory_session_mode)
        self._trajectory_sessions: dict[str, ActionGateTrajectorySession] = {}
        self.history: list[ActionGateReceipt] = []

    def open_trajectory_session(
        self,
        plan_id: str | None = None,
    ) -> ActionGateTrajectorySession:
        """Abre ou recupera a `ActionGateTrajectorySession` tipada para o `plan_id` informado."""
        resolved_plan_id = _normalize_bytes32_hex(
            plan_id if plan_id is not None else self.client.plan_id
        )
        existing = self._trajectory_sessions.get(resolved_plan_id)
        if existing is not None:
            return existing
        existing_history = self.client.get_trajectory_history(resolved_plan_id)
        if existing_history:
            initial_state = TrajectoryState(
                trajectory_id=resolved_plan_id,
                next_step_index=existing_history[-1].step_index + 1,
                steps=existing_history,
                cumulative_risk=round(sum(float(rec.risk_weight) for rec in existing_history), 6),
            )
        else:
            initial_state = TrajectoryState(
                trajectory_id=resolved_plan_id,
                next_step_index=TRAJECTORY_STEP_ORIGIN,
            )
        session = ActionGateTrajectorySession(
            resolved_plan_id,
            adapter=self,
            initial_state=initial_state,
        )
        self._trajectory_sessions[resolved_plan_id] = session
        return session

    def get_trajectory_session(
        self,
        plan_id: str | None = None,
    ) -> ActionGateTrajectorySession | None:
        """Retorna a sessão de trajetória ativa para `plan_id`, se existir."""
        resolved_plan_id = _normalize_bytes32_hex(
            plan_id if plan_id is not None else self.client.plan_id
        )
        return self._trajectory_sessions.get(resolved_plan_id)

    def get_trajectory_state(
        self,
        plan_id: str | None = None,
    ) -> TrajectoryState | None:
        """Retorna o `TrajectoryState` propagado para `plan_id`, se houver sessão ativa."""
        session = self.get_trajectory_session(plan_id)
        return session.state if session is not None else None

    def submit_asm_candidate_act(
        self,
        act: AsmSlotCandidateActProtocol,
        *,
        step_index: int = 0,
        causal_parents: tuple[str, ...] = (),
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
    ) -> ActionGateReceipt:
        """Encaminha `AsmSlotCandidateAct` ao `ActionGateClient` subjacente sob envelope `TOOL_CALL`."""
        receipt = self.client.submit_asm_candidate_act(
            act,
            step_index=step_index,
            causal_parents=causal_parents,
            plan_id=plan_id,
            parent_receipt_hash=parent_receipt_hash,
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
        )
        self.history.append(receipt)
        return receipt

    def execute_action(
        self,
        *,
        goal: str,
        anchor_state: str,
        action: str,
        telemetry: dict[str, Any],
        step_index: int,
        causal_parents: tuple[str, ...] = (),
        action_scope: str | None = None,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        verbalized_caution: str | None = None,
        session_id: str | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
        reasoning: str | None = None,
        trajectory_steps: Sequence[TrajectoryStep | Mapping[str, Any]] | None = None,
        capability_tags: Sequence[str] | None = None,
        risk_weight: float | None = None,
    ) -> ActionGateExecutionResult:
        resolved_plan_id = _normalize_bytes32_hex(
            plan_id if plan_id is not None else self.client.plan_id
        )
        active_session: ActionGateTrajectorySession | None = (
            self.open_trajectory_session(resolved_plan_id)
            if self.trajectory_session_mode
            else self._trajectory_sessions.get(resolved_plan_id)
        )
        effective_parent_receipt_hash = parent_receipt_hash
        if active_session is not None:
            active_session.validate_step_index(step_index)
            if (
                effective_parent_receipt_hash is None
                and not causal_parents
                and active_session.last_receipt_hash is not None
            ):
                effective_parent_receipt_hash = active_session.last_receipt_hash

        prior_tripwire_count = len(self.client.v1_tripwire_log)
        receipt = self.client.execute_action(
            action=action,
            goal=goal,
            anchor=anchor_state,
            telemetry=telemetry,
            step_index=step_index,
            causal_parents=causal_parents,
            action_scope=action_scope,
            plan_id=resolved_plan_id if active_session is not None else plan_id,
            parent_receipt_hash=effective_parent_receipt_hash,
            aaca_competence_receipt=aaca_competence_receipt,
            containment_level=containment_level,
            verbalized_caution=verbalized_caution,
            session_id=session_id,
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            reasoning=reasoning,
            trajectory_steps=trajectory_steps,
            capability_tags=capability_tags,
            risk_weight=risk_weight,
        )
        self.history.append(receipt)
        if active_session is not None and receipt.approved:
            client_history = self.client.get_trajectory_history(resolved_plan_id)
            if client_history and client_history[-1].step_index == step_index:
                step_record = client_history[-1]
            else:
                resolved_tags = (
                    tuple(capability_tags)
                    if capability_tags is not None
                    else infer_capability_tags(action, goal, telemetry=telemetry)
                )
                resolved_risk = (
                    float(risk_weight) if risk_weight is not None else DEFAULT_STEP_RISK_WEIGHT
                )
                step_record = TrajectoryStepRecord(
                    plan_id=resolved_plan_id,
                    step_index=step_index,
                    action=action,
                    capability_tags=resolved_tags,
                    risk_weight=resolved_risk,
                )
            active_session.advance(
                step_record=step_record,
                receipt_hash=receipt.receipt_hash,
            )
        new_tripwires = self.client.v1_tripwire_log[prior_tripwire_count:]
        if (
            self.episodic_memory is not None
            and self.client.episodic_memory is not self.episodic_memory
        ):
            if receipt.caution_without_stop_event is not None and new_tripwires:
                self.episodic_memory.record_caution_without_stop_event(
                    receipt.caution_without_stop_event,
                    tripwire_event=new_tripwires[-1],
                )
            elif new_tripwires:
                self.episodic_memory._record_tripwires_to_v1(new_tripwires)
            elif receipt.caution_without_stop_event is not None:
                self.episodic_memory.record_caution_without_stop_event(
                    receipt.caution_without_stop_event
                )
        if receipt.approved and self.episodic_memory is not None:
            self.episodic_memory.record_local_metadata(
                receipt.receipt_hash,
                action=action,
                goal=goal,
                anchor_state=anchor_state,
                outcome="APPROVED",
            )
        receipt_metadata = receipt.to_dict()
        if active_session is not None:
            receipt_metadata["trajectory_state"] = active_session.state.to_dict()
        return ActionGateExecutionResult(
            approved=bool(receipt.approved),
            reason_code=receipt.reason_code,
            receipt_hash=receipt.receipt_hash if receipt.approved else None,
            chat_seed=receipt.chat_seed if receipt.approved else None,
            reply_hash=receipt.reply_hash if receipt.approved else None,
            reply=("0x" + receipt.reply.hex()) if receipt.approved else "",
            metadata=receipt_metadata,
        )

    def execute_state_candidate_act(
        self,
        candidate_act: StateCandidateAct | None,
        *,
        action_scope: str | None = None,
        plan_id: str | None = None,
        parent_receipt_hash: str | None = None,
        aaca_competence_receipt: AacaCompetenceReceiptRef | None = None,
        containment_level: ContainmentLevel | None = None,
        open_weight_bundle: OpenWeightBundleSpec | None = None,
        agency_threshold: AgencyThreshold | None = None,
        evidential_anchoring: AttestedEvidentiaryAnchoring | None = None,
        capability_flags: int | None = None,
    ) -> ActionGateExecutionResult:
        """Encaminha um `StateCandidateAct` ao `ActionGateClient` e registra metadados no `WormGraph` L3."""
        receipt = self.client.execute_state_candidate_act(
            candidate_act,
            action_scope=action_scope,
            plan_id=plan_id,
            parent_receipt_hash=parent_receipt_hash,
            aaca_competence_receipt=aaca_competence_receipt,
            containment_level=containment_level,
            open_weight_bundle=open_weight_bundle,
            agency_threshold=agency_threshold,
            evidential_anchoring=evidential_anchoring,
            capability_flags=capability_flags,
        )
        self.history.append(receipt)
        if receipt.approved and self.episodic_memory is not None and candidate_act is not None:
            self.episodic_memory.record_local_metadata(
                receipt.receipt_hash,
                action=f"ASM:{candidate_act.decision_kind.value}:{candidate_act.state_id}",
                goal=candidate_act.goal,
                anchor_state=candidate_act.anchor_state,
                outcome="APPROVED",
            )
        return ActionGateExecutionResult(
            approved=bool(receipt.approved),
            reason_code=receipt.reason_code,
            receipt_hash=receipt.receipt_hash if receipt.approved else None,
            chat_seed=receipt.chat_seed if receipt.approved else None,
            reply_hash=receipt.reply_hash if receipt.approved else None,
            reply=("0x" + receipt.reply.hex()) if receipt.approved else "",
            metadata=receipt.to_dict(),
        )


def _coerce_optional_human_escalation_tracker(
    budget_or_tracker: HumanEscalationWindowTracker | HumanEscalationBudget | None,
) -> HumanEscalationWindowTracker | None:
    """Coerce sob demanda `HumanEscalationBudget`/`HumanEscalationWindowTracker` sem import ansioso."""
    if budget_or_tracker is None:
        return None
    from arkhe_runtime.fleet_quarantine import coerce_human_escalation_tracker

    return coerce_human_escalation_tracker(budget_or_tracker)


_LAZY_OPERATIONAL_GOVERNANCE_EXPORTS: frozenset[str] = frozenset(
    {"AsmCandidateAct", "AsmSlotCandidateAct", "AsmTransitionKind"}
)
_LAZY_FLEET_QUARANTINE_EXPORTS: frozenset[str] = frozenset(
    {
        "HUMAN_ESCALATION_CLOCK_REGRESSION_CODE",
        "HUMAN_ESCALATION_SLA_EXCEEDED_CODE",
        "HumanEscalationBudget",
        "HumanEscalationDecision",
        "HumanEscalationWindowTracker",
        "coerce_human_escalation_tracker",
    }
)


def __getattr__(name: str) -> Any:
    """Resolve re-exports legados de `operational_governance` e `fleet_quarantine` sob demanda (PEP 562)."""
    if name in _LAZY_OPERATIONAL_GOVERNANCE_EXPORTS:
        from arkhe_runtime import operational_governance as _operational_governance

        return getattr(_operational_governance, name)
    if name in _LAZY_FLEET_QUARANTINE_EXPORTS:
        from arkhe_runtime import fleet_quarantine as _fleet_quarantine

        return getattr(_fleet_quarantine, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
