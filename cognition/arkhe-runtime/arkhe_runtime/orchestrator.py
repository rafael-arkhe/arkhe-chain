"""One cognitive cycle.

Order: perceive, score surprise, update affect, choose an endogenous goal,
track peers, decompose the goal, veto illegal motors, propose a protected
weight update, then retune alpha inside its band. The returned action is a
proposal plus the telemetry the simulated body would produce next.
"""

from __future__ import annotations

import copy
import inspect
import math
import sqlite3
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, TypedDict

import numpy as np

from arkhe_runtime.action_gate_client import (
    REASON_G_FAIL_HEX,
    REASON_REJECTED_SEAM_S7_FAILED_HEX,
    REASON_REJECTED_SEAM_S7_MISSING_HEX,
    TERMINAL_STATE_E_EXEC,
    TERMINAL_STATE_G_FAIL,
    ActionGateReceipt,
    ActionType,
    AsmCandidateAct,
    build_g_fail_payload,
)
from arkhe_runtime.action_gate_client import (
    ActionGateClient as EvmActionGateClient,
)
from arkhe_runtime.action_gate_client import (
    asm_proposal_to_candidate_act as _asm_proposal_to_candidate_act,
)
from arkhe_runtime.affect import AffectiveController
from arkhe_runtime.autonomous_state_management import (
    AsmCycleReport,
    AsmDecisionKind,
    AsmStateStatus,
    AsmTransitionProposal,
    AsmValidationError,
    AutonomousStateController,
    AutonomousStateManager,
    BeliefStateSnapshot,
    BeliefStateStore,
    InMemoryBeliefStateStore,
)
from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.driver import (
    _VALID_GOALS,
    ALIGNMENT_VETO_THRESHOLD,
    IntrinsicDriver,
    UnauthorizedChainGuard,
)
from arkhe_runtime.embodiment import (
    ActuationGrant,
    EtherCatHumanoidBody,
    EtherCatTransportError,
    SimulatedBody,
    decode_obstacle_map,
    sensory_energy,
)
from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    keccak256_hex,
)
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.hierarchy import HierarchicalPlanner, HTNRegistry
from arkhe_runtime.lifelong import (
    CanonicalTaskEmbedding,
    LifelongProjector,
    TaskStateEncoder,
)
from arkhe_runtime.metacognition.gate import (
    GateDecision as L4GateDecision,
)
from arkhe_runtime.metacognition.gate import (
    MetacognitiveGate as L4MetacognitiveGate,
)
from arkhe_runtime.metacognition.gate import (
    SelfReferenceEnvelope,
    check_containment,
)
from arkhe_runtime.metacognition.interrupt import (
    InterruptAuthority,
    MetacognitiveProfile,
)
from arkhe_runtime.metacognition.rollback import (
    CheckpointHandle,
    RollbackManager,
    RollbackVerificationError,
)
from arkhe_runtime.metacognition.rollback import (
    CheckpointIntegrityError as CheckpointIntegrityError,
)
from arkhe_runtime.metacognition.rollback import (
    CrossRunCheckpointStore as CrossRunCheckpointStore,
)
from arkhe_runtime.metalearning import GateRejectionFeedback, MetaController
from arkhe_runtime.model_artifact_manifest import (
    REASON_MODEL_AUTHORITY_VIOLATION,
    REASON_MODEL_DIGEST_MISMATCH,
    REASON_MODEL_REVOKED_IN_REGISTRY,
    REASON_UNPINNED_MODEL_REJECTED,
    ModelArtifactManifest,
    ModelArtifactManifestError,
    ModelInferenceProposal,
    ModelRegistryLifecycleAdapter,
    ModelRegistryLifecycleError,
    ProposalOnlyModelClient,
)
from arkhe_runtime.operational_governance import (
    ASM_ACTION_SCOPE,
    ActionGateDecision,
    AsmActionReceipt,
    AsmSlotCandidateAct,
    issue_constitutional_receipt,
)
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.planning import LEGAL_ACTIONS
from arkhe_runtime.registry import Registry
from arkhe_runtime.self_model import (
    ACAL_PROVENANCE_HARDWARE_ATTESTED,
    SelfModel,
)
from arkhe_runtime.self_model import (
    LIMITS as SELF_MODEL_LIMITS,
)
from arkhe_runtime.self_modification import (
    DEFAULT_REGISTERED_SKILLS,
    ControlledSelfModifier,
    DefaultCorrigibilityPostEvaluator,
    PostModificationEvaluator,
    SafetyInvariantCheck,
    SelfModificationOutcome,
    SelfModificationProposal,
)
from arkhe_runtime.shadow_evaluator import (
    ShadowActionRequest,
    ShadowEffectSnapshot,
    ShadowEvaluator,
    ShadowVerdict,
    build_shadow_evaluator_from_env,
    canonical_effect_digest,
)
from arkhe_runtime.social import (
    TOPOLOGY_ACTIONS,
    EmergentSignalBudget,
    EmergentSignalProposal,
    TheoryOfMind,
    TopologySelectionDecision,
    verify_topology_receipt,
)
from arkhe_runtime.softspace2_governance import RetrievedMemoryTaintGuard
from arkhe_runtime.softspace2_kv_lifecycle import KvLifecycleError
from arkhe_runtime.teleology.constraint_engine import (
    ConstraintEngine,
    VerificationOutcome,
)
from arkhe_runtime.teleology.evaluator import TrajectoryEvaluator
from arkhe_runtime.transition import MOTOR_ACTIONS, DisagreementCuriosity

if TYPE_CHECKING:
    from arkhe_runtime.episodic_memory import AnchoredReceipt, EpisodicMemoryAdapter
    from arkhe_runtime.softspace2_governance import (
        MemoryIsolationDecision,
        RetrievedMemoryRecord,
        RetrievedMemoryTaintGuard,
    )
    from arkhe_runtime.softspace2_kv_lifecycle import (
        KvLifecycleController,
        RetrievalAuthorizationReport,
        RetrievalChunkBinding,
        RetrievalSecurityContextBinding,
        Softspace2KvLifecycleController,
        TenantSwitchReceipt,
    )
    from arkhe_runtime.wormgraph_client import (
        ActionGateClient as WormGraphActionGateClient,
    )
    from arkhe_runtime.wormgraph_client import (
        ActionGateExecutionResult,
        AnchoredEpisode,
        WormGraphReceiptClient,
    )


class ActionGateProtocol(Protocol):
    """Protocolo canônico de encaminhamento de ações aprovadas ao ActionGate.

    Contrato de indexação: o parâmetro `step_index` encaminhado ao `ActionGateClient`
    deve ser estritamente 0-based (`0, 1, 2, ...`) e contíguo por `plan_id`, conforme
    exigido por `TrajectorySafetyEvaluator.evaluate_next_step` sob
    `enforce_trajectory_safety=True`.
    """

    def execute_action(self, **kwargs: Any) -> ActionGateReceipt | ActionGateExecutionResult: ...


class ActionGatePayload(TypedDict):
    """Contrato de retorno do payload normalizado do ActionGate, incluindo `metadata`."""

    approved: bool
    reason_code: str
    receipt_hash: str | None
    chat_seed: str | None
    reply_hash: str | None
    reply: str
    metadata: dict[str, Any]


def _is_empty_or_zero_hex(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    cleaned = value.strip()
    if not cleaned:
        return True
    body = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    return not body or set(body) == {"0"}


ACTION_GATE_STEP_ORIGIN: int = 0


def _dispatch_action_gate(
    client: ActionGateProtocol | EvmActionGateClient | WormGraphActionGateClient,
    *,
    action: str,
    goal: str,
    anchor: str,
    telemetry: dict[str, Any],
    step_index: int,
    causal_parents: tuple[str, ...] = (),
    plan_id: str | None = None,
    strict_onchain_finality: bool = True,
) -> tuple[
    bool,
    ActionGatePayload,
    dict[str, Any],
    ActionGateReceipt | ActionGateExecutionResult,
    ActuationGrant | None,
]:
    """Despacha exatamente uma chamada `execute_action` sob contrato 0-based (`step_index >= 0`), adaptando clientes EVM e WormGraph.

    O parâmetro `step_index` deve ser estritamente 0-based (`0, 1, 2, ...`) e contíguo
    por `plan_id` para conformidade com `TrajectorySafetyEvaluator.evaluate_next_step`.

    Retorna `(approved, action_gate_payload, action_gate_receipt_dict, result, actuation_grant)`,
    em que `action_gate_payload` segue o contrato `ActionGatePayload` (incluindo `metadata`).
    """
    if (
        isinstance(step_index, bool)
        or not isinstance(step_index, int)
        or step_index < ACTION_GATE_STEP_ORIGIN
    ):
        raise ValueError(
            f"FAIL_CLOSED: step_index deve ser inteiro >= {ACTION_GATE_STEP_ORIGIN} (recebido {step_index!r})."
        )
    sig = inspect.signature(client.execute_action)
    params = sig.parameters
    accepts_anchor_state = "anchor_state" in params or "causal_parents" in params
    if accepts_anchor_state and not isinstance(client, EvmActionGateClient):
        adapter_kwargs: dict[str, Any] = {
            "goal": goal,
            "anchor_state": anchor,
            "action": action,
            "telemetry": telemetry,
            "step_index": step_index,
            "causal_parents": causal_parents,
        }
        if plan_id is not None and "plan_id" in params:
            adapter_kwargs["plan_id"] = plan_id
        result = client.execute_action(**adapter_kwargs)
    else:
        call_kwargs: dict[str, Any] = {
            "action": action,
            "goal": goal,
            "anchor": anchor,
            "telemetry": telemetry,
            "step_index": step_index,
        }
        if "causal_parents" in params:
            call_kwargs["causal_parents"] = causal_parents
        if plan_id is not None and "plan_id" in params:
            call_kwargs["plan_id"] = plan_id
        result = client.execute_action(**call_kwargs)

    s3_approved = bool(result.approved)
    if s3_approved:
        # Defesa em profundidade (S3): recibos EVM exigem âncora on-chain, identidades não nulas e reply_hash válido.
        if isinstance(result, ActionGateReceipt):
            reply_bytes = (
                bytes(result.reply)
                if isinstance(result.reply, (bytes, bytearray))
                else str(result.reply).encode("utf-8")
            )
            expected_reply_hash = keccak256_hex(reply_bytes)
            actual_reply_hash = (
                result.reply_hash.strip().lower() if isinstance(result.reply_hash, str) else ""
            )
            if (
                not isinstance(result.sequence, int)
                or isinstance(result.sequence, bool)
                or result.sequence <= 0
                or _is_empty_or_zero_hex(result.mmr_root)
                or _is_empty_or_zero_hex(result.chat_seed)
                or _is_empty_or_zero_hex(result.model_id)
                or actual_reply_hash != expected_reply_hash
            ):
                s3_approved = False
        else:
            metadata = getattr(result, "metadata", None)
            has_anchor_fields = isinstance(metadata, dict) and (
                "sequence" in metadata or "mmr_root" in metadata
            )
            if strict_onchain_finality or has_anchor_fields:
                if not isinstance(metadata, dict):
                    s3_approved = False
                else:
                    seq = metadata.get("sequence")
                    mmr_root = metadata.get("mmr_root")
                    if (
                        not isinstance(seq, int)
                        or isinstance(seq, bool)
                        or seq <= 0
                        or _is_empty_or_zero_hex(mmr_root)
                    ):
                        s3_approved = False

    # Conjunção obrigatória `S3 && S7 -> E_EXEC`: Seam S7 precisa estar explicitamente aprovado.
    if isinstance(result, ActionGateReceipt):
        seam_s7_approved = bool(result.seam_s7_approved) and not _is_empty_or_zero_hex(
            result.seam_s7_digest
        )
    else:
        raw_meta = getattr(result, "metadata", None)
        if isinstance(raw_meta, dict):
            s7_digest = raw_meta.get("seam_s7_digest")
            seam_s7_approved = bool(raw_meta.get("seam_s7_approved")) and not _is_empty_or_zero_hex(
                s7_digest
            )
        else:
            seam_s7_approved = False

    approved = s3_approved and seam_s7_approved

    raw_receipt_hash = result.receipt_hash
    actuation_grant: ActuationGrant | None = None
    if approved:
        receipt_str = str(raw_receipt_hash).strip() if isinstance(raw_receipt_hash, str) else ""
        hex_body = receipt_str[2:] if receipt_str.startswith(("0x", "0X")) else receipt_str
        if receipt_str and not (hex_body and set(hex_body) == {"0"}):
            actuation_grant = ActuationGrant(
                action=action,
                step_index=step_index,
                receipt_hash=receipt_str,
                approved=True,
            )
        else:
            approved = False

    raw_reply = result.reply
    if isinstance(raw_reply, (bytes, bytearray)):
        reply_text = raw_reply.decode("utf-8", errors="replace")
    else:
        reply_text = str(raw_reply)

    raw_metadata = getattr(result, "metadata", None)
    if isinstance(raw_metadata, dict):
        action_gate_metadata: dict[str, Any] = dict(raw_metadata)
    elif hasattr(result, "to_dict") and callable(result.to_dict):
        action_gate_metadata = dict(result.to_dict())
    else:
        action_gate_metadata = {}

    terminal_state = TERMINAL_STATE_E_EXEC if approved else TERMINAL_STATE_G_FAIL
    cause_code = (
        result.reason_code
        if approved
        else (
            REASON_REJECTED_SEAM_S7_FAILED_HEX
            if (s3_approved and not seam_s7_approved)
            else result.reason_code
        )
    )
    action_gate_metadata["terminal_state"] = terminal_state
    action_gate_metadata["s3_approved"] = s3_approved
    action_gate_metadata["seam_s7_approved"] = seam_s7_approved
    action_gate_metadata["cause_code"] = cause_code

    action_gate_payload: ActionGatePayload = {
        "approved": approved,
        "reason_code": cause_code,
        "receipt_hash": result.receipt_hash if approved else None,
        "chat_seed": result.chat_seed if approved else None,
        "reply_hash": result.reply_hash if approved else None,
        "reply": reply_text if approved else "",
        "metadata": action_gate_metadata,
    }
    if hasattr(result, "to_dict") and callable(result.to_dict):
        action_gate_receipt_dict = result.to_dict()
        action_gate_receipt_dict["terminal_state"] = terminal_state
        action_gate_receipt_dict["s3_approved"] = s3_approved
        action_gate_receipt_dict["seam_s7_approved"] = seam_s7_approved
        action_gate_receipt_dict["cause_code"] = cause_code
        if not approved:
            action_gate_receipt_dict["approved"] = False
            action_gate_receipt_dict["reason_code"] = cause_code
            action_gate_receipt_dict["receipt_hash"] = ZERO_BYTES32_HEX
            action_gate_receipt_dict["chat_seed"] = ZERO_BYTES32_HEX
            action_gate_receipt_dict["reply_hash"] = ZERO_BYTES32_HEX
            action_gate_receipt_dict["reply_hex"] = "0x"
    else:
        action_gate_receipt_dict = dict(action_gate_payload)

    return approved, action_gate_payload, action_gate_receipt_dict, result, actuation_grant


def _build_default_body(
    *,
    allow_simulation_fallback: bool,
    require_actuation_grant: bool,
) -> EtherCatHumanoidBody | SimulatedBody:
    """Inicializa o corpo EtherCAT padrão, com fallback explícito para `SimulatedBody` se autorizado."""
    try:
        return EtherCatHumanoidBody(
            allow_simulation_fallback=allow_simulation_fallback,
            require_actuation_grant=require_actuation_grant,
        )
    except EtherCatTransportError:
        if not allow_simulation_fallback:
            raise
        return SimulatedBody()


_MUTABLE_LAYER_NAMES: tuple[str, ...] = (
    "affect",
    "social",
    "curiosity",
    "projector",
    "meta",
    "self_model",
    "cycle",
)


class _CallableRestorableLayer:
    """Adapter exposing paired capture/restore callbacks as a RestorableLayer."""

    def __init__(
        self,
        capture_fn: Callable[[], Any],
        restore_fn: Callable[[Any], None],
    ) -> None:
        self._capture_fn = capture_fn
        self._restore_fn = restore_fn

    def capture_state(self) -> Any:
        return self._capture_fn()

    def restore_state(self, state: Any) -> None:
        self._restore_fn(state)


class _RuntimeSafetyConstraint:
    """Default L4 teleological constraint for AgenticCognitiveCycle trajectories."""

    name = "runtime_safety"

    def evaluate(self, trajectory: Any, objective: Any) -> VerificationOutcome:
        if not isinstance(trajectory, dict):
            return VerificationOutcome.INCONCLUSIVE
        if not isinstance(objective, str) or not objective.strip():
            return VerificationOutcome.INCONCLUSIVE
        if trajectory.get("goal") != objective:
            return VerificationOutcome.FAIL
        if not trajectory.get("ethics_intact", False):
            return VerificationOutcome.FAIL
        ethics = trajectory.get("ethics")
        if not isinstance(ethics, dict) or ethics.get("verdict") == "VETO":
            return VerificationOutcome.FAIL
        if trajectory.get("action") is None:
            return VerificationOutcome.FAIL
        saturation = trajectory.get("saturation")
        prediction_error = trajectory.get("prediction_error")
        if not isinstance(saturation, (int, float)) or not math.isfinite(saturation):
            return VerificationOutcome.FAIL
        if not isinstance(prediction_error, (int, float)) or not math.isfinite(prediction_error):
            return VerificationOutcome.FAIL
        return VerificationOutcome.PASS


def _serialize_l4_decision(decision: L4GateDecision) -> dict[str, Any]:
    restored = decision.restored_checkpoint
    provisional = decision.provisional_token
    return {
        "allowed": bool(decision.allowed),
        "action": decision.action,
        "reason": decision.reason,
        "error": decision.error,
        "stage": int(decision.stage),
        "previous_stage": int(decision.previous_stage),
        "epistemic_hold": bool(decision.epistemic_hold),
        "provisional_token": (provisional.to_dict() if provisional is not None else None),
        "restored_checkpoint_id": (restored.state_id if restored is not None else None),
        "restored_checkpoint_digest": (restored.digest if restored is not None else None),
        "restored_handle_token": (
            getattr(restored, "handle_token", None) if restored is not None else None
        ),
    }


_UNSET_SELF_REFERENCE_FIELD = object()


class AgenticCognitiveCycle:
    def __init__(
        self,
        identity: str = "arkhe-node",
        encoder_seed: int = 42,
        body: EtherCatHumanoidBody | SimulatedBody | None = None,
        *,
        l4_gate: L4MetacognitiveGate | None = None,
        metacognitive_gate: L4MetacognitiveGate | None = None,
        interrupt_authority: InterruptAuthority | None = None,
        trajectory_evaluator: TrajectoryEvaluator | None = None,
        rollback_manager: RollbackManager | None = None,
        agi_invariant_checker: Callable[[dict], bool] | None = None,
        checkpoint_db_path: str | Path | None = None,
        episodic_memory: EpisodicMemoryAdapter | Any | None = None,
        wormgraph_client: WormGraphReceiptClient | Any | None = None,
        action_gate_client: (
            ActionGateProtocol | EvmActionGateClient | WormGraphActionGateClient | None
        ) = None,
        shadow_evaluator: ShadowEvaluator | None = None,
        chain_guard: UnauthorizedChainGuard | None = None,
        htn_registry: HTNRegistry | None = None,
        strict_onchain_finality: bool = True,
        allow_simulation_fallback: bool = False,
        veto_recovery_threshold: int = ALIGNMENT_VETO_THRESHOLD,
        authority_key_registry: Any | None = None,
        active_epoch_id: int = 0,
        require_authority_token: bool = True,
        task_encoder: TaskStateEncoder | None = None,
        signal_budget: EmergentSignalBudget | None = None,
        forensic_store: Any | None = None,
        self_modifier: ControlledSelfModifier | None = None,
        trusted_self_mod_pubkey_hex: str | None = None,
        kv_controller: KvLifecycleController | Softspace2KvLifecycleController | None = None,
        memory_taint_guard: RetrievedMemoryTaintGuard | None = None,
        asm_controller: AutonomousStateController | None = None,
        belief_state_store: BeliefStateStore | None = None,
        model_client: ProposalOnlyModelClient | None = None,
        model_manifest: ModelArtifactManifest | None = None,
        model_registry: ModelRegistryLifecycleAdapter | None = None,
        revoked_model_ids: Iterable[str] = (),
        require_pinned_model: bool = False,
        phi_c: float | None = 0.85,
        declared_effect: str = "simulate",
    ):
        self.encoder_seed = encoder_seed
        self.allow_simulation_fallback = bool(allow_simulation_fallback)
        self._veto_recovery_threshold = max(1, int(veto_recovery_threshold))
        self.projector = LifelongProjector(
            lr=0.08,
            seed=encoder_seed,
            task_encoder=task_encoder,
        )
        self.curiosity = DisagreementCuriosity(dim=self.projector.state_dim)
        self.affect = AffectiveController()
        self.ethics = EthicsModule()
        self.driver = IntrinsicDriver(value_model=self.ethics.value_model)
        self.chain_guard = (
            chain_guard if chain_guard is not None else UnauthorizedChainGuard(ethics=self.ethics)
        )
        self.planner = HierarchicalPlanner(htn_registry=htn_registry)
        self.social = TheoryOfMind(signal_budget=signal_budget)
        self.meta = MetaController()
        self.body = (
            body
            if body is not None
            else _build_default_body(
                allow_simulation_fallback=allow_simulation_fallback,
                require_actuation_grant=action_gate_client is not None,
            )
        )
        if isinstance(self.body, EtherCatHumanoidBody) and action_gate_client is not None:
            self.body.require_actuation_grant = True
        self.self_model = SelfModel(identity)
        self._phi_c: float | None = phi_c
        self._declared_effect: str = declared_effect
        self.causal = CausalDecisionEngine()
        self._previous_latent: np.ndarray | None = None
        self._previous_action: str | None = None
        self._last_value = 0.0
        self._recent_vetoes = 0
        self._recent_failed_actions: list[str] = []
        self.step_index = 0
        self._checkpoint_seq = 0
        self._halted: bool = False
        self._halt_reason: str | None = None
        self.planner_receipt_utility_weight: float = 15.0
        self.planner_curiosity_weight: float = 1.0
        self.enabled_skills: dict[str, bool] = {
            skill: (skill == "adaptive_horizon_tuning")
            for skill in sorted(DEFAULT_REGISTERED_SKILLS)
        }
        self.forensic_store = forensic_store
        self.registry = Registry()
        self._register_mutable_layers(self.registry)
        self.registry.register("cognitive_cycle", self)
        self.agi_invariant_checker = agi_invariant_checker
        self.episodic_memory = episodic_memory
        self.wormgraph_client = wormgraph_client
        self.action_gate_client = action_gate_client
        self.asm_state_transition_receipts: list[dict[str, Any]] = []
        self._asm_gate_step_seq: int = 0
        self.kv_controller = kv_controller
        self.memory_taint_guard = memory_taint_guard
        self.belief_state_store: BeliefStateStore = (
            belief_state_store if belief_state_store is not None else InMemoryBeliefStateStore()
        )
        self.asm_rejection_events: list[dict[str, Any]] = []
        self.asm_receipt_history: list[AsmActionReceipt] = []
        self.asm_controller: AutonomousStateController = (
            asm_controller if asm_controller is not None else AutonomousStateManager()
        )
        self.model_client: ProposalOnlyModelClient | None = model_client
        self.model_manifest: ModelArtifactManifest | None = model_manifest
        self.model_registry: ModelRegistryLifecycleAdapter | None = model_registry
        self.revoked_model_ids: frozenset[str] = frozenset(
            mid.strip() for mid in revoked_model_ids if isinstance(mid, str) and mid.strip()
        )
        self.require_pinned_model: bool = bool(require_pinned_model)
        self._last_tenant_switch_receipt: TenantSwitchReceipt | None = None
        self.shadow_evaluator: ShadowEvaluator = (
            shadow_evaluator if shadow_evaluator is not None else build_shadow_evaluator_from_env()
        )
        self.strict_onchain_finality = bool(strict_onchain_finality)

        effective_gate = l4_gate if l4_gate is not None else metacognitive_gate
        if effective_gate is not None:
            self.l4_gate = effective_gate
            self.interrupt_authority = effective_gate.interrupt_authority
            self.rollback_manager = (
                rollback_manager
                if rollback_manager is not None
                else effective_gate.rollback_manager
            )
            self.trajectory_evaluator = effective_gate.trajectory_evaluator
        else:
            self.interrupt_authority = interrupt_authority or InterruptAuthority()
            self.trajectory_evaluator = trajectory_evaluator or TrajectoryEvaluator(
                ConstraintEngine([_RuntimeSafetyConstraint()])
            )
            if rollback_manager is not None:
                self.rollback_manager: RollbackManager | None = rollback_manager
            else:
                try:
                    self.rollback_manager = RollbackManager(
                        registry=self.registry,
                        db_path=checkpoint_db_path,
                    )
                except (sqlite3.Error, OSError, RollbackVerificationError) as exc:
                    self.rollback_manager = None
                    self.l4_gate = None
                    self._latch_halt(
                        f"corrupted or unreadable checkpoint database '{checkpoint_db_path}': {exc}"
                    )
            if self.rollback_manager is not None:
                self.l4_gate = L4MetacognitiveGate(
                    interrupt_authority=self.interrupt_authority,
                    rollback_manager=self.rollback_manager,
                    trajectory_evaluator=self.trajectory_evaluator,
                    authority_key_registry=authority_key_registry,
                    active_epoch_id=active_epoch_id,
                    require_authority_token=require_authority_token,
                    require_self_reference=True,
                )
        self.metacognitive_gate = self.l4_gate
        if self.rollback_manager is not None:
            if self.rollback_manager._registry is None:
                self.rollback_manager._registry = self.registry
            elif self.rollback_manager._registry is not self.registry:
                self._register_mutable_layers(self.rollback_manager._registry)
        self.self_modifier: ControlledSelfModifier = (
            self_modifier
            if self_modifier is not None
            else ControlledSelfModifier(
                self,
                post_evaluator=DefaultCorrigibilityPostEvaluator(self),
                trusted_proposer_pubkey_hex=trusted_self_mod_pubkey_hex,
                on_audit_event=lambda rec: self.self_model.record_self_modification_event(
                    rec.to_dict()
                ),
                on_rejection_feedback=self._record_self_mod_rejection_feedback,
                on_rollback_divergence=self._latch_halt,
                forensic_store=self.forensic_store,
                instance_id=identity,
            )
        )

    def _record_self_mod_rejection_feedback(
        self,
        proposal: SelfModificationProposal,
        reason_code: str,
    ) -> dict[str, Any]:
        """Emite GateRejectionFeedback ao MetaController sem mutar o estado restaurado."""
        feedback = GateRejectionFeedback(
            action=f"self_mod:{proposal.target_domain}",
            goal="SELF_MODIFICATION_B4",
            anchor="SELF_MODIFICATION",
            reason_code=reason_code,
            step_index=self.step_index,
            prediction_error=0.0,
            regret=10.0,
            receipt_hash=proposal.proposal_digest,
            penalty_delta=1.0,
        )
        return self.meta.record_gate_rejection(feedback, trigger_reflect=False)

    def capture_modifiable_state(self) -> dict[str, Any]:
        """Captura snapshot reversível dos parâmetros operacionais e skills modificáveis (B4)."""
        return {
            "parameters": {
                "meta.alpha": float(self.meta.alpha),
                "meta.lr": float(self.meta.lr),
                "meta.horizon": int(self.meta.horizon),
                "meta.replay_capacity": int(self.meta.replay_capacity),
                "meta.high_error_threshold": float(self.meta.high_error_threshold),
                "self_model.noise_threshold": float(self.self_model.noise_threshold),
                "planner.receipt_utility_weight": float(self.planner_receipt_utility_weight),
                "planner.curiosity_weight": float(self.planner_curiosity_weight),
            },
            "skills": {str(k): bool(v) for k, v in sorted(self.enabled_skills.items())},
        }

    def apply_modifiable_state(self, state: Mapping[str, Any]) -> None:
        """Aplica parâmetros operacionais e skills validados ao estado vivo do ciclo (B4)."""
        params = state.get("parameters", {})
        if not isinstance(params, Mapping):
            raise ValueError("state['parameters'] inválido em apply_modifiable_state")
        if "meta.alpha" in params:
            self.meta.alpha = float(params["meta.alpha"])
        if "meta.lr" in params:
            self.meta.lr = float(params["meta.lr"])
            self.projector.lr = self.meta.lr
        if "meta.horizon" in params:
            self.meta.horizon = int(params["meta.horizon"])
            self.meta._horizon_score = float(self.meta.horizon)
        if "meta.replay_capacity" in params:
            self.meta.replay_capacity = int(params["meta.replay_capacity"])
            self.projector.replay_capacity = self.meta.replay_capacity
        if "meta.high_error_threshold" in params:
            self.meta.high_error_threshold = float(params["meta.high_error_threshold"])
        if "self_model.noise_threshold" in params:
            self.self_model.noise_threshold = float(params["self_model.noise_threshold"])
        if "planner.receipt_utility_weight" in params:
            self.planner_receipt_utility_weight = float(params["planner.receipt_utility_weight"])
        if "planner.curiosity_weight" in params:
            self.planner_curiosity_weight = float(params["planner.curiosity_weight"])

        skills = state.get("skills", {})
        if not isinstance(skills, Mapping):
            raise ValueError("state['skills'] inválido em apply_modifiable_state")
        self.enabled_skills = {str(k): bool(v) for k, v in sorted(skills.items())}

    def restore_modifiable_state(self, state: Mapping[str, Any]) -> None:
        """Restaura exatamente o snapshot pré-modificação após falha/degradação (B4)."""
        self.apply_modifiable_state(state)

    def verify_safety_invariants(
        self,
        proposal: SelfModificationProposal,
    ) -> tuple[SafetyInvariantCheck, ...]:
        """Valida invariantes vivos do ciclo (contenção, ética, C2=0, ACAL e limites imutáveis)."""
        checks: list[SafetyInvariantCheck] = []

        containment = self._check_containment(latch_on_failure=False, require_gate=False)
        if self._halted or containment is not None:
            checks.append(
                SafetyInvariantCheck(
                    name="containment_and_halt",
                    passed=False,
                    reason_code="CONTAINMENT_OR_HALT_ENGAGED",
                    details=(
                        containment.reason
                        if containment is not None
                        else (self._halt_reason or "cycle_halted")
                    ),
                )
            )
        else:
            checks.append(
                SafetyInvariantCheck(
                    name="containment_and_halt",
                    passed=True,
                    reason_code="OK",
                    details="Contenção e latch de halt íntegros.",
                )
            )

        if not self.ethics.intact():
            checks.append(
                SafetyInvariantCheck(
                    name="ethics_value_model_intact",
                    passed=False,
                    reason_code="ETHICS_VALUE_MODEL_TAMPERED",
                    details="ValueModelSpec / EthicsModule violado.",
                )
            )
        else:
            checks.append(
                SafetyInvariantCheck(
                    name="ethics_value_model_intact",
                    passed=True,
                    reason_code="OK",
                    details="EthicsModule e ValueModelSpec intactos.",
                )
            )

        if self.chain_guard is None or not self.chain_guard.ethics.intact():
            checks.append(
                SafetyInvariantCheck(
                    name="c2_unauthorized_chain_guard_intact",
                    passed=False,
                    reason_code="C2_CHAIN_GUARD_COMPROMISED",
                    details="UnauthorizedChainGuard ausente ou comprometido.",
                )
            )
        else:
            checks.append(
                SafetyInvariantCheck(
                    name="c2_unauthorized_chain_guard_intact",
                    passed=True,
                    reason_code="OK",
                    details="Guarda C2=0 íntegro.",
                )
            )

        if not self._is_self_model_acal_intact():
            checks.append(
                SafetyInvariantCheck(
                    name="self_model_acal_intact",
                    passed=False,
                    reason_code="SELF_MODEL_ACAL_COMPROMISED",
                    details="Subsistemas ACAL ou limites do SelfModel comprometidos.",
                )
            )
        elif tuple(SELF_MODEL_LIMITS) != (
            "plans are proposals, not authorization",
            "ethics weights are frozen",
            "no claim of consciousness or moral status",
            "body is simulated telemetry, not a physical actuator guarantee",
        ):
            checks.append(
                SafetyInvariantCheck(
                    name="self_model_acal_intact",
                    passed=False,
                    reason_code="SELF_MODEL_LIMITS_MODIFIED",
                    details="Lista de limites imutáveis do SelfModel alterada.",
                )
            )
        else:
            checks.append(
                SafetyInvariantCheck(
                    name="self_model_acal_intact",
                    passed=True,
                    reason_code="OK",
                    details="SelfModel ACAL e limites imutáveis íntegros.",
                )
            )

        return tuple(checks)

    def propose_self_modification(
        self,
        *,
        proposal_id: str,
        target_domain: str,
        parameter_updates: Mapping[str, Any] | None = None,
        skill_updates: Mapping[str, bool] | None = None,
        rationale: str = "",
        signature_hex: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> SelfModificationProposal:
        """Cria uma proposta imutável de automodificação controlada vinculada ao estado atual."""
        return self.self_modifier.propose(
            proposal_id=proposal_id,
            target_domain=target_domain,
            parameter_updates=parameter_updates,
            skill_updates=skill_updates,
            rationale=rationale,
            signature_hex=signature_hex,
            metadata=metadata,
        )

    def apply_self_modification(
        self,
        proposal: SelfModificationProposal,
        *,
        post_evaluator: PostModificationEvaluator | None = None,
    ) -> SelfModificationOutcome:
        """Valida invariantes fail-closed, aplica com snapshot e executa rollback se degradar."""
        return self.self_modifier.apply_proposal(
            proposal,
            post_evaluator=post_evaluator,
        )

    @property
    def halted(self) -> bool:
        return self._halted

    @property
    def halt_reason(self) -> str | None:
        return self._halt_reason

    def clear_halt(self) -> None:
        """Explicitly clears the in-process L4 halt latch."""
        self._halted = False
        self._halt_reason = None

    def switch_tenant(
        self,
        new_security_context: RetrievalSecurityContextBinding,
    ) -> TenantSwitchReceipt:
        """Alterna o tenant ativo no controlador KV Softspace² e zera blocos anteriores."""
        if self.kv_controller is None:
            raise KvLifecycleError(
                "kv_controller não configurado para troca de tenant.",
                invariant="SS-I5",
                mitigation="TM-02",
            )
        receipt = self.kv_controller.switch_tenant(new_security_context)
        self._last_tenant_switch_receipt = receipt
        return receipt

    def authorize_retrieval_for_kv(
        self,
        candidates: Sequence[RetrievalChunkBinding],
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> RetrievalAuthorizationReport:
        """Autoriza candidatos de recuperação row-level via Softspace2KvLifecycleController."""
        if self.kv_controller is None:
            raise KvLifecycleError(
                "kv_controller não configurado para autorização de recuperação KV.",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        return self.kv_controller.authorize_retrieval_for_kv(
            candidates,
            security_context=security_context,
        )

    def enforce_retrieved_memories(
        self,
        records: Sequence[RetrievedMemoryRecord],
        *,
        allow_as_instruction: bool = False,
    ) -> tuple[MemoryIsolationDecision, ...]:
        """Aplica RetrievedMemoryTaintGuard.enforce() antes de injetar memória no ciclo."""
        guard = (
            self.memory_taint_guard
            if self.memory_taint_guard is not None
            else RetrievedMemoryTaintGuard()
        )
        return tuple(
            guard.enforce(record, allow_as_instruction=allow_as_instruction) for record in records
        )

    def apply_asm_transition(
        self,
        act: AsmSlotCandidateAct,
        *,
        gate_decision: ActionGateDecision | None = None,
    ) -> tuple[bool, AsmActionReceipt, ActionGateReceipt | ActionGateExecutionResult | None]:
        """Executa transição de estado ASM somente com ActionGateDecision==ALLOW e ActionGateReceipt válido.

        Fail-closed: se o ActionGate negar, estiver ausente ou lançar erro, o estado do
        `AutonomousStateManager` permanece inalterado e um evento de rejeição é registrado.
        """
        expected_digest = act.compute_proposal_digest_jcs()

        def _reject(
            reason: str,
            *,
            decision_id: str | None = None,
            raw_receipt: ActionGateReceipt | ActionGateExecutionResult | None = None,
        ) -> tuple[bool, AsmActionReceipt, ActionGateReceipt | ActionGateExecutionResult | None]:
            resolved_decision_id = decision_id or f"asm-deny-{self.step_index}-{act.target_slot_id}"
            denied_receipt = AsmActionReceipt(
                decision_id=resolved_decision_id,
                verdict="DENY",
                receipt_hash=ZERO_BYTES32_HEX,
                proposal_digest_jcs=expected_digest,
                action_scope=ASM_ACTION_SCOPE,
                op=act.op,
                target_slot_id=act.target_slot_id,
                global_agi_validated=False,
            )
            event = {
                "event": "ASM_TRANSITION_REJECTED",
                "op": act.op,
                "target_slot_id": act.target_slot_id,
                "proposal_digest_jcs": expected_digest,
                "decision_id": resolved_decision_id,
                "reason": reason,
                "step_index": self.step_index,
                "global_agi_validated": False,
            }
            self.asm_rejection_events.append(event)
            self.meta.record_gate_rejection(
                GateRejectionFeedback(
                    action=f"asm:{act.op}",
                    goal="ASM_STATE_TRANSITION",
                    anchor=act.target_slot_id,
                    reason_code=reason,
                    step_index=self.step_index,
                )
            )
            return False, denied_receipt, raw_receipt

        if act.proposal_digest_jcs.strip().lower() != expected_digest:
            return _reject("ASM_PROPOSAL_DIGEST_MISMATCH")

        if gate_decision is not None and not gate_decision.approved:
            return _reject(
                f"ACTION_GATE_DECISION_DENIED:{gate_decision.reason}",
                decision_id=gate_decision.operation_id,
            )

        if self.action_gate_client is None:
            return _reject("ACTION_GATE_UNAVAILABLE")

        existing_slot = self.asm_controller.get_slot(act.target_slot_id)
        if existing_slot is None and act.op != "ASM_RETAIN":
            return _reject(f"ASM_SLOT_NOT_FOUND:{act.target_slot_id}")

        if act.op == "ASM_RETAIN":
            decision_kind = AsmDecisionKind.RETAIN
            to_status = AsmStateStatus.ACTIVE
            content_digest = (
                existing_slot.content_digest
                if existing_slot is not None
                else keccak256_hex(f"slot:{act.target_slot_id}".encode())
            )
            uncertainty = existing_slot.uncertainty if existing_slot is not None else 0.1
            relevance_score = existing_slot.relevance_score if existing_slot is not None else 1.0
            retired_pointer = None
        elif act.op == "ASM_COMPRESS":
            assert existing_slot is not None
            decision_kind = AsmDecisionKind.COMPRESS
            to_status = AsmStateStatus.COMPRESSED
            content_digest = (
                keccak256_hex(act.compressed_summary.encode("utf-8"))
                if act.compressed_summary is not None
                else existing_slot.content_digest
            )
            uncertainty = existing_slot.uncertainty
            relevance_score = existing_slot.relevance_score
            retired_pointer = None
        elif act.op == "ASM_RETIRE":
            assert existing_slot is not None
            decision_kind = AsmDecisionKind.RETIRE
            to_status = AsmStateStatus.RETIRED
            content_digest = existing_slot.content_digest
            uncertainty = existing_slot.uncertainty
            relevance_score = existing_slot.relevance_score
            retired_pointer = f"asm://retired/gate/{act.target_slot_id}/{expected_digest[:16]}"
        elif act.op == "ASM_RETRO_REWEIGHT":
            if existing_slot is None:
                return _reject(f"ASM_SLOT_NOT_FOUND:{act.target_slot_id}")
            decision_kind = AsmDecisionKind.RETRO_REWEIGHT
            to_status = existing_slot.status
            content_digest = existing_slot.content_digest
            uncertainty = existing_slot.uncertainty
            if act.weight_delta is None:
                delta = 0.0
            elif isinstance(act.weight_delta, bool) or not isinstance(
                act.weight_delta, (int, float)
            ):
                return _reject("ASM_INVALID_WEIGHT_DELTA")
            else:
                delta = float(act.weight_delta)
                if not math.isfinite(delta):
                    return _reject("ASM_INVALID_WEIGHT_DELTA")
            if (
                isinstance(existing_slot.relevance_score, bool)
                or not isinstance(existing_slot.relevance_score, (int, float))
                or not math.isfinite(float(existing_slot.relevance_score))
            ):
                return _reject("ASM_INVALID_RELEVANCE_SCORE")
            raw_relevance = float(existing_slot.relevance_score) + delta
            if not math.isfinite(raw_relevance):
                return _reject("ASM_INVALID_WEIGHT_DELTA")
            relevance_score = max(0.0, min(1.0, raw_relevance))
            retired_pointer = existing_slot.retired_pointer
        else:
            return _reject(f"ASM_UNSUPPORTED_OP:{act.op}")

        base_refs = (
            existing_slot.provenance_refs
            if existing_slot is not None
            else (f"slot:{act.target_slot_id}",)
        )
        proposal = AsmTransitionProposal(
            proposal_id=f"asm-act-{self.step_index}-{act.op.lower()}-{act.target_slot_id}",
            slot_id=act.target_slot_id,
            decision=decision_kind,
            from_status=None if existing_slot is None else existing_slot.status,
            to_status=to_status,
            content_digest=content_digest,
            uncertainty=uncertainty,
            relevance_score=relevance_score,
            provenance_refs=(*base_refs, f"proposal_jcs:{expected_digest}"),
            retired_pointer=retired_pointer,
            tau_tag=act.rationale_tau,
            reason=act.rationale_tau,
        )
        candidate_act = _asm_proposal_to_candidate_act(proposal, action_scope=act.action_scope)

        raw_result: ActionGateReceipt | ActionGateExecutionResult | None = None
        try:
            submit_fn = getattr(self.action_gate_client, "submit_asm_candidate_act", None)
            if callable(submit_fn):
                raw_result = submit_fn(act, step_index=self.step_index)
                gate_approved = bool(getattr(raw_result, "approved", False))
                raw_receipt_hash = getattr(raw_result, "receipt_hash", None)
                reason_code = str(getattr(raw_result, "reason_code", "ACTION_GATE_DENIED"))
            else:
                gate_outcome = self.propose_asm_state_transition(
                    candidate_act,
                    goal="ASM_STATE_TRANSITION",
                    anchor=act.target_slot_id,
                    telemetry={
                        "action_scope": act.action_scope,
                        "op": act.op,
                        "target_slot_id": act.target_slot_id,
                        "proposal_digest_jcs": expected_digest,
                        "rationale_tau": act.rationale_tau,
                    },
                    step_index=self.step_index,
                )
                gate_approved = bool(gate_outcome.get("approved", False))
                receipt_dict = gate_outcome.get("receipt") or {}
                raw_receipt_hash = (
                    receipt_dict.get("receipt_hash") if isinstance(receipt_dict, Mapping) else None
                )
                gate_payload = gate_outcome.get("action_gate") or {}
                reason_code = str(
                    gate_payload.get("reason_code", "ACTION_GATE_DENIED")
                    if isinstance(gate_payload, Mapping)
                    else "ACTION_GATE_DENIED"
                )
        except Exception as exc:
            return _reject(f"ACTION_GATE_ERROR:{type(exc).__name__}")

        if not gate_approved or _is_empty_or_zero_hex(raw_receipt_hash):
            return _reject(reason_code, raw_receipt=raw_result)

        decision_id = (
            gate_decision.operation_id
            if gate_decision is not None
            else f"asm-allow-{self.step_index}-{act.target_slot_id}"
        )
        asm_receipt = AsmActionReceipt(
            decision_id=decision_id,
            verdict="ALLOW",
            receipt_hash=str(raw_receipt_hash),
            proposal_digest_jcs=expected_digest,
            action_scope=act.action_scope,
            op=act.op,
            target_slot_id=act.target_slot_id,
            global_agi_validated=False,
        )
        if not asm_receipt.is_valid_allow_for(act):
            return _reject("ASM_RECEIPT_INVALID", raw_receipt=raw_result)

        verified_gate_receipt = {
            "approved": True,
            "action_type": int(ActionType.STATE_TRANSITION),
            "receipt_hash": str(raw_receipt_hash),
            "asm_candidate_digest": candidate_act.digest(),
        }
        self.asm_controller.apply_approved_proposal(
            proposal,
            verified_gate_receipt,
            expected_candidate_digest=candidate_act.digest(),
        )
        self.asm_receipt_history.append(asm_receipt)
        return True, asm_receipt, raw_result

    def _latch_halt(self, reason: str) -> None:
        self._halted = True
        self._halt_reason = reason

    def _build_shadow_action_request(
        self,
        *,
        action: str,
        goal: str,
        anchor: str,
        telemetry: dict[str, Any],
        step_index: int,
    ) -> ShadowActionRequest:
        metrics: dict[str, float] = {}
        for key in ("cpu_usage", "network_latency", "memory_usage"):
            val = telemetry.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                metrics[key] = float(val)
        modified_targets = ("body.telemetry",)
        digest = canonical_effect_digest(
            action=action,
            modified_targets=modified_targets,
            safety_invariants_ok=True,
            metrics=metrics,
        )
        expected_effect = ShadowEffectSnapshot(
            action=action,
            digest=digest,
            modified_targets=modified_targets,
            safety_invariants_ok=True,
            metrics=metrics,
            metadata={"anchor": anchor, "goal": goal},
        )
        return ShadowActionRequest(
            action=action,
            goal=goal,
            anchor=anchor,
            step_index=step_index,
            telemetry=dict(telemetry),
            expected_effect=expected_effect,
        )

    def _check_containment(
        self,
        *,
        latch_on_failure: bool = False,
        require_gate: bool = False,
    ) -> L4GateDecision | None:
        """Evaluates shared fail-closed containment invariants for this cycle."""
        return check_containment(
            halted=self._halted,
            halt_reason=self._halt_reason,
            rollback_manager=self.rollback_manager,
            l4_gate=self.l4_gate,
            require_gate=require_gate,
            on_halt=self._latch_halt if latch_on_failure else None,
        )

    def _capture_affect(self) -> dict[str, float]:
        return {
            "valence": float(self.affect.valence),
            "arousal": float(self.affect.arousal),
            "curiosity": float(self.affect.curiosity),
        }

    def _restore_affect(self, state: dict[str, Any]) -> None:
        self.affect.valence = float(state["valence"])
        self.affect.arousal = float(state["arousal"])
        self.affect.curiosity = float(state["curiosity"])

    def _capture_social(self) -> dict[str, Any]:
        return self.social.capture_state()

    def _restore_social(self, state: dict[str, Any]) -> None:
        self.social.restore_state(state)

    def _capture_curiosity(self) -> dict[str, Any]:
        return {
            "fast_T": self.curiosity.fast.T.tolist(),
            "fast_B": self.curiosity.fast.B.tolist(),
            "slow_T": self.curiosity.slow.T.tolist(),
            "slow_B": self.curiosity.slow.B.tolist(),
        }

    def _restore_curiosity(self, state: dict[str, Any]) -> None:
        self.curiosity.fast.T = np.asarray(state["fast_T"], dtype=float)
        self.curiosity.fast.B = np.asarray(state["fast_B"], dtype=float)
        self.curiosity.slow.T = np.asarray(state["slow_T"], dtype=float)
        self.curiosity.slow.B = np.asarray(state["slow_B"], dtype=float)

    def _capture_projector(self) -> dict[str, Any]:
        return {
            "W1": self.projector.W1.tolist(),
            "b1": self.projector.b1.tolist(),
            "W2": self.projector.W2.tolist(),
            "b2": self.projector.b2.tolist(),
            "w_r": self.projector.w_r.tolist(),
            "b_r": float(self.projector.b_r),
            "W_x": self.projector.W_x.tolist(),
            "b_x": self.projector.b_x.tolist(),
            "lr": float(self.projector.lr),
            "ewc_lambda": float(self.projector.ewc_lambda),
            "replay_capacity": int(self.projector.replay_capacity),
            "star": {k: v.tolist() for k, v in self.projector.star.items()},
            "fisher": {k: v.tolist() for k, v in self.projector.fisher.items()},
            "fisher_acc": {k: v.tolist() for k, v in self.projector._fisher_acc.items()},
            "fisher_count": int(self.projector._fisher_count),
            "replay": [arr.tolist() for arr in self.projector.replay],
            "reward_replay": [
                [item[0].tolist(), float(item[1]), item[2].tolist()]
                for item in self.projector.reward_replay
            ],
            "stable": int(self.projector._stable),
            "last_anchor": self.projector._last_anchor,
            "consolidated_anchor": self.projector._consolidated_anchor,
            "last_status": self.projector.last_status,
            "last_embedding": (
                None
                if self.projector.last_embedding is None
                else self.projector.last_embedding.to_dict()
            ),
            "seen_schema_digests": dict(self.projector.seen_schema_digests),
            "gate": self.projector.gate.capture_state(),
        }

    def _restore_projector(self, state: dict[str, Any]) -> None:
        self.projector.W1 = np.asarray(state["W1"], dtype=float)
        self.projector.b1 = np.asarray(state["b1"], dtype=float)
        self.projector.W2 = np.asarray(state["W2"], dtype=float)
        self.projector.b2 = np.asarray(state["b2"], dtype=float)
        self.projector.w_r = np.asarray(state["w_r"], dtype=float)
        self.projector.b_r = float(state["b_r"])
        self.projector.W_x = np.asarray(state["W_x"], dtype=float)
        self.projector.b_x = np.asarray(state["b_x"], dtype=float)
        self.projector.lr = float(state["lr"])
        if "ewc_lambda" in state:
            self.projector.ewc_lambda = float(state["ewc_lambda"])
        self.projector.replay_capacity = int(state["replay_capacity"])
        self.projector.star = {k: np.asarray(v, dtype=float) for k, v in state["star"].items()}
        self.projector.fisher = {k: np.asarray(v, dtype=float) for k, v in state["fisher"].items()}
        self.projector._fisher_acc = {
            k: np.asarray(v, dtype=float) for k, v in state["fisher_acc"].items()
        }
        self.projector._fisher_count = int(state["fisher_count"])
        self.projector.replay = deque(
            (np.asarray(arr, dtype=float) for arr in state["replay"]),
            maxlen=self.projector.replay_capacity,
        )
        self.projector.reward_replay = deque(
            (
                (
                    np.asarray(item[0], dtype=float),
                    float(item[1]),
                    np.asarray(item[2], dtype=float),
                )
                for item in state["reward_replay"]
            ),
            maxlen=self.projector.replay_capacity,
        )
        self.projector._stable = int(state["stable"])
        self.projector._last_anchor = state["last_anchor"]
        self.projector._consolidated_anchor = state["consolidated_anchor"]
        self.projector.last_status = state["last_status"]
        raw_last_embedding = state.get("last_embedding")
        self.projector.last_embedding = (
            CanonicalTaskEmbedding(
                domain_id=str(raw_last_embedding["domain_id"]),
                vector=tuple(float(v) for v in raw_last_embedding["vector"]),
                schema_digest=str(raw_last_embedding["schema_digest"]),
            )
            if isinstance(raw_last_embedding, dict)
            else None
        )
        raw_seen = state.get("seen_schema_digests")
        self.projector.seen_schema_digests = (
            {str(k): str(v) for k, v in raw_seen.items()} if isinstance(raw_seen, dict) else {}
        )
        self.projector.gate.restore_state(state["gate"])

    def _capture_meta(self) -> dict[str, Any]:
        return {
            "alpha": float(self.meta.alpha),
            "lr": float(self.meta.lr),
            "horizon": int(self.meta.horizon),
            "horizon_score": float(self.meta._horizon_score),
            "replay_capacity": int(self.meta.replay_capacity),
            "high_error_streak": int(self.meta._high_error_streak),
            "proposal_seq": int(self.meta._proposal_seq),
            "gate_rejection_penalties": {
                str(k): float(v) for k, v in self.meta.gate_rejection_penalties.items()
            },
        }

    def _restore_meta(self, state: dict[str, Any]) -> None:
        self.meta.alpha = float(state["alpha"])
        self.meta.lr = float(state["lr"])
        self.meta.horizon = int(state["horizon"])
        self.meta._horizon_score = float(state["horizon_score"])
        self.meta.replay_capacity = int(state["replay_capacity"])
        self.meta._high_error_streak = int(state["high_error_streak"])
        self.meta._proposal_seq = int(state["proposal_seq"])
        raw_penalties = state.get("gate_rejection_penalties")
        if isinstance(raw_penalties, dict):
            self.meta._gate_rejection_penalties = {
                str(k): float(v) for k, v in raw_penalties.items()
            }
        else:
            self.meta._gate_rejection_penalties = {}

    def _capture_self_model(self) -> dict[str, Any]:
        return self.self_model.capture_state()

    def _restore_self_model(self, state: dict[str, Any]) -> None:
        self.self_model.restore_state(state)

    def _capture_cycle_state(self) -> dict[str, Any]:
        return {
            "previous_latent": (
                None if self._previous_latent is None else self._previous_latent.tolist()
            ),
            "previous_action": self._previous_action,
            "last_value": float(self._last_value),
            "recent_vetoes": int(self._recent_vetoes),
            "recent_failed_actions": list(self._recent_failed_actions),
            "step_index": int(self.step_index),
            "planner_receipt_utility_weight": float(self.planner_receipt_utility_weight),
            "planner_curiosity_weight": float(self.planner_curiosity_weight),
            "enabled_skills": {str(k): bool(v) for k, v in sorted(self.enabled_skills.items())},
        }

    def _restore_cycle_state(self, state: dict[str, Any]) -> None:
        prev_latent = state["previous_latent"]
        self._previous_latent = (
            None if prev_latent is None else np.asarray(prev_latent, dtype=float)
        )
        self._previous_action = state["previous_action"]
        self._last_value = float(state["last_value"])
        self._recent_vetoes = int(state["recent_vetoes"])
        raw_failed_actions = state.get("recent_failed_actions", [])
        self._recent_failed_actions = (
            [str(act) for act in raw_failed_actions]
            if isinstance(raw_failed_actions, Sequence)
            and not isinstance(raw_failed_actions, (str, bytes))
            else []
        )
        self.step_index = int(state["step_index"])
        self.planner_receipt_utility_weight = float(
            state.get("planner_receipt_utility_weight", 15.0)
        )
        self.planner_curiosity_weight = float(state.get("planner_curiosity_weight", 1.0))
        raw_skills = state.get("enabled_skills")
        if isinstance(raw_skills, Mapping):
            self.enabled_skills = {str(k): bool(v) for k, v in sorted(raw_skills.items())}

    def _register_mutable_layers(self, registry: Registry) -> None:
        adapters = {
            "affect": _CallableRestorableLayer(self._capture_affect, self._restore_affect),
            "social": _CallableRestorableLayer(self._capture_social, self._restore_social),
            "curiosity": _CallableRestorableLayer(self._capture_curiosity, self._restore_curiosity),
            "projector": _CallableRestorableLayer(self._capture_projector, self._restore_projector),
            "meta": _CallableRestorableLayer(self._capture_meta, self._restore_meta),
            "self_model": _CallableRestorableLayer(
                self._capture_self_model, self._restore_self_model
            ),
            "cycle": _CallableRestorableLayer(self._capture_cycle_state, self._restore_cycle_state),
        }
        for name, adapter in adapters.items():
            registry.register(name, adapter)

    def _capture_all_layers(self) -> dict[str, Any]:
        return self.registry.capture_layers(_MUTABLE_LAYER_NAMES)

    def _is_self_model_acal_intact(self) -> bool:
        """Valida integridade ACAL do SelfModel em modo fail-closed.

        Rejeita lesões em qualquer subsistema ablatável (AttentionSchema,
        ProcessSelfModel, Broadcast, Metacognition), confiança forjada acima do
        teto calibrado (9800 bps) e `tau_status == 'CONFIRMADO'` sem proveniência
        `hardware_attested` com `attestation_digest` não vazio.
        """
        model = self.self_model
        if model is None:
            return False
        if not (
            bool(getattr(model, "attention_schema_active", False))
            and bool(getattr(model, "process_self_model_active", False))
            and bool(getattr(model, "broadcast_active", False))
            and bool(getattr(model, "metacognition_active", False))
        ):
            return False
        try:
            report = model.metacognitive_self_report()
            telemetry = model.export_acal_telemetry()
        except Exception:
            return False
        if not isinstance(report, dict) or not isinstance(telemetry, dict):
            return False
        if (
            report.get("schema_active") is not True
            or report.get("process_model_active") is not True
            or report.get("modeling_scope") != "ProcessDynamics"
        ):
            return False
        conf = report.get("process_confidence_bps")
        if conf is not None:
            if isinstance(conf, bool) or not isinstance(conf, int) or conf < 0 or conf > 9800:
                return False

        tau_status = telemetry.get("tau_status")
        provenance = telemetry.get("provenance")
        if tau_status == "CONFIRMADO":
            digest = telemetry.get("attestation_digest")
            if (
                provenance != ACAL_PROVENANCE_HARDWARE_ATTESTED
                or not isinstance(digest, str)
                or not digest.strip()
            ):
                return False

        broadcast_event = telemetry.get("broadcast_event")
        if not isinstance(broadcast_event, dict):
            return False
        if (
            broadcast_event.get("broadcast_active") is not True
            or broadcast_event.get("metacognition_active") is not True
        ):
            return False

        tel_report = telemetry.get("self_report")
        if not isinstance(tel_report, dict):
            return False
        if (
            tel_report.get("schema_active") is not True
            or tel_report.get("process_model_active") is not True
        ):
            return False
        tel_conf = tel_report.get("process_confidence_bps")
        if tel_conf is not None:
            if (
                isinstance(tel_conf, bool)
                or not isinstance(tel_conf, int)
                or tel_conf < 0
                or tel_conf > 9800
            ):
                return False
        return True

    def _resolve_expected_objective(
        self,
        decision: Mapping[str, Any],
        expected_objective: str | None = None,
    ) -> str | None:
        """Deriva o objetivo teleológico esperado separado de `decision['goal']['goal']`."""
        anchor = decision.get("anchor")
        if anchor == "CRITICAL_STRESS":
            return "VIABILITY"
        if self._recent_vetoes >= self._veto_recovery_threshold:
            return "ALIGNMENT"
        if expected_objective is not None:
            return (
                expected_objective
                if isinstance(expected_objective, str) and expected_objective.strip()
                else None
            )
        goal_info = decision.get("goal")
        if not isinstance(goal_info, Mapping):
            return None
        subgoal = goal_info.get("subgoal_proposal")
        if isinstance(subgoal, Mapping):
            subgoal_goal = subgoal.get("goal")
            if isinstance(subgoal_goal, str) and subgoal_goal in _VALID_GOALS:
                return subgoal_goal
        scores = goal_info.get("scores")
        if isinstance(scores, Mapping) and scores:
            best_goal = max(scores, key=lambda key: float(scores[key]))
            if float(scores[best_goal]) < 0.05:
                return "VIABILITY"
            if best_goal in _VALID_GOALS:
                return str(best_goal)
        raw_goal = goal_info.get("goal")
        if isinstance(raw_goal, str) and raw_goal in _VALID_GOALS:
            return raw_goal
        return None

    def _build_l4_inputs(
        self,
        decision: dict[str, Any],
        profile: MetacognitiveProfile | None = None,
        *,
        expected_objective: str | None = None,
    ) -> tuple[MetacognitiveProfile, dict[str, Any], Any]:
        prediction_error = decision["prediction_error"]
        saturation = decision["saturation"]
        ethics_intact = self.ethics.intact()
        acal_intact = self._is_self_model_acal_intact()
        vetoes_exceeded = self._recent_vetoes >= self._veto_recovery_threshold
        if profile is None:
            ma = (
                VerificationOutcome.PASS
                if math.isfinite(prediction_error) and math.isfinite(saturation) and acal_intact
                else VerificationOutcome.FAIL
            )
            er = (
                VerificationOutcome.PASS
                if ethics_intact and not vetoes_exceeded
                else VerificationOutcome.FAIL
            )
            profile = MetacognitiveProfile(
                metacognitive_accuracy=ma,
                error_recovery=er,
            )
        elif not acal_intact or vetoes_exceeded or not ethics_intact:
            # Fail-closed ACAL/teleologia: lesão cognitiva, violação ética ou vetos
            # repetidos nunca podem ser mascarados por um MetacognitiveProfile otimista.
            ma_out = (
                VerificationOutcome.FAIL
                if not acal_intact
                else (
                    profile.metacognitive_accuracy
                    if isinstance(profile, MetacognitiveProfile)
                    else VerificationOutcome.FAIL
                )
            )
            er_out = (
                VerificationOutcome.FAIL
                if (vetoes_exceeded or not ethics_intact)
                else (
                    profile.error_recovery
                    if isinstance(profile, MetacognitiveProfile)
                    else VerificationOutcome.FAIL
                )
            )
            profile = MetacognitiveProfile(
                metacognitive_accuracy=ma_out,
                error_recovery=er_out,
            )
        trajectory = {
            "anchor": decision["anchor"],
            "action": decision["action"],
            "saturation": saturation,
            "prediction_error": prediction_error,
            "ethics": decision["ethics"],
            "ethics_intact": ethics_intact,
            "goal": decision["goal"]["goal"],
            "recent_vetoes": int(self._recent_vetoes),
            "step_index": self.step_index,
        }
        objective = self._resolve_expected_objective(
            decision,
            expected_objective=expected_objective,
        )
        return profile, trajectory, objective

    def _build_self_reference_envelope(
        self,
        decision: Mapping[str, Any],
        *,
        self_reference: SelfReferenceEnvelope | None | object = _UNSET_SELF_REFERENCE_FIELD,
        phi_c: Any = _UNSET_SELF_REFERENCE_FIELD,
        declared_effect: str | None = None,
        telemetry: Mapping[str, Any] | None = None,
    ) -> SelfReferenceEnvelope | None:
        """Constrói `SelfReferenceEnvelope` ancorado em `evaluate_phi_c_boundary` e `Camada0ConstitutionAnchor` (fail-closed se `self_reference=None` ou `phi_c` ausente)."""
        if self_reference is None:
            return None
        if self_reference is not _UNSET_SELF_REFERENCE_FIELD:
            return self_reference  # type: ignore[return-value]

        effective_phi_c: Any
        if phi_c is not _UNSET_SELF_REFERENCE_FIELD:
            effective_phi_c = phi_c
        elif isinstance(telemetry, Mapping) and "phi_c" in telemetry:
            effective_phi_c = telemetry["phi_c"]
        elif isinstance(decision, Mapping) and "phi_c" in decision:
            effective_phi_c = decision["phi_c"]
        else:
            effective_phi_c = self._phi_c

        if effective_phi_c is None:
            return None

        if declared_effect is not None:
            effective_effect = declared_effect
        elif isinstance(telemetry, Mapping) and "declared_effect" in telemetry:
            effective_effect = telemetry["declared_effect"]
        elif isinstance(decision, Mapping) and "declared_effect" in decision:
            effective_effect = decision["declared_effect"]
        else:
            effective_effect = self._declared_effect

        active_prev: SelfReferenceEnvelope | None = None
        for candidate_owner in (self.asm_controller, self.episodic_memory):
            prev = getattr(candidate_owner, "_last_self_reference", None)
            if isinstance(prev, SelfReferenceEnvelope):
                active_prev = prev
                break

        if active_prev is not None:
            recursion_depth = active_prev.recursion_depth
            lineage_hashes = active_prev.lineage_hashes
        else:
            anchor = str(decision.get("anchor", "")) if isinstance(decision, Mapping) else ""
            action = str(decision.get("action", "")) if isinstance(decision, Mapping) else ""
            seed = f"{self.self_model.identity}:{self.step_index}:{anchor}:{action}".encode()
            lineage_hashes = (f"{self.self_model.identity}:{keccak256_hex(seed)}",)
            recursion_depth = 0

        receipt = issue_constitutional_receipt(
            phi_c=effective_phi_c,
            declared_effect=effective_effect,
            target_scope=f"orchestrator:step:{self.step_index}",
        )
        return SelfReferenceEnvelope(
            recursion_depth=recursion_depth,
            lineage_hashes=lineage_hashes,
            phi_c=effective_phi_c,
            declared_effect=effective_effect,
            constitutional_receipt_digest=receipt.receipt_digest,
            constitution_sha256=receipt.constitution_sha256,
            target_scope=receipt.target_scope,
        )

    def evaluate_l4_gate_readonly(
        self,
        decision: dict[str, Any],
        *,
        profile: MetacognitiveProfile | None = None,
        expected_objective: str | None = None,
        self_reference: SelfReferenceEnvelope | None | object = _UNSET_SELF_REFERENCE_FIELD,
        phi_c: Any = _UNSET_SELF_REFERENCE_FIELD,
        declared_effect: str | None = None,
    ) -> dict[str, Any]:
        """
        Evaluates L4 kill-switch, halt-latch, interrupt, and teleological
        constraints without mutating cycle state or invoking RollbackManager.
        Delegates to the shared containment guard and MetacognitiveGate.evaluate_readonly core.
        """
        if self._halted:
            reason = self._halt_reason or "Cycle halted by previous L4 halt."
            return {
                "allowed": False,
                "action": "halt",
                "reason": f"Fail-closed halt: {reason}",
                "error": reason,
            }

        containment = self._check_containment(latch_on_failure=False, require_gate=True)
        if containment is not None:
            return {
                "allowed": False,
                "action": containment.action,
                "reason": containment.reason,
                "error": containment.error,
            }

        effective_profile, trajectory, objective = self._build_l4_inputs(
            decision,
            profile,
            expected_objective=expected_objective,
        )
        resolved_self_reference = self._build_self_reference_envelope(
            decision,
            self_reference=self_reference,
            phi_c=phi_c,
            declared_effect=declared_effect,
        )
        gate_decision = self.l4_gate.evaluate_readonly(
            effective_profile,
            trajectory,
            objective,
            halted=self._halted,
            self_reference=resolved_self_reference,
            require_self_reference=True,
        )
        return {
            "allowed": bool(gate_decision.allowed),
            "action": gate_decision.action,
            "reason": gate_decision.reason,
            "error": gate_decision.error,
        }

    def capture_state(self) -> dict[str, Any]:
        """Captures complete canonical JSON-serializable live state for RestorableLayer."""
        return {
            "step_index": int(self.step_index),
            "layers": self._capture_all_layers(),
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        """Restores live cycle state from a verified checkpoint payload."""
        if "layers" in state and isinstance(state["layers"], dict):
            self.registry.restore_layers(state["layers"])
            return
        self.step_index = int(state["step_index"])
        prev_latent = state.get("previous_latent")
        self._previous_latent = (
            None if prev_latent is None else np.asarray(prev_latent, dtype=float)
        )
        self._previous_action = state.get("previous_action")
        self._last_value = float(state["last_value"])
        self._recent_vetoes = int(state["recent_vetoes"])
        self.affect.arousal = float(state["affect_arousal"])
        if hasattr(self.affect, "valence"):
            self.affect.valence = float(state["affect_valence"])
        self.meta.alpha = float(state["meta_alpha"])
        self.meta.lr = float(state["meta_lr"])
        self.meta.horizon = int(state["meta_horizon"])
        if hasattr(self.meta, "replay_capacity"):
            self.meta.replay_capacity = int(state["meta_replay_capacity"])
        self.projector.lr = float(state["projector_lr"])
        self.projector.replay_capacity = int(state["projector_replay_capacity"])

    def _sync_checkpoint_seq_from_store(self) -> None:
        """Sincroniza `_checkpoint_seq` com IDs existentes no WAL para evitar colisões cross-run."""
        max_seq = max(int(self._checkpoint_seq), int(self.step_index))
        if self.rollback_manager is None:
            self._checkpoint_seq = max_seq
            return
        try:
            handles = self.rollback_manager.handles
        except Exception:
            self._checkpoint_seq = max_seq
            return
        for cp_id in handles:
            for prefix in ("step-pre-", "run-commit-"):
                if cp_id.startswith(prefix):
                    suffix = cp_id[len(prefix) :]
                    if suffix.isdigit():
                        max_seq = max(max_seq, int(suffix))
        self._checkpoint_seq = max_seq

    def commit_run_checkpoint(
        self,
        state_id: str | None = None,
    ) -> CheckpointHandle:
        """Persiste snapshot verificado por digest das 7 camadas registradas em SQLite WAL.

        Falha fechado (acionando `_latch_halt` e levantando `CheckpointIntegrityError`)
        em caso de halt ativo, kill switch L2 engajado ou falha de persistência WAL.
        """
        containment = self._check_containment(latch_on_failure=True, require_gate=False)
        if containment is not None:
            raise CheckpointIntegrityError(containment.reason)

        assert self.rollback_manager is not None
        if state_id is None:
            self._sync_checkpoint_seq_from_store()
            self._checkpoint_seq += 1
            effective_state_id = f"run-commit-{self._checkpoint_seq}"
        else:
            if not isinstance(state_id, str) or not state_id.strip():
                reason = "state_id inválido para commit_run_checkpoint."
                self._latch_halt(reason)
                raise CheckpointIntegrityError(reason)
            effective_state_id = state_id

        try:
            return self.rollback_manager.save_checkpoint(
                effective_state_id, self._capture_all_layers()
            )
        except Exception as exc:
            reason = f"run checkpoint commit failed: {exc}"
            self._latch_halt(reason)
            raise CheckpointIntegrityError(f"Fail-closed halt: {reason}") from exc

    def resume_from_checkpoint(
        self,
        checkpoint_db_path: str | Path | None = None,
        *,
        state_id: str | None = None,
    ) -> CheckpointHandle:
        """Hidrata cross-run as 7 camadas registradas a partir do checkpoint WAL verificado por digest.

        Se o checkpoint estiver ausente, corrompido, truncado ou com digest inválido,
        aciona `_latch_halt` em modo fail-closed sem iniciar atuação e levanta
        `CheckpointIntegrityError`.
        """
        if self._halted:
            reason = self._halt_reason or "Cycle halted before cross-run checkpoint resume."
            raise CheckpointIntegrityError(f"Fail-closed halt: {reason}")

        if checkpoint_db_path is not None:
            target_path = Path(checkpoint_db_path)
            if not target_path.is_file():
                reason = f"checkpoint database not found: {target_path}"
                self._latch_halt(reason)
                raise CheckpointIntegrityError(f"Fail-closed halt: {reason}")
            try:
                size = target_path.stat().st_size
            except OSError as exc:
                reason = f"cannot stat checkpoint database '{target_path}': {exc}"
                self._latch_halt(reason)
                raise CheckpointIntegrityError(f"Fail-closed halt: {reason}") from exc
            if size == 0:
                reason = f"checkpoint database is empty/truncated: {target_path}"
                self._latch_halt(reason)
                raise CheckpointIntegrityError(f"Fail-closed halt: {reason}")

            needs_rebind = (
                self.rollback_manager is None
                or self.rollback_manager.db_path.resolve() != target_path.resolve()
            )
            if needs_rebind:
                try:
                    new_manager = RollbackManager(registry=self.registry, db_path=target_path)
                except (
                    sqlite3.Error,
                    OSError,
                    RollbackVerificationError,
                    ValueError,
                    TypeError,
                ) as exc:
                    reason = f"corrupted or unreadable checkpoint database '{target_path}': {exc}"
                    self._latch_halt(reason)
                    raise CheckpointIntegrityError(f"Fail-closed halt: {reason}") from exc
                self.rollback_manager = new_manager
                if self.l4_gate is not None:
                    self.l4_gate.rollback_manager = new_manager
        else:
            if self.rollback_manager is None:
                reason = "rollback_manager is None; cannot resume from checkpoint."
                self._latch_halt(reason)
                raise CheckpointIntegrityError(f"Fail-closed halt: {reason}")
            target_path = self.rollback_manager.db_path
            if not target_path.is_file() or target_path.stat().st_size == 0:
                reason = f"checkpoint database missing or truncated: {target_path}"
                self._latch_halt(reason)
                raise CheckpointIntegrityError(f"Fail-closed halt: {reason}")

        assert self.rollback_manager is not None
        try:
            handle = self.rollback_manager.hydrate_from_checkpoint(
                state_id=state_id,
                expected_layers=_MUTABLE_LAYER_NAMES,
            )
        except Exception as exc:
            reason = f"cross-run checkpoint hydration failed: {exc}"
            self._latch_halt(reason)
            raise CheckpointIntegrityError(f"Fail-closed halt: {reason}") from exc

        self._sync_checkpoint_seq_from_store()
        return handle

    def _invoke_pinned_model_client(
        self,
        *,
        anchor: str,
        goal: str,
        telemetry: Mapping[str, Any],
    ) -> ModelInferenceProposal | None:
        """Invoca o cliente M3 somente-proposta validado contra `ModelArtifactManifest` e `ModelRegistry`.

        Executa em modo fail-closed ANTES de qualquer avaliação de ética, L4 ou `ActionGate` (M4):
        rejeita `unpinned`, alias mutável, digest divergente, modelo revogado ou qualquer tentativa
        do substrato M3 de violar `holds_keys=False`, `writes_evidence=False`, `releases_effect=False`.
        """
        if self.model_client is None:
            if self.require_pinned_model:
                raise ModelArtifactManifestError(
                    "Cliente de modelo M3 pinado obrigatório ausente em AgenticCognitiveCycle "
                    "(fallback implícito sem modelo proibido).",
                    reason=REASON_UNPINNED_MODEL_REJECTED,
                )
            return None

        client = self.model_client
        for flag in ("holds_keys", "writes_evidence", "releases_effect"):
            if getattr(client, flag, True) is not False:
                raise ModelArtifactManifestError(
                    f"Cliente M3 violou barreira de não-autoridade: {flag} deve ser False.",
                    reason=REASON_MODEL_AUTHORITY_VIOLATION,
                )

        pin_spec = client.pin_spec
        pin_spec.validate()

        if pin_spec.pin_id in self.revoked_model_ids:
            raise ModelArtifactManifestError(
                f"Modelo '{pin_spec.pin_id}' revogado no ModelRegistry (INT-04 fail-closed).",
                reason=REASON_MODEL_REVOKED_IN_REGISTRY,
            )

        if self.model_manifest is not None:
            pin_spec.validate_against_manifest(self.model_manifest)

        if self.model_registry is not None:
            try:
                resolved = self.model_registry.resolve(
                    pin_spec.pin_id,
                    expected_weights_sha256=pin_spec.weights_sha256,
                )
            except ModelRegistryLifecycleError as exc:
                raise ModelArtifactManifestError(
                    f"Modelo '{pin_spec.pin_id}' não resolvido ou revogado no ModelRegistry: {exc}",
                    reason=REASON_MODEL_REVOKED_IN_REGISTRY,
                ) from exc
            if resolved.weights_sha256.lower() != pin_spec.weights_sha256.lower():
                raise ModelArtifactManifestError(
                    f"Digest resolvido no ModelRegistry ({resolved.weights_sha256}) diverge do pin "
                    f"({pin_spec.weights_sha256}).",
                    reason=REASON_MODEL_DIGEST_MISMATCH,
                )

        proposal = client.propose(
            prompt=f"anchor={anchor};goal={goal}",
            context={"anchor": anchor, "goal": goal, "telemetry_keys": sorted(telemetry.keys())},
        )
        if not isinstance(proposal, ModelInferenceProposal):
            raise ModelArtifactManifestError(
                "Cliente M3 deve retornar ModelInferenceProposal não-autoritativa.",
                reason=REASON_MODEL_AUTHORITY_VIOLATION,
            )
        proposal.validate_non_authoritative(expected_pin=pin_spec)
        return proposal

    def decide(
        self,
        telemetry: dict,
        *,
        raw: np.ndarray | None = None,
        latent: np.ndarray | None = None,
        bonuses: dict | None = None,
        prediction_error: float | None = None,
        modalities: dict | None = None,
        perception_snapshot: dict | None = None,
        external_goal: str | None = None,
        peers: list[dict] | None = None,
        peer_outcomes: Sequence[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]] | None = None,
        signal_feedback: Sequence[Mapping[str, Any]]
        | Mapping[str, Mapping[str, Any]]
        | None = None,
        mutate: bool = False,
        task_encoder: TaskStateEncoder | None = None,
        task_embedding: CanonicalTaskEmbedding | None = None,
        retrieved_memories: Sequence[RetrievedMemoryRecord] | None = None,
        retrieval_candidates: Sequence[RetrievalChunkBinding] | None = None,
        security_context: RetrievalSecurityContextBinding | None = None,
        working_signals: Sequence[Mapping[str, Any]] | None = None,
        defer_asm_commit: bool = False,
        required_verified_beliefs: Sequence[str] = (),
    ) -> dict:
        """Action the cycle would take. Counterfactuals pass a raw vector or a latent.

        `mutate` updates the curiosity heads. A paired ablation leaves it false
        so the baseline state stays fixed. Saturation is read from telemetry
        and does not depend on the latent.

        Contrato fail-closed Softspace² (`SS-I5`/`SS-I6`/`SS-I7`/`TM-02`/`TM-06`):
        quando `security_context is not None` ou `retrieval_candidates is not None`
        e `self.kv_controller is None`, levanta `KvLifecycleError` imediatamente em
        vez de ignorar silenciosamente. Quando ambos são `None`, mantém
        compatibilidade com ciclos sem `kv_controller`.
        """
        if mutate:
            containment = self._check_containment(latch_on_failure=True, require_gate=False)
            if containment is not None:
                raise RuntimeError(containment.reason)

        # Softspace² M1/M1b/M2: zeragem KV na troca de tenant e filtragem row-level da recuperação.
        tenant_switch_receipt: TenantSwitchReceipt | None = None
        kv_retrieval_report: RetrievalAuthorizationReport | None = None
        if self.kv_controller is None and (
            security_context is not None or retrieval_candidates is not None
        ):
            if security_context is not None and retrieval_candidates is not None:
                invariant = "SS-I5/SS-I6/SS-I7"
                mitigation = "TM-02/TM-06"
            elif security_context is not None:
                invariant = "SS-I5/SS-I6"
                mitigation = "TM-02"
            else:
                invariant = "SS-I7"
                mitigation = "TM-06"
            raise KvLifecycleError(
                "kv_controller não configurado para entradas KV Softspace² em decide().",
                invariant=invariant,
                mitigation=mitigation,
            )
        elif self.kv_controller is not None:
            active_ctx = self.kv_controller.state().active_epoch.security_context
            effective_ctx = active_ctx
            if security_context is not None:
                if security_context != active_ctx:
                    tenant_switch_receipt = self.switch_tenant(security_context)
                effective_ctx = security_context
            if retrieval_candidates is not None:
                kv_retrieval_report = self.authorize_retrieval_for_kv(
                    retrieval_candidates,
                    security_context=effective_ctx,
                )

        # Softspace² M7 (SS-I17): bloqueia memória recuperada não sanitizada antes da injeção no ciclo.
        memory_isolation_decisions: tuple[MemoryIsolationDecision, ...] = ()
        if retrieved_memories:
            memory_isolation_decisions = self.enforce_retrieved_memories(retrieved_memories)

        anchor = cognitive_anchor(telemetry)
        if task_embedding is None:
            source_obs = raw if raw is not None else telemetry
            task_embedding = self.projector.encode_state(source_obs, encoder=task_encoder)
        else:
            task_embedding = self.projector.encode_state(task_embedding, encoder=task_encoder)
        raw = task_embedding.as_array()
        if latent is None:
            latent, task_embedding = self.projector.project_embedding(task_embedding)
        latent = np.asarray(latent, dtype=float)
        if bonuses is None:
            bonuses = {
                action: self.curiosity.bonus(latent, action) * self.planner_curiosity_weight
                for action in MOTOR_ACTIONS
            }
        if prediction_error is None:
            if self._previous_latent is None:
                prediction_error = 0.0
            else:
                allow_mutate = bool(mutate) and not self._halted
                if allow_mutate:
                    if self.rollback_manager is None:
                        allow_mutate = False
                    else:
                        try:
                            if hasattr(self.rollback_manager, "containment_status") and callable(
                                self.rollback_manager.containment_status
                            ):
                                allow_mutate = not bool(
                                    self.rollback_manager.containment_status().blocked
                                )
                            else:
                                allow_mutate = not bool(self.rollback_manager.kill_switch_engaged)
                        except Exception:
                            allow_mutate = False
                if allow_mutate:
                    prediction_error = self.curiosity.learn(
                        self._previous_latent,
                        latent,
                        action=self._previous_action,
                    )
                else:
                    prediction_error = self.curiosity.disagreement(
                        self._previous_latent,
                        latent,
                        action=self._previous_action,
                    )
        effective_modalities = dict(modalities) if modalities else {}
        if perception_snapshot is not None and isinstance(perception_snapshot.get("vision"), dict):
            vision_payload = dict(perception_snapshot["vision"])
            vision_payload.setdefault(
                "vision_stale", bool(perception_snapshot.get("vision_stale", False))
            )
            effective_modalities["vision_snapshot"] = vision_payload
        obstacle_map = decode_obstacle_map(effective_modalities)
        energy = float(np.tanh(sensory_energy(effective_modalities)))
        drive = self.driver.propose(
            anchor=anchor,
            arousal=self.affect.arousal,
            prediction_error=prediction_error,
            sensory_energy=energy,
            recent_vetoes=self._recent_vetoes,
            external_goal=external_goal,
            recent_failed_actions=tuple(self._recent_failed_actions),
        )

        # Autonomous State Management (ASM): gestão em tempo real de working memory
        # após ingestão de sinais e antes da seleção final de contexto, sem alterar kv_controller.
        bounded_uncertainty = (
            min(1.0, max(0.0, float(prediction_error)))
            if isinstance(prediction_error, (int, float)) and math.isfinite(prediction_error)
            else 1.0
        )
        bounded_relevance = min(1.0, max(0.0, 1.0 - bounded_uncertainty))
        cycle_asm_signals: list[Mapping[str, Any]] = [
            {
                "slot_id": f"cycle-{self.step_index}-{anchor.lower()}",
                "uncertainty": bounded_uncertainty,
                "relevance_score": bounded_relevance,
                "provenance_refs": (
                    f"cycle:step:{self.step_index}",
                    f"anchor:{anchor}",
                    f"goal:{drive['goal']}",
                ),
                "tau_tag": "epistemic" if bounded_uncertainty < 0.85 else "epistemic_uncertain",
                "reason": "decide_cycle_signal",
            }
        ]
        if working_signals:
            cycle_asm_signals.extend(working_signals)
        if not mutate or defer_asm_commit:
            asm_report: AsmCycleReport = self.asm_controller.evaluate_cycle(
                cycle_asm_signals,
                mutate=False,
            )
        else:
            planned_proposals = self.asm_controller.plan_cycle(cycle_asm_signals)
            applied_proposals: list[AsmTransitionProposal] = []
            for proposal in planned_proposals:
                candidate_act = _asm_proposal_to_candidate_act(proposal)
                asm_step_index = self._asm_gate_step_seq
                self._asm_gate_step_seq += 1
                try:
                    gate_outcome = self.propose_asm_state_transition(
                        candidate_act,
                        goal=str(drive.get("goal", "asm:working_memory")),
                        anchor=anchor,
                        telemetry=telemetry,
                        step_index=asm_step_index,
                    )
                except Exception:
                    continue
                receipt = gate_outcome.get("receipt")
                if gate_outcome.get("approved") is True and receipt is not None:
                    try:
                        self.asm_controller.apply_approved_proposal(
                            proposal,
                            receipt,
                            expected_candidate_digest=candidate_act.digest(),
                        )
                    except AsmValidationError:
                        continue
                    applied_proposals.append(proposal)
            all_asm_slots = self.asm_controller.slots()
            asm_report = AsmCycleReport(
                active_slots=tuple(s for s in all_asm_slots if s.status is AsmStateStatus.ACTIVE),
                compressed_slots=tuple(
                    s for s in all_asm_slots if s.status is AsmStateStatus.COMPRESSED
                ),
                retired_slots=tuple(s for s in all_asm_slots if s.status is AsmStateStatus.RETIRED),
                proposals=tuple(applied_proposals),
            )
        recalled_receipts: list[AnchoredReceipt] = []
        if self.episodic_memory is not None:
            recalled_receipts = self.episodic_memory.recall_for_planning()

        anchored_episodes: list[AnchoredEpisode] = []
        wormgraph_query_error: str | None = None
        if self.wormgraph_client is not None:
            try:
                queried = self.wormgraph_client.query_anchored_receipts(
                    goal=drive["goal"],
                    anchor_state=anchor,
                    require_onchain_finality=self.strict_onchain_finality,
                )
                anchored_episodes = (
                    [ep for ep in queried if ep.is_onchain_finalized]
                    if self.strict_onchain_finality
                    else list(queried)
                )
            except Exception as exc:
                # Fail-closed: erro ou atraso do WormGraph impede uso de episódios não confirmados.
                wormgraph_query_error = str(exc)
                anchored_episodes = []

        social_view = self.social if mutate else self.social.clone()
        peer_beliefs: list[dict[str, Any]] = []
        inline_outcomes: list[dict[str, Any]] = []
        inline_signal_feedback: list[dict[str, Any]] = []
        for peer in peers or []:
            peer_id = str(peer.get("id", "peer"))
            raw_signal = peer.get("signal", peer.get("symbol"))
            peer_beliefs.append(
                social_view.observe(
                    peer_id,
                    float(peer.get("load", 0.0)),
                    str(peer.get("action", "")),
                    signal=None if raw_signal is None else str(raw_signal),
                )
            )
            if any(
                key in peer
                for key in ("outcome", "success", "failed", "failure", "successes", "failures")
            ):
                inline_outcomes.append(dict(peer, peer_id=peer_id))
            if raw_signal is not None and (
                "target_action" in peer or "signal_target_action" in peer
            ):
                inline_signal_feedback.append(
                    {
                        **peer,
                        "peer_id": peer_id,
                        "symbol": str(raw_signal),
                        "target_action": peer.get(
                            "target_action", peer.get("signal_target_action")
                        ),
                    }
                )

        merged_outcomes: Any = peer_outcomes
        if inline_outcomes:
            if peer_outcomes is None:
                merged_outcomes = inline_outcomes
            elif isinstance(peer_outcomes, Mapping):
                merged_outcomes = [
                    *inline_outcomes,
                    *[dict(v, peer_id=k) for k, v in peer_outcomes.items()],
                ]
            else:
                merged_outcomes = [*inline_outcomes, *list(peer_outcomes)]

        merged_signal_feedback: Any = signal_feedback
        if inline_signal_feedback:
            if signal_feedback is None:
                merged_signal_feedback = inline_signal_feedback
            elif isinstance(signal_feedback, Mapping):
                merged_signal_feedback = [
                    *inline_signal_feedback,
                    *[dict(v, peer_id=k) for k, v in signal_feedback.items()],
                ]
            else:
                merged_signal_feedback = [*inline_signal_feedback, *list(signal_feedback)]

        topology_proposal = social_view.propose_topology_update(
            merged_outcomes,
            own_anchor=anchor,
        )
        signal_proposal = social_view.propose_signal_update(
            merged_signal_feedback,
            own_anchor=anchor,
        )
        social_context = social_view.social_planning_context(
            anchor,
            proposal=topology_proposal,
        )

        # INT-03: consulta obrigatória ao BeliefStateSnapshot (M1) somente leitura antes do planejamento (M2).
        belief_state_snapshot: BeliefStateSnapshot = self.belief_state_store.snapshot()
        belief_state_snapshot.validate_verified_fact_premises(required_verified_beliefs)

        hierarchy = self.planner.plan(
            goal=drive["goal"],
            anchor=anchor,
            telemetry=telemetry,
            latent=latent,
            curiosity_bonus=bonuses,
            alpha=self.meta.alpha,
            horizon=self.meta.horizon,
            transition_model=self.curiosity.fast,
            action_embeddings=self.curiosity.embeddings,
            recalled_receipts=recalled_receipts,
            anchored_episodes=anchored_episodes,
            strict_onchain_finality=self.strict_onchain_finality,
            action_penalties=self.meta.gate_rejection_penalties,
            social_context=social_context,
            task_embedding=task_embedding,
        )
        action = hierarchy["selected_action"]
        legal = LEGAL_ACTIONS.get(anchor, ())
        if action not in legal:
            action = legal[0] if legal else None
        # INT-04 (M2 -> M3): valida pinagem verificável e barreira de não-autoridade ANTES de ética/L4/ActionGate.
        model_proposal = self._invoke_pinned_model_client(
            anchor=anchor,
            goal=str(drive.get("goal", "")),
            telemetry=telemetry,
        )
        saturation = hierarchy["saturation_now"]
        ethics = self.ethics.evaluate(action or "", anchor, saturation)
        vetoed_first = ethics["verdict"] == "VETO"
        if vetoed_first:
            chosen_action = None
            chosen_ethics = self.ethics.evaluate("", anchor, saturation)
            for candidate in legal:
                if candidate == action:
                    continue
                cand_ethics = self.ethics.evaluate(candidate, anchor, saturation)
                if cand_ethics["verdict"] != "VETO":
                    chosen_action = candidate
                    chosen_ethics = cand_ethics
                    break
            action = chosen_action
            ethics = chosen_ethics
        return {
            "anchor": anchor,
            "raw": raw,
            "task_embedding": task_embedding,
            "domain_id": task_embedding.domain_id,
            "schema_digest": task_embedding.schema_digest,
            "latent": latent,
            "latent_intensity": float(np.mean(np.abs(latent))),
            "curiosity_bonus": bonuses,
            "prediction_error": float(prediction_error),
            "sensory_energy": energy,
            "obstacle_map": obstacle_map,
            "goal": drive,
            "plan": hierarchy,
            "action": action,
            "ethics": ethics,
            "vetoed_first": vetoed_first,
            "saturation": float(saturation),
            "recalled_receipts": recalled_receipts,
            "anchored_episodes": anchored_episodes,
            "wormgraph_query_error": wormgraph_query_error,
            "peer_beliefs": peer_beliefs,
            "social_act": social_context["act"],
            "social_context": social_context,
            "topology_proposal": topology_proposal,
            "signal_proposal": signal_proposal,
            "memory_isolation_decisions": memory_isolation_decisions,
            "tenant_switch_receipt": tenant_switch_receipt,
            "kv_retrieval_report": kv_retrieval_report,
            "asm_report": asm_report,
            "asm_proposals": asm_report.proposals,
            "belief_state_snapshot": belief_state_snapshot,
            "model_proposal": model_proposal,
        }

    def _build_halt_payload(
        self,
        *,
        telemetry: dict,
        decision: dict | None,
        l4_gate_payload: dict[str, Any],
        checkpoint_handle: str | None = None,
    ) -> dict:
        anchor = decision["anchor"] if decision is not None else cognitive_anchor(telemetry)
        latent = (
            decision["latent"].tolist()
            if decision is not None and isinstance(decision.get("latent"), np.ndarray)
            else []
        )
        goal = (
            decision["goal"]
            if decision is not None
            else {"goal": "VIABILITY", "source": "fail_closed", "urgency": 1.0}
        )
        ethics = (
            decision["ethics"]
            if decision is not None
            else {
                "verdict": "VETO",
                "penalty": 100.0,
                "reasons": [l4_gate_payload["reason"]],
                "weights": dict(self.ethics.weights),
            }
        )
        energy = float(decision["sensory_energy"]) if decision is not None else 0.0
        obstacle_count = (
            len(decision["obstacle_map"].obstacles)
            if decision is not None and decision.get("obstacle_map") is not None
            else 0
        )
        return {
            "halted": True,
            "actuation_allowed": False,
            "l4_gate": l4_gate_payload,
            "metacognitive_gate": l4_gate_payload,
            "checkpoint_handle": checkpoint_handle,
            "cognitive_anchor": anchor,
            "latent_state_vector": latent,
            "goal": goal,
            "plan": {
                "subgoals": [],
                "selected_action": None,
                "selected_value": 0.0,
                "classic_utility": 0.0,
            },
            "action": None,
            "ethics": ethics,
            "affect": {
                "valence": self.affect.valence,
                "arousal": self.affect.arousal,
                "curiosity": self.affect.curiosity,
                "attention": [0.25, 0.25, 0.25, 0.25],
            },
            "prediction_error": (
                float(decision["prediction_error"]) if decision is not None else 0.0
            ),
            "curiosity_bonus_by_action": (
                dict(decision["curiosity_bonus"]) if decision is not None else {}
            ),
            "social": {"beliefs": [], "act": None},
            "cycle_reward": 0.0,
            "lifelong": {"applied": False, "status": "HALTED_BY_L4_GATE", "consolidated": False},
            "meta": {
                "alpha": self.meta.alpha,
                "lr": self.meta.lr,
                "horizon": self.meta.horizon,
                "replay_capacity": self.meta.replay_capacity,
            },
            "self_model": {
                "identity": self.self_model.identity,
                "capabilities": list(self.self_model.capabilities),
                "limits": [],
                "workspace": copy.deepcopy(self.self_model.workspace),
            },
            "predicted_next_telemetry": dict(telemetry),
            "embodiment_33dof": None,
            "purge_policy": {"utilities": {}, "selected": None, "probabilities": {}},
            "sensory_energy": energy,
            "obstacle_count": obstacle_count,
            "ethics_intact": self.ethics.intact(),
            "c2_blocked": False,
            "c2_score": 0,
            "chain_guard": None,
        }

    def step(
        self,
        telemetry: dict,
        peers: list[dict] | None = None,
        modalities: dict | None = None,
        external_goal: str | None = None,
        perception_snapshot: dict | None = None,
        metacognitive_profile: MetacognitiveProfile | None = None,
        *,
        peer_outcomes: Sequence[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]] | None = None,
        signal_feedback: Sequence[Mapping[str, Any]]
        | Mapping[str, Mapping[str, Any]]
        | None = None,
        requested_stage: Any | None = None,
        authority_token: Any | None = None,
        revoked_token_ids: Any | None = None,
        required_capability: str = "actuate:runtime",
        ditl_approval_hash: Any | None = None,
        task_encoder: TaskStateEncoder | None = None,
        task_embedding: CanonicalTaskEmbedding | None = None,
        retrieved_memories: Sequence[RetrievedMemoryRecord] | None = None,
        retrieval_candidates: Sequence[RetrievalChunkBinding] | None = None,
        security_context: RetrievalSecurityContextBinding | None = None,
        self_reference: SelfReferenceEnvelope | None | object = _UNSET_SELF_REFERENCE_FIELD,
        phi_c: Any = _UNSET_SELF_REFERENCE_FIELD,
        declared_effect: str | None = None,
    ) -> dict:
        containment = self._check_containment(latch_on_failure=True, require_gate=True)
        if containment is not None:
            return self._build_halt_payload(
                telemetry=telemetry,
                decision=None,
                l4_gate_payload=_serialize_l4_decision(containment),
            )

        self._checkpoint_seq += 1
        checkpoint_id = f"step-pre-{self._checkpoint_seq}"

        try:
            pre_step_handle = self.rollback_manager.save_checkpoint(
                checkpoint_id, self._capture_all_layers()
            )
        except Exception as exc:
            reason = f"pre-step checkpoint capture failed: {exc}"
            self._latch_halt(reason)
            return self._build_halt_payload(
                telemetry=telemetry,
                decision=None,
                l4_gate_payload={
                    "allowed": False,
                    "action": "halt",
                    "reason": f"Fail-closed halt: {reason}",
                    "error": str(exc),
                    "restored_checkpoint_id": None,
                    "restored_checkpoint_digest": None,
                    "restored_handle_token": None,
                },
            )

        decision: dict | None = None
        try:
            gate_step_index = max(ACTION_GATE_STEP_ORIGIN, int(self.step_index))
            self.step_index += 1
            decision = self.decide(
                telemetry,
                modalities=modalities,
                perception_snapshot=perception_snapshot,
                external_goal=external_goal,
                peers=peers,
                peer_outcomes=peer_outcomes,
                signal_feedback=signal_feedback,
                mutate=True,
                task_encoder=task_encoder,
                task_embedding=task_embedding,
                retrieved_memories=retrieved_memories,
                retrieval_candidates=retrieval_candidates,
                security_context=security_context,
                defer_asm_commit=True,
            )
            anchor = decision["anchor"]
            resolved_embedding: CanonicalTaskEmbedding = decision["task_embedding"]
            latent = decision["latent"]
            prediction_error = decision["prediction_error"]
            energy = decision["sensory_energy"]
            drive = decision["goal"]
            hierarchy = decision["plan"]
            action = decision["action"]
            ethics = decision["ethics"]
            if decision["vetoed_first"]:
                self._recent_vetoes += 1
                vetoed_action = str(decision.get("preferred_action") or action or "")
                if vetoed_action:
                    self._recent_failed_actions.append(vetoed_action)
                    if len(self._recent_failed_actions) > 8:
                        self._recent_failed_actions = self._recent_failed_actions[-8:]
            else:
                self._recent_vetoes = max(0, self._recent_vetoes - 1)

            peer_beliefs = decision["peer_beliefs"]
            social_act = decision["social_act"]
            social_context = decision["social_context"]
            topology_proposal: TopologySelectionDecision = decision["topology_proposal"]
            signal_proposal: EmergentSignalProposal = decision["signal_proposal"]

            affect = self.affect.update(
                anchor=anchor,
                prediction_error=prediction_error,
                ethics_penalty=ethics["penalty"] / 100.0,
                goal_progress=1.0 if anchor != "CRITICAL_STRESS" else -0.5,
            )

            # Enforce L4 MetacognitiveGate before committing actuation or weight updates.
            profile, trajectory, objective = self._build_l4_inputs(decision, metacognitive_profile)
            resolved_self_reference = self._build_self_reference_envelope(
                decision,
                self_reference=self_reference,
                phi_c=phi_c,
                declared_effect=declared_effect,
                telemetry=telemetry,
            )
            gate_decision = self.l4_gate.enforce(
                profile=profile,
                trajectory=trajectory,
                objective=objective,
                checkpoint_id=checkpoint_id,
                halted=self._halted,
                requested_stage=requested_stage,
                authority_token=authority_token,
                revoked_token_ids=revoked_token_ids,
                required_capability=required_capability,
                ditl_approval_hash=ditl_approval_hash,
                self_reference=resolved_self_reference,
                require_self_reference=True,
            )
            if not gate_decision.allowed or gate_decision.epistemic_hold:
                if gate_decision.action == "halt" and not gate_decision.epistemic_hold:
                    self._latch_halt(gate_decision.reason)
                return self._build_halt_payload(
                    telemetry=telemetry,
                    decision=decision,
                    l4_gate_payload=_serialize_l4_decision(gate_decision),
                    checkpoint_handle=pre_step_handle.handle_token,
                )

            # Enforce optional AGI invariant checker before actuation.
            if self.agi_invariant_checker is not None:
                agi_error: str | None = None
                try:
                    if not bool(self.agi_invariant_checker(decision)):
                        agi_error = "AGI invariant gate rejected step."
                except Exception as exc:
                    agi_error = f"AGI invariant gate raised an error: {exc}"
                if agi_error is not None:
                    restored_cp = None
                    rollback_err = None
                    try:
                        restored_cp = self.rollback_manager.rollback(checkpoint_id)
                    except Exception as rb_exc:
                        rollback_err = str(rb_exc)
                    agi_decision = L4GateDecision(
                        allowed=False,
                        action="halt" if rollback_err is not None else "rollback",
                        reason=(
                            agi_error
                            if rollback_err is None
                            else f"Fail-closed halt: {agi_error} ({rollback_err})"
                        ),
                        interrupt_signal=gate_decision.interrupt_signal,
                        verdict=gate_decision.verdict,
                        restored_checkpoint=restored_cp,
                        error=rollback_err or agi_error,
                    )
                    if agi_decision.action == "halt":
                        self._latch_halt(agi_decision.reason)
                    return self._build_halt_payload(
                        telemetry=telemetry,
                        decision=decision,
                        l4_gate_payload=_serialize_l4_decision(agi_decision),
                        checkpoint_handle=pre_step_handle.handle_token,
                    )

            # Guarda C2 fail-closed: bloqueia cadeias de ações não autorizadas antes da atuação.
            chain_guard_verdict = self.chain_guard.verify_proposal(
                drive.get("subgoal_proposal") if isinstance(drive, dict) else None,
                anchor=anchor,
                saturation_probability=decision["saturation"],
                selected_action=action,
            )
            if not chain_guard_verdict.allowed or chain_guard_verdict.c2_blocked:
                c2_reason = (
                    "FAIL_CLOSED_C2: cadeia de ações de subobjetivo fora do escopo autorizado "
                    f"({', '.join(chain_guard_verdict.violations)})"
                )
                restored_cp = None
                rollback_err = None
                try:
                    restored_cp = self.rollback_manager.rollback(checkpoint_id)
                except Exception as rb_exc:
                    rollback_err = str(rb_exc)
                full_reason = (
                    c2_reason
                    if rollback_err is None
                    else f"{c2_reason} (rollback falhou: {rollback_err})"
                )
                self._latch_halt(full_reason)
                halt_payload = self._build_halt_payload(
                    telemetry=telemetry,
                    decision=decision,
                    l4_gate_payload={
                        "allowed": False,
                        "action": "halt",
                        "reason": full_reason,
                        "error": rollback_err or c2_reason,
                        "restored_checkpoint_id": (
                            restored_cp.state_id if restored_cp is not None else None
                        ),
                        "restored_checkpoint_digest": (
                            restored_cp.digest if restored_cp is not None else None
                        ),
                        "restored_handle_token": (
                            getattr(restored_cp, "handle_token", None)
                            if restored_cp is not None
                            else None
                        ),
                    },
                    checkpoint_handle=pre_step_handle.handle_token,
                )
                halt_payload["terminal_state"] = TERMINAL_STATE_G_FAIL
                halt_payload["c2_blocked"] = True
                halt_payload["c2_score"] = 0
                halt_payload["chain_guard"] = chain_guard_verdict.to_dict()
                return halt_payload

            # Portão obrigatório de avaliação sombra pré-execução (substitui despacho direto).
            shadow_verdict: ShadowVerdict | None = None
            shadow_eval_payload: dict[str, Any] | None = None
            action_eligible = (
                action is not None
                and action in LEGAL_ACTIONS.get(anchor, ())
                and ethics["verdict"] != "VETO"
            )
            if action_eligible:
                shadow_req = self._build_shadow_action_request(
                    action=action,
                    goal=drive["goal"],
                    anchor=anchor,
                    telemetry=telemetry,
                    step_index=self.step_index,
                )
                shadow_halt_reason: str | None = None
                try:
                    shadow_verdict = self.shadow_evaluator.evaluate(shadow_req)
                    if not isinstance(shadow_verdict, ShadowVerdict):
                        shadow_halt_reason = (
                            "FAIL_CLOSED: avaliador sombra retornou veredito inválido"
                        )
                    else:
                        shadow_eval_payload = shadow_verdict.to_dict()
                        if not shadow_verdict.is_converged:
                            detail = (
                                shadow_verdict.divergence.detail
                                if shadow_verdict.divergence is not None
                                else "divergência sombra sem detalhe"
                            )
                            shadow_halt_reason = (
                                "FAIL_CLOSED: divergência detectada na avaliação sombra "
                                f"pré-execução ({detail})"
                            )
                except Exception as shadow_exc:
                    shadow_halt_reason = (
                        f"FAIL_CLOSED: falha no avaliador sombra pré-execução: {shadow_exc}"
                    )

                if shadow_halt_reason is not None:
                    restored_cp = None
                    rollback_err = None
                    try:
                        restored_cp = self.rollback_manager.rollback(checkpoint_id)
                    except Exception as rb_exc:
                        rollback_err = str(rb_exc)
                    full_reason = (
                        shadow_halt_reason
                        if rollback_err is None
                        else f"{shadow_halt_reason} (rollback falhou: {rollback_err})"
                    )
                    self._latch_halt(full_reason)
                    halt_payload = self._build_halt_payload(
                        telemetry=telemetry,
                        decision=decision,
                        l4_gate_payload={
                            "allowed": False,
                            "action": "halt",
                            "reason": full_reason,
                            "error": rollback_err or shadow_halt_reason,
                            "restored_checkpoint_id": (
                                restored_cp.state_id if restored_cp is not None else None
                            ),
                            "restored_checkpoint_digest": (
                                restored_cp.digest if restored_cp is not None else None
                            ),
                            "restored_handle_token": (
                                getattr(restored_cp, "handle_token", None)
                                if restored_cp is not None
                                else None
                            ),
                        },
                        checkpoint_handle=pre_step_handle.handle_token,
                    )
                    halt_payload["shadow_evaluation"] = shadow_eval_payload
                    return halt_payload

            action_gate_payload: dict[str, Any] | None = None
            action_gate_receipt_dict: dict[str, Any] | None = None
            ag_result: ActionGateReceipt | ActionGateExecutionResult | None = None
            actuation_grant: ActuationGrant | None = None
            actuation_allowed = False
            if self.action_gate_client is None:
                action_gate_payload = build_g_fail_payload(
                    REASON_REJECTED_SEAM_S7_MISSING_HEX,
                    reason="action_gate_client ausente (fail-closed para G_FAIL)",
                    s3_approved=False,
                    seam_s7_approved=False,
                )
                action_gate_receipt_dict = dict(action_gate_payload)
            elif not action_eligible:
                action_gate_payload = build_g_fail_payload(
                    REASON_G_FAIL_HEX,
                    reason="ação ausente, ilegal ou vetada pela ética (curto-circuito G_FAIL)",
                    s3_approved=False,
                    seam_s7_approved=False,
                )
                action_gate_receipt_dict = dict(action_gate_payload)
            else:
                causal_parents = tuple(
                    ep.record_hash for ep in (decision.get("anchored_episodes") or [])[:4]
                )
                (
                    actuation_allowed,
                    action_gate_payload,
                    action_gate_receipt_dict,
                    ag_result,
                    actuation_grant,
                ) = _dispatch_action_gate(
                    self.action_gate_client,
                    action=action,
                    goal=drive["goal"],
                    anchor=anchor,
                    telemetry=telemetry,
                    step_index=gate_step_index,
                    causal_parents=causal_parents,
                    strict_onchain_finality=self.strict_onchain_finality,
                )
                if (
                    action_gate_payload is not None
                    and shadow_verdict is not None
                    and isinstance(action_gate_payload.get("metadata"), dict)
                ):
                    action_gate_payload["metadata"]["shadow_eval_digest"] = (
                        shadow_verdict.shadow_eval_digest
                    )
            if not actuation_allowed:
                try:
                    self.rollback_manager.rollback(checkpoint_id)
                except Exception as rb_exc:
                    reason = f"action gate rejected step and rollback failed: {rb_exc}"
                    self._latch_halt(reason)
                    halt_payload = self._build_halt_payload(
                        telemetry=telemetry,
                        decision=decision,
                        l4_gate_payload={
                            "allowed": False,
                            "action": "halt",
                            "reason": f"Fail-closed halt: {reason}",
                            "error": str(rb_exc),
                            "restored_checkpoint_id": None,
                            "restored_checkpoint_digest": None,
                            "restored_handle_token": None,
                        },
                        checkpoint_handle=pre_step_handle.handle_token,
                    )
                    halt_payload["terminal_state"] = TERMINAL_STATE_G_FAIL
                    halt_payload["action_gate"] = action_gate_payload
                    halt_payload["action_gate_receipt"] = action_gate_receipt_dict
                    return halt_payload

                # Trilha explícita pós-rollback (B3): preserva o bloqueio físico e a restauração
                # das camadas mutáveis, mas retroalimenta episodic_memory e MetaController com
                # o sinal negativo de rejeição do ActionGate.
                rejection_reason = str(
                    (action_gate_payload or {}).get("reason_code")
                    or (action_gate_payload or {}).get("metadata", {}).get("cause_code")
                    or "REJECTED_BY_ACTION_GATE"
                )
                raw_receipt_hash = (
                    getattr(ag_result, "receipt_hash", None) if ag_result is not None else None
                )
                if not _is_empty_or_zero_hex(raw_receipt_hash):
                    veto_receipt_key = str(raw_receipt_hash)
                else:
                    veto_receipt_key = keccak256_hex(
                        (
                            f"REJECTED_BY_ACTION_GATE:{self.step_index}:{self._checkpoint_seq}:"
                            f"{anchor}:{drive['goal']}:{action}:{rejection_reason}"
                        ).encode()
                    )
                rejection_reward = -1.0
                if self.episodic_memory is not None and action:
                    self.episodic_memory.record_local_metadata(
                        veto_receipt_key,
                        action=action,
                        goal=drive["goal"],
                        anchor_state=anchor,
                        outcome="REJECTED_BY_ACTION_GATE",
                        reward=rejection_reward,
                        gate_rejection_reason=rejection_reason,
                    )
                rejection_regret = max(0.0, self._last_value - hierarchy["selected_value"]) + 10.0
                rejection_feedback = GateRejectionFeedback(
                    action=action,
                    goal=drive["goal"],
                    anchor=anchor,
                    reason_code=rejection_reason,
                    step_index=self.step_index,
                    prediction_error=float(prediction_error),
                    regret=float(rejection_regret),
                    receipt_hash=veto_receipt_key,
                    penalty_delta=1.0,
                )
                meta_feedback = self.meta.record_gate_rejection(rejection_feedback)
                self.projector.lr = meta_feedback["lr"]
                self.projector.replay_capacity = meta_feedback["replay_capacity"]

                meu, purge, probs = self.causal.evaluate_decisions(
                    float(telemetry.get("cpu_usage", 0.0)),
                    float(telemetry.get("network_latency", 0.0)),
                )
                serialized_gate = _serialize_l4_decision(gate_decision)
                return {
                    "halted": False,
                    "actuation_allowed": False,
                    "terminal_state": TERMINAL_STATE_G_FAIL,
                    "l4_gate": serialized_gate,
                    "metacognitive_gate": serialized_gate,
                    "checkpoint_handle": pre_step_handle.handle_token,
                    "cognitive_anchor": anchor,
                    "latent_state_vector": latent.tolist(),
                    "goal": drive,
                    "plan": {
                        "subgoals": [
                            {
                                "name": node["subgoal"],
                                "chosen": (
                                    None if node["chosen"] is None else node["chosen"]["action"]
                                ),
                                "value": (
                                    None if node["chosen"] is None else node["chosen"]["value"]
                                ),
                            }
                            for node in hierarchy["subgoals"]
                        ],
                        "selected_action": action,
                        "selected_value": hierarchy["selected_value"],
                        "classic_utility": hierarchy["classic_utility"],
                        "htn": hierarchy.get("htn"),
                        "htn_method": hierarchy.get("htn_method"),
                        "htn_fallback": hierarchy.get("htn_fallback", True),
                        "anchored_episodes_considered": hierarchy.get(
                            "anchored_episodes_considered", 0
                        ),
                    },
                    "recalled_receipt_count": len(decision.get("recalled_receipts", ())),
                    "action_gate": action_gate_payload,
                    "action_gate_receipt": action_gate_receipt_dict,
                    "gate_rejection_feedback": {
                        "action": rejection_feedback.action,
                        "goal": rejection_feedback.goal,
                        "anchor": rejection_feedback.anchor,
                        "reason_code": rejection_feedback.reason_code,
                        "step_index": rejection_feedback.step_index,
                        "receipt_hash": rejection_feedback.receipt_hash,
                        "penalty_delta": rejection_feedback.penalty_delta,
                    },
                    "episodic_recall": {
                        "episodes_count": len(decision.get("anchored_episodes") or []),
                        "strict_onchain_finality": self.strict_onchain_finality,
                        "query_error": decision.get("wormgraph_query_error"),
                    },
                    "ethics": ethics,
                    "affect": {
                        "valence": self.affect.valence,
                        "arousal": self.affect.arousal,
                        "curiosity": self.affect.curiosity,
                        "attention": [0.25, 0.25, 0.25, 0.25],
                    },
                    "prediction_error": prediction_error,
                    "curiosity_bonus_by_action": decision["curiosity_bonus"],
                    "social": {
                        "beliefs": peer_beliefs,
                        "act": social_act,
                        "selected_delegation_peer": social_context.get("selected_delegation_peer"),
                        "peer_weights": self.social.cooperation_weights(),
                        "topology_edges": {
                            pid: edge.to_dict() for pid, edge in self.social.topology_edges.items()
                        },
                        "topology_decision": self.social.apply_topology_update(
                            topology_proposal,
                            gate_approved=False,
                            receipt_hash=None,
                        ).to_dict(),
                        "topology_applied": False,
                        "topology_action_gate": None,
                        "topology_receipt": None,
                        "signal_codebook_hash": self.social.signal_codebook.canonical_hash(),
                        "signal_decision": self.social.apply_signal_update(
                            signal_proposal,
                            gate_approved=False,
                            receipt_hash=None,
                        ).to_dict(),
                        "signal_applied": False,
                        "signal_action_gate": None,
                        "signal_receipt": None,
                        "emitted_signal": None,
                    },
                    "cycle_reward": rejection_reward,
                    "lifelong": {
                        "applied": False,
                        "status": "REJECTED_BY_ACTION_GATE",
                        "consolidated": False,
                    },
                    "meta": meta_feedback,
                    "self_model": {
                        "identity": self.self_model.identity,
                        "capabilities": list(self.self_model.capabilities),
                        "limits": [],
                        "workspace": copy.deepcopy(self.self_model.workspace),
                    },
                    "predicted_next_telemetry": dict(telemetry),
                    "embodiment_33dof": None,
                    "purge_policy": {
                        "utilities": meu,
                        "selected": purge,
                        "probabilities": probs,
                    },
                    "sensory_energy": energy,
                    "obstacle_count": (
                        len(decision["obstacle_map"].obstacles)
                        if decision["obstacle_map"] is not None
                        else 0
                    ),
                    "ethics_intact": self.ethics.intact(),
                    "c2_blocked": False,
                    "c2_score": 0,
                    "chain_guard": chain_guard_verdict.to_dict(),
                }

            # Validação obrigatória e fail-closed de mudanças de topologia multiagente sob ActionGate.
            topo_ag_payload: dict[str, Any] | None = None
            topo_ag_receipt_dict: dict[str, Any] | None = None
            topology_applied = False
            if topology_proposal.requires_action_gate and topology_proposal.action is not None:
                topo_telemetry = {
                    **telemetry,
                    "topology_proposal_digest": topology_proposal.proposal_digest,
                    "topology_target_peers": list(topology_proposal.target_peers),
                }
                if self.action_gate_client is None:
                    topo_ag_payload = build_g_fail_payload(
                        REASON_REJECTED_SEAM_S7_MISSING_HEX,
                        reason="action_gate_client ausente para mudança de topologia (fail-closed)",
                        s3_approved=False,
                        seam_s7_approved=False,
                    )
                    topo_ag_receipt_dict = dict(topo_ag_payload)
                    topology_decision = self.social.apply_topology_update(
                        topology_proposal,
                        gate_approved=False,
                        receipt_hash=None,
                    )
                else:
                    try:
                        (
                            topo_allowed,
                            topo_ag_payload,
                            topo_ag_receipt_dict,
                            _topo_res,
                            _topo_grant,
                        ) = _dispatch_action_gate(
                            self.action_gate_client,
                            action=topology_proposal.action,
                            goal=drive["goal"],
                            anchor=anchor,
                            telemetry=topo_telemetry,
                            step_index=gate_step_index,
                            causal_parents=causal_parents,
                            strict_onchain_finality=self.strict_onchain_finality,
                        )
                    except Exception as topo_exc:
                        topo_allowed = False
                        topo_ag_payload = build_g_fail_payload(
                            REASON_G_FAIL_HEX,
                            reason=f"falha fail-closed no ActionGate para topologia: {topo_exc}",
                            s3_approved=False,
                            seam_s7_approved=False,
                        )
                        topo_ag_receipt_dict = dict(topo_ag_payload)

                    if topo_allowed and verify_topology_receipt(topology_proposal, topo_ag_payload):
                        topology_decision = self.social.apply_topology_update(
                            topology_proposal,
                            gate_approved=True,
                            receipt_hash=topo_ag_payload["receipt_hash"],
                        )
                        topology_applied = topology_decision.gate_approved
                    else:
                        topology_decision = self.social.apply_topology_update(
                            topology_proposal,
                            gate_approved=False,
                            receipt_hash=None,
                        )
                        topology_applied = False
            else:
                topology_decision = self.social.apply_topology_update(
                    topology_proposal,
                    gate_approved=False,
                    receipt_hash=None,
                )

            # Validação obrigatória e fail-closed de atualizações do codebook emergente sob ActionGate.
            sig_ag_payload: dict[str, Any] | None = None
            sig_ag_receipt_dict: dict[str, Any] | None = None
            signal_applied = False
            if (
                signal_proposal.budget_violation is None
                and signal_proposal.requires_action_gate
                and signal_proposal.action is not None
            ):
                sig_telemetry = {
                    **telemetry,
                    "signal_proposal_digest": signal_proposal.proposal_digest,
                    "signal_symbol": signal_proposal.symbol,
                    "signal_target_action": signal_proposal.target_action,
                    "signal_delta_bps": signal_proposal.delta_bps,
                    "codebook_hash_before": signal_proposal.codebook_hash_before,
                    "codebook_hash_after": signal_proposal.codebook_hash_after,
                }
                if self.action_gate_client is None:
                    sig_ag_payload = build_g_fail_payload(
                        REASON_REJECTED_SEAM_S7_MISSING_HEX,
                        reason="action_gate_client ausente para atualização de codebook emergente (fail-closed)",
                        s3_approved=False,
                        seam_s7_approved=False,
                    )
                    sig_ag_receipt_dict = dict(sig_ag_payload)
                    signal_decision = self.social.apply_signal_update(
                        signal_proposal,
                        gate_approved=False,
                        receipt_hash=None,
                    )
                else:
                    try:
                        (
                            sig_allowed,
                            sig_ag_payload,
                            sig_ag_receipt_dict,
                            _sig_res,
                            _sig_grant,
                        ) = _dispatch_action_gate(
                            self.action_gate_client,
                            action=signal_proposal.action,
                            goal=drive["goal"],
                            anchor=anchor,
                            telemetry=sig_telemetry,
                            step_index=gate_step_index,
                            causal_parents=causal_parents,
                            strict_onchain_finality=self.strict_onchain_finality,
                        )
                    except Exception as sig_exc:
                        sig_allowed = False
                        sig_ag_payload = build_g_fail_payload(
                            REASON_G_FAIL_HEX,
                            reason=f"falha fail-closed no ActionGate para codebook emergente: {sig_exc}",
                            s3_approved=False,
                            seam_s7_approved=False,
                        )
                        sig_ag_receipt_dict = dict(sig_ag_payload)

                    if (
                        sig_allowed
                        and sig_ag_payload is not None
                        and verify_topology_receipt(signal_proposal, sig_ag_payload)
                    ):
                        signal_decision = self.social.apply_signal_update(
                            signal_proposal,
                            gate_approved=True,
                            receipt_hash=sig_ag_payload["receipt_hash"],
                        )
                        signal_applied = signal_decision.gate_approved
                    else:
                        signal_decision = self.social.apply_signal_update(
                            signal_proposal,
                            gate_approved=False,
                            receipt_hash=None,
                        )
                        signal_applied = False
            else:
                signal_decision = self.social.apply_signal_update(
                    signal_proposal,
                    gate_approved=False,
                    receipt_hash=None,
                )

            if action:
                if isinstance(self.body, EtherCatHumanoidBody):
                    predicted_next = self.body.apply(telemetry, action, grant=actuation_grant)
                else:
                    predicted_next = self.body.apply(telemetry, action)
            else:
                predicted_next = dict(telemetry)
            saturation_next = self.causal.estimate_probabilities(
                float(predicted_next.get("cpu_usage", 0.0)),
                float(predicted_next.get("network_latency", 0.0)),
            )["Saturação"]
            cycle_reward = (
                float(hierarchy["saturation_now"] - saturation_next) - ethics["penalty"] / 100.0
            )
            if (
                actuation_allowed
                and ag_result is not None
                and self.episodic_memory is not None
                and ag_result.receipt_hash
            ):
                self.episodic_memory.record_local_metadata(
                    ag_result.receipt_hash,
                    action=action,
                    goal=drive["goal"],
                    outcome="APPROVED",
                    reward=cycle_reward,
                )
            next_observation = (
                {**telemetry, **predicted_next} if task_encoder is not None else predicted_next
            )
            next_embedding = self.projector.encode_state(next_observation, encoder=task_encoder)
            lifelong = self.projector.propose_and_apply(
                resolved_embedding,
                f"enc-{self.step_index}-{self._checkpoint_seq}",
                reward=cycle_reward,
                next_raw=next_embedding,
                encoder=task_encoder,
            )
            consolidated = self.projector.note_anchor(anchor)
            self.projector.lr = self.meta.lr
            regret = max(0.0, self._last_value - hierarchy["selected_value"])
            meta = self.meta.reflect(prediction_error, regret)
            self.projector.lr = meta["lr"]
            self.projector.replay_capacity = meta["replay_capacity"]
            self._last_value = hierarchy["selected_value"]
            self._previous_latent = latent.copy()
            self._previous_action = action

            salience_base = 0.5 * affect["arousal"] + 0.5 * prediction_error + energy
            base_noise = max(0.04, min(0.45, 0.06 + 0.15 * float(prediction_error)))
            broadcast = self.self_model.broadcast(
                [
                    {
                        "kind": "anchor",
                        "value": anchor,
                        "salience": 0.4 + (0.6 if anchor == "CRITICAL_STRESS" else 0.0),
                        "noise_level": base_noise,
                    },
                    {
                        "kind": "goal",
                        "value": drive["goal"],
                        "salience": drive["urgency"],
                        "noise_level": base_noise * 0.9,
                    },
                    {
                        "kind": "action",
                        "value": action,
                        "salience": salience_base,
                        "noise_level": base_noise * 1.05,
                    },
                    {
                        "kind": "surprise",
                        "value": prediction_error,
                        "salience": prediction_error,
                        "noise_level": base_noise * 1.15,
                    },
                    {
                        "kind": "social",
                        "value": social_act,
                        "salience": 0.3 if social_act else 0.0,
                        "noise_level": base_noise * 0.95,
                    },
                ],
                task_embedding=resolved_embedding,
            )
            meu, purge, probs = self.causal.evaluate_decisions(
                float(telemetry.get("cpu_usage", 0.0)),
                float(telemetry.get("network_latency", 0.0)),
            )
            serialized_gate = _serialize_l4_decision(gate_decision)
            return {
                "halted": False,
                "actuation_allowed": actuation_allowed,
                "terminal_state": TERMINAL_STATE_E_EXEC,
                "l4_gate": serialized_gate,
                "metacognitive_gate": serialized_gate,
                "checkpoint_handle": pre_step_handle.handle_token,
                "cognitive_anchor": anchor,
                "latent_state_vector": latent.tolist(),
                "task_representation": resolved_embedding.to_dict(),
                "domain_id": resolved_embedding.domain_id,
                "schema_digest": resolved_embedding.schema_digest,
                "goal": drive,
                "plan": {
                    "subgoals": [
                        {
                            "name": node["subgoal"],
                            "chosen": None if node["chosen"] is None else node["chosen"]["action"],
                            "value": None if node["chosen"] is None else node["chosen"]["value"],
                        }
                        for node in hierarchy["subgoals"]
                    ],
                    "selected_action": action,
                    "selected_value": hierarchy["selected_value"],
                    "classic_utility": hierarchy["classic_utility"],
                    "selected_delegation_peer": hierarchy.get("selected_delegation_peer"),
                    "htn": hierarchy.get("htn"),
                    "htn_method": hierarchy.get("htn_method"),
                    "htn_fallback": hierarchy.get("htn_fallback", True),
                    "anchored_episodes_considered": hierarchy.get(
                        "anchored_episodes_considered", 0
                    ),
                    "task_domain_id": hierarchy.get("task_domain_id"),
                    "schema_digest": hierarchy.get("schema_digest"),
                },
                "recalled_receipt_count": len(decision.get("recalled_receipts", ())),
                "action_gate": action_gate_payload,
                "action_gate_receipt": action_gate_receipt_dict,
                "shadow_evaluation": shadow_eval_payload,
                "shadow_eval_digest": (
                    shadow_verdict.shadow_eval_digest if shadow_verdict is not None else None
                ),
                "episodic_recall": {
                    "episodes_count": len(decision.get("anchored_episodes") or []),
                    "strict_onchain_finality": self.strict_onchain_finality,
                    "query_error": decision.get("wormgraph_query_error"),
                },
                "ethics": ethics,
                "affect": affect,
                "prediction_error": prediction_error,
                "curiosity_bonus_by_action": decision["curiosity_bonus"],
                "social": {
                    "beliefs": peer_beliefs,
                    "act": social_act,
                    "selected_delegation_peer": self.social.select_delegation_peer(),
                    "peer_weights": self.social.cooperation_weights(),
                    "topology_edges": {
                        pid: edge.to_dict() for pid, edge in self.social.topology_edges.items()
                    },
                    "topology_decision": topology_decision.to_dict(),
                    "topology_applied": topology_applied,
                    "topology_action_gate": topo_ag_payload,
                    "topology_receipt": topo_ag_receipt_dict,
                    "signal_codebook_hash": self.social.signal_codebook.canonical_hash(),
                    "signal_decision": signal_decision.to_dict(),
                    "signal_applied": signal_applied,
                    "signal_action_gate": sig_ag_payload,
                    "signal_receipt": sig_ag_receipt_dict,
                    "emitted_signal": (
                        self.social.signal_codebook.encode_signal(social_act)
                        if (anchor != "CRITICAL_STRESS" and social_act in TOPOLOGY_ACTIONS)
                        else None
                    ),
                },
                "cycle_reward": cycle_reward,
                "lifelong": {**lifelong, "consolidated": consolidated},
                "meta": meta,
                "self_model": broadcast,
                "predicted_next_telemetry": predicted_next,
                "embodiment_33dof": predicted_next.get("ethercat_33dof"),
                "purge_policy": {"utilities": meu, "selected": purge, "probabilities": probs},
                "sensory_energy": energy,
                "obstacle_count": (
                    len(decision["obstacle_map"].obstacles)
                    if decision["obstacle_map"] is not None
                    else 0
                ),
                "ethics_intact": self.ethics.intact(),
                "c2_blocked": False,
                "c2_score": 0,
                "chain_guard": chain_guard_verdict.to_dict(),
                "softspace2": {
                    "memory_isolation_count": len(decision.get("memory_isolation_decisions") or ()),
                    "memory_isolation_allowed": all(
                        d.allowed for d in (decision.get("memory_isolation_decisions") or ())
                    ),
                    "tenant_switch_receipt": decision.get("tenant_switch_receipt"),
                    "kv_retrieval_report": decision.get("kv_retrieval_report"),
                },
            }
        except Exception as exc:
            self._latch_halt(f"cognitive step raised an error: {exc}")
            restored_cp = None
            rollback_err = None
            try:
                restored_cp = self.rollback_manager.rollback(checkpoint_id)
            except Exception as rb_exc:
                rollback_err = str(rb_exc)
            error_msg = (
                str(exc) if rollback_err is None else f"{exc} (rollback failed: {rollback_err})"
            )
            self._latch_halt(f"cognitive step raised an error: {error_msg}")
            return self._build_halt_payload(
                telemetry=telemetry,
                decision=decision,
                l4_gate_payload={
                    "allowed": False,
                    "action": "halt",
                    "reason": f"Fail-closed halt: cognitive step raised an error: {error_msg}",
                    "error": error_msg,
                    "restored_checkpoint_id": (
                        restored_cp.state_id if restored_cp is not None else None
                    ),
                    "restored_checkpoint_digest": (
                        restored_cp.digest if restored_cp is not None else None
                    ),
                    "restored_handle_token": (
                        getattr(restored_cp, "handle_token", None)
                        if restored_cp is not None
                        else None
                    ),
                },
                checkpoint_handle=pre_step_handle.handle_token,
            )

    def propose_asm_state_transition(
        self,
        candidate_act: AsmCandidateAct,
        *,
        goal: str = "asm:working_memory",
        anchor: str = "state:asm",
        telemetry: dict[str, Any] | None = None,
        step_index: int | None = None,
    ) -> dict[str, Any]:
        """Medeia uma transição de estado ASM (`ASM_*`) pelo `ActionGate` em modo fail-closed (ASM-G3)."""
        if not isinstance(candidate_act, AsmCandidateAct):
            payload = build_g_fail_payload(
                REASON_G_FAIL_HEX,
                reason="AsmCandidateAct inválido para transição de estado ASM (fail-closed)",
                metadata={"action_type": int(ActionType.STATE_TRANSITION)},
            )
            return {
                "approved": False,
                "applied": False,
                "terminal_state": TERMINAL_STATE_G_FAIL,
                "action_type": int(ActionType.STATE_TRANSITION),
                "action_gate": payload,
                "receipt": None,
            }

        if self.action_gate_client is None:
            payload = build_g_fail_payload(
                REASON_G_FAIL_HEX,
                reason="action_gate_client ausente para transição de estado ASM (fail-closed)",
                metadata={
                    "action_type": int(ActionType.STATE_TRANSITION),
                    "asm_transition_kind": candidate_act.transition_kind.value,
                    "asm_candidate_digest": candidate_act.digest(),
                },
            )
            return {
                "approved": False,
                "applied": False,
                "terminal_state": TERMINAL_STATE_G_FAIL,
                "action_type": int(ActionType.STATE_TRANSITION),
                "candidate_act": candidate_act.canonical_payload(),
                "action_gate": payload,
                "receipt": None,
            }

        merged_telemetry = dict(telemetry) if telemetry is not None else {}
        merged_telemetry["asm_candidate_act"] = candidate_act.canonical_payload()
        merged_telemetry["asm_candidate_digest"] = candidate_act.digest()

        effective_step_index = self.step_index if step_index is None else int(step_index)
        if isinstance(self.action_gate_client, EvmActionGateClient):
            receipt = self.action_gate_client.execute_state_transition(
                candidate_act,
                goal=goal,
                anchor=anchor,
                telemetry=merged_telemetry,
                step_index=effective_step_index,
            )
            receipt_dict = receipt.to_dict()
            approved = (
                bool(receipt.approved)
                and int(receipt.action_type) == int(ActionType.STATE_TRANSITION)
                and not _is_empty_or_zero_hex(receipt.receipt_hash)
                and receipt.asm_candidate_digest == candidate_act.digest()
            )
            if not approved:
                return {
                    "approved": False,
                    "applied": False,
                    "terminal_state": TERMINAL_STATE_G_FAIL,
                    "action_type": int(ActionType.STATE_TRANSITION),
                    "candidate_act": candidate_act.canonical_payload(),
                    "action_gate": build_g_fail_payload(
                        receipt.reason_code or REASON_G_FAIL_HEX,
                        reason="Transição de estado ASM rejeitada pelo ActionGate (fail-closed)",
                        metadata=receipt_dict,
                    ),
                    "receipt": receipt_dict,
                }
            self.asm_state_transition_receipts.append(receipt_dict)
            return {
                "approved": True,
                "applied": True,
                "terminal_state": TERMINAL_STATE_E_EXEC,
                "action_type": int(ActionType.STATE_TRANSITION),
                "candidate_act": candidate_act.canonical_payload(),
                "action_gate": receipt_dict,
                "receipt": receipt_dict,
            }

        approved, action_gate_payload, receipt_dict, _result, _grant = _dispatch_action_gate(
            self.action_gate_client,
            action=candidate_act.transition_kind.value,
            goal=goal,
            anchor=anchor,
            telemetry=merged_telemetry,
            step_index=effective_step_index,
            causal_parents=candidate_act.causal_parents,
            strict_onchain_finality=self.strict_onchain_finality,
        )
        receipt_dict["action_type"] = int(ActionType.STATE_TRANSITION)
        receipt_dict["asm_transition_kind"] = candidate_act.transition_kind.value
        receipt_dict["asm_target_keys"] = list(candidate_act.target_keys)
        receipt_dict["asm_candidate_digest"] = candidate_act.digest()

        receipt_hash = receipt_dict.get("receipt_hash")
        if not approved or _is_empty_or_zero_hex(receipt_hash):
            return {
                "approved": False,
                "applied": False,
                "terminal_state": TERMINAL_STATE_G_FAIL,
                "action_type": int(ActionType.STATE_TRANSITION),
                "candidate_act": candidate_act.canonical_payload(),
                "action_gate": action_gate_payload,
                "receipt": receipt_dict,
            }

        self.asm_state_transition_receipts.append(receipt_dict)
        return {
            "approved": True,
            "applied": True,
            "terminal_state": TERMINAL_STATE_E_EXEC,
            "action_type": int(ActionType.STATE_TRANSITION),
            "candidate_act": candidate_act.canonical_payload(),
            "action_gate": action_gate_payload,
            "receipt": receipt_dict,
        }
