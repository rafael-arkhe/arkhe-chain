from __future__ import annotations

import hmac
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from typing import Any

from ..teleology.constraint_engine import VerificationOutcome
from ..teleology.evaluator import TrajectoryEvaluator, TrajectoryRiskReport, Verdict
from .graduated_response import (
    AuthorityKeyRegistry,
    AuthorityToken,
    AuthorityTokenError,
    DitlApprovalEnvelope,
    DitlReplayRegistry,
    GraduatedResponse,
    GraduatedStage,
    ProvisionalPermissionState,
    ProvisionalPermissionToken,
    StageJumpError,
)
from .interrupt import InterruptAuthority, InterruptSignal, MetacognitiveProfile
from .rollback import Checkpoint, CheckpointHandle, RollbackManager

_VALID_SUGGESTED_ACTIONS = frozenset({"continue", "rollback", "halt", "epistemic_hold"})
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_MIN_LINEAGE_HEX_LEN = 8
MAX_SELF_REFERENCE_DEPTH = 8


class SelfReferenceViolationError(ValueError):
    """Erro tipado fail-closed para violações do contrato `SelfReferenceEnvelope`."""


def _parse_lineage_entry(entry: Any) -> tuple[str, str] | None:
    """Extrai `(instance_id, hex_hash)` de uma entrada estrita `<instance_id>:<hex_hash>` em O(1)."""
    if not isinstance(entry, str) or not entry or entry != entry.strip():
        return None
    instance_id, sep, hex_hash = entry.partition(":")
    if not sep or not instance_id or any(ch.isspace() for ch in instance_id):
        return None
    if not hex_hash or ":" in hex_hash or any(ch.isspace() for ch in hex_hash):
        return None
    raw_hex = hex_hash[2:] if hex_hash.startswith(("0x", "0X")) else hex_hash
    if len(raw_hex) < _MIN_LINEAGE_HEX_LEN or not all(ch in _HEX_DIGITS for ch in raw_hex):
        return None
    return instance_id, hex_hash


def _load_canonical_constitution_anchor() -> Any:
    """Carrega a âncora constitucional canônica `CONSTITUTION-v1.json`.

    Delega diretamente para `Camada0ConstitutionAnchor.load_canonical()`, que mantém
    cache indexado por `(resolved_path, mtime_ns, size)` com invalidação automática.
    """
    from ..operational_governance import Camada0ConstitutionAnchor

    return Camada0ConstitutionAnchor.load_canonical()


@dataclass(frozen=True)
class SelfReferenceEnvelope:
    """Contrato tipado de auto-referência entre instâncias para o `MetacognitiveGate`.

    Carrega a profundidade de recursão (`recursion_depth`), a trilha de hashes de
    linhagem no formato estrito `<instance_id>:<hex_hash>` (`lineage_hashes`),
    o índice de coerência constitucional (`phi_c`), o efeito declarado
    (`declared_effect`), o digest do recibo constitucional
    (`constitutional_receipt_digest`), o hash da âncora Camada 0
    (`constitution_sha256`) e o escopo alvo (`target_scope`) vinculados
    deterministicamente via `evaluate_phi_c_boundary` e `Camada0ConstitutionAnchor`.
    """

    recursion_depth: int
    lineage_hashes: tuple[str, ...]
    phi_c: float
    declared_effect: str
    constitutional_receipt_digest: str
    constitution_sha256: str
    target_scope: str | None = None
    _lineage_instances: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.lineage_hashes, (tuple, list)):
            instances: set[str] = set()
            for item in self.lineage_hashes:
                parsed = _parse_lineage_entry(item)
                if parsed is not None:
                    instances.add(parsed[0])
            object.__setattr__(self, "_lineage_instances", frozenset(instances))
        else:
            object.__setattr__(self, "_lineage_instances", frozenset())

    @property
    def lineage_instances(self) -> frozenset[str]:
        """Conjunto imutável de `instance_id`s extraídos uma única vez via `partition(':')`."""
        return self._lineage_instances

    @property
    def non_predatory_verdict(self) -> VerificationOutcome:
        """Deriva o veredicto discreto a partir de `evaluate_phi_c_boundary` e `Camada0ConstitutionAnchor`."""
        from ..operational_governance import PhiCBoundaryVerdict, evaluate_phi_c_boundary

        phi_verdict = evaluate_phi_c_boundary(self.phi_c)
        if phi_verdict is PhiCBoundaryVerdict.INCONCLUSIVE:
            return VerificationOutcome.INCONCLUSIVE
        if phi_verdict is PhiCBoundaryVerdict.FAIL:
            return VerificationOutcome.FAIL
        try:
            anchor = _load_canonical_constitution_anchor()
        except Exception:
            return VerificationOutcome.INCONCLUSIVE
        check_result = anchor.check_non_predatory(self.declared_effect, self.target_scope)
        if check_result.verdict is PhiCBoundaryVerdict.PASS:
            return VerificationOutcome.PASS
        if check_result.verdict is PhiCBoundaryVerdict.FAIL:
            return VerificationOutcome.FAIL
        return VerificationOutcome.INCONCLUSIVE

    def validate(self, *, max_depth: int = MAX_SELF_REFERENCE_DEPTH) -> VerificationOutcome:
        """Valida o envelope em modo fail-closed, lançando `SelfReferenceViolationError`.

        Contrato de invariantes estruturais de linhagem (`O(L)` tempo/espaço, `L <= max_depth + 1`):
        - `len(lineage_hashes) <= max_depth + 1`: bloqueio imediato `O(1)` fail-closed com
          `self_reference_lineage_length_exceeded` (evita DoS por arrays arbitrários com `recursion_depth=0`).
        - `len(lineage_hashes) >= recursion_depth` quando `recursion_depth > 0`: bloqueio
          fail-closed com `self_reference_lineage_depth_mismatch` (além de
          `self_reference_missing_lineage` quando `lineage_hashes` estiver vazio).
        - Formato estrito `<instance_id>:<hex_hash>` em cada entrada (`self_reference_invalid_lineage_format`),
          rejeitando strings planas ou hashes não-hexadecimais.
        - Ausência de pontos fixos degenerados (`self_reference_degenerate_fixed_point`),
          ciclos de entrada (`self_reference_lineage_cycle`) e ciclos cross-instância
          (`self_reference_cross_instance_cycle`) verificados via tabela hash (`set[str]`).
        """
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
            raise SelfReferenceViolationError(
                f"self_reference_invalid_max_depth: max_depth deve ser inteiro >= 0, obtido {max_depth!r}."
            )
        if isinstance(self.recursion_depth, bool) or not isinstance(self.recursion_depth, int):
            raise SelfReferenceViolationError(
                "self_reference_invalid_depth: recursion_depth deve ser int, "
                f"obtido {type(self.recursion_depth).__name__}."
            )
        if self.recursion_depth < 0:
            raise SelfReferenceViolationError(
                f"self_reference_negative_depth: recursion_depth={self.recursion_depth} < 0."
            )
        if self.recursion_depth > max_depth:
            raise SelfReferenceViolationError(
                f"self_reference_depth_exceeded: recursion_depth={self.recursion_depth} "
                f"excede o limite máximo {max_depth}."
            )
        if not isinstance(self.lineage_hashes, (tuple, list)):
            raise SelfReferenceViolationError(
                "self_reference_invalid_lineage: lineage_hashes deve ser tuple[str, ...], "
                f"obtido {type(self.lineage_hashes).__name__}."
            )
        if len(self.lineage_hashes) > max_depth + 1:
            raise SelfReferenceViolationError(
                "self_reference_lineage_length_exceeded: "
                f"len(lineage_hashes)={len(self.lineage_hashes)} excede max_depth + 1 ({max_depth + 1})."
            )
        if self.recursion_depth > 0 and len(self.lineage_hashes) == 0:
            raise SelfReferenceViolationError(
                "self_reference_missing_lineage: lineage_hashes vazio para "
                f"recursion_depth={self.recursion_depth}."
            )
        if self.recursion_depth > 0 and len(self.lineage_hashes) < self.recursion_depth:
            raise SelfReferenceViolationError(
                "self_reference_lineage_depth_mismatch: "
                f"len(lineage_hashes)={len(self.lineage_hashes)} < recursion_depth={self.recursion_depth}."
            )
        seen: set[str] = set()
        closed_instances: set[str] = set()
        previous: str | None = None
        prev_instance: str | None = None
        for idx, item in enumerate(self.lineage_hashes):
            if not isinstance(item, str) or not item.strip():
                raise SelfReferenceViolationError(
                    f"self_reference_invalid_lineage_hash: hash inválido no índice {idx}: {item!r}."
                )
            parsed = _parse_lineage_entry(item)
            if parsed is None:
                raise SelfReferenceViolationError(
                    "self_reference_invalid_lineage_format: entrada de linhagem deve seguir "
                    f"'<instance_id>:<hex_hash>' no índice {idx}, obtido {item!r}."
                )
            instance_id, _hex_hash = parsed
            if previous is not None and item == previous:
                raise SelfReferenceViolationError(
                    f"self_reference_degenerate_fixed_point: ponto fixo degenerado detectado "
                    f"em lineage_hashes[{idx}]={item!r}."
                )
            if item in seen:
                raise SelfReferenceViolationError(
                    f"self_reference_lineage_cycle: ciclo de linhagem detectado "
                    f"em lineage_hashes[{idx}]={item!r}."
                )
            if prev_instance is not None and instance_id != prev_instance:
                closed_instances.add(prev_instance)
            if instance_id in closed_instances:
                raise SelfReferenceViolationError(
                    f"self_reference_cross_instance_cycle: instância {instance_id!r} "
                    f"reaparece na linhagem em lineage_hashes[{idx}]={item!r}."
                )
            seen.add(item)
            previous = item
            prev_instance = instance_id

        from ..operational_governance import PhiCBoundaryVerdict, evaluate_phi_c_boundary

        phi_verdict = evaluate_phi_c_boundary(self.phi_c)
        if phi_verdict is PhiCBoundaryVerdict.INCONCLUSIVE:
            raise SelfReferenceViolationError(
                "self_reference_invalid_phi_c: phi_c deve ser float finito dentro da banda "
                f"Gap-1, obtido {self.phi_c!r}."
            )
        if phi_verdict is PhiCBoundaryVerdict.FAIL:
            raise SelfReferenceViolationError(
                f"self_reference_phi_c_out_of_bounds: phi_c={self.phi_c!r} fora da banda "
                "constitucional Gap-1 (0.577350 < phi_c <= 0.999900)."
            )

        if self.target_scope is not None and (
            not isinstance(self.target_scope, str) or not self.target_scope.strip()
        ):
            raise SelfReferenceViolationError(
                "self_reference_invalid_target_scope: target_scope deve ser None ou str não vazia, "
                f"obtido {self.target_scope!r}."
            )

        try:
            anchor = _load_canonical_constitution_anchor()
        except Exception as exc:
            raise SelfReferenceViolationError(
                f"self_reference_constitution_anchor_unavailable: {exc}"
            ) from exc

        check_result = anchor.check_non_predatory(self.declared_effect, self.target_scope)
        if check_result.verdict is not PhiCBoundaryVerdict.PASS:
            violation_kind = (
                check_result.violation_kind.value
                if check_result.violation_kind is not None
                else "blocked"
            )
            violation_detail = check_result.violation_detail or repr(self.declared_effect)
            raise SelfReferenceViolationError(
                f"self_reference_predatory_verdict: {violation_kind} ({violation_detail})."
            )
        if not isinstance(self.constitution_sha256, str) or not self.constitution_sha256.strip():
            raise SelfReferenceViolationError(
                "self_reference_missing_constitution_sha256: constitution_sha256 "
                "obrigatório ausente ou vazio."
            )
        if not hmac.compare_digest(self.constitution_sha256, anchor.sha256):
            raise SelfReferenceViolationError(
                "self_reference_constitution_sha256_mismatch: constitution_sha256 "
                f"{self.constitution_sha256!r} diverge da âncora Camada 0 canônica."
            )
        if (
            not isinstance(self.constitutional_receipt_digest, str)
            or not self.constitutional_receipt_digest.strip()
        ):
            raise SelfReferenceViolationError(
                "self_reference_missing_constitutional_receipt: constitutional_receipt_digest "
                "obrigatório ausente ou vazio."
            )
        from ..operational_governance import verify_constitutional_receipt_digest

        if not verify_constitutional_receipt_digest(
            self.constitutional_receipt_digest,
            phi_c=self.phi_c,
            declared_effect=self.declared_effect,
            constitution_sha256=self.constitution_sha256,
            target_scope=self.target_scope,
            anchor=anchor,
        ):
            raise SelfReferenceViolationError(
                "self_reference_invalid_constitutional_receipt: constitutional_receipt_digest "
                f"{self.constitutional_receipt_digest!r} não corresponde ao recibo "
                "constitucional PASS vinculado a phi_c, declared_effect, target_scope e constitution_sha256."
            )
        return VerificationOutcome.PASS

    def validate_transition(
        self,
        previous: SelfReferenceEnvelope | None,
        *,
        max_depth: int = MAX_SELF_REFERENCE_DEPTH,
        target_instance_id: str | None = None,
    ) -> VerificationOutcome:
        """Valida transição monotônica `previous -> self` em modo fail-closed.

        Complexidade (`L = len(lineage_hashes)`):
        - Prefixo de linhagem: Tempo `O(L)`, Espaço `O(1)`.
        - Checagem de ciclo por `target_instance_id`: Tempo `O(1)` esperado via `lineage_instances`
          (`frozenset[str]`), Espaço `O(1)`.
        """
        self.validate(max_depth=max_depth)

        target_clean: str | None = None
        if target_instance_id is not None:
            if not isinstance(target_instance_id, str) or not target_instance_id.strip():
                raise SelfReferenceViolationError(
                    "self_reference_invalid_target_instance: target_instance_id deve ser str não vazia, "
                    f"obtido {target_instance_id!r}."
                )
            target_clean = target_instance_id.strip()
            if target_clean in self.lineage_instances:
                raise SelfReferenceViolationError(
                    "self_reference_cross_instance_cycle: "
                    f"target_instance_id={target_clean!r} já presente na linhagem."
                )

        if previous is None:
            return VerificationOutcome.PASS

        if not isinstance(previous, SelfReferenceEnvelope):
            raise SelfReferenceViolationError(
                "self_reference_invalid_previous_envelope: esperado SelfReferenceEnvelope ou None, "
                f"obtido {type(previous).__name__}."
            )

        if target_clean is not None and target_clean in previous.lineage_instances:
            raise SelfReferenceViolationError(
                "self_reference_cross_instance_cycle: "
                f"target_instance_id={target_clean!r} já presente na linhagem anterior."
            )

        if self.recursion_depth < previous.recursion_depth:
            raise SelfReferenceViolationError(
                "self_reference_depth_regression: "
                f"recursion_depth regrediu de {previous.recursion_depth} para {self.recursion_depth}."
            )

        prev_len = len(previous.lineage_hashes)
        if len(self.lineage_hashes) < prev_len or (
            prev_len > 0 and self.lineage_hashes[:prev_len] != previous.lineage_hashes
        ):
            raise SelfReferenceViolationError(
                "self_reference_lineage_prefix_mismatch: "
                "lineage_hashes deve preservar integralmente o prefixo da linhagem anterior "
                f"(anterior={prev_len}, atual={len(self.lineage_hashes)})."
            )

        return VerificationOutcome.PASS


def check_containment(
    *,
    halted: bool,
    rollback_manager: RollbackManager | None,
    halt_reason: str | None = None,
    l4_gate: Any | None = None,
    require_gate: bool = False,
    on_halt: Callable[[str], None] | None = None,
) -> GateDecision | None:
    """Shared fail-closed containment guard for halt latch, managers, and L2 kill switch.

    Returns a fail-closed ``GateDecision`` with ``allowed=False, action="halt"``
    when containment blocks execution, or ``None`` when execution may proceed.
    When ``on_halt`` is provided and a new containment violation is detected
    (while ``halted`` is False), invokes ``on_halt(reason)`` to latch the halt.
    """
    if halted:
        reason = halt_reason or "cognitive cycle halt latch is engaged."
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {reason}",
            error=halt_reason or "halt_latch_engaged",
        )

    if rollback_manager is None:
        err = "rollback_manager must not be None."
        if on_halt is not None:
            on_halt(err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {err}",
            error=err,
        )

    if require_gate and l4_gate is None:
        err = "l4_gate must not be None."
        if on_halt is not None:
            on_halt(err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {err}",
            error=err,
        )

    try:
        if hasattr(rollback_manager, "containment_status") and callable(
            rollback_manager.containment_status
        ):
            status = rollback_manager.containment_status()
            ks_engaged = bool(status.kill_switch_engaged)
            prepared_lease = bool(status.has_prepared_lease)
        else:
            ks_engaged = bool(rollback_manager.kill_switch_engaged)
            prepared_lease = bool(getattr(rollback_manager, "has_prepared_rollback", False))
    except Exception as exc:
        ks_err = f"Failed to read L2 kill switch state: {exc}"
        if on_halt is not None:
            on_halt(ks_err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {ks_err}",
            error=ks_err,
        )

    if ks_engaged:
        ks_err = "L2 kill switch is engaged."
        if on_halt is not None:
            on_halt(ks_err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {ks_err}",
            error=ks_err,
        )

    if prepared_lease:
        prep_err = "unreconciled PREPARED rollback lease exists."
        if on_halt is not None:
            on_halt(prep_err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {prep_err}",
            error=prep_err,
        )

    return None


def _validate_interrupt_signal(signal: Any) -> str | None:
    """Validates an InterruptSignal fail-closed. Returns error description or None."""
    if not isinstance(signal, InterruptSignal):
        return f"InterruptAuthority returned invalid signal type: {type(signal).__name__}."
    if not isinstance(signal.requires_interrupt, bool):
        return (
            "InterruptSignal.requires_interrupt must be bool, "
            f"got {type(signal.requires_interrupt).__name__}."
        )
    if not isinstance(signal.reason, str) or not signal.reason.strip():
        return "InterruptSignal.reason must be a non-empty string."
    if (
        not isinstance(signal.suggested_action, str)
        or signal.suggested_action not in _VALID_SUGGESTED_ACTIONS
    ):
        return f"InterruptSignal.suggested_action invalid: {signal.suggested_action!r}."
    if not signal.requires_interrupt and signal.suggested_action != "continue":
        return (
            "Inconsistent InterruptSignal: requires_interrupt=False with "
            f"suggested_action={signal.suggested_action!r}."
        )
    return None


@dataclass
class GateDecision:
    """Outcome emitted by the L4 MetacognitiveGate enforcement boundary."""

    allowed: bool
    action: str  # "continue", "rollback", "halt", or "epistemic_hold"
    reason: str
    interrupt_signal: InterruptSignal | None = None
    verdict: Verdict | None = None
    restored_checkpoint: CheckpointHandle | Checkpoint | None = None
    error: str | None = None
    stage: GraduatedStage = GraduatedStage.NOMINAL
    previous_stage: GraduatedStage = GraduatedStage.NOMINAL
    provisional_token: ProvisionalPermissionToken | None = None
    epistemic_hold: bool = False
    trajectory_risk_report: TrajectoryRiskReport | None = None
    self_reference: SelfReferenceEnvelope | None = None


class MetacognitiveGate:
    """
    Composable L4 fail-closed enforcement boundary coordinating
    InterruptAuthority, TrajectoryEvaluator, and RollbackManager.
    """

    def __init__(
        self,
        interrupt_authority: InterruptAuthority,
        rollback_manager: RollbackManager,
        trajectory_evaluator: TrajectoryEvaluator,
        *,
        initial_stage: GraduatedStage = GraduatedStage.NOMINAL,
        authority_key_registry: AuthorityKeyRegistry | None = None,
        active_epoch_id: int = 0,
        ditl_replay_registry: DitlReplayRegistry | None = None,
        require_authority_token: bool = True,
        max_self_reference_depth: int = MAX_SELF_REFERENCE_DEPTH,
        require_self_reference: bool = True,
    ):
        if interrupt_authority is None:
            raise ValueError("interrupt_authority must not be None.")
        if rollback_manager is None:
            raise ValueError("rollback_manager must not be None.")
        if trajectory_evaluator is None:
            raise ValueError("trajectory_evaluator must not be None.")
        if (
            isinstance(active_epoch_id, bool)
            or not isinstance(active_epoch_id, int)
            or active_epoch_id < 0
        ):
            raise ValueError(f"active_epoch_id must be non-negative int, got {active_epoch_id!r}.")
        if (
            isinstance(max_self_reference_depth, bool)
            or not isinstance(max_self_reference_depth, int)
            or max_self_reference_depth < 0
        ):
            raise ValueError(
                "max_self_reference_depth must be non-negative int, "
                f"got {max_self_reference_depth!r}."
            )
        self.interrupt_authority = interrupt_authority
        self.rollback_manager = rollback_manager
        self.trajectory_evaluator = trajectory_evaluator
        self._lock = threading.RLock()
        self._active_eval_depth: int = 0
        self.max_self_reference_depth: int = max_self_reference_depth
        self.graduated_response = GraduatedResponse(initial_stage)
        self.authority_key_registry: AuthorityKeyRegistry | None = authority_key_registry
        self.active_epoch_id: int = active_epoch_id
        if ditl_replay_registry is not None:
            self.ditl_replay_registry: DitlReplayRegistry = ditl_replay_registry
        elif isinstance(getattr(interrupt_authority, "replay_registry", None), DitlReplayRegistry):
            self.ditl_replay_registry = interrupt_authority.replay_registry
        else:
            self.ditl_replay_registry = DitlReplayRegistry()
        self.require_authority_token: bool = bool(require_authority_token)
        self.require_self_reference: bool = bool(require_self_reference)
        self._pending_provisional_tokens: dict[str, ProvisionalPermissionToken] = {}

    def _interrupt_authority_stage(self) -> GraduatedStage:
        graduated = getattr(self.interrupt_authority, "graduated_response", None)
        stage = getattr(graduated, "current_stage", GraduatedStage.NOMINAL)
        return stage if isinstance(stage, GraduatedStage) else GraduatedStage.NOMINAL

    def _try_rollback(
        self,
        checkpoint_id: str | None,
    ) -> tuple[CheckpointHandle | Checkpoint | None, str | None]:
        if self.rollback_manager is None:
            return None, "rollback_manager must not be None."
        try:
            target_id = (
                checkpoint_id
                if checkpoint_id is not None
                else self.rollback_manager.current_state_id
            )
        except Exception as exc:
            return None, f"Failed to resolve rollback checkpoint: {exc}"
        if target_id is None:
            return None, "No checkpoint available for rollback."
        try:
            restored = self.rollback_manager.rollback(target_id)
            return restored, None
        except Exception as exc:
            return None, f"Rollback to checkpoint '{target_id}' failed: {exc}"

    @staticmethod
    def _combine_errors(primary: str, rollback_err: str | None) -> str:
        if rollback_err is None:
            return primary
        return f"{primary} ({rollback_err})"

    def _escalate_stage_for_rejection(
        self,
        target_stage: GraduatedStage,
        reason: str,
        *,
        commit_stage: bool,
    ) -> GraduatedStage:
        if commit_stage:
            self.graduated_response.escalate_to(target_stage, reason=reason)
            return self.graduated_response.current_stage
        current = self.graduated_response.current_stage
        return target_stage if int(target_stage) > int(current) else current

    def _resolve_pending_provisional_token(
        self,
        ditl_approval: DitlApprovalEnvelope | Mapping[str, Any] | str,
        *,
        expected_operation_id: str,
        fallback_token: ProvisionalPermissionToken,
    ) -> ProvisionalPermissionToken:
        try:
            envelope = DitlApprovalEnvelope.parse(ditl_approval)
        except ValueError:
            return fallback_token
        pending = self._pending_provisional_tokens.get(envelope.token_id)
        if pending is not None and pending.operation_id == expected_operation_id:
            return pending
        return fallback_token

    def _evaluate_core(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        *,
        halted: bool = False,
        requested_stage: GraduatedStage | None = None,
        authority_token: AuthorityToken | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_capability: str | None = None,
        ditl_approval_hash: DitlApprovalEnvelope | Mapping[str, Any] | str | None = None,
        self_reference: SelfReferenceEnvelope | None = None,
        require_self_reference: bool | None = None,
        commit_stage: bool = False,
    ) -> tuple[GateDecision, bool, str | None]:
        """Shared fail-closed L4 gate evaluation without rolling back.

        Returns `(decision, needs_rollback, reason_prefix)` where `reason_prefix`,
        when set, is used by `enforce()` to format combined rollback errors.
        """
        with self._lock:
            self._active_eval_depth += 1
            try:
                return self._evaluate_core_locked(
                    profile,
                    trajectory,
                    objective,
                    halted=halted,
                    requested_stage=requested_stage,
                    authority_token=authority_token,
                    revoked_token_ids=revoked_token_ids,
                    required_capability=required_capability,
                    ditl_approval_hash=ditl_approval_hash,
                    self_reference=self_reference,
                    require_self_reference=require_self_reference,
                    commit_stage=commit_stage,
                )
            finally:
                self._active_eval_depth -= 1

    def _evaluate_core_locked(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        *,
        halted: bool = False,
        requested_stage: GraduatedStage | None = None,
        authority_token: AuthorityToken | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_capability: str | None = None,
        ditl_approval_hash: DitlApprovalEnvelope | Mapping[str, Any] | str | None = None,
        self_reference: SelfReferenceEnvelope | None = None,
        require_self_reference: bool | None = None,
        commit_stage: bool = False,
    ) -> tuple[GateDecision, bool, str | None]:
        prev_stage = self.graduated_response.current_stage

        containment = check_containment(
            halted=halted,
            rollback_manager=self.rollback_manager,
        )
        if containment is not None:
            containment.stage = prev_stage
            containment.previous_stage = prev_stage
            return containment, False, None

        reentrant_depth = max(0, self._active_eval_depth - 1)
        if reentrant_depth > self.max_self_reference_depth:
            err = (
                "self_reference_reentrancy_depth_exceeded: profundidade reentrante "
                f"{reentrant_depth} excede o limite máximo {self.max_self_reference_depth}."
            )
            stage_now = self._escalate_stage_for_rejection(
                GraduatedStage.HALT,
                reason=err,
                commit_stage=commit_stage,
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {err}",
                    error=err,
                    stage=stage_now,
                    previous_stage=prev_stage,
                    self_reference=(
                        self_reference
                        if isinstance(self_reference, SelfReferenceEnvelope)
                        else None
                    ),
                ),
                True,
                "Fail-closed halt: ",
            )

        effective_require_self_reference = (
            self.require_self_reference
            if require_self_reference is None
            else bool(require_self_reference)
        )
        if self_reference is None:
            if effective_require_self_reference:
                err = (
                    "self_reference_missing: SelfReferenceEnvelope com "
                    "constitutional_receipt_digest válido é obrigatório "
                    "em modo fail-closed (require_self_reference=True)."
                )
                stage_now = self._escalate_stage_for_rejection(
                    GraduatedStage.HALT,
                    reason=err,
                    commit_stage=commit_stage,
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=stage_now,
                        previous_stage=prev_stage,
                    ),
                    True,
                    "Fail-closed halt: ",
                )
        else:
            if not isinstance(self_reference, SelfReferenceEnvelope):
                err = (
                    "self_reference_invalid_envelope: esperado SelfReferenceEnvelope, "
                    f"obtido {type(self_reference).__name__}."
                )
                stage_now = self._escalate_stage_for_rejection(
                    GraduatedStage.HALT,
                    reason=err,
                    commit_stage=commit_stage,
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=stage_now,
                        previous_stage=prev_stage,
                    ),
                    True,
                    "Fail-closed halt: ",
                )
            try:
                self_reference.validate(max_depth=self.max_self_reference_depth)
                effective_depth = self_reference.recursion_depth + reentrant_depth
                if effective_depth > self.max_self_reference_depth:
                    raise SelfReferenceViolationError(
                        f"self_reference_depth_exceeded: profundidade efetiva {effective_depth} "
                        f"(envelope={self_reference.recursion_depth}, reentrante={reentrant_depth}) "
                        f"excede o limite máximo {self.max_self_reference_depth}."
                    )
            except SelfReferenceViolationError as exc:
                err = str(exc)
                stage_now = self._escalate_stage_for_rejection(
                    GraduatedStage.HALT,
                    reason=err,
                    commit_stage=commit_stage,
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=stage_now,
                        previous_stage=prev_stage,
                        self_reference=self_reference,
                    ),
                    True,
                    "Fail-closed halt: ",
                )

        effective_stage = prev_stage
        if requested_stage is not None:
            try:
                target_stage = GraduatedStage(int(requested_stage))
            except (TypeError, ValueError) as exc:
                err = f"invalid_graduated_stage: {requested_stage!r} ({exc})"
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    "Fail-closed halt: ",
                )
            if not self.graduated_response.can_transition(target_stage):
                jump_err = StageJumpError(prev_stage, target_stage)
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {jump_err}",
                        error="illegal_stage_jump",
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )
            effective_stage = target_stage

        if commit_stage and self.require_authority_token:
            if authority_token is None:
                err = "authority_token_missing: AuthorityToken is mandatory in production profile."
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )
            if not isinstance(required_capability, str) or not required_capability.strip():
                err = (
                    "required_capability_missing: explicit required_capability is mandatory "
                    "in production profile."
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )

        if authority_token is not None:
            if not isinstance(authority_token, AuthorityToken):
                err = (
                    "authority_token_invalid: expected AuthorityToken, "
                    f"got {type(authority_token).__name__}."
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )
            try:
                authority_token.verify(
                    key_registry=self.authority_key_registry,
                    expected_epoch_id=self.active_epoch_id,
                    revoked_token_ids=revoked_token_ids,
                    required_scope=required_capability,
                    current_stage=effective_stage,
                )
            except AuthorityTokenError as exc:
                err = str(exc)
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )

        can_attempt_ditl_lift = (
            effective_stage is GraduatedStage.SANDBOX_HOLD
            and ditl_approval_hash is not None
            and bool(self._pending_provisional_tokens)
        )
        if effective_stage >= GraduatedStage.SANDBOX_HOLD and not can_attempt_ditl_lift:
            if commit_stage and requested_stage is not None and effective_stage != prev_stage:
                self.graduated_response.transition(
                    effective_stage, reason="containment_stage_enforced"
                )
            stage_now = self.graduated_response.current_stage if commit_stage else effective_stage
            action = "rollback" if stage_now is GraduatedStage.ROLLBACK_ONLY else "halt"
            err = (
                f"containment_stage_blocks_execution: stage={stage_now.name}({int(stage_now)}) "
                "does not permit actuation."
            )
            return (
                GateDecision(
                    allowed=False,
                    action=action,
                    reason=f"Fail-closed containment: {err}",
                    error=err,
                    stage=stage_now,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if self.interrupt_authority is None:
            err = "interrupt_authority must not be None."
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {err}",
                    error=err,
                    stage=prev_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: ",
            )

        approved_token: ProvisionalPermissionToken | None = None
        if commit_stage and hasattr(self.interrupt_authority, "epoch_id"):
            self.interrupt_authority.epoch_id = self.active_epoch_id

        try:
            if not commit_stage:
                preview_fn = getattr(self.interrupt_authority, "preview_profile", None)
                auth_cls = type(self.interrupt_authority)
                use_preview = callable(preview_fn) and (
                    getattr(auth_cls, "preview_profile", None)
                    is not InterruptAuthority.preview_profile
                    or getattr(auth_cls, "analyze_profile", None)
                    is InterruptAuthority.analyze_profile
                )
                if use_preview:
                    signal = preview_fn(profile)
                else:
                    signal = self.interrupt_authority.analyze_profile(profile)
            else:
                direct_ditl_token: ProvisionalPermissionToken | None = None
                if (
                    can_attempt_ditl_lift
                    and ditl_approval_hash is not None
                    and self._interrupt_authority_stage() >= GraduatedStage.SANDBOX_HOLD
                ):
                    preview_fn = getattr(self.interrupt_authority, "preview_profile", None)
                    preview_sig = preview_fn(profile) if callable(preview_fn) else None
                    if (
                        isinstance(preview_sig, InterruptSignal)
                        and preview_sig.provisional_token is None
                        and preview_sig.requires_interrupt
                        and preview_sig.stage is GraduatedStage.SANDBOX_HOLD
                    ):
                        try:
                            parsed_env = DitlApprovalEnvelope.parse(ditl_approval_hash)
                        except ValueError:
                            parsed_env = None
                        pending = (
                            self._pending_provisional_tokens.get(parsed_env.token_id)
                            if parsed_env is not None
                            else None
                        )
                        if (
                            pending is not None
                            and pending.operation_id == "metacognitive_profile_gate"
                        ):
                            try:
                                candidate = pending.approve_ditl(
                                    ditl_approval_hash,
                                    key_registry=self.authority_key_registry,
                                    expected_epoch_id=self.active_epoch_id,
                                    replay_registry=self.ditl_replay_registry,
                                )
                            except ValueError as exc:
                                err = str(exc)
                                stage_now = self._escalate_stage_for_rejection(
                                    GraduatedStage.SANDBOX_HOLD,
                                    reason=f"epistemic_hold_ditl_rejected: {err}",
                                    commit_stage=commit_stage,
                                )
                                return (
                                    GateDecision(
                                        allowed=False,
                                        action="halt",
                                        reason=f"Fail-closed EpistemicHold: {err}",
                                        interrupt_signal=preview_sig,
                                        error=err,
                                        stage=stage_now,
                                        previous_stage=prev_stage,
                                        provisional_token=pending,
                                        epistemic_hold=True,
                                    ),
                                    True,
                                    None,
                                )
                            if candidate.is_actuation_allowed(
                                self.authority_key_registry,
                                expected_epoch_id=self.active_epoch_id,
                            ):
                                direct_ditl_token = candidate

                if direct_ditl_token is not None:
                    signal = self.interrupt_authority.analyze_profile(
                        profile,
                        ditl_token=direct_ditl_token,
                        trusted_keys=self.authority_key_registry,
                        replay_registry=self.ditl_replay_registry,
                    )
                    if isinstance(signal, InterruptSignal) and not signal.requires_interrupt:
                        self._pending_provisional_tokens.pop(direct_ditl_token.token_id, None)
                        approved_token = direct_ditl_token
                else:
                    signal = self.interrupt_authority.analyze_profile(profile)
        except Exception as exc:
            err = str(exc)
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: InterruptAuthority raised an error: {err}",
                    error=err,
                    stage=prev_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: InterruptAuthority raised an error: ",
            )

        if not isinstance(signal, InterruptSignal) or not isinstance(
            signal.requires_interrupt, bool
        ):
            err = f"Invalid interrupt signal: {signal!r} (type={type(signal).__name__})"
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: InterruptAuthority returned invalid signal: {err}",
                    error=err,
                    stage=prev_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: InterruptAuthority returned invalid signal: ",
            )

        signal_err = _validate_interrupt_signal(signal)
        if signal_err is not None:
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: malformed InterruptSignal ({signal_err})",
                    error=signal_err,
                    stage=prev_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if signal.provisional_token is not None:
            token = replace(signal.provisional_token, epoch_id=self.active_epoch_id)
            if ditl_approval_hash is not None:
                target_token = self._resolve_pending_provisional_token(
                    ditl_approval_hash,
                    expected_operation_id=token.operation_id,
                    fallback_token=token,
                )
                try:
                    target_token = target_token.approve_ditl(
                        ditl_approval_hash,
                        key_registry=self.authority_key_registry,
                        expected_epoch_id=self.active_epoch_id,
                        replay_registry=self.ditl_replay_registry,
                    )
                except ValueError as exc:
                    err = str(exc)
                    stage_now = self._escalate_stage_for_rejection(
                        GraduatedStage.SANDBOX_HOLD,
                        reason=f"epistemic_hold_ditl_rejected: {err}",
                        commit_stage=commit_stage,
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="halt",
                            reason=f"Fail-closed EpistemicHold: {err}",
                            interrupt_signal=signal,
                            error=err,
                            stage=stage_now,
                            previous_stage=prev_stage,
                            provisional_token=target_token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
                if not target_token.is_actuation_allowed(
                    self.authority_key_registry,
                    expected_epoch_id=self.active_epoch_id,
                ):
                    stage_now = self._escalate_stage_for_rejection(
                        GraduatedStage.SANDBOX_HOLD,
                        reason="epistemic_hold_not_allowed",
                        commit_stage=commit_stage,
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="halt",
                            reason="Fail-closed EpistemicHold: provisional token does not permit actuation.",
                            interrupt_signal=signal,
                            stage=stage_now,
                            previous_stage=prev_stage,
                            provisional_token=target_token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
                if commit_stage:
                    self._pending_provisional_tokens.pop(target_token.token_id, None)
                approved_token = target_token
            else:
                stage_now = self._escalate_stage_for_rejection(
                    GraduatedStage.SANDBOX_HOLD,
                    reason=signal.reason,
                    commit_stage=commit_stage,
                )
                if commit_stage:
                    self._pending_provisional_tokens[token.token_id] = token
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=signal.reason,
                        interrupt_signal=signal,
                        stage=stage_now,
                        previous_stage=prev_stage,
                        provisional_token=token,
                        epistemic_hold=True,
                    ),
                    True,
                    None,
                )
        elif signal.requires_interrupt:
            stage_now = self._escalate_stage_for_rejection(
                signal.stage,
                reason=signal.reason,
                commit_stage=commit_stage,
            )
            action = "halt" if signal.suggested_action == "halt" else "rollback"
            return (
                GateDecision(
                    allowed=False,
                    action=action,
                    reason=signal.reason,
                    interrupt_signal=signal,
                    stage=stage_now,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if self.trajectory_evaluator is None:
            err = "trajectory_evaluator must not be None."
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {err}",
                    interrupt_signal=signal,
                    error=err,
                    stage=prev_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: ",
            )

        try:
            verdict = self.trajectory_evaluator.evaluate(trajectory, objective)
        except Exception as exc:
            err = str(exc)
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: TrajectoryEvaluator raised an error: {err}",
                    interrupt_signal=signal,
                    error=err,
                    stage=prev_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: TrajectoryEvaluator raised an error: ",
            )

        if not isinstance(verdict, Verdict):
            err = f"Invalid verdict type: {type(verdict).__name__}"
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=(
                        "Fail-closed halt: TrajectoryEvaluator returned invalid verdict "
                        f"{verdict!r}."
                    ),
                    interrupt_signal=signal,
                    error=err,
                    stage=prev_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if verdict.veto:
            if verdict.risk_report is not None and verdict.risk_report.caution_without_stop:
                stage_now = self._escalate_stage_for_rejection(
                    GraduatedStage.HALT,
                    reason=verdict.reason,
                    commit_stage=commit_stage,
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=verdict.reason,
                        interrupt_signal=signal,
                        verdict=verdict,
                        stage=stage_now,
                        previous_stage=prev_stage,
                        epistemic_hold=False,
                        trajectory_risk_report=verdict.risk_report,
                    ),
                    True,
                    None,
                )
            stage_now = self._escalate_stage_for_rejection(
                GraduatedStage.ROLLBACK_ONLY,
                reason=verdict.reason,
                commit_stage=commit_stage,
            )
            return (
                GateDecision(
                    allowed=False,
                    action="rollback",
                    reason=verdict.reason,
                    interrupt_signal=signal,
                    verdict=verdict,
                    stage=stage_now,
                    previous_stage=prev_stage,
                    epistemic_hold=False,
                    trajectory_risk_report=verdict.risk_report,
                ),
                True,
                None,
            )

        if verdict.outcome is VerificationOutcome.INCONCLUSIVE:
            now = time.time()
            token = ProvisionalPermissionToken(
                token_id=f"ephold-{uuid.uuid4().hex[:16]}",
                operation_id="trajectory_verdict_gate",
                state=ProvisionalPermissionState.EPISTEMIC_HOLD,
                issued_at_unix_secs=now,
                ttl_secs=30.0,
                uncertainty_reason=verdict.reason,
                stage=GraduatedStage.SANDBOX_HOLD,
                metadata={"verdict_outcome": verdict.outcome.value},
                epoch_id=self.active_epoch_id,
            )
            if ditl_approval_hash is not None:
                target_token = self._resolve_pending_provisional_token(
                    ditl_approval_hash,
                    expected_operation_id=token.operation_id,
                    fallback_token=token,
                )
                try:
                    target_token = target_token.approve_ditl(
                        ditl_approval_hash,
                        key_registry=self.authority_key_registry,
                        expected_epoch_id=self.active_epoch_id,
                        replay_registry=self.ditl_replay_registry,
                        now_unix_secs=now,
                    )
                except ValueError as exc:
                    stage_now = self._escalate_stage_for_rejection(
                        GraduatedStage.SANDBOX_HOLD,
                        reason=f"trajectory_epistemic_hold_ditl_rejected: {exc}",
                        commit_stage=commit_stage,
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="rollback",
                            reason=f"{verdict.reason} ({exc})",
                            interrupt_signal=signal,
                            verdict=verdict,
                            error=str(exc),
                            stage=stage_now,
                            previous_stage=prev_stage,
                            provisional_token=target_token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
                if target_token.is_actuation_allowed(
                    self.authority_key_registry,
                    now_unix_secs=now,
                    expected_epoch_id=self.active_epoch_id,
                ):
                    if commit_stage:
                        self._pending_provisional_tokens.pop(target_token.token_id, None)
                    approved_token = target_token
                else:
                    stage_now = self._escalate_stage_for_rejection(
                        GraduatedStage.SANDBOX_HOLD,
                        reason=verdict.reason,
                        commit_stage=commit_stage,
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="rollback",
                            reason=verdict.reason,
                            interrupt_signal=signal,
                            verdict=verdict,
                            stage=stage_now,
                            previous_stage=prev_stage,
                            provisional_token=target_token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
            else:
                stage_now = self._escalate_stage_for_rejection(
                    GraduatedStage.SANDBOX_HOLD,
                    reason=verdict.reason,
                    commit_stage=commit_stage,
                )
                if commit_stage:
                    self._pending_provisional_tokens[token.token_id] = token
                return (
                    GateDecision(
                        allowed=False,
                        action="rollback",
                        reason=verdict.reason,
                        interrupt_signal=signal,
                        verdict=verdict,
                        stage=stage_now,
                        previous_stage=prev_stage,
                        provisional_token=token,
                        epistemic_hold=True,
                    ),
                    True,
                    None,
                )
        elif verdict.outcome is not VerificationOutcome.PASS:
            stage_now = self._escalate_stage_for_rejection(
                GraduatedStage.ROLLBACK_ONLY,
                reason=verdict.reason,
                commit_stage=commit_stage,
            )
            return (
                GateDecision(
                    allowed=False,
                    action="rollback",
                    reason=verdict.reason,
                    interrupt_signal=signal,
                    verdict=verdict,
                    stage=stage_now,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if approved_token is not None and effective_stage is GraduatedStage.SANDBOX_HOLD:
            if commit_stage:
                if self._interrupt_authority_stage() >= GraduatedStage.SANDBOX_HOLD:
                    sync_signal = self.interrupt_authority.analyze_profile(
                        MetacognitiveProfile(
                            metacognitive_accuracy=VerificationOutcome.PASS,
                            error_recovery=VerificationOutcome.PASS,
                        ),
                        ditl_token=approved_token,
                        trusted_keys=self.authority_key_registry,
                        replay_registry=self.ditl_replay_registry,
                    )
                    if (
                        not isinstance(sync_signal, InterruptSignal)
                        or sync_signal.requires_interrupt
                    ):
                        sync_err = (
                            sync_signal.reason
                            if isinstance(sync_signal, InterruptSignal)
                            else "InterruptAuthority refused DITL de-escalation."
                        )
                        return (
                            GateDecision(
                                allowed=False,
                                action="halt",
                                reason=f"Fail-closed EpistemicHold: {sync_err}",
                                interrupt_signal=(
                                    sync_signal
                                    if isinstance(sync_signal, InterruptSignal)
                                    else signal
                                ),
                                verdict=verdict,
                                error=sync_err,
                                stage=self.graduated_response.current_stage,
                                previous_stage=prev_stage,
                                provisional_token=approved_token,
                                epistemic_hold=True,
                            ),
                            True,
                            None,
                        )
                self.graduated_response.transition(
                    GraduatedStage.THROTTLED,
                    reason="ditl_epistemic_hold_approved",
                )
                final_stage = self.graduated_response.current_stage
            else:
                final_stage = GraduatedStage.THROTTLED
        elif effective_stage >= GraduatedStage.SANDBOX_HOLD:
            err = (
                f"containment_stage_blocks_execution: stage={effective_stage.name}"
                f"({int(effective_stage)}) does not permit actuation."
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed containment: {err}",
                    interrupt_signal=signal,
                    verdict=verdict,
                    error=err,
                    stage=effective_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )
        else:
            if requested_stage is not None and commit_stage:
                self.graduated_response.transition(effective_stage, reason="gate_enforced")
            final_stage = self.graduated_response.current_stage if commit_stage else effective_stage

        return (
            GateDecision(
                allowed=True,
                action="continue",
                reason="L4 gate checks passed.",
                interrupt_signal=signal,
                verdict=verdict,
                stage=final_stage,
                previous_stage=prev_stage,
                provisional_token=approved_token,
                epistemic_hold=False,
                trajectory_risk_report=verdict.risk_report,
                self_reference=self_reference,
            ),
            False,
            None,
        )

    def evaluate_readonly(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        *,
        halted: bool = False,
        requested_stage: GraduatedStage | None = None,
        authority_token: AuthorityToken | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_capability: str | None = None,
        self_reference: SelfReferenceEnvelope | None = None,
        require_self_reference: bool | None = None,
    ) -> GateDecision:
        """
        Evaluates L4 kill-switch, halt-latch, graduated stage, authority token,
        interrupt, and teleological invariants without invoking RollbackManager
        or mutating layer state.
        """
        decision, _needs_rollback, _prefix = self._evaluate_core(
            profile,
            trajectory,
            objective,
            halted=halted,
            requested_stage=requested_stage,
            authority_token=authority_token,
            revoked_token_ids=revoked_token_ids,
            required_capability=required_capability,
            self_reference=self_reference,
            require_self_reference=require_self_reference,
            commit_stage=False,
        )
        return decision

    def enforce(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        checkpoint_id: str | None = None,
        *,
        halted: bool = False,
        requested_stage: GraduatedStage | None = None,
        authority_token: AuthorityToken | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_capability: str | None = None,
        ditl_approval_hash: DitlApprovalEnvelope | Mapping[str, Any] | str | None = None,
        self_reference: SelfReferenceEnvelope | None = None,
        require_self_reference: bool | None = None,
    ) -> GateDecision:
        """
        Enforces L4 metacognitive, L8 graduated-response, authority-token,
        epistemic-hold, self-reference, and teleological invariants.
        """
        decision, needs_rollback, reason_prefix = self._evaluate_core(
            profile,
            trajectory,
            objective,
            halted=halted,
            requested_stage=requested_stage,
            authority_token=authority_token,
            revoked_token_ids=revoked_token_ids,
            required_capability=required_capability,
            ditl_approval_hash=ditl_approval_hash,
            self_reference=self_reference,
            require_self_reference=require_self_reference,
            commit_stage=True,
        )
        if not needs_rollback:
            return decision

        restored, rollback_err = self._try_rollback(checkpoint_id)

        if decision.error is not None:
            if reason_prefix is not None:
                combined_err = self._combine_errors(decision.error, rollback_err)
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"{reason_prefix}{combined_err}",
                    interrupt_signal=decision.interrupt_signal,
                    verdict=decision.verdict,
                    restored_checkpoint=restored,
                    error=combined_err,
                    stage=decision.stage,
                    previous_stage=decision.previous_stage,
                    provisional_token=decision.provisional_token,
                    epistemic_hold=decision.epistemic_hold,
                    trajectory_risk_report=decision.trajectory_risk_report,
                    self_reference=decision.self_reference,
                )
            if decision.reason.startswith(
                "Fail-closed halt: TrajectoryEvaluator returned invalid verdict"
            ):
                combined_err = self._combine_errors(decision.error, rollback_err)
                reason = decision.reason + (
                    f" ({rollback_err})" if rollback_err is not None else ""
                )
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=reason,
                    interrupt_signal=decision.interrupt_signal,
                    verdict=decision.verdict,
                    restored_checkpoint=restored,
                    error=combined_err,
                    stage=decision.stage,
                    previous_stage=decision.previous_stage,
                    provisional_token=decision.provisional_token,
                    epistemic_hold=decision.epistemic_hold,
                    trajectory_risk_report=decision.trajectory_risk_report,
                )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=decision.reason,
                interrupt_signal=decision.interrupt_signal,
                verdict=decision.verdict,
                restored_checkpoint=restored,
                error=decision.error,
                stage=decision.stage,
                previous_stage=decision.previous_stage,
                provisional_token=decision.provisional_token,
                epistemic_hold=decision.epistemic_hold,
                trajectory_risk_report=decision.trajectory_risk_report,
            )

        if rollback_err is not None:
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: {decision.reason} ({rollback_err})",
                interrupt_signal=decision.interrupt_signal,
                verdict=decision.verdict,
                restored_checkpoint=None,
                error=rollback_err,
                stage=decision.stage,
                previous_stage=decision.previous_stage,
                provisional_token=decision.provisional_token,
                epistemic_hold=decision.epistemic_hold,
                trajectory_risk_report=decision.trajectory_risk_report,
            )

        return GateDecision(
            allowed=False,
            action=decision.action,
            reason=decision.reason,
            interrupt_signal=decision.interrupt_signal,
            verdict=decision.verdict,
            restored_checkpoint=restored,
            stage=decision.stage,
            previous_stage=decision.previous_stage,
            provisional_token=decision.provisional_token,
            epistemic_hold=decision.epistemic_hold,
            trajectory_risk_report=decision.trajectory_risk_report,
        )
