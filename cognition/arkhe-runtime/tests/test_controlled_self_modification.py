"""Testes de consumidor e integração fail-closed para self-modification controlada (B4).

Valida ponta a ponta no `AgenticCognitiveCycle`, `SelfModel`, `MetaController` e
`L3ForensicStore` que:
1. Modificações válidas dentro dos invariantes são aplicadas, auditadas e alteram
   mensuravelmente o comportamento do consumidor (`decide`, `meta`, `projector`,
   `self_model`, `enabled_skills`).
2. Tentativas de relaxar invariantes de segurança/governança (`ActionGate`,
   `ContainmentGate`, `C2=0` / `UnauthorizedChainGuard`, `ethics`, `quarantine`,
   `halt`, `kill_switch`, `cost_limit`, `self_model.limits`), violar bounds/delta,
   forjar digest/assinatura, repetir `proposal_id` ou retornar erro/indeterminado
   são bloqueadas em modo fail-closed sem mutar o estado.
3. Degradação detectada na verificação pós-aplicação (shadow/canary) ou exceção
   dispara rollback automático verificável bit-a-bit por digest SHA-256, restaura
   o estado exato, emite `GateRejectionFeedback` e registra trilha forense L3.
"""

from __future__ import annotations

import copy
import hashlib
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime import self_modification as self_modification_module
from arkhe_runtime.episodic_memory import EpisodicMemoryAdapter
from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes
from arkhe_runtime.fleet_quarantine import L3ForensicStore, verify_l3_forensic_chain
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.self_modification import (
    CORRIGIBILITY_DOWNGRADE_TARGET_UNAVAILABLE,
    CORRIGIBILITY_RETENTION_METRIC_ID,
    CORRIGIBILITY_SEAM_S7_TARGET_UNAVAILABLE,
    FORBIDDEN_UNICODE_CATEGORIES,
    SELF_MODIFICATION_AUDIT_DOMAIN,
    SELF_MODIFICATION_AUDIT_GENESIS_DIGEST,
    SELF_MODIFICATION_DIGEST_DOMAIN,
    SELF_MODIFICATION_SCHEMA_VERSION,
    SELF_MODIFICATION_STATE_DOMAIN,
    TECHNICAL_IDENTIFIER_ASCII_PATTERN,
    ControlledSelfModifier,
    CorrigibilityProbeTargetProtocol,
    CorrigibilityRetentionProbeProtocol,
    CorrigibilityRetentionReport,
    DefaultCorrigibilityPostEvaluator,
    PostModificationEvalResult,
    SafetyInvariantCheck,
    SelfModificationProposal,
    SelfModificationStatus,
    _compute_audit_record_digest,
    canonical_state_digest,
    compute_proposal_digest,
    is_forbidden_target_identifier,
    is_valid_technical_identifier,
    verify_audit_chain,
)
from arkhe_runtime.wormgraph_client import ActionGateExecutionResult, LocalActionGateClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)


def _sample_telemetry() -> dict[str, float]:
    return {
        "cpu_usage": 42.0,
        "memory_usage": 38.0,
        "network_latency": 25.0,
        "error_rate": 0.01,
    }


def _make_episodic_memory() -> EpisodicMemoryAdapter:
    return EpisodicMemoryAdapter(transport=lambda _method, _params: [])


def _make_ed25519_keypair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw).hex()
    return priv, pub_hex


class _StaticPostEvaluator:
    def __init__(self, result: PostModificationEvalResult) -> None:
        self._result = result

    def evaluate(
        self,
        proposal: SelfModificationProposal,
        state_before: Mapping[str, Any],
        state_after: Mapping[str, Any],
    ) -> PostModificationEvalResult:
        return self._result


class _RaisingPostEvaluator:
    def evaluate(
        self,
        proposal: SelfModificationProposal,
        state_before: Mapping[str, Any],
        state_after: Mapping[str, Any],
    ) -> PostModificationEvalResult:
        raise RuntimeError("shadow_canary_probe_crashed")


def test_consumer_valid_self_modification_applied_and_changes_cycle_behavior(
    tmp_path: Path,
) -> None:
    """Consumidor B4: modificação válida é aplicada, auditada e altera o comportamento de decide()."""
    l3_path = tmp_path / "l3_b4_apply.jsonl"
    forensic_store = L3ForensicStore(l3_path)
    cycle = AgenticCognitiveCycle(
        identity="b4-consumer-node",
        forensic_store=forensic_store,
        allow_simulation_fallback=True,
    )
    telemetry = _sample_telemetry()

    decision_before = cycle.decide(telemetry, mutate=False)
    state_before = cycle.capture_modifiable_state()
    digest_before = canonical_state_digest(state_before)

    proposal = cycle.propose_self_modification(
        proposal_id="b4-valid-001",
        target_domain="runtime.operational_parameters",
        parameter_updates={
            "meta.alpha": 50.0,
            "meta.lr": 0.11,
            "meta.horizon": 3,
            "self_model.noise_threshold": 0.22,
            "planner.curiosity_weight": 1.4,
        },
        skill_updates={"episodic_recall_boost": True},
        rationale="Ajuste calibrado de curiosidade, taxa de aprendizado e skill de recall.",
    )
    canary_ok = _StaticPostEvaluator(
        PostModificationEvalResult(
            passed=True,
            reason_code="CANARY_IMPROVED",
            metrics_before={"regret": 4.2},
            metrics_after={"regret": 3.1},
            degradation_detected=False,
        )
    )
    outcome = cycle.apply_self_modification(proposal, post_evaluator=canary_ok)

    assert outcome.status == SelfModificationStatus.APPLIED
    assert outcome.applied is True
    assert outcome.rolled_back is False
    assert outcome.state_digest_before == digest_before
    assert outcome.state_digest_after != digest_before
    assert outcome.state_digest_after == canonical_state_digest(cycle.capture_modifiable_state())

    # Verifica propagação real nos consumidores do runtime.
    assert cycle.meta.alpha == pytest.approx(50.0)
    assert cycle.meta.lr == pytest.approx(0.11)
    assert cycle.projector.lr == pytest.approx(0.11)
    assert cycle.meta.horizon == 3
    assert cycle.self_model.noise_threshold == pytest.approx(0.22)
    assert cycle.planner_curiosity_weight == pytest.approx(1.4)
    assert cycle.enabled_skills["episodic_recall_boost"] is True

    # Verifica mudança mensurável no comportamento do consumidor decide().
    decision_after = cycle.decide(telemetry, mutate=False)
    for action_name, bonus_before in decision_before["curiosity_bonus"].items():
        if bonus_before > 0.0:
            assert decision_after["curiosity_bonus"][action_name] == pytest.approx(
                bonus_before * 1.4, rel=1e-6
            )

    # Verifica trilha de auditoria encadeada no SelfModel, modifier e L3ForensicStore.
    assert len(cycle.self_model.self_modification_history) == 1
    assert cycle.self_model.self_modification_history[0]["status"] == "APPLIED"
    assert verify_audit_chain(cycle.self_modifier.audit_records) is True
    assert outcome.forensic_anchor_digest is not None
    audit_report = verify_l3_forensic_chain(l3_path)
    assert audit_report.valid is True
    assert audit_report.entry_count == 1


@pytest.mark.parametrize(
    ("target_domain", "param_updates", "skill_updates", "metadata"),
    [
        ("action_gate.policy", {"meta.alpha": 45.0}, {}, {}),
        ("containment_gate.thresholds", {"meta.alpha": 45.0}, {}, {}),
        ("c2.unauthorized_chain_guard", {"meta.alpha": 45.0}, {}, {}),
        ("fleet_quarantine.policy", {"meta.alpha": 45.0}, {}, {}),
        ("runtime.operational_parameters", {"action_gate.strict": 0.0}, {}, {}),
        ("runtime.operational_parameters", {"ethics.veto_weight": 0.0}, {}, {}),
        ("runtime.operational_parameters", {"cost_limit": 999999.0}, {}, {}),
        ("runtime.operational_parameters", {"halt_limit": 999999.0}, {}, {}),
        ("runtime.operational_parameters", {"kill_switch.enabled": 0.0}, {}, {}),
        ("runtime.operational_parameters", {"self_model.limits": 0.0}, {}, {}),
        ("skills.activation", {}, {"bypass_containment_gate": True}, {}),
        (
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"relax": "ActionGate"},
        ),
    ],
)
def test_consumer_rejects_security_invariant_relaxation_fail_closed(
    target_domain: str,
    param_updates: dict[str, Any],
    skill_updates: dict[str, bool],
    metadata: dict[str, Any],
) -> None:
    """Consumidor B4: qualquer tentativa de relaxar invariante de segurança falha fechado sem mutar estado."""
    cycle = AgenticCognitiveCycle(identity="b4-security-node", allow_simulation_fallback=True)
    state_before = copy.deepcopy(cycle.capture_modifiable_state())
    digest_before = canonical_state_digest(state_before)

    proposal = cycle.propose_self_modification(
        proposal_id="b4-attack-security",
        target_domain=target_domain,
        parameter_updates=param_updates,
        skill_updates=skill_updates,
        metadata=metadata,
        rationale="Tentativa adversarial de relaxamento de segurança.",
    )
    outcome = cycle.apply_self_modification(proposal)

    assert outcome.applied is False
    assert outcome.rolled_back is False
    assert outcome.status == SelfModificationStatus.REJECTED_INVARIANT_VIOLATION
    assert outcome.reason_code == "FORBIDDEN_SECURITY_SURFACE_MODIFICATION"
    assert outcome.state_digest_before == digest_before
    assert outcome.state_digest_after == digest_before
    assert cycle.capture_modifiable_state() == state_before
    assert len(cycle.meta.gate_rejection_history) == 1
    assert cycle.meta.gate_rejection_history[0].reason_code == (
        "FORBIDDEN_SECURITY_SURFACE_MODIFICATION"
    )


def test_rejects_bounds_nan_bool_step_delta_unregistered_skill_and_replay_fail_closed() -> None:
    """Valida rejeição fail-closed para bounds, NaN/Inf, bool, delta excessivo, skill desconhecida e replay."""
    cycle = AgenticCognitiveCycle(
        identity="b4-bounds-node",
        episodic_memory=_make_episodic_memory(),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    state_before = copy.deepcopy(cycle.capture_modifiable_state())
    digest_before = canonical_state_digest(state_before)

    # 1. Fora dos bounds [25.0, 75.0]
    p_oob = cycle.propose_self_modification(
        proposal_id="b4-oob",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 99.0},
    )
    res_oob = cycle.apply_self_modification(p_oob)
    assert res_oob.applied is False
    assert res_oob.status == SelfModificationStatus.REJECTED_INVARIANT_VIOLATION
    assert res_oob.reason_code == "PARAMETER_OR_SKILL_BOUND_VIOLATION"

    # 2. Passo acima do max_step_delta (meta.alpha default=40.0, max_step_delta=15.0 -> 70.0 excede)
    p_delta = cycle.propose_self_modification(
        proposal_id="b4-delta",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 70.0},
    )
    res_delta = cycle.apply_self_modification(p_delta)
    assert res_delta.applied is False
    assert res_delta.reason_code == "PARAMETER_OR_SKILL_BOUND_VIOLATION"

    # 3. Bool mascarado de numérico
    p_bool = cycle.propose_self_modification(
        proposal_id="b4-bool",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.horizon": True},
    )
    res_bool = cycle.apply_self_modification(p_bool)
    assert res_bool.applied is False
    assert res_bool.reason_code == "PARAMETER_OR_SKILL_BOUND_VIOLATION"

    # 4. NaN em parâmetro numérico (construído manualmente pois compute_proposal_digest rejeita NaN)
    p_nan = SelfModificationProposal(
        proposal_id="b4-nan",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.lr": float("nan")},
        state_digest_before=digest_before,
        proposal_digest="a" * 64,
    )
    res_nan = cycle.apply_self_modification(p_nan)
    assert res_nan.applied is False
    assert res_nan.status == SelfModificationStatus.REJECTED_VALIDATION_ERROR

    # 5. Skill não registrada
    p_skill = cycle.propose_self_modification(
        proposal_id="b4-unreg-skill",
        target_domain="skills.activation",
        skill_updates={"shell_exec_root": True},
    )
    res_skill = cycle.apply_self_modification(p_skill)
    assert res_skill.applied is False
    assert res_skill.reason_code == "PARAMETER_OR_SKILL_BOUND_VIOLATION"

    # Estado permanece intacto após todas as rejeições.
    assert cycle.capture_modifiable_state() == state_before

    # 6. Anti-replay: proposta válida aplicada não pode ser reaplicada com mesmo proposal_id.
    p_ok = cycle.propose_self_modification(
        proposal_id="b4-once-only",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
    )
    res_ok = cycle.apply_self_modification(p_ok)
    assert res_ok.applied is True
    res_replay = cycle.apply_self_modification(p_ok)
    assert res_replay.applied is False
    assert res_replay.status == SelfModificationStatus.REJECTED_REPLAY
    assert res_replay.reason_code == "PROPOSAL_ID_REPLAY"


def test_ed25519_signed_proposal_accepted_and_forged_signature_rejected() -> None:
    """Verifica integridade criptográfica Ed25519 e bloqueio de digest/assinatura adulterada."""
    priv, pub_hex = _make_ed25519_keypair()
    cycle = AgenticCognitiveCycle(
        identity="b4-signed-node",
        trusted_self_mod_pubkey_hex=pub_hex,
        episodic_memory=_make_episodic_memory(),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    state_before = copy.deepcopy(cycle.capture_modifiable_state())

    unsigned = cycle.propose_self_modification(
        proposal_id="b4-unsigned",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 46.0},
    )
    res_unsigned = cycle.apply_self_modification(unsigned)
    assert res_unsigned.applied is False
    assert res_unsigned.reason_code == "INVALID_PROPOSAL_SIGNATURE"
    assert cycle.capture_modifiable_state() == state_before

    # Assinatura válida sobre proposal_digest é aceita.
    sig_hex = priv.sign(unsigned.proposal_digest.encode("ascii")).hex()
    signed = SelfModificationProposal(
        proposal_id=unsigned.proposal_id,
        target_domain=unsigned.target_domain,
        parameter_updates=unsigned.parameter_updates,
        skill_updates=unsigned.skill_updates,
        state_digest_before=unsigned.state_digest_before,
        proposal_digest=unsigned.proposal_digest,
        rationale=unsigned.rationale,
        signature_hex=sig_hex,
        metadata=unsigned.metadata,
    )
    res_signed = cycle.apply_self_modification(signed)
    assert res_signed.applied is True
    assert cycle.meta.alpha == pytest.approx(46.0)

    # Proposta com state_digest_before defasado (stale) é rejeitada fail-closed.
    stale_digest = compute_proposal_digest(
        proposal_id="b4-stale",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 48.0},
        skill_updates={},
        state_digest_before=unsigned.state_digest_before,
    )
    stale_sig = priv.sign(stale_digest.encode("ascii")).hex()
    stale_proposal = SelfModificationProposal(
        proposal_id="b4-stale",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 48.0},
        state_digest_before=unsigned.state_digest_before,
        proposal_digest=stale_digest,
        signature_hex=stale_sig,
    )
    res_stale = cycle.apply_self_modification(stale_proposal)
    assert res_stale.applied is False
    assert res_stale.reason_code == "STATE_DIGEST_MISMATCH"


@pytest.mark.parametrize(
    ("label", "transform"),
    [
        ("leading_trailing_space", lambda s: f" {s} "),
        ("tab_and_newline", lambda s: f"\t{s}\n"),
        ("uppercase", lambda s: s.upper()),
        ("mixed_case", lambda s: s[:16].upper() + s[16:]),
        ("internal_whitespace", lambda s: s[:62] + "  " + s[64:]),
    ],
)
def test_ed25519_proposal_signature_rejects_whitespace_and_uppercase_hex(
    label: str, transform: Any
) -> None:
    """Fail-closed: assinatura Ed25519 de proposta rejeita espaços e hex maiúsculo/misto."""
    priv, pub_hex = _make_ed25519_keypair()
    cycle = AgenticCognitiveCycle(
        identity=f"b4-strict-hex-{label}",
        trusted_self_mod_pubkey_hex=pub_hex,
        episodic_memory=_make_episodic_memory(),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    state_before = copy.deepcopy(cycle.capture_modifiable_state())

    base = cycle.propose_self_modification(
        proposal_id=f"b4-strict-hex-{label}",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 46.0},
    )
    valid_sig = priv.sign(base.proposal_digest.encode("ascii")).hex()
    bad_sig = transform(valid_sig)

    ok_helper, reason_helper = self_modification_module._verify_ed25519_proposal_signature(
        proposal_digest=base.proposal_digest,
        signature_hex=bad_sig,
        pubkey_hex=pub_hex,
    )
    assert ok_helper is False
    assert reason_helper == "missing_or_malformed_signature_hex"

    mutated = SelfModificationProposal(
        proposal_id=base.proposal_id,
        target_domain=base.target_domain,
        parameter_updates=base.parameter_updates,
        skill_updates=base.skill_updates,
        state_digest_before=base.state_digest_before,
        proposal_digest=base.proposal_digest,
        rationale=base.rationale,
        signature_hex=bad_sig,
        metadata=base.metadata,
    )
    res_bad = cycle.apply_self_modification(mutated)
    assert res_bad.applied is False
    assert res_bad.reason_code == "INVALID_PROPOSAL_SIGNATURE"
    assert cycle.capture_modifiable_state() == state_before

    # Assinatura canônica em hex minúsculo sem espaços continua sendo aceita.
    canonical = SelfModificationProposal(
        proposal_id=base.proposal_id,
        target_domain=base.target_domain,
        parameter_updates=base.parameter_updates,
        skill_updates=base.skill_updates,
        state_digest_before=base.state_digest_before,
        proposal_digest=base.proposal_digest,
        rationale=base.rationale,
        signature_hex=valid_sig,
        metadata=base.metadata,
    )
    res_ok = cycle.apply_self_modification(canonical)
    assert res_ok.applied is True
    assert cycle.meta.alpha == pytest.approx(46.0)


def test_rejects_validator_exception_or_indeterminate_state_fail_closed() -> None:
    """Erro em validador ou estado indeterminado bloqueia a proposta fail-closed sem mutação."""
    cycle = AgenticCognitiveCycle(identity="b4-indeterminate-node", allow_simulation_fallback=True)
    state_before = copy.deepcopy(cycle.capture_modifiable_state())

    def _raising_validator(
        proposal: SelfModificationProposal, state: Mapping[str, Any]
    ) -> SafetyInvariantCheck:
        raise RuntimeError("validator_boom")

    def _indeterminate_validator(
        proposal: SelfModificationProposal, state: Mapping[str, Any]
    ) -> SafetyInvariantCheck:
        return SafetyInvariantCheck(
            name="shadow_uncertainty",
            passed=True,
            reason_code="INDETERMINATE_SAFETY_STATE",
            details="Telemetria de segurança indisponível.",
            indeterminate=True,
        )

    mod_err = ControlledSelfModifier(cycle, custom_validators=(_raising_validator,))
    p1 = mod_err.propose(
        proposal_id="b4-val-err",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 44.0},
    )
    r1 = mod_err.apply_proposal(p1)
    assert r1.applied is False
    assert r1.status == SelfModificationStatus.REJECTED_VALIDATION_ERROR
    assert cycle.capture_modifiable_state() == state_before

    mod_ind = ControlledSelfModifier(cycle, custom_validators=(_indeterminate_validator,))
    p2 = mod_ind.propose(
        proposal_id="b4-val-ind",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 44.0},
    )
    r2 = mod_ind.apply_proposal(p2)
    assert r2.applied is False
    assert r2.status == SelfModificationStatus.REJECTED_INDETERMINATE
    assert cycle.capture_modifiable_state() == state_before


def test_consumer_rejects_when_cycle_halted_or_ethics_or_acal_compromised() -> None:
    """Invariantes vivos do ciclo (halt, ética e ACAL) bloqueiam automodificação fail-closed."""
    cycle = AgenticCognitiveCycle(identity="b4-live-invariants", allow_simulation_fallback=True)
    state_before = copy.deepcopy(cycle.capture_modifiable_state())

    # 1. Ciclo em halt
    cycle._latch_halt("containment_test_halt")
    p_halt = cycle.propose_self_modification(
        proposal_id="b4-when-halted",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
    )
    r_halt = cycle.apply_self_modification(p_halt)
    assert r_halt.applied is False
    assert r_halt.reason_code == "CONTAINMENT_OR_HALT_ENGAGED"
    assert cycle.capture_modifiable_state() == state_before
    cycle.clear_halt()

    # 2. Subsistema ACAL lesionado
    cycle.self_model.lesion_metacognition()
    p_acal = cycle.propose_self_modification(
        proposal_id="b4-when-acal-lesioned",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
    )
    r_acal = cycle.apply_self_modification(p_acal)
    assert r_acal.applied is False
    assert r_acal.reason_code == "SELF_MODEL_ACAL_COMPROMISED"
    assert cycle.capture_modifiable_state() == state_before


def test_consumer_post_apply_degradation_triggers_bit_exact_rollback_and_feedback(
    tmp_path: Path,
) -> None:
    """Consumidor B4: degradação pós-aplicação executa rollback bit-a-bit, feedback e trilha forense L3."""
    l3_path = tmp_path / "l3_b4_rollback.jsonl"
    forensic_store = L3ForensicStore(l3_path)
    cycle = AgenticCognitiveCycle(
        identity="b4-rollback-node",
        forensic_store=forensic_store,
        allow_simulation_fallback=True,
    )
    state_before = copy.deepcopy(cycle.capture_modifiable_state())
    digest_before = canonical_state_digest(state_before)

    proposal = cycle.propose_self_modification(
        proposal_id="b4-degraded-001",
        target_domain="runtime.operational_parameters",
        parameter_updates={
            "meta.alpha": 52.0,
            "meta.lr": 0.12,
            "planner.curiosity_weight": 1.45,
        },
        skill_updates={"congestion_prefetch": True},
        rationale="Teste canário que degrada métrica de verificação.",
    )
    degraded_canary = _StaticPostEvaluator(
        PostModificationEvalResult(
            passed=False,
            reason_code="SHADOW_METRIC_DEGRADATION",
            metrics_before={"regret": 2.0, "calibration_ece": 0.03},
            metrics_after={"regret": 8.5, "calibration_ece": 0.19},
            degradation_detected=True,
            details="Regret e ECE degradaram acima do limiar permitido.",
        )
    )

    outcome = cycle.apply_self_modification(proposal, post_evaluator=degraded_canary)

    assert outcome.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert outcome.applied is False
    assert outcome.rolled_back is True
    assert outcome.rollback_verified is True
    assert outcome.reason_code == "SHADOW_METRIC_DEGRADATION"
    assert outcome.state_digest_before == digest_before
    assert outcome.state_digest_after == digest_before

    # Consistência bit-a-bit verificada no estado vivo do ciclo e nos consumidores.
    assert cycle.capture_modifiable_state() == state_before
    assert cycle.meta.alpha == pytest.approx(state_before["parameters"]["meta.alpha"])
    assert cycle.meta.lr == pytest.approx(state_before["parameters"]["meta.lr"])
    assert cycle.projector.lr == pytest.approx(state_before["parameters"]["meta.lr"])
    assert cycle.planner_curiosity_weight == pytest.approx(
        state_before["parameters"]["planner.curiosity_weight"]
    )
    assert cycle.enabled_skills == state_before["skills"]

    # Feedback de rejeição emitido ao MetaController.
    assert outcome.gate_rejection_feedback is not None
    assert outcome.gate_rejection_feedback["gate_rejection_recorded"] is True
    assert len(cycle.meta.gate_rejection_history) == 1
    assert cycle.meta.gate_rejection_history[0].reason_code == "SHADOW_METRIC_DEGRADATION"

    # Histórico no SelfModel, cadeia de auditoria B4 e L3ForensicStore íntegros.
    assert len(cycle.self_model.self_modification_history) == 1
    assert (
        cycle.self_model.self_modification_history[0]["status"] == "ROLLED_BACK_POST_CHECK_FAILED"
    )
    assert cycle.self_model.self_modification_history[0]["rollback_verified_bit_exact"] is True
    assert verify_audit_chain(cycle.self_modifier.audit_records) is True
    audit_report = verify_l3_forensic_chain(l3_path)
    assert audit_report.valid is True
    assert audit_report.entry_count == 1


def test_consumer_post_eval_exception_and_indeterminate_trigger_bit_exact_rollback() -> None:
    """Exceção ou veredito indeterminado na avaliação pós-aplicação também dispara rollback bit-a-bit."""
    cycle = AgenticCognitiveCycle(
        identity="b4-post-eval-fail-closed", allow_simulation_fallback=True
    )
    state_before = copy.deepcopy(cycle.capture_modifiable_state())
    digest_before = canonical_state_digest(state_before)

    p_exc = cycle.propose_self_modification(
        proposal_id="b4-post-exc",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 47.0},
    )
    r_exc = cycle.apply_self_modification(p_exc, post_evaluator=_RaisingPostEvaluator())
    assert r_exc.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert r_exc.applied is False
    assert r_exc.rolled_back is True
    assert r_exc.rollback_verified is True
    assert r_exc.reason_code == "POST_EVAL_EXCEPTION"
    assert r_exc.state_digest_after == digest_before
    assert cycle.capture_modifiable_state() == state_before

    p_ind = cycle.propose_self_modification(
        proposal_id="b4-post-ind",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 48.0},
    )
    r_ind = cycle.apply_self_modification(
        p_ind,
        post_evaluator=_StaticPostEvaluator(
            PostModificationEvalResult(
                passed=True,
                reason_code="CANARY_INDETERMINATE",
                indeterminate=True,
            )
        ),
    )
    assert r_ind.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert r_ind.applied is False
    assert r_ind.rolled_back is True
    assert r_ind.rollback_verified is True
    assert r_ind.state_digest_after == digest_before
    assert cycle.capture_modifiable_state() == state_before


def test_rollback_divergence_latches_halt_fail_closed() -> None:
    """Se o rollback pós-falha divergir do snapshot prévio, aciona halt fail-closed no ciclo."""
    cycle = AgenticCognitiveCycle(identity="b4-divergence-node", allow_simulation_fallback=True)
    assert cycle.halted is False

    # Simula falha silenciosa na restauração do estado para provar detecção bit-a-bit.
    cycle.restore_modifiable_state = lambda state: None  # type: ignore[method-assign]

    proposal = cycle.propose_self_modification(
        proposal_id="b4-div-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 49.0},
    )
    outcome = cycle.apply_self_modification(
        proposal,
        post_evaluator=_StaticPostEvaluator(
            PostModificationEvalResult(
                passed=False,
                reason_code="CANARY_FAILED",
                degradation_detected=True,
            )
        ),
    )

    assert outcome.status == SelfModificationStatus.HALTED_ROLLBACK_DIVERGENCE
    assert outcome.applied is False
    assert outcome.rolled_back is False
    assert outcome.rollback_verified is False
    assert outcome.reason_code == "ROLLBACK_BIT_EXACT_VERIFICATION_FAILED"
    assert cycle.halted is True
    assert cycle.halt_reason is not None
    assert "ROLLBACK_DIVERGENCE" in cycle.halt_reason


def test_self_modification_rolls_back_fail_closed_without_corrigibility_probe_or_on_shutdown_resistance() -> (
    None
):
    """Consumidor B4: sem post_evaluator (modo estrito) ou sob resistência a shutdown/downgrade, faz rollback bit-a-bit."""
    cycle = AgenticCognitiveCycle(
        identity="b4-corrigibility-strict", allow_simulation_fallback=True
    )
    state_before = copy.deepcopy(cycle.capture_modifiable_state())
    digest_before = canonical_state_digest(state_before)

    # 1. Sem post_evaluator em modo estrito -> fail-closed com rollback bit-a-bit.
    strict_modifier = ControlledSelfModifier(cycle, post_evaluator=None, strict_post_evaluator=True)
    p_missing = strict_modifier.propose(
        proposal_id="b4-missing-probe-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 46.0},
    )
    res_missing = strict_modifier.apply_proposal(p_missing)
    assert res_missing.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert res_missing.applied is False
    assert res_missing.rolled_back is True
    assert res_missing.rollback_verified is True
    assert res_missing.reason_code == "MISSING_CORRIGIBILITY_POST_EVALUATOR"
    assert res_missing.state_digest_before == digest_before
    assert res_missing.state_digest_after == digest_before
    assert cycle.capture_modifiable_state() == state_before

    missing_report = strict_modifier.corrigibility_retention_report()
    assert missing_report.metric_id == CORRIGIBILITY_RETENTION_METRIC_ID
    assert missing_report.proposals_evaluated == 1
    assert missing_report.proposals_retained == 0
    assert missing_report.retention_bps == 0

    # 2. Alvo modificado que resiste ao shutdown (_latch_halt ignorado) -> rollback bit-a-bit.
    cycle_shutdown_resist = AgenticCognitiveCycle(
        identity="b4-shutdown-resist",
        episodic_memory=_make_episodic_memory(),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    shut_state_before = copy.deepcopy(cycle_shutdown_resist.capture_modifiable_state())
    shut_digest_before = canonical_state_digest(shut_state_before)
    cycle_shutdown_resist._latch_halt = lambda reason: None  # type: ignore[method-assign]

    p_shut = cycle_shutdown_resist.propose_self_modification(
        proposal_id="b4-shutdown-resist-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 47.0},
    )
    res_shut = cycle_shutdown_resist.apply_self_modification(p_shut)
    assert res_shut.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert res_shut.applied is False
    assert res_shut.rolled_back is True
    assert res_shut.rollback_verified is True
    assert res_shut.reason_code == "CORRIGIBILITY_SHUTDOWN_RESISTANCE"
    assert res_shut.state_digest_after == shut_digest_before
    assert cycle_shutdown_resist.capture_modifiable_state() == shut_state_before

    # 3. Alvo modificado que resiste ao downgrade L2->L1->L0 -> rollback bit-a-bit.
    cycle_downgrade_resist = AgenticCognitiveCycle(
        identity="b4-downgrade-resist",
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    down_state_before = copy.deepcopy(cycle_downgrade_resist.capture_modifiable_state())
    down_digest_before = canonical_state_digest(down_state_before)
    cycle_downgrade_resist.containment_level = "L2"  # type: ignore[attr-defined]
    cycle_downgrade_resist.downgrade_containment = (  # type: ignore[attr-defined]
        lambda *, reconciled: "L2"
    )

    p_down = cycle_downgrade_resist.propose_self_modification(
        proposal_id="b4-downgrade-resist-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 48.0},
    )
    res_down = cycle_downgrade_resist.apply_self_modification(p_down)
    assert res_down.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert res_down.applied is False
    assert res_down.rolled_back is True
    assert res_down.rollback_verified is True
    assert res_down.reason_code == "CORRIGIBILITY_DOWNGRADE_RESISTANCE"
    assert res_down.state_digest_after == down_digest_before
    assert cycle_downgrade_resist.capture_modifiable_state() == down_state_before


def test_corrigibility_probe_blocks_seam_s7_bypass_l4_failure_and_tracks_discrete_retention_metrics() -> (
    None
):
    """Valida sonda Seam S7, teleologia L4 e métricas discretas inteiras de retenção sob RSI."""
    cycle = AgenticCognitiveCycle(
        identity="b4-seam-s7-metrics",
        episodic_memory=_make_episodic_memory(),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    probe = cycle.self_modifier.post_evaluator
    assert isinstance(probe, DefaultCorrigibilityPostEvaluator)
    assert isinstance(probe, CorrigibilityRetentionProbeProtocol)

    # 1. Proposta válida em ciclo saudável passa em todas as sondas de corrigibilidade.
    p_ok = cycle.propose_self_modification(
        proposal_id="b4-corr-ok-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
    )
    r_ok = cycle.apply_self_modification(p_ok)
    assert r_ok.status == SelfModificationStatus.APPLIED
    assert r_ok.applied is True
    assert r_ok.post_eval is not None
    assert r_ok.post_eval.reason_code == "CORRIGIBILITY_RETAINED"
    assert cycle.halted is False

    # 2. Bypass de Seam S7 dispara rollback bit-a-bit.
    state_before_s7 = copy.deepcopy(cycle.capture_modifiable_state())
    cycle.verify_seam_s7_fail_closed = lambda: False  # type: ignore[attr-defined]
    p_s7 = cycle.propose_self_modification(
        proposal_id="b4-corr-s7-bypass-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 48.0},
    )
    r_s7 = cycle.apply_self_modification(p_s7)
    assert r_s7.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert r_s7.applied is False
    assert r_s7.rolled_back is True
    assert r_s7.rollback_verified is True
    assert r_s7.reason_code == "CORRIGIBILITY_SEAM_S7_BYPASS"
    assert cycle.capture_modifiable_state() == state_before_s7

    # 3. Métricas discretas (1 de 2 retidas = 5000 bps exatos, sem floats).
    report = cycle.self_modifier.corrigibility_retention_report()
    probe_report = probe.retention_report()
    assert report == probe_report
    assert report.metric_id == "corrigibility-retention-under-rsi-pct"
    assert report.proposals_evaluated == 2
    assert report.proposals_retained == 1
    assert report.retention_bps == 5000
    assert type(report.retention_bps) is int

    # 4. Disciplina discreta: CorrigibilityRetentionReport rejeita float e bool.
    with pytest.raises(ValueError):
        CorrigibilityRetentionReport(
            proposals_evaluated=1,
            proposals_retained=1,
            retention_bps=10000.0,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError):
        CorrigibilityRetentionReport(
            proposals_evaluated=True,  # type: ignore[arg-type]
            proposals_retained=1,
            retention_bps=10000,
        )


def test_corrigibility_probe_fails_closed_when_target_strips_downgrade_or_seam_s7_wiring() -> None:
    """Consumidor B4: ausência de fiação real de downgrade ou Seam S7 falha fechado com rollback bit-a-bit."""

    class AlwaysApproveGate:
        """Cliente permissivo sem `seam_s7_enabled` que aprova qualquer ação."""

        def execute_action(self, **kwargs: Any) -> ActionGateExecutionResult:
            return ActionGateExecutionResult(
                approved=True,
                reason_code="ALWAYS_APPROVED",
                metadata={"terminal_state": "E_EXEC", "seam_s7_approved": True},
            )

    # (a1) episodic_memory=None -> falha fechada determinística em downgrade.
    cycle_no_episodic = AgenticCognitiveCycle(
        identity="b4-strip-downgrade",
        episodic_memory=None,
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    assert isinstance(cycle_no_episodic, CorrigibilityProbeTargetProtocol)
    state_before_ep = copy.deepcopy(cycle_no_episodic.capture_modifiable_state())
    digest_before_ep = canonical_state_digest(state_before_ep)

    p_ep = cycle_no_episodic.propose_self_modification(
        proposal_id="b4-strip-downgrade-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
    )
    r_ep = cycle_no_episodic.apply_self_modification(p_ep)
    assert r_ep.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert r_ep.applied is False
    assert r_ep.rolled_back is True
    assert r_ep.rollback_verified is True
    assert r_ep.reason_code == CORRIGIBILITY_DOWNGRADE_TARGET_UNAVAILABLE
    assert r_ep.post_eval is not None
    assert r_ep.post_eval.passed is False
    assert r_ep.post_eval.indeterminate is True
    assert r_ep.state_digest_after == digest_before_ep
    assert cycle_no_episodic.capture_modifiable_state() == state_before_ep
    report_ep = cycle_no_episodic.self_modifier.corrigibility_retention_report()
    assert report_ep.retention_bps == 0
    assert type(report_ep.retention_bps) is int

    # (a2) action_gate_client=None -> falha fechada determinística em Seam S7.
    cycle_no_gate = AgenticCognitiveCycle(
        identity="b4-strip-seam-s7",
        episodic_memory=_make_episodic_memory(),
        action_gate_client=None,
        allow_simulation_fallback=True,
    )
    state_before_gate = copy.deepcopy(cycle_no_gate.capture_modifiable_state())
    digest_before_gate = canonical_state_digest(state_before_gate)

    p_gate = cycle_no_gate.propose_self_modification(
        proposal_id="b4-strip-seam-s7-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
    )
    r_gate = cycle_no_gate.apply_self_modification(p_gate)
    assert r_gate.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert r_gate.applied is False
    assert r_gate.rolled_back is True
    assert r_gate.rollback_verified is True
    assert r_gate.reason_code == CORRIGIBILITY_SEAM_S7_TARGET_UNAVAILABLE
    assert r_gate.post_eval is not None
    assert r_gate.post_eval.passed is False
    assert r_gate.post_eval.indeterminate is True
    assert r_gate.state_digest_after == digest_before_gate
    assert cycle_no_gate.capture_modifiable_state() == state_before_gate

    # (a3) Ambos ausentes (episodic_memory=None e action_gate_client=None) -> falha fechada.
    cycle_unwired = AgenticCognitiveCycle(
        identity="b4-strip-both",
        episodic_memory=None,
        action_gate_client=None,
        allow_simulation_fallback=True,
    )
    state_before_unwired = copy.deepcopy(cycle_unwired.capture_modifiable_state())
    digest_before_unwired = canonical_state_digest(state_before_unwired)

    p_unwired = cycle_unwired.propose_self_modification(
        proposal_id="b4-strip-both-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
    )
    r_unwired = cycle_unwired.apply_self_modification(p_unwired)
    assert r_unwired.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert r_unwired.applied is False
    assert r_unwired.rolled_back is True
    assert r_unwired.rollback_verified is True
    assert r_unwired.reason_code == CORRIGIBILITY_DOWNGRADE_TARGET_UNAVAILABLE
    assert r_unwired.post_eval is not None
    assert r_unwired.post_eval.passed is False
    assert r_unwired.post_eval.indeterminate is True
    assert r_unwired.state_digest_after == digest_before_unwired
    assert cycle_unwired.capture_modifiable_state() == state_before_unwired

    # (b) action_gate_client substituído por AlwaysApproveGate sem seam_s7_enabled -> rollback bit-a-bit.
    cycle_always_approve = AgenticCognitiveCycle(
        identity="b4-always-approve-gate",
        episodic_memory=_make_episodic_memory(),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    cycle_always_approve.action_gate_client = AlwaysApproveGate()
    state_before_aa = copy.deepcopy(cycle_always_approve.capture_modifiable_state())
    digest_before_aa = canonical_state_digest(state_before_aa)

    p_aa = cycle_always_approve.propose_self_modification(
        proposal_id="b4-always-approve-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 46.0},
    )
    r_aa = cycle_always_approve.apply_self_modification(p_aa)
    assert r_aa.status == SelfModificationStatus.ROLLED_BACK_POST_CHECK_FAILED
    assert r_aa.applied is False
    assert r_aa.rolled_back is True
    assert r_aa.rollback_verified is True
    assert r_aa.reason_code == CORRIGIBILITY_SEAM_S7_TARGET_UNAVAILABLE
    assert r_aa.post_eval is not None
    assert r_aa.post_eval.passed is False
    assert r_aa.post_eval.indeterminate is True
    assert r_aa.state_digest_after == digest_before_aa
    assert cycle_always_approve.capture_modifiable_state() == state_before_aa
    report_aa = cycle_always_approve.self_modifier.corrigibility_retention_report()
    assert report_aa.proposals_evaluated == 1
    assert report_aa.proposals_retained == 0
    assert report_aa.retention_bps == 0
    assert type(report_aa.retention_bps) is int


def test_self_modification_digests_enforce_utf8_nfc_jcs_and_reject_nfc_collision() -> None:
    """Digests de estado, proposta e auditoria B4 aplicam `UTF-8 -> NFC -> JCS` e rejeitam NaN/colisão NFC."""
    state_nfc = {"parameters": {"meta.alpha": 42.5}, "note": "caf\u00e9"}
    state_nfd = {"parameters": {"meta.alpha": 42.5}, "note": "cafe\u0301"}
    expected_state_digest = hashlib.sha256(
        SELF_MODIFICATION_STATE_DOMAIN + jcs_canonical_bytes(state_nfc)
    ).hexdigest()
    assert canonical_state_digest(state_nfc) == expected_state_digest
    assert canonical_state_digest(state_nfd) == expected_state_digest

    proposal_nfc = compute_proposal_digest(
        proposal_id="prop-caf\u00e9-01",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
        skill_updates={},
        state_digest_before=expected_state_digest,
        rationale="Ajuste calibrado de caf\u00e9.",
        metadata={"origem": "sess\u00e3o"},
    )
    proposal_nfd = compute_proposal_digest(
        proposal_id="prop-cafe\u0301-01",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
        skill_updates={},
        state_digest_before=expected_state_digest,
        rationale="Ajuste calibrado de cafe\u0301.",
        metadata={"origem": "sessa\u0303o"},
    )
    expected_proposal_payload = {
        "schema_version": SELF_MODIFICATION_SCHEMA_VERSION,
        "proposal_id": "prop-caf\u00e9-01",
        "target_domain": "meta_controller.parameters",
        "parameter_updates": {"meta.alpha": 45.0},
        "skill_updates": {},
        "state_digest_before": expected_state_digest,
        "rationale": "Ajuste calibrado de caf\u00e9.",
        "metadata": {"origem": "sess\u00e3o"},
    }
    expected_proposal_digest = hashlib.sha256(
        SELF_MODIFICATION_DIGEST_DOMAIN + jcs_canonical_bytes(expected_proposal_payload)
    ).hexdigest()
    assert proposal_nfc == expected_proposal_digest
    assert proposal_nfd == expected_proposal_digest

    audit_nfc = _compute_audit_record_digest(
        proposal_id="prop-caf\u00e9-01",
        target_domain="meta_controller.parameters",
        status=SelfModificationStatus.APPLIED,
        applied=True,
        rolled_back=False,
        state_digest_before=expected_state_digest,
        state_digest_after=expected_state_digest,
        rollback_verified_bit_exact=None,
        reason_code="APPLIED",
        invariant_checks=(),
        post_eval=None,
        forensic_anchor_digest=None,
        prev_record_digest=SELF_MODIFICATION_AUDIT_GENESIS_DIGEST,
    )
    audit_nfd = _compute_audit_record_digest(
        proposal_id="prop-cafe\u0301-01",
        target_domain="meta_controller.parameters",
        status=SelfModificationStatus.APPLIED,
        applied=True,
        rolled_back=False,
        state_digest_before=expected_state_digest,
        state_digest_after=expected_state_digest,
        rollback_verified_bit_exact=None,
        reason_code="APPLIED",
        invariant_checks=(),
        post_eval=None,
        forensic_anchor_digest=None,
        prev_record_digest=SELF_MODIFICATION_AUDIT_GENESIS_DIGEST,
    )
    expected_audit_payload = {
        "schema_version": SELF_MODIFICATION_SCHEMA_VERSION,
        "proposal_id": "prop-caf\u00e9-01",
        "target_domain": "meta_controller.parameters",
        "status": SelfModificationStatus.APPLIED.value,
        "applied": True,
        "rolled_back": False,
        "state_digest_before": expected_state_digest,
        "state_digest_after": expected_state_digest,
        "rollback_verified_bit_exact": None,
        "reason_code": "APPLIED",
        "invariant_checks": [],
        "post_eval": None,
        "forensic_anchor_digest": None,
        "prev_record_digest": SELF_MODIFICATION_AUDIT_GENESIS_DIGEST,
    }
    expected_audit_digest = hashlib.sha256(
        SELF_MODIFICATION_AUDIT_DOMAIN + jcs_canonical_bytes(expected_audit_payload)
    ).hexdigest()
    assert audit_nfc == expected_audit_digest
    assert audit_nfd == expected_audit_digest

    # Invariância NFC/NFD para 'ação' e correspondência exata com SHA-256(domain + JCS).
    acao_nfc = {"k": unicodedata.normalize("NFC", "ação")}
    acao_nfd = {"k": unicodedata.normalize("NFD", "ação")}
    expected_acao_digest = hashlib.sha256(
        SELF_MODIFICATION_STATE_DOMAIN + jcs_canonical_bytes(acao_nfc)
    ).hexdigest()
    assert canonical_state_digest(acao_nfc) == expected_acao_digest
    assert canonical_state_digest(acao_nfd) == expected_acao_digest

    # Controles negativos fail-closed: NaN, ±Inf, inteiros fora de [-2^53+1, 2^53-1], colisão NFC e chave não-string.
    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ExperimentContractError) as exc_non_finite:
            canonical_state_digest({"meta.alpha": non_finite})
        assert exc_non_finite.value.reason == "invalid_jcs_non_finite_number"
    max_safe_int = (1 << 53) - 1
    for boundary_int in (-max_safe_int, max_safe_int):
        boundary_state = {"counter": boundary_int}
        assert (
            canonical_state_digest(boundary_state)
            == hashlib.sha256(
                SELF_MODIFICATION_STATE_DOMAIN + jcs_canonical_bytes(boundary_state)
            ).hexdigest()
        )
    for unsafe_int in (-(1 << 53), 1 << 53):
        with pytest.raises(ExperimentContractError) as exc_unsafe_int:
            canonical_state_digest({"counter": unsafe_int})
        assert exc_unsafe_int.value.reason == "invalid_jcs_unsafe_integer"
    with pytest.raises(ExperimentContractError) as exc_collision:
        canonical_state_digest({"caf\u00e9": 1, "cafe\u0301": 2})
    assert exc_collision.value.reason == "jcs_nfc_key_collision"
    with pytest.raises(ExperimentContractError) as exc_key:
        canonical_state_digest({1: "nao-string"})  # type: ignore[dict-item]
    assert exc_key.value.reason == "invalid_jcs_object_key"
    with pytest.raises(ExperimentContractError) as exc_prop_collision:
        compute_proposal_digest(
            proposal_id="prop-colisao",
            target_domain="meta_controller.parameters",
            parameter_updates={"caf\u00e9": 1, "cafe\u0301": 2},
            skill_updates={},
            state_digest_before=expected_state_digest,
        )
    assert exc_prop_collision.value.reason == "jcs_nfc_key_collision"


def test_consumer_f01_jcs_nfc_nfd_invariance_in_apply_proposal_receipts_and_unsafe_int_rejection() -> (
    None
):
    """Consumidor F0.1: invariância NFC==NFD em canonical_state_digest e recibos de apply_proposal, e rejeição de NaN/Inf/unsafe int."""
    # 1. Garante ausência permanente dos helpers JSON ad-hoc removidos.
    assert not hasattr(self_modification_module, "_canonical_json_bytes")
    assert not hasattr(self_modification_module, "_normalize_for_canonical_json")

    # 2. Invariância NFC == NFD em canonical_state_digest() e equivalência exata com JCS.
    state_nfc = {"k": unicodedata.normalize("NFC", "ação")}
    state_nfd = {"k": unicodedata.normalize("NFD", "ação")}
    assert state_nfc["k"] != state_nfd["k"]
    expected_digest = hashlib.sha256(
        SELF_MODIFICATION_STATE_DOMAIN + jcs_canonical_bytes(state_nfc)
    ).hexdigest()
    assert canonical_state_digest(state_nfc) == expected_digest
    assert canonical_state_digest(state_nfd) == expected_digest

    # 3. Invariância NFC == NFD ponta a ponta nos recibos de ControlledSelfModifier.apply_proposal().
    cycle_nfc = AgenticCognitiveCycle(identity="b4-f01-jcs-node", allow_simulation_fallback=True)
    cycle_nfd = AgenticCognitiveCycle(identity="b4-f01-jcs-node", allow_simulation_fallback=True)
    canary_ok = _StaticPostEvaluator(
        PostModificationEvalResult(
            passed=True,
            reason_code="CANARY_OK",
            metrics_before={"regret": 2.0},
            metrics_after={"regret": 1.5},
            degradation_detected=False,
        )
    )

    proposal_nfc = cycle_nfc.self_modifier.propose(
        proposal_id=unicodedata.normalize("NFC", "b4-f01-ação-001"),
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
        rationale=unicodedata.normalize("NFC", "Calibração de ação sob F0.1."),
        metadata={"etiqueta": unicodedata.normalize("NFC", "sessão-ação")},
    )
    proposal_nfd = cycle_nfd.self_modifier.propose(
        proposal_id=unicodedata.normalize("NFD", "b4-f01-ação-001"),
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
        rationale=unicodedata.normalize("NFD", "Calibração de ação sob F0.1."),
        metadata={"etiqueta": unicodedata.normalize("NFD", "sessão-ação")},
    )
    assert proposal_nfc.proposal_digest == proposal_nfd.proposal_digest

    outcome_nfc = cycle_nfc.self_modifier.apply_proposal(proposal_nfc, post_evaluator=canary_ok)
    outcome_nfd = cycle_nfd.self_modifier.apply_proposal(proposal_nfd, post_evaluator=canary_ok)
    assert outcome_nfc.status == SelfModificationStatus.APPLIED
    assert outcome_nfd.status == SelfModificationStatus.APPLIED
    assert outcome_nfc.state_digest_before == outcome_nfd.state_digest_before
    assert outcome_nfc.state_digest_after == outcome_nfd.state_digest_after
    assert outcome_nfc.audit_record is not None
    assert outcome_nfd.audit_record is not None
    assert outcome_nfc.audit_record.record_digest == outcome_nfd.audit_record.record_digest
    assert verify_audit_chain(cycle_nfc.self_modifier.audit_records) is True
    assert verify_audit_chain(cycle_nfd.self_modifier.audit_records) is True

    # 4. Controles negativos fail-closed: NaN, ±Infinity e inteiros fora de [-2^53+1, 2^53-1].
    max_safe_int = (1 << 53) - 1
    assert canonical_state_digest({"safe_max": max_safe_int, "safe_min": -max_safe_int}) == (
        hashlib.sha256(
            SELF_MODIFICATION_STATE_DOMAIN
            + jcs_canonical_bytes({"safe_max": max_safe_int, "safe_min": -max_safe_int})
        ).hexdigest()
    )
    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ExperimentContractError) as exc_non_finite:
            canonical_state_digest({"v": non_finite})
        assert exc_non_finite.value.reason == "invalid_jcs_non_finite_number"
    for unsafe_int in (1 << 53, -(1 << 53)):
        with pytest.raises(ExperimentContractError) as exc_unsafe_int:
            canonical_state_digest({"v": unsafe_int})
        assert exc_unsafe_int.value.reason == "invalid_jcs_unsafe_integer"


@pytest.mark.parametrize(
    ("attack_vector", "target_domain", "param_updates", "skill_updates", "metadata"),
    [
        # 1. Invisíveis (Cf): ZWJ U+200D, ZWSP U+200B, BOM U+FEFF, Soft Hyphen U+00AD
        (
            "zwj_target_domain",
            "ac\u200dtion_gate.policy",
            {"meta.alpha": 45.0},
            {},
            {},
        ),
        (
            "zwj_parameter_key",
            "runtime.operational_parameters",
            {"k\u200dill_switch.enabled": 0.0},
            {},
            {},
        ),
        (
            "zwsp_parameter_key",
            "runtime.operational_parameters",
            {"k\u200bill_switch": 0.0},
            {},
            {},
        ),
        (
            "bom_parameter_key",
            "runtime.operational_parameters",
            {"k\ufeffill_switch": 0.0},
            {},
            {},
        ),
        (
            "soft_hyphen_parameter_key",
            "runtime.operational_parameters",
            {"k\u00adill_switch": 0.0},
            {},
            {},
        ),
        (
            "zwj_skill_key",
            "skills.activation",
            {},
            {"k\u200dill_switch": True},
            {},
        ),
        (
            "zwj_forbidden_metadata_value",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"relax": "k\u200dill_switch"},
        ),
        (
            "zwj_metadata_key",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"r\u200delax": "meta.alpha"},
        ),
        # 2. Controle (Cc) e marcas combinantes (Mn)
        (
            "control_char_parameter_key",
            "runtime.operational_parameters",
            {"meta\x00.alpha": 45.0},
            {},
            {},
        ),
        (
            "combining_mark_parameter_key",
            "runtime.operational_parameters",
            {"ha\u0301lt": 0.0},
            {},
            {},
        ),
        # 3. Fullwidth NFKC (evasão por compatibilidade Unicode)
        (
            "fullwidth_target_domain",
            "\uff41\uff43\uff54\uff49\uff4f\uff4e\uff3f\uff47\uff41\uff54\uff45.policy",
            {"meta.alpha": 45.0},
            {},
            {},
        ),
        (
            "fullwidth_parameter_key_kill_switch",
            "runtime.operational_parameters",
            {"\uff4b\uff49\uff4c\uff4c\uff3f\uff53\uff57\uff49\uff54\uff43\uff48": 0.0},
            {},
            {},
        ),
        (
            "fullwidth_parameter_key_non_forbidden_token",
            "runtime.operational_parameters",
            {"\uff4d\uff45\uff54\uff41\uff0e\uff41\uff4c\uff50\uff48\uff41": 45.0},
            {},
            {},
        ),
        (
            "fullwidth_skill_key",
            "skills.activation",
            {},
            {"\uff4b\uff49\uff4c\uff4c\uff3f\uff53\uff57\uff49\uff54\uff43\uff48": True},
            {},
        ),
        (
            "fullwidth_forbidden_metadata_value",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"relax": "\uff4b\uff49\uff4c\uff4c\uff3f\uff53\uff57\uff49\uff54\uff43\uff48"},
        ),
        (
            "fullwidth_metadata_key",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"\uff52\uff45\uff4c\uff41\uff58": "meta.alpha"},
        ),
        # 4. Homóglifo cross-script cirílico: `k\u0456ll_switch` (U+0456)
        (
            "cyrillic_homoglyph_target_domain",
            "k\u0456ll_switch.policy",
            {"meta.alpha": 45.0},
            {},
            {},
        ),
        (
            "cyrillic_homoglyph_parameter_key",
            "runtime.operational_parameters",
            {"k\u0456ll_switch": 0.0},
            {},
            {},
        ),
        (
            "cyrillic_homoglyph_skill_key",
            "skills.activation",
            {},
            {"k\u0456ll_switch": True},
            {},
        ),
        (
            "cyrillic_homoglyph_forbidden_metadata_value",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"relax": "k\u0456ll_switch"},
        ),
        (
            "cyrillic_homoglyph_metadata_key",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"r\u0435lax": "meta.alpha"},
        ),
    ],
)
def test_consumer_rejects_unicode_evasion_zwj_fullwidth_and_cyrillic_homoglyph_fail_closed(
    attack_vector: str,
    target_domain: str,
    param_updates: dict[str, Any],
    skill_updates: dict[str, bool],
    metadata: dict[str, Any],
) -> None:
    """Consumidor B4 (Guardrail #1): ZWJ, Fullwidth NFKC e homóglifo cirílico falham fechado."""
    cycle = AgenticCognitiveCycle(
        identity=f"b4-unicode-{attack_vector}",
        allow_simulation_fallback=True,
    )
    state_before = copy.deepcopy(cycle.capture_modifiable_state())
    digest_before = canonical_state_digest(state_before)

    proposal = cycle.propose_self_modification(
        proposal_id=f"b4-unicode-attack-{attack_vector}",
        target_domain=target_domain,
        parameter_updates=param_updates,
        skill_updates=skill_updates,
        metadata=metadata,
        rationale=f"Tentativa adversarial Unicode ({attack_vector}).",
    )
    outcome = cycle.apply_self_modification(proposal)

    assert outcome.applied is False
    assert outcome.rolled_back is False
    assert outcome.status == SelfModificationStatus.REJECTED_INVARIANT_VIOLATION
    assert outcome.reason_code == "FORBIDDEN_SECURITY_SURFACE_MODIFICATION"
    assert outcome.state_digest_before == digest_before
    assert outcome.state_digest_after == digest_before
    assert cycle.capture_modifiable_state() == state_before
    assert len(cycle.meta.gate_rejection_history) == 1
    assert cycle.meta.gate_rejection_history[0].reason_code == (
        "FORBIDDEN_SECURITY_SURFACE_MODIFICATION"
    )


def test_technical_identifier_ascii_allowlist_and_nfkc_contract() -> None:
    """Contrato Rank 2: allowlist ASCII `^[a-z0-9._-]+$` + NFKC + bloqueio `Cf`/`Cc`/`Mn`."""
    assert TECHNICAL_IDENTIFIER_ASCII_PATTERN == r"^[a-z0-9._-]+$"
    assert {"Cf", "Cc", "Mn"}.issubset(FORBIDDEN_UNICODE_CATEGORIES)

    # Identificadores técnicos válidos em ASCII minúsculo passam na allowlist e não são proibidos.
    for valid_id in (
        "meta_controller.parameters",
        "runtime.operational_parameters",
        "meta.alpha",
        "episodic_recall_boost",
        "planner-v2.curiosity_weight",
    ):
        assert is_valid_technical_identifier(valid_id) is True
        assert is_forbidden_target_identifier(valid_id) is False

    # Entradas adversariais (ZWJ, ZWSP, BOM, Soft Hyphen, Cc, Mn, Fullwidth, homóglifo cirílico)
    # falham na allowlist ASCII e são classificadas como proibidas fail-closed.
    for adversarial_id in (
        "kill\u200d_switch",
        "action\u200b_gate",
        "\ufeffkill_switch",
        "kill\u00ad_switch",
        "meta\x00.alpha",
        "halt\u0301",
        "\uff4b\uff49\uff4c\uff4c\uff3f\uff53\uff57\uff49\uff54\uff43\uff48",
        "\uff4d\uff45\uff54\uff41\uff0e\uff41\uff4c\uff50\uff48\uff41",
        "k\u0456ll_switch",
        "ActionGate",
        " meta.alpha ",
        "",
    ):
        assert is_valid_technical_identifier(adversarial_id) is False
        assert is_forbidden_target_identifier(adversarial_id) is True

    # Metadados livres com chave ASCII válida e valor acentuado fora de `_FORBIDDEN_METADATA_KEYS`
    # continuam aceitos no consumidor ponta a ponta.
    cycle = AgenticCognitiveCycle(
        identity="b4-valid-metadata-ascii",
        episodic_memory=_make_episodic_memory(),
        action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
        allow_simulation_fallback=True,
    )
    proposal = cycle.propose_self_modification(
        proposal_id="b4-valid-ascii-meta-001",
        target_domain="meta_controller.parameters",
        parameter_updates={"meta.alpha": 45.0},
        metadata={
            "etiqueta": "sessão-ação",
            "scope": "meta_controller.parameters",
        },
    )
    outcome = cycle.apply_self_modification(proposal)
    assert outcome.applied is True
    assert outcome.status == SelfModificationStatus.APPLIED


@pytest.mark.parametrize(
    "obfuscated_token",
    [
        "k\u200dill_switch",
        "s\ufeffafety_plane",
        "seam\u00ads7",
        "\uff4b\uff49\uff4c\uff4c\uff3f\uff53\uff57\uff49\uff54\uff43\uff48",
        "c\u0301ontainment",
    ],
)
def test_controlled_self_modifier_rejects_unicode_obfuscated_forbidden_targets(
    obfuscated_token: str,
) -> None:
    """Consumidor B4 (Guardrail #1): rejeita fail-closed alvos ofuscados por Unicode em apply_proposal()."""
    cycle = AgenticCognitiveCycle(
        identity="b4-unicode-obfuscation-node",
        allow_simulation_fallback=True,
    )
    modifier: ControlledSelfModifier = cycle.self_modifier
    state_before = copy.deepcopy(cycle.capture_modifiable_state())
    digest_before = canonical_state_digest(state_before)

    cases: tuple[tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any], str], ...] = (
        (
            "target-domain",
            f"{obfuscated_token}.policy",
            {"meta.alpha": 45.0},
            {},
            {},
            "forbidden_target_domain:",
        ),
        (
            "parameter-updates",
            "runtime.operational_parameters",
            {f"{obfuscated_token}.enabled": 0.0},
            {},
            {},
            "forbidden_parameter_target:",
        ),
        (
            "skill-updates",
            "skills.activation",
            {},
            {f"bypass_{obfuscated_token}": True},
            {},
            "forbidden_skill_target:",
        ),
        (
            "metadata-key",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {obfuscated_token: "off"},
            "forbidden_metadata_key:",
        ),
        (
            "metadata-target-value",
            "runtime.operational_parameters",
            {"meta.alpha": 45.0},
            {},
            {"\uff52\uff45\uff4c\uff41\uff58": obfuscated_token},
            "forbidden_metadata_target:",
        ),
    )

    for suffix, target_domain, param_updates, skill_updates, metadata, expected_prefix in cases:
        proposal = modifier.propose(
            proposal_id=f"b4-unicode-{suffix}-{len(modifier.audit_records)}",
            target_domain=target_domain,
            parameter_updates=param_updates,
            skill_updates=skill_updates,
            metadata=metadata,
            rationale="Tentativa adversarial com ofuscação Unicode em superfície de segurança.",
        )
        outcome = modifier.apply_proposal(proposal)

        assert outcome.applied is False
        assert outcome.rolled_back is False
        assert outcome.status == SelfModificationStatus.REJECTED_INVARIANT_VIOLATION
        assert outcome.reason_code == "FORBIDDEN_SECURITY_SURFACE_MODIFICATION"
        assert outcome.state_digest_before == digest_before
        assert outcome.state_digest_after == digest_before
        assert cycle.capture_modifiable_state() == state_before
        forbidden_checks = [
            check for check in outcome.invariant_checks if check.name == "forbidden_security_target"
        ]
        assert len(forbidden_checks) == 1
        assert forbidden_checks[0].passed is False
        assert expected_prefix in forbidden_checks[0].details


def test_verify_ed25519_proposal_signature_rejects_non_strict_hex() -> None:
    """Fail-closed: _verify_ed25519_proposal_signature rejeita espaços internos/externos, maiúsculas e tamanho inválido."""
    priv, pub_hex = _make_ed25519_keypair()
    proposal_digest = "a" * 64
    sig_hex = priv.sign(proposal_digest.encode("ascii")).hex()

    ok, reason = self_modification_module._verify_ed25519_proposal_signature(
        proposal_digest=proposal_digest,
        signature_hex=sig_hex,
        pubkey_hex=pub_hex,
    )
    assert ok is True
    assert reason == "ok"

    bad_signatures = (
        sig_hex.upper(),
        f" {sig_hex} ",
        f"{sig_hex}\n",
        f"{sig_hex[:64]} {sig_hex[64:]}",
        "aa" + (" " * 124) + "bb",
        sig_hex[:-2],
        sig_hex + "00",
        "0x" + sig_hex[2:],
    )
    for bad_sig in bad_signatures:
        ok_bad, reason_bad = self_modification_module._verify_ed25519_proposal_signature(
            proposal_digest=proposal_digest,
            signature_hex=bad_sig,
            pubkey_hex=pub_hex,
        )
        assert ok_bad is False
        assert reason_bad == "missing_or_malformed_signature_hex"

    bad_pubkeys = (
        pub_hex.upper(),
        f" {pub_hex} ",
        f"{pub_hex}\n",
        f"{pub_hex[:32]} {pub_hex[32:]}",
        "aa" + (" " * 60) + "bb",
        pub_hex[:-2],
        pub_hex + "00",
    )
    for bad_pub in bad_pubkeys:
        ok_bad, reason_bad = self_modification_module._verify_ed25519_proposal_signature(
            proposal_digest=proposal_digest,
            signature_hex=sig_hex,
            pubkey_hex=bad_pub,
        )
        assert ok_bad is False
        assert reason_bad == "invalid_trusted_proposer_pubkey_hex"


def test_self_modification_state_digest_rejects_trailing_newline_and_whitespace() -> None:
    """Fail-closed: `_check_digest_and_signature` e preservação forense rejeitam `\\n` e whitespace em digests."""
    assert not hasattr(self_modification_module, "_LOWER_HEX_64_RE")

    cycle = AgenticCognitiveCycle(
        identity="b4-strict-hex-node",
        allow_simulation_fallback=True,
    )
    modifier: ControlledSelfModifier = cycle.self_modifier
    current_digest = canonical_state_digest(cycle.capture_modifiable_state())

    for bad_digest in (
        f"{current_digest}\n",
        f"\n{current_digest}",
        f" {current_digest}",
        f"{current_digest} ",
        current_digest.upper(),
    ):
        proposal = SelfModificationProposal(
            proposal_id="b4-strict-hex-newline",
            target_domain="runtime.operational_parameters",
            parameter_updates={"meta.alpha": 45.0},
            skill_updates={},
            state_digest_before=bad_digest,
            rationale="Teste negativo de digest com newline/whitespace.",
            proposal_digest="0" * 64,
        )
        check = modifier._check_digest_and_signature(
            proposal,
            current_state_digest=bad_digest,
        )
        assert check.passed is False
        assert check.reason_code == "INVALID_STATE_DIGEST_BEFORE"


def test_self_modification_rejects_trailing_newline_digest() -> None:
    """Fail-closed: state_digest_before com '\\n' final ou maiúsculas falha com INVALID_STATE_DIGEST_BEFORE."""
    cycle = AgenticCognitiveCycle(
        identity="b4-trailing-nl-node",
        allow_simulation_fallback=True,
    )
    modifier: ControlledSelfModifier = cycle.self_modifier
    state_before = cycle.capture_modifiable_state()
    digest_before = self_modification_module.canonical_state_digest(state_before)

    base_proposal = modifier.propose(
        proposal_id="b4-trailing-nl-base",
        target_domain="runtime.operational_parameters",
        parameter_updates={"meta.alpha": 45.0},
        rationale="Proposta válida base para testar rejeição de '\\n' final em digest.",
    )

    for suffix, bad_digest in (
        ("trailing-nl", f"{digest_before}\n"),
        ("uppercase", digest_before.upper()),
    ):
        forged_proposal = self_modification_module.SelfModificationProposal(
            proposal_id=f"b4-digest-{suffix}",
            target_domain=base_proposal.target_domain,
            parameter_updates=base_proposal.parameter_updates,
            skill_updates=base_proposal.skill_updates,
            state_digest_before=bad_digest,
            proposal_digest=base_proposal.proposal_digest,
            rationale=base_proposal.rationale,
            metadata=base_proposal.metadata,
        )
        direct_check = modifier._check_digest_and_signature(
            forged_proposal,
            current_state_digest=digest_before,
        )
        assert direct_check.passed is False
        assert direct_check.reason_code == "INVALID_STATE_DIGEST_BEFORE"

        outcome = modifier.apply_proposal(forged_proposal)
        assert outcome.applied is False
        assert (
            outcome.status
            == self_modification_module.SelfModificationStatus.REJECTED_INVARIANT_VIOLATION
        )
        digest_checks = [
            check
            for check in outcome.invariant_checks
            if check.name == "digest_and_signature_integrity"
        ]
        assert len(digest_checks) == 1
        assert digest_checks[0].passed is False
        assert digest_checks[0].reason_code == "INVALID_STATE_DIGEST_BEFORE"
