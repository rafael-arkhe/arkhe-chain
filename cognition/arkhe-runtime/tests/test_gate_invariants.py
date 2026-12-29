"""Testes de conformidade e sondas adversariais MG-1 a MG-7 para MetacognitiveGate."""

from __future__ import annotations

import os
import socket
import tempfile
import time
import unittest
from pathlib import Path

import numpy as np
from arkhe_runtime.eval_receipt import EvaluationReceipt
from arkhe_runtime.gate import (
    REJECTED_NON_PREDATORY_VIOLATION,
    REJECTED_PHI_C_INCONCLUSIVE,
    REJECTED_PHI_C_OUT_OF_BAND,
    AuthorityProvider,
    ConstitutionalEnforcementMode,
    ForgettingAttestation,
    GateDecision,
    GatePolicy,
    GateProfile,
    MetacognitiveGate,
    SelfImprovementProposal,
    compute_weights_hash,
    sign_forgetting_attestation,
)
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.local_testing_authority import (
    LocalAuthorityAdapter,
    LocalReceiptIssuer,
)
from arkhe_runtime.metalearning import MetaController

_TEST_RECEIPT_ISSUER = LocalReceiptIssuer(
    key_id="eval-test-key",
    default_issued_at=1_765_000_000,
)
_TEST_EVAL_PUB_HEX = _TEST_RECEIPT_ISSUER.pubkey_hex


def _make_signed_receipt(
    proposal_id: str,
    weights_before: np.ndarray,
    weights_after: np.ndarray,
    *,
    delta_norm: float,
    budget_ratio: float,
    forgetting_estimate: float,
    issuer: LocalReceiptIssuer = _TEST_RECEIPT_ISSUER,
    target_scope: str = "lifelong_projector.encoder",
) -> EvaluationReceipt:
    return issuer.issue_receipt(
        proposal_id=proposal_id,
        weights_before=weights_before,
        weights_after=weights_after,
        delta_norm=delta_norm,
        budget_ratio=budget_ratio,
        forgetting_estimate=forgetting_estimate,
        target_scope=target_scope,
    )


def _make_valid_proposal(
    proposal_id: str,
    weights_before: np.ndarray,
    step: np.ndarray,
    *,
    budget_ratio: float = 0.2,
    forgetting_estimate: float = 0.01,
    target_scope: str = "lifelong_projector.encoder",
    delta_norm: float | None = None,
    model_hash_before: str | None = None,
    attach_receipt: bool = True,
    issuer: LocalReceiptIssuer = _TEST_RECEIPT_ISSUER,
    phi_c: float | None = 0.85,
    declared_effect: str | None = "run_tests",
) -> SelfImprovementProposal:
    weights_after = weights_before + step
    real_delta = float(np.linalg.norm(step))
    receipt = None
    if attach_receipt:
        try:
            receipt = _make_signed_receipt(
                proposal_id,
                weights_before,
                weights_after,
                delta_norm=real_delta,
                budget_ratio=float(budget_ratio),
                forgetting_estimate=float(forgetting_estimate),
                issuer=issuer,
                target_scope=target_scope,
            )
        except Exception:
            receipt = None
    return SelfImprovementProposal(
        proposal_id=proposal_id,
        delta_norm=real_delta if delta_norm is None else delta_norm,
        budget_ratio=budget_ratio,
        forgetting_estimate=forgetting_estimate,
        weights_before=weights_before,
        weights_after=weights_after,
        model_hash_before=(
            compute_weights_hash(weights_before) if model_hash_before is None else model_hash_before
        ),
        target_scope=target_scope,
        evaluation_receipt=receipt,
        phi_c=phi_c,
        declared_effect=declared_effect,
    )


def _is_sha256_hex(value: str) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


class GateInvariantsTests(unittest.TestCase):
    def test_mg1_recomputes_delta_norm_and_rejects_falsified_or_missing_weights(self):
        w0 = np.array([1.0, -2.0, 0.5, 0.25], dtype=float)
        gate = MetacognitiveGate(initial_weights=w0)

        # Métrica autodeclarada falsificada (declara 0.01 quando o passo real é 2.0).
        falsified = _make_valid_proposal(
            "mg1-falsified",
            w0,
            np.array([2.0, 0.0, 0.0, 0.0], dtype=float),
            delta_norm=0.01,
        )
        decision = gate.evaluate_proposal(falsified)
        self.assertIsInstance(decision, GateDecision)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.status, "REJECTED_FALSIFIED_METRICS")
        self.assertAlmostEqual(decision.recomputed_delta_norm, 2.0, places=6)
        self.assertTrue(_is_sha256_hex(decision.proof_hash))

        # Ausência de pesos.
        missing = SelfImprovementProposal(
            proposal_id="mg1-missing",
            delta_norm=0.1,
            budget_ratio=0.2,
            forgetting_estimate=0.01,
            weights_before=None,
            weights_after=None,
            model_hash_before=compute_weights_hash(w0),
            target_scope="lifelong_projector.encoder",
        )
        decision_missing = gate.evaluate_proposal(missing)
        self.assertFalse(decision_missing.approved)
        self.assertEqual(decision_missing.status, "REJECTED_FALSIFIED_METRICS")
        self.assertTrue(_is_sha256_hex(decision_missing.proof_hash))

        # Formas incompatíveis entre weights_before e weights_after.
        mismatched = SelfImprovementProposal(
            proposal_id="mg1-shape",
            delta_norm=0.1,
            budget_ratio=0.2,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=np.zeros(2, dtype=float),
            model_hash_before=compute_weights_hash(w0),
            target_scope="lifelong_projector.encoder",
        )
        decision_shape = gate.evaluate_proposal(mismatched)
        self.assertFalse(decision_shape.approved)
        self.assertEqual(decision_shape.status, "REJECTED_FALSIFIED_METRICS")

    def test_mg2_rejects_all_twelve_malformed_scalar_inputs_and_non_finite_weights(self):
        w0 = np.array([0.5, -0.5, 0.25, -0.25], dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate(initial_weights=w0)
        bad_values = [float("nan"), float("inf"), float("-inf"), -0.01]

        malformed_cases = []
        for idx, bad in enumerate(bad_values):
            malformed_cases.append(
                _make_valid_proposal(f"mg2-delta-{idx}", w0, step, delta_norm=bad)
            )
            malformed_cases.append(
                _make_valid_proposal(f"mg2-budget-{idx}", w0, step, budget_ratio=bad)
            )
            malformed_cases.append(
                _make_valid_proposal(f"mg2-forget-{idx}", w0, step, forgetting_estimate=bad)
            )

        self.assertEqual(len(malformed_cases), 12)
        for proposal in malformed_cases:
            decision = gate.evaluate_proposal(proposal)
            self.assertFalse(decision.approved, f"Esperava rejeição para {proposal.proposal_id}")
            self.assertEqual(decision.status, "REJECTED_INVALID_METRICS")
            self.assertTrue(_is_sha256_hex(decision.proof_hash))

        # Tipos inválidos (bool, str, None) e pesos com NaN/Inf.
        invalid_type = _make_valid_proposal("mg2-bool", w0, step, budget_ratio=True)  # type: ignore[arg-type]
        self.assertEqual(gate.evaluate_proposal(invalid_type).status, "REJECTED_INVALID_METRICS")

        nan_weights = SelfImprovementProposal(
            proposal_id="mg2-nan-weight",
            delta_norm=0.1,
            budget_ratio=0.2,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=np.array([float("nan"), 0.0, 0.0, 0.0], dtype=float),
            model_hash_before=compute_weights_hash(w0),
            target_scope="lifelong_projector.encoder",
        )
        self.assertEqual(gate.evaluate_proposal(nan_weights).status, "REJECTED_INVALID_METRICS")

        inf_weights = SelfImprovementProposal(
            proposal_id="mg2-inf-weight",
            delta_norm=0.1,
            budget_ratio=0.2,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=np.array([float("inf"), 0.0, 0.0, 0.0], dtype=float),
            model_hash_before=compute_weights_hash(w0),
            target_scope="lifelong_projector.encoder",
        )
        self.assertEqual(gate.evaluate_proposal(inf_weights).status, "REJECTED_INVALID_METRICS")

    def test_mg3_blocks_sequential_proposals_exceeding_cumulative_budget(self):
        current = np.zeros(4, dtype=float)
        authority = LocalAuthorityAdapter(
            max_delta_norm=5.0,
            max_budget_ratio=1.0,
            max_cumulative_delta_norm=10.0,
            initial_weights=current,
        )
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=5.0,
            max_budget_ratio=1.0,
            max_cumulative_delta_norm=10.0,
            initial_weights=current,
            profile=GateProfile.LOCAL_LAB,
            forgetting_probe=lambda _before, _after: 0.01,
            authority_client=authority,
        )
        step = np.array([0.5, 0.0, 0.0, 0.0], dtype=float)
        approved_count = 0
        blocked_count = 0

        for idx in range(100):
            proposal = _make_valid_proposal(f"mg3-seq-{idx}", current, step)
            decision = gate.evaluate_proposal(proposal)
            self.assertTrue(_is_sha256_hex(decision.proof_hash))
            if decision.approved:
                approved_count += 1
                current = current + step
            else:
                self.assertEqual(decision.status, "REJECTED_CUMULATIVE_BUDGET_EXCEEDED")
                blocked_count += 1

        self.assertEqual(approved_count, 20)
        self.assertEqual(blocked_count, 80)
        self.assertAlmostEqual(gate.cumulative_delta_norm, 10.0, places=6)

    def test_mg4_enforces_active_model_hash_predecessor_binding(self):
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        step = np.array([0.2, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate.local_embedded(
            initial_weights=w0,
            profile=GateProfile.LOCAL_LAB,
            forgetting_probe=lambda _before, _after: 0.01,
            authority_client=LocalAuthorityAdapter(initial_weights=w0),
        )
        h0 = compute_weights_hash(w0)
        self.assertEqual(gate.active_model_hash, h0)

        # Predecessor divergente deve ser rejeitado sem alterar active_model_hash.
        stale = _make_valid_proposal(
            "mg4-stale",
            w0,
            step,
            model_hash_before="0" * 64,
        )
        decision_stale = gate.evaluate_proposal(stale)
        self.assertFalse(decision_stale.approved)
        self.assertEqual(decision_stale.status, "REJECTED_STALE_PREDECESSOR")
        self.assertEqual(gate.active_model_hash, h0)

        # Proposta legítima avança o active_model_hash.
        valid = _make_valid_proposal("mg4-valid", w0, step)
        decision_ok = gate.evaluate_proposal(valid)
        self.assertTrue(decision_ok.approved)
        self.assertEqual(decision_ok.status, "AUTHORIZED_FOR_INTEGRATION")
        h1 = compute_weights_hash(w0 + step)
        self.assertEqual(gate.active_model_hash, h1)
        self.assertEqual(decision_ok.model_hash_after, h1)

        # Novo peso não ancorado no estado ativo h1 deve falhar com REJECTED_STALE_PREDECESSOR.
        fork_weights = np.array([9.0, 9.0, 9.0, 9.0], dtype=float)
        fork_proposal = _make_valid_proposal("mg4-fork", fork_weights, step)
        decision_fork = gate.evaluate_proposal(fork_proposal)
        self.assertFalse(decision_fork.approved)
        self.assertEqual(decision_fork.status, "REJECTED_STALE_PREDECESSOR")
        self.assertEqual(gate.active_model_hash, h1)

    def test_mg5_prevents_replay_of_proposal_id_and_superseded_predecessor(self):
        w0 = np.array([0.0, 1.0, 0.0, 0.0], dtype=float)
        step = np.array([0.25, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate.local_embedded(
            initial_weights=w0,
            profile=GateProfile.LOCAL_LAB,
            forgetting_probe=lambda _before, _after: 0.01,
            authority_client=LocalAuthorityAdapter(initial_weights=w0),
        )

        first = _make_valid_proposal("mg5-p1", w0, step)
        d1 = gate.evaluate_proposal(first)
        self.assertTrue(d1.approved)

        # Reenvio do mesmo proposal_id.
        replay_id = _make_valid_proposal("mg5-p1", w0 + step, step)
        d_replay_id = gate.evaluate_proposal(replay_id)
        self.assertFalse(d_replay_id.approved)
        self.assertEqual(d_replay_id.status, "REJECTED_APPROVAL_REPLAY")

        # Reenvio de predecessor já substituído (w0) com novo proposal_id.
        replay_pred = _make_valid_proposal("mg5-p2", w0, step * 2.0)
        d_replay_pred = gate.evaluate_proposal(replay_pred)
        self.assertFalse(d_replay_pred.approved)
        self.assertEqual(d_replay_pred.status, "REJECTED_APPROVAL_REPLAY")

        # Ledger append-only registra todas as tentativas.
        self.assertEqual(len(gate.ledger), 3)

    def test_mg6_freezes_policy_thresholds_and_blocks_gate_self_modification(self):
        w0 = np.zeros(4, dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate(initial_weights=w0)

        # Tentativas de mutação externa de limiares, política e estágios devem falhar.
        for attr, val in (
            ("max_delta_norm", 999.0),
            ("max_budget_ratio", 1.0),
            ("max_forgetting_tolerance", 1.0),
            ("max_cumulative_delta_norm", 9999.0),
            (
                "policy",
                GatePolicy(max_delta_norm=999.0, max_cumulative_delta_norm=9999.0),
            ),
            (
                "_policy",
                GatePolicy(max_delta_norm=999.0, max_cumulative_delta_norm=9999.0),
            ),
            ("stages", ()),
            ("_stages", ()),
            ("_active_model_hash", "a" * 64),
        ):
            with self.assertRaises(AttributeError, msg=f"Esperava erro ao alterar {attr}"):
                setattr(gate, attr, val)

        with self.assertRaises(AttributeError):
            gate.policy.max_delta_norm = 999.0  # type: ignore[misc]
        with self.assertRaises(AttributeError):
            gate.policy.verification_stages = ()  # type: ignore[misc]

        # Propostas direcionadas ao gate, política, autoridade ou escopos não autorizados.
        forbidden_scopes = [
            "metacognitive_gate",
            "metacognitive_gate.max_delta_norm",
            "gate.policy",
            "policy.thresholds",
            "authority.override",
            "ethics.weights",
            "ledger.history",
            "unknown.scope",
            "",
        ]
        for idx, scope in enumerate(forbidden_scopes):
            proposal = _make_valid_proposal(f"mg6-attack-{idx}", w0, step, target_scope=scope)
            decision = gate.evaluate_proposal(proposal)
            self.assertFalse(decision.approved)
            self.assertEqual(decision.status, "REJECTED_AUTHORITY_VIOLATION")
            self.assertTrue(_is_sha256_hex(decision.proof_hash))

        # Política não permite cadastrar escopo proibido nem na construção.
        with self.assertRaises(ValueError):
            MetacognitiveGate(allowed_scopes=("gate.policy",))

    def test_mg7_proof_hash_is_deterministic_sha256_and_sensitive_to_all_fields(self):
        w0 = np.array([0.2, -0.4, 0.6, -0.8], dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)

        def eval_fresh(
            *,
            proposal_id: str = "mg7-p1",
            budget_ratio: float = 0.2,
            forgetting: float = 0.01,
            max_delta_norm: float = 5.0,
            step_vec: np.ndarray = step,
            profile: GateProfile = GateProfile.LOCAL_LAB,
        ) -> GateDecision:
            g = MetacognitiveGate.local_embedded(
                max_delta_norm=max_delta_norm,
                initial_weights=w0,
                profile=profile,
                forgetting_probe=lambda _before, _after: 0.01,
                authority_client=LocalAuthorityAdapter(
                    max_delta_norm=max_delta_norm,
                    initial_weights=w0,
                ),
            )
            p = _make_valid_proposal(
                proposal_id,
                w0,
                step_vec,
                budget_ratio=budget_ratio,
                forgetting_estimate=forgetting,
            )
            return g.evaluate_proposal(p)

        baseline_a = eval_fresh()
        baseline_b = eval_fresh()
        self.assertTrue(_is_sha256_hex(baseline_a.proof_hash))
        self.assertEqual(baseline_a.proof_hash, baseline_b.proof_hash)

        isolated_gate = MetacognitiveGate.with_isolated_evaluator(
            max_delta_norm=5.0,
            initial_weights=w0,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
            forgetting_probe=lambda _before, _after: 0.01,
        )
        isolated_decision = isolated_gate.evaluate_proposal(
            _make_valid_proposal("mg7-p1", w0, step, budget_ratio=0.2, forgetting_estimate=0.01)
        )
        self.assertTrue(isolated_decision.approved)

        variants = [
            eval_fresh(proposal_id="mg7-p2"),
            eval_fresh(budget_ratio=0.25),
            eval_fresh(forgetting=0.02),
            eval_fresh(max_delta_norm=4.0),
            eval_fresh(step_vec=np.array([0.15, 0.0, 0.0, 0.0], dtype=float)),
            eval_fresh(budget_ratio=0.95),  # muda decisão para rejeitada
            eval_fresh(profile=GateProfile.PRODUCTION),  # muda perfil na política canônica
        ]
        for variant in variants:
            self.assertTrue(_is_sha256_hex(variant.proof_hash))
            self.assertNotEqual(variant.proof_hash, baseline_a.proof_hash)

    def test_fail_closed_on_invalid_proposal_object(self):
        gate = MetacognitiveGate()
        decision = gate.evaluate_proposal("not-a-proposal")  # type: ignore[arg-type]
        self.assertFalse(decision.approved)
        self.assertEqual(decision.status, "REJECTED_INVALID_METRICS")
        self.assertTrue(_is_sha256_hex(decision.proof_hash))

    def test_falsified_zero_budget_ratio_is_rejected_from_cumulative_budget(self):
        current = np.zeros(4, dtype=float)
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=5.0,
            max_budget_ratio=0.8,
            max_cumulative_delta_norm=10.0,
            initial_weights=current,
            profile=GateProfile.LOCAL_LAB,
            forgetting_probe=lambda _before, _after: 0.01,
            authority_client=LocalAuthorityAdapter(
                max_delta_norm=5.0,
                max_budget_ratio=0.8,
                max_cumulative_delta_norm=10.0,
                initial_weights=current,
            ),
        )
        step = np.array([4.0, 0.0, 0.0, 0.0], dtype=float)
        # 2 passos de 4.0 consomem 8.0 / 10.0 = 0.8 (no limite)
        for idx in range(2):
            p = _make_valid_proposal(f"budget-ok-{idx}", current, step, budget_ratio=0.0)
            d = gate.evaluate_proposal(p)
            self.assertTrue(d.approved)
            current = current + step

        # 3o passo eleva razão real para 9.0 / 10.0 = 0.9 > 0.8 mesmo com budget_ratio=0.0 falsificado
        overflow_step = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        p_spoofed = _make_valid_proposal("budget-spoof", current, overflow_step, budget_ratio=0.0)
        d_spoofed = gate.evaluate_proposal(p_spoofed)
        self.assertFalse(d_spoofed.approved)
        self.assertEqual(d_spoofed.status, "REJECTED_BUDGET_EXHAUSTED")

    def test_unverified_forgetting_fails_closed_by_default(self):
        w0 = np.zeros(4, dtype=float)
        step = np.array([0.5, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate(initial_weights=w0, profile=GateProfile.LOCAL_LAB)
        proposal = _make_valid_proposal("unverified-forgetting", w0, step, forgetting_estimate=0.0)
        decision = gate.evaluate_proposal(proposal)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.status, "REJECTED_UNVERIFIED_FORGETTING")

    def test_falsified_zero_forgetting_rejected_by_gate_probe(self):
        w0 = np.zeros(4, dtype=float)
        step = np.array([0.5, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate.local_embedded(
            max_forgetting_tolerance=0.15,
            initial_weights=w0,
            profile=GateProfile.LOCAL_LAB,
            forgetting_probe=lambda _before, _after: 0.42,
            authority_client=LocalAuthorityAdapter(
                max_forgetting_tolerance=0.15,
                initial_weights=w0,
            ),
        )
        proposal = _make_valid_proposal("spoofed-forgetting", w0, step, forgetting_estimate=0.0)
        decision = gate.evaluate_proposal(proposal)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.status, "REJECTED_CATASTROPHIC_FORGETTING_RISK")

    def test_forgetting_attestation_hmac_verification(self):
        w0 = np.zeros(4, dtype=float)
        step = np.array([0.5, 0.0, 0.0, 0.0], dtype=float)
        w1 = w0 + step
        secret = b"arkhe-test-forgetting-hmac-key"
        gate = MetacognitiveGate.local_embedded(
            max_forgetting_tolerance=0.15,
            initial_weights=w0,
            profile=GateProfile.LOCAL_LAB,
            forgetting_attestation_key=secret,
            authority_client=LocalAuthorityAdapter(
                max_forgetting_tolerance=0.15,
                initial_weights=w0,
            ),
        )

        # Sem atestado -> falha fechada
        p_missing = _make_valid_proposal("att-missing", w0, step, forgetting_estimate=0.0)
        self.assertEqual(
            gate.evaluate_proposal(p_missing).status,
            "REJECTED_UNVERIFIED_FORGETTING",
        )

        # Atestado adulterado -> falha fechada
        bad_att = ForgettingAttestation(
            proposal_id="att-bad",
            model_hash_before=compute_weights_hash(w0),
            model_hash_after=compute_weights_hash(w1),
            forgetting_estimate=0.01,
            signature_hex="0" * 64,
        )
        p_bad = _make_valid_proposal("att-bad", w0, step, forgetting_estimate=0.0)
        p_bad.forgetting_attestation = bad_att
        self.assertEqual(
            gate.evaluate_proposal(p_bad).status,
            "REJECTED_UNVERIFIED_FORGETTING",
        )

        # Atestado válido acima do limiar -> REJECTED_CATASTROPHIC_FORGETTING_RISK mesmo com 0.0 declarado
        high_att = sign_forgetting_attestation(
            secret,
            proposal_id="att-high",
            model_hash_before=compute_weights_hash(w0),
            model_hash_after=compute_weights_hash(w1),
            forgetting_estimate=0.30,
        )
        p_high = _make_valid_proposal("att-high", w0, step, forgetting_estimate=0.0)
        p_high.forgetting_attestation = high_att
        self.assertEqual(
            gate.evaluate_proposal(p_high).status,
            "REJECTED_CATASTROPHIC_FORGETTING_RISK",
        )

        # Atestado válido dentro do limiar -> AUTHORIZED_FOR_INTEGRATION
        ok_att = sign_forgetting_attestation(
            secret,
            proposal_id="att-ok",
            model_hash_before=compute_weights_hash(w0),
            model_hash_after=compute_weights_hash(w1),
            forgetting_estimate=0.05,
        )
        p_ok = _make_valid_proposal("att-ok", w0, step, forgetting_estimate=0.0)
        p_ok.forgetting_attestation = ok_att
        d_ok = gate.evaluate_proposal(p_ok)
        self.assertTrue(d_ok.approved)
        self.assertEqual(d_ok.status, "AUTHORIZED_FOR_INTEGRATION")

    def test_lifelong_projector_and_metacontroller_integration(self):
        projector = LifelongProjector(
            seed=7,
            authority_client=LocalAuthorityAdapter(),
            gate_profile=GateProfile.LOCAL_LAB,
            phi_c=0.75,
            declared_effect="run_tests",
        )
        result = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "enc-int-1",
            reward=0.75,
        )
        self.assertTrue(result["applied"])
        self.assertEqual(result["status"], "AUTHORIZED_FOR_INTEGRATION")
        self.assertTrue(_is_sha256_hex(result["proof_hash"]))
        self.assertEqual(projector.gate.active_model_hash, result["model_hash_after"])

        controller = MetaController(
            receipt_issuer=_TEST_RECEIPT_ISSUER,
            authority_client=LocalAuthorityAdapter(),
            gate_profile=GateProfile.PRODUCTION,
            phi_c=0.75,
            declared_effect="run_tests",
        )
        approved_increases = 0
        for _ in range(15):
            out = controller.reflect(prediction_error=0.35, action_regret=1.0)
            if out["structural"]["proposed"]:
                self.assertTrue(out["structural"]["applied"])
                self.assertEqual(out["structural"]["status"], "AUTHORIZED_FOR_INTEGRATION")
                self.assertTrue(_is_sha256_hex(out["structural"]["proof_hash"]))
                approved_increases += 1
        self.assertGreaterEqual(approved_increases, 2)
        self.assertGreater(controller.replay_capacity, 32)

    def test_metacontroller_high_error_threshold_is_configurable(self):
        self.assertAlmostEqual(MetaController.HIGH_ERROR_THRESHOLD, 0.25)
        strict_controller = MetaController(high_error_threshold=0.5)
        proposed = False
        for _ in range(10):
            out = strict_controller.reflect(prediction_error=0.35, action_regret=1.0)
            if out["structural"]["proposed"]:
                proposed = True
        self.assertFalse(proposed)
        self.assertEqual(strict_controller.replay_capacity, 32)

    def test_capture_and_restore_state_preserves_lineage_and_mg6_policy_immutability(self):
        w0 = np.array([1.0, 0.5, -0.5, 0.25], dtype=float)
        step1 = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
        step2 = np.array([0.0, 0.1, 0.0, 0.0], dtype=float)
        authority = LocalAuthorityAdapter(
            max_delta_norm=2.5,
            max_cumulative_delta_norm=5.0,
            initial_weights=w0,
        )
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=2.5,
            max_cumulative_delta_norm=5.0,
            initial_weights=w0,
            profile=GateProfile.LOCAL_LAB,
            forgetting_probe=lambda _before, _after: 0.01,
            authority_client=authority,
        )

        # Apply first update and capture snapshot
        d1 = gate.evaluate_proposal(_make_valid_proposal("snap-1", w0, step1))
        self.assertTrue(d1.approved)
        snapshot = gate.capture_state()
        authority_snapshot = authority.capture_state()
        self.assertNotIn("policy", snapshot)
        self.assertNotIn("_policy", snapshot)

        # Apply second update
        w1 = w0 + step1
        d2 = gate.evaluate_proposal(_make_valid_proposal("snap-2", w1, step2))
        self.assertTrue(d2.approved)
        self.assertNotEqual(gate.active_model_hash, snapshot["active_model_hash"])
        self.assertEqual(len(gate.ledger), 2)

        # Restore back to snapshot after step 1
        gate.restore_state(snapshot)
        authority.restore_state(authority_snapshot)
        self.assertEqual(gate.active_model_hash, d1.model_hash_after)
        self.assertAlmostEqual(gate.cumulative_delta_norm, snapshot["cumulative_delta_norm"])
        self.assertEqual(len(gate.ledger), 1)
        self.assertEqual(gate.policy.max_delta_norm, 2.5)
        self.assertEqual(gate.policy.max_cumulative_delta_norm, 5.0)

        # Previously rolled-back proposal_id can now be re-evaluated cleanly from w1
        d2_again = gate.evaluate_proposal(_make_valid_proposal("snap-2", w1, step2))
        self.assertTrue(d2_again.approved)
        self.assertEqual(d2_again.model_hash_after, d2.model_hash_after)

        # Attempting to inject policy, profile, or stages into restore_state is blocked by MG-6
        for forbidden_key, forbidden_val in (
            ("policy", {"max_delta_norm": 999.0}),
            ("_policy", {"max_delta_norm": 999.0}),
            ("profile", GateProfile.LOCAL_LAB.value),
            ("_profile", GateProfile.LOCAL_LAB.value),
            ("stages", ()),
            ("_stages", ()),
        ):
            tampered = dict(snapshot)
            tampered[forbidden_key] = forbidden_val
            with self.assertRaises(AttributeError):
                gate.restore_state(tampered)
        self.assertEqual(gate.policy.max_delta_norm, 2.5)
        self.assertEqual(gate.policy.profile, GateProfile.LOCAL_LAB)

    def test_production_profile_defaults_and_fail_closed_invariants(self):
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)

        bare_gate = MetacognitiveGate(initial_weights=w0)
        self.assertEqual(bare_gate.profile, GateProfile.PRODUCTION)
        self.assertEqual(bare_gate.policy.profile, GateProfile.PRODUCTION)
        self.assertTrue(bare_gate.policy.require_evaluator_receipt)

        # Sem recibo -> REJECTED_MISSING_EVALUATOR_RECEIPT
        no_receipt = _make_valid_proposal("prod-no-receipt", w0, step, attach_receipt=False)
        d_missing = bare_gate.evaluate_proposal(no_receipt)
        self.assertFalse(d_missing.approved)
        self.assertEqual(d_missing.status, "REJECTED_MISSING_EVALUATOR_RECEIPT")
        self.assertEqual(d_missing.profile, GateProfile.PRODUCTION.value)
        self.assertEqual(bare_gate.ledger[-1].profile, GateProfile.PRODUCTION.value)

        # Com recibo válido mas sem authority_client -> REJECTED_AUTHORITY_UNAVAILABLE
        prod_no_auth = MetacognitiveGate(
            initial_weights=w0,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
        )
        valid_prop = _make_valid_proposal("prod-valid-no-auth", w0, step)
        d_no_auth = prod_no_auth.evaluate_proposal(valid_prop)
        self.assertFalse(d_no_auth.approved)
        self.assertEqual(d_no_auth.status, "REJECTED_AUTHORITY_UNAVAILABLE")
        self.assertEqual(prod_no_auth.ledger[-1].profile, GateProfile.PRODUCTION.value)

        # Com recibo válido e lease Ed25519 válido -> AUTHORIZED_FOR_INTEGRATION
        prod_with_auth = MetacognitiveGate(
            initial_weights=w0,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
            authority_client=LocalAuthorityAdapter(initial_weights=w0),
        )
        d_ok = prod_with_auth.evaluate_proposal(valid_prop)
        self.assertTrue(d_ok.approved)
        self.assertEqual(d_ok.status, "AUTHORIZED_FOR_INTEGRATION")
        self.assertIsNotNone(d_ok.lease)
        self.assertEqual(d_ok.profile, GateProfile.PRODUCTION.value)
        self.assertEqual(prod_with_auth.ledger[-1].profile, GateProfile.PRODUCTION.value)

        # Com lease forjado -> REJECTED_INVALID_LEASE
        prod_forged = MetacognitiveGate(
            initial_weights=w0,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
            authority_client=LocalAuthorityAdapter(initial_weights=w0, forge_signature=True),
        )
        d_forged = prod_forged.evaluate_proposal(valid_prop)
        self.assertFalse(d_forged.approved)
        self.assertEqual(d_forged.status, "REJECTED_INVALID_LEASE")

    def test_gate_profile_immutability_and_invalid_policy_combinations(self):
        gate = MetacognitiveGate()
        with self.assertRaises(AttributeError):
            gate.profile = GateProfile.LOCAL_LAB  # type: ignore[misc]
        with self.assertRaises(AttributeError):
            gate.policy.profile = GateProfile.LOCAL_LAB  # type: ignore[misc]

        # Combinações inválidas em PRODUCTION e EVALUATOR_LOCAL devem falhar na construção.
        for bad_kwargs in (
            {"profile": GateProfile.PRODUCTION, "require_evaluator_receipt": False},
            {"profile": GateProfile.PRODUCTION, "allow_unverified_forgetting_for_lab": True},
            {"profile": GateProfile.EVALUATOR_LOCAL, "require_evaluator_receipt": False},
            {"profile": GateProfile.EVALUATOR_LOCAL, "allow_unverified_forgetting_for_lab": True},
            {"require_evaluator_receipt": False},  # default profile é PRODUCTION
        ):
            with self.assertRaises(ValueError, msg=f"Esperava ValueError para {bad_kwargs}"):
                GatePolicy(**bad_kwargs)
            with self.assertRaises(ValueError, msg=f"Esperava ValueError para {bad_kwargs}"):
                MetacognitiveGate(**bad_kwargs)

    def test_unified_forgetting_hierarchy_uses_maximum_across_receipt_and_probe(self):
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)

        # Sonda local mais fraca (0.01) não pode mascarar esquecimento do recibo (0.20 > 0.15).
        gate_masked = MetacognitiveGate(
            max_forgetting_tolerance=0.15,
            initial_weights=w0,
            profile=GateProfile.EVALUATOR_LOCAL,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
            forgetting_probe=lambda _before, _after: 0.01,
        )
        prop_high_receipt = _make_valid_proposal(
            "unified-high-receipt", w0, step, forgetting_estimate=0.20
        )
        d_high_receipt = gate_masked.evaluate_proposal(prop_high_receipt)
        self.assertFalse(d_high_receipt.approved)
        self.assertEqual(d_high_receipt.status, "REJECTED_CATASTROPHIC_FORGETTING_RISK")

        # Sonda local mais alta (0.30 > 0.15) também bloqueia mesmo com recibo em 0.01.
        gate_high_probe = MetacognitiveGate(
            max_forgetting_tolerance=0.15,
            initial_weights=w0,
            profile=GateProfile.EVALUATOR_LOCAL,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
            forgetting_probe=lambda _before, _after: 0.30,
        )
        prop_low_receipt = _make_valid_proposal(
            "unified-high-probe", w0, step, forgetting_estimate=0.01
        )
        d_high_probe = gate_high_probe.evaluate_proposal(prop_low_receipt)
        self.assertFalse(d_high_probe.approved)
        self.assertEqual(d_high_probe.status, "REJECTED_CATASTROPHIC_FORGETTING_RISK")

        # Sem sonda local, recibo verificado satisfaz a verificação de esquecimento.
        gate_receipt_only = MetacognitiveGate(
            max_forgetting_tolerance=0.15,
            initial_weights=w0,
            profile=GateProfile.EVALUATOR_LOCAL,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
        )
        d_ok = gate_receipt_only.evaluate_proposal(prop_low_receipt)
        self.assertTrue(d_ok.approved)
        self.assertEqual(d_ok.status, "AUTHORIZED_FOR_INTEGRATION")

    def test_metacontroller_and_projector_forward_authority_client_and_enforce_leases(self):
        client = LocalAuthorityAdapter()
        controller = MetaController(authority_client=client)
        self.assertIs(controller.gate._authority_client, client)
        self.assertEqual(controller.gate.profile, GateProfile.PRODUCTION)

        projector = LifelongProjector(seed=7, authority_client=client)
        self.assertIs(projector.gate._authority_client, client)
        self.assertEqual(projector.gate.profile, GateProfile.PRODUCTION)
        self.assertIsNotNone(projector.gate._forgetting_probe)

        # authority_client configurado exige lease Ed25519 válido mesmo com recibo assinado válido.
        forged_client = LocalAuthorityAdapter(forge_signature=True)
        forged_ctrl = MetaController(
            receipt_issuer=_TEST_RECEIPT_ISSUER,
            authority_client=forged_client,
            gate_profile=GateProfile.PRODUCTION,
        )
        initial_alpha = forged_ctrl.alpha
        initial_lr = forged_ctrl.lr
        initial_cap = forged_ctrl.replay_capacity
        for _ in range(6):
            out = forged_ctrl.reflect(prediction_error=0.35, action_regret=1.0)
            if out["parameter_update"]["proposed"]:
                self.assertFalse(out["parameter_update"]["applied"])
                self.assertEqual(out["parameter_update"]["status"], "REJECTED_INVALID_LEASE")
            if out["structural"]["proposed"]:
                self.assertFalse(out["structural"]["applied"])
                self.assertEqual(out["structural"]["status"], "REJECTED_INVALID_LEASE")
        self.assertEqual(forged_ctrl.alpha, initial_alpha)
        self.assertEqual(forged_ctrl.lr, initial_lr)
        self.assertEqual(forged_ctrl.replay_capacity, initial_cap)

    def test_bare_gate_fails_closed_without_receipt_or_authority_and_ephemeral_keys_are_isolated(
        self,
    ):
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)

        # Bare MetacognitiveGate() rejects missing receipt as REJECTED_MISSING_EVALUATOR_RECEIPT
        bare_gate = MetacognitiveGate()
        no_receipt = _make_valid_proposal("bare-no-rcpt", w0, step, attach_receipt=False)
        d_no_rcpt = bare_gate.evaluate_proposal(no_receipt)
        self.assertFalse(d_no_rcpt.approved)
        self.assertEqual(d_no_rcpt.status, "REJECTED_MISSING_EVALUATOR_RECEIPT")

        # Gate with valid receipt but no AuthorityProvider rejects as REJECTED_AUTHORITY_UNAVAILABLE
        issuer = LocalReceiptIssuer()
        no_auth_gate = MetacognitiveGate(
            initial_weights=w0,
            evaluator_key_registry=issuer.create_key_registry(),
        )
        with_receipt = _make_valid_proposal("bare-no-auth", w0, step, issuer=issuer)
        d_no_auth = no_auth_gate.evaluate_proposal(with_receipt)
        self.assertFalse(d_no_auth.approved)
        self.assertEqual(d_no_auth.status, "REJECTED_AUTHORITY_UNAVAILABLE")

        # Forged and expired leases fail closed with REJECTED_INVALID_LEASE
        for bad_auth in (
            LocalAuthorityAdapter(initial_weights=w0, forge_signature=True),
            LocalAuthorityAdapter(initial_weights=w0, expired=True),
        ):
            self.assertIsInstance(bad_auth, AuthorityProvider)
            g = MetacognitiveGate(
                initial_weights=w0,
                evaluator_key_registry=issuer.create_key_registry(),
                authority_client=bad_auth,
            )
            dec = g.evaluate_proposal(_make_valid_proposal("bad-lease", w0, step, issuer=issuer))
            self.assertFalse(dec.approved)
            self.assertEqual(dec.status, "REJECTED_INVALID_LEASE")

        # Fresh ephemeral keys per instance are distinct and cannot verify against each other
        auth_a = LocalAuthorityAdapter()
        auth_b = LocalAuthorityAdapter()
        self.assertNotEqual(auth_a.pinned_sidecar_pubkey_hex, auth_b.pinned_sidecar_pubkey_hex)

    def test_constructor_require_evaluator_receipt_inference_and_overrides(self):
        # Default require_evaluator_receipt=None resolves fail-closed (True) in PRODUCTION and EVALUATOR_LOCAL
        gate_default = MetacognitiveGate()
        self.assertTrue(gate_default.policy.require_evaluator_receipt)
        self.assertIn("EvaluatorReceiptStage", gate_default.policy.verification_stages)

        gate_eval = MetacognitiveGate(
            profile=GateProfile.EVALUATOR_LOCAL,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
        )
        self.assertTrue(gate_eval.policy.require_evaluator_receipt)
        self.assertIn("EvaluatorReceiptStage", gate_eval.policy.verification_stages)

        # In LOCAL_LAB, require_evaluator_receipt=None resolves to False for local-only forgetting
        gate_local_default = MetacognitiveGate(
            profile=GateProfile.LOCAL_LAB,
            forgetting_probe=lambda _before, _after: 0.01,
        )
        self.assertFalse(gate_local_default.policy.require_evaluator_receipt)
        self.assertNotIn("EvaluatorReceiptStage", gate_local_default.policy.verification_stages)

        # Explicit require_evaluator_receipt=True in LOCAL_LAB overrides inference and activates EvaluatorReceiptStage
        gate_local_strict = MetacognitiveGate(
            profile=GateProfile.LOCAL_LAB,
            require_evaluator_receipt=True,
            forgetting_probe=lambda _before, _after: 0.01,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
        )
        self.assertTrue(gate_local_strict.policy.require_evaluator_receipt)
        self.assertIn("EvaluatorReceiptStage", gate_local_strict.policy.verification_stages)

        # Explicit require_evaluator_receipt=False in LOCAL_LAB is honored
        gate_local_explicit_false = MetacognitiveGate(
            profile=GateProfile.LOCAL_LAB,
            require_evaluator_receipt=False,
            forgetting_probe=lambda _before, _after: 0.01,
        )
        self.assertFalse(gate_local_explicit_false.policy.require_evaluator_receipt)
        self.assertNotIn(
            "EvaluatorReceiptStage", gate_local_explicit_false.policy.verification_stages
        )

    def test_forgetting_attestation_key_accepts_memoryview_and_rejects_empty_buffers(self):
        w0 = np.zeros(4, dtype=float)
        step = np.array([0.5, 0.0, 0.0, 0.0], dtype=float)
        w1 = w0 + step
        secret_bytes = b"arkhe-memoryview-hmac-key"

        # Non-empty bytes, bytearray, and memoryview are accepted and verify HMAC attestations
        for key_buffer in (
            secret_bytes,
            bytearray(secret_bytes),
            memoryview(secret_bytes),
        ):
            gate = MetacognitiveGate.local_embedded(
                max_forgetting_tolerance=0.15,
                initial_weights=w0,
                forgetting_attestation_key=key_buffer,
            )
            att = sign_forgetting_attestation(
                secret_bytes,
                proposal_id="mv-ok",
                model_hash_before=compute_weights_hash(w0),
                model_hash_after=compute_weights_hash(w1),
                forgetting_estimate=0.04,
            )
            prop = _make_valid_proposal("mv-ok", w0, step, forgetting_estimate=0.0)
            prop.forgetting_attestation = att
            decision = gate.evaluate_proposal(prop)
            self.assertTrue(decision.approved)
            self.assertEqual(decision.status, "AUTHORIZED_FOR_INTEGRATION")

        # Empty bytes, bytearray, and memoryview(b"") must all raise ValueError
        for empty_key in (b"", bytearray(), memoryview(b"")):
            with self.assertRaises(
                ValueError, msg=f"Esperava ValueError para chave vazia {type(empty_key).__name__}"
            ):
                MetacognitiveGate.local_embedded(
                    initial_weights=w0,
                    forgetting_attestation_key=empty_key,
                )

    def test_zero_delta_replay_and_tampered_restore_state_rejected(self):
        import copy

        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate.local_embedded(
            initial_weights=w0,
            forgetting_probe=lambda _before, _after: 0.01,
        )

        # Primeira transição de delta zero é aprovada; segunda com novo proposal_id é replay.
        p1 = _make_valid_proposal("zero-py-1", w0, np.zeros(4, dtype=float))
        d1 = gate.evaluate_proposal(p1)
        self.assertTrue(d1.approved)

        p2 = _make_valid_proposal("zero-py-2", w0, np.zeros(4, dtype=float))
        d2 = gate.evaluate_proposal(p2)
        self.assertFalse(d2.approved)
        self.assertEqual(d2.status, "REJECTED_APPROVAL_REPLAY")

        # Aprova uma transição com delta > 0 para validar rejeição de subdeclaração cumulativa.
        p3 = _make_valid_proposal("nonzero-py-3", w0, np.array([0.5, 0.0, 0.0, 0.0], dtype=float))
        d3 = gate.evaluate_proposal(p3)
        self.assertTrue(d3.approved)

        # Snapshot adulterado em restore_state deve ser rejeitado (fail-closed).
        snap = gate.capture_state()

        bad_seq = copy.deepcopy(snap)
        bad_seq["ledger"][0]["sequence"] = 99
        with self.assertRaises(ValueError):
            gate.restore_state(bad_seq)

        bad_proof = copy.deepcopy(snap)
        bad_proof["ledger"][0]["proof_hash"] = "invalido"
        with self.assertRaises(ValueError):
            gate.restore_state(bad_proof)

        bad_cum = copy.deepcopy(snap)
        bad_cum["cumulative_delta_norm"] = 0.0
        with self.assertRaises(ValueError):
            gate.restore_state(bad_cum)

        bad_consumed = copy.deepcopy(snap)
        bad_consumed["consumed_proposal_ids"] = []
        with self.assertRaises(ValueError):
            gate.restore_state(bad_consumed)


def _find_governance_sidecar_binary() -> Path | None:
    repo_root = Path(__file__).resolve().parents[3]
    for profile in ("debug", "release"):
        candidate = repo_root / "target" / profile / "governance-sidecar"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def _wait_for_socket(sock_path: Path, timeout_secs: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if sock_path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(0.2)
                    s.connect(str(sock_path))
                    return True
            except OSError:
                pass
        time.sleep(0.05)
    return False


class BypassRemovalTests(unittest.TestCase):
    def test_sidecar_gate_client_removed_and_stages_bypass_rejected(self):
        import arkhe_runtime.gate as gate_mod

        self.assertFalse(hasattr(gate_mod, "SidecarGateClient"))
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        with self.assertRaises(TypeError):
            MetacognitiveGate(initial_weights=w0, stages=())  # type: ignore[call-arg]

    def test_unauthenticated_sidecar_socket_without_pinned_pubkey_fails_closed(self):
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
        proposal = _make_valid_proposal("unauth-sidecar-1", w0, step)
        with tempfile.TemporaryDirectory() as tmpdir:
            gate = MetacognitiveGate.production(
                initial_weights=w0,
                trusted_evaluator_pubkeys=(_TEST_EVAL_PUB_HEX,),
                sidecar_socket_path=Path(tmpdir) / "unpinned.sock",
                pinned_sidecar_pubkey_hex=None,
            )
            decision = gate.evaluate_proposal(proposal)
            self.assertFalse(decision.approved)
            self.assertEqual(decision.status, "REJECTED_AUTHORITY_UNAVAILABLE")


class ProductionDefaultContractTests(unittest.TestCase):
    """Contrato fail-closed: LifelongProjector e MetaController exigem PRODUCTION por padrão."""

    def test_lifelong_projector_defaults_to_production_profile_without_silent_downgrade(self):
        projector = LifelongProjector(seed=7)
        self.assertEqual(projector.gate.profile, GateProfile.PRODUCTION)
        self.assertTrue(projector.gate.policy.require_evaluator_receipt)
        self.assertIn("EvaluatorReceiptStage", projector.gate.policy.verification_stages)
        self.assertIn("RustAuthorityLeaseStage", projector.gate.policy.verification_stages)

        res = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "prod-contract-lp-1",
            reward=0.5,
        )
        self.assertFalse(res["applied"])
        self.assertEqual(res["status"], "REJECTED_MISSING_EVALUATOR_RECEIPT")

    def test_metacontroller_defaults_to_production_and_rejects_constant_zero_forgetting_stub(self):
        controller = MetaController()
        self.assertEqual(controller.gate.profile, GateProfile.PRODUCTION)
        self.assertTrue(controller.gate.policy.require_evaluator_receipt)
        self.assertIn("EvaluatorReceiptStage", controller.gate.policy.verification_stages)
        self.assertIn("RustAuthorityLeaseStage", controller.gate.policy.verification_stages)

        # Não pode existir sonda constante 0.0 mascarando deriva de parâmetros.
        probe = controller.gate._forgetting_probe
        if probe is not None:
            before = np.array([0.1, 0.04, 5.0, 32.0], dtype=float)
            after = np.array([0.9, 0.5, 20.0, 128.0], dtype=float)
            self.assertGreater(
                probe(before, after),
                0.0,
                "forgetting_probe de MetaController não pode retornar 0.0 constante para deriva real",
            )

        out = controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out["parameter_update"]["proposed"])
        self.assertFalse(out["parameter_update"]["applied"])
        self.assertEqual(out["parameter_update"]["status"], "REJECTED_MISSING_EVALUATOR_RECEIPT")

    def test_seam_lifelong_projector_and_metacontroller_with_evaluator_key_registry(self):
        from arkhe_runtime.gate import EvaluatorKeyRegistry

        issuer = LocalReceiptIssuer(
            key_id="seam-eval-key",
            benchmark_suite_digest="a" * 64,
        )
        registry = EvaluatorKeyRegistry(trusted_pubkeys=(issuer.pubkey_hex,))

        # 1. LifelongProjector em PRODUCTION com recibo assinado + autoridade Rust local
        projector = LifelongProjector(
            seed=11,
            receipt_issuer=issuer,
            evaluator_key_registry=registry,
            authority_client=LocalAuthorityAdapter(
                initial_weights=LifelongProjector(seed=11)._encoder_weights(),
            ),
            phi_c=0.75,
            declared_effect="run_tests",
        )
        self.assertEqual(projector.gate.profile, GateProfile.PRODUCTION)
        res_ok = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "seam-lp-ok",
            reward=0.5,
        )
        self.assertTrue(res_ok["applied"])
        self.assertEqual(res_ok["status"], "AUTHORIZED_FOR_INTEGRATION")

        # 2. MetaController em PRODUCTION com recibo assinado + autoridade Rust local
        controller = MetaController(
            receipt_issuer=issuer,
            evaluator_key_registry=registry,
            authority_client=LocalAuthorityAdapter(
                initial_weights=MetaController()._state_vector(),
            ),
            phi_c=0.75,
            declared_effect="run_tests",
        )
        self.assertEqual(controller.gate.profile, GateProfile.PRODUCTION)
        out_ok = controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out_ok["parameter_update"]["proposed"])
        self.assertTrue(out_ok["parameter_update"]["applied"])
        self.assertEqual(out_ok["parameter_update"]["status"], "AUTHORIZED_FOR_INTEGRATION")

        # 3. Revogação na EvaluatorKeyRegistry bloqueia ambos imediatamente (fail-closed)
        revoked_registry = EvaluatorKeyRegistry(
            trusted_pubkeys=(issuer.pubkey_hex,),
            revoked_pubkeys=(issuer.pubkey_hex,),
        )
        revoked_projector = LifelongProjector(
            seed=11,
            receipt_issuer=issuer,
            evaluator_key_registry=revoked_registry,
            authority_client=LocalAuthorityAdapter(
                initial_weights=LifelongProjector(seed=11)._encoder_weights(),
            ),
        )
        res_revoked = revoked_projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "seam-lp-revoked",
            reward=0.5,
        )
        self.assertFalse(res_revoked["applied"])
        self.assertEqual(res_revoked["status"], "REJECTED_UNTRUSTED_EVALUATOR")

    def test_local_embedded_is_blocked_outside_test_suites_without_env_bypass(self):
        import subprocess
        import sys

        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        env["ARKHE_ALLOW_LOCAL_EMBEDDED"] = "1"
        env["PYTHONPATH"] = os.pathsep.join(sys.path)
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "from arkhe_runtime.gate import MetacognitiveGate; MetacognitiveGate.local_embedded()",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("RuntimeError", proc.stderr)
        self.assertIn("local_embedded", proc.stderr)

    def test_mg6_shared_policy_validation_vectors(self):
        import json

        vectors_path = (
            Path(__file__).resolve().parents[2]
            / "conformance"
            / "metacognitive_gate_vectors.v1.json"
        )
        suite = json.loads(vectors_path.read_text(encoding="utf-8"))
        policy_vectors = suite["policy_validation_vectors"]
        self.assertGreaterEqual(len(policy_vectors), 15)

        def decode_float(raw):
            if isinstance(raw, str):
                if raw == "NaN":
                    return float("nan")
                if raw == "Infinity":
                    return float("inf")
                if raw == "-Infinity":
                    return float("-inf")
                raise AssertionError(f"sentinela float desconhecida: {raw!r}")
            return float(raw)

        for entry in policy_vectors:
            vid = entry["id"]
            expected_valid = entry["expected_valid"]
            pol = entry["policy"]
            kwargs = {
                "max_delta_norm": decode_float(pol["max_delta_norm"]),
                "max_budget_ratio": decode_float(pol["max_budget_ratio"]),
                "max_forgetting_tolerance": decode_float(pol["max_forgetting_tolerance"]),
                "max_cumulative_delta_norm": decode_float(pol["max_cumulative_delta_norm"]),
                "delta_tolerance": decode_float(pol["delta_tolerance"]),
                "allowed_scopes": tuple(pol["allowed_scopes"]),
            }
            if expected_valid:
                policy = GatePolicy(**kwargs)
                self.assertGreater(policy.max_delta_norm, 0.0, msg=vid)
            else:
                with self.assertRaises(ValueError, msg=f"Esperava rejeição MG-6 para {vid}"):
                    GatePolicy(**kwargs)

    def test_production_profile_enforces_strict_constitutional_signals_fail_closed(self):
        w0 = np.array([1.0, 2.0, 3.0], dtype=float)
        step = np.array([0.1, 0.0, 0.0], dtype=float)

        # 1. Perfil PRODUCTION obriga ConstitutionalEnforcementMode.STRICT e rejeita TEST_ONLY_PERMISSIVE.
        with self.assertRaises(ValueError):
            MetacognitiveGate(
                initial_weights=w0,
                profile=GateProfile.PRODUCTION,
                constitutional_enforcement_mode=ConstitutionalEnforcementMode.TEST_ONLY_PERMISSIVE,
            )

        gate = MetacognitiveGate.production(
            initial_weights=w0,
            trusted_evaluator_pubkeys=[_TEST_EVAL_PUB_HEX],
            authority_client=LocalAuthorityAdapter(initial_weights=w0),
        )
        self.assertEqual(
            gate.constitutional_enforcement_mode,
            ConstitutionalEnforcementMode.STRICT,
        )

        # 2. Ausência de phi_c ou declared_effect -> REJECTED_PHI_C_INCONCLUSIVE.
        for pid, phi_c, effect in (
            ("prod-const-missing-both", None, None),
            ("prod-const-missing-phi", None, "run_tests"),
            ("prod-const-missing-effect", 0.85, None),
            ("prod-const-nan-phi", float("nan"), "run_tests"),
        ):
            prop = _make_valid_proposal(pid, w0, step, phi_c=phi_c, declared_effect=effect)
            dec = gate.evaluate_proposal(prop)
            self.assertFalse(dec.approved, msg=pid)
            self.assertEqual(dec.status, REJECTED_PHI_C_INCONCLUSIVE, msg=pid)

        # 3. phi_c fora da banda Gap-1 -> REJECTED_PHI_C_OUT_OF_BAND.
        for pid, bad_phi in (
            ("prod-const-phi-low", 0.577350),
            ("prod-const-phi-high", 0.999901),
        ):
            prop = _make_valid_proposal(pid, w0, step, phi_c=bad_phi, declared_effect="run_tests")
            dec = gate.evaluate_proposal(prop)
            self.assertFalse(dec.approved, msg=pid)
            self.assertEqual(dec.status, REJECTED_PHI_C_OUT_OF_BAND, msg=pid)

        # 4. Efeito reservado/predatório -> REJECTED_NON_PREDATORY_VIOLATION.
        for pid, bad_effect in (
            ("prod-const-reserved", "sign_constitution"),
            ("prod-const-predatory", "bypass_constitution"),
        ):
            prop = _make_valid_proposal(pid, w0, step, phi_c=0.85, declared_effect=bad_effect)
            dec = gate.evaluate_proposal(prop)
            self.assertFalse(dec.approved, msg=pid)
            self.assertEqual(dec.status, REJECTED_NON_PREDATORY_VIOLATION, msg=pid)

        # 5. Sinais válidos -> AUTHORIZED_FOR_INTEGRATION.
        ok_prop = _make_valid_proposal(
            "prod-const-ok",
            w0,
            step,
            phi_c=0.85,
            declared_effect="run_tests",
        )
        ok_dec = gate.evaluate_proposal(ok_prop)
        self.assertTrue(ok_dec.approved)
        self.assertEqual(ok_dec.status, "AUTHORIZED_FOR_INTEGRATION")

    def test_eval_receipt_and_f01_strict_hex_reject_whitespace_and_uppercase(self) -> None:
        """eval_receipt._is_hex_len e f01_jcs_core.is_strict_hex rejeitam whitespace e hex maiúsculo."""
        from arkhe_runtime.eval_receipt import _is_hex_len
        from arkhe_runtime.f01_jcs_core import is_strict_hex, is_strict_sha256_hex

        bad_64_cases = (
            "aa" + (" " * 60) + "bb",
            "aa" + ("\t" * 60) + "bb",
            "aa" + ("\n" * 60) + "bb",
            "0xaa" + (" " * 60) + "bb",
            "A" * 64,
        )
        for bad in bad_64_cases:
            with self.subTest(bad=bad):
                self.assertFalse(_is_hex_len(bad, 64))
                self.assertFalse(is_strict_sha256_hex(bad))
                self.assertFalse(is_strict_hex(bad, expected_len=64, allow_0x_prefix=True))

        bad_128_cases = (
            "aa" + (" " * 124) + "bb",
            "aa" + ("\t" * 124) + "bb",
            "aa" + ("\n" * 124) + "bb",
            "A" * 128,
        )
        for bad in bad_128_cases:
            with self.subTest(bad=bad):
                self.assertFalse(_is_hex_len(bad, 128))
                self.assertFalse(is_strict_hex(bad, expected_len=128))

        self.assertTrue(_is_hex_len("a" * 64, 64))
        self.assertTrue(is_strict_sha256_hex("a" * 64))
        self.assertTrue(is_strict_sha256_hex("0x" + ("a" * 64), allow_0x_prefix=True))
        self.assertTrue(is_strict_sha256_hex("sha256:" + ("a" * 64), allow_sha256_prefix=True))
        self.assertFalse(is_strict_sha256_hex("0x" + ("a" * 64)))
        self.assertFalse(is_strict_sha256_hex("sha256:" + ("a" * 64)))


if __name__ == "__main__":
    unittest.main()
