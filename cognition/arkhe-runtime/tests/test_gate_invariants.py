"""Testes de conformidade e sondas adversariais MG-1 a MG-7 para MetacognitiveGate."""

from __future__ import annotations

import unittest

import numpy as np

from arkhe_runtime.gate import (
    GateDecision,
    GatePolicy,
    MetacognitiveGate,
    SelfImprovementProposal,
    compute_weights_hash,
)
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.metalearning import MetaController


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
) -> SelfImprovementProposal:
    weights_after = weights_before + step
    real_delta = float(np.linalg.norm(step))
    return SelfImprovementProposal(
        proposal_id=proposal_id,
        delta_norm=real_delta if delta_norm is None else delta_norm,
        budget_ratio=budget_ratio,
        forgetting_estimate=forgetting_estimate,
        weights_before=weights_before,
        weights_after=weights_after,
        model_hash_before=(
            compute_weights_hash(weights_before)
            if model_hash_before is None
            else model_hash_before
        ),
        target_scope=target_scope,
    )


def _is_sha256_hex(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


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
        gate = MetacognitiveGate(
            max_delta_norm=5.0,
            max_cumulative_delta_norm=10.0,
            initial_weights=current,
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
        gate = MetacognitiveGate(initial_weights=w0)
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
        gate = MetacognitiveGate(initial_weights=w0)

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

        # Tentativas de mutação externa de limiares e política devem falhar.
        for attr, val in (
            ("max_delta_norm", 999.0),
            ("max_budget_ratio", 1.0),
            ("max_forgetting_tolerance", 1.0),
            ("max_cumulative_delta_norm", 9999.0),
            ("policy", GatePolicy(max_delta_norm=999.0)),
            ("_policy", GatePolicy(max_delta_norm=999.0)),
            ("_active_model_hash", "a" * 64),
        ):
            with self.assertRaises(AttributeError, msg=f"Esperava erro ao alterar {attr}"):
                setattr(gate, attr, val)

        with self.assertRaises(AttributeError):
            gate.policy.max_delta_norm = 999.0  # type: ignore[misc]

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
        ) -> GateDecision:
            g = MetacognitiveGate(max_delta_norm=max_delta_norm, initial_weights=w0)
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

        variants = [
            eval_fresh(proposal_id="mg7-p2"),
            eval_fresh(budget_ratio=0.25),
            eval_fresh(forgetting=0.02),
            eval_fresh(max_delta_norm=4.0),
            eval_fresh(step_vec=np.array([0.15, 0.0, 0.0, 0.0], dtype=float)),
            eval_fresh(budget_ratio=0.95),  # muda decisão para rejeitada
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

    def test_lifelong_projector_and_metacontroller_integration(self):
        projector = LifelongProjector(seed=7)
        result = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "enc-int-1",
            reward=0.75,
        )
        self.assertTrue(result["applied"])
        self.assertEqual(result["status"], "AUTHORIZED_FOR_INTEGRATION")
        self.assertTrue(_is_sha256_hex(result["proof_hash"]))
        self.assertEqual(projector.gate.active_model_hash, result["model_hash_after"])

        controller = MetaController()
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

    def test_record_rollback_appends_immutable_epoch_and_preserves_mg5_mg6_mg7(self):
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        step = np.array([0.2, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate(initial_weights=w0)
        h0 = compute_weights_hash(w0)

        # Epoch 1: w0 -> w1
        d1 = gate.evaluate_proposal(_make_valid_proposal("rb-p1", w0, step))
        self.assertTrue(d1.approved)
        w1 = w0 + step
        h1 = compute_weights_hash(w1)
        cum_at_h1 = gate.cumulative_delta_norm

        # Epoch 2: w1 -> w2
        d2 = gate.evaluate_proposal(_make_valid_proposal("rb-p2", w1, step))
        self.assertTrue(d2.approved)
        w2 = w1 + step
        h2 = compute_weights_hash(w2)
        self.assertEqual(gate.active_model_hash, h2)
        ledger_before = gate.ledger
        self.assertEqual(len(ledger_before), 2)

        # Roll back to epoch 1 (h1)
        rb_entry = gate.record_rollback(h1, cum_at_h1, "cp-epoch-1")
        self.assertEqual(rb_entry.status, "ROLLBACK")
        self.assertTrue(rb_entry.approved)
        self.assertEqual(rb_entry.model_hash_before, h2)
        self.assertEqual(rb_entry.model_hash_after, h1)
        self.assertTrue(_is_sha256_hex(rb_entry.proof_hash))

        # MG-5: ledger is strictly append-only (original entries preserved)
        self.assertEqual(len(gate.ledger), 3)
        self.assertEqual(gate.ledger[:2], ledger_before)
        self.assertEqual(gate.ledger[-1], rb_entry)

        # Active hash and cumulative delta norm synchronized to epoch 1
        self.assertEqual(gate.active_model_hash, h1)
        self.assertAlmostEqual(gate.cumulative_delta_norm, cum_at_h1, places=6)

        # H0 was superseded BEFORE epoch 1 and MUST remain blocked against replay (MG-5)
        replay_h0 = gate.evaluate_proposal(_make_valid_proposal("rb-replay-h0", w0, step * 2.0))
        self.assertFalse(replay_h0.approved)
        self.assertEqual(replay_h0.status, "REJECTED_APPROVAL_REPLAY")

        # Subsequent update from restored h1 chains cleanly
        alt_step = np.array([0.0, 0.25, 0.0, 0.0], dtype=float)
        d3 = gate.evaluate_proposal(_make_valid_proposal("rb-p3", w1, alt_step))
        self.assertTrue(d3.approved)
        self.assertEqual(d3.status, "AUTHORIZED_FOR_INTEGRATION")
        self.assertEqual(gate.active_model_hash, compute_weights_hash(w1 + alt_step))

        # MG-6: policy remains immutable after rollback
        with self.assertRaises(AttributeError):
            gate.policy.max_delta_norm = 999.0  # type: ignore[misc]
        with self.assertRaises(AttributeError):
            setattr(gate, "_active_model_hash", h0)

    def test_capture_and_restore_state_preserves_lineage_and_mg6_policy_immutability(self):
        w0 = np.array([1.0, 0.5, -0.5, 0.25], dtype=float)
        step1 = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
        step2 = np.array([0.0, 0.1, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate(
            max_delta_norm=2.5,
            max_cumulative_delta_norm=5.0,
            initial_weights=w0,
        )

        # Apply first update and capture snapshot
        d1 = gate.evaluate_proposal(_make_valid_proposal("snap-1", w0, step1))
        self.assertTrue(d1.approved)
        snapshot = gate.capture_state()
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
        self.assertEqual(gate.active_model_hash, d1.model_hash_after)
        self.assertAlmostEqual(gate.cumulative_delta_norm, snapshot["cumulative_delta_norm"])
        self.assertEqual(len(gate.ledger), 1)
        self.assertEqual(gate.policy.max_delta_norm, 2.5)
        self.assertEqual(gate.policy.max_cumulative_delta_norm, 5.0)

        # Previously rolled-back proposal_id can now be re-evaluated cleanly from w1
        d2_again = gate.evaluate_proposal(_make_valid_proposal("snap-2", w1, step2))
        self.assertTrue(d2_again.approved)
        self.assertEqual(d2_again.model_hash_after, d2.model_hash_after)

        # Attempting to inject policy into restore_state is blocked by MG-6
        tampered = dict(snapshot)
        tampered["policy"] = {"max_delta_norm": 999.0}
        with self.assertRaises(AttributeError):
            gate.restore_state(tampered)
        self.assertEqual(gate.policy.max_delta_norm, 2.5)


if __name__ == "__main__":
    unittest.main()
