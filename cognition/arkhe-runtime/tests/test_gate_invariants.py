"""Testes de conformidade e sondas adversariais MG-1 a MG-7 para MetacognitiveGate."""

from __future__ import annotations

import json
import time
import unittest

import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import numpy as np

from arkhe_runtime.gate import (
    GATE_LEASE_DOMAIN,
    GateDecision,
    GatePolicy,
    MetacognitiveGate,
    RustAuthorityClient,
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


class _SignedTestAuthorityClient(RustAuthorityClient):
    """Autoridade de teste com assinatura Ed25519 real para validar verificação de lease no cliente."""

    def __init__(self, *, forge_signature: bool = False, expired: bool = False) -> None:
        self._sk = Ed25519PrivateKey.generate()
        self._signer_sk = Ed25519PrivateKey.generate() if forge_signature else self._sk
        self._expired = expired
        self._seq = 0
        pk_hex = self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        super().__init__("/tmp/test-authority.sock", pk_hex)

    def evaluate_promotion(self, proposal: SelfImprovementProposal):
        self._seq += 1
        now = int(time.time())
        expires_at = now - 10 if self._expired else now + 300
        hash_after = compute_weights_hash(proposal.weights_after)
        delta_norm = float(proposal.delta_norm)
        payload = {
            "action": "continue",
            "allowed": True,
            "checkpoint_digest": hash_after,
            "evidence_hash": "a" * 64,
            "expires_at": expires_at,
            "issued_at": now,
            "lease_id": f"test-lease-{self._seq}",
            "ledger_entry_hash": "b" * 64,
            "runtime_id": self.runtime_id,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical).digest()
        lease = {
            "lease_id": payload["lease_id"],
            "runtime_id": self.runtime_id,
            "checkpoint_digest": hash_after,
            "evidence_hash": payload["evidence_hash"],
            "decision": {"allowed": True, "action": "continue", "reason": "ok"},
            "issued_at": now,
            "expires_at": expires_at,
            "ledger_entry_hash": payload["ledger_entry_hash"],
            "signature_hex": self._signer_sk.sign(digest).hex(),
        }
        metrics = {
            "status": "AUTHORIZED_FOR_INTEGRATION",
            "recomputed_delta_norm": delta_norm,
            "computed_budget_ratio": float(proposal.budget_ratio),
            "computed_forgetting_estimate": float(proposal.forgetting_estimate),
            "model_hash_before": proposal.model_hash_before,
            "model_hash_after": hash_after,
            "cumulative_delta_norm_after": delta_norm,
        }
        return lease, metrics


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
            authority_client=_SignedTestAuthorityClient(),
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
        gate = MetacognitiveGate(initial_weights=w0, authority_client=_SignedTestAuthorityClient())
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
        gate = MetacognitiveGate(initial_weights=w0, authority_client=_SignedTestAuthorityClient())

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

    def test_fail_closed_without_rust_authority_and_rejects_forged_or_expired_lease(self):
        w0 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
        proposal = _make_valid_proposal("auth-required-1", w0, step)

        # Sem autoridade Rust: aprovação local é impossível
        gate_no_auth = MetacognitiveGate(initial_weights=w0)
        d_no_auth = gate_no_auth.evaluate_proposal(proposal)
        self.assertFalse(d_no_auth.approved)
        self.assertEqual(d_no_auth.status, "REJECTED_AUTHORITY_UNAVAILABLE")
        self.assertIsNone(d_no_auth.lease)

        # Assinatura Ed25519 forjada: rejeitado fail-closed
        gate_forged = MetacognitiveGate(
            initial_weights=w0,
            authority_client=_SignedTestAuthorityClient(forge_signature=True),
        )
        d_forged = gate_forged.evaluate_proposal(proposal)
        self.assertFalse(d_forged.approved)
        self.assertEqual(d_forged.status, "REJECTED_INVALID_LEASE")
        self.assertIsNone(d_forged.lease)

        # Lease expirado: rejeitado fail-closed
        gate_expired = MetacognitiveGate(
            initial_weights=w0,
            authority_client=_SignedTestAuthorityClient(expired=True),
        )
        d_expired = gate_expired.evaluate_proposal(proposal)
        self.assertFalse(d_expired.approved)
        self.assertEqual(d_expired.status, "REJECTED_INVALID_LEASE")
        self.assertIsNone(d_expired.lease)

    def test_lifelong_projector_and_metacontroller_integration(self):
        projector = LifelongProjector(seed=7, authority_client=_SignedTestAuthorityClient())
        result = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "enc-int-1",
            reward=0.75,
        )
        self.assertTrue(result["applied"])
        self.assertEqual(result["status"], "AUTHORIZED_FOR_INTEGRATION")
        self.assertTrue(_is_sha256_hex(result["proof_hash"]))
        self.assertEqual(projector.gate.active_model_hash, result["model_hash_after"])

        controller = MetaController(authority_client=_SignedTestAuthorityClient())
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


if __name__ == "__main__":
    unittest.main()
