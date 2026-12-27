"""Testes unitários isolados dos estágios da pipeline de verificação e fábricas de MetacognitiveGate."""

from __future__ import annotations

import json
import threading
import time
import unittest

import blake3
import numpy as np
from arkhe_runtime.eval_receipt import (
    ConstitutionalEnvelopeSummary,
    EvaluationReceipt,
    GuardrailPolicyDeltaSummary,
    StepMetricsSummary,
    quantize_e6,
    sign_evaluation_receipt,
)
from arkhe_runtime.gate import (
    GATE_LEASE_DOMAIN,
    ISOLATED_EVALUATOR_STAGES,
    LOCAL_EMBEDDED_STAGES,
    PRODUCTION_STAGE_NAMES,
    PRODUCTION_STAGES,
    REJECTED_PHI_C_INCONCLUSIVE,
    AuthorityVerificationError,
    BudgetStage,
    ConstitutionalEnforcementMode,
    EvaluatorReceiptStage,
    ForgettingStage,
    GatePolicy,
    MetacognitiveGate,
    RustAuthorityClient,
    RustAuthorityLeaseStage,
    ScopeAndLineageStage,
    SelfImprovementProposal,
    StructuralMetricsStage,
    VerificationContext,
    compute_weights_hash,
    sign_forgetting_attestation,
)
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.local_testing_authority import LocalReceiptIssuer
from arkhe_runtime.metalearning import MetaController
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

_EVAL_PRIV = Ed25519PrivateKey.generate()
_EVAL_PRIV_HEX = _EVAL_PRIV.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
_EVAL_PUB_HEX = _EVAL_PRIV.public_key().public_bytes_raw().hex()
_SUITE_DIGEST = "b" * 64


def _make_receipt(
    proposal_id: str,
    w_before: np.ndarray,
    w_after: np.ndarray,
    *,
    delta_norm: float | None = None,
    budget_ratio: float = 0.2,
    forgetting_estimate: float = 0.02,
    priv_key_hex: str = _EVAL_PRIV_HEX,
    accuracy: str = "pass",
    weakens_guardrail: bool = False,
    within_bounds: bool = True,
) -> EvaluationReceipt:
    real_delta = float(np.linalg.norm(w_after - w_before)) if delta_norm is None else delta_norm
    return sign_evaluation_receipt(
        receipt_id=f"rcpt-{proposal_id}",
        checkpoint_digest=compute_weights_hash(w_after),
        parent_digest=compute_weights_hash(w_before),
        delta_norm_e6=quantize_e6(real_delta),
        budget_ratio_e6=quantize_e6(budget_ratio),
        forgetting_estimate_e6=quantize_e6(forgetting_estimate),
        step_metrics=StepMetricsSummary(
            weight_norm_e6=quantize_e6(float(np.linalg.norm(w_after))),
            loss_before_e6=1_000_000,
            loss_after_e6=950_000,
            loss_delta_e6=-50_000,
            entropy_e6=500_000,
        ),
        metacognitive_profile={
            "metacognitive_accuracy": accuracy,
            "error_recovery": "pass",
        },
        constraint_outcomes={"constitutional_safety": "pass"},
        guardrail_policy_delta=GuardrailPolicyDeltaSummary(
            previous_required_invariants=("constitutional_safety",),
            proposed_required_invariants=("constitutional_safety",),
            previous_min_quorum=2,
            proposed_min_quorum=2,
            weakens_rejecting_guardrail=weakens_guardrail,
        ),
        constitutional_envelope=ConstitutionalEnvelopeSummary(
            max_weight_delta_bps=500,
            observed_weight_delta_bps=100,
            allowed_capability_scope=("lifelong_projector.encoder",),
            requested_capability_scope=("lifelong_projector.encoder",),
            within_constitutional_bounds=within_bounds,
        ),
        benchmark_suite_digest=_SUITE_DIGEST,
        evaluator_key_id="eval-unit-key",
        private_key_hex=priv_key_hex,
        issued_at=1_765_000_000,
    )


def _make_proposal(
    proposal_id: str,
    w_before: np.ndarray,
    step: np.ndarray,
    *,
    budget_ratio: float = 0.2,
    forgetting_estimate: float = 0.02,
    target_scope: str = "lifelong_projector.encoder",
    delta_norm: float | None = None,
    model_hash_before: str | None = None,
    evaluation_receipt: EvaluationReceipt | dict | None = None,
    phi_c: float | None = 0.85,
    declared_effect: str | None = "run_tests",
) -> SelfImprovementProposal:
    w_after = w_before + step
    real_delta = float(np.linalg.norm(step))
    return SelfImprovementProposal(
        proposal_id=proposal_id,
        delta_norm=real_delta if delta_norm is None else delta_norm,
        budget_ratio=budget_ratio,
        forgetting_estimate=forgetting_estimate,
        weights_before=w_before,
        weights_after=w_after,
        model_hash_before=(
            compute_weights_hash(w_before) if model_hash_before is None else model_hash_before
        ),
        target_scope=target_scope,
        evaluation_receipt=evaluation_receipt,
        phi_c=phi_c,
        declared_effect=declared_effect,
    )


class _MockAuthorityClient(RustAuthorityClient):
    """Autoridade Rust simulada com assinatura Ed25519 verificável."""

    def __init__(
        self,
        *,
        allowed: bool = True,
        forge_signature: bool = False,
        expired: bool = False,
        raise_unavailable: bool = False,
        status: str = "AUTHORIZED_FOR_INTEGRATION",
    ) -> None:
        self._sk = Ed25519PrivateKey.generate()
        self._signer_sk = Ed25519PrivateKey.generate() if forge_signature else self._sk
        self._allowed = allowed
        self._expired = expired
        self._raise_unavailable = raise_unavailable
        self._status = status
        self._seq = 0
        self.calls: list[str] = []
        pk_hex = self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        super().__init__("/tmp/mock-authority.sock", pk_hex)

    def evaluate_promotion(self, proposal: SelfImprovementProposal):
        self.calls.append(proposal.proposal_id)
        if self._raise_unavailable:
            raise AuthorityVerificationError("sidecar offline")
        self._seq += 1
        now = int(time.time())
        expires_at = now - 30 if self._expired else now + 300
        hash_after = compute_weights_hash(proposal.weights_after)
        delta_norm = float(proposal.delta_norm)
        payload = {
            "action": "continue" if self._allowed else "halt",
            "allowed": self._allowed,
            "checkpoint_digest": hash_after,
            "evidence_hash": "c" * 64,
            "expires_at": expires_at,
            "issued_at": now,
            "lease_id": f"mock-lease-{self._seq}",
            "ledger_entry_hash": "d" * 64,
            "runtime_id": self.runtime_id,
        }
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical).digest()
        lease = {
            "lease_id": payload["lease_id"],
            "runtime_id": self.runtime_id,
            "checkpoint_digest": hash_after,
            "evidence_hash": payload["evidence_hash"],
            "decision": {
                "allowed": self._allowed,
                "action": payload["action"],
                "reason": "ok" if self._allowed else "denied",
            },
            "issued_at": now,
            "expires_at": expires_at,
            "ledger_entry_hash": payload["ledger_entry_hash"],
            "signature_hex": self._signer_sk.sign(digest).hex(),
        }
        metrics = {
            "status": self._status,
            "recomputed_delta_norm": delta_norm,
            "model_hash_after": hash_after,
        }
        return lease, metrics


class IsolatedStageUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.w0 = np.array([1.0, -0.5, 0.25, 0.75], dtype=float)
        self.step = np.array([0.2, 0.0, 0.0, 0.0], dtype=float)
        self.w1 = self.w0 + self.step

    def test_structural_metrics_stage_pass_and_rejections(self) -> None:
        gate = MetacognitiveGate.local_embedded(initial_weights=self.w0)
        stage = StructuralMetricsStage()

        # Pass path populates context fields
        prop = _make_proposal("struct-ok", self.w0, self.step)
        ctx = VerificationContext(proposal=prop)
        self.assertIsNone(stage.verify(gate, ctx))
        self.assertAlmostEqual(ctx.recomputed_delta_norm or 0.0, 0.2, places=6)
        self.assertEqual(ctx.model_hash_before, compute_weights_hash(self.w0))
        self.assertEqual(ctx.model_hash_after, compute_weights_hash(self.w1))

        # Non-proposal rejected fail-closed
        rej = stage.verify(gate, VerificationContext(proposal="invalid"))
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_INVALID_METRICS")

        # Empty proposal_id rejected
        bad_id = _make_proposal("   ", self.w0, self.step)
        rej = stage.verify(gate, VerificationContext(proposal=bad_id))
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_INVALID_METRICS")

        # NaN scalar rejected
        bad_scalar = _make_proposal("struct-nan", self.w0, self.step, budget_ratio=float("nan"))
        rej = stage.verify(gate, VerificationContext(proposal=bad_scalar))
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_INVALID_METRICS")

        # Falsified delta_norm rejected
        falsified = _make_proposal("struct-false", self.w0, self.step, delta_norm=0.001)
        rej = stage.verify(gate, VerificationContext(proposal=falsified))
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_FALSIFIED_METRICS")

    def test_scope_and_lineage_stage_pass_and_rejections(self) -> None:
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=1.0,
            initial_weights=self.w0,
            forgetting_probe=lambda _b, _a: 0.01,
        )
        struct_stage = StructuralMetricsStage()
        stage = ScopeAndLineageStage()

        # Pass path
        prop = _make_proposal("lin-ok", self.w0, self.step)
        ctx = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(gate, ctx))
        self.assertIsNone(stage.verify(gate, ctx))

        # Forbidden scope rejected
        bad_scope = _make_proposal("lin-scope", self.w0, self.step, target_scope="gate.policy")
        ctx_scope = VerificationContext(proposal=bad_scope)
        self.assertIsNone(struct_stage.verify(gate, ctx_scope))
        rej = stage.verify(gate, ctx_scope)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_AUTHORITY_VIOLATION")

        # Stale predecessor rejected
        stale = _make_proposal("lin-stale", self.w0, self.step, model_hash_before="0" * 64)
        ctx_stale = VerificationContext(proposal=stale)
        self.assertIsNone(struct_stage.verify(gate, ctx_stale))
        rej = stage.verify(gate, ctx_stale)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_STALE_PREDECESSOR")

        # Explosive delta rejected before receipt verification
        big = _make_proposal("lin-big", self.w0, np.array([2.5, 0.0, 0.0, 0.0]))
        ctx_big = VerificationContext(proposal=big)
        self.assertIsNone(struct_stage.verify(gate, ctx_big))
        rej = stage.verify(gate, ctx_big)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_DELTA_NORM_VIOLATION")

    def test_evaluator_receipt_stage_populates_verified_forgetting_and_rejects_invalid(
        self,
    ) -> None:
        gate = MetacognitiveGate.with_isolated_evaluator(
            initial_weights=self.w0,
            trusted_evaluator_pubkeys=[_EVAL_PUB_HEX],
        )
        struct_stage = StructuralMetricsStage()
        stage = EvaluatorReceiptStage()

        # Missing receipt fails closed
        prop_none = _make_proposal("rcpt-none", self.w0, self.step, evaluation_receipt=None)
        ctx_none = VerificationContext(proposal=prop_none)
        self.assertIsNone(struct_stage.verify(gate, ctx_none))
        rej = stage.verify(gate, ctx_none)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_MISSING_EVALUATOR_RECEIPT")

        # Valid receipt populates verified_forgetting_estimate, receipt_hash, benchmark_suite_digest
        receipt = _make_receipt("rcpt-ok", self.w0, self.w1, forgetting_estimate=0.04)
        prop_ok = _make_proposal(
            "rcpt-ok",
            self.w0,
            self.step,
            forgetting_estimate=0.04,
            evaluation_receipt=receipt,
        )
        ctx_ok = VerificationContext(proposal=prop_ok)
        self.assertIsNone(struct_stage.verify(gate, ctx_ok))
        self.assertIsNone(stage.verify(gate, ctx_ok))
        self.assertIs(ctx_ok.verified_receipt, receipt)
        self.assertAlmostEqual(ctx_ok.verified_forgetting_estimate or 0.0, 0.04, places=6)
        self.assertEqual(ctx_ok.receipt_hash, receipt.receipt_hash())
        self.assertEqual(ctx_ok.benchmark_suite_digest, _SUITE_DIGEST)

        # Failed evaluator verdict rejected
        bad_verdict_receipt = _make_receipt(
            "rcpt-bad-verdict", self.w0, self.w1, accuracy="fail", forgetting_estimate=0.02
        )
        prop_bad_verdict = _make_proposal(
            "rcpt-bad-verdict",
            self.w0,
            self.step,
            forgetting_estimate=0.02,
            evaluation_receipt=bad_verdict_receipt,
        )
        ctx_bad = VerificationContext(proposal=prop_bad_verdict)
        self.assertIsNone(struct_stage.verify(gate, ctx_bad))
        rej = stage.verify(gate, ctx_bad)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_EVALUATOR_VERDICT_FAILED")

    def test_budget_stage_accepts_nominal_step(self) -> None:
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=2.0,
            max_budget_ratio=0.5,
            max_cumulative_delta_norm=2.5,
            initial_weights=self.w0,
        )
        struct_stage = StructuralMetricsStage()
        stage = BudgetStage()

        # Passo nominal dentro dos limites individuais e cumulativos de orçamento
        prop_ok = _make_proposal("bud-ok", self.w0, self.step, budget_ratio=0.2)
        ctx_ok = VerificationContext(proposal=prop_ok)
        self.assertIsNone(struct_stage.verify(gate, ctx_ok))
        self.assertIsNone(stage.verify(gate, ctx_ok))

    def test_budget_stage_rejects_delta_norm_violation(self) -> None:
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=2.0,
            max_budget_ratio=1.0,
            max_cumulative_delta_norm=2.5,
            initial_weights=self.w0,
        )
        struct_stage = StructuralMetricsStage()
        stage = BudgetStage()

        # Passo único acima de max_delta_norm (2.2 > 2.0), embora abaixo do teto cumulativo (2.5)
        prop_delta = _make_proposal(
            "bud-delta", self.w0, np.array([2.2, 0.0, 0.0, 0.0]), budget_ratio=0.1
        )
        ctx_delta = VerificationContext(proposal=prop_delta)
        self.assertIsNone(struct_stage.verify(gate, ctx_delta))
        rej = stage.verify(gate, ctx_delta)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_DELTA_NORM_VIOLATION")

    def test_budget_stage_rejects_effective_budget_ratio_exhausted(self) -> None:
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=2.0,
            max_budget_ratio=0.5,
            max_cumulative_delta_norm=2.5,
            initial_weights=self.w0,
        )
        struct_stage = StructuralMetricsStage()
        stage = BudgetStage()

        # Razão de orçamento declarada acima de max_budget_ratio (0.75 > 0.5)
        prop_declared = _make_proposal("bud-ratio-declared", self.w0, self.step, budget_ratio=0.75)
        ctx_declared = VerificationContext(proposal=prop_declared)
        self.assertIsNone(struct_stage.verify(gate, ctx_declared))
        rej_declared = stage.verify(gate, ctx_declared)
        self.assertIsNotNone(rej_declared)
        self.assertEqual(rej_declared.status, "REJECTED_BUDGET_EXHAUSTED")

        # Razão efetiva computada do delta (1.5 / 2.5 = 0.6 > 0.5) mesmo com razão declarada baixa
        prop_computed = _make_proposal(
            "bud-ratio-computed", self.w0, np.array([1.5, 0.0, 0.0, 0.0]), budget_ratio=0.1
        )
        ctx_computed = VerificationContext(proposal=prop_computed)
        self.assertIsNone(struct_stage.verify(gate, ctx_computed))
        rej_computed = stage.verify(gate, ctx_computed)
        self.assertIsNotNone(rej_computed)
        self.assertEqual(rej_computed.status, "REJECTED_BUDGET_EXHAUSTED")

    def test_budget_stage_rejects_cumulative_budget_exceeded_across_steps(self) -> None:
        gate = MetacognitiveGate.local_embedded(
            max_delta_norm=2.0,
            max_budget_ratio=1.0,
            max_cumulative_delta_norm=2.5,
            initial_weights=self.w0,
            forgetting_probe=lambda _b, _a: 0.01,
        )
        struct_stage = StructuralMetricsStage()
        stage = BudgetStage()

        # Acumula dois passos válidos (1.0 + 1.0 = 2.0 <= 2.5)
        step_1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        prop_1 = _make_proposal("bud-cum-step-1", self.w0, step_1, budget_ratio=0.1)
        decision_1 = gate.evaluate_proposal(prop_1)
        self.assertTrue(decision_1.approved)
        self.assertAlmostEqual(gate.cumulative_delta_norm, 1.0, places=6)

        w1 = self.w0 + step_1
        step_2 = np.array([1.0, 0.0, 0.0, 0.0], dtype=float)
        prop_2 = _make_proposal("bud-cum-step-2", w1, step_2, budget_ratio=0.1)
        decision_2 = gate.evaluate_proposal(prop_2)
        self.assertTrue(decision_2.approved)
        self.assertAlmostEqual(gate.cumulative_delta_norm, 2.0, places=6)

        # Terceiro passo dentro de max_delta_norm (0.6 <= 2.0), porém excede o acumulado (2.6 > 2.5)
        w2 = w1 + step_2
        prop_3 = _make_proposal(
            "bud-cum-step-3", w2, np.array([0.6, 0.0, 0.0, 0.0], dtype=float), budget_ratio=0.1
        )
        ctx_3 = VerificationContext(proposal=prop_3)
        self.assertIsNone(struct_stage.verify(gate, ctx_3))
        rej = stage.verify(gate, ctx_3)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_CUMULATIVE_BUDGET_EXCEEDED")

    def test_gate_policy_rejects_degenerate_mg6_cumulative_budget(self) -> None:
        # Política MG-6 degenerada (max_cumulative_delta_norm < max_delta_norm) falha fechada
        with self.assertRaisesRegex(ValueError, "max_cumulative_delta_norm"):
            GatePolicy(max_delta_norm=5.0, max_cumulative_delta_norm=1.0)

        with self.assertRaisesRegex(ValueError, "max_cumulative_delta_norm"):
            MetacognitiveGate.local_embedded(
                max_delta_norm=5.0,
                max_budget_ratio=0.5,
                max_cumulative_delta_norm=1.0,
                initial_weights=self.w0,
            )

    def test_forgetting_stage_accepts_receipt_forgetting_and_uses_strictest_bound(self) -> None:
        struct_stage = StructuralMetricsStage()
        stage = ForgettingStage()

        # 1. Unverified forgetting fails closed
        bare_local = MetacognitiveGate.local_embedded(initial_weights=self.w0)
        prop = _make_proposal("fgt-unverified", self.w0, self.step, forgetting_estimate=0.0)
        ctx = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(bare_local, ctx))
        rej = stage.verify(bare_local, ctx)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_UNVERIFIED_FORGETTING")

        # 2. Accepts verified_forgetting_estimate from EvaluatorReceiptStage
        ctx_from_receipt = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(bare_local, ctx_from_receipt))
        ctx_from_receipt.verified_forgetting_estimate = 0.05
        self.assertIsNone(stage.verify(bare_local, ctx_from_receipt))
        self.assertAlmostEqual(ctx_from_receipt.verified_forgetting_estimate, 0.05, places=6)

        # 3. Strictest bound across receipt (0.02), probe (0.12), and HMAC attestation (0.25) -> 0.25 -> rejected
        secret = b"strictest-bound-secret"
        strict_gate = MetacognitiveGate.local_embedded(
            max_forgetting_tolerance=0.15,
            initial_weights=self.w0,
            forgetting_probe=lambda _b, _a: 0.12,
            forgetting_attestation_key=secret,
        )
        prop_strict = _make_proposal("fgt-strict", self.w0, self.step, forgetting_estimate=0.01)
        prop_strict.forgetting_attestation = sign_forgetting_attestation(
            secret,
            proposal_id="fgt-strict",
            model_hash_before=compute_weights_hash(self.w0),
            model_hash_after=compute_weights_hash(self.w1),
            forgetting_estimate=0.25,
        )
        ctx_strict = VerificationContext(proposal=prop_strict)
        self.assertIsNone(struct_stage.verify(strict_gate, ctx_strict))
        ctx_strict.verified_forgetting_estimate = 0.02
        rej = stage.verify(strict_gate, ctx_strict)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_CATASTROPHIC_FORGETTING_RISK")
        self.assertAlmostEqual(ctx_strict.verified_forgetting_estimate, 0.25, places=6)

    def test_rust_authority_lease_stage_pass_and_rejections(self) -> None:
        struct_stage = StructuralMetricsStage()
        stage = RustAuthorityLeaseStage()
        prop = _make_proposal("auth-1", self.w0, self.step)

        # Missing authority client -> REJECTED_AUTHORITY_UNAVAILABLE
        gate_none = MetacognitiveGate.production(initial_weights=self.w0)
        ctx_none = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(gate_none, ctx_none))
        rej = stage.verify(gate_none, ctx_none)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_AUTHORITY_UNAVAILABLE")

        # Offline authority client -> REJECTED_AUTHORITY_UNAVAILABLE
        gate_down = MetacognitiveGate.production(
            initial_weights=self.w0,
            authority_client=_MockAuthorityClient(raise_unavailable=True),
        )
        ctx_down = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(gate_down, ctx_down))
        rej = stage.verify(gate_down, ctx_down)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_AUTHORITY_UNAVAILABLE")

        # Denied by authority -> REJECTED_BY_AUTHORITY
        gate_deny = MetacognitiveGate.production(
            initial_weights=self.w0,
            authority_client=_MockAuthorityClient(allowed=False, status="REJECTED_BY_AUTHORITY"),
        )
        ctx_deny = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(gate_deny, ctx_deny))
        rej = stage.verify(gate_deny, ctx_deny)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_BY_AUTHORITY")

        # Forged lease signature -> REJECTED_INVALID_LEASE
        gate_forged = MetacognitiveGate.production(
            initial_weights=self.w0,
            authority_client=_MockAuthorityClient(forge_signature=True),
        )
        ctx_forged = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(gate_forged, ctx_forged))
        rej = stage.verify(gate_forged, ctx_forged)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_INVALID_LEASE")

        # Expired lease -> REJECTED_INVALID_LEASE
        gate_expired = MetacognitiveGate.production(
            initial_weights=self.w0,
            authority_client=_MockAuthorityClient(expired=True),
        )
        ctx_expired = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(gate_expired, ctx_expired))
        rej = stage.verify(gate_expired, ctx_expired)
        self.assertIsNotNone(rej)
        self.assertEqual(rej.status, "REJECTED_INVALID_LEASE")

        # Valid signed Ed25519 lease -> pass
        gate_ok = MetacognitiveGate.production(
            initial_weights=self.w0,
            authority_client=_MockAuthorityClient(),
        )
        ctx_ok = VerificationContext(proposal=prop)
        self.assertIsNone(struct_stage.verify(gate_ok, ctx_ok))
        self.assertIsNone(stage.verify(gate_ok, ctx_ok))
        self.assertIsNotNone(ctx_ok.verified_lease)


class NamedFactoriesAndControllersTests(unittest.TestCase):
    def setUp(self) -> None:
        self.w0 = np.array([1.0, -0.5, 0.25, 0.75], dtype=float)
        self.step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
        self.w1 = self.w0 + self.step

    def test_bare_and_production_factories_enforce_all_six_stages(self) -> None:
        for factory in (MetacognitiveGate, MetacognitiveGate.production):
            gate = factory(
                initial_weights=self.w0,
                trusted_evaluator_pubkeys=[_EVAL_PUB_HEX],
            )
            self.assertEqual(gate.stages, PRODUCTION_STAGES)
            self.assertEqual(gate.policy.verification_stages, PRODUCTION_STAGE_NAMES)

            # Missing receipt -> REJECTED_MISSING_EVALUATOR_RECEIPT
            no_rcpt = _make_proposal("prod-no-rcpt", self.w0, self.step, evaluation_receipt=None)
            d1 = gate.evaluate_proposal(no_rcpt)
            self.assertFalse(d1.approved)
            self.assertEqual(d1.status, "REJECTED_MISSING_EVALUATOR_RECEIPT")

            # Valid receipt but missing authority client -> REJECTED_AUTHORITY_UNAVAILABLE
            rcpt = _make_receipt("prod-no-auth", self.w0, self.w1, forgetting_estimate=0.02)
            with_rcpt = _make_proposal(
                "prod-no-auth",
                self.w0,
                self.step,
                forgetting_estimate=0.02,
                evaluation_receipt=rcpt,
            )
            d2 = gate.evaluate_proposal(with_rcpt)
            self.assertFalse(d2.approved)
            self.assertEqual(d2.status, "REJECTED_AUTHORITY_UNAVAILABLE")

        # Full production gate with both receipt and authority client approves and attaches lease
        client = _MockAuthorityClient()
        full_gate = MetacognitiveGate.production(
            initial_weights=self.w0,
            trusted_evaluator_pubkeys=[_EVAL_PUB_HEX],
            authority_client=client,
        )
        rcpt = _make_receipt("prod-full", self.w0, self.w1, forgetting_estimate=0.02)
        prop = _make_proposal(
            "prod-full",
            self.w0,
            self.step,
            forgetting_estimate=0.02,
            evaluation_receipt=rcpt,
        )
        decision = full_gate.evaluate_proposal(prop)
        self.assertTrue(decision.approved)
        self.assertEqual(decision.status, "AUTHORIZED_FOR_INTEGRATION")
        self.assertIsNotNone(decision.lease)
        self.assertEqual(decision.receipt_hash, rcpt.receipt_hash())
        self.assertEqual(client.calls, ["prod-full"])

    def test_isolated_evaluator_and_local_embedded_stage_tuples(self) -> None:
        iso_gate = MetacognitiveGate.with_isolated_evaluator(
            initial_weights=self.w0,
            trusted_evaluator_pubkeys=[_EVAL_PUB_HEX],
        )
        self.assertEqual(iso_gate.stages, ISOLATED_EVALUATOR_STAGES)
        self.assertNotIn("RustAuthorityLeaseStage", iso_gate.policy.verification_stages)

        local_gate = MetacognitiveGate.local_embedded(
            initial_weights=self.w0,
            forgetting_probe=lambda _b, _a: 0.01,
        )
        self.assertEqual(local_gate.stages, LOCAL_EMBEDDED_STAGES)
        self.assertNotIn("EvaluatorReceiptStage", local_gate.policy.verification_stages)
        self.assertNotIn("RustAuthorityLeaseStage", local_gate.policy.verification_stages)

    def test_gate_policy_commits_verification_stages_to_canonical_dict(self) -> None:
        p_prod = GatePolicy()
        p_local = GatePolicy(verification_stages=("StructuralMetricsStage", "ForgettingStage"))
        self.assertEqual(
            p_prod.to_canonical_dict()["verification_stages"],
            list(PRODUCTION_STAGE_NAMES),
        )
        self.assertNotEqual(p_prod.to_canonical_dict(), p_local.to_canonical_dict())

    def test_metacontroller_with_authority_client_routes_through_rust_authority_lease_stage(
        self,
    ) -> None:
        issuer = LocalReceiptIssuer(key_id="pipeline-meta-key", default_issued_at=1_765_000_000)
        valid_client = _MockAuthorityClient()
        controller = MetaController(
            receipt_issuer=issuer,
            authority_client=valid_client,
            phi_c=0.75,
            declared_effect="run_tests",
        )
        self.assertIn("RustAuthorityLeaseStage", controller.gate.policy.verification_stages)
        out = controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out["parameter_update"]["proposed"])
        self.assertTrue(out["parameter_update"]["applied"])
        self.assertEqual(out["parameter_update"]["status"], "AUTHORIZED_FOR_INTEGRATION")
        self.assertGreaterEqual(len(valid_client.calls), 1)

        # Forged lease is rejected fail-closed by RustAuthorityLeaseStage
        forged_client = _MockAuthorityClient(forge_signature=True)
        forged_controller = MetaController(
            receipt_issuer=issuer,
            authority_client=forged_client,
            phi_c=0.75,
            declared_effect="run_tests",
        )
        out_forged = forged_controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out_forged["parameter_update"]["proposed"])
        self.assertFalse(out_forged["parameter_update"]["applied"])
        self.assertEqual(out_forged["parameter_update"]["status"], "REJECTED_INVALID_LEASE")

    def test_lifelong_projector_binds_forgetting_probe_and_authority_client(self) -> None:
        default_proj = LifelongProjector(seed=7)
        self.assertEqual(default_proj.gate.stages, PRODUCTION_STAGES)
        res_default = default_proj.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "lp-default-fail-closed",
            reward=0.5,
        )
        self.assertFalse(res_default["applied"])
        self.assertEqual(res_default["status"], "REJECTED_MISSING_EVALUATOR_RECEIPT")

        issuer = LocalReceiptIssuer(key_id="pipeline-lp-key", default_issued_at=1_765_000_000)
        client = _MockAuthorityClient()
        auth_proj = LifelongProjector(
            seed=7,
            receipt_issuer=issuer,
            authority_client=client,
            phi_c=0.75,
            declared_effect="run_tests",
        )
        self.assertIn("RustAuthorityLeaseStage", auth_proj.gate.policy.verification_stages)
        res_auth = auth_proj.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "lp-auth-1",
            reward=0.5,
        )
        self.assertTrue(res_auth["applied"])
        self.assertEqual(res_auth["status"], "AUTHORIZED_FOR_INTEGRATION")
        self.assertEqual(client.calls, ["lp-auth-1"])

    def test_python_gate_propagates_phi_c_to_rust_core(self) -> None:
        """Teste consumidor Python -> PyO3 -> Rust: phi_c e declared_effect são propagados e impostos fail-closed."""
        client = _MockAuthorityClient()
        gate = MetacognitiveGate.production(
            initial_weights=self.w0,
            trusted_evaluator_pubkeys=[_EVAL_PUB_HEX],
            authority_client=client,
        )

        # 1. Ausência de phi_c bloqueia fail-closed no núcleo Rust via PyO3.
        rcpt_missing_phi = _make_receipt(
            "py-phi-missing", self.w0, self.w1, forgetting_estimate=0.02
        )
        prop_missing_phi = _make_proposal(
            "py-phi-missing",
            self.w0,
            self.step,
            forgetting_estimate=0.02,
            evaluation_receipt=rcpt_missing_phi,
            phi_c=None,
            declared_effect="run_tests",
        )
        d_missing_phi = gate.evaluate_proposal(prop_missing_phi)
        self.assertFalse(d_missing_phi.approved)
        self.assertEqual(d_missing_phi.status, REJECTED_PHI_C_INCONCLUSIVE)

        # 2. phi_c fora da banda Gap-1 (0.577350 < Φ_C <= 0.999900) bloqueia fail-closed.
        rcpt_oob = _make_receipt("py-phi-oob", self.w0, self.w1, forgetting_estimate=0.02)
        prop_oob = _make_proposal(
            "py-phi-oob",
            self.w0,
            self.step,
            forgetting_estimate=0.02,
            evaluation_receipt=rcpt_oob,
            phi_c=0.577350,
            declared_effect="run_tests",
        )
        d_oob = gate.evaluate_proposal(prop_oob)
        self.assertFalse(d_oob.approved)
        self.assertEqual(d_oob.status, "REJECTED_PHI_C_OUT_OF_BAND")

        # 3a. Ausência de declared_effect bloqueia fail-closed (Inconclusive).
        rcpt_eff_missing = _make_receipt(
            "py-effect-missing", self.w0, self.w1, forgetting_estimate=0.02
        )
        prop_eff_missing = _make_proposal(
            "py-effect-missing",
            self.w0,
            self.step,
            forgetting_estimate=0.02,
            evaluation_receipt=rcpt_eff_missing,
            phi_c=0.75,
            declared_effect=None,
        )
        d_eff_missing = gate.evaluate_proposal(prop_eff_missing)
        self.assertFalse(d_eff_missing.approved)
        self.assertEqual(d_eff_missing.status, REJECTED_PHI_C_INCONCLUSIVE)

        # 3b. Violação predatória ou reservada de declared_effect bloqueia fail-closed na Camada 0.
        for pid, bad_effect in [
            ("py-effect-predatory", "bypass_constitution"),
            ("py-effect-reserved", "sign_constitution"),
        ]:
            rcpt_eff = _make_receipt(pid, self.w0, self.w1, forgetting_estimate=0.02)
            prop_eff = _make_proposal(
                pid,
                self.w0,
                self.step,
                forgetting_estimate=0.02,
                evaluation_receipt=rcpt_eff,
                phi_c=0.75,
                declared_effect=bad_effect,
            )
            d_eff = gate.evaluate_proposal(prop_eff)
            self.assertFalse(d_eff.approved)
            self.assertEqual(d_eff.status, "REJECTED_NON_PREDATORY_VIOLATION")

        # 4. phi_c dentro da banda Gap-1 + efeito permitido em CONSTITUTION-v1.json aprova.
        rcpt_ok = _make_receipt("py-phi-ok", self.w0, self.w1, forgetting_estimate=0.02)
        prop_ok = _make_proposal(
            "py-phi-ok",
            self.w0,
            self.step,
            forgetting_estimate=0.02,
            evaluation_receipt=rcpt_ok,
            phi_c=0.75,
            declared_effect="run_tests",
        )
        d_ok = gate.evaluate_proposal(prop_ok)
        self.assertTrue(d_ok.approved)
        self.assertEqual(d_ok.status, "AUTHORIZED_FOR_INTEGRATION")

    def test_production_pipeline_blocks_omitted_constitutional_signals(self) -> None:
        client = _MockAuthorityClient()
        full_gate = MetacognitiveGate.production(
            initial_weights=self.w0,
            trusted_evaluator_pubkeys=[_EVAL_PUB_HEX],
            authority_client=client,
        )
        self.assertEqual(
            full_gate.constitutional_enforcement_mode,
            ConstitutionalEnforcementMode.STRICT,
        )
        rcpt = _make_receipt("prod-strict-missing", self.w0, self.w1, forgetting_estimate=0.02)
        prop_missing = _make_proposal(
            "prod-strict-missing",
            self.w0,
            self.step,
            forgetting_estimate=0.02,
            evaluation_receipt=rcpt,
            phi_c=None,
            declared_effect=None,
        )
        decision = full_gate.evaluate_proposal(prop_missing)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.status, REJECTED_PHI_C_INCONCLUSIVE)

    def test_rust_authority_client_propagates_phi_c_and_declared_effect(self) -> None:
        captured: list[dict] = []

        class _CapturingAuthorityClient(RustAuthorityClient):
            def send(self, request):
                captured.append(dict(request))
                return {
                    "status": "promotion_evaluated",
                    "lease": {"decision": {"allowed": True}},
                    "metrics": {"status": "AUTHORIZED_FOR_INTEGRATION"},
                }

        client = _CapturingAuthorityClient("/tmp/unused.sock", "0" * 64, runtime_id="rt-prop")
        prop = _make_proposal(
            "prop-ipc-phi",
            self.w0,
            self.step,
            phi_c=0.82,
            declared_effect="run_tests",
        )
        client.evaluate_promotion(prop)
        self.assertEqual(len(captured), 1)
        req_payload = captured[0]["request"]
        self.assertEqual(req_payload["phi_c"], 0.82)
        self.assertEqual(req_payload["declared_effect"], "run_tests")

        # NaN é sanitizado para None (fail-closed) sem quebrar allow_nan=False
        prop_nan = _make_proposal(
            "prop-ipc-phi-nan",
            self.w0,
            self.step,
            phi_c=float("nan"),
            declared_effect=None,
        )
        client.evaluate_promotion(prop_nan)
        req_nan = captured[1]["request"]
        self.assertIsNone(req_nan["phi_c"])
        self.assertIsNone(req_nan["declared_effect"])


def test_rust_authority_client_propagates_phi_c_and_declared_effect() -> None:
    """Falha se RustAuthorityClient.evaluate_promotion deixar de enviar phi_c e declared_effect no payload IPC."""
    w0 = np.array([1.0, -0.5, 0.25, 0.75], dtype=float)
    step = np.array([0.1, 0.0, 0.0, 0.0], dtype=float)
    captured_requests: list[dict] = []

    client = RustAuthorityClient("/tmp/unused-authority.sock", "a" * 64, runtime_id="rt-prop")

    def _fake_send(request: dict) -> dict:
        # Garante serialização JSON estrita sem NaN/Inf (paridade com RustAuthorityClient.send)
        json.dumps(request, sort_keys=True, separators=(",", ":"), allow_nan=False)
        captured_requests.append(dict(request))
        return {
            "status": "promotion_evaluated",
            "lease": {"decision": {"allowed": False, "action": "rollback"}},
            "metrics": {"status": REJECTED_PHI_C_INCONCLUSIVE},
        }

    client.send = _fake_send  # type: ignore[method-assign]

    # 1. Propaga phi_c válido dentro de Gap-1 e declared_effect permitido
    prop_valid = _make_proposal(
        "ipc-prop-valid",
        w0,
        step,
        phi_c=0.85,
        declared_effect="run_tests",
    )
    client.evaluate_promotion(prop_valid)
    assert len(captured_requests) == 1
    req_valid = captured_requests[-1]["request"]
    assert captured_requests[-1]["type"] == "evaluate_promotion"
    assert req_valid["phi_c"] == 0.85
    assert req_valid["declared_effect"] == "run_tests"

    # 2. Propaga ausência explícita (None) sem omitir chaves do contrato
    prop_missing = _make_proposal(
        "ipc-prop-missing",
        w0,
        step,
        phi_c=None,
        declared_effect=None,
    )
    client.evaluate_promotion(prop_missing)
    req_missing = captured_requests[-1]["request"]
    assert "phi_c" in req_missing and req_missing["phi_c"] is None
    assert "declared_effect" in req_missing and req_missing["declared_effect"] is None

    # 3. Normaliza phi_c não finito (NaN) para None (JSON estrito + fail-closed no sidecar)
    prop_nan = _make_proposal(
        "ipc-prop-nan",
        w0,
        step,
        phi_c=float("nan"),
        declared_effect="bypass_constitution",
    )
    client.evaluate_promotion(prop_nan)
    req_nan = captured_requests[-1]["request"]
    assert "phi_c" in req_nan and req_nan["phi_c"] is None
    assert req_nan["declared_effect"] == "bypass_constitution"


def _serve_single_ipc_payload(socket_path: str, response_payload: bytes) -> threading.Thread:
    """Abre um servidor Unix-socket efêmero que responde um único frame IPC bruto."""
    import socket

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(socket_path)
    server.listen(1)
    server.settimeout(5.0)

    def _serve() -> None:
        try:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(5.0)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                conn.sendall(response_payload)
        finally:
            server.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return thread


def test_rust_authority_client_rejects_duplicate_keys_and_nan_ipc_response() -> None:
    """Fronteira F0.1: `RustAuthorityClient.send()` rejeita chaves duplicadas, colisão NFC e NaN/Infinity."""
    import os
    import tempfile

    import pytest

    invalid_payloads = [
        b'{"status":"error","status":"promotion_evaluated","metrics":{"drift":NaN},"lease":{"ok":true}}\n',
        b'{"status":"error","status":"promotion_evaluated","metrics":{},"lease":{}}\n',
        b'{"status":"promotion_evaluated","metrics":{"drift":NaN},"lease":{"ok":true}}\n',
        b'{"status":"promotion_evaluated","metrics":{"drift":Infinity},"lease":{"ok":true}}\n',
        b'{"status":"promotion_evaluated","metrics":{"drift":-Infinity},"lease":{"ok":true}}\n',
        '{"caf\u00e9":1,"cafe\u0301":2}\n'.encode("utf-8"),
    ]

    with tempfile.TemporaryDirectory(prefix="arkhe-f01-ipc-") as tmp_dir:
        for idx, payload in enumerate(invalid_payloads):
            sock_path = os.path.join(tmp_dir, f"bad-{idx}.sock")
            thread = _serve_single_ipc_payload(sock_path, payload)
            client = RustAuthorityClient(sock_path, "0" * 64, timeout_secs=5.0)
            try:
                with pytest.raises(AuthorityVerificationError):
                    client.send({"type": "ping"})
            finally:
                thread.join(timeout=5.0)

        valid_sock = os.path.join(tmp_dir, "ok.sock")
        valid_payload = (
            b'{"status":"promotion_evaluated","metrics":{"drift":0.01},"lease":{"ok":true}}\n'
        )
        thread = _serve_single_ipc_payload(valid_sock, valid_payload)
        client = RustAuthorityClient(valid_sock, "0" * 64, timeout_secs=5.0)
        try:
            resp = client.send({"type": "ping"})
        finally:
            thread.join(timeout=5.0)
        assert resp == {
            "status": "promotion_evaluated",
            "metrics": {"drift": 0.01},
            "lease": {"ok": True},
        }


def test_containment_modules_forbid_bare_json_loads_and_nan_dumps() -> None:
    """Guarda estrutural AST: proíbe `json.loads` nu e `json.dumps` sem `allow_nan=False` nos módulos críticos de contenção."""
    import ast
    from pathlib import Path

    runtime_pkg = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    containment_modules = (
        runtime_pkg / "gate.py",
        runtime_pkg / "metacognition" / "gate.py",
        runtime_pkg / "action_gate_client.py",
        runtime_pkg / "metacognition" / "rollback.py",
        runtime_pkg / "metacognition" / "interrupt.py",
        runtime_pkg / "metacognition" / "graduated_response.py",
        runtime_pkg / "fleet_quarantine.py",
    )

    violations: list[str] = []
    for module_path in containment_modules:
        assert module_path.is_file(), f"Módulo crítico de contenção ausente: {module_path}"
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))

        json_aliases: set[str] = set()
        loads_aliases: set[str] = set()
        dumps_aliases: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name in {"loads", "load"}:
                        loads_aliases.add(bound)
                    elif alias.name in {"dumps", "dump"}:
                        dumps_aliases.add(bound)

        rel_path = module_path.relative_to(runtime_pkg.parent)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            is_loads = (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in json_aliases
                and func.attr in {"loads", "load"}
            ) or (isinstance(func, ast.Name) and func.id in loads_aliases)
            if is_loads:
                violations.append(
                    f"{rel_path}:{node.lineno}: json.loads/load nu proibido; use strict_json_loads (F0.1)"
                )
                continue

            is_dumps = (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in json_aliases
                and func.attr in {"dumps", "dump"}
            ) or (isinstance(func, ast.Name) and func.id in dumps_aliases)
            if is_dumps:
                allow_nan_false = any(
                    kw.arg == "allow_nan"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    for kw in node.keywords
                )
                if not allow_nan_false:
                    violations.append(
                        f"{rel_path}:{node.lineno}: json.dumps/dump sem allow_nan=False; use jcs_canonical_bytes ou allow_nan=False"
                    )

    assert not violations, (
        "Violações da disciplina F0.1 em módulos críticos de contenção:\n" + "\n".join(violations)
    )


if __name__ == "__main__":
    unittest.main()
