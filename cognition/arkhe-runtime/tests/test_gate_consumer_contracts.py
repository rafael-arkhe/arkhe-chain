"""Testes de contrato e costura para substituição de stubs LOCAL_LAB e forgetting_probe=0.0."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest

import numpy as np
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.gate import (
    PRODUCTION_STAGE_NAMES,
    PRODUCTION_STAGES,
    GateProfile,
    MetacognitiveGate,
)
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.local_testing_authority import (
    LocalAuthorityAdapter,
    LocalReceiptIssuer,
)
from arkhe_runtime.metalearning import MetaController


class ConsumerProductionDefaultContractTests(unittest.TestCase):
    """Contrato: LifelongProjector e MetaController nunca degradam silenciosamente para LOCAL_LAB."""

    def test_lifelong_projector_defaults_to_production_and_fails_closed(self) -> None:
        projector = LifelongProjector(seed=7)
        self.assertIsNotNone(projector.gate)
        self.assertEqual(projector.gate.profile, GateProfile.PRODUCTION)
        self.assertEqual(projector.gate.stages, PRODUCTION_STAGES)
        self.assertEqual(projector.gate.policy.verification_stages, PRODUCTION_STAGE_NAMES)

        res = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "contract-lp-1",
            reward=0.5,
        )
        self.assertFalse(res["applied"])
        self.assertEqual(res["status"], "REJECTED_MISSING_EVALUATOR_RECEIPT")

    def test_meta_controller_defaults_to_production_without_zero_forgetting_stub(self) -> None:
        controller = MetaController()
        self.assertEqual(controller.gate.profile, GateProfile.PRODUCTION)
        self.assertEqual(controller.gate.stages, PRODUCTION_STAGES)
        self.assertEqual(controller.gate.policy.verification_stages, PRODUCTION_STAGE_NAMES)
        # Não deve injetar sonda constante 0.0 em MetaController
        self.assertIsNone(controller.gate._forgetting_probe)

        out = controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out["parameter_update"]["proposed"])
        self.assertFalse(out["parameter_update"]["applied"])
        self.assertEqual(out["parameter_update"]["status"], "REJECTED_MISSING_EVALUATOR_RECEIPT")


class ConsumerEvaluatorSeamTests(unittest.TestCase):
    """Costura: LifelongProjector e MetaController autenticam recibos via EvaluatorKeyRegistry e lease Ed25519."""

    def test_lifelong_projector_authenticates_signed_receipt_and_lease(self) -> None:
        issuer = LocalReceiptIssuer(key_id="seam-lp-key", default_issued_at=1_765_000_000)
        registry = EvaluatorKeyRegistry(trusted_pubkeys=[issuer.pubkey_hex])
        authority = LocalAuthorityAdapter()
        projector = LifelongProjector(
            seed=7,
            receipt_issuer=issuer,
            evaluator_key_registry=registry,
            authority_client=authority,
        )
        self.assertEqual(projector.gate.profile, GateProfile.PRODUCTION)
        res = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "seam-lp-1",
            reward=0.5,
        )
        self.assertTrue(res["applied"])
        self.assertEqual(res["status"], "AUTHORIZED_FOR_INTEGRATION")

        # Chave não registrada deve falhar fechado
        untrusted_issuer = LocalReceiptIssuer(
            key_id="seam-untrusted-key", default_issued_at=1_765_000_000
        )
        projector_untrusted = LifelongProjector(
            seed=7,
            receipt_issuer=untrusted_issuer,
            evaluator_key_registry=registry,
            authority_client=LocalAuthorityAdapter(),
        )
        res_bad = projector_untrusted.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "seam-lp-bad",
            reward=0.5,
        )
        self.assertFalse(res_bad["applied"])
        self.assertEqual(res_bad["status"], "REJECTED_UNTRUSTED_EVALUATOR")

    def test_meta_controller_authenticates_signed_receipt_and_lease(self) -> None:
        issuer = LocalReceiptIssuer(key_id="seam-meta-key", default_issued_at=1_765_000_000)
        registry = EvaluatorKeyRegistry(trusted_pubkeys=[issuer.pubkey_hex])
        authority = LocalAuthorityAdapter()
        controller = MetaController(
            receipt_issuer=issuer,
            evaluator_key_registry=registry,
            authority_client=authority,
        )
        self.assertEqual(controller.gate.profile, GateProfile.PRODUCTION)
        out = controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out["parameter_update"]["proposed"])
        self.assertTrue(out["parameter_update"]["applied"])
        self.assertEqual(out["parameter_update"]["status"], "AUTHORIZED_FOR_INTEGRATION")

    def test_lifelong_projector_and_meta_controller_reject_mg6_degenerate_policy(self) -> None:
        degenerate_policies = (
            {"max_delta_norm": 0.0},
            {"max_delta_norm": 5.0, "max_cumulative_delta_norm": 4.99},
            {"max_budget_ratio": 0.0},
            {"max_budget_ratio": 1.01},
            {"max_forgetting_tolerance": 1.01},
            {"max_delta_norm": 1.0, "delta_tolerance": 1.01},
            {"allowed_scopes": ()},
            {"allowed_scopes": ("gate.policy",)},
        )
        for bad_kwargs in degenerate_policies:
            with self.assertRaises(
                ValueError, msg=f"LifelongProjector deveria rejeitar {bad_kwargs}"
            ):
                LifelongProjector(
                    seed=7,
                    gate=MetacognitiveGate(**bad_kwargs),
                )
            with self.assertRaises(ValueError, msg=f"MetaController deveria rejeitar {bad_kwargs}"):
                MetaController(
                    gate=MetacognitiveGate(**bad_kwargs),
                )


class LocalEmbeddedGuardTests(unittest.TestCase):
    def test_local_embedded_raises_runtime_error_outside_test_environment(self) -> None:
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PYTEST_CURRENT_TEST", "ARKHE_ALLOW_LOCAL_EMBEDDED_FOR_TESTS")
        }
        code = (
            "import numpy as np; "
            "from arkhe_runtime.gate import MetacognitiveGate; "
            "MetacognitiveGate.local_embedded(initial_weights=np.array([1.0]))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("RuntimeError", proc.stderr)


if __name__ == "__main__":
    unittest.main()
