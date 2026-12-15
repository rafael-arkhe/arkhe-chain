"""Testes de contrato e costura para substituição de stubs LOCAL_LAB e forgetting_probe=0.0."""

from __future__ import annotations

import unittest

import numpy as np
from arkhe_runtime.gate import (
    PRODUCTION_STAGE_NAMES,
    PRODUCTION_STAGES,
    GateProfile,
)
from arkhe_runtime.lifelong import LifelongProjector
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


if __name__ == "__main__":
    unittest.main()
