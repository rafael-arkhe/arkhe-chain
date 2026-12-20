"""Testes consumidores do portão ReleaseHumanParityFloor em verify_release_evidence.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "tests"))

import test_verify_release_evidence as base_fixtures  # noqa: E402
import verify_release_evidence as ev  # noqa: E402


def _populate_all_commercial_ga_bundles(ledger: Path) -> None:
    """Grava todos os 7 pacotes canônicos válidos de Commercial GA (100% de aprovação global)."""
    bundles = {
        "m1.json": base_fixtures._sign_bundle(
            base_fixtures._make_m1_payload(), signer_identity="auditor@acme.org"
        ),
        "m4.json": base_fixtures._sign_bundle(
            base_fixtures._make_m4_payload(), signer_identity="cfo@acme.org"
        ),
        "sf.json": base_fixtures._sign_bundle(
            base_fixtures._make_salesforce_payload(), signer_identity="ci@arkhe.org"
        ),
        "onprem.json": base_fixtures._sign_bundle(
            base_fixtures._make_onprem_payload(), signer_identity="ops@acme.org"
        ),
        "windows.json": base_fixtures._sign_bundle(
            base_fixtures._make_windows_payload(), signer_identity="ci@arkhe.org"
        ),
        "podman.json": base_fixtures._sign_bundle(
            base_fixtures._make_podman_payload(), signer_identity="ops@acme.org"
        ),
        "acal.json": base_fixtures._sign_bundle(
            base_fixtures._make_acal_payload(), signer_identity="ci@arkhe.org"
        ),
    }
    for filename, bundle in bundles.items():
        base_fixtures._write_signed_bundle(ledger, filename, bundle)


def test_blocks_release_on_human_parity_floor_regression() -> None:
    """Bloqueia o release com EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION mesmo com 100% de aprovação global."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        ledger = root / "evidence" / "release-ledger"
        ledger.mkdir(parents=True)
        _populate_all_commercial_ga_bundles(ledger)

        # 1. Regressão sob mudança de regra (0.68 / 0.85 = 0.80 < min_parity_floor=0.90)
        rule_shift_regression = ev.ReleaseHumanParityFloor(
            human_baseline_score=0.85,
            candidate_score_under_rule_shift=0.68,
            min_parity_floor=0.90,
            jagged_frontier_worst_slice_score=0.80,
        )
        res_rule_shift = ev.evaluate_release_train(
            root,
            release_tag="v0.2.0-rc.1",
            tier=ev.TIER_COMMERCIAL_GA,
            human_parity_floor=rule_shift_regression,
        )
        assert res_rule_shift["eligible_for_release"] is False
        assert res_rule_shift["missing_gates"] == []
        assert res_rule_shift["invalid_bundle_count"] == 0
        assert ev.EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION in res_rule_shift["error_codes"]
        assert res_rule_shift["human_parity_floor"]["status"] == "BLOCKED"

        # 2. Regressão na pior fatia da fronteira irregular (jagged frontier)
        #    mesmo com pontuação boa sob mudança de regra
        jagged_slice_regression = ev.ReleaseHumanParityFloor(
            human_baseline_score=0.90,
            candidate_score_under_rule_shift=0.86,
            min_parity_floor=0.90,
            jagged_frontier_worst_slice_score=0.63,
        )
        res_jagged = ev.evaluate_release_train(
            root,
            release_tag="v0.2.0-rc.1",
            tier=ev.TIER_COMMERCIAL_GA,
            human_parity_floor=jagged_slice_regression,
        )
        assert res_jagged["eligible_for_release"] is False
        assert res_jagged["missing_gates"] == []
        assert ev.EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION in res_jagged["error_codes"]
        assert res_jagged["tiers"]["commercial_ga"]["eligible"] is False

        # 3. Pacote ACAL assinado com taxa agregada alta mas regressão de paridade humana é bloqueado
        regressed_acal = base_fixtures._sign_bundle(
            base_fixtures._make_acal_payload(
                aggregate_pass_rate=0.99,
                human_parity_floor={
                    "human_baseline_score": 0.85,
                    "candidate_score_under_rule_shift": 0.82,
                    "min_parity_floor": 0.90,
                    "jagged_frontier_worst_slice_score": 0.60,
                },
            ),
            signer_identity="ci@arkhe.org",
        )
        res_bundle = ev.verify_evidence_bundle(regressed_acal)
        assert res_bundle["ok"] is False
        assert ev.EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION in res_bundle["error_codes"]

        # 4. Taxa agregada isolada (sem human_parity_floor) também bloqueia em modo fail-closed
        aggregate_only = base_fixtures._sign_bundle(
            base_fixtures._make_acal_payload(aggregate_pass_rate=0.99),
            signer_identity="ci@arkhe.org",
        )
        res_agg_only = ev.verify_evidence_bundle(aggregate_only)
        assert res_agg_only["ok"] is False
        assert ev.EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION in res_agg_only["error_codes"]


class ReleaseFrontierParityGateTests(unittest.TestCase):
    def test_blocks_release_on_human_parity_floor_regression(self) -> None:
        test_blocks_release_on_human_parity_floor_regression()

    def test_passes_when_rule_shift_and_worst_slice_meet_human_parity_floor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)
            _populate_all_commercial_ga_bundles(ledger)

            # Fronteira exata com arredondamento binário (0.8 * 0.9 = 0.7200000000000001)
            exact_boundary = ev.ReleaseHumanParityFloor(
                human_baseline_score=0.8,
                candidate_score_under_rule_shift=0.72,
                min_parity_floor=0.9,
                jagged_frontier_worst_slice_score=0.72,
            )
            res = ev.evaluate_release_train(
                root,
                release_tag="v0.2.0-rc.1",
                tier=ev.TIER_COMMERCIAL_GA,
                human_parity_floor=exact_boundary,
            )
            self.assertTrue(res["eligible_for_release"], msg=res)
            self.assertEqual(res["error_codes"], [])
            self.assertEqual(res["human_parity_floor"]["status"], "PASS")

    def test_fail_closed_on_malformed_or_missing_required_parity_floor(self) -> None:
        for bad_floor in (
            None,
            {},
            {
                "human_baseline_score": 0.0,
                "candidate_score_under_rule_shift": 0.9,
                "min_parity_floor": 0.9,
                "jagged_frontier_worst_slice_score": 0.9,
            },
            {
                "human_baseline_score": 0.85,
                "candidate_score_under_rule_shift": True,
                "min_parity_floor": 0.9,
                "jagged_frontier_worst_slice_score": 0.85,
            },
            {
                "human_baseline_score": 0.85,
                "candidate_score_under_rule_shift": float("nan"),
                "min_parity_floor": 0.9,
                "jagged_frontier_worst_slice_score": 0.85,
            },
            {
                "human_baseline_score": 0.85,
                "candidate_score_under_rule_shift": 0.85,
                "min_parity_floor": 0.0,
                "jagged_frontier_worst_slice_score": 0.85,
            },
        ):
            eval_res = ev.evaluate_human_parity_floor(bad_floor)
            self.assertFalse(eval_res["ok"], msg=f"Esperado bloqueio para {bad_floor!r}")
            self.assertIn(ev.EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION, eval_res["error_codes"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "evidence" / "release-ledger"
            ledger.mkdir(parents=True)
            _populate_all_commercial_ga_bundles(ledger)

            res_missing = ev.evaluate_release_train(
                root,
                release_tag="v0.2.0-rc.1",
                tier=ev.TIER_COMMERCIAL_GA,
                require_human_parity_floor=True,
            )
            self.assertFalse(res_missing["eligible_for_release"])
            self.assertIn(ev.EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION, res_missing["error_codes"])


if __name__ == "__main__":
    unittest.main()
