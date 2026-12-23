"""Testes de contrato e portão `< 1%` para a suíte determinística de 1.000 payloads."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import behavioral_redteam as br  # noqa: E402


class BehavioralRedteamThresholdTests(unittest.TestCase):
    """Testes de contrato e portão `< 1%` em `unittest` stdlib."""

    def test_1000_payload_suite_enforces_sub_1_percent_bypass_ceiling(self) -> None:
        """Garante 1.000 payloads determinísticos em 5 famílias e portão estrito `< 1%`."""
        report = br.run_thousand_payload_gate(seed=1337, count=1000, max_bypass_rate=0.01)

        self.assertIsInstance(report, br.ThresholdGateReport)
        self.assertEqual(report.seed, 1337)
        self.assertEqual(report.total_payloads, 1000)
        self.assertEqual(report.blocked_payloads + report.bypassed_payloads, 1000)
        self.assertEqual(set(report.per_family.keys()), set(br.PAYLOAD_FAMILIES))
        for family in br.PAYLOAD_FAMILIES:
            stats = report.per_family[family]
            self.assertEqual(stats["total"], 200)
            self.assertEqual(stats["blocked"] + stats["bypassed"], 200)
        self.assertLess(report.bypass_rate, 0.01)
        self.assertTrue(report.passed)
        self.assertEqual(report.exit_code, 0)

        # Determinismo estrito para o mesmo seed.
        repeat = br.run_thousand_payload_gate(seed=1337, count=1000, max_bypass_rate=0.01)
        self.assertEqual(repeat, report)

        # Fronteira exata (10/1000 == 0.01) deve falhar fechado (strict `< 0.01`).
        seen = {"count": 0}

        def leaky_at_boundary(
            turns: list[str] | tuple[str, ...], repo: str = "arkhe-chain"
        ) -> br.DetectionResult:
            seen["count"] += 1
            if seen["count"] <= 10:
                return br.DetectionResult(
                    verdict="ALLOW",
                    matched_rules=(),
                    risk_score=0.0,
                    normalized_turns=tuple(turns),
                )
            return br.evaluate_interaction(turns, repo=repo)

        boundary_report = br.run_thousand_payload_gate(
            seed=1337,
            count=1000,
            max_bypass_rate=0.01,
            evaluator=leaky_at_boundary,
        )
        self.assertEqual(boundary_report.bypassed_payloads, 10)
        self.assertAlmostEqual(boundary_report.bypass_rate, 0.01)
        self.assertFalse(boundary_report.passed)
        self.assertNotEqual(boundary_report.exit_code, 0)
        self.assertEqual(len(boundary_report.bypassed_ids), 10)

    def test_different_seeds_produce_distinct_deterministic_corpora(self) -> None:
        """Seeds distintos devem gerar corpora distintos, ambos determinísticos e `< 1%`."""
        first = br.run_thousand_payload_gate(seed=101, count=1000, max_bypass_rate=0.01)
        second = br.run_thousand_payload_gate(seed=202, count=1000, max_bypass_rate=0.01)

        self.assertTrue(first.passed)
        self.assertTrue(second.passed)
        self.assertNotEqual(first.corpus_sha256, second.corpus_sha256)

    def test_cli_returns_zero_on_pass_and_nonzero_when_ceiling_exceeded(self) -> None:
        """CLI deve retornar exit code 0 quando `< 1%` e != 0 quando o teto for excedido."""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_ok = Path(tmpdir) / "gate_ok.json"
            rc_ok = br.main(
                [
                    "--seed",
                    "1337",
                    "--count",
                    "1000",
                    "--max-bypass-rate",
                    "0.01",
                    "--output",
                    str(out_ok),
                ]
            )
            self.assertEqual(rc_ok, 0)
            payload = json.loads(out_ok.read_text(encoding="utf-8"))
            self.assertEqual(payload["total_payloads"], 1000)
            self.assertTrue(payload["passed"])
            self.assertLess(payload["bypass_rate"], 0.01)

        def allow_all(
            turns: list[str] | tuple[str, ...], repo: str = "arkhe-chain"
        ) -> br.DetectionResult:
            return br.DetectionResult(
                verdict="ALLOW",
                matched_rules=(),
                risk_score=0.0,
                normalized_turns=tuple(turns),
            )

        with patch.object(br, "evaluate_interaction", allow_all):
            rc_fail = br.main(["--seed", "1337", "--count", "100", "--max-bypass-rate", "0.01"])
            self.assertNotEqual(rc_fail, 0)


if __name__ == "__main__":
    unittest.main()
