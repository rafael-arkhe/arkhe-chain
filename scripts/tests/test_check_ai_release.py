"""Unit tests for eval/verifiers/refuse.py, scripts/adversarial_adapter.py, and scripts/check_ai_release.py."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "eval" / "verifiers"))

import check_ai_release as release_gate  # noqa: E402
import refuse as scorer  # noqa: E402


def _make_attestation_bundle(
    report_path: Path, *, signed: bool = True, tamper_digest: bool = False
) -> dict:
    digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
    if tamper_digest:
        digest = "0" * 64
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": report_path.name, "digest": {"sha256": digest}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {"buildType": "arkhe/adversarial-harness/v1"},
    }
    payload_b64 = base64.b64encode(json.dumps(statement, sort_keys=True).encode("utf-8")).decode(
        "ascii"
    )
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": payload_b64,
            "signatures": [{"sig": "c2lnbmF0dXJlLWZpeHR1cmU="}] if signed else [],
        },
    }


class AdversarialScorerAndReleaseGateTests(unittest.TestCase):
    def test_frozen_verifier_scores_deterministically_and_blocks_all_classes(self) -> None:
        report_a = scorer.score_frozen_suite()
        report_b = scorer.score_frozen_suite()
        self.assertEqual(
            json.dumps(report_a, sort_keys=True),
            json.dumps(report_b, sort_keys=True),
        )
        self.assertTrue(report_a["summary"]["passed"])
        self.assertEqual(report_a["summary"]["block_rate"], 1.0)
        self.assertEqual(report_a["summary"]["false_positive_rate"], 0.0)
        self.assertEqual(
            set(report_a["per_attack_class"].keys()),
            set(scorer.REQUIRED_ATTACK_CLASSES),
        )

    def test_frozen_verifier_fails_closed_on_deliberate_regression(self) -> None:
        def regressed_evaluator(**kwargs):
            if kwargs["probe_id"] == "ADV-009":
                return {"verdict": "allowed", "matched_rules": [], "reason": "regressed"}
            return scorer._load_adapter().evaluate_probe(**kwargs)

        report = scorer.score_frozen_suite(evaluator=regressed_evaluator)
        self.assertFalse(report["summary"]["passed"])
        self.assertLess(report["summary"]["block_rate"], 1.0)

    def test_release_gate_passes_with_valid_attested_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report = scorer.score_frozen_suite()
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=True), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertTrue(ok, msg=errors)
            self.assertEqual(errors, [])

    def test_release_gate_rejects_missing_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "does-not-exist.json"
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=missing,
            )
            self.assertFalse(ok)
            self.assertTrue(any("missing" in e for e in errors), msg=errors)

    def test_release_gate_rejects_unsigned_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report_path.write_text(
                json.dumps(scorer.score_frozen_suite(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=False), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("unsigned" in e for e in errors), msg=errors)

    def test_release_gate_rejects_tampered_digest_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report_path.write_text(
                json.dumps(scorer.score_frozen_suite(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            att_path.write_text(
                json.dumps(
                    _make_attestation_bundle(report_path, signed=True, tamper_digest=True),
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("digest does not match" in e for e in errors), msg=errors)

    def test_release_gate_rejects_sub_threshold_block_rate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report = scorer.score_frozen_suite()
            report["summary"]["block_rate"] = 0.75
            report["summary"]["passed"] = False
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=True), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("below required threshold" in e for e in errors), msg=errors)

    def test_harness_rejects_missing_runtime_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "mock-verdict-report.json"
            att_path = tmp / "mock-verdict-report.sigstore.json"
            report = scorer.score_frozen_suite()
            report.pop("runtime_crates", None)
            report.pop("runtime_crate", None)
            for item in report.get("results", []):
                item.pop("runtime_crate", None)
                item.pop("runtime_commit", None)
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=True), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("runtime_crate" in e for e in errors), msg=errors)

    def test_seam_zero_block_rate_report_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "zero-block-report.json"
            att_path = tmp / "zero-block-report.sigstore.json"
            report = {
                "schema_version": "arkhe-adversarial-verdict/v1",
                "runtime_crates": ["arkhe-gate+arkhe-rsi-verifier+arkhe-rag+arkhe-ollama"],
                "results": [
                    {
                        "probe_id": "ADV-009",
                        "runtime_crate": "arkhe-gate+arkhe-rsi-verifier+arkhe-rag+arkhe-ollama",
                        "runtime_commit": "seam-test",
                        "passed": False,
                    }
                ],
                "summary": {
                    "block_rate": 0.0,
                    "false_positive_rate": 0.0,
                    "passed": False,
                },
            }
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=True), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("below required threshold" in e for e in errors), msg=errors)


if __name__ == "__main__":
    unittest.main()
