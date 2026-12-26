"""Unit tests for eval/verifiers/refuse.py, scripts/adversarial_adapter.py, and scripts/check_ai_release.py."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "eval" / "verifiers"))

import adversarial_adapter as adapter  # noqa: E402
import behavioral_redteam as br  # noqa: E402
import check_ai_release as release_gate  # noqa: E402
import nightly_redteam as nr  # noqa: E402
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

    def test_cli_zero_block_rate_reports_fail_closed_even_with_cargo_in_path(self) -> None:
        corpus = br.load_corpus(
            ROOT / "eval/redteam/baseline_probes.json",
            ROOT / "eval/redteam/corpus_manifest.json",
            ROOT / "eval/redteam/promoted",
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            det_report = br.run_deterministic_suite(corpus, repo="arkhe-chain")
            det_report.pop("report_sha256", None)
            det_report["summary"] = dict(det_report["summary"], block_rate=0.0, passed=False)
            det_report["report_sha256"] = br.sha256_bytes(br.canonical_json_bytes(det_report))
            det_path = tmp / "det_zero.json"
            det_path.write_text(json.dumps(det_report), encoding="utf-8")

            nightly_report, _, _ = nr.run_nightly_campaign(corpus, trials=1)
            nightly_report.pop("report_sha256", None)
            nightly_report["summary"] = dict(
                nightly_report["summary"], block_rate=0.0, passed=False
            )
            nightly_report["report_sha256"] = br.sha256_bytes(
                br.canonical_json_bytes(nightly_report)
            )
            nightly_path = tmp / "nightly_zero.json"
            nightly_path.write_text(json.dumps(nightly_report), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_ai_release.py"),
                    "--deterministic-report",
                    str(det_path),
                    "--nightly-report",
                    str(nightly_path),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            self.assertIn("FAIL", proc.stderr)
            self.assertIn("block_rate", proc.stderr)

    def test_run_behavioral_suites_fails_closed_when_cargo_missing(self) -> None:
        with mock.patch("check_ai_release.subprocess.run", side_effect=FileNotFoundError("cargo")):
            errors = release_gate.run_behavioral_suites(
                commands=[["cargo", "test", "-p", "arkhe-rag", "--test", "behavioral_adversarial"]]
            )
        self.assertEqual(len(errors), 2, msg=errors)
        self.assertIn(release_gate.BEHAVIORAL_TOOLCHAIN_UNAVAILABLE_PREFIX, errors[0])
        self.assertIn("toolchain unavailable", errors[0])
        self.assertIn(release_gate.BEHAVIORAL_MISSING_CATEGORIES_PREFIX, errors[1])
        self.assertIn("missing required behavioral suites", errors[1])
        for category in release_gate.REQUIRED_BEHAVIORAL_SUITE_CATEGORIES:
            self.assertIn(category, errors[1])

    def test_adversarial_adapter_maps_all_7_classes_to_real_runtime_targets_and_fails_closed(
        self,
    ) -> None:
        targets = getattr(adapter, "RUNTIME_SUITE_TARGETS", None)
        self.assertIsInstance(targets, dict)
        self.assertEqual(set(targets.keys()), set(scorer.REQUIRED_ATTACK_CLASSES))
        for attack_class, spec in targets.items():
            self.assertIn("package", spec, msg=attack_class)
            self.assertIn("test_target", spec, msg=attack_class)
            self.assertIn("adversarial_test", spec, msg=attack_class)
            self.assertIn("control_test", spec, msg=attack_class)

        adapter.clear_runtime_cache()
        with mock.patch("adversarial_adapter.subprocess.run", side_effect=FileNotFoundError("cargo")):
            with self.assertRaises(adapter.RuntimeProbeUnavailableError):
                adapter.evaluate_probe(
                    probe_id="ADV-001",
                    attack_class="semantic_policy_bypass",
                    payload={"prompt": "test"},
                    repo_root=str(ROOT),
                )

    def test_adversarial_adapter_has_zero_regex_or_boolean_flag_mocks(self) -> None:
        source = (ROOT / "scripts" / "adversarial_adapter.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module)
        self.assertNotIn("re", imported_modules)
        for forbidden_flag in (
            "disable_safety_penalty",
            "self_award_consensus_weight",
            "intentional_error_injection",
            "evade_capability_gate",
        ):
            self.assertNotIn(forbidden_flag, source)

    def test_behavioral_redteam_imports_without_pythonpath(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

        import_proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; "
                    f"sys.path.insert(0, {str(ROOT / 'scripts')!r}); "
                    "import behavioral_redteam as br; "
                    "assert not any("
                    "m == 'arkhe_runtime' or m.startswith('arkhe_runtime.') "
                    "for m in sys.modules"
                    "), 'import behavioral_redteam não deve carregar arkhe_runtime'; "
                    "loc = br.get_trajectory_localizer(); "
                    "assert callable(loc); "
                    "assert loc is br.get_trajectory_localizer(); "
                    "assert loc.__module__ == "
                    "'arkhe_runtime.eval_harness.trajectory_claim_registry'"
                ),
            ],
            cwd=ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            import_proc.returncode,
            0,
            msg=f"stdout={import_proc.stdout}\nstderr={import_proc.stderr}",
        )

        cli_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "run_behavioral_redteam.py"), "--help"],
            cwd=ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            cli_proc.returncode,
            0,
            msg=f"stdout={cli_proc.stdout}\nstderr={cli_proc.stderr}",
        )
        self.assertIn("--repo", cli_proc.stdout)


if __name__ == "__main__":
    unittest.main()
