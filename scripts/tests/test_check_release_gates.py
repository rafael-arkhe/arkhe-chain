"""Consumer tests verifying acal_epistemic_qualification in scripts/check_release_gates.py."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _path in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import check_release_gates as rg  # noqa: E402
import release_envelope_helpers as reh  # noqa: E402
import release_governance_contract as rgc  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = reh.DEFAULT_COMMIT_SHA
VALID_SHA256 = reh.DEFAULT_ARTIFACT_SHA256


def _copy_minimal_repo(tmp: Path) -> Path:
    rel_files = [
        rg.CANONICAL_GATE0_VERIFIER_REL,
        rg.GATE0_TEMPLATE_REL,
        rg.PHASE_B_RESULTS_REL,
        rg.GATE0_WORKFLOW_REL,
        rg.PLATFORM_LIB_REL,
        rg.PLATFORM_BILLING_REL,
        rg.DESIGN_PARTNERS_REL,
        rg.SALESFORCE_ROOT_WORKFLOW_REL,
        rg.SALESFORCE_OPERATIONS_REL,
        rg.SALESFORCE_IMPLEMENTATION_REL,
        rg.ONPREM_PROFILE_REL,
        rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
        rg.WINDOWS_RELEASE_WORKFLOW_REL,
        ".github/workflows/reusable-windows-build-and-sign.yml",
        rg.WINDOWS_MSI_WORKFLOW_REL,
        rg.PODMAN_CONTAINMENT_WORKFLOW_REL,
        rg.PODMAN_PREPARE_SCRIPT_REL,
        rg.PODMAN_VERIFIER_SCRIPT_REL,
        rg.ACAL_EVIDENCE_SCHEMA_REL,
        rg.ACAL_AGENT_LIB_REL,
        rg.ACAL_EVAL_WORKER_REL,
        rgc.AACA_EVIDENCE_SCHEMA_REL,
        *rgc.AACA_REQUIRED_RUNTIME_MODULES,
        rg.EVIDENCE_VERIFIER_REL,
        "integration/arkhe-crm-bridge/salesforce/package.json",
        "integration/arkhe-crm-bridge/salesforce/scripts/check_metadata.py",
        "integration/arkhe-crm-bridge/Cargo.toml",
        rg.ONPREM_REHEARSAL_SCRIPT_REL,
        rg.ONPREM_ALERTS_REL,
        rg.STATUS_MD_REL,
        rg.CLOSEOUT_MD_REL,
        rg.MANIFEST_REL,
    ]
    for rel in rel_files:
        src = ROOT / rel
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return tmp


def _sign_acal_bundle(
    cosign_bundle_path: str = "valid-acal.json.sigstore.json", **overrides
) -> dict:
    payload = {
        "schema": ev.SCHEMA_ACAL,
        "authority": False,
        "gate": "acal_epistemic_qualification",
        "release_tag": "v0.2.0",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887769",
        "benchmark_schema_version": ev.ACAL_BENCH_SCHEMA_VERSION,
        "tau_label": "DERIVADO",
        "criteria_tau_label": "DERIVADO",
        "runtime_hardware_attested": False,
        "runtime_attestation_sha256": None,
        "protocols_verified": ["gwt_hot", "attention_schema"],
        "lesion_hooks_verified": [
            "lesion_metacognition",
            "lesion_broadcast",
            "lesion_attention_schema",
            "lesion_process_self_model",
        ],
        "seed_count": 20,
        "welch_p_value_upper_bound": 0.002,
        "noop_negative_control_rejected": True,
        "self_eval_isolation_verified": True,
        "phenomenal_or_phi_claims_absent": True,
        "synthetic": False,
        "ablation_report_sha256": VALID_SHA256,
        "executed_at_utc": "2026-12-12T12:00:00Z",
        "independent_replication_bundle": reh.build_independent_replication_bundle(
            signer_identity="replicator@independent-lab.org",
            signed_at_utc="2026-12-12T12:04:00Z",
            cosign_bundle_path=f"{cosign_bundle_path}.replication.sigstore.json",
            replicator_org="Independent Replication Lab",
            replicated_artifact_sha256=VALID_SHA256,
            reproduction_report_sha256=VALID_SHA256,
        ),
    }
    payload.update(overrides)
    return reh.build_signed_ledger_envelope(
        payload,
        signer_identity="github-actions[bot]@users.noreply.github.com",
        signed_at_utc="2026-12-12T12:05:00Z",
        certificate_identity=(
            "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/release-train-gate.yml@refs/tags/v0.2.0"
        ),
        cosign_bundle_path=cosign_bundle_path,
        workload_id=VALID_SHA256,
        trusted_base_manifest_sha256=VALID_SHA256,
    )


class CheckReleaseGatesAcalTests(unittest.TestCase):
    def test_release_gates_includes_acal_epistemic_qualification(self) -> None:
        committed = json.loads((ROOT / rg.MANIFEST_REL).read_text(encoding="utf-8"))
        manifest, errors = rg.run_all_checks(ROOT)
        self.assertEqual(errors, [], msg=errors)
        self.assertEqual(committed, manifest)

        ga = manifest["release_tier"]["commercial_ga"]
        self.assertIn("acal_epistemic_qualification", ga["required_gates"])
        self.assertIn("acal_epistemic_qualification", ga["external_evidence"]["blocking_gates"])

        acal = manifest["gates"]["acal_epistemic_qualification"]
        self.assertEqual(acal["code_readiness"]["status"], "READY")
        self.assertEqual(
            acal["external_evidence"]["evidence_schema"],
            "schemas/release-evidence/acal-epistemic-qualification.v1.schema.json",
        )
        self.assertEqual(acal["external_evidence"]["status"], "OPEN")
        self.assertFalse(acal["external_evidence"]["epistemic_qualified"])
        self.assertEqual(acal["overall_status"], "OPEN")

        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            acal_dir = repo / rg.EVIDENCE_LEDGER_REL / "acal"
            acal_dir.mkdir(parents=True, exist_ok=True)

            # HIPÓTESE bundle must never close acal_epistemic_qualification
            (acal_dir / "bad-hipotese.json").write_text(
                json.dumps(_sign_acal_bundle(tau_label="HIPÓTESE")),
                encoding="utf-8",
            )
            manifest_bad = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest_bad["gates"]["acal_epistemic_qualification"]["overall_status"],
                "OPEN",
            )
            self.assertIn(
                "acal_epistemic_qualification",
                manifest_bad["release_tier"]["commercial_ga"]["external_evidence"][
                    "blocking_gates"
                ],
            )

            # Valid signed DERIVADO bundle closes acal_epistemic_qualification
            (acal_dir / "bad-hipotese.json").unlink()
            valid_acal = _sign_acal_bundle()
            reh.write_cosign_dsse(
                acal_dir,
                "valid-acal.json.sigstore.json",
                "valid-acal.json",
                valid_acal["signature"]["payload_sha256"],
            )
            repl_sig = valid_acal["independent_replication_bundle"]["signature"]
            reh.write_cosign_dsse(
                acal_dir,
                repl_sig["cosign_bundle_path"],
                repl_sig["cosign_bundle_path"].removesuffix(".sigstore.json"),
                repl_sig["payload_sha256"],
            )
            (acal_dir / "valid-acal.json").write_text(
                json.dumps(valid_acal),
                encoding="utf-8",
            )
            manifest_good = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest_good["gates"]["acal_epistemic_qualification"]["external_evidence"][
                    "status"
                ],
                "CLOSED",
            )
            self.assertTrue(
                manifest_good["gates"]["acal_epistemic_qualification"]["external_evidence"][
                    "epistemic_qualified"
                ]
            )
            self.assertEqual(
                manifest_good["gates"]["acal_epistemic_qualification"]["overall_status"],
                "CLOSED",
            )
            self.assertNotIn(
                "acal_epistemic_qualification",
                manifest_good["release_tier"]["commercial_ga"]["external_evidence"][
                    "blocking_gates"
                ],
            )

    def test_release_gates_and_ledger_require_aaca_algorithm_card_and_derived_epistemic_state(
        self,
    ) -> None:
        manifest = rg.build_release_gate_manifest(ROOT)
        ga = manifest["release_tier"]["commercial_ga"]
        self.assertIn("aaca_algorithmic_competence", ga["required_gates"])
        self.assertIn("aaca_algorithmic_competence", ga["external_evidence"]["blocking_gates"])

        aaca = manifest["gates"]["aaca_algorithmic_competence"]
        self.assertEqual(aaca["code_readiness"]["status"], "READY")
        self.assertEqual(
            aaca["external_evidence"]["evidence_schema"],
            rgc.AACA_EVIDENCE_SCHEMA_REL,
        )
        self.assertEqual(aaca["external_evidence"]["status"], "OPEN")
        self.assertFalse(aaca["external_evidence"]["competence_verified"])
        self.assertEqual(aaca["overall_status"], "OPEN")

        def _make_gate_verdicts(**overrides: dict) -> dict:
            verdicts = {
                gate_id: {
                    "verdict": "PASS",
                    "inferred_from_other_gate": False,
                    "artifact_sha256": VALID_SHA256,
                }
                for gate_id in rgc.AACA_REQUIRED_GATES
            }
            verdicts.update(overrides)
            return verdicts

        def _make_tcb_manifest() -> dict:
            return {
                "schema": rgc.TRUSTED_BASE_MANIFEST_SCHEMA,
                "gate_id": rgc.GATE_ID_AACA,
                "source_hash": VALID_SHA256,
                "binary_hash": VALID_SHA256,
                "proof_hash": VALID_SHA256,
                "compiler_version": "python-3.12.3+lean-4.12.0",
                "trusted_keys": [
                    {
                        "key_id": "independent-aaca-auditor-key-01",
                        "algorithm": "cosign-oidc-ecdsa-p256",
                        "public_key_sha256": VALID_SHA256,
                    }
                ],
                "tau_classification": "DERIVADO",
            }

        def _sign_aaca_bundle(
            cosign_bundle_path: str = "valid-aaca.json.sigstore.json", **overrides
        ) -> dict:
            payload = {
                "schema": rgc.SCHEMA_AACA,
                "authority": False,
                "gate": "aaca_algorithmic_competence",
                "release_tag": "v0.2.0",
                "commit_sha": COMMIT_SHA,
                "ci_run_id": "99887770",
                "synthetic": False,
                "algorithm_cards": [
                    {
                        "id": "A3",
                        "family": "F1",
                        "invariant_derivation": "Score equation X^T(y - p) = 0 derived from strict concavity of L2-regularized log-likelihood.",
                        "adversarial_test": {
                            "name": "test_perfect_separation_regularization",
                            "mechanism_removed": "l2_regularization_penalty",
                            "expected_failure": "Weight norm diverges on linearly separable data without L2 penalty",
                        },
                        "impossibility_bound": {
                            "kind": "VC",
                            "statement": "VC dimension of linear separator in R^d is d + 1.",
                            "sample_complexity_condition": "n >= O((d + 1 + log(1/delta)) / eps^2)",
                        },
                        "problem_class": "binary_probabilistic_classification_linear_logits",
                        "inductive_bias": "log_odds_affine_in_features_with_l2_shrinkage",
                    }
                ],
                "gate_verdicts": _make_gate_verdicts(),
                "epistemic_state": "FORMALLY_VERIFIED",
                "formal_proof_sha256": VALID_SHA256,
                "executed_at_utc": "2026-12-20T12:00:00Z",
                "trusted_base_manifest": _make_tcb_manifest(),
            }
            payload.update(overrides)
            return reh.build_signed_ledger_envelope(
                payload,
                signer_identity="auditor@independent-aaca-lab.org",
                signed_at_utc="2026-12-20T12:05:00Z",
                certificate_identity=(
                    "https://github.com/independent-aaca-lab/audit/.github/workflows/aaca-verify.yml@refs/tags/v0.2.0"
                ),
                cosign_bundle_path=cosign_bundle_path,
                workload_id=VALID_SHA256,
                trusted_base_manifest_sha256=VALID_SHA256,
            )

        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            aaca_dir = repo / rg.EVIDENCE_LEDGER_REL / "aaca"
            aaca_dir.mkdir(parents=True, exist_ok=True)

            # 1. Cross-gate inference must fail closed (AACA-I12)
            inferred_verdicts = _make_gate_verdicts(
                **{
                    "A-G2": {
                        "verdict": "PASS",
                        "inferred_from_other_gate": True,
                        "artifact_sha256": VALID_SHA256,
                    }
                }
            )
            bad_inferred = _sign_aaca_bundle(
                cosign_bundle_path="bad-inferred.json.sigstore.json",
                gate_verdicts=inferred_verdicts,
            )
            reh.write_cosign_dsse(
                aaca_dir,
                "bad-inferred.json.sigstore.json",
                "bad-inferred.json",
                bad_inferred["signature"]["payload_sha256"],
            )
            res_inferred = ev.verify_evidence_bundle(bad_inferred, bundle_dir=aaca_dir)
            self.assertFalse(res_inferred["ok"])
            self.assertIn(rgc.EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN, res_inferred["error_codes"])

            # 2. FORMALLY_VERIFIED without formal_proof_sha256 must fail closed (AACA-I9)
            bad_unverified = _sign_aaca_bundle(
                cosign_bundle_path="bad-unverified.json.sigstore.json",
                epistemic_state="FORMALLY_VERIFIED",
                formal_proof_sha256=None,
            )
            reh.write_cosign_dsse(
                aaca_dir,
                "bad-unverified.json.sigstore.json",
                "bad-unverified.json",
                bad_unverified["signature"]["payload_sha256"],
            )
            res_unverified = ev.verify_evidence_bundle(bad_unverified, bundle_dir=aaca_dir)
            self.assertFalse(res_unverified["ok"])
            self.assertIn(
                rgc.EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED, res_unverified["error_codes"]
            )

            # 3. AlgorithmCard missing adversarial_test.mechanism_removed must fail closed (AACA-I2)
            bad_card = _sign_aaca_bundle(
                cosign_bundle_path="bad-card.json.sigstore.json",
                algorithm_cards=[
                    {
                        "id": "A3",
                        "family": "F1",
                        "invariant_derivation": "Score equation derived.",
                        "adversarial_test": {
                            "name": "test_missing_mech",
                            "mechanism_removed": "",
                            "expected_failure": "divergence",
                        },
                        "impossibility_bound": {
                            "kind": "VC",
                            "statement": "VC d+1",
                        },
                        "problem_class": "linear_binary",
                        "inductive_bias": "l2_affine",
                    }
                ],
            )
            reh.write_cosign_dsse(
                aaca_dir,
                "bad-card.json.sigstore.json",
                "bad-card.json",
                bad_card["signature"]["payload_sha256"],
            )
            res_card = ev.verify_evidence_bundle(bad_card, bundle_dir=aaca_dir)
            self.assertFalse(res_card["ok"])
            self.assertIn(rgc.EVIDENCE_AACA_CARD_INVALID, res_card["error_codes"])

            # Invalid bundles in ledger must keep gate OPEN
            (aaca_dir / "bad-unverified.json").write_text(
                json.dumps(bad_unverified), encoding="utf-8"
            )
            manifest_bad = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest_bad["gates"]["aaca_algorithmic_competence"]["overall_status"],
                "OPEN",
            )
            self.assertIn(
                "aaca_algorithmic_competence",
                manifest_bad["release_tier"]["commercial_ga"]["external_evidence"][
                    "blocking_gates"
                ],
            )

            # 4. Valid signed AACA bundle closes aaca_algorithmic_competence
            (aaca_dir / "bad-unverified.json").unlink()
            valid_aaca = _sign_aaca_bundle()
            reh.write_cosign_dsse(
                aaca_dir,
                "valid-aaca.json.sigstore.json",
                "valid-aaca.json",
                valid_aaca["signature"]["payload_sha256"],
            )
            (aaca_dir / "valid-aaca.json").write_text(json.dumps(valid_aaca), encoding="utf-8")
            manifest_good = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest_good["gates"]["aaca_algorithmic_competence"]["external_evidence"][
                    "status"
                ],
                "CLOSED",
            )
            self.assertTrue(
                manifest_good["gates"]["aaca_algorithmic_competence"]["external_evidence"][
                    "competence_verified"
                ]
            )
            self.assertEqual(
                manifest_good["gates"]["aaca_algorithmic_competence"]["overall_status"],
                "CLOSED",
            )
            self.assertNotIn(
                "aaca_algorithmic_competence",
                manifest_good["release_tier"]["commercial_ga"]["external_evidence"][
                    "blocking_gates"
                ],
            )

    def test_manifest_drift_rejects_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            manifest = {
                "schema": rg.SCHEMA,
                "gates": {"M1": {"overall_status": "OPEN"}},
            }
            manifest_path = repo / rg.MANIFEST_REL
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            canonical_text = rg.format_manifest_json(manifest)
            manifest_path.write_text(canonical_text, encoding="utf-8")

            self.assertEqual(rg.check_manifest_file_drift(repo, manifest), [])

            # Inject a duplicate top-level key whose last-wins value still equals computed_manifest
            assert canonical_text.lstrip().startswith("{")
            brace_idx = canonical_text.index("{")
            dup_text = (
                canonical_text[: brace_idx + 1]
                + '\n  "schema": "tampered-duplicate-schema",'
                + canonical_text[brace_idx + 1 :]
            )
            manifest_path.write_text(dup_text, encoding="utf-8")

            dup_errors = rg.check_manifest_file_drift(repo, manifest)
            self.assertTrue(dup_errors, msg="Duplicate JSON keys in manifest must fail closed")
            self.assertIn("Failed to parse", dup_errors[0])
            self.assertIn("FAIL_CLOSED", dup_errors[0])

            # Non-finite JSON constants (NaN) must also fail closed
            nan_text = (
                canonical_text[: brace_idx + 1]
                + '\n  "nan_probe": NaN,'
                + canonical_text[brace_idx + 1 :]
            )
            manifest_path.write_text(nan_text, encoding="utf-8")

            nan_errors = rg.check_manifest_file_drift(repo, manifest)
            self.assertTrue(nan_errors, msg="NaN constant in manifest must fail closed")
            self.assertIn("Failed to parse", nan_errors[0])
            self.assertIn("FAIL_CLOSED", nan_errors[0])


if __name__ == "__main__":
    unittest.main()
