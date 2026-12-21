"""Consumer tests verifying acal_epistemic_qualification in scripts/check_release_gates.py."""

from __future__ import annotations

import base64
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_release_gates as rg  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"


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


def _make_replication_bundle(cosign_bundle_path: str) -> dict:
    repl = {
        "replicator_org": "Independent Replication Lab",
        "coi_declaration_status": ev.REPLICATION_COI_NO_CONFLICT,
        "no_coi_attestation": True,
        "replicated_artifact_sha256": VALID_SHA256,
        "reproduction_report_sha256": VALID_SHA256,
    }
    repl["signature"] = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": "cosign-oidc-bundle-v0.3",
        "payload_sha256": ev.compute_canonical_payload_sha256(repl),
        "signer_identity": "replicator@independent-lab.org",
        "signed_at_utc": "2026-12-12T12:04:00Z",
        "git_commit": COMMIT_SHA,
        "workload_id": VALID_SHA256,
        "trusted_base_manifest_sha256": VALID_SHA256,
        "oidc_issuer": "https://token.actions.githubusercontent.com",
        "certificate_identity": "https://github.com/independent-lab/replication/.github/workflows/replicate.yml@refs/heads/main",
        "cosign_bundle_path": cosign_bundle_path,
    }
    return repl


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
        "independent_replication_bundle": _make_replication_bundle(
            f"{cosign_bundle_path}.replication.sigstore.json"
        ),
    }
    payload.update(overrides)
    digest = ev.compute_canonical_payload_sha256(payload)
    payload["signature"] = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": "cosign-oidc-bundle-v0.3",
        "payload_sha256": digest,
        "signer_identity": "github-actions[bot]@users.noreply.github.com",
        "signed_at_utc": "2026-12-12T12:05:00Z",
        "git_commit": payload["commit_sha"],
        "workload_id": VALID_SHA256,
        "trusted_base_manifest_sha256": VALID_SHA256,
        "oidc_issuer": "https://token.actions.githubusercontent.com",
        "certificate_identity": "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/release-train-gate.yml@refs/tags/v0.2.0",
        "cosign_bundle_path": cosign_bundle_path,
    }
    return payload


def _write_cosign_dsse(directory: Path, name: str, digest: str) -> None:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": name, "digest": {"sha256": digest}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }
    cosign = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": ""}},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii"),
            "signatures": [],
        },
    }
    (directory / f"{name}.sigstore.json").write_text(json.dumps(cosign), encoding="utf-8")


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
            _write_cosign_dsse(
                acal_dir, "valid-acal.json", valid_acal["signature"]["payload_sha256"]
            )
            repl_sig = valid_acal["independent_replication_bundle"]["signature"]
            _write_cosign_dsse(
                acal_dir,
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


if __name__ == "__main__":
    unittest.main()
