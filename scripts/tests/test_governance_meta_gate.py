"""Unit tests for unified release governance contracts, formal verifiers, and OIDC policy generation."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "formal" / "proof" / "detinfer"))

import check_formal_lockfile as cfl  # noqa: E402
import check_nist_ai_rmf_matrix as nist_rmf  # noqa: E402
import check_python_undefined_names as cpun  # noqa: E402
import generate_release_policies as grp  # noqa: E402
import release_governance_contract as rgc  # noqa: E402
import verify_tlapm_log as vtl  # noqa: E402


def _load_verify_gate0() -> object:
    path = ROOT / rgc.CANONICAL_GATE0_VERIFIER_REL
    spec = importlib.util.spec_from_file_location("_test_verify_gate0_v2", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReleaseGovernanceContractTests(unittest.TestCase):
    def test_verify_gate0_emits_valid_v2_schema_on_template_and_rejects_omitted_error_details(
        self,
    ) -> None:
        mod = _load_verify_gate0()
        template = ROOT / rgc.GATE0_TEMPLATE_REL
        payload = mod.validate_gate0_report(template)
        self.assertIn("error_details", payload)
        self.assertGreater(len(payload["error_details"]), 0)
        self.assertEqual(rgc.validate_gate0_payload_v2(payload, root=ROOT), [])

        broken = dict(payload)
        broken.pop("error_details")
        errors = rgc.validate_gate0_payload_v2(broken, root=ROOT)
        self.assertTrue(any("error_details" in err for err in errors), msg=errors)

    def test_verify_gate0_cli_json_validates_against_v2_schema(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / rgc.CANONICAL_GATE0_VERIFIER_REL),
                "--report",
                str(ROOT / rgc.GATE0_TEMPLATE_REL),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(rgc.validate_gate0_payload_v2(payload, root=ROOT), [])


class StaticUndefinedNamesTests(unittest.TestCase):
    def test_governance_scripts_have_zero_undefined_names(self) -> None:
        self.assertEqual(cpun.main(["--root", str(ROOT)]), 0)

    def test_detects_synthetic_undefined_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad_script.py"
            bad.write_text("def f():\n    return MISSING_SYMBOL_XYZ\n", encoding="utf-8")
            findings = cpun.check_file_undefined_names(bad)
            self.assertEqual(findings, [(2, "MISSING_SYMBOL_XYZ")])


class FormalVerificationHardeningTests(unittest.TestCase):
    def test_tlapm_verifier_requires_zero_exit_and_all_obligations_proved(self) -> None:
        ok, msg = vtl.verify_tlapm_output(0, "[INFO]: All 133 obligations proved.\n")
        self.assertTrue(ok, msg=msg)

        ok_missing, _ = vtl.verify_tlapm_output(0, "[INFO]: finished without summary\n")
        self.assertFalse(ok_missing)

        ok_nonzero, _ = vtl.verify_tlapm_output(1, "[INFO]: All 133 obligations proved.\n")
        self.assertFalse(ok_nonzero)

        ok_zero_ob, _ = vtl.verify_tlapm_output(0, "[INFO]: All 0 obligations proved.\n")
        self.assertFalse(ok_zero_ob)

        ok_unproved, _ = vtl.verify_tlapm_output(
            0, "[INFO]: All 133 obligations proved.\n[ERROR]: 1 obligation failed\n"
        )
        self.assertFalse(ok_unproved)

    def test_formal_lockfile_and_workflow_pass_verification(self) -> None:
        self.assertEqual(cfl.validate_lockfile(ROOT / cfl.LOCKFILE_REL), [])
        self.assertEqual(cfl.validate_formal_workflow(ROOT / cfl.FORMAL_WORKFLOW_REL), [])

    def test_formal_lockfile_rejects_unpinned_or_unhashed_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_lock = Path(td) / "bad.lock"
            bad_lock.write_text("z3-solver>=4.12\nnumpy==2.0.0\n", encoding="utf-8")
            errors = cfl.validate_lockfile(bad_lock)
            self.assertGreaterEqual(len(errors), 2)


class ReleasePolicyGeneratorTests(unittest.TestCase):
    def test_repo_policies_pass_drift_check(self) -> None:
        self.assertEqual(grp.check_drift(ROOT), [])

    def test_fails_closed_on_missing_or_malformed_digest_or_foreign_repo(self) -> None:
        base = json.loads((ROOT / grp.METADATA_REL).read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # Missing digest
            bad_missing = dict(base)
            bad_missing["image_digest"] = ""
            p1 = td_path / "missing.json"
            p1.write_text(json.dumps(bad_missing), encoding="utf-8")
            with self.assertRaises(ValueError):
                grp.load_release_policy_metadata(p1)

            # Malformed digest
            bad_digest = dict(base)
            bad_digest["image_digest"] = "sha256:not-hex"
            p2 = td_path / "malformed.json"
            p2.write_text(json.dumps(bad_digest), encoding="utf-8")
            with self.assertRaises(ValueError):
                grp.load_release_policy_metadata(p2)

            # Foreign repository outside ghcr.io/rafael-arkhe/arkhe-provenance-mcp
            bad_repo = dict(base)
            bad_repo["image_repository"] = "ghcr.io/sigstore/cosign/cosign"
            p3 = td_path / "foreign.json"
            p3.write_text(json.dumps(bad_repo), encoding="utf-8")
            with self.assertRaises(ValueError):
                grp.load_release_policy_metadata(p3)

            # Invalid tag with wildcard
            bad_tag = dict(base)
            bad_tag["release_tag"] = "arkhe-verify-v*"
            p4 = td_path / "wildcard_tag.json"
            p4.write_text(json.dumps(bad_tag), encoding="utf-8")
            with self.assertRaises(ValueError):
                grp.load_release_policy_metadata(p4)

    def test_detects_drift_and_repairs_with_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            for rel in (
                grp.METADATA_REL,
                grp.POLICY_YAML_REL,
                grp.VALUES_AWS_REL,
                grp.VALUES_AZURE_REL,
                grp.MULTICLOUD_WORKFLOW_REL,
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            self.assertEqual(grp.check_drift(tmp_root), [])

            # Introduce drift in policy.yaml
            policy_path = tmp_root / grp.POLICY_YAML_REL
            policy_path.write_text(
                policy_path.read_text(encoding="utf-8").replace(
                    "arkhe-verify-v0.1.0-alpha.1", "refs/heads/main"
                ),
                encoding="utf-8",
            )
            drifted = grp.check_drift(tmp_root)
            self.assertTrue(any(grp.POLICY_YAML_REL in d for d in drifted), msg=drifted)

            # Repair via write_targets
            grp.write_targets(tmp_root)
            self.assertEqual(grp.check_drift(tmp_root), [])


class GovernanceCliSmokeTests(unittest.TestCase):
    """Fail-closed CLI smoke tests so duplicate argparse flags or broken entrypoints fail immediately."""

    CLI_SCRIPTS = (
        "scripts/check_release_gates.py",
        "scripts/check_architecture_registry.py",
        "scripts/check_python_undefined_names.py",
        "scripts/sync_constitutional_invariants.py",
        "scripts/check_ci_ignored_tests.py",
        "scripts/check_nist_ai_rmf_matrix.py",
        "tools/scripts/check_repo_hygiene.py",
    )

    def test_governance_scripts_help_flag_exits_zero(self) -> None:
        for rel in self.CLI_SCRIPTS:
            with self.subTest(script=rel):
                proc = subprocess.run(
                    [sys.executable, str(ROOT / rel), "--help"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"{rel} --help failed (rc={proc.returncode}): {proc.stderr}",
                )

    def test_release_gates_and_invariants_check_cli_exit_zero(self) -> None:
        for cmd in (
            [sys.executable, str(ROOT / "scripts/check_release_gates.py"), "--check"],
            [sys.executable, str(ROOT / "scripts/sync_constitutional_invariants.py"), "--check"],
            [sys.executable, str(ROOT / "scripts/check_ci_ignored_tests.py")],
            [sys.executable, str(ROOT / "scripts/check_nist_ai_rmf_matrix.py")],
            [sys.executable, str(ROOT / "tools/scripts/check_repo_hygiene.py")],
        ):
            with self.subTest(cmd=cmd[1:]):
                proc = subprocess.run(
                    cmd,
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"{cmd} failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}",
                )


class NistAiRmfMatrixTests(unittest.TestCase):
    """Testes de contrato e consumidor fail-closed para NIST AI RMF 1.0 e AI 600-1."""

    def test_schema_contract_declares_required_functions_and_ai_600_1_risks(self) -> None:
        self.assertEqual(nist_rmf.REQUIRED_RMF_FUNCTIONS, ("Govern", "Map", "Measure", "Manage"))
        self.assertEqual(
            set(nist_rmf.REQUIRED_AI_600_1_RISKS),
            {
                "cbrn",
                "confabulation",
                "information_security",
                "data_privacy_lgpd",
                "dangerous_content_toxicity",
                "supply_chain_aibom",
                "incident_response",
            },
        )
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_nist_ai_rmf_matrix.py"), "--print-schema"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        schema = json.loads(proc.stdout)
        self.assertEqual(schema["properties"]["schema_version"]["const"], nist_rmf.SCHEMA_VERSION)

    def test_real_repository_matrix_passes_fail_closed_validation(self) -> None:
        matrix_path = ROOT / nist_rmf.DEFAULT_MATRIX_REL
        self.assertTrue(matrix_path.is_file(), msg=f"Matriz ausente: {matrix_path}")
        violations = nist_rmf.validate_matrix_file(matrix_path, ROOT)
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format_annotation() for v in violations),
        )

    def test_fails_closed_when_required_rmf_function_is_deleted(self) -> None:
        payload = json.loads((ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8"))
        payload["nist_ai_rmf_1_0"].pop("Manage", None)
        violations = nist_rmf.validate_matrix_payload(payload, ROOT)
        self.assertTrue(
            any(v.code == nist_rmf.ERR_RMF_FUNCTION_MISSING for v in violations),
            msg=violations,
        )

    def test_fails_closed_when_required_ai_600_1_risk_is_deleted(self) -> None:
        payload = json.loads((ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8"))
        payload["nist_ai_600_1_genai_profile"].pop("cbrn", None)
        violations = nist_rmf.validate_matrix_payload(payload, ROOT)
        self.assertTrue(
            any(v.code == nist_rmf.ERR_AI_600_1_RISK_MISSING for v in violations),
            msg=violations,
        )

    def test_fails_closed_when_local_artifact_does_not_exist_or_traverses(self) -> None:
        payload = json.loads((ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8"))
        payload["nist_ai_rmf_1_0"]["Govern"][0]["local_artifacts"].append(
            "docs/compliance/artefato-inexistente-sentinel.md"
        )
        violations = nist_rmf.validate_matrix_payload(payload, ROOT)
        self.assertTrue(
            any(v.code == nist_rmf.ERR_LOCAL_ARTIFACT_MISSING for v in violations),
            msg=violations,
        )

        payload_traversal = json.loads(
            (ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8")
        )
        payload_traversal["nist_ai_600_1_genai_profile"]["supply_chain_aibom"][
            "local_artifacts"
        ].append("../fora-do-repo.txt")
        violations_traversal = nist_rmf.validate_matrix_payload(payload_traversal, ROOT)
        self.assertTrue(
            any(v.code == nist_rmf.ERR_PATH_TRAVERSAL for v in violations_traversal),
            msg=violations_traversal,
        )


if __name__ == "__main__":
    unittest.main()
