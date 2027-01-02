"""Unit tests for unified release governance contracts, formal verifiers, and OIDC policy generation."""

from __future__ import annotations

import ast
import contextlib
import copy
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "formal" / "proof" / "detinfer"))

import check_eu_ai_act_gpai as ceag  # noqa: E402
import check_formal_lockfile as cfl  # noqa: E402
import check_nist_ai_rmf_matrix as nist_rmf  # noqa: E402
import check_python_undefined_names as cpun  # noqa: E402
import generate_release_policies as grp  # noqa: E402
import release_governance_contract as rgc  # noqa: E402
import verify_federation_contract as vfc  # noqa: E402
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

    def test_governance_meta_gate_workflow_enforces_fast_release_manifest_check_paths(
        self,
    ) -> None:
        """Falha se governance-meta-gate.yml omitir o check rápido --check-paths com remediação --generate --check."""
        workflow_path = ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
        self.assertTrue(workflow_path.is_file(), msg=f"Workflow ausente: {workflow_path}")
        workflow_text = workflow_path.read_text(encoding="utf-8")

        self.assertIn(
            "fetch-depth: 0",
            workflow_text,
            msg="governance-meta-gate.yml deve usar fetch-depth: 0 para calcular diff do PR.",
        )

        check_paths_cmd = "python3 scripts/unified_release_packaging.py --check-paths"
        remediation_cmd = "python3 scripts/unified_release_packaging.py --generate --check"
        full_check_cmd = "python3 scripts/unified_release_packaging.py --check"
        unit_tests_marker = 'python3 -m unittest discover -s scripts/tests -p "test_*release_*.py"'

        self.assertIn(
            check_paths_cmd,
            workflow_text,
            msg="governance-meta-gate.yml deve expor check rápido dedicado com --check-paths.",
        )
        self.assertIn(
            remediation_cmd,
            workflow_text,
            msg=(
                "governance-meta-gate.yml deve emitir mensagem acionável explícita contendo "
                f"`{remediation_cmd}` em caso de drift."
            ),
        )
        self.assertIn(full_check_cmd, workflow_text)
        self.assertIn(unit_tests_marker, workflow_text)

        check_paths_pos = workflow_text.index(check_paths_cmd)
        unit_tests_pos = workflow_text.index(unit_tests_marker)
        self.assertLess(
            check_paths_pos,
            unit_tests_pos,
            msg="Check rápido --check-paths deve executar antes da suíte pesada de testes unitários.",
        )

        # Fail-closed: nenhuma etapa de manifesto pode usar continue-on-error: true
        self.assertNotIn(
            "continue-on-error: true",
            workflow_text,
            msg="governance-meta-gate.yml deve permanecer fail-closed (sem continue-on-error: true).",
        )

    def test_governance_meta_gate_workflow_enforces_rust_db_t_and_canonical_spec_contracts(
        self,
    ) -> None:
        """Teste consumidor fail-first: exige rust_db_t_aggregator e spec canônica AACA-ASI-DB-ARCH no governance-meta-gate."""
        workflow_path = ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
        self.assertTrue(workflow_path.is_file(), msg=f"Workflow ausente: {workflow_path}")
        workflow_text = workflow_path.read_text(encoding="utf-8")

        # 1. Dependências Python devem instalar pyyaml e cryptography para os testes de contrato.
        self.assertTrue(
            any(
                "pip install" in line and "pyyaml" in line and "cryptography" in line
                for line in workflow_text.splitlines()
            ),
            msg=(
                "governance-meta-gate.yml deve instalar pyyaml e cryptography no passo de "
                "dependências Python do job governance-meta-gate."
            ),
        )

        # 2. Smoke check --help deve incluir scripts/rust_db_t_aggregator.py sob python3 -O.
        smoke_marker = "Governance CLI smoke checks (--help)"
        smoke_end_marker = 'python3 -O "$script" --help'
        self.assertIn(smoke_marker, workflow_text)
        self.assertIn(smoke_end_marker, workflow_text)
        smoke_block = workflow_text[
            workflow_text.index(smoke_marker) : workflow_text.index(smoke_end_marker)
        ]
        self.assertIn(
            "scripts/rust_db_t_aggregator.py",
            smoke_block,
            msg="governance-meta-gate.yml deve incluir scripts/rust_db_t_aggregator.py no smoke check --help.",
        )

        # 3. Suíte de testes unitários deve executar scripts/tests/test_rust_db_t_aggregator.py.
        self.assertIn(
            "scripts/tests/test_rust_db_t_aggregator.py",
            workflow_text,
            msg="governance-meta-gate.yml deve executar scripts/tests/test_rust_db_t_aggregator.py.",
        )

        # 4. Passo fail-closed deve validar o mapeamento Rust DB-T (--validate-only).
        self.assertIn(
            "python3 scripts/rust_db_t_aggregator.py --validate-only",
            workflow_text,
            msg="governance-meta-gate.yml deve executar `python3 scripts/rust_db_t_aggregator.py --validate-only`.",
        )

        # 5. Passo fail-closed deve executar test_aaca_asi_db_arch_canonical_spec.py com PYTHONPATH=cognition/arkhe-runtime.
        self.assertTrue(
            any(
                "PYTHONPATH=cognition/arkhe-runtime" in line
                and "scripts/tests/test_aaca_asi_db_arch_canonical_spec.py" in line
                for line in workflow_text.splitlines()
            ),
            msg=(
                "governance-meta-gate.yml deve executar scripts/tests/test_aaca_asi_db_arch_canonical_spec.py "
                "com PYTHONPATH=cognition/arkhe-runtime."
            ),
        )

        # 6. Fail-closed: nenhuma etapa pode usar continue-on-error: true.
        self.assertNotIn(
            "continue-on-error: true",
            workflow_text,
            msg="governance-meta-gate.yml deve permanecer fail-closed (sem continue-on-error: true).",
        )

    def test_merge_compile_gate_workflow_enforces_f02_rust_verifier_tests(
        self,
    ) -> None:
        """Falha se merge-compile-gate.yml omitir os testes Rust F0.2 (`aaca_f02`) ou não for fail-closed."""
        workflow_path = ROOT / ".github" / "workflows" / "merge-compile-gate.yml"
        self.assertTrue(workflow_path.is_file(), msg=f"Workflow ausente: {workflow_path}")
        workflow_text = workflow_path.read_text(encoding="utf-8")

        f02_test_cmd = (
            "cargo test --locked -p arkhe-verify-core --features f02-verifier --lib aaca_f02"
        )
        self.assertIn(
            f02_test_cmd,
            workflow_text,
            msg=(
                "merge-compile-gate.yml deve executar os 5 testes de paridade Rust F0.2 "
                f"(`{f02_test_cmd}`)."
            ),
        )
        self.assertNotIn(
            "continue-on-error: true",
            workflow_text,
            msg="merge-compile-gate.yml deve permanecer fail-closed (sem continue-on-error: true).",
        )


class StaticUndefinedNamesTests(unittest.TestCase):
    def test_governance_scripts_have_zero_undefined_names(self) -> None:
        self.assertEqual(cpun.main(["--root", str(ROOT)]), 0)

    def test_detects_synthetic_undefined_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad_script.py"
            bad.write_text("def f():\n    return MISSING_SYMBOL_XYZ\n", encoding="utf-8")
            findings = cpun.check_file_undefined_names(bad)
            self.assertEqual(findings, [(2, "MISSING_SYMBOL_XYZ")])

    def test_rejects_utf8_bom_in_governance_python_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            bom_script = td_path / "bom_script.py"
            bom_script.write_bytes(b"\xef\xbb\xbfx = 1\n")
            with self.assertRaises(SyntaxError) as ctx:
                cpun.check_file_undefined_names(bom_script)
            self.assertIn("U+FEFF", str(ctx.exception))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                exit_code = cpun.main(["--root", str(td_path), "bom_script.py"])
            self.assertEqual(exit_code, 1)
            self.assertIn("U+FEFF", stderr.getvalue())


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

    def test_fails_closed_on_strict_json_f01_violations(self) -> None:
        """Falha fechado para violações JSON estritas AACA/F0.1 em load_release_policy_metadata."""
        base = json.loads((ROOT / grp.METADATA_REL).read_text(encoding="utf-8"))
        base_body = json.dumps(base)[1:-1]
        invalid_payloads = {
            "duplicate_key": f'{{{base_body}, "image_digest": "{base["image_digest"]}"}}',
            "nfc_collision": f'{{{base_body}, "caf\\u00e9": 1, "cafe\\u0301": 2}}',
            "nan_constant": f'{{{base_body}, "score": NaN}}',
            "infinity_constant": f'{{{base_body}, "score": Infinity}}',
            "neg_infinity_constant": f'{{{base_body}, "score": -Infinity}}',
            "isolated_surrogate": f'{{{base_body}, "note": "\\ud800"}}',
            "non_object_root": "[]",
        }
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for label, raw_json in invalid_payloads.items():
                with self.subTest(case=label):
                    meta_path = td_path / f"{label}.json"
                    meta_path.write_text(raw_json, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        grp.load_release_policy_metadata(meta_path)

    def test_fails_closed_on_single_repeated_hex_char_digest(self) -> None:
        """Falha fechado quando image_digest é composto por caractere hexadecimal único repetido."""
        base = json.loads((ROOT / grp.METADATA_REL).read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for hex_char in ("0", "a", "f"):
                with self.subTest(hex_char=hex_char):
                    bad = dict(base)
                    bad["image_digest"] = f"sha256:{hex_char * 64}"
                    meta_path = td_path / f"repeated_{hex_char}.json"
                    meta_path.write_text(json.dumps(bad), encoding="utf-8")
                    with self.assertRaises(ValueError) as ctx:
                        grp.load_release_policy_metadata(meta_path)
                    self.assertIn("repeated hexadecimal character", str(ctx.exception))

                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr):
                        exit_code = grp.main(
                            ["--check", "--root", str(ROOT), "--metadata", str(meta_path)]
                        )
                    self.assertEqual(exit_code, 1)
                    self.assertIn("repeated hexadecimal character", stderr.getvalue())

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
        "scripts/check_eu_ai_act_gpai.py",
        "scripts/check_release_gates.py",
        "scripts/check_architecture_registry.py",
        "scripts/check_python_undefined_names.py",
        "scripts/sync_constitutional_invariants.py",
        "scripts/check_ci_ignored_tests.py",
        "scripts/check_nist_ai_rmf_matrix.py",
        "scripts/rust_db_t_aggregator.py",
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
            [sys.executable, str(ROOT / "scripts/check_eu_ai_act_gpai.py"), "--check"],
            [sys.executable, str(ROOT / "scripts/check_release_gates.py"), "--check"],
            [sys.executable, str(ROOT / "scripts/sync_constitutional_invariants.py"), "--check"],
            [sys.executable, str(ROOT / "scripts/check_ci_ignored_tests.py")],
            [sys.executable, str(ROOT / "scripts/check_nist_ai_rmf_matrix.py")],
            [sys.executable, str(ROOT / "scripts/rust_db_t_aggregator.py"), "--validate-only"],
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


class EuAiActGpaiComplianceTests(unittest.TestCase):
    """Testes de contrato, consumidor e casos negativos fail-closed do pacote EU AI Act GPAI."""

    def test_schema_contract_declares_required_art53_and_art55_sections(self) -> None:
        self.assertEqual(ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION, "arkhe.eu-ai-act.gpai-compliance.v1")
        required = set(ceag.EU_AI_ACT_GPAI_SCHEMA["required"])
        self.assertTrue(
            {
                "art_53_1_a_b_technical_dossier",
                "art_53_1_c_d_training_data_and_copyright",
                "art_55_systemic_risk_mitigation",
                "governance_integration",
            }.issubset(required)
        )
        self.assertIn("compute_budget_flops", ceag.REQUIRED_ART_53_1_A_B_FIELDS)
        self.assertIn("tdm_opt_out_policy", ceag.REQUIRED_ART_53_1_C_D_FIELDS)
        self.assertIn("f1_sha256_manifests", ceag.REQUIRED_ART_53_1_C_D_FIELDS)
        self.assertIn("lgpd_m6_retention", ceag.REQUIRED_ART_53_1_C_D_FIELDS)
        for field in (
            "trace_l0_l5",
            "action_gate_g0_g6",
            "ring_0_6",
            "mitre_atlas_redteam",
            "incident_response",
        ):
            self.assertIn(field, ceag.REQUIRED_ART_55_FIELDS)

    def test_real_eu_ai_act_gpai_package_passes_validator_and_cli_json(self) -> None:
        violations, summary = ceag.validate_package_file(
            Path(ceag.DEFAULT_PACKAGE_REL),
            repo_root=ROOT,
        )
        self.assertEqual(
            violations,
            [],
            msg=f"Pacote EU AI Act GPAI real falhou na validação: {violations}",
        )
        self.assertGreater(summary["checked_paths"], 10)

        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_eu_ai_act_gpai.py"), "--check", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["violation_count"], 0)
        self.assertGreater(report["checked_paths"], 10)

    def test_fails_closed_when_required_field_or_artifact_path_is_removed_or_corrupted(
        self,
    ) -> None:
        package_path = ROOT / ceag.DEFAULT_PACKAGE_REL
        self.assertTrue(package_path.is_file(), msg=f"Pacote ausente: {package_path}")
        base_payload = json.loads(package_path.read_text(encoding="utf-8"))

        # 1. Remoção de campo obrigatório (Art. 53(1)(a)/(b) compute_budget_flops)
        missing_field = json.loads(json.dumps(base_payload))
        missing_field["art_53_1_a_b_technical_dossier"].pop("compute_budget_flops")
        v_missing = ceag.validate_package_structure(missing_field, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_MISSING_REQUIRED_FIELD and "compute_budget_flops" in v.field
                for v in v_missing
            ),
            msg=v_missing,
        )

        # 2. Remoção de seção obrigatória de Art. 55 (mitre_atlas_redteam)
        missing_art55 = json.loads(json.dumps(base_payload))
        missing_art55["art_55_systemic_risk_mitigation"].pop("mitre_atlas_redteam")
        v_art55 = ceag.validate_package_structure(missing_art55, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_MISSING_REQUIRED_FIELD and "mitre_atlas_redteam" in v.field
                for v in v_art55
            ),
            msg=v_art55,
        )

        # 3. Caminho de artefato corrompido / inexistente
        broken_path = json.loads(json.dumps(base_payload))
        broken_path["art_53_1_c_d_training_data_and_copyright"]["artifacts"][0] = (
            "docs/compliance/NON_EXISTENT_ARTIFACT.json"
        )
        v_broken = ceag.validate_package_structure(broken_path, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_REFERENCED_PATH_MISSING
                and v.path == "docs/compliance/NON_EXISTENT_ARTIFACT.json"
                for v in v_broken
            ),
            msg=v_broken,
        )

        # 4. Tentativa de path traversal bloqueada fail-closed
        traversal = json.loads(json.dumps(base_payload))
        traversal["art_55_systemic_risk_mitigation"]["scripts"][0] = "../etc/passwd"
        v_trav = ceag.validate_package_structure(traversal, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_PATH_TRAVERSAL for v in v_trav),
            msg=v_trav,
        )

        # 5. Arquivo ausente e JSON corrompido via CLI/file API
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            v_absent, _ = ceag.validate_package_file(td_path / "absent.json", repo_root=ROOT)
            self.assertEqual([v.code for v in v_absent], [ceag.ERR_PACKAGE_MISSING])

            bad_json = td_path / "corrupt.json"
            bad_json.write_text("{not-valid-json", encoding="utf-8")
            v_bad_json, _ = ceag.validate_package_file(bad_json, repo_root=ROOT)
            self.assertEqual([v.code for v in v_bad_json], [ceag.ERR_INVALID_JSON])

    def test_gpai_promotion_rejects_missing_consent_legal_basis_or_datacard(self) -> None:
        """Teste consumidor fail-closed: checker EU AI Act GPAI exige proveniência completa e VersionedDataCard."""
        self.assertIn("training_data_provenance_records", ceag.REQUIRED_ART_53_1_C_D_FIELDS)
        self.assertIn("versioned_data_card", ceag.REQUIRED_ART_53_1_C_D_FIELDS)
        self.assertTrue(hasattr(ceag, "TrainingDataProvenanceRecord"))
        self.assertTrue(hasattr(ceag, "VersionedDataCard"))

        package_path = ROOT / ceag.DEFAULT_PACKAGE_REL
        base_payload = json.loads(package_path.read_text(encoding="utf-8"))

        # 1. Remoção de training_data_provenance_records -> falha fechado
        no_prov = json.loads(json.dumps(base_payload))
        no_prov["art_53_1_c_d_training_data_and_copyright"].pop(
            "training_data_provenance_records", None
        )
        v_no_prov = ceag.validate_package_structure(no_prov, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code
                in {ceag.ERR_MISSING_REQUIRED_FIELD, ceag.ERR_MISSING_TRAINING_DATA_PROVENANCE}
                and "training_data_provenance_records" in v.field
                for v in v_no_prov
            ),
            msg=v_no_prov,
        )

        # 2. consent_status ausente ou revogado -> falha fechado
        bad_consent = json.loads(json.dumps(base_payload))
        bad_consent["art_53_1_c_d_training_data_and_copyright"][
            "training_data_provenance_records"
        ] = [
            {
                "source": "arkhe-curated/pt-br-tech-code-v1",
                "license": "Apache-2.0",
                "consent_status": "OPT_OUT",
                "copyright_legal_basis": "EXPLICIT_LICENSE_GRANT",
                "contamination_flags": [],
                "benchmark_overlap_impact": "NONE",
            }
        ]
        v_consent = ceag.validate_package_structure(bad_consent, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_INVALID_CONSENT_STATUS for v in v_consent),
            msg=v_consent,
        )

        # 3. copyright_legal_basis ausente ou inválida -> falha fechado
        bad_basis = json.loads(json.dumps(base_payload))
        bad_basis["art_53_1_c_d_training_data_and_copyright"][
            "training_data_provenance_records"
        ] = [
            {
                "source": "arkhe-curated/pt-br-tech-code-v1",
                "license": "Apache-2.0",
                "consent_status": "OPEN_LICENSE_VERIFIED",
                "copyright_legal_basis": "",
                "contamination_flags": [],
                "benchmark_overlap_impact": "NONE",
            }
        ]
        v_basis = ceag.validate_package_structure(bad_basis, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_INVALID_COPYRIGHT_LEGAL_BASIS for v in v_basis),
            msg=v_basis,
        )

        # 4. contamination_flags preenchida -> falha fechado
        contaminated = json.loads(json.dumps(base_payload))
        contaminated["art_53_1_c_d_training_data_and_copyright"][
            "training_data_provenance_records"
        ] = [
            {
                "source": "arkhe-curated/pt-br-tech-code-v1",
                "license": "Apache-2.0",
                "consent_status": "OPEN_LICENSE_VERIFIED",
                "copyright_legal_basis": "EXPLICIT_LICENSE_GRANT",
                "contamination_flags": ["f2_overlap_flag"],
                "benchmark_overlap_impact": "NONE",
            }
        ]
        v_contam = ceag.validate_package_structure(contaminated, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_CONTAMINATION_FLAGGED for v in v_contam),
            msg=v_contam,
        )

        # 5. Remoção de versioned_data_card ou hash nulo -> falha fechado
        no_card = json.loads(json.dumps(base_payload))
        no_card["art_53_1_c_d_training_data_and_copyright"].pop("versioned_data_card", None)
        v_no_card = ceag.validate_package_structure(no_card, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code in {ceag.ERR_MISSING_REQUIRED_FIELD, ceag.ERR_MISSING_VERSIONED_DATA_CARD}
                and "versioned_data_card" in v.field
                for v in v_no_card
            ),
            msg=v_no_card,
        )

        bad_card = json.loads(json.dumps(base_payload))
        bad_card["art_53_1_c_d_training_data_and_copyright"]["versioned_data_card"] = {
            "version": "1.0.0",
            "hash": "0" * 64,
            "changelog": [],
        }
        v_bad_card = ceag.validate_package_structure(bad_card, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_INVALID_VERSIONED_DATA_CARD for v in v_bad_card),
            msg=v_bad_card,
        )

    def test_schema_contract_declares_provenance_record_and_versioned_data_card(self) -> None:
        self.assertIn("consent_status", ceag.REQUIRED_TRAINING_DATA_PROVENANCE_FIELDS)
        self.assertIn("version", ceag.REQUIRED_VERSIONED_DATA_CARD_FIELDS)
        self.assertIn("provenance_record_ids", ceag.REQUIRED_VERSIONED_DATA_CARD_FIELDS)
        self.assertTrue(ceag.ALLOWED_CONSENT_STATUSES)
        self.assertEqual(
            ceag.TRAINING_DATA_PROVENANCE_RECORD_SCHEMA["title"],
            "TrainingDataProvenanceRecord",
        )
        self.assertEqual(
            ceag.VERSIONED_DATA_CARD_SCHEMA["title"],
            "VersionedDataCard",
        )
        art53_cd_schema = ceag.EU_AI_ACT_GPAI_SCHEMA["properties"][
            "art_53_1_c_d_training_data_and_copyright"
        ]
        self.assertIn("training_data_provenance_records", art53_cd_schema["required"])
        self.assertIn("versioned_data_card", art53_cd_schema["required"])
        self.assertIn("versioned_data_cards", art53_cd_schema["required"])

        # Garante que experiment_contract.py também expõe os contratos F1/GPAI.
        experiment_contract_src = (
            ROOT / "cognition" / "arkhe-runtime" / "arkhe_runtime" / "experiment_contract.py"
        ).read_text(encoding="utf-8")
        self.assertIn("TrainingDataProvenanceRecord", experiment_contract_src)
        self.assertIn("VersionedDataCard", experiment_contract_src)

    def test_fails_closed_when_consent_status_or_versioned_data_card_is_missing_or_invalid(
        self,
    ) -> None:
        package_path = ROOT / ceag.DEFAULT_PACKAGE_REL
        base_payload = json.loads(package_path.read_text(encoding="utf-8"))

        # 1. Ausência de consent_status no TrainingDataProvenanceRecord deve falhar fechado (API + CLI)
        missing_consent = json.loads(json.dumps(base_payload))
        art53_cd = missing_consent["art_53_1_c_d_training_data_and_copyright"]
        records = art53_cd.get("training_data_provenance_records")
        self.assertIsInstance(records, list)
        self.assertGreaterEqual(len(records), 1)
        records[0].pop("consent_status", None)

        v_missing_consent = ceag.validate_package_structure(missing_consent, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_MISSING_CONSENT_STATUS and "consent_status" in v.field
                for v in v_missing_consent
            ),
            msg=v_missing_consent,
        )

        with tempfile.TemporaryDirectory() as td:
            pkg_missing_consent = Path(td) / "missing_consent.json"
            pkg_missing_consent.write_text(json.dumps(missing_consent), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_eu_ai_act_gpai.py"),
                    "--check",
                    "--package",
                    str(pkg_missing_consent),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stdout)
            self.assertIn(ceag.ERR_MISSING_CONSENT_STATUS, proc.stderr)

        # 2. consent_status inválido ou não reconhecido deve falhar fechado
        invalid_consent = json.loads(json.dumps(base_payload))
        invalid_consent["art_53_1_c_d_training_data_and_copyright"][
            "training_data_provenance_records"
        ][0]["consent_status"] = "UNVERIFIED_UNKNOWN"
        v_invalid_consent = ceag.validate_package_structure(invalid_consent, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_INVALID_CONSENT_STATUS and "consent_status" in v.field
                for v in v_invalid_consent
            ),
            msg=v_invalid_consent,
        )

        # 3. Ausência de VersionedDataCard (chave removida ou lista vazia) deve falhar fechado (API + CLI)
        missing_card = json.loads(json.dumps(base_payload))
        missing_card["art_53_1_c_d_training_data_and_copyright"].pop("versioned_data_cards", None)
        v_missing_card = ceag.validate_package_structure(missing_card, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_MISSING_DATA_CARD for v in v_missing_card),
            msg=v_missing_card,
        )

        empty_cards = json.loads(json.dumps(base_payload))
        empty_cards["art_53_1_c_d_training_data_and_copyright"]["versioned_data_cards"] = []
        v_empty_cards = ceag.validate_package_structure(empty_cards, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_MISSING_DATA_CARD for v in v_empty_cards),
            msg=v_empty_cards,
        )

        with tempfile.TemporaryDirectory() as td:
            pkg_missing_card = Path(td) / "missing_card.json"
            pkg_missing_card.write_text(json.dumps(missing_card), encoding="utf-8")
            proc_card = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check_eu_ai_act_gpai.py"),
                    "--check",
                    "--package",
                    str(pkg_missing_card),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_card.returncode, 1, msg=proc_card.stdout)
            self.assertIn(ceag.ERR_MISSING_DATA_CARD, proc_card.stderr)

        # 4. VersionedDataCard referenciando provenance_record_id inexistente deve falhar fechado
        dangling_ref = json.loads(json.dumps(base_payload))
        dangling_ref["art_53_1_c_d_training_data_and_copyright"]["versioned_data_cards"][0][
            "provenance_record_ids"
        ] = ["tdpr-inexistente-999"]
        v_dangling = ceag.validate_package_structure(dangling_ref, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_PROVENANCE_DATA_CARD_MISMATCH for v in v_dangling),
            msg=v_dangling,
        )

        # 5. SemVer inválido, tdm_opt_out_checked=False e pii_redaction_applied=False devem falhar fechado
        bad_flags = json.loads(json.dumps(base_payload))
        bad_flags["art_53_1_c_d_training_data_and_copyright"]["training_data_provenance_records"][
            0
        ]["tdm_opt_out_checked"] = False
        bad_flags["art_53_1_c_d_training_data_and_copyright"]["versioned_data_cards"][0][
            "version"
        ] = "v1-beta"
        bad_flags["art_53_1_c_d_training_data_and_copyright"]["versioned_data_cards"][0][
            "pii_redaction_applied"
        ] = False
        v_bad_flags = ceag.validate_package_structure(bad_flags, repo_root=ROOT)
        bad_fields = {v.field for v in v_bad_flags}
        self.assertTrue(
            any("tdm_opt_out_checked" in f for f in bad_fields),
            msg=v_bad_flags,
        )
        self.assertTrue(
            any("version" in f for f in bad_fields),
            msg=v_bad_flags,
        )
        self.assertTrue(
            any("pii_redaction_applied" in f for f in bad_fields),
            msg=v_bad_flags,
        )

    def test_validate_package_file_rejects_duplicate_keys_nfc_collisions_and_non_finite_constants(
        self,
    ) -> None:
        """Teste consumidor fail-closed (F0.1): validate_package_file rejeita duplicata, NFC/NFD e NaN/Infinity."""
        self.assertTrue(callable(getattr(ceag, "_strict_json_loads_gpai", None)))
        package_raw = (ROOT / ceag.DEFAULT_PACKAGE_REL).read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. Chave duplicada de topo (schema_version) -> rejeitada fail-closed
            dup_schema_raw = package_raw.replace(
                f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}"',
                (
                    '"schema_version": "arkhe.eu-ai-act.gpai-compliance.v0", '
                    f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}"'
                ),
                1,
            )
            self.assertNotEqual(dup_schema_raw, package_raw)
            dup_schema_file = td_path / "dup_schema.json"
            dup_schema_file.write_text(dup_schema_raw, encoding="utf-8")
            v_dup_schema, _ = ceag.validate_package_file(dup_schema_file, repo_root=ROOT)
            self.assertEqual([v.code for v in v_dup_schema], [ceag.ERR_JSON_DUPLICATE_KEY])

            # 2. Chave duplicada crítica aninhada (tdm_opt_out_checked: false seguido de true)
            dup_tdm_raw = package_raw.replace(
                '"tdm_opt_out_checked": true',
                '"tdm_opt_out_checked": false, "tdm_opt_out_checked": true',
                1,
            )
            self.assertNotEqual(dup_tdm_raw, package_raw)
            dup_tdm_file = td_path / "dup_tdm.json"
            dup_tdm_file.write_text(dup_tdm_raw, encoding="utf-8")
            v_dup_tdm, _ = ceag.validate_package_file(dup_tdm_file, repo_root=ROOT)
            self.assertEqual([v.code for v in v_dup_tdm], [ceag.ERR_JSON_DUPLICATE_KEY])

            # 3. Colisão Unicode NFC vs NFD ("caf\u00e9" vs "cafe\u0301")
            nfc_raw = package_raw.replace(
                f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}"',
                (
                    f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}", '
                    '"caf\\u00e9": 1, "cafe\\u0301": 2'
                ),
                1,
            )
            nfc_file = td_path / "nfc_collision.json"
            nfc_file.write_text(nfc_raw, encoding="utf-8")
            v_nfc, _ = ceag.validate_package_file(nfc_file, repo_root=ROOT)
            self.assertEqual([v.code for v in v_nfc], [ceag.ERR_JSON_NFC_KEY_COLLISION])

            # 4. Constantes numéricas não finitas (NaN, Infinity, -Infinity)
            for token in ("NaN", "Infinity", "-Infinity"):
                nf_raw = package_raw.replace(
                    f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}"',
                    (
                        f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}", '
                        f'"_non_finite_probe": {token}'
                    ),
                    1,
                )
                nf_file = td_path / f"non_finite_{token.replace('-', 'neg_')}.json"
                nf_file.write_text(nf_raw, encoding="utf-8")
                v_nf, _ = ceag.validate_package_file(nf_file, repo_root=ROOT)
                self.assertEqual(
                    [v.code for v in v_nf],
                    [ceag.ERR_JSON_NON_FINITE_CONSTANT],
                    msg=f"Esperava rejeição fail-closed para {token}: {v_nf}",
                )

    def test_validate_package_file_rejects_float_overflow_and_decoded_surrogates(self) -> None:
        """Teste consumidor fail-first (F0.1): validate_package_file delega ao helper compartilhado e rejeita 1e309 e surrogates."""
        package_raw = (ROOT / ceag.DEFAULT_PACKAGE_REL).read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. Overflow IEEE-754 (1e309, -1e309) -> ERR_JSON_NON_FINITE_CONSTANT
            for literal in ("1e309", "-1e309"):
                overflow_raw = package_raw.replace(
                    f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}"',
                    (
                        f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}", '
                        f'"_overflow_probe": {literal}'
                    ),
                    1,
                )
                overflow_file = td_path / f"overflow_{literal.replace('-', 'neg_')}.json"
                overflow_file.write_text(overflow_raw, encoding="utf-8")
                violations, _ = ceag.validate_package_file(overflow_file, repo_root=ROOT)
                self.assertEqual(
                    [v.code for v in violations],
                    [ceag.ERR_JSON_NON_FINITE_CONSTANT],
                    msg=f"Esperava rejeição fail-closed para {literal}: {violations}",
                )

            # 2. Surrogate isolado via escape JSON (\\ud800) -> ERR_INVALID_JSON
            surrogate_raw = package_raw.replace(
                f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}"',
                (
                    f'"schema_version": "{ceag.EU_AI_ACT_GPAI_SCHEMA_VERSION}", '
                    '"_surrogate_probe": "\\ud800"'
                ),
                1,
            )
            surrogate_file = td_path / "surrogate_value.json"
            surrogate_file.write_text(surrogate_raw, encoding="utf-8")
            v_surrogate, _ = ceag.validate_package_file(surrogate_file, repo_root=ROOT)
            self.assertEqual(
                [v.code for v in v_surrogate],
                [ceag.ERR_INVALID_JSON],
                msg=f"Esperava rejeição fail-closed para surrogate decodificado: {v_surrogate}",
            )

    def test_fails_closed_when_provider_deployer_boundary_or_serious_incident_notification_missing(
        self,
    ) -> None:
        """Teste consumidor fail-closed (G-03 / G-06): exige fronteira provider/deployer e notificação de incidentes graves."""
        self.assertIn("provider_deployer_boundary", ceag.REQUIRED_ART_53_1_A_B_FIELDS)
        self.assertIn("downstream_information_package", ceag.REQUIRED_ART_53_1_A_B_FIELDS)
        self.assertIn("serious_incident_notification", ceag.REQUIRED_ART_55_FIELDS)
        self.assertIn("reference_docs", ceag.REQUIRED_PROVIDER_DEPLOYER_BOUNDARY_FIELDS)
        self.assertIn("runbook_path", ceag.REQUIRED_SERIOUS_INCIDENT_NOTIFICATION_FIELDS)
        self.assertIn("runbook_section", ceag.REQUIRED_SERIOUS_INCIDENT_NOTIFICATION_FIELDS)
        self.assertIn("drill_test_paths", ceag.REQUIRED_SERIOUS_INCIDENT_NOTIFICATION_FIELDS)

        art53_ab_schema = ceag.EU_AI_ACT_GPAI_SCHEMA["properties"]["art_53_1_a_b_technical_dossier"]
        art55_schema = ceag.EU_AI_ACT_GPAI_SCHEMA["properties"]["art_55_systemic_risk_mitigation"]
        self.assertIn("provider_deployer_boundary", art53_ab_schema["required"])
        self.assertIn("downstream_information_package", art53_ab_schema["required"])
        self.assertIn("serious_incident_notification", art55_schema["required"])

        package_path = ROOT / ceag.DEFAULT_PACKAGE_REL
        base_payload = json.loads(package_path.read_text(encoding="utf-8"))

        # Pacote base real deve conter os novos blocos válidos e passar sem violações
        self.assertEqual(
            ceag.validate_package_structure(base_payload, repo_root=ROOT),
            [],
            msg="Pacote base real deve satisfazer os controles G-03 e G-06.",
        )

        # 1. Remoção de provider_deployer_boundary (G-03 / Art. 53(1)(b)) -> falha fechado
        no_boundary = json.loads(json.dumps(base_payload))
        no_boundary["art_53_1_a_b_technical_dossier"].pop("provider_deployer_boundary", None)
        v_no_boundary = ceag.validate_package_structure(no_boundary, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_MISSING_REQUIRED_FIELD
                and "provider_deployer_boundary" in v.field
                for v in v_no_boundary
            ),
            msg=v_no_boundary,
        )
        self.assertTrue(
            any(v.code == ceag.ERR_MISSING_PROVIDER_DEPLOYER_BOUNDARY for v in v_no_boundary),
            msg=v_no_boundary,
        )

        # 2. Remoção de subcampos obrigatórios e listas vazias/reference_docs inexistente em provider_deployer_boundary -> falha fechado
        for sub_key in ("provider_responsibilities", "deployer_responsibilities"):
            missing_sub = json.loads(json.dumps(base_payload))
            missing_sub["art_53_1_a_b_technical_dossier"]["provider_deployer_boundary"].pop(
                sub_key, None
            )
            v_sub = ceag.validate_package_structure(missing_sub, repo_root=ROOT)
            self.assertTrue(
                any(
                    v.code == ceag.ERR_MISSING_REQUIRED_FIELD and sub_key in v.field for v in v_sub
                ),
                msg=f"Esperava falha para ausência de {sub_key}: {v_sub}",
            )

        bad_boundary = json.loads(json.dumps(base_payload))
        bad_boundary["art_53_1_a_b_technical_dossier"]["provider_deployer_boundary"][
            "deployer_responsibilities"
        ] = []
        bad_boundary["art_53_1_a_b_technical_dossier"]["provider_deployer_boundary"][
            "reference_docs"
        ] = ["docs/NAO_EXISTE_G03.md"]
        v_bad_boundary = ceag.validate_package_structure(bad_boundary, repo_root=ROOT)
        self.assertTrue(
            any(v.code == ceag.ERR_INVALID_PROVIDER_DEPLOYER_BOUNDARY for v in v_bad_boundary),
            msg=v_bad_boundary,
        )
        self.assertTrue(
            any(v.code == ceag.ERR_REFERENCED_PATH_MISSING for v in v_bad_boundary),
            msg=v_bad_boundary,
        )

        # 3. Remoção de downstream_information_package ou seus subcampos / caminho inexistente -> falha fechado
        no_downstream = json.loads(json.dumps(base_payload))
        no_downstream["art_53_1_a_b_technical_dossier"].pop("downstream_information_package", None)
        v_no_downstream = ceag.validate_package_structure(no_downstream, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_MISSING_REQUIRED_FIELD
                and "downstream_information_package" in v.field
                for v in v_no_downstream
            ),
            msg=v_no_downstream,
        )

        for sub_key in ("downstream_handoff_artifacts", "update_notification_channel"):
            missing_sub = json.loads(json.dumps(base_payload))
            missing_sub["art_53_1_a_b_technical_dossier"]["downstream_information_package"].pop(
                sub_key, None
            )
            v_sub = ceag.validate_package_structure(missing_sub, repo_root=ROOT)
            self.assertTrue(
                any(
                    v.code == ceag.ERR_MISSING_REQUIRED_FIELD and sub_key in v.field for v in v_sub
                ),
                msg=f"Esperava falha para ausência de {sub_key}: {v_sub}",
            )

        broken_handoff = json.loads(json.dumps(base_payload))
        broken_handoff["art_53_1_a_b_technical_dossier"]["downstream_information_package"][
            "downstream_handoff_artifacts"
        ] = ["docs/compliance/NON_EXISTENT_HANDOFF.md"]
        v_broken_handoff = ceag.validate_package_structure(broken_handoff, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_REFERENCED_PATH_MISSING
                and v.path == "docs/compliance/NON_EXISTENT_HANDOFF.md"
                for v in v_broken_handoff
            ),
            msg=v_broken_handoff,
        )

        # 4. Remoção de serious_incident_notification (G-06 / Art. 55(1)(c)) -> falha fechado
        no_incident_notif = json.loads(json.dumps(base_payload))
        no_incident_notif["art_55_systemic_risk_mitigation"].pop(
            "serious_incident_notification", None
        )
        v_no_notif = ceag.validate_package_structure(no_incident_notif, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_MISSING_REQUIRED_FIELD
                and "serious_incident_notification" in v.field
                for v in v_no_notif
            ),
            msg=v_no_notif,
        )
        self.assertTrue(
            any(v.code == ceag.ERR_MISSING_SERIOUS_INCIDENT_NOTIFICATION for v in v_no_notif),
            msg=v_no_notif,
        )

        # 5. Remoção de subcampos obrigatórios em serious_incident_notification -> falha fechado
        for sub_key in (
            "severity_criteria",
            "notification_sla_hours",
            "authority_channel",
            "downstream_notification_procedure",
            "last_verified_drill_ref",
        ):
            missing_sub = json.loads(json.dumps(base_payload))
            missing_sub["art_55_systemic_risk_mitigation"]["serious_incident_notification"].pop(
                sub_key, None
            )
            v_sub = ceag.validate_package_structure(missing_sub, repo_root=ROOT)
            self.assertTrue(
                any(
                    v.code == ceag.ERR_MISSING_REQUIRED_FIELD and sub_key in v.field for v in v_sub
                ),
                msg=f"Esperava falha para ausência de {sub_key}: {v_sub}",
            )

        # 6. notification_sla_hours inválido (0, negativo, bool, float, string) -> falha fechado
        for bad_sla in (0, -24, True, 24.5, "24"):
            bad_sla_payload = json.loads(json.dumps(base_payload))
            bad_sla_payload["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
                "notification_sla_hours"
            ] = bad_sla
            v_sla = ceag.validate_package_structure(bad_sla_payload, repo_root=ROOT)
            self.assertTrue(
                any(
                    v.code == ceag.ERR_INVALID_FIELD_VALUE and "notification_sla_hours" in v.field
                    for v in v_sla
                ),
                msg=f"Esperava rejeição fail-closed para notification_sla_hours={bad_sla!r}: {v_sla}",
            )

        # 7. Seção inexistente no runbook, SLA acima do teto e drill_test_paths vazio -> falha fechado
        bad_notif = json.loads(json.dumps(base_payload))
        bad_notif["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
            "notification_sla_hours"
        ] = 999
        bad_notif["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
            "runbook_section"
        ] = "Seção Inexistente No Runbook"
        bad_notif["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
            "drill_test_paths"
        ] = []
        v_bad_notif = ceag.validate_package_structure(bad_notif, repo_root=ROOT)
        codes_bad_notif = {v.code for v in v_bad_notif}
        self.assertIn(ceag.ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION, codes_bad_notif)
        self.assertIn(ceag.ERR_RUNBOOK_SECTION_MISSING, codes_bad_notif)
        self.assertIn(ceag.ERR_EMPTY_REFERENCE_LIST, codes_bad_notif)

        # 8. last_verified_drill_ref com âncora inexistente ou arquivo inexistente -> falha fechado
        bad_anchor = json.loads(json.dumps(base_payload))
        bad_anchor["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
            "last_verified_drill_ref"
        ] = "ops/runbooks/ir-playbooks.md#secao-inexistente-g06"
        v_anchor = ceag.validate_package_structure(bad_anchor, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_INVALID_FIELD_VALUE and "last_verified_drill_ref" in v.field
                for v in v_anchor
            ),
            msg=v_anchor,
        )

        bad_drill_file = json.loads(json.dumps(base_payload))
        bad_drill_file["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
            "last_verified_drill_ref"
        ] = "ops/runbooks/NON_EXISTENT_DRILL.md"
        v_drill_file = ceag.validate_package_structure(bad_drill_file, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_REFERENCED_PATH_MISSING
                and v.path == "ops/runbooks/NON_EXISTENT_DRILL.md"
                for v in v_drill_file
            ),
            msg=v_drill_file,
        )

    def test_fails_closed_when_drill_test_paths_lack_executable_pb_ir_08_coverage(self) -> None:
        """Teste consumidor fail-closed (PB-IR-08): rejeita drill_test_paths sem símbolo executável pb_ir_08."""
        package_path = ROOT / ceag.DEFAULT_PACKAGE_REL
        base_payload = json.loads(package_path.read_text(encoding="utf-8"))

        # Pacote real preserva disciplina epistêmica e passa com cobertura executável PB-IR-08
        self.assertIs(base_payload["epistemic_scope"]["legal_certification_claimed"], False)
        self.assertEqual(base_payload["epistemic_scope"]["status"], "TECHNICAL_EVIDENCE_ONLY")
        self.assertEqual(ceag.validate_package_structure(base_payload, repo_root=ROOT), [])

        # 1. drill_test_paths apontando apenas para arquivo existente sem símbolo pb_ir_08 -> falha fechado
        no_pb08_drills = json.loads(json.dumps(base_payload))
        no_pb08_drills["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
            "drill_test_paths"
        ] = ["scripts/security_recovery_drill.py"]
        v_no_pb08 = ceag.validate_package_structure(no_pb08_drills, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_PB_IR_08_EXECUTABLE_EVIDENCE_MISSING
                and "drill_test_paths" in v.field
                for v in v_no_pb08
            ),
            msg=v_no_pb08,
        )

        # 2. executable_drill_refs sem símbolo executável pb_ir_08 -> falha fechado
        no_pb08_exec = json.loads(json.dumps(base_payload))
        no_pb08_exec["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
            "executable_drill_refs"
        ] = ["scripts/security_recovery_drill.py"]
        v_no_pb08_exec = ceag.validate_package_structure(no_pb08_exec, repo_root=ROOT)
        self.assertTrue(
            any(
                v.code == ceag.ERR_PB_IR_08_EXECUTABLE_EVIDENCE_MISSING
                and "executable_drill_refs" in v.field
                for v in v_no_pb08_exec
            ),
            msg=v_no_pb08_exec,
        )

        # 3. Arquivo Python apenas com comentário contendo 'pb_ir_08' (sem def executável) -> falha fechado
        with tempfile.TemporaryDirectory() as td:
            comment_only = Path(td) / "comment_only_drill.py"
            comment_only.write_text(
                "# pb_ir_08 serious_incident_notification apenas em comentário\nVALUE = 1\n",
                encoding="utf-8",
            )
            self.assertFalse(ceag._file_has_executable_pb_ir_08_coverage(comment_only))

            valid_exec = Path(td) / "valid_pb_ir_08_drill.py"
            valid_exec.write_text(
                "def test_pb_ir_08_packet() -> None:\n"
                "    marker = 'serious_incident_notification.json'\n"
                "    assert marker\n",
                encoding="utf-8",
            )
            self.assertTrue(ceag._file_has_executable_pb_ir_08_coverage(valid_exec))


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

    def test_fails_closed_on_whitespace_or_newline_in_local_artifacts_and_verification_tests(
        self,
    ) -> None:
        """Contrato fail-first: rejeita espaços nas extremidades ou \\n/\\r em local_artifacts e verification_tests."""
        base_payload = json.loads((ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8"))
        self.assertEqual(nist_rmf.validate_matrix_payload(base_payload, ROOT), [])

        valid_artifact = base_payload["nist_ai_rmf_1_0"]["Govern"][0]["local_artifacts"][0]
        valid_test = base_payload["nist_ai_rmf_1_0"]["Govern"][0]["verification_tests"][0]

        for field_key, valid_path in (
            ("local_artifacts", valid_artifact),
            ("verification_tests", valid_test),
        ):
            for label, bad_path in (
                ("leading_space", f" {valid_path}"),
                ("trailing_space", f"{valid_path} "),
                ("trailing_newline", f"{valid_path}\n"),
                ("trailing_cr", f"{valid_path}\r"),
            ):
                with self.subTest(field=field_key, case=label):
                    mutated = copy.deepcopy(base_payload)
                    mutated["nist_ai_rmf_1_0"]["Govern"][0][field_key][0] = bad_path
                    violations = nist_rmf.validate_matrix_payload(mutated, ROOT)
                    self.assertTrue(
                        any(
                            v.code == nist_rmf.ERR_MATRIX_SCHEMA_VIOLATION
                            and f".{field_key}[0]" in v.path
                            for v in violations
                        ),
                        msg=(
                            f"Esperava rejeição fail-closed ({nist_rmf.ERR_MATRIX_SCHEMA_VIOLATION}) "
                            f"para {field_key}={bad_path!r}: {violations}"
                        ),
                    )

    def test_validate_matrix_file_rejects_f01_strict_json_violations(self) -> None:
        """Teste consumidor fail-first (F0.1): validate_matrix_file rejeita duplicatas, NFC/NFD, NaN/Infinity/1e309/-1e309 e surrogates em chave/valor."""
        matrix_raw = (ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8")
        anchor = f'"schema_version": "{nist_rmf.SCHEMA_VERSION}"'
        self.assertIn(anchor, matrix_raw)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1a. Chave duplicada de topo (schema_version) -> NIST_MATRIX_JSON_DUPLICATE_KEY
            dup_top_raw = matrix_raw.replace(
                anchor,
                f'"schema_version": "0.0", {anchor}',
                1,
            )
            self.assertNotEqual(dup_top_raw, matrix_raw)
            dup_top_file = td_path / "dup_top.json"
            dup_top_file.write_text(dup_top_raw, encoding="utf-8")
            v_dup_top = nist_rmf.validate_matrix_file(dup_top_file, ROOT)
            self.assertEqual([v.code for v in v_dup_top], [nist_rmf.ERR_MATRIX_JSON_DUPLICATE_KEY])

            # 1b. Chave "status" duplicada -> NIST_MATRIX_JSON_DUPLICATE_KEY e exit code != 0
            dup_raw = matrix_raw.replace(
                anchor,
                f'{anchor}, "status": "PLANNED", "status": "IMPLEMENTED"',
                1,
            )
            self.assertNotEqual(dup_raw, matrix_raw)
            dup_file = td_path / "dup_status.json"
            dup_file.write_text(dup_raw, encoding="utf-8")
            v_dup = nist_rmf.validate_matrix_file(dup_file, ROOT)
            self.assertEqual(
                [v.code for v in v_dup],
                [nist_rmf.ERR_MATRIX_JSON_DUPLICATE_KEY],
                msg=f"Esperava rejeição fail-closed para chave 'status' duplicada: {v_dup}",
            )
            with contextlib.redirect_stderr(io.StringIO()):
                rc_dup = nist_rmf.main(["--root", str(ROOT), "--matrix", str(dup_file)])
            self.assertNotEqual(rc_dup, 0)

            # 1c. Chave duplicada crítica aninhada (control_status) -> rejeitada fail-closed
            dup_nested_raw = matrix_raw.replace(
                '"control_status": "IMPLEMENTED"',
                '"control_status": "PLANNED", "control_status": "IMPLEMENTED"',
                1,
            )
            self.assertNotEqual(dup_nested_raw, matrix_raw)
            dup_nested_file = td_path / "dup_nested.json"
            dup_nested_file.write_text(dup_nested_raw, encoding="utf-8")
            v_dup_nested = nist_rmf.validate_matrix_file(dup_nested_file, ROOT)
            self.assertEqual(
                [v.code for v in v_dup_nested],
                [nist_rmf.ERR_MATRIX_JSON_DUPLICATE_KEY],
            )

            # 2. Colisão Unicode NFC/NFD ("ref_e\u0301" vs "ref_\u00e9") -> NIST_MATRIX_JSON_NFC_KEY_COLLISION
            nfc_raw = matrix_raw.replace(
                anchor,
                f'{anchor}, "ref_e\\u0301": 1, "ref_\\u00e9": 2',
                1,
            )
            nfc_file = td_path / "nfc_collision.json"
            nfc_file.write_text(nfc_raw, encoding="utf-8")
            v_nfc = nist_rmf.validate_matrix_file(nfc_file, ROOT)
            self.assertEqual(
                [v.code for v in v_nfc],
                [nist_rmf.ERR_MATRIX_JSON_NFC_KEY_COLLISION],
                msg=f"Esperava rejeição fail-closed para colisão NFC/NFD: {v_nfc}",
            )
            with contextlib.redirect_stderr(io.StringIO()):
                rc_nfc = nist_rmf.main(["--root", str(ROOT), "--matrix", str(nfc_file)])
            self.assertNotEqual(rc_nfc, 0)

            # 3. Constantes não-finitas e overflow IEEE-754 -> NIST_MATRIX_JSON_NON_FINITE_CONSTANT
            for token in ("NaN", "Infinity", "-Infinity", "1e309", "-1e309"):
                nf_raw = matrix_raw.replace(
                    anchor,
                    f'{anchor}, "_non_finite_probe": {token}',
                    1,
                )
                nf_file = td_path / f"non_finite_{token.replace('-', 'neg_')}.json"
                nf_file.write_text(nf_raw, encoding="utf-8")
                v_nf = nist_rmf.validate_matrix_file(nf_file, ROOT)
                self.assertEqual(
                    [v.code for v in v_nf],
                    [nist_rmf.ERR_MATRIX_JSON_NON_FINITE_CONSTANT],
                    msg=f"Esperava rejeição fail-closed para {token}: {v_nf}",
                )
                with contextlib.redirect_stderr(io.StringIO()):
                    rc_nf = nist_rmf.main(["--root", str(ROOT), "--matrix", str(nf_file)])
                self.assertNotEqual(rc_nf, 0)

            # 4. Surrogates UTF-16 isolados em valor e em chave ("\ud800") -> NIST_MATRIX_INVALID_JSON e exit code != 0
            surrogate_val_raw = matrix_raw.replace(
                anchor,
                f'{anchor}, "_surrogate_value_probe": "\\ud800"',
                1,
            )
            surrogate_val_file = td_path / "surrogate_value.json"
            surrogate_val_file.write_text(surrogate_val_raw, encoding="utf-8")
            v_surrogate_val = nist_rmf.validate_matrix_file(surrogate_val_file, ROOT)
            self.assertEqual(
                [v.code for v in v_surrogate_val],
                [nist_rmf.ERR_MATRIX_INVALID_JSON],
                msg=f"Esperava rejeição fail-closed para surrogate em valor: {v_surrogate_val}",
            )
            with contextlib.redirect_stderr(io.StringIO()):
                rc_surrogate = nist_rmf.main(
                    ["--root", str(ROOT), "--matrix", str(surrogate_val_file)]
                )
            self.assertNotEqual(rc_surrogate, 0)

            surrogate_key_raw = matrix_raw.replace(
                anchor,
                f'{anchor}, "\\ud800": "surrogate_key"',
                1,
            )
            surrogate_key_file = td_path / "surrogate_key.json"
            surrogate_key_file.write_text(surrogate_key_raw, encoding="utf-8")
            v_surrogate_key = nist_rmf.validate_matrix_file(surrogate_key_file, ROOT)
            self.assertEqual(
                [v.code for v in v_surrogate_key],
                [nist_rmf.ERR_MATRIX_INVALID_JSON],
                msg=f"Esperava rejeição fail-closed para surrogate em chave: {v_surrogate_key}",
            )


class GovernanceCrossFrameworkParityTests(unittest.TestCase):
    """Testes de consistência cruzada entre NIST AI RMF 1.0 e EU AI Act GPAI (G-03 / G-06)."""

    def test_nist_and_eu_ai_act_share_provider_deployer_and_incident_refs(self) -> None:
        eu_pkg = json.loads((ROOT / ceag.DEFAULT_PACKAGE_REL).read_text(encoding="utf-8"))
        nist_matrix = json.loads((ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8"))

        govern_by_id = {
            entry["category_id"]: entry for entry in nist_matrix["nist_ai_rmf_1_0"]["Govern"]
        }
        manage_by_id = {
            entry["category_id"]: entry for entry in nist_matrix["nist_ai_rmf_1_0"]["Manage"]
        }
        govern_1 = govern_by_id["GOVERN 1"]
        manage_4 = manage_by_id["MANAGE 4"]
        genai_ir = nist_matrix["nist_ai_600_1_genai_profile"]["incident_response"]

        # G-03: fronteira provider/deployer (EU AI Act Art. 53(1)(b) <-> NIST GOVERN 1)
        boundary = eu_pkg["art_53_1_a_b_technical_dossier"].get("provider_deployer_boundary")
        self.assertIsInstance(
            boundary,
            dict,
            msg="provider_deployer_boundary ausente em eu-ai-act-gpai-package.json.",
        )
        assert isinstance(boundary, dict)
        boundary_docs = set(boundary.get("reference_docs", []))
        self.assertIn("docs/AI-SECURITY-CONTROLS.md", boundary_docs)
        govern_1_artifacts = set(govern_1["local_artifacts"])
        self.assertTrue(
            boundary_docs.issubset(govern_1_artifacts),
            msg=(
                f"GOVERN 1 deve espelhar todas as reference_docs de provider_deployer_boundary: "
                f"faltando {sorted(boundary_docs - govern_1_artifacts)}"
            ),
        )
        self.assertIn(ceag.DEFAULT_PACKAGE_REL, govern_1_artifacts)
        self.assertIn("scripts/check_eu_ai_act_gpai.py", govern_1_artifacts)
        self.assertIn("provider/deployer", govern_1["description"].lower())

        # G-06: notificação de incidentes graves (EU AI Act Art. 55(1)(c) <-> NIST MANAGE 4)
        notif = eu_pkg["art_55_systemic_risk_mitigation"].get("serious_incident_notification")
        self.assertIsInstance(
            notif,
            dict,
            msg="serious_incident_notification ausente em eu-ai-act-gpai-package.json.",
        )
        assert isinstance(notif, dict)
        runbook_path = notif.get("runbook_path")
        self.assertEqual(runbook_path, "ops/runbooks/ir-playbooks.md")
        self.assertIn(
            runbook_path,
            eu_pkg["art_55_systemic_risk_mitigation"]["incident_response"]["runbooks_and_controls"],
        )

        manage_4_artifacts = set(manage_4["local_artifacts"])
        manage_4_all_refs = manage_4_artifacts | set(manage_4["verification_tests"])
        self.assertIn(runbook_path, manage_4_artifacts)
        self.assertIn(runbook_path, set(genai_ir["local_artifacts"]))
        self.assertIn(ceag.DEFAULT_PACKAGE_REL, manage_4_artifacts)
        self.assertIn("scripts/check_eu_ai_act_gpai.py", manage_4_artifacts)
        self.assertIn("incidentes graves", manage_4["description"].lower())

        drill_paths = set(notif.get("drill_test_paths", []))
        self.assertTrue(drill_paths, msg="drill_test_paths não pode ser vazio.")
        self.assertTrue(
            drill_paths.issubset(manage_4_all_refs),
            msg=(
                f"MANAGE 4 deve espelhar todos os drill_test_paths de serious_incident_notification: "
                f"faltando {sorted(drill_paths - manage_4_all_refs)}"
            ),
        )

        # Fonte única ancorada em ops/runbooks/ir-playbooks.md com procedimento e ensaio
        ir_text = (ROOT / runbook_path).read_text(encoding="utf-8")
        self.assertIn(notif["runbook_section"], ir_text)
        self.assertIn("Art. 55(1)(c)", ir_text)
        self.assertIn("test_ir_tabletop_chaos.py", ir_text)
        self.assertIn("security_recovery_drill.py", ir_text)

    def test_gpai_sha256_validator_rejects_internal_whitespace_bypass(self) -> None:
        """is_non_degenerate_sha256_hex (SSOT) deve rejeitar espaços, tabs e newlines internos."""
        malformed_digests = (
            "aa" + (" " * 60) + "bb",
            "aa" + ("\t" * 60) + "bb",
            "aa" + ("\n" * 60) + "bb",
            "aa" + ("\r" * 60) + "bb",
        )
        for bad_digest in malformed_digests:
            with self.subTest(bad_digest=repr(bad_digest)):
                self.assertFalse(vfc.is_non_degenerate_sha256_hex(bad_digest))
        self.assertTrue(vfc.is_non_degenerate_sha256_hex("0123456789abcdef" * 4))

    def test_eu_ai_act_gpai_sha256_hex_rejects_whitespace_bypass(self) -> None:
        """Fail-closed: is_non_degenerate_sha256_hex rejeita espaços/tabs/newlines aceitos por bytes.fromhex."""
        self.assertTrue(vfc.is_non_degenerate_sha256_hex("0123456789abcdef" * 4))
        for bad_hex in (
            " " * 64,
            "a" * 30 + "  " + "b" * 32,
            "0" * 62 + "  ",
            "a" * 31 + "\t\n" + "b" * 31,
            "  " + "a" * 62,
        ):
            self.assertFalse(
                vfc.is_non_degenerate_sha256_hex(bad_hex),
                msg=f"is_non_degenerate_sha256_hex não deve aceitar whitespace em {bad_hex!r}",
            )

    def test_eu_ai_act_gpai_rejects_zero_sha256_and_whitespace_padded_fields(self) -> None:
        """Contrato fail-first: rejeita sha256 nulo/com whitespace e versões com whitespace/newline."""
        package_path = ROOT / ceag.DEFAULT_PACKAGE_REL
        base_payload = json.loads(package_path.read_text(encoding="utf-8"))
        self.assertEqual(ceag.validate_package_structure(base_payload, repo_root=ROOT), [])

        art53_cd = base_payload["art_53_1_c_d_training_data_and_copyright"]
        valid_sha = art53_cd["training_data_provenance_records"][0]["sha256"]
        valid_card_ver = art53_cd["versioned_data_card"]["version"]
        valid_cards_ver = art53_cd["versioned_data_cards"][0]["version"]

        # 1. training_data_provenance_records[0].sha256 == "0"*64 ou com whitespace/newline -> fail-closed
        for bad_sha in ("0" * 64, "  " + valid_sha + "\n", valid_sha + "\n"):
            with self.subTest(case="provenance_sha256", bad_sha=repr(bad_sha)):
                mutated = json.loads(json.dumps(base_payload))
                mutated["art_53_1_c_d_training_data_and_copyright"][
                    "training_data_provenance_records"
                ][0]["sha256"] = bad_sha
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_FIELD_VALUE
                        and v.field
                        == "art_53_1_c_d_training_data_and_copyright.training_data_provenance_records[0].sha256"
                        for v in violations
                    ),
                    msg=f"Esperava rejeição fail-closed para sha256={bad_sha!r}: {violations}",
                )

        # 2. versioned_data_card.version com whitespace/newline -> fail-closed
        for bad_ver in (" " + valid_card_ver + "\n", valid_card_ver + "\n"):
            with self.subTest(case="versioned_data_card_version", bad_ver=repr(bad_ver)):
                mutated = json.loads(json.dumps(base_payload))
                mutated["art_53_1_c_d_training_data_and_copyright"]["versioned_data_card"][
                    "version"
                ] = bad_ver
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_VERSIONED_DATA_CARD
                        and v.field
                        == "art_53_1_c_d_training_data_and_copyright.versioned_data_card.version"
                        for v in violations
                    ),
                    msg=(
                        f"Esperava rejeição fail-closed para versioned_data_card.version="
                        f"{bad_ver!r}: {violations}"
                    ),
                )

        # 3. versioned_data_cards[0].version com whitespace/newline -> fail-closed
        for bad_ver in (" " + valid_cards_ver + "\n", valid_cards_ver + "\n"):
            with self.subTest(case="versioned_data_cards_version", bad_ver=repr(bad_ver)):
                mutated = json.loads(json.dumps(base_payload))
                mutated["art_53_1_c_d_training_data_and_copyright"]["versioned_data_cards"][0][
                    "version"
                ] = bad_ver
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_FIELD_VALUE
                        and v.field
                        == "art_53_1_c_d_training_data_and_copyright.versioned_data_cards[0].version"
                        for v in violations
                    ),
                    msg=(
                        f"Esperava rejeição fail-closed para versioned_data_cards[0].version="
                        f"{bad_ver!r}: {violations}"
                    ),
                )

        # 4. Regexes de runtime ancoradas com \A...\Z e schemas JSON preservando ECMA-262 (^...$)
        for regex_name, compiled_re, sample in (
            ("_SEMVER_DATA_CARD_RE", ceag._SEMVER_DATA_CARD_RE, valid_card_ver),
            ("SHA256_HEX_RE", ceag.SHA256_HEX_RE, valid_sha),
            ("SEMVER_RE", ceag.SEMVER_RE, valid_cards_ver),
        ):
            with self.subTest(regex=regex_name):
                self.assertTrue(compiled_re.pattern.startswith(r"\A"))
                self.assertTrue(compiled_re.pattern.endswith(r"\Z"))
                self.assertIsNotNone(compiled_re.fullmatch(sample))
                self.assertIsNone(compiled_re.fullmatch(sample + "\n"))

        for schema_pattern in (
            ceag.TRAINING_DATA_PROVENANCE_RECORD_SCHEMA["properties"]["sha256"]["pattern"],
            ceag.VERSIONED_DATA_CARD_SCHEMA["properties"]["version"]["pattern"],
            ceag.VERSIONED_DATA_CARD_SCHEMA["properties"]["hash"]["pattern"],
        ):
            self.assertTrue(schema_pattern.startswith("^"))
            self.assertTrue(schema_pattern.endswith("$"))
            self.assertNotIn(r"\A", schema_pattern)
            self.assertNotIn(r"\Z", schema_pattern)

    def test_check_eu_ai_act_gpai_forbids_assert_and_workflow_enforces_python_o(self) -> None:
        """Guarda AST: proíbe ast.Assert em check_eu_ai_act_gpai.py e exige python3 -O no workflow."""
        script_path = ROOT / "scripts" / "check_eu_ai_act_gpai.py"
        tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
        assert_lines = sorted(
            node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)
        )
        self.assertEqual(
            assert_lines,
            [],
            msg=(
                "scripts/check_eu_ai_act_gpai.py não pode conter instruções `assert` "
                f"(removidas sob `python3 -O`); encontradas nas linhas: {assert_lines}"
            ),
        )

        workflow_path = ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
        workflow_text = workflow_path.read_text(encoding="utf-8")
        self.assertIn(
            "python3 -O scripts/check_eu_ai_act_gpai.py --check",
            workflow_text,
            msg=(
                "governance-meta-gate.yml deve executar check_eu_ai_act_gpai.py com `python3 -O` "
                "para garantir execução fail-closed sem dependência de `assert`."
            ),
        )


class LangInventoryAndLockfileProvenanceTests(unittest.TestCase):
    def test_rejects_unregistered_kotlin_and_missing_adr033(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rogue_kt = root / "services" / "Rogue.kt"
            rogue_kt.parent.mkdir(parents=True)
            rogue_kt.write_text("package rogue\n", encoding="utf-8")
            errors = cfl.validate_lang_inventory_and_lockfiles(root)
            self.assertTrue(any("unregistered Kotlin file" in e for e in errors), errors)
            rogue_kt.unlink()

            allowed_rel = next(iter(sorted(cfl.ALLOWED_KOTLIN_MOBILE_PATHS)))
            allowed_kt = root / allowed_rel
            allowed_kt.parent.mkdir(parents=True, exist_ok=True)
            allowed_kt.write_text("package ok\n", encoding="utf-8")
            errors_no_adr = cfl.validate_lang_inventory_and_lockfiles(root)
            self.assertTrue(
                any(cfl.ADR_KOTLIN_EXCEPTION_REL in e for e in errors_no_adr),
                errors_no_adr,
            )

            adr_path = root / cfl.ADR_KOTLIN_EXCEPTION_REL
            adr_path.parent.mkdir(parents=True, exist_ok=True)
            adr_path.write_text("# ADR-033\n", encoding="utf-8")
            self.assertEqual(cfl.validate_lang_inventory_and_lockfiles(root), [])

    def test_rejects_all_nine_excluded_languages_without_formal_adr(self) -> None:
        expected_adr033_kt_paths = frozenset(
            {
                "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainActivity.kt",
                "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainApplication.kt",
                "p2p/mobile/app/src/main/java/space/arkhe/mobile/attestation/StrongBoxAttestation.kt",
                "p2p/mobile/app/src/main/java/space/arkhe/mobile/mmr/LocalMmr.kt",
                "p2p/mobile/app/src/main/java/space/arkhe/mobile/wer/MobileWerManager.kt",
            }
        )
        self.assertEqual(len(cfl.ALLOWED_KOTLIN_MOBILE_PATHS), 5)
        self.assertEqual(cfl.ALLOWED_KOTLIN_MOBILE_PATHS, expected_adr033_kt_paths)
        self.assertTrue(all(p.endswith(".kt") for p in cfl.ALLOWED_KOTLIN_MOBILE_PATHS))

        samples = (
            ("pkg/model.jl", "Julia"),
            ("pkg/stats.R", "R"),
            ("pkg/report.rmd", "R"),
            ("pkg/Service.java", "Java"),
            ("pkg/Extra.kt", "Kotlin"),
            ("pkg/script.kts", "Kotlin"),
            ("services/build.gradle.kts", "Kotlin"),
            ("pkg/Proof.hs", "Haskell"),
            ("pkg/Lit.lhs", "Haskell"),
            ("pkg/worker.erl", "Erlang"),
            ("pkg/header.hrl", "Erlang"),
            ("pkg/app.ex", "Elixir"),
            ("pkg/mix.exs", "Elixir"),
            ("pkg/core.ml", "OCaml"),
            ("pkg/core.mli", "OCaml"),
            ("pkg/Job.scala", "Scala"),
            ("pkg/build.sc", "Scala"),
        )
        for rel_path, expected_lang in samples:
            with self.subTest(rel_path=rel_path, language=expected_lang):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    target = root / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("// excluded language probe\n", encoding="utf-8")
                    errors = cfl.validate_lang_inventory_and_lockfiles(root)
                    self.assertTrue(
                        any(expected_lang in e and rel_path in e for e in errors),
                        msg=f"Esperada rejeição fail-closed para {expected_lang} ({rel_path}): {errors}",
                    )

        # Pre-existing p2p/mobile/app/build.gradle.kts (ADR-033 / LANG-015) requires ADR-033
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gradle_kts = root / "p2p" / "mobile" / "app" / "build.gradle.kts"
            gradle_kts.parent.mkdir(parents=True, exist_ok=True)
            gradle_kts.write_text("plugins {}\n", encoding="utf-8")
            errors_no_adr = cfl.validate_lang_inventory_and_lockfiles(root)
            self.assertTrue(
                any(cfl.ADR_KOTLIN_EXCEPTION_REL in e for e in errors_no_adr),
                msg=f"Esperada exigência de ADR-033 para p2p/mobile/app/build.gradle.kts: {errors_no_adr}",
            )

            adr_path = root / cfl.ADR_KOTLIN_EXCEPTION_REL
            adr_path.parent.mkdir(parents=True, exist_ok=True)
            adr_path.write_text("# ADR-033\n", encoding="utf-8")
            self.assertEqual(cfl.validate_lang_inventory_and_lockfiles(root), [])

    def test_rejects_missing_go_sum_and_unhashed_python_requirements(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            go_mod = root / "evidence" / "svc" / "go.mod"
            go_mod.parent.mkdir(parents=True)
            go_mod.write_text("module example.com/svc\n\ngo 1.24\n", encoding="utf-8")
            errors_go = cfl.validate_lang_inventory_and_lockfiles(root)
            self.assertTrue(any("missing sibling `go.sum`" in e for e in errors_go), errors_go)

            go_sum = go_mod.with_name("go.sum")
            go_sum.write_text("", encoding="utf-8")
            self.assertEqual(cfl.validate_lang_inventory_and_lockfiles(root), [])

            req = root / "scripts" / "requirements-demo.txt"
            req.parent.mkdir(parents=True)
            req.write_text("cryptography==50.0.0\n", encoding="utf-8")
            errors_req = cfl.validate_lang_inventory_and_lockfiles(root)
            self.assertTrue(
                any("missing `--hash=sha256:...`" in e for e in errors_req),
                errors_req,
            )

            req.write_text(
                "cryptography==50.0.0 \\\n    --hash=sha256:" + ("a" * 64) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(cfl.validate_lang_inventory_and_lockfiles(root), [])

            (root / "pyproject.toml").write_text("[project]\nname = 'demo'\n", encoding="utf-8")
            errors_uv = cfl.validate_lang_inventory_and_lockfiles(root)
            self.assertTrue(any("uv.lock" in e for e in errors_uv), errors_uv)
            (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            self.assertEqual(cfl.validate_lang_inventory_and_lockfiles(root), [])

    def test_validate_polyglot_cbor_corpus_reconciled_and_fail_closed_on_drift(self) -> None:
        self.assertEqual(cfl.validate_polyglot_cbor_corpus(ROOT), [])

        def _mut_ssot_ref(corpus_dir: Path) -> None:
            path = corpus_dir / "manifest.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            data["ssot_reference"] = (
                "rafael-arkhe/arkhe-os#538@5f8dad4d8909d1e56a25f77ad8cd1ee557ba2539"
            )
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        def _mut_drop_n002(corpus_dir: Path) -> None:
            path = corpus_dir / "manifest.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            data["normative_amendments"].pop("CBOR-N002")
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        def _mut_n018_syntax(corpus_dir: Path) -> None:
            path = corpus_dir / "manifest.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            for fx in data["fixtures"]:
                if fx["id"] == "CBOR-N018":
                    fx["error_layer"] = "cbor_parser_syntax"
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        def _mut_corrupt_cbor(corpus_dir: Path) -> None:
            target = corpus_dir / "fixtures" / "negative" / "CBOR-N002.cbor"
            target.write_bytes(b"\xa1\x61\x61\x02")

        def _mut_missing_cbor(corpus_dir: Path) -> None:
            (corpus_dir / "fixtures" / "positive" / "CBOR-V001.cbor").unlink()

        def _mut_dup_json_key(corpus_dir: Path) -> None:
            path = corpus_dir / "generation-report.json"
            raw = path.read_text(encoding="utf-8").rstrip()
            path.write_text(raw[:-1] + ', "status": "FIXTURE_PACKAGE_DRAFT"}\n', encoding="utf-8")

        for label, mutator in (
            ("ssot_reference_drift", _mut_ssot_ref),
            ("missing_cbor_n002_amendment", _mut_drop_n002),
            ("cbor_n018_syntax_layer", _mut_n018_syntax),
            ("corrupted_cbor_sha256", _mut_corrupt_cbor),
            ("missing_cbor_fixture", _mut_missing_cbor),
            ("duplicate_json_key", _mut_dup_json_key),
        ):
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    tmp_root = Path(td)
                    dst = tmp_root / cfl.CBOR_CORPUS_REL
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(ROOT / cfl.CBOR_CORPUS_REL, dst)
                    mutator(dst)
                    errors = cfl.validate_polyglot_cbor_corpus(tmp_root)
                    self.assertTrue(errors, msg=f"Esperava erro fail-closed para caso {label}")


def _find_non_test_serde_json_from_str_calls(source: str) -> list[tuple[int, str]]:
    """Retorna `(linha, trecho)` de chamadas `serde_json::from_str` fora de blocos `#[cfg(test)]`."""
    findings: list[tuple[int, str]] = []
    brace_depth = 0
    in_cfg_test_block = False
    cfg_test_exit_depth = 0
    pending_cfg_test = False
    in_block_comment = False

    for lineno, raw_line in enumerate(source.splitlines(), start=1):
        # Remove comentários de linha/bloco e literais de string simples para rastrear `{`/`}` e código real.
        cleaned_chars: list[str] = []
        i = 0
        n = len(raw_line)
        in_string = False
        while i < n:
            ch = raw_line[i]
            nxt = raw_line[i + 1] if i + 1 < n else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                else:
                    i += 1
                continue
            if in_string:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch == '"':
                in_string = True
                cleaned_chars.append('""')
                i += 1
                continue
            cleaned_chars.append(ch)
            i += 1

        code_line = "".join(cleaned_chars)
        stripped = code_line.strip()

        if not in_cfg_test_block and "#[cfg(test)]" in stripped:
            pending_cfg_test = True

        line_is_test = in_cfg_test_block or pending_cfg_test
        if not line_is_test and "serde_json::from_str" in code_line:
            findings.append((lineno, raw_line.strip()))

        for ch in code_line:
            if ch == "{":
                if pending_cfg_test and not in_cfg_test_block:
                    in_cfg_test_block = True
                    cfg_test_exit_depth = brace_depth
                    pending_cfg_test = False
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
                if in_cfg_test_block and brace_depth == cfg_test_exit_depth:
                    in_cfg_test_block = False
            elif ch == ";" and pending_cfg_test and not in_cfg_test_block:
                pending_cfg_test = False

    return findings


class StrictJsonGovernanceGuardTests(unittest.TestCase):
    """Guarda estática: proíbe `serde_json::from_str` fora de `#[cfg(test)]` nas fronteiras de governança e WAL."""

    GUARDED_RUNTIME_FILES = (
        "orchestration/arkhe-runtime/src/governed_gateway.rs",
        "orchestration/arkhe-runtime/src/governed_executor.rs",
        "orchestration/arkhe-runtime/src/federation_config.rs",
        "orchestration/arkhe-runtime/src/federation_wal.rs",
        "orchestration/arkhe-runtime/src/cognition_orchestrator.rs",
    )

    def test_guarded_runtime_files_forbid_direct_serde_json_from_str_outside_cfg_test(self) -> None:
        violations: list[str] = []
        for rel in self.GUARDED_RUNTIME_FILES:
            path = ROOT / rel
            self.assertTrue(path.is_file(), msg=f"Arquivo monitorado ausente: {rel}")
            source = path.read_text(encoding="utf-8")
            for lineno, snippet in _find_non_test_serde_json_from_str_calls(source):
                violations.append(f"{rel}:{lineno}: {snippet}")
        self.assertEqual(
            violations,
            [],
            msg=(
                "Fronteiras de governança e replay WAL em arkhe-runtime devem usar "
                "`arkhe_verify_core::from_json_str_strict` em vez de `serde_json::from_str`:\n"
                + "\n".join(violations)
            ),
        )

    def test_static_guard_detects_call_after_inline_cfg_test_helper_and_allows_test_mod(
        self,
    ) -> None:
        synthetic_rs = (
            "impl Store {\n"
            "    #[cfg(test)]\n"
            "    pub fn test_only() {\n"
            "        let _ = serde_json::from_str::<()>(raw);\n"
            "    }\n"
            "\n"
            "    pub fn replay_wal(raw: &str) {\n"
            "        let _ = serde_json::from_str::<()>(raw);\n"
            "    }\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    fn ok_in_test() {\n"
            "        let _ = serde_json::from_str::<()>(raw);\n"
            "    }\n"
            "}\n"
        )
        findings = _find_non_test_serde_json_from_str_calls(synthetic_rs)
        self.assertEqual(
            findings,
            [(8, "let _ = serde_json::from_str::<()>(raw);")],
            msg=f"Guarda estática deve detectar chamada de produção após método #[cfg(test)]: {findings}",
        )


def _pattern_has_unescaped_dollar_anchor(pattern: str) -> bool:
    """Retorna True se o padrão regex contiver âncora `$` fora de classe `[...]` e sem escape."""
    in_char_class = False
    escaped = False
    for ch in pattern:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            continue
        if ch == "$" and not in_char_class:
            return True
    return False


def _call_uses_multiline_flag(call: ast.Call, pattern: str) -> bool:
    """Retorna True quando a chamada `re.*` habilita modo multiline (`(?m)` / `re.MULTILINE` / `re.M`)."""
    if "(?m)" in pattern or re.search(r"\(\?[aiLmsux]*m[aiLmsux]*[:)]", pattern):
        return True
    flag_nodes = list(call.args[1:]) + [kw.value for kw in call.keywords if kw.arg == "flags"]
    for node in flag_nodes:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Attribute) and sub.attr in ("MULTILINE", "M"):
                return True
            if isinstance(sub, ast.Name) and sub.id in ("MULTILINE", "M"):
                return True
    return False


def _find_runtime_dollar_regex_violations(source: str, filename: str) -> list[tuple[int, str]]:
    """Detecta regexes runtime (`re.compile`/`match`/`fullmatch`/`search`) com âncora `$` não-multiline."""
    tree = ast.parse(source, filename=filename)
    findings: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if not (
            isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
            and node.func.attr in ("compile", "match", "fullmatch", "search")
        ):
            continue
        if not node.args:
            continue
        arg0 = node.args[0]
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            pat = arg0.value
        else:
            continue
        if _call_uses_multiline_flag(node, pat):
            continue
        if _pattern_has_unescaped_dollar_anchor(pat):
            findings.append((node.lineno, pat))
    return sorted(findings)


def _load_verify_handoff_module() -> object:
    path = (
        ROOT / "docs" / "evidence" / "2026-12-26-agi-external-audit-handoff" / "verify_handoff.py"
    )
    spec = importlib.util.spec_from_file_location("_test_verify_handoff_hardening", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Não foi possível carregar {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class GovernanceValidatorsHardeningGuardTests(unittest.TestCase):
    """Guarda AST multi-script (sem `ast.Assert`, sem `$` runtime) e casos negativos fail-closed sob `python3 -O`."""

    GOVERNANCE_VALIDATOR_SCRIPTS: tuple[str, ...] = (
        "scripts/unified_release_packaging.py",
        "scripts/check_python_undefined_names.py",
        "scripts/check_eu_ai_act_gpai.py",
        "scripts/check_release_gates.py",
        "scripts/check_architecture_registry.py",
        "scripts/sync_constitutional_invariants.py",
        "scripts/check_ci_ignored_tests.py",
        "scripts/check_nist_ai_rmf_matrix.py",
        "scripts/check_l2_manifest_audit.py",
        "scripts/rust_db_t_aggregator.py",
        "scripts/verify_federated_sovereignty_contract.py",
        "tools/scripts/check_repo_hygiene.py",
        "scripts/static_audit.py",
        "scripts/check_formal_lockfile.py",
        "scripts/generate_release_policies.py",
        "tools/scripts/guardrail_preflight.py",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/verify_handoff.py",
    )

    def test_governance_validators_forbid_ast_assert_and_runtime_dollar_anchor(self) -> None:
        """Falha se qualquer validador do governance-meta-gate ou verify_handoff usar `ast.Assert` ou `$` runtime."""
        workflow_path = ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
        wf_text = workflow_path.read_text(encoding="utf-8")
        wf_scripts = {
            m.group(1)
            for m in re.finditer(r"((?:scripts|tools/scripts)/[A-Za-z0-9_]+\.py)\b", wf_text)
        }
        uncovered = sorted(wf_scripts - set(self.GOVERNANCE_VALIDATOR_SCRIPTS))
        self.assertEqual(
            uncovered,
            [],
            msg=(
                "Validadores listados em governance-meta-gate.yml devem estar cobertos pela guarda AST: "
                f"{uncovered}"
            ),
        )

        assert_violations: list[str] = []
        regex_violations: list[str] = []
        for rel in self.GOVERNANCE_VALIDATOR_SCRIPTS:
            path = ROOT / rel
            self.assertTrue(path.is_file(), msg=f"Validador monitorado ausente: {rel}")
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    assert_violations.append(f"{rel}:{node.lineno}")
            for lineno, pat in _find_runtime_dollar_regex_violations(source, rel):
                regex_violations.append(f"{rel}:{lineno}: {pat!r}")

        self.assertEqual(
            assert_violations,
            [],
            msg=(
                "Validadores de governança não podem depender de `assert` (removido sob `python3 -O`): "
                f"{assert_violations}"
            ),
        )
        self.assertEqual(
            regex_violations,
            [],
            msg=(
                "Regexes runtime de validadores de governança devem ancorar com `\\A...\\Z` "
                "(sem `$` não-multiline fora de blocos JSON Schema): "
                f"{regex_violations}"
            ),
        )

    def test_gpai_validators_reject_zero_sha_whitespace_and_trailing_newline(self) -> None:
        """Fail-closed: check_eu_ai_act_gpai rejeita 0*64, whitespace e `\\n` final com `\\A...\\Z` + `.fullmatch()`."""
        self.assertEqual(ceag.SHA256_HEX_RE.pattern, r"\A[0-9a-f]{64}\Z")
        self.assertEqual(ceag.SEMVER_RE.pattern, r"\A\d+\.\d+\.\d+\Z")
        self.assertEqual(
            ceag._SEMVER_DATA_CARD_RE.pattern,
            r"\Av?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\Z",
        )

        # Blocos JSON Schema devem manter padrões ECMA-262 (`^...$`), nunca `\A...\Z`.
        self.assertEqual(
            ceag.TRAINING_DATA_PROVENANCE_RECORD_SCHEMA["properties"]["sha256"]["pattern"],
            r"^[0-9a-f]{64}$",
        )
        self.assertEqual(
            ceag.VERSIONED_DATA_CARD_SCHEMA["properties"]["hash"]["pattern"],
            r"^[0-9a-f]{64}$",
        )
        self.assertEqual(
            ceag.VERSIONED_DATA_CARD_SCHEMA["properties"]["version"]["pattern"],
            r"^\d+\.\d+\.\d+$",
        )

        valid_sha = "0123456789abcdef" * 4
        bad_shas = (
            "0" * 64,
            "a" * 64,
            "f" * 64,
            f"{valid_sha}\n",
            f" {valid_sha}",
            f"{valid_sha} ",
            f"\t{valid_sha}\r",
            "a" * 31 + "\n" + "b" * 32,
        )
        for bad_sha in bad_shas:
            with self.subTest(kind="sha256_helper", bad_sha=repr(bad_sha)):
                self.assertFalse(vfc.is_non_degenerate_sha256_hex(bad_sha))
                if len(set(bad_sha)) > 1:
                    self.assertIsNone(ceag.SHA256_HEX_RE.fullmatch(bad_sha))
                    self.assertIsNone(ceag.SHA256_HEX_RE.match(bad_sha))

        for bad_semver in ("1.0.0\n", " 1.0.0", "1.0.0 ", "1.0.0\t"):
            with self.subTest(kind="semver_regex", bad_semver=repr(bad_semver)):
                self.assertIsNone(ceag.SEMVER_RE.fullmatch(bad_semver))
                self.assertIsNone(ceag.SEMVER_RE.match(bad_semver))
                self.assertIsNone(ceag._SEMVER_DATA_CARD_RE.fullmatch(bad_semver))
                self.assertIsNone(ceag._SEMVER_DATA_CARD_RE.match(bad_semver))

        base_pkg = json.loads((ROOT / ceag.DEFAULT_PACKAGE_REL).read_text(encoding="utf-8"))

        # 1. training_data_provenance_records[*].sha256 rejeita 0*64, whitespace e \n final
        for bad_sha in bad_shas:
            with self.subTest(kind="provenance_sha256", bad_sha=repr(bad_sha)):
                mutated = copy.deepcopy(base_pkg)
                mutated["art_53_1_c_d_training_data_and_copyright"][
                    "training_data_provenance_records"
                ][0]["sha256"] = bad_sha
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(v.field.endswith(".sha256") for v in violations),
                    msg=f"Deveria rejeitar sha256={bad_sha!r}: {violations}",
                )

        # 2. versioned_data_card.version e versioned_data_cards[*].version rejeitam whitespace e \n final
        for bad_ver in ("1.2.3\n", " 1.2.3", "1.2.3 "):
            with self.subTest(kind="data_card_version", bad_ver=repr(bad_ver)):
                mutated_summary = copy.deepcopy(base_pkg)
                mutated_summary["art_53_1_c_d_training_data_and_copyright"]["versioned_data_card"][
                    "version"
                ] = bad_ver
                summary_violations = ceag.validate_package_structure(
                    mutated_summary, repo_root=ROOT
                )
                self.assertTrue(
                    any(
                        v.field.endswith("versioned_data_card.version") for v in summary_violations
                    ),
                    msg=f"Deveria rejeitar version={bad_ver!r}: {summary_violations}",
                )

                mutated_card = copy.deepcopy(base_pkg)
                mutated_card["art_53_1_c_d_training_data_and_copyright"]["versioned_data_cards"][0][
                    "version"
                ] = bad_ver
                card_violations = ceag.validate_package_structure(mutated_card, repo_root=ROOT)
                self.assertTrue(
                    any(v.field.endswith(".version") for v in card_violations),
                    msg=f"Deveria rejeitar card version={bad_ver!r}: {card_violations}",
                )

    def test_gpai_rejects_uniform_sha256_and_whitespace_paths_or_runbook_section(self) -> None:
        """Contrato fail-first: rejeita SHA-256 uniformes (f*64/a*64) e paths/runbook_section com whitespace ou \\n."""
        base_pkg = json.loads((ROOT / ceag.DEFAULT_PACKAGE_REL).read_text(encoding="utf-8"))
        self.assertEqual(ceag.validate_package_structure(base_pkg, repo_root=ROOT), [])

        # 1. Digests uniformes degenerados rejeitados em provenance.sha256 e versioned_data_card(s).hash
        for uniform_sha in ("0" * 64, "a" * 64, "f" * 64):
            with self.subTest(kind="uniform_sha256_helper", sha=uniform_sha[:4]):
                self.assertFalse(vfc.is_non_degenerate_sha256_hex(uniform_sha))

            with self.subTest(kind="provenance_sha256", sha=uniform_sha[:4]):
                mutated = copy.deepcopy(base_pkg)
                mutated["art_53_1_c_d_training_data_and_copyright"][
                    "training_data_provenance_records"
                ][0]["sha256"] = uniform_sha
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_FIELD_VALUE and v.field.endswith(".sha256")
                        for v in violations
                    ),
                    msg=f"Deveria rejeitar provenance sha256={uniform_sha!r}: {violations}",
                )

            with self.subTest(kind="versioned_data_card_hash", sha=uniform_sha[:4]):
                mutated = copy.deepcopy(base_pkg)
                mutated["art_53_1_c_d_training_data_and_copyright"]["versioned_data_card"][
                    "hash"
                ] = uniform_sha
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_VERSIONED_DATA_CARD
                        and v.field.endswith("versioned_data_card.hash")
                        for v in violations
                    ),
                    msg=f"Deveria rejeitar versioned_data_card.hash={uniform_sha!r}: {violations}",
                )

            with self.subTest(kind="versioned_data_cards_hash", sha=uniform_sha[:4]):
                mutated = copy.deepcopy(base_pkg)
                mutated["art_53_1_c_d_training_data_and_copyright"]["versioned_data_cards"][0][
                    "hash"
                ] = uniform_sha
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_VERSIONED_DATA_CARD
                        and v.field.endswith("versioned_data_cards[0].hash")
                        for v in violations
                    ),
                    msg=f"Deveria rejeitar versioned_data_cards[0].hash={uniform_sha!r}: {violations}",
                )

        # 2. runbook_path e manifest_path com espaço inicial/final ou \n/\r -> ERR_INVALID_FIELD_VALUE
        valid_manifest = base_pkg["art_53_1_c_d_training_data_and_copyright"][
            "training_data_provenance_records"
        ][0]["manifest_path"]
        valid_runbook = base_pkg["art_55_systemic_risk_mitigation"][
            "serious_incident_notification"
        ]["runbook_path"]

        for label, bad_manifest in (
            ("leading_space", f" {valid_manifest}"),
            ("trailing_newline", f"{valid_manifest}\n"),
            ("trailing_cr", f"{valid_manifest}\r"),
        ):
            with self.subTest(kind="manifest_path", case=label):
                mutated = copy.deepcopy(base_pkg)
                mutated["art_53_1_c_d_training_data_and_copyright"][
                    "training_data_provenance_records"
                ][0]["manifest_path"] = bad_manifest
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_FIELD_VALUE
                        and v.field.endswith(".manifest_path")
                        for v in violations
                    ),
                    msg=f"Deveria rejeitar manifest_path={bad_manifest!r}: {violations}",
                )

        for label, bad_runbook in (
            ("leading_space", f" {valid_runbook}"),
            ("trailing_newline", f"{valid_runbook}\n"),
            ("trailing_cr", f"{valid_runbook}\r"),
        ):
            with self.subTest(kind="runbook_path", case=label):
                mutated = copy.deepcopy(base_pkg)
                mutated["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
                    "runbook_path"
                ] = bad_runbook
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_FIELD_VALUE and v.field.endswith(".runbook_path")
                        for v in violations
                    ),
                    msg=f"Deveria rejeitar runbook_path={bad_runbook!r}: {violations}",
                )

        # 3. runbook_section com \n final ou espaços extras nas extremidades -> ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION
        valid_section = base_pkg["art_55_systemic_risk_mitigation"][
            "serious_incident_notification"
        ]["runbook_section"]
        for label, bad_section in (
            ("leading_space", f" {valid_section}"),
            ("trailing_space", f"{valid_section} "),
            ("trailing_newline", f"{valid_section}\n"),
            ("trailing_cr", f"{valid_section}\r"),
        ):
            with self.subTest(kind="runbook_section", case=label):
                mutated = copy.deepcopy(base_pkg)
                mutated["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
                    "runbook_section"
                ] = bad_section
                violations = ceag.validate_package_structure(mutated, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION
                        and v.field.endswith(".runbook_section")
                        for v in violations
                    ),
                    msg=f"Deveria rejeitar runbook_section={bad_section!r}: {violations}",
                )

    def test_verify_handoff_sha256_regex_and_manifest_reject_zero_whitespace_and_newline(
        self,
    ) -> None:
        """Fail-closed: verify_handoff.py usa `\\A[0-9a-f]{64}\\Z` e rejeita 0*64, whitespace e `\\n`."""
        vh = _load_verify_handoff_module()
        self.assertEqual(vh.SHA256_HEX_RE.pattern, r"\A[0-9a-f]{64}\Z")

        valid_sha = "a" * 64
        self.assertIsNotNone(vh.SHA256_HEX_RE.fullmatch(valid_sha))
        for bad_sha in (
            f"{valid_sha}\n",
            f" {valid_sha}",
            f"{valid_sha} ",
            "a" * 31 + " " + "b" * 32,
            "a" * 31 + "\t" + "b" * 32,
        ):
            with self.subTest(bad_sha=repr(bad_sha)):
                self.assertIsNone(vh.SHA256_HEX_RE.fullmatch(bad_sha))
                self.assertIsNone(vh.SHA256_HEX_RE.match(bad_sha))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            handoff_dir = root / "docs" / "evidence" / "2026-12-26-agi-external-audit-handoff"
            handoff_dir.mkdir(parents=True)
            dummy = handoff_dir / "README.md"
            dummy.write_text("# dummy\n", encoding="utf-8")
            manifest = handoff_dir / "MANIFEST.sha256"
            for label, line in (
                (
                    "zero_sha",
                    f"{'0' * 64}  docs/evidence/2026-12-26-agi-external-audit-handoff/README.md\n",
                ),
                (
                    "internal_space",
                    f"{'a' * 31} {'b' * 32}  docs/evidence/2026-12-26-agi-external-audit-handoff/README.md\n",
                ),
                (
                    "trailing_tab_in_hash",
                    f"{valid_sha}\t  docs/evidence/2026-12-26-agi-external-audit-handoff/README.md\n",
                ),
            ):
                with self.subTest(label=label):
                    manifest.write_text(line, encoding="utf-8")
                    ok, errors = vh.verify_manifest_file(manifest, root, handoff_dir=handoff_dir)
                    self.assertFalse(ok)
                    self.assertTrue(
                        any("hash invalido (SHA-256)" in err for err in errors),
                        msg=errors,
                    )

    def test_governance_meta_gate_workflow_runs_validators_under_python_O(self) -> None:
        """Falha se governance-meta-gate.yml deixar de executar validadores sob `python3 -O` / `PYTHONOPTIMIZE`."""
        workflow_path = ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
        wf_text = workflow_path.read_text(encoding="utf-8")
        self.assertIn(
            'PYTHONOPTIMIZE: "1"',
            wf_text,
            msg='governance-meta-gate.yml deve exportar PYTHONOPTIMIZE: "1" para rodar validadores sob -O.',
        )
        self.assertIn('python3 -O "$script" --help', wf_text)
        self.assertIn("python3 -O scripts/check_eu_ai_act_gpai.py --check", wf_text)
        self.assertIn(
            "python3 -O scripts/verify_federated_sovereignty_contract.py --self-check", wf_text
        )

    def test_ssot_strict_sha256_and_path_helpers_reject_degenerate_digests_and_whitespace(
        self,
    ) -> None:
        """Fail-first (SSOT): rejeita 'f'*64, 'a'*64, espaços iniciais e \\n/\\r em GPAI e NIST."""
        # 1. Contrato SSOT de SHA-256 não degenerado
        self.assertTrue(vfc.is_non_degenerate_sha256_hex("0123456789abcdef" * 4))
        for degenerate in ("0" * 64, "a" * 64, "f" * 64, " " + "0123456789abcdef" * 4):
            with self.subTest(ssot_sha256=repr(degenerate)):
                self.assertFalse(vfc.is_non_degenerate_sha256_hex(degenerate))

        # Cópia local permissiva removida de check_eu_ai_act_gpai.py (delegação ao SSOT)
        self.assertFalse(
            hasattr(ceag, "_is_non_zero_sha256_hex"),
            msg="check_eu_ai_act_gpai.py deve delegar ao SSOT em vez de manter _is_non_zero_sha256_hex.",
        )

        # 2. Contrato SSOT de caminho relativo estrito
        ok_valid, valid_detail = vfc.validate_strict_repo_relative_path(
            ceag.DEFAULT_PACKAGE_REL, ROOT
        )
        self.assertTrue(ok_valid, msg=valid_detail)

        for bad_rel in (
            f" {ceag.DEFAULT_PACKAGE_REL}",
            f"{ceag.DEFAULT_PACKAGE_REL} ",
            f"{ceag.DEFAULT_PACKAGE_REL}\n",
            f"{ceag.DEFAULT_PACKAGE_REL}\r",
            "docs/compliance\n/eu-ai-act-gpai-package.json",
            "docs/compliance\r/eu-ai-act-gpai-package.json",
            "/etc/passwd",
            r"docs\compliance\eu-ai-act-gpai-package.json",
            "../etc/passwd",
            "",
            "   ",
            None,
        ):
            with self.subTest(ssot_path=repr(bad_rel)):
                ok, reason = vfc.validate_strict_repo_relative_path(bad_rel, ROOT)
                self.assertFalse(ok, msg=f"Deveria rejeitar caminho {bad_rel!r}, obtido ok=True")
                self.assertTrue(reason)

        # 3. Consumidor check_eu_ai_act_gpai.py: rejeita 'f'*64, 'a'*64, espaços iniciais e \n/\r
        base_gpai = json.loads((ROOT / ceag.DEFAULT_PACKAGE_REL).read_text(encoding="utf-8"))
        for degenerate in ("f" * 64, "a" * 64):
            with self.subTest(gpai_degenerate_sha=degenerate[:8]):
                mut_card = copy.deepcopy(base_gpai)
                mut_card["art_53_1_c_d_training_data_and_copyright"]["versioned_data_card"][
                    "hash"
                ] = degenerate
                v_card = ceag.validate_package_structure(mut_card, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_VERSIONED_DATA_CARD
                        and v.field.endswith("versioned_data_card.hash")
                        for v in v_card
                    ),
                    msg=f"Deveria rejeitar versioned_data_card.hash={degenerate[:8]}...: {v_card}",
                )

                mut_prov = copy.deepcopy(base_gpai)
                mut_prov["art_53_1_c_d_training_data_and_copyright"][
                    "training_data_provenance_records"
                ][0]["sha256"] = degenerate
                v_prov = ceag.validate_package_structure(mut_prov, repo_root=ROOT)
                self.assertTrue(
                    any(
                        v.code == ceag.ERR_INVALID_FIELD_VALUE and v.field.endswith(".sha256")
                        for v in v_prov
                    ),
                    msg=f"Deveria rejeitar provenance sha256={degenerate[:8]}...: {v_prov}",
                )

        valid_artifact = base_gpai["art_53_1_c_d_training_data_and_copyright"]["artifacts"][0]
        valid_runbook = base_gpai["art_55_systemic_risk_mitigation"][
            "serious_incident_notification"
        ]["runbook_path"]
        valid_section = base_gpai["art_55_systemic_risk_mitigation"][
            "serious_incident_notification"
        ]["runbook_section"]

        for label, bad_path in (
            ("leading_space", f" {valid_artifact}"),
            ("trailing_lf", f"{valid_artifact}\n"),
            ("trailing_cr", f"{valid_artifact}\r"),
        ):
            with self.subTest(gpai_artifact_path=label):
                mut_art = copy.deepcopy(base_gpai)
                mut_art["art_53_1_c_d_training_data_and_copyright"]["artifacts"][0] = bad_path
                v_art = ceag.validate_package_structure(mut_art, repo_root=ROOT)
                self.assertTrue(
                    any(v.field.endswith("artifacts[0]") for v in v_art),
                    msg=f"Deveria rejeitar artifacts[0]={bad_path!r}: {v_art}",
                )

        for label, bad_runbook, bad_section in (
            ("leading_space", f" {valid_runbook}", f" {valid_section}"),
            ("trailing_lf", f"{valid_runbook}\n", f"{valid_section}\n"),
            ("trailing_cr", f"{valid_runbook}\r", f"{valid_section}\r"),
        ):
            with self.subTest(gpai_runbook=label):
                mut_rb = copy.deepcopy(base_gpai)
                mut_rb["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
                    "runbook_path"
                ] = bad_runbook
                v_rb = ceag.validate_package_structure(mut_rb, repo_root=ROOT)
                self.assertTrue(
                    any(v.field.endswith("runbook_path") for v in v_rb),
                    msg=f"Deveria rejeitar runbook_path={bad_runbook!r}: {v_rb}",
                )

                mut_sec = copy.deepcopy(base_gpai)
                mut_sec["art_55_systemic_risk_mitigation"]["serious_incident_notification"][
                    "runbook_section"
                ] = bad_section
                v_sec = ceag.validate_package_structure(mut_sec, repo_root=ROOT)
                self.assertTrue(
                    any(v.field.endswith("runbook_section") for v in v_sec),
                    msg=f"Deveria rejeitar runbook_section={bad_section!r}: {v_sec}",
                )

        # 4. Consumidor check_nist_ai_rmf_matrix.py: rejeita espaços iniciais e \n/\r
        base_nist = json.loads((ROOT / nist_rmf.DEFAULT_MATRIX_REL).read_text(encoding="utf-8"))
        valid_nist_art = base_nist["nist_ai_rmf_1_0"]["Govern"][0]["local_artifacts"][0]
        valid_nist_test = base_nist["nist_ai_rmf_1_0"]["Govern"][0]["verification_tests"][0]
        for label, bad_art, bad_test in (
            ("leading_space", f" {valid_nist_art}", f" {valid_nist_test}"),
            ("trailing_lf", f"{valid_nist_art}\n", f"{valid_nist_test}\n"),
            ("trailing_cr", f"{valid_nist_art}\r", f"{valid_nist_test}\r"),
        ):
            with self.subTest(nist_path=label):
                mut_nist_art = copy.deepcopy(base_nist)
                mut_nist_art["nist_ai_rmf_1_0"]["Govern"][0]["local_artifacts"][0] = bad_art
                v_nist_art = nist_rmf.validate_matrix_payload(mut_nist_art, ROOT)
                self.assertTrue(
                    any("local_artifacts[0]" in v.path for v in v_nist_art),
                    msg=f"Deveria rejeitar local_artifacts[0]={bad_art!r}: {v_nist_art}",
                )

                mut_nist_test = copy.deepcopy(base_nist)
                mut_nist_test["nist_ai_rmf_1_0"]["Govern"][0]["verification_tests"][0] = bad_test
                v_nist_test = nist_rmf.validate_matrix_payload(mut_nist_test, ROOT)
                self.assertTrue(
                    any("verification_tests[0]" in v.path for v in v_nist_test),
                    msg=f"Deveria rejeitar verification_tests[0]={bad_test!r}: {v_nist_test}",
                )


if __name__ == "__main__":
    unittest.main()
