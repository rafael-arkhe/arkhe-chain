"""Unit tests for scripts/check_release_gates.py and config/release-gates.json."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_release_gates as rg  # noqa: E402

VALID_LINUX_ARCHIVE = "arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip"
VALID_LINUX_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"


def _copy_minimal_repo(tmp: Path) -> Path:
    """Copy only the files inspected by check_release_gates.py into an isolated temp root."""
    rel_files = [
        rg.CANONICAL_GATE0_VERIFIER_REL,
        rg.GATE0_TEMPLATE_REL,
        rg.PHASE_B_RESULTS_REL,
        rg.GATE0_WORKFLOW_REL,
        rg.PLATFORM_LIB_REL,
        rg.PLATFORM_BILLING_REL,
        rg.DESIGN_PARTNERS_REL,
        rg.SALESFORCE_ROOT_WORKFLOW_REL,
        rg.SALESFORCE_PROMOTE_WORKFLOW_REL,
        rg.SALESFORCE_OPERATIONS_REL,
        rg.SALESFORCE_IMPLEMENTATION_REL,
        rg.ONPREM_PROFILE_REL,
        rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
        rg.RELEASE_TRAIN_WORKFLOW_REL,
        rg.SALESFORCE_PROMOTE_WORKFLOW_REL,
        rg.WINDOWS_RELEASE_WORKFLOW_REL,
        ".github/workflows/reusable-windows-build-and-sign.yml",
        rg.WINDOWS_MSI_WORKFLOW_REL,
        rg.PODMAN_CONTAINMENT_WORKFLOW_REL,
        rg.PODMAN_PREPARE_SCRIPT_REL,
        rg.PODMAN_VERIFIER_SCRIPT_REL,
        rg.ACAL_EVIDENCE_SCHEMA_REL,
        rg.ACAL_AGENT_LIB_REL,
        rg.ACAL_EVAL_WORKER_REL,
        rg.AACA_EVIDENCE_SCHEMA_REL,
        *rg.AACA_REQUIRED_RUNTIME_MODULES,
        rg.EVIDENCE_VERIFIER_REL,
        "integrations/arkhe-crm-bridge/salesforce/package.json",
        "integrations/arkhe-crm-bridge/salesforce/scripts/check_metadata.py",
        "integrations/arkhe-crm-bridge/Cargo.toml",
        "packaging/core/deploy/compose.yaml",
        rg.ONPREM_REHEARSAL_SCRIPT_REL,
        "packaging/core/deploy/run_onprem_rehearsals.py",
        "packaging/core/sdk/arkhe_l10n.py",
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


def _valid_gate0_report_text() -> str:
    return f"""# Arkhe Verify — Relatório de Auditoria Independente (Gate 0 / M1)

## 1. Identificação do Auditor e Ambiente Limpo

- **Auditor / Organização (nome ou handle):** `External Audit Partner (@ext-partner)`
- **Data e hora UTC da execução:** `2026-12-12T10:00:00Z`
- **Sistema Operacional e Arquitetura:** `Ubuntu 24.04 x86_64`
- **Confirmação de independência:**
  - [x] Executado fora da máquina e da conta do autor (`rafael-arkhe`)
  - [x] Sem `DATABASE_URL` e sem PostgreSQL configurado
  - [x] Sem acesso a arquivos `arkhe-secret/v1` ou sementes privadas

## 2. Verificação Pré-Execução (Integridade + Proveniência Sigstore)

- **Release / Tag avaliada:** `arkhe-verify-v0.1.0-alpha.1` (Commit `cebf25e00ac253fb63615bc8073fb97ac382f1a7`, Run CI `45625806852`)
- **Arquivo `.zip` baixado:** `{VALID_LINUX_ARCHIVE}`
- **SHA-256 calculado localmente do `.zip`:** `{VALID_LINUX_SHA256}`
- **Bate com `RELEASE-SHA256SUMS`?** [x] Sim  [ ] Não
- **`gh attestation verify <arquivo.zip> --bundle attestation.json --repo rafael-arkhe/arkhe-chain`:** [x] PASS (exit 0)  [ ] Não executado / FAIL
- **`python -B verify_release.py --kit . --run-gate0` (após extrair o `.zip`):** [x] PASS (exit 0, 0 segredos privados)  [ ] FAIL

## 3. Tabela de Vereditos Observados (Execução Manual)

| # | Comando | `overall` observado | Componente(s) decisivo(s) | Exit code observado | Confere? |
|---|---|---|---|---|---|
| 1 | `admission.json` (`--subject` + `--policy`) | `PASS` | `subject` / `policy` | `0` (esperado `0`) | [x] |
| 2 | `commit.json` (`--admission`) | `PASS` | `recompute` / `binding` | `0` (esperado `0`) | [x] |
| 3 | `anchor.json` (`--commit`) | `INCONCLUSIVE` | `anchor` / `binding` | `2` (esperado `2`) | [x] |
| 4 | `artifact.json` (4 arquivos + Merkle) | `PASS` | `merkle` + 4 vínculos | `0` (esperado `0`) | [x] |
| 5 | `action.json` **sem** `--invariant` | `INCONCLUSIVE` | `llm_output` | `2` (esperado `2`) | [x] |
| 6 | `action.json` **com** `--invariant` + `--expect-invariant invariant.valor-present` | `PASS` | `llm_output` / `produced` | `0` (esperado `0`) | [x] |
| 7 | `verdict.json` (`--output` + `--action`) | `PASS` | `held` / `binding` / `output` | `0` (esperado `0`) | [x] |
| 8 | **R-02 match:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 1.0.0` | `PASS` | `llm_output` | `0` (esperado `0`) | [x] |
| 9 | **R-02 mismatch:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 9.9.9` | `FAIL` | `llm_output` + `notes` (`1.0.0` vs `9.9.9`) | `1` (esperado `1`) | [x] |

## 4. Observações e Fronteiras Confirmadas

- [x] Confirmado que `PASS` verifica apenas assinatura Ed25519 sob `trust.json` nomeado e hashes SHA-256 dos arquivos locais — **não** autoriza efeito (`{{"effect":"none"}}`) nem prova verdade semântica no mundo real.
- [x] Confirmado que `fixtures/` usa chaves públicas de laboratório (`purpose: gate0-lab`), não raízes de confiança de produção.
"""


class ReleaseGatesTests(unittest.TestCase):
    def test_committed_manifest_and_status_md_pass_drift_check(self) -> None:
        manifest, errors = rg.run_all_checks(ROOT)
        self.assertEqual(errors, [], msg=errors)
        self.assertEqual(manifest["schema"], "arkhe-release-gates/v1")
        self.assertEqual(manifest["canonical_gate0_verifier"], rg.CANONICAL_GATE0_VERIFIER_REL)

        expected_fp = rg.compute_release_surface_fingerprint(ROOT, manifest)
        status_text = (ROOT / rg.STATUS_MD_REL).read_text(encoding="utf-8")
        self.assertIn(
            f"`release-status-fingerprint: {expected_fp}`",
            status_text,
            msg=(
                f"{rg.STATUS_MD_REL} deve conter o fingerprint com crase fechada: "
                f"`release-status-fingerprint: {expected_fp}`"
            ),
        )

        # Deterministic JSON output across repeated runs
        out1 = rg.format_manifest_json(rg.build_release_gate_manifest(ROOT))
        out2 = rg.format_manifest_json(rg.build_release_gate_manifest(ROOT))
        self.assertEqual(out1, out2)

        # All external gates remain OPEN while code readiness is READY
        gates = manifest["gates"]
        for gate_id in (
            "M1",
            "M4",
            "salesforce_crm_bridge",
            "onprem_operational_signoffs",
            "windows_signed_release",
            "podman_runtime_containment",
            "acal_epistemic_qualification",
            "aaca_algorithmic_competence",
        ):
            self.assertEqual(gates[gate_id]["code_readiness"]["status"], "READY", msg=gate_id)
            self.assertEqual(gates[gate_id]["external_evidence"]["status"], "OPEN", msg=gate_id)
            self.assertEqual(gates[gate_id]["overall_status"], "OPEN", msg=gate_id)

        # Tiered release policy separates Technical Preview from Commercial GA
        tiers = manifest["release_tier"]
        tp = tiers["technical_preview"]
        ga = tiers["commercial_ga"]
        self.assertFalse(tp["claims_production_readiness"])
        self.assertEqual(tp["code_readiness"]["status"], "READY")
        self.assertTrue(tp["code_readiness"]["windows_workflows_sha_pinned"])
        self.assertTrue(tp["code_readiness"]["cosign_oidc_attestation_configured"])
        self.assertTrue(tp["code_readiness"]["windows_msi_marked_unsigned_preview"])
        self.assertEqual(
            tp["external_evidence"]["blocking_gates"], ["M1", "windows_signed_release"]
        )
        self.assertFalse(tp["eligible"])
        self.assertEqual(tp["status"], "OPEN")

        self.assertTrue(ga["claims_production_readiness"])
        self.assertIn("podman_runtime_containment", ga["required_gates"])
        self.assertIn("podman_runtime_containment", ga["external_evidence"]["blocking_gates"])
        self.assertIn("acal_epistemic_qualification", ga["required_gates"])
        self.assertIn("acal_epistemic_qualification", ga["external_evidence"]["blocking_gates"])
        self.assertIn("aaca_algorithmic_competence", ga["required_gates"])
        self.assertIn("aaca_algorithmic_competence", ga["external_evidence"]["blocking_gates"])
        self.assertNotIn("podman_runtime_qualification", ga["required_gates"])
        self.assertNotIn("podman_runtime_qualification", ga["external_evidence"]["blocking_gates"])
        self.assertEqual(ga["onprem_signoffs"]["required_count"], 6)
        self.assertEqual(ga["onprem_signoffs"]["completed_count"], 0)
        self.assertEqual(ga["onprem_signoffs"]["status"], "OPEN")
        self.assertFalse(ga["eligible"])
        self.assertEqual(ga["status"], "OPEN")

    def test_commercial_ga_gates_have_no_duplicates(self) -> None:
        manifest = rg.build_release_gate_manifest(ROOT)
        ga = manifest["release_tier"]["commercial_ga"]
        required_gates = ga["required_gates"]
        blocking_gates = ga["external_evidence"]["blocking_gates"]

        self.assertEqual(len(required_gates), len(set(required_gates)), msg=required_gates)
        self.assertEqual(len(blocking_gates), len(set(blocking_gates)), msg=blocking_gates)
        self.assertEqual(required_gates.count("windows_signed_release"), 1)
        self.assertEqual(required_gates.count("podman_runtime_containment"), 1)
        self.assertEqual(required_gates.count("acal_epistemic_qualification"), 1)
        self.assertEqual(required_gates.count("aaca_algorithmic_competence"), 1)
        self.assertNotIn("podman_runtime_qualification", required_gates)
        self.assertNotIn("podman_runtime_qualification", blocking_gates)

    def test_freshness_check_fails_when_release_workflow_changes_without_status_md_update(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            wf_path = repo / rg.WINDOWS_RELEASE_WORKFLOW_REL
            wf_path.write_text(
                wf_path.read_text(encoding="utf-8") + "\n# simulated workflow tweak\n",
                encoding="utf-8",
            )
            _, errors = rg.run_all_checks(repo)
            self.assertTrue(any("freshness drift" in e for e in errors), msg=errors)

    def test_freshness_check_fails_when_manifest_changes_without_status_md_update(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            # Add valid third-party Gate 0 report and update manifest, but leave docs/STATUS.md stale
            report_path = repo / "docs/evidence/2026-12-12-ext-audit/GATE0-REPORT-ext-partner.md"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(_valid_gate0_report_text(), encoding="utf-8")
            manifest = rg.build_release_gate_manifest(repo)
            (repo / rg.MANIFEST_REL).write_text(rg.format_manifest_json(manifest), encoding="utf-8")
            _, errors = rg.run_all_checks(repo)
            self.assertTrue(any("freshness drift" in e for e in errors), msg=errors)

    def test_unpinned_windows_workflow_marks_technical_preview_code_not_ready(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            wf_path = repo / rg.WINDOWS_MSI_WORKFLOW_REL
            text, replaced = re.subn(
                r"actions/setup-dotnet@[0-9a-f]{40}",
                "actions/setup-dotnet@v6",
                wf_path.read_text(encoding="utf-8"),
                count=1,
            )
            self.assertGreaterEqual(replaced, 1)
            wf_path.write_text(text, encoding="utf-8")
            manifest = rg.build_release_gate_manifest(repo)
            tp = manifest["release_tier"]["technical_preview"]
            self.assertFalse(tp["code_readiness"]["windows_workflows_sha_pinned"])
            self.assertEqual(tp["code_readiness"]["status"], "NOT_READY")

    def test_status_md_rejects_premature_commercial_ga_claim(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            status_path = repo / rg.STATUS_MD_REL
            text = status_path.read_text(encoding="utf-8") + "\n- Commercial GA fechado e pronto.\n"
            status_path.write_text(text, encoding="utf-8")
            _, errors = rg.run_all_checks(repo)
            self.assertTrue(any("Commercial GA" in e for e in errors), msg=errors)

    def test_drift_checker_fails_when_status_md_contradicts_bill_commercial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            status_path = repo / rg.STATUS_MD_REL
            status_path.write_text(
                "# Status\n\n"
                f"- Verificador: `{rg.CANONICAL_GATE0_VERIFIER_REL}`\n"
                "- **Faturamento somente leitura preservado**: `packaging/core/crates/arkhe-platform/src/lib.rs` "
                'permanece inalterado (`status: "draft"`, `collects_payment: false`).\n',
                encoding="utf-8",
            )
            _, errors = rg.run_all_checks(repo)
            self.assertTrue(any("bill_commercial" in e for e in errors), msg=errors)

    def test_drift_checker_fails_when_status_md_contradicts_partner_counts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            status_path = repo / rg.STATUS_MD_REL
            text = status_path.read_text(encoding="utf-8")
            drifted = text.replace("`0/10` entrevistas", "`3/10` entrevistas").replace(
                "`0` clientes pagantes", "`1` cliente pagante"
            )
            status_path.write_text(drifted, encoding="utf-8")
            _, errors = rg.run_all_checks(repo)
            self.assertTrue(any("3/10 discovery interviews" in e for e in errors), msg=errors)
            self.assertTrue(any("1 paying customer(s)" in e for e in errors), msg=errors)

    def test_drift_checker_fails_when_status_md_omits_canonical_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            status_path = repo / rg.STATUS_MD_REL
            text = status_path.read_text(encoding="utf-8").replace(
                rg.CANONICAL_GATE0_VERIFIER_REL, "scripts/check_gate0_report.py"
            )
            status_path.write_text(text, encoding="utf-8")
            _, errors = rg.run_all_checks(repo)
            self.assertTrue(any("canonical Gate 0 verifier" in e for e in errors), msg=errors)

    def test_synthetic_or_draft_entries_never_close_m4(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            partners_path = repo / rg.DESIGN_PARTNERS_REL
            text = partners_path.read_text(encoding="utf-8")
            # Insert a synthetic gate0-lab / draft invoice row in Section 5
            text = text.replace(
                "\n| | | | | | |\n",
                "\n| 2026-12-12 | rafael-arkhe | draft-inv-001 | gate0-lab-receipt | PASS | self |\n",
                1,
            )
            partners_path.write_text(text, encoding="utf-8")
            manifest = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest["gates"]["M4"]["external_evidence"]["paying_customers_count"], 0
            )
            self.assertEqual(manifest["gates"]["M4"]["external_evidence"]["status"], "OPEN")
            self.assertEqual(manifest["gates"]["M4"]["overall_status"], "OPEN")

    def test_valid_external_artifacts_transition_m1_and_m4_to_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))

            # Add valid third-party Gate 0 report
            report_path = repo / "docs/evidence/2026-12-12-ext-audit/GATE0-REPORT-ext-partner.md"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(_valid_gate0_report_text(), encoding="utf-8")

            # Add valid external paying customer in Section 5
            partners_path = repo / rg.DESIGN_PARTNERS_REL
            text = partners_path.read_text(encoding="utf-8").replace(
                "\n| | | | | | |\n",
                "\n| 2026-12-12 | Acme Corp | wire-2026-991 | prod-rcpt-8841 | PASS | CFO Acme |\n",
                1,
            )
            partners_path.write_text(text, encoding="utf-8")

            # Add valid non-synthetic Salesforce sandbox validation evidence
            sf_ev = repo / rg.SALESFORCE_VALIDATION_EVIDENCE_REL
            sf_ev.parent.mkdir(parents=True, exist_ok=True)
            sf_ev.write_text(
                json.dumps(
                    {
                        "is_sandbox": True,
                        "salesforce_compilation_verified": True,
                        "passed": True,
                    }
                ),
                encoding="utf-8",
            )

            manifest = rg.build_release_gate_manifest(repo)
            self.assertEqual(manifest["gates"]["M1"]["external_evidence"]["status"], "CLOSED")
            self.assertEqual(manifest["gates"]["M1"]["overall_status"], "CLOSED")
            self.assertEqual(
                manifest["gates"]["M4"]["external_evidence"]["paying_customers_count"], 1
            )
            self.assertEqual(manifest["gates"]["M4"]["external_evidence"]["status"], "CLOSED")
            self.assertEqual(manifest["gates"]["M4"]["overall_status"], "CLOSED")
            self.assertEqual(
                manifest["gates"]["salesforce_crm_bridge"]["external_evidence"]["status"], "CLOSED"
            )
            self.assertEqual(manifest["gates"]["salesforce_crm_bridge"]["overall_status"], "CLOSED")

    def test_onprem_signoffs_reject_synthetic_and_close_when_all_six_verified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            profile_path = repo / rg.ONPREM_PROFILE_REL
            base_text = profile_path.read_text(encoding="utf-8")

            # Synthetic/author entry must never close a sign-off
            synthetic_text = base_text
            for first_placeholder in (
                "Pending CI run on target commit",
                "Pendente de execução no CI no commit alvo",
            ):
                synthetic_text = synthetic_text.replace(
                    f"| {first_placeholder} | | |",
                    "| PASS | 2026-12-13T01:00:00Z | rafael-arkhe |",
                    1,
                )
            profile_path.write_text(synthetic_text, encoding="utf-8")
            manifest = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest["gates"]["onprem_operational_signoffs"]["external_evidence"][
                    "completed_signoffs_count"
                ],
                0,
            )
            self.assertEqual(
                manifest["gates"]["onprem_operational_signoffs"]["overall_status"], "OPEN"
            )

            # Completing all 6 sign-offs with valid UTC timestamps and real operators closes the gate
            completed_text = base_text
            for placeholder in (
                "Pending CI run on target commit",
                "Pending target host rehearsal",
                "Pending partner billing close",
                "Pendente de execução no CI no commit alvo",
                "Pendente de ensaio no host alvo",
                "Pendente de fechamento de faturamento do parceiro",
            ):
                completed_text = completed_text.replace(
                    f"| {placeholder} | | |",
                    "| PASS | 2026-12-13T02:00:00Z | Ops Engineer (Acme Corp) |",
                )
            profile_path.write_text(completed_text, encoding="utf-8")
            manifest2 = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest2["gates"]["onprem_operational_signoffs"]["external_evidence"][
                    "completed_signoffs_count"
                ],
                6,
            )
            self.assertEqual(
                manifest2["gates"]["onprem_operational_signoffs"]["external_evidence"]["status"],
                "CLOSED",
            )
            self.assertEqual(
                manifest2["gates"]["onprem_operational_signoffs"]["overall_status"], "CLOSED"
            )

    def test_windows_signed_release_rejects_synthetic_and_closes_with_valid_attestation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            ev_path = repo / rg.WINDOWS_ATTESTATION_EVIDENCE_REL
            ev_path.parent.mkdir(parents=True, exist_ok=True)

            # Synthetic attestation must stay OPEN
            ev_path.write_text(
                json.dumps(
                    {
                        "release_tag": "intra-v0.2.0",
                        "authenticode_verified": True,
                        "cosign_attestation_verified": True,
                        "synthetic": True,
                    }
                ),
                encoding="utf-8",
            )
            manifest = rg.build_release_gate_manifest(repo)
            self.assertEqual(manifest["gates"]["windows_signed_release"]["overall_status"], "OPEN")

            # Valid attestation closes the gate
            ev_path.write_text(
                json.dumps(
                    {
                        "release_tag": "intra-v0.2.0",
                        "authenticode_verified": True,
                        "cosign_attestation_verified": True,
                        "signer": "azure-trusted-signing",
                    }
                ),
                encoding="utf-8",
            )
            manifest2 = rg.build_release_gate_manifest(repo)
            self.assertEqual(
                manifest2["gates"]["windows_signed_release"]["code_readiness"][
                    "all_actions_pinned"
                ],
                True,
            )
            self.assertEqual(
                manifest2["gates"]["windows_signed_release"]["external_evidence"]["status"],
                "CLOSED",
            )
            self.assertEqual(
                manifest2["gates"]["windows_signed_release"]["overall_status"], "CLOSED"
            )

    def test_status_md_summary_block_drift_detected_and_synced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            status_path = repo / rg.STATUS_MD_REL
            text = status_path.read_text(encoding="utf-8")
            drifted = text.replace("`0/6` aprovações operacionais", "`6/6` aprovações operacionais")
            status_path.write_text(drifted, encoding="utf-8")
            _, errors = rg.run_all_checks(repo)
            self.assertTrue(any("release gate summary block" in e for e in errors), msg=errors)

            manifest = rg.build_release_gate_manifest(repo)
            rg.sync_status_md(repo, manifest)
            _, errors_after = rg.run_all_checks(repo)
            self.assertEqual(errors_after, [], msg=errors_after)

            expected_fp = rg.compute_release_surface_fingerprint(repo, manifest)
            synced_text = status_path.read_text(encoding="utf-8")
            self.assertIn(
                f"`release-status-fingerprint: {expected_fp}`",
                synced_text,
                msg=(
                    "sync_status_md deve preservar/fechar a crase Markdown em "
                    f"`release-status-fingerprint: {expected_fp}`"
                ),
            )

            # Repeated sync_status_md must remain idempotent and keep closing backtick intact
            rg.sync_status_md(repo, manifest)
            synced_again = status_path.read_text(encoding="utf-8")
            self.assertEqual(synced_again, synced_text)
            self.assertIn(f"`release-status-fingerprint: {expected_fp}`", synced_again)

    def test_arkhe_verify_release_sbom_and_compose_context(self) -> None:
        workflow_text = (ROOT / rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL).read_text(encoding="utf-8")
        sbom_match = re.search(
            r"bash\s+scripts/generate-sbom\.sh\s+\\\n\s+[^\n]+\\\n\s+[^\n]+\\\n\s+(\S+)",
            workflow_text,
        )
        self.assertIsNotNone(
            sbom_match,
            msg="arkhe-verify-release.yml must invoke bash scripts/generate-sbom.sh with PROJECT_DIR",
        )
        project_dir_arg = sbom_match.group(1)
        self.assertEqual(
            project_dir_arg,
            ".",
            msg=(
                "arkhe-verify-release.yml must pass '.' (repository root) as PROJECT_DIR "
                f"to scripts/generate-sbom.sh, got {project_dir_arg!r}"
            ),
        )
        self.assertTrue((ROOT / project_dir_arg / "Cargo.toml").is_file())

        compose_path = ROOT / "packaging/core/deploy/compose.yaml"
        compose_text = compose_path.read_text(encoding="utf-8")
        self.assertIn("context: ../../..", compose_text)
        self.assertIn("dockerfile: packaging/core/deploy/Dockerfile", compose_text)
        self.assertTrue((compose_path.parent / "../../.." / "Cargo.toml").resolve().is_file())
        self.assertTrue(
            (compose_path.parent / "../../.." / "packaging/core/deploy/Dockerfile")
            .resolve()
            .is_file()
        )
        self.assertIn("/docker-entrypoint-initdb.d:ro", compose_text)

        cloud_validator_dir = str(ROOT / "packaging/core/deploy/cloud")
        if cloud_validator_dir not in sys.path:
            sys.path.insert(0, cloud_validator_dir)
        import validate_cloud_manifests as vcm  # noqa: E402

        self.assertEqual(vcm.check_compose_initdb(compose_path), [])

        with tempfile.TemporaryDirectory() as td:
            tmp_deploy = Path(td) / "deploy"
            tmp_deploy.mkdir(parents=True, exist_ok=True)

            # Removing /docker-entrypoint-initdb.d mount must fail validation
            no_mount_compose = tmp_deploy / "compose.yaml"
            no_mount_compose.write_text(
                "\n".join(
                    line
                    for line in compose_text.splitlines()
                    if "/docker-entrypoint-initdb.d" not in line
                )
                + "\n",
                encoding="utf-8",
            )
            no_mount_errors = vcm.check_compose_initdb(no_mount_compose)
            self.assertTrue(
                any("/docker-entrypoint-initdb.d" in err for err in no_mount_errors),
                msg=no_mount_errors,
            )

            # Duplicate numeric migration prefixes must fail validation
            dup_dir = tmp_deploy / "initdb"
            dup_dir.mkdir(parents=True, exist_ok=True)
            (dup_dir / "20261217000001_first.sql").write_text(
                "CREATE TABLE revoked_tokens ();\n", encoding="utf-8"
            )
            (dup_dir / "20261217000001_second.sql").write_text(
                "CREATE FUNCTION arkhe_list_active_revoked_tokens() RETURNS void LANGUAGE sql AS $$ $$;",
                encoding="utf-8",
            )
            dup_compose = tmp_deploy / "compose_dup.yaml"
            dup_compose.write_text(
                "services:\n"
                "  postgres:\n"
                "    image: postgres:16\n"
                "    volumes:\n"
                "      - pg:/var/lib/postgresql/data\n"
                "      - ./initdb:/docker-entrypoint-initdb.d:ro\n",
                encoding="utf-8",
            )
            dup_errors = vcm.check_compose_initdb(dup_compose)
            self.assertTrue(
                any("duplicate migration numeric prefix" in err for err in dup_errors),
                msg=dup_errors,
            )

    def _parse_docker_image_steps(
        self, workflow_text: str, *, use_pyyaml: bool
    ) -> list[dict[str, object]]:
        if use_pyyaml:
            import yaml  # type: ignore[import-untyped]

            parsed = yaml.safe_load(workflow_text)
            self.assertIsInstance(parsed, dict)
            docker_job = parsed.get("jobs", {}).get("docker-image", {})
            steps = docker_job.get("steps", [])
            self.assertIsInstance(steps, list)
            return steps

        # Fallback stdlib determinístico para runners `python -m unittest` sem PyYAML.
        job_match = re.search(
            r"^  docker-image:\n(?P<body>(?:^(?:    .*|\s*)\n)*)",
            workflow_text,
            flags=re.MULTILINE,
        )
        self.assertIsNotNone(job_match, msg="Job docker-image ausente em arkhe-verify-release.yml")
        assert job_match is not None
        body = job_match.group("body")
        steps_match = re.search(
            r"^    steps:\n(?P<steps>(?:^(?:      .*|\s*)\n)*)",
            body,
            flags=re.MULTILINE,
        )
        self.assertIsNotNone(steps_match, msg="Bloco steps ausente em jobs.docker-image")
        assert steps_match is not None
        steps: list[dict[str, object]] = []
        current: dict[str, object] | None = None
        in_with = False
        in_run = False
        for raw_line in steps_match.group("steps").splitlines():
            if raw_line.startswith("      - "):
                if current is not None:
                    steps.append(current)
                current = {}
                in_with = False
                in_run = False
                entry = raw_line[len("      - ") :].strip()
                if ":" in entry:
                    k, v = entry.split(":", 1)
                    val_raw = v.strip().split(" #", 1)[0].strip().strip("'\"")
                    val: object = (
                        True if val_raw == "true" else False if val_raw == "false" else val_raw
                    )
                    current[k.strip()] = val
            elif (
                current is not None
                and raw_line.startswith("        ")
                and not raw_line.startswith("          ")
            ):
                entry = raw_line.strip()
                if entry == "with:":
                    in_with = True
                    in_run = False
                    current["with"] = {}
                elif ":" in entry and not entry.startswith("#"):
                    in_with = False
                    k, v = entry.split(":", 1)
                    key = k.strip()
                    val_raw = v.strip().split(" #", 1)[0].strip().strip("'\"")
                    if key == "run" and val_raw in {"|", ">", "|-", ">-"}:
                        in_run = True
                        current["run"] = ""
                    else:
                        in_run = False
                        val = (
                            True if val_raw == "true" else False if val_raw == "false" else val_raw
                        )
                        current[key] = val
            elif current is not None and in_with and raw_line.startswith("          "):
                entry = raw_line.strip()
                if ":" in entry and not entry.startswith("#"):
                    k, v = entry.split(":", 1)
                    val_raw = v.strip().split(" #", 1)[0].strip().strip("'\"")
                    val = True if val_raw == "true" else False if val_raw == "false" else val_raw
                    with_map = current.setdefault("with", {})
                    assert isinstance(with_map, dict)
                    with_map[k.strip()] = val
            elif current is not None and in_run and raw_line.startswith("          "):
                existing_run = str(current.get("run", ""))
                current["run"] = (
                    f"{existing_run}\n{raw_line[10:]}" if existing_run else raw_line[10:]
                )
        if current is not None:
            steps.append(current)
        return steps

    def _parse_sign_and_attest_release_needs(
        self, workflow_text: str, *, use_pyyaml: bool
    ) -> list[str]:
        if use_pyyaml:
            import yaml  # type: ignore[import-untyped]

            parsed = yaml.safe_load(workflow_text)
            self.assertIsInstance(parsed, dict)
            sign_job = parsed.get("jobs", {}).get("sign-and-attest-release", {})
            raw_sign_needs = sign_job.get("needs", [])
            return [raw_sign_needs] if isinstance(raw_sign_needs, str) else list(raw_sign_needs)

        sign_match = re.search(
            r"^  sign-and-attest-release:\n(?P<body>(?:^(?:    .*|\s*)\n)*)",
            workflow_text,
            flags=re.MULTILINE,
        )
        sign_needs: list[str] = []
        if sign_match is not None:
            sign_body = sign_match.group("body")
            inline_needs = re.search(
                r"^    needs:\s*\[(?P<items>[^\]]*)\]",
                sign_body,
                flags=re.MULTILINE,
            )
            if inline_needs is not None:
                sign_needs = [
                    item.strip().strip("'\"")
                    for item in inline_needs.group("items").split(",")
                    if item.strip()
                ]
            else:
                scalar_needs = re.search(
                    r"^    needs:\s*(?P<item>[^\s#]+)",
                    sign_body,
                    flags=re.MULTILINE,
                )
                if scalar_needs is not None:
                    sign_needs = [scalar_needs.group("item").strip().strip("'\"")]
                else:
                    block_needs = re.search(
                        r"^    needs:\s*\n(?P<items>(?:^      -\s+.*\n)+)",
                        sign_body,
                        flags=re.MULTILINE,
                    )
                    if block_needs is not None:
                        sign_needs = [
                            line.strip()[2:].strip().strip("'\"")
                            for line in block_needs.group("items").splitlines()
                            if line.strip().startswith("- ")
                        ]
        return sign_needs

    def _assert_verify_release_workflow_enforces_pre_push_trivy_image_gate(
        self, *, use_pyyaml: bool
    ) -> None:
        workflow_path = ROOT / rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL
        workflow_text = workflow_path.read_text(encoding="utf-8")
        expected_trivy_uses = "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25"
        steps = self._parse_docker_image_steps(workflow_text, use_pyyaml=use_pyyaml)
        sign_needs = self._parse_sign_and_attest_release_needs(workflow_text, use_pyyaml=use_pyyaml)

        build_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if isinstance(s, dict)
                and (
                    "arkhe-provenance-mcp:local" in str(s.get("name", ""))
                    or "docker build -f packaging/core/deploy/Dockerfile" in str(s.get("run", ""))
                )
            ),
            None,
        )
        smoke_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if isinstance(s, dict)
                and "docker compose -p arkhe-verify-ci up" in str(s.get("run", ""))
            ),
            None,
        )
        trivy_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if isinstance(s, dict) and str(s.get("uses", "")).strip() == expected_trivy_uses
            ),
            None,
        )
        login_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if isinstance(s, dict) and str(s.get("uses", "")).startswith("docker/login-action@")
            ),
            None,
        )
        publish_idx = next(
            (i for i, s in enumerate(steps) if isinstance(s, dict) and s.get("id") == "publish"),
            None,
        )

        self.assertIsNotNone(build_idx, msg="Step de build local da imagem ausente em docker-image")
        self.assertIsNotNone(smoke_idx, msg="docker-image deve executar smoke test compose local")
        self.assertIsNotNone(
            trivy_idx,
            msg=(
                "arkhe-verify-release.yml deve executar step pré-push com "
                f"`{expected_trivy_uses}` no job docker-image."
            ),
        )
        self.assertIsNotNone(login_idx, msg="Step docker/login-action ausente em docker-image")
        self.assertIsNotNone(publish_idx, msg="Step id: publish ausente em docker-image")
        assert build_idx is not None and smoke_idx is not None and trivy_idx is not None
        assert login_idx is not None and publish_idx is not None

        self.assertLess(
            build_idx,
            smoke_idx,
            msg="Build local de arkhe-provenance-mcp:local deve preceder o smoke test compose.",
        )
        self.assertLess(
            smoke_idx,
            trivy_idx,
            msg="Varredura Trivy deve executar após o build e smoke test local da imagem.",
        )
        self.assertLess(
            trivy_idx,
            login_idx,
            msg="Varredura Trivy deve executar antes do login no GHCR.",
        )
        self.assertLess(
            trivy_idx,
            publish_idx,
            msg="Varredura Trivy deve bloquear antes do push no GHCR e da assinatura Cosign.",
        )

        trivy_step = steps[trivy_idx]
        self.assertIsInstance(trivy_step, dict)
        self.assertNotEqual(
            trivy_step.get("continue-on-error"),
            True,
            msg="Step Trivy pré-push deve ser fail-closed (sem continue-on-error: true).",
        )
        trivy_with = trivy_step.get("with", {})
        self.assertIsInstance(trivy_with, dict)
        self.assertEqual(trivy_with.get("scan-type"), "image")
        self.assertEqual(trivy_with.get("image-ref"), "arkhe-provenance-mcp:local")
        scanners = {
            token.strip()
            for token in str(trivy_with.get("scanners", "")).split(",")
            if token.strip()
        }
        self.assertTrue(
            {"vuln", "secret"}.issubset(scanners),
            msg=f"Trivy scanners deve incluir vuln e secret, obtido: {trivy_with.get('scanners')!r}",
        )
        severities = {
            token.strip()
            for token in str(trivy_with.get("severity", "")).split(",")
            if token.strip()
        }
        self.assertTrue(
            {"HIGH", "CRITICAL"}.issubset(severities),
            msg=f"Trivy severity deve incluir HIGH e CRITICAL, obtido: {trivy_with.get('severity')!r}",
        )
        self.assertIs(
            trivy_with.get("ignore-unfixed"),
            True,
            msg=f"Trivy deve definir ignore-unfixed: true, obtido: {trivy_with.get('ignore-unfixed')!r}",
        )
        self.assertEqual(
            str(trivy_with.get("exit-code")),
            "1",
            msg=f"Trivy deve falhar fechado com exit-code: '1', obtido: {trivy_with.get('exit-code')!r}",
        )
        self.assertIn(
            "docker-image",
            sign_needs,
            msg="sign-and-attest-release deve depender de docker-image para bloquear assinatura Cosign sem Trivy.",
        )

    def test_verify_release_workflow_enforces_pre_push_trivy_image_gate(self) -> None:
        try:
            import yaml  # type: ignore[import-untyped]  # noqa: F401
        except ModuleNotFoundError:
            has_pyyaml = False
        else:
            has_pyyaml = True

        parsers = (False, True) if has_pyyaml else (False,)
        for use_pyyaml in parsers:
            with self.subTest(parser="pyyaml" if use_pyyaml else "stdlib"):
                self._assert_verify_release_workflow_enforces_pre_push_trivy_image_gate(
                    use_pyyaml=use_pyyaml
                )

    def test_provenance_mcp_dockerfile_uses_distroless_nonroot(self) -> None:
        dockerfile_path = ROOT / "packaging/core/deploy/Dockerfile"
        content = dockerfile_path.read_text(encoding="utf-8")
        lines = [
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        from_lines = [line for line in lines if line.upper().startswith("FROM ")]
        self.assertGreaterEqual(
            len(from_lines),
            2,
            msg=f"packaging/core/deploy/Dockerfile deve ser multi-estágio (builder + distroless): {from_lines}",
        )
        self.assertRegex(
            from_lines[0],
            r"^FROM\s+(?:docker\.io/library/)?rust:\S+\s+AS\s+build$",
            msg=f"Estágio builder inesperado em packaging/core/deploy/Dockerfile: {from_lines[0]!r}",
        )
        self.assertEqual(
            from_lines[-1],
            "FROM gcr.io/distroless/cc-debian12:nonroot",
            msg=(
                "Estágio final de packaging/core/deploy/Dockerfile deve usar "
                f"`FROM gcr.io/distroless/cc-debian12:nonroot`, obtido: {from_lines[-1]!r}"
            ),
        )
        self.assertNotIn(
            "debian:bookworm-slim",
            content,
            msg="packaging/core/deploy/Dockerfile não pode mais usar debian:bookworm-slim no runtime.",
        )
        self.assertIn(
            "COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt",
            content,
            msg="Estágio distroless deve copiar os certificados CA do builder.",
        )
        self.assertIn(
            "USER nonroot:nonroot",
            lines,
            msg="Estágio distroless deve declarar explicitamente `USER nonroot:nonroot`.",
        )
        self.assertNotIn(
            "USER root",
            lines,
            msg="packaging/core/deploy/Dockerfile não pode executar como root.",
        )
        self.assertNotIn(
            "CMD-SHELL",
            content,
            msg="Imagem distroless sem shell não pode declarar HEALTHCHECK baseado em CMD-SHELL.",
        )
        self.assertIn(
            'ENTRYPOINT ["/usr/local/bin/arkhe-provenance-mcp"]',
            lines,
            msg="ENTRYPOINT deve usar forma exec com caminho absoluto `/usr/local/bin/arkhe-provenance-mcp`.",
        )

    def test_cognitive_m1_m4_bundles_require_valid_acal_attestation_to_close_gates(self) -> None:
        import base64

        import verify_release_evidence as ev  # noqa: E402

        valid_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        def _sign(payload: dict, signer: str, cosign_name: str) -> dict:
            bundle = dict(payload)
            bundle["signature"] = {
                "schema": ev.SIGNATURE_SCHEMA,
                "signature_scheme": "cosign-oidc-bundle-v0.3",
                "payload_sha256": ev.compute_canonical_payload_sha256(bundle),
                "signer_identity": signer,
                "signed_at_utc": "2026-12-12T12:00:00Z",
                "git_commit": bundle.get("commit_sha")
                or bundle.get("target_commit_sha")
                or "cebf25e00ac253fb63615bc8073fb97ac382f1a7",
                "workload_id": valid_digest,
                "trusted_base_manifest_sha256": valid_digest,
                "oidc_issuer": "https://token.actions.githubusercontent.com",
                "certificate_identity": "https://github.com/acme/audit/.github/workflows/verify.yml@refs/heads/main",
                "cosign_bundle_path": cosign_name,
            }
            return bundle

        def _write_signed(directory: Path, filename: str, payload: dict, signer: str) -> None:
            cosign_name = f"{filename}.sigstore.json"
            signed = _sign(payload, signer, cosign_name)
            statement = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [
                    {"name": filename, "digest": {"sha256": signed["signature"]["payload_sha256"]}}
                ],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {},
            }
            cosign = {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"certificate": {"rawBytes": ""}},
                "dsseEnvelope": {
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode(
                        "ascii"
                    ),
                    "signatures": [],
                },
            }
            (directory / cosign_name).write_text(json.dumps(cosign), encoding="utf-8")
            (directory / filename).write_text(json.dumps(signed), encoding="utf-8")

        m1_base = {
            "schema": ev.SCHEMA_M1,
            "authority": False,
            "gate": "M1",
            "release_tag": "arkhe-verify-v0.1.0-alpha.1",
            "commit_sha": "cebf25e00ac253fb63615bc8073fb97ac382f1a7",
            "ci_run_id": "45625806852",
            "auditor": "Acme Security Labs (@ext-auditor)",
            "executed_at_utc": "2026-12-12T10:00:00Z",
            "os_arch": "Ubuntu 24.04 x86_64",
            "archive": VALID_LINUX_ARCHIVE,
            "archive_sha256": VALID_LINUX_SHA256,
            "report_path": "docs/evidence/2026-12-12-acme/GATE0-REPORT-acme.md",
            "report_sha256": VALID_LINUX_SHA256,
            "verdicts_checked": 9,
            "verdicts_passed": 9,
            "sigstore_verified": True,
            "independence_confirmed": True,
            "clean_environment_confirmed": True,
            "no_private_secrets_confirmed": True,
            "packages_cognitive_modules": True,
            "prereg_manifest_ref": {
                "manifest_path": "docs/preregistration/m1-gate0-prereg.v1.json",
                "manifest_sha256": VALID_LINUX_SHA256,
                "signed_at_utc": "2026-12-12T09:00:00Z",
                "signature_scheme": "cosign-oidc-bundle-v0.3",
            },
            "trusted_base_manifest": {
                "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
                "gate_id": ev.GATE_ID_M1,
                "source_hash": VALID_LINUX_SHA256,
                "binary_hash": VALID_LINUX_SHA256,
                "proof_hash": VALID_LINUX_SHA256,
                "compiler_version": "rustc 1.100.1",
                "trusted_keys": [
                    {
                        "key_id": "acme-audit-key-01",
                        "algorithm": "cosign-oidc-ecdsa-p256",
                        "public_key_sha256": VALID_LINUX_SHA256,
                    }
                ],
                "tau_classification": "CONFIRMADO",
            },
        }
        m4_base = {
            "schema": ev.SCHEMA_M4,
            "authority": False,
            "gate": "M4",
            "invoice_id": "inv-2026-0001",
            "invoice_status": "issued",
            "collects_payment": True,
            "payer_organization": "Acme Corp",
            "payment_reference": "wire-2026-991",
            "settlement_adapter": "stripe-live",
            "settled_at_utc": "2026-12-12T11:00:00Z",
            "production_receipt_id": "prod-rcpt-8841",
            "production_receipt_overall": "PASS",
            "trust_root_purpose": "acme-production-v1",
            "reconcile_ok": True,
            "witness": "CFO Acme Corp",
            "packages_cognitive_modules": True,
            "prereg_manifest_ref": {
                "manifest_path": "docs/preregistration/m4-payment-prereg.v1.json",
                "manifest_sha256": VALID_LINUX_SHA256,
                "signed_at_utc": "2026-12-12T10:00:00Z",
                "signature_scheme": "cosign-oidc-bundle-v0.3",
            },
            "trusted_base_manifest": {
                "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
                "gate_id": ev.GATE_ID_M4,
                "source_hash": VALID_LINUX_SHA256,
                "binary_hash": VALID_LINUX_SHA256,
                "proof_hash": VALID_LINUX_SHA256,
                "compiler_version": "rustc 1.100.1",
                "trusted_keys": [
                    {
                        "key_id": "acme-billing-key-01",
                        "algorithm": "cosign-oidc-ecdsa-p256",
                        "public_key_sha256": VALID_LINUX_SHA256,
                    }
                ],
                "tau_classification": "CONFIRMADO",
            },
        }

        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            ledger = repo / rg.EVIDENCE_LEDGER_REL
            ledger.mkdir(parents=True, exist_ok=True)

            # Unattested cognitive M1 and unattested CONFIRMADO M4 must keep both gates OPEN
            _write_signed(ledger, "m1.json", m1_base, "auditor@acme.org")
            _write_signed(
                ledger, "m4.json", {**m4_base, "epistemic_label": "CONFIRMADO"}, "cfo@acme.org"
            )
            manifest_blocked = rg.build_release_gate_manifest(repo)
            self.assertEqual(manifest_blocked["gates"]["M1"]["overall_status"], "OPEN")
            self.assertEqual(manifest_blocked["gates"]["M4"]["overall_status"], "OPEN")

            # Valid ACAL epistemic attestation + independent replication closes both M1 and M4
            valid_att = {
                "tau_floor": 0.9,
                "ablation_verdict": "PASS",
                "ablation_seed": 7,
                "ablation_report_sha256": VALID_LINUX_SHA256,
                "epistemic_label": "CONFIRMADO",
                "attestation_digest": valid_digest,
            }

            def _make_repl(cosign_name: str) -> dict:
                repl_payload = {
                    "replicator_org": "Independent Replication Lab",
                    "coi_declaration_status": ev.REPLICATION_COI_NO_CONFLICT,
                    "no_coi_attestation": True,
                    "replicated_artifact_sha256": VALID_LINUX_SHA256,
                    "reproduction_report_sha256": valid_digest,
                }
                signed_repl = _sign(repl_payload, "replicator@independent-lab.org", cosign_name)
                statement = {
                    "_type": "https://in-toto.io/Statement/v1",
                    "subject": [
                        {
                            "name": cosign_name,
                            "digest": {"sha256": signed_repl["signature"]["payload_sha256"]},
                        }
                    ],
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "predicate": {},
                }
                cosign = {
                    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "verificationMaterial": {"certificate": {"rawBytes": ""}},
                    "dsseEnvelope": {
                        "payloadType": "application/vnd.in-toto+json",
                        "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode(
                            "ascii"
                        ),
                        "signatures": [],
                    },
                }
                (ledger / cosign_name).write_text(json.dumps(cosign), encoding="utf-8")
                return signed_repl

            _write_signed(
                ledger,
                "m1.json",
                {
                    **m1_base,
                    "epistemic_label": "CONFIRMADO",
                    "acal_epistemic_attestation": valid_att,
                    "independent_replication_bundle": _make_repl("m1.repl.sigstore.json"),
                },
                "auditor@acme.org",
            )
            _write_signed(
                ledger,
                "m4.json",
                {
                    **m4_base,
                    "epistemic_label": "CONFIRMADO",
                    "acal_epistemic_attestation": valid_att,
                    "independent_replication_bundle": _make_repl("m4.repl.sigstore.json"),
                },
                "cfo@acme.org",
            )
            manifest_closed = rg.build_release_gate_manifest(repo)
            self.assertEqual(manifest_closed["gates"]["M1"]["overall_status"], "CLOSED")
            self.assertEqual(manifest_closed["gates"]["M4"]["overall_status"], "CLOSED")

    def test_release_workflows_call_reusable_release_train_gate(self) -> None:
        errors = rg.check_reusable_release_train_gate_contract(ROOT)
        self.assertEqual(errors, [], msg=errors)

        with tempfile.TemporaryDirectory() as td:
            # Removing workflow_call from release-train-gate.yml must fail closed
            repo_no_call = _copy_minimal_repo(Path(td) / "no-call")
            gate_path = repo_no_call / rg.RELEASE_TRAIN_WORKFLOW_REL
            gate_path.write_text(
                gate_path.read_text(encoding="utf-8").replace(
                    "workflow_call:", "workflow_disabled:"
                ),
                encoding="utf-8",
            )
            no_call_errors = rg.check_reusable_release_train_gate_contract(repo_no_call)
            self.assertTrue(
                any("workflow_call" in err for err in no_call_errors),
                msg=no_call_errors,
            )

            # Removing release-train-gate from needs in each caller workflow must fail closed
            for wf_rel in (
                rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
                rg.WINDOWS_RELEASE_WORKFLOW_REL,
                rg.SALESFORCE_PROMOTE_WORKFLOW_REL,
            ):
                repo_mut = _copy_minimal_repo(Path(td) / Path(wf_rel).stem)
                wf_path = repo_mut / wf_rel
                mutated = re.sub(
                    r"(needs:\s*\[[^\]]*?)(?:,\s*)?release-train-gate(?:\s*,)?",
                    r"\1",
                    wf_path.read_text(encoding="utf-8"),
                )
                wf_path.write_text(mutated, encoding="utf-8")
                mut_errors = rg.check_reusable_release_train_gate_contract(repo_mut)
                self.assertTrue(
                    any(wf_rel in err and "needs" in err for err in mut_errors),
                    msg=f"Expected failure when removing release-train-gate from needs in {wf_rel}, got {mut_errors}",
                )

    def test_publish_and_promote_workflows_require_release_evidence_ledger_gate(self) -> None:
        required_workflows = (
            (rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL, "publish-release", "technical_preview"),
            (rg.WINDOWS_RELEASE_WORKFLOW_REL, "publish-release", "commercial_ga"),
            (rg.SALESFORCE_PROMOTE_WORKFLOW_REL, "promote", "commercial_ga"),
        )
        for wf_rel, target_job, expected_tier in required_workflows:
            wf_path = ROOT / wf_rel
            self.assertTrue(wf_path.is_file(), msg=f"Missing workflow: {wf_rel}")
            jobs = rg._parse_workflow_jobs(wf_path.read_text(encoding="utf-8"))
            self.assertIn(
                rg.RELEASE_TRAIN_GATE_JOB_ID,
                jobs,
                msg=f"{wf_rel} must define job `{rg.RELEASE_TRAIN_GATE_JOB_ID}`",
            )
            self.assertIn(target_job, jobs, msg=f"{wf_rel} missing target job `{target_job}`")
            needs = rg._extract_job_needs(jobs[target_job])
            self.assertIn(
                rg.RELEASE_TRAIN_GATE_JOB_ID,
                needs,
                msg=f"{wf_rel}: `{target_job}` must depend on `{rg.RELEASE_TRAIN_GATE_JOB_ID}`",
            )
            self.assertIn(
                rg.REUSABLE_RELEASE_TRAIN_GATE_USES,
                jobs[rg.RELEASE_TRAIN_GATE_JOB_ID],
                msg=f"{wf_rel}: `{rg.RELEASE_TRAIN_GATE_JOB_ID}` must call `{rg.REUSABLE_RELEASE_TRAIN_GATE_USES}`",
            )
            self.assertIn(
                f"tier: {expected_tier}",
                jobs[rg.RELEASE_TRAIN_GATE_JOB_ID],
                msg=f"{wf_rel}: `{rg.RELEASE_TRAIN_GATE_JOB_ID}` must pass `tier: {expected_tier}`",
            )

        gate_jobs = rg._parse_workflow_jobs(
            (ROOT / rg.RELEASE_TRAIN_WORKFLOW_REL).read_text(encoding="utf-8")
        )
        self.assertEqual(
            rg._job_has_valid_evidence_ledger_commands(
                gate_jobs[rg.RELEASE_TRAIN_LEDGER_GATE_JOB],
            ),
            [],
        )
        self.assertEqual(rg.check_release_workflow_ledger_gates(ROOT), [])

        # Mutation check: removing the gate from `needs:` or removing verify_release_evidence.py must fail closed
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            win_wf = repo / rg.WINDOWS_RELEASE_WORKFLOW_REL
            original_win = win_wf.read_text(encoding="utf-8")
            mutated_needs = original_win.replace(f", {rg.RELEASE_TRAIN_GATE_JOB_ID}", "").replace(
                f"- {rg.RELEASE_TRAIN_GATE_JOB_ID}", ""
            )
            win_wf.write_text(mutated_needs, encoding="utf-8")
            needs_errors = rg.check_release_workflow_ledger_gates(repo)
            self.assertTrue(
                any(rg.WINDOWS_RELEASE_WORKFLOW_REL in err for err in needs_errors),
                msg=needs_errors,
            )
            win_wf.write_text(original_win, encoding="utf-8")

            gate_wf = repo / rg.RELEASE_TRAIN_WORKFLOW_REL
            original_gate = gate_wf.read_text(encoding="utf-8")
            gate_wf.write_text(
                original_gate.replace("--evaluate-release-train", "--dry-run"),
                encoding="utf-8",
            )
            cmd_errors = rg.check_release_workflow_ledger_gates(repo)
            self.assertTrue(
                any(
                    rg.RELEASE_TRAIN_WORKFLOW_REL in err and "verify_release_evidence.py" in err
                    for err in cmd_errors
                ),
                msg=cmd_errors,
            )

    def test_precommit_release_gates_hook_triggers_on_freshness_watched_paths(self) -> None:
        precommit_path = ROOT / ".pre-commit-config.yaml"
        self.assertTrue(precommit_path.is_file(), msg="Missing .pre-commit-config.yaml")

        lines = precommit_path.read_text(encoding="utf-8").splitlines()
        hook_fields: dict[str, str] | None = None
        hook_indent: int | None = None

        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))

            if hook_fields is None:
                if stripped == "- id: release-gates":
                    hook_fields = {"id": "release-gates"}
                    hook_indent = indent
                continue

            assert hook_indent is not None
            if indent <= hook_indent:
                break

            key, sep, raw_value = stripped.partition(":")
            if not sep:
                continue
            value = raw_value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            hook_fields[key.strip()] = value

        self.assertIsNotNone(
            hook_fields,
            msg="Hook `release-gates` não encontrado em .pre-commit-config.yaml.",
        )
        assert hook_fields is not None

        self.assertIn(
            "scripts/check_release_gates.py --check",
            hook_fields.get("entry", ""),
            msg=f"Entry inesperada no hook release-gates: {hook_fields!r}",
        )
        self.assertEqual(
            hook_fields.get("pass_filenames"),
            "false",
            msg=f"Hook release-gates deve definir pass_filenames: false ({hook_fields!r})",
        )
        self.assertNotIn(
            "manual",
            hook_fields.get("stages", ""),
            msg=(
                "Hook `release-gates` não pode ficar restrito a `stages: [manual]`; "
                "deve executar automaticamente em commits que alterem FRESHNESS_WATCHED_PATHS."
            ),
        )

        files_regex = hook_fields.get("files")
        self.assertTrue(
            files_regex,
            msg="Hook `release-gates` deve declarar filtro `files:` cobrindo FRESHNESS_WATCHED_PATHS e docs/STATUS.md.",
        )
        assert files_regex is not None
        pattern = re.compile(files_regex)

        watched_paths = tuple(rg.FRESHNESS_WATCHED_PATHS) + (rg.STATUS_MD_REL,)
        for watched_path in watched_paths:
            self.assertIsNotNone(
                pattern.search(watched_path),
                msg=(
                    f"Filtro `files: {files_regex!r}` do hook `release-gates` não casa com "
                    f"caminho monitorado `{watched_path}`."
                ),
            )

        for unrelated_path in ("README.md", ".github/workflows/ci.yml"):
            self.assertIsNone(
                pattern.search(unrelated_path),
                msg=(
                    f"Filtro `files: {files_regex!r}` do hook `release-gates` não deve "
                    f"disparar para arquivo não relacionado `{unrelated_path}`."
                ),
            )

    def test_gate0_workflow_runs_all_release_gate_and_sandbox_qualification_suites(self) -> None:
        wf_path = ROOT / rg.GATE0_WORKFLOW_REL
        self.assertTrue(wf_path.is_file(), msg=f"Workflow ausente: {rg.GATE0_WORKFLOW_REL}")
        wf_text = wf_path.read_text(encoding="utf-8")

        tests_dir = ROOT / "scripts" / "tests"
        required_suites = sorted(
            {
                *(p.name for p in tests_dir.glob("test_release_*gate*.py")),
                "test_release_sandbox_qualification.py",
            }
        )
        self.assertGreaterEqual(
            len(required_suites),
            7,
            msg=f"Esperadas todas as suítes de governança de release, encontrado: {required_suites}",
        )
        for suite_name in required_suites:
            self.assertTrue(
                (tests_dir / suite_name).is_file(),
                msg=f"Suíte esperada não encontrada em scripts/tests/: {suite_name}",
            )
            self.assertIn(
                suite_name,
                wf_text,
                msg=(
                    f"{rg.GATE0_WORKFLOW_REL} deve executar a suíte `{suite_name}` "
                    "no passo de testes de governança de release."
                ),
            )

        self.assertGreaterEqual(
            wf_text.count('"scripts/release_governance_contract.py"'),
            2,
            msg=(
                f"{rg.GATE0_WORKFLOW_REL} deve monitorar `scripts/release_governance_contract.py` "
                "nos filtros pull_request.paths e push.paths."
            ),
        )
        self.assertGreaterEqual(
            wf_text.count('"scripts/tests/test_release_*.py"'),
            2,
            msg=(
                f"{rg.GATE0_WORKFLOW_REL} deve monitorar `scripts/tests/test_release_*.py` "
                "nos filtros pull_request.paths e push.paths."
            ),
        )

    def test_makefile_and_ci_isolate_release_tcb_unittest_processes(self) -> None:
        monolithic_re = re.compile(r"unittest\s+discover\s+-s\s+scripts/tests(?:\s+-v)?\s*$")
        tcb_pattern_re = re.compile(
            r"""unittest\s+discover\s+-s\s+scripts/tests\s+-p\s+['"]test_\*release_\*\.py['"]"""
        )

        # 1. Makefile (alvo `test`)
        makefile_lines = (ROOT / "Makefile").read_text(encoding="utf-8").splitlines()
        test_recipe: list[str] = []
        in_test_target = False
        for line in makefile_lines:
            if not in_test_target:
                if re.match(r"^test\s*:", line):
                    in_test_target = True
                continue
            if line.startswith("\t"):
                test_recipe.append(line.strip())
            elif line.strip() and not line.lstrip().startswith("#"):
                break

        self.assertTrue(test_recipe, msg="Alvo `test:` não encontrado em Makefile.")
        self.assertFalse(
            any(monolithic_re.search(cmd) for cmd in test_recipe),
            msg=(
                "Makefile (alvo `test`) não pode executar `unittest discover -s scripts/tests` "
                f"monoliticamente no mesmo processo Python: {test_recipe!r}"
            ),
        )
        self.assertTrue(
            any(tcb_pattern_re.search(cmd) for cmd in test_recipe),
            msg=(
                "Makefile (alvo `test`) deve executar `test_*release_*.py` em processo "
                f"Python isolado de TCB: {test_recipe!r}"
            ),
        )
        self.assertTrue(
            any(
                "scripts/tests" in cmd
                and "test_*release_*.py" in cmd
                and not tcb_pattern_re.search(cmd)
                for cmd in test_recipe
            ),
            msg=(
                "Makefile (alvo `test`) deve executar as demais suítes não-TCB de "
                f"`scripts/tests` em processo Python separado: {test_recipe!r}"
            ),
        )

        # 2. .github/workflows/ci.yml (passos `readiness-tests*`)
        ci_lines = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8").splitlines()
        readiness_lines = [line.strip() for line in ci_lines if "readiness-tests" in line]
        self.assertTrue(
            readiness_lines,
            msg="Passos `readiness-tests` não encontrados em .github/workflows/ci.yml.",
        )
        self.assertFalse(
            any(monolithic_re.search(line) for line in readiness_lines),
            msg=(
                ".github/workflows/ci.yml (`readiness-tests`) não pode executar "
                "`unittest discover -s scripts/tests` monoliticamente no mesmo processo Python: "
                f"{readiness_lines!r}"
            ),
        )
        self.assertTrue(
            any(tcb_pattern_re.search(line) for line in readiness_lines),
            msg=(
                ".github/workflows/ci.yml (`readiness-tests`) deve executar "
                "`test_*release_*.py` em processo Python isolado de TCB: "
                f"{readiness_lines!r}"
            ),
        )
        self.assertTrue(
            any(
                "readiness-tests --" in line
                and "scripts/tests" in line
                and "test_*release_*.py" in line
                and not tcb_pattern_re.search(line)
                for line in readiness_lines
            ),
            msg=(
                ".github/workflows/ci.yml (`readiness-tests`) deve executar as demais "
                f"suítes não-TCB em processo Python separado: {readiness_lines!r}"
            ),
        )

        # 3. .github/workflows/monorepo-ci.yml (job `python-runtime`)
        monorepo_jobs = rg._parse_workflow_jobs(
            (ROOT / ".github/workflows/monorepo-ci.yml").read_text(encoding="utf-8")
        )
        self.assertIn(
            "python-runtime",
            monorepo_jobs,
            msg="Job `python-runtime` não encontrado em .github/workflows/monorepo-ci.yml.",
        )
        py_runtime_lines = [line.strip() for line in monorepo_jobs["python-runtime"].splitlines()]
        self.assertFalse(
            any(monolithic_re.search(line) for line in py_runtime_lines),
            msg=(
                ".github/workflows/monorepo-ci.yml (`python-runtime`) não pode executar "
                "`unittest discover -s scripts/tests` monoliticamente no mesmo processo Python."
            ),
        )
        self.assertTrue(
            any(tcb_pattern_re.search(line) for line in py_runtime_lines),
            msg=(
                ".github/workflows/monorepo-ci.yml (`python-runtime`) deve executar "
                "`test_*release_*.py` em processo Python isolado de TCB."
            ),
        )
        self.assertTrue(
            any(
                "scripts/tests" in line
                and "test_*release_*.py" in line
                and not tcb_pattern_re.search(line)
                for line in py_runtime_lines
            ),
            msg=(
                ".github/workflows/monorepo-ci.yml (`python-runtime`) deve executar as demais "
                "suítes não-TCB de `scripts/tests` em processo Python separado."
            ),
        )

        # 4. Subprocesso de integração comprovando fronteira TCB limpa sem arkhe_runtime
        if os.environ.get("ARKHE_SKIP_TCB_SUBPROCESS_CHECK") != "1":
            probe_code = (
                "import sys, unittest; "
                "sys.path.insert(0, 'scripts'); "
                "import verify_release_evidence as ev; "
                "loader = unittest.defaultTestLoader; "
                "discovered = loader.discover('scripts/tests', pattern='test_*release_*.py'); "
                "assert discovered.countTestCases() > 0, 'nenhuma suíte test_*release_*.py descoberta'; "
                "ev.assert_verifier_tcb_isolated(); "
                "assert not any(m == 'arkhe_runtime' or m.startswith('arkhe_runtime.') for m in sys.modules), "
                "'arkhe_runtime vazou durante descoberta de test_*release_*.py'; "
                "suite = unittest.TestSuite(["
                "loader.discover('scripts/tests', pattern='test_verify_release_evidence.py'), "
                "loader.discover('scripts/tests', pattern='test_release_gate_tcb_bundles.py')"
                "]); "
                "result = unittest.TextTestRunner(verbosity=0).run(suite); "
                "assert result.wasSuccessful(), f'falhas={len(result.failures)} erros={len(result.errors)}'; "
                "ev.assert_verifier_tcb_isolated(); "
                "assert not any(m == 'arkhe_runtime' or m.startswith('arkhe_runtime.') for m in sys.modules), "
                "'arkhe_runtime vazou após execução das suítes TCB'"
            )
            env = {**os.environ, "ARKHE_SKIP_TCB_SUBPROCESS_CHECK": "1"}
            proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            combined = f"{proc.stdout}\n{proc.stderr}"
            self.assertNotIn(
                "EVIDENCE_TCB_ISOLATION_VIOLATION",
                combined,
                msg=f"Violação de isolamento TCB no subprocesso:\n{combined}",
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Subprocesso TCB isolado falhou (rc={proc.returncode}):\n{combined}",
            )

    def test_tcb_process_isolation_and_lazy_behavioral_redteam_localizer(self) -> None:
        """Falha se import behavioral_redteam poluir sys.modules ou se TCB perder isolamento de processo."""
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; "
                    f"sys.path.insert(0, {str(ROOT / 'scripts')!r}); "
                    "import behavioral_redteam as br; "
                    "import verify_release_evidence as vre; "
                    "leaked = [m for m in sys.modules if m == 'arkhe_runtime' or m.startswith('arkhe_runtime.')]; "
                    "assert not leaked, f'import behavioral_redteam injetou arkhe_runtime em sys.modules: {leaked[:5]}'; "
                    "assert not hasattr(br, '_LOCALIZE_RISK_STEP'), "
                    "'_LOCALIZE_RISK_STEP eager não deve existir em nível de módulo'; "
                    "vre.assert_verifier_tcb_isolated(); "
                    "loc1 = br.get_trajectory_localizer(); "
                    "loc2 = br.get_trajectory_localizer(); "
                    "assert callable(loc1) and loc1 is loc2; "
                    "assert loc1.__module__ == 'arkhe_runtime.eval_harness.trajectory_claim_registry'; "
                    "assert any(m == 'arkhe_runtime' or m.startswith('arkhe_runtime.') for m in sys.modules)"
                ),
            ],
            cwd=ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            probe.returncode,
            0,
            msg=f"stdout={probe.stdout}\nstderr={probe.stderr}",
        )

        monolithic_re = re.compile(r"unittest\s+discover\s+-s\s+scripts/tests\s+-v\b")
        isolated_release_re = re.compile(
            r"""unittest\s+discover\s+-s\s+scripts/tests\s+-p\s+['"]test_\*release_\*\.py['"]\s+-v\b"""
        )
        for rel_path in (
            "Makefile",
            ".github/workflows/ci.yml",
            ".github/workflows/monorepo-ci.yml",
        ):
            content = (ROOT / rel_path).read_text(encoding="utf-8")
            self.assertIsNone(
                monolithic_re.search(content),
                msg=(
                    f"{rel_path} não pode executar `unittest discover -s scripts/tests -v` monolítico "
                    "misturando test_*release_*.py com test_behavioral_redteam.py/test_check_ai_release.py."
                ),
            )
            self.assertIsNotNone(
                isolated_release_re.search(content),
                msg=(
                    f"{rel_path} deve executar `test_*release_*.py` em processo Python isolado "
                    "para manter assert_verifier_tcb_isolated() fail-closed."
                ),
            )
            self.assertIn(
                "not fnmatch.fnmatch",
                content,
                msg=(
                    f"{rel_path} deve executar as demais suítes de scripts/tests em processo separado "
                    "excluindo test_*release_*.py."
                ),
            )


if __name__ == "__main__":
    unittest.main()
