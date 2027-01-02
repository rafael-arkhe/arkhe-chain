"""End-to-end tests for scripts/intake_release_evidence.py, tier-aware release-train evaluation,
Windows & Podman evidence bundles, On-Prem staging vs production separation, and workflow guardrails."""

from __future__ import annotations

import ast
import base64
import json
import re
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
import intake_release_evidence as intake  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
PINNED_SECCOMP = ev.PINNED_PODMAN_SECCOMP_SHA256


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
        rg.ONPREM_REHEARSAL_SCRIPT_REL,
        rg.ONPREM_ALERTS_REL,
        rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
        rg.RELEASE_TRAIN_WORKFLOW_REL,
        rg.SALESFORCE_PROMOTE_WORKFLOW_REL,
        rg.WINDOWS_RELEASE_WORKFLOW_REL,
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
        "packaging/core/sdk/arkhe_l10n.py",
        rg.STATUS_MD_REL,
        rg.CLOSEOUT_MD_REL,
        rg.MANIFEST_REL,
    ]
    for rel in rel_files:
        src = ROOT / rel
        if src.is_file():
            dst = tmp / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    return tmp


def _valid_gate0_report(auditor: str = "External Audit Partner (@ext-partner)") -> str:
    return f"""# Arkhe Verify — Relatório de Auditoria Independente (Gate 0 / M1)

## 1. Identificação do Auditor e Ambiente Limpo

- **Auditor / Organização (nome ou handle):** `{auditor}`
- **Data e hora UTC da execução:** `2026-12-12T10:00:00Z`
- **Sistema Operacional e Arquitetura:** `Ubuntu 24.04 x86_64`
- **Confirmação de independência:**
  - [x] Executado fora da máquina e da conta do autor (`rafael-arkhe`)
  - [x] Sem `DATABASE_URL` e sem PostgreSQL configurado
  - [x] Sem acesso a arquivos `arkhe-secret/v1` ou sementes privadas

## 2. Verificação Pré-Execução (Integridade + Proveniência Sigstore)

- **Release / Tag avaliada:** `arkhe-verify-v0.1.0-alpha.1` (Commit `cebf25e00ac253fb63615bc8073fb97ac382f1a7`, Run CI `45625806852`)
- **Arquivo `.zip` baixado:** `arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip`
- **SHA-256 calculado localmente do `.zip`:** `{VALID_SHA256}`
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


def _make_signed(
    payload: dict,
    signer: str = "auditor@acme.org",
    cosign_bundle_path: str = "bundle.json.sigstore.json",
) -> dict:
    return intake.attach_signature_metadata(
        payload,
        signature_scheme="cosign-oidc-bundle-v0.3",
        signer_identity=signer,
        signed_at_utc="2026-12-13T10:00:00Z",
        oidc_issuer="https://token.actions.githubusercontent.com",
        certificate_identity="https://github.com/acme/audit/.github/workflows/verify.yml@refs/heads/main",
        cosign_bundle_path=cosign_bundle_path,
        git_commit=payload.get("commit_sha") or payload.get("target_commit_sha") or COMMIT_SHA,
        workload_id=VALID_SHA256,
        trusted_base_manifest_sha256=VALID_SHA256,
    )


def _write_bundle_with_cosign(path: Path, bundle: dict) -> Path:
    repl = bundle.get(ev.REPLICATION_BUNDLE_FIELD)
    if isinstance(repl, dict):
        repl_sig = repl.get("signature")
        if (
            isinstance(repl_sig, dict)
            and repl_sig.get("signature_scheme") == "cosign-oidc-bundle-v0.3"
        ):
            repl_cosign_name = f"{path.name}.replication.sigstore.json"
            repl_sig["cosign_bundle_path"] = repl_cosign_name
            repl_stmt = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [
                    {
                        "name": f"{path.name}.replication",
                        "digest": {"sha256": repl_sig["payload_sha256"]},
                    }
                ],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {},
            }
            repl_cosign = {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"certificate": {"rawBytes": ""}},
                "dsseEnvelope": {
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": base64.b64encode(json.dumps(repl_stmt).encode("utf-8")).decode(
                        "ascii"
                    ),
                    "signatures": [],
                },
            }
            (path.parent / repl_cosign_name).write_text(json.dumps(repl_cosign), encoding="utf-8")
            sig = bundle.get("signature")
            if isinstance(sig, dict):
                sig["payload_sha256"] = ev.compute_canonical_payload_sha256(bundle)
    sig = bundle.get("signature")
    if isinstance(sig, dict) and sig.get("signature_scheme") == "cosign-oidc-bundle-v0.3":
        cosign_name = f"{path.name}.sigstore.json"
        sig["cosign_bundle_path"] = cosign_name
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": path.name, "digest": {"sha256": sig["payload_sha256"]}}],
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
        (path.parent / cosign_name).write_text(json.dumps(cosign), encoding="utf-8")
    path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return path


def _make_tcb_manifest(gate_id: str) -> dict:
    return {
        "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
        "gate_id": gate_id,
        "source_hash": VALID_SHA256,
        "binary_hash": VALID_SHA256,
        "proof_hash": VALID_SHA256,
        "compiler_version": "rustc 1.100.1",
        "trusted_keys": [
            {
                "key_id": "acme-audit-key-01",
                "algorithm": "cosign-oidc-ecdsa-p256",
                "public_key_sha256": VALID_SHA256,
            }
        ],
        "tau_classification": "DERIVADO",
    }


def _make_m4_bundle() -> dict:
    return _make_signed(
        {
            "schema": ev.SCHEMA_M4,
            "authority": False,
            "gate": "M4",
            "invoice_id": "inv-2026-0001",
            "invoice_status": "issued",
            "collects_payment": True,
            "payer_organization": "Acme Corp",
            "payment_reference": "wire-2026-991",
            "settlement_adapter": "stripe-live",
            "settled_at_utc": "2026-12-13T09:00:00Z",
            "production_receipt_id": "prod-rcpt-8841",
            "production_receipt_overall": "PASS",
            "trust_root_purpose": "acme-production-v1",
            "reconcile_ok": True,
            "witness": "CFO Acme Corp",
            "prereg_manifest_ref": {
                "manifest_path": "docs/preregistration/m4-payment-prereg.v1.json",
                "manifest_sha256": VALID_SHA256,
                "signed_at_utc": "2026-12-13T08:00:00Z",
                "signature_scheme": "cosign-oidc-bundle-v0.3",
            },
            "trusted_base_manifest": _make_tcb_manifest(ev.GATE_ID_M4),
        },
        signer="cfo@acme.org",
    )


def _make_onprem_rehearsals() -> dict:
    return {
        "ci_postgres_tests": {
            "passed": True,
            "zero_skips": True,
            "ci_run_id": "99887766",
            "executed_at_utc": "2026-12-13T08:00:00Z",
            "operator": "ops-lead@acme.org",
            "evidence_sha256": VALID_SHA256,
        },
        "kms_custody_external_signer": {
            "passed": True,
            "receipt_overall": "PASS",
            "zero_private_seeds": True,
            "trust_root_purpose": "acme-production-kms-v1",
            "executed_at_utc": "2026-12-13T08:10:00Z",
            "operator": "ops-lead@acme.org",
            "evidence_sha256": VALID_SHA256,
        },
        "secret_rotation_dry_run": {
            "passed": True,
            "postgres_password_rotated": True,
            "caller_token_rotated": True,
            "health_verified": True,
            "executed_at_utc": "2026-12-13T08:20:00Z",
            "operator": "ops-lead@acme.org",
            "evidence_sha256": VALID_SHA256,
        },
        "prometheus_alert_firing": {
            "passed": True,
            "rules_loaded": True,
            "test_alert_fired": True,
            "executed_at_utc": "2026-12-13T08:30:00Z",
            "operator": "ops-lead@acme.org",
            "evidence_sha256": VALID_SHA256,
        },
        "postgres_restore_rehearsal": {
            "passed": True,
            "ok": True,
            "duration_seconds": 120,
            "source_rows": 500,
            "restored_rows": 500,
            "executed_at_utc": "2026-12-13T08:40:00Z",
            "operator": "ops-lead@acme.org",
            "evidence_sha256": VALID_SHA256,
        },
        "meter_db_reconciliation": {
            "passed": True,
            "exit_code": 0,
            "ok": True,
            "executed_at_utc": "2026-12-13T08:50:00Z",
            "operator": "ops-lead@acme.org",
            "evidence_sha256": VALID_SHA256,
        },
    }


class IntakeAndTieredReleaseTests(unittest.TestCase):
    def test_new_windows_and_podman_schemas_are_valid_json_schema_2020_12(self) -> None:
        schema_dir = ROOT / "schemas" / "release-evidence"
        for name in (
            "windows-signed-release.v1.schema.json",
            "podman-containment.v1.schema.json",
            "onprem-rehearsals.v1.schema.json",
        ):
            data = json.loads((schema_dir / name).read_text(encoding="utf-8"))
            self.assertEqual(data["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_guided_m1_intake_rejects_author_and_promotes_technical_preview_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))

            # Author self-audit must be rejected
            bad_report = repo / "docs/evidence/2026-12-13-bad/GATE0-REPORT-bad.md"
            bad_report.parent.mkdir(parents=True, exist_ok=True)
            bad_report.write_text(_valid_gate0_report(auditor="rafael-arkhe"), encoding="utf-8")
            with self.assertRaises(ValueError):
                intake.build_m1_bundle_from_report(
                    bad_report,
                    root=repo,
                    signer_identity="auditor@acme.org",
                    oidc_issuer="https://token.actions.githubusercontent.com",
                    certificate_identity="https://github.com/acme/audit/.github/workflows/v.yml@refs/heads/main",
                )

            # Valid third-party report succeeds and promotes technical_preview (not commercial_ga)
            good_report = repo / "docs/evidence/2026-12-13-acme/GATE0-REPORT-acme.md"
            good_report.parent.mkdir(parents=True, exist_ok=True)
            good_report.write_text(_valid_gate0_report(), encoding="utf-8")
            bundle, _ = intake.build_m1_bundle_from_report(
                good_report,
                root=repo,
                signer_identity="auditor@acme.org",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/acme/audit/.github/workflows/v.yml@refs/heads/main",
                workload_id=VALID_SHA256,
                trusted_base_manifest_sha256=VALID_SHA256,
                prereg_manifest_ref={
                    "manifest_path": "docs/preregistration/m1-gate0-prereg.v1.json",
                    "manifest_sha256": VALID_SHA256,
                    "signed_at_utc": "2026-12-12T09:00:00Z",
                    "signature_scheme": "cosign-oidc-bundle-v0.3",
                },
                trusted_base_manifest=_make_tcb_manifest(ev.GATE_ID_M1),
            )
            tmp_bundle = _write_bundle_with_cosign(Path(td) / "m1-acme.json", bundle)

            res = intake.ingest_verified_bundle(tmp_bundle, root=repo, sync_manifest=True)
            self.assertTrue(res["ok"], msg=res)
            self.assertTrue((repo / res["ingested_path"]).is_file())

            # Zero drift after automated sync
            _, drift_errors = rg.run_all_checks(repo)
            self.assertEqual(drift_errors, [], msg=drift_errors)

            # Technical Preview passes, Commercial GA stays blocked
            tp_eval = ev.evaluate_release_train(
                repo, release_tag="arkhe-verify-v0.2.0-alpha.1", tier="technical_preview"
            )
            self.assertTrue(tp_eval["eligible_for_release"], msg=tp_eval)
            ga_eval = ev.evaluate_release_train(repo, release_tag="v0.2.0", tier="commercial_ga")
            self.assertFalse(ga_eval["eligible_for_release"])
            self.assertEqual(
                set(ga_eval["missing_gates"]),
                {
                    "M4",
                    "salesforce_crm_bridge",
                    "windows_signed_release",
                    "podman_runtime_containment",
                    "onprem_production_profile",
                    "acal_epistemic_qualification",
                    "aaca_algorithmic_competence",
                },
            )

    def test_m4_intake_updates_design_partners_and_rejects_draft(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            bad = _make_m4_bundle()
            bad["invoice_status"] = "draft"
            bad["signature"]["payload_sha256"] = ev.compute_canonical_payload_sha256(bad)
            bad_path = Path(td) / "m4-draft.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            bad_res = intake.ingest_verified_bundle(bad_path, root=repo, sync_design_partners=True)
            self.assertFalse(bad_res["ok"])
            self.assertIn(
                "EVIDENCE_DRAFT_INVOICE_FORBIDDEN", bad_res["verification"]["error_codes"]
            )

            good_path = _write_bundle_with_cosign(Path(td) / "m4-acme.json", _make_m4_bundle())
            good_res = intake.ingest_verified_bundle(
                good_path, root=repo, sync_design_partners=True
            )
            self.assertTrue(good_res["ok"], msg=good_res)
            self.assertTrue(good_res["design_partners_updated"])
            partners_text = (repo / rg.DESIGN_PARTNERS_REL).read_text(encoding="utf-8")
            self.assertIn("wire-2026-991", partners_text)
            self.assertIn("prod-rcpt-8841", partners_text)

    def test_podman_and_windows_validation_and_onprem_staging_vs_production_ga_promotion(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            tmp = Path(td)

            # 1. M1
            good_report = repo / "docs/evidence/2026-12-13-acme/GATE0-REPORT-acme.md"
            good_report.parent.mkdir(parents=True, exist_ok=True)
            good_report.write_text(_valid_gate0_report(), encoding="utf-8")
            m1_bundle, _ = intake.build_m1_bundle_from_report(
                good_report,
                root=repo,
                signer_identity="auditor@acme.org",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/acme/audit/.github/workflows/v.yml@refs/heads/main",
                workload_id=VALID_SHA256,
                trusted_base_manifest_sha256=VALID_SHA256,
                prereg_manifest_ref={
                    "manifest_path": "docs/preregistration/m1-gate0-prereg.v1.json",
                    "manifest_sha256": VALID_SHA256,
                    "signed_at_utc": "2026-12-12T09:00:00Z",
                    "signature_scheme": "cosign-oidc-bundle-v0.3",
                },
                trusted_base_manifest=_make_tcb_manifest(ev.GATE_ID_M1),
            )
            _write_bundle_with_cosign(tmp / "m1.json", m1_bundle)
            self.assertTrue(intake.ingest_verified_bundle(tmp / "m1.json", root=repo)["ok"])

            # 2. M4
            _write_bundle_with_cosign(tmp / "m4.json", _make_m4_bundle())
            self.assertTrue(
                intake.ingest_verified_bundle(
                    tmp / "m4.json", root=repo, sync_design_partners=True
                )["ok"]
            )

            # 3. Salesforce
            sf_val = tmp / "validation.json"
            sf_val.write_text(
                json.dumps(
                    {
                        "sandbox_org_id": "00D000000000062EAA",
                        "is_sandbox": True,
                        "salesforce_compilation_verified": True,
                        "passed": True,
                        "synthetic": False,
                        "check_only": True,
                        "test_level": "RunLocalTests",
                        "apex_coverage_percent": 91.2,
                        "executed_at_utc": "2026-12-13T09:10:00Z",
                    }
                ),
                encoding="utf-8",
            )
            sf_bundle = intake.build_salesforce_bundle_from_validation(
                sf_val,
                commit_sha=COMMIT_SHA,
                ci_run_id="99887766",
                signer_identity="github-actions[bot]@users.noreply.github.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/tags/v0.2.0",
                workload_id=VALID_SHA256,
                trusted_base_manifest_sha256=VALID_SHA256,
            )
            _write_bundle_with_cosign(tmp / "sf.json", sf_bundle)
            self.assertTrue(intake.ingest_verified_bundle(tmp / "sf.json", root=repo)["ok"])

            # 4. Windows signed release
            sums = tmp / "SHA256SUMS.json"
            sums.write_text('{"files": []}\n', encoding="utf-8")
            win_bundle = intake.build_windows_bundle(
                release_tag="v0.2.0",
                version="0.2.0",
                commit_sha=COMMIT_SHA,
                ci_run_id="99887767",
                signing_provider="azure-trusted-signing",
                sha256sums_path=sums,
                authenticode_verified=True,
                cosign_attestation_verified=True,
                signer_identity="github-actions[bot]@users.noreply.github.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/windows-release.yml@refs/tags/v0.2.0",
                workload_id=VALID_SHA256,
                trusted_base_manifest_sha256=VALID_SHA256,
            )
            _write_bundle_with_cosign(tmp / "win.json", win_bundle)
            self.assertTrue(intake.ingest_verified_bundle(tmp / "win.json", root=repo)["ok"])

            # 5. Podman 22-vector containment (first reject unverified, then accept verified)
            bad_pod_report = tmp / "podman-bad.json"
            bad_pod_report.write_text(
                json.dumps(
                    {
                        "runtime_verified": False,
                        "seccomp_profile_sha256": PINNED_SECCOMP,
                        "vectors_total": 22,
                        "vectors_passed": 21,
                        "cleanup_confirmed": True,
                    }
                ),
                encoding="utf-8",
            )
            bad_pod = intake.build_podman_bundle_from_report(
                bad_pod_report,
                release_tag="v0.2.0",
                commit_sha=COMMIT_SHA,
                ci_run_id="99887768",
                runner_os="Linux 6.8 x86_64",
                podman_version="5.2.0",
                oci_runtime="crun",
                signer_identity="github-actions[bot]@users.noreply.github.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/podman-containment-verify.yml@refs/tags/v0.2.0",
            )
            bad_pod_check = ev.verify_evidence_bundle(bad_pod)
            self.assertFalse(bad_pod_check["ok"])
            self.assertIn("EVIDENCE_PODMAN_VECTORS_INCOMPLETE", bad_pod_check["error_codes"])
            self.assertIn("EVIDENCE_PODMAN_RUNTIME_UNVERIFIED", bad_pod_check["error_codes"])

            good_pod_report = tmp / "podman-good.json"
            good_pod_report.write_text(
                json.dumps(
                    {
                        "runtime_verified": True,
                        "seccomp_profile_sha256": PINNED_SECCOMP,
                        "vectors_total": 22,
                        "vectors_passed": 22,
                        "cleanup_confirmed": True,
                        "rootless": True,
                        "executed_at_utc": "2026-12-13T09:20:00Z",
                        "target_sandbox_ood_evidence": {
                            "sandbox_backend": "podman-rootless",
                            "ood_fault_scenarios_passed": 6,
                            "autonomous_recovery_verified": True,
                            "fallback_disabled": True,
                            "evidence_sha256": VALID_SHA256,
                        },
                    }
                ),
                encoding="utf-8",
            )
            good_pod = intake.build_podman_bundle_from_report(
                good_pod_report,
                release_tag="v0.2.0",
                commit_sha=COMMIT_SHA,
                ci_run_id="99887768",
                runner_os="Linux 6.8 x86_64",
                podman_version="5.2.0",
                oci_runtime="crun",
                signer_identity="github-actions[bot]@users.noreply.github.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/podman-containment-verify.yml@refs/tags/v0.2.0",
                workload_id=VALID_SHA256,
                trusted_base_manifest_sha256=VALID_SHA256,
            )
            _write_bundle_with_cosign(tmp / "podman.json", good_pod)
            self.assertTrue(intake.ingest_verified_bundle(tmp / "podman.json", root=repo)["ok"])

            # 6a. On-Prem ephemeral staging bundle is valid but MUST NOT close commercial_ga!
            rehearsals_path = tmp / "rehearsals.json"
            rehearsals_path.write_text(json.dumps(_make_onprem_rehearsals()), encoding="utf-8")
            staging_bundle = intake.build_onprem_staging_bundle(
                rehearsals_path,
                target_commit_sha=COMMIT_SHA,
                target_host_id="github-hosted-ephemeral-staging-9988",
                signer_identity="github-actions[bot]@users.noreply.github.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/onprem-staging-rehearsal.yml@refs/tags/v0.2.0",
                workload_id=VALID_SHA256,
                trusted_base_manifest_sha256=VALID_SHA256,
            )
            _write_bundle_with_cosign(tmp / "onprem-staging.json", staging_bundle)
            staging_res = intake.ingest_verified_bundle(tmp / "onprem-staging.json", root=repo)
            self.assertTrue(staging_res["ok"], msg=staging_res)
            self.assertEqual(staging_res["gate"], "onprem_staging_rehearsal")

            ga_before_prod = ev.evaluate_release_train(
                repo, release_tag="v0.2.0", tier="commercial_ga"
            )
            self.assertFalse(ga_before_prod["eligible_for_release"])
            self.assertEqual(
                set(ga_before_prod["missing_gates"]),
                {
                    "onprem_production_profile",
                    "acal_epistemic_qualification",
                    "aaca_algorithmic_competence",
                },
            )
            self.assertEqual(len(ga_before_prod["staging_rehearsals"]), 1)

            # 6b. Customer-host production on-prem bundle cannot spoof a staging host ID
            spoof_prod = _make_signed(
                {
                    "schema": ev.SCHEMA_ONPREM,
                    "authority": False,
                    "gate": "onprem_production_profile",
                    "profile_ref": ev.ONPREM_PROFILE_REF,
                    "target_commit_sha": COMMIT_SHA,
                    "target_host_id": "github-hosted-ephemeral-staging-1",
                    "environment_tier": "customer_production",
                    "rehearsals": _make_onprem_rehearsals(),
                },
                signer="ops@acme.org",
            )
            spoof_check = ev.verify_evidence_bundle(spoof_prod)
            self.assertFalse(spoof_check["ok"])
            self.assertIn(
                "EVIDENCE_STAGING_HOST_FORBIDDEN_FOR_PRODUCTION", spoof_check["error_codes"]
            )

            # 6c. Valid customer-host production on-prem bundle closes commercial_ga!
            prod_onprem = _make_signed(
                {
                    "schema": ev.SCHEMA_ONPREM,
                    "authority": False,
                    "gate": "onprem_production_profile",
                    "profile_ref": ev.ONPREM_PROFILE_REF,
                    "target_commit_sha": COMMIT_SHA,
                    "target_host_id": "acme-prod-host-01",
                    "environment_tier": "customer_production",
                    "rehearsals": _make_onprem_rehearsals(),
                },
                signer="ops@acme.org",
            )
            _write_bundle_with_cosign(tmp / "onprem-prod.json", prod_onprem)
            self.assertTrue(
                intake.ingest_verified_bundle(tmp / "onprem-prod.json", root=repo)["ok"]
            )

            # 7. ACAL epistemic qualification bundle closes commercial_ga!
            acal_bundle = _make_signed(
                {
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
                    "welch_p_value_upper_bound": 0.001,
                    "noop_negative_control_rejected": True,
                    "self_eval_isolation_verified": True,
                    "phenomenal_or_phi_claims_absent": True,
                    "synthetic": False,
                    "ablation_report_sha256": VALID_SHA256,
                    "executed_at_utc": "2026-12-13T09:25:00Z",
                    "independent_replication_bundle": _make_signed(
                        {
                            "replicator_org": "Independent Replication Lab",
                            "coi_declaration_status": ev.REPLICATION_COI_NO_CONFLICT,
                            "no_coi_attestation": True,
                            "replicated_artifact_sha256": VALID_SHA256,
                            "reproduction_report_sha256": VALID_SHA256,
                        },
                        signer="replicator@independent-lab.org",
                        cosign_bundle_path="acal.json.replication.sigstore.json",
                    ),
                },
                signer="github-actions[bot]@users.noreply.github.com",
            )
            _write_bundle_with_cosign(tmp / "acal.json", acal_bundle)
            self.assertTrue(intake.ingest_verified_bundle(tmp / "acal.json", root=repo)["ok"])

            # 8. AACA algorithmic competence bundle closes commercial_ga!
            aaca_bundle = _make_signed(
                {
                    "schema": ev.SCHEMA_AACA,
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
                            "invariant_derivation": "Score equation X^T(y - p) = 0 derived from strict concavity.",
                            "adversarial_test": {
                                "name": "test_perfect_separation_regularization",
                                "mechanism_removed": "l2_regularization_penalty",
                                "expected_failure": "Weight norm diverges without L2 penalty",
                            },
                            "impossibility_bound": {
                                "kind": "VC",
                                "statement": "VC dimension of linear separator in R^d is d + 1.",
                            },
                            "problem_class": "binary_probabilistic_classification_linear_logits",
                            "inductive_bias": "log_odds_affine_in_features_with_l2_shrinkage",
                        }
                    ],
                    "gate_verdicts": {
                        g: {
                            "verdict": "PASS",
                            "inferred_from_other_gate": False,
                            "artifact_sha256": VALID_SHA256,
                        }
                        for g in ev.AACA_REQUIRED_GATES
                    },
                    "epistemic_state": "FORMALLY_VERIFIED",
                    "formal_proof_sha256": VALID_SHA256,
                    "executed_at_utc": "2026-12-20T12:00:00Z",
                    "trusted_base_manifest": _make_tcb_manifest(ev.GATE_ID_AACA),
                },
                signer="auditor@independent-lab.org",
                cosign_bundle_path="aaca.json.sigstore.json",
            )
            _write_bundle_with_cosign(tmp / "aaca.json", aaca_bundle)
            self.assertTrue(intake.ingest_verified_bundle(tmp / "aaca.json", root=repo)["ok"])

            ga_after_prod = ev.evaluate_release_train(
                repo, release_tag="v0.2.0", tier="commercial_ga"
            )
            self.assertTrue(ga_after_prod["eligible_for_release"], msg=ga_after_prod)
            self.assertEqual(ga_after_prod["missing_gates"], [])

    def test_qualification_workflows_enforce_sha_pinning_and_pr_isolation(self) -> None:
        workflows = [
            ".github/workflows/evidence-intake.yml",
            ".github/workflows/podman-containment-verify.yml",
            ".github/workflows/onprem-staging-rehearsal.yml",
            ".github/workflows/release-train-gate.yml",
            ".github/workflows/salesforce-crm-bridge.yml",
            ".github/workflows/salesforce-crm-bridge-release.yml",
            ".github/workflows/windows-release.yml",
            ".github/workflows/gate0-report-verify.yml",
        ]
        uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
        sha_re = re.compile(r"@[0-9a-f]{40}$")
        for rel in workflows:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for action in uses_re.findall(text):
                if action.startswith("./") or action.startswith("docker://"):
                    continue
                self.assertRegex(action, sha_re, msg=f"Unpinned action {action!r} in {rel}")
            if "actions/checkout@" in text:
                self.assertIn(
                    "persist-credentials: false",
                    text,
                    msg=f"Missing persist-credentials: false in {rel}",
                )

        # Self-hosted Podman, Windows signing, Salesforce release attestation, and Evidence Intake must never trigger on pull_request
        for isolated in (
            ".github/workflows/podman-containment-verify.yml",
            ".github/workflows/windows-release.yml",
            ".github/workflows/evidence-intake.yml",
            ".github/workflows/salesforce-crm-bridge-release.yml",
        ):
            text = (ROOT / isolated).read_text(encoding="utf-8")
            self.assertNotRegex(
                text, r"(?m)^\s+pull_request(_target)?:", msg=f"{isolated} must not trigger on PRs"
            )

    def test_intake_builders_reject_duplicate_keys_nfc_collisions_and_nan(self) -> None:
        """AACA/F0.1: builders/CLI de intake rejeitam chaves duplicadas, colisões NFC e NaN/Infinity, mais guarda AST."""
        malicious_payloads = [
            ("duplicate_key", '{"technical_preview":"OPEN","technical_preview":"CLOSED"}'),
            ("nfc_collision", '{"caf\u00e9":1,"cafe\u0301":2}'),
            ("nan_constant", '{"metric":NaN}'),
            ("infinity_constant", '{"metric":Infinity}'),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            valid_obj_path = tmp / "valid_obj.json"
            valid_obj_path.write_text('{"ok": true}', encoding="utf-8")
            report_path = tmp / "gate0-report.md"
            report_path.write_text(_valid_gate0_report(), encoding="utf-8")
            out_path = tmp / "out.json"

            for label, raw_json in malicious_payloads:
                bad_path = tmp / f"bad_{label}.json"
                bad_path.write_text(raw_json, encoding="utf-8")

                with self.subTest(target="build_salesforce_bundle_from_validation", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.build_salesforce_bundle_from_validation(
                            bad_path,
                            commit_sha=COMMIT_SHA,
                            ci_run_id="99887766",
                            signer_identity="ci@example.org",
                        )

                with self.subTest(target="build_podman_bundle_from_report", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.build_podman_bundle_from_report(
                            bad_path,
                            release_tag="v0.2.0",
                            commit_sha=COMMIT_SHA,
                            ci_run_id="99887766",
                            runner_os="ubuntu-24.04",
                            podman_version="5.0.0",
                            oci_runtime="crun",
                            signer_identity="ci@example.org",
                        )

                with self.subTest(target="build_onprem_staging_bundle", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.build_onprem_staging_bundle(
                            bad_path,
                            target_commit_sha=COMMIT_SHA,
                            target_host_id="staging-host-01",
                            signer_identity="ci@example.org",
                        )

                with self.subTest(target="ingest_verified_bundle", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.ingest_verified_bundle(bad_path, root=tmp, sync_manifest=False)

                with self.subTest(target="cli_build_m1_prereg", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.main(
                            [
                                "build-m1",
                                "--report",
                                str(report_path),
                                "--prereg-manifest-ref",
                                str(bad_path),
                                "--trusted-base-manifest",
                                str(valid_obj_path),
                                "--signer-identity",
                                "auditor@independent-lab.org",
                                "--out",
                                str(out_path),
                            ]
                        )

                with self.subTest(target="cli_build_m1_tcb", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.main(
                            [
                                "build-m1",
                                "--report",
                                str(report_path),
                                "--prereg-manifest-ref",
                                str(valid_obj_path),
                                "--trusted-base-manifest",
                                str(bad_path),
                                "--signer-identity",
                                "auditor@independent-lab.org",
                                "--out",
                                str(out_path),
                            ]
                        )

                with self.subTest(target="cli_build_m4_prereg", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.main(
                            [
                                "build-m4",
                                "--invoice-id",
                                "INV-2026-001",
                                "--payer-organization",
                                "Acme Corp",
                                "--payment-reference",
                                "PIX-001",
                                "--settlement-adapter",
                                "pix",
                                "--settled-at-utc",
                                "2026-12-12T10:00:00Z",
                                "--production-receipt-id",
                                "rcpt-001",
                                "--trust-root-purpose",
                                "commercial-ga",
                                "--witness",
                                "finance@acme.example",
                                "--prereg-manifest-ref",
                                str(bad_path),
                                "--trusted-base-manifest",
                                str(valid_obj_path),
                                "--signer-identity",
                                "auditor@independent-lab.org",
                                "--out",
                                str(out_path),
                            ]
                        )

                with self.subTest(target="cli_build_m4_tcb", case=label):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        intake.main(
                            [
                                "build-m4",
                                "--invoice-id",
                                "INV-2026-001",
                                "--payer-organization",
                                "Acme Corp",
                                "--payment-reference",
                                "PIX-001",
                                "--settlement-adapter",
                                "pix",
                                "--settled-at-utc",
                                "2026-12-12T10:00:00Z",
                                "--production-receipt-id",
                                "rcpt-001",
                                "--trust-root-purpose",
                                "commercial-ga",
                                "--witness",
                                "finance@acme.example",
                                "--prereg-manifest-ref",
                                str(valid_obj_path),
                                "--trusted-base-manifest",
                                str(bad_path),
                                "--signer-identity",
                                "auditor@independent-lab.org",
                                "--out",
                                str(out_path),
                            ]
                        )

        # Guarda AST: garantir 0 chamadas nuas a json.loads / json.load nos dois scripts
        for rel_script in (
            "scripts/check_release_gates.py",
            "scripts/intake_release_evidence.py",
        ):
            script_path = ROOT / rel_script
            tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=rel_script)
            bare_json_calls: list[str] = []
            json_aliases: set[str] = {"json"}
            direct_loader_names: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "json":
                            json_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module == "json":
                    for alias in node.names:
                        if alias.name in {"load", "loads"}:
                            direct_loader_names.add(alias.asname or alias.name)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if (
                    isinstance(func, ast.Attribute)
                    and func.attr in {"load", "loads"}
                    and isinstance(func.value, ast.Name)
                    and func.value.id in json_aliases
                ):
                    bare_json_calls.append(
                        f"{rel_script}:{node.lineno}:{func.value.id}.{func.attr}"
                    )
                elif isinstance(func, ast.Name) and func.id in direct_loader_names:
                    bare_json_calls.append(f"{rel_script}:{node.lineno}:{func.id}")
            self.assertEqual(
                bare_json_calls,
                [],
                msg=f"Chamadas json.loads/json.load nuas proibidas por AACA/F0.1 em {rel_script}: {bare_json_calls}",
            )

    def test_intake_builders_reject_duplicate_keys_and_nan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _copy_minimal_repo(tmp / "repo")

            # 1. build_salesforce_bundle_from_validation (duplicate key & NaN)
            sf_dup = tmp / "sf-dup.json"
            sf_dup.write_text(
                '{"passed": false, "passed": true, "is_sandbox": true}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.build_salesforce_bundle_from_validation(
                    sf_dup,
                    commit_sha=COMMIT_SHA,
                    ci_run_id="1",
                    signer_identity="ci@acme.org",
                )

            sf_nan = tmp / "sf-nan.json"
            sf_nan.write_text(
                '{"passed": true, "is_sandbox": true, "apex_coverage_percent": NaN}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.build_salesforce_bundle_from_validation(
                    sf_nan,
                    commit_sha=COMMIT_SHA,
                    ci_run_id="1",
                    signer_identity="ci@acme.org",
                )

            # 2. build_podman_bundle_from_report (duplicate key & NaN)
            pod_dup = tmp / "podman-dup.json"
            pod_dup.write_text(
                '{"runtime_verified": false, "runtime_verified": true}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.build_podman_bundle_from_report(
                    pod_dup,
                    release_tag="v0.2.0",
                    commit_sha=COMMIT_SHA,
                    ci_run_id="2",
                    runner_os="Linux",
                    podman_version="5.2.0",
                    oci_runtime="crun",
                    signer_identity="ci@acme.org",
                )

            pod_nan = tmp / "podman-nan.json"
            pod_nan.write_text(
                '{"runtime_verified": true, "vectors_passed": NaN}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.build_podman_bundle_from_report(
                    pod_nan,
                    release_tag="v0.2.0",
                    commit_sha=COMMIT_SHA,
                    ci_run_id="2",
                    runner_os="Linux",
                    podman_version="5.2.0",
                    oci_runtime="crun",
                    signer_identity="ci@acme.org",
                )

            # 3. build_onprem_staging_bundle (duplicate key & Infinity)
            onprem_dup = tmp / "rehearsals-dup.json"
            onprem_dup.write_text(
                '{"ci_postgres_tests": {"passed": false}, "ci_postgres_tests": {"passed": true}}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.build_onprem_staging_bundle(
                    onprem_dup,
                    target_commit_sha=COMMIT_SHA,
                    target_host_id="staging-01",
                    signer_identity="ci@acme.org",
                )

            onprem_inf = tmp / "rehearsals-inf.json"
            onprem_inf.write_text(
                '{"postgres_restore_rehearsal": {"duration_seconds": Infinity}}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.build_onprem_staging_bundle(
                    onprem_inf,
                    target_commit_sha=COMMIT_SHA,
                    target_host_id="staging-01",
                    signer_identity="ci@acme.org",
                )

            # 4. ingest_verified_bundle (duplicate key & NaN)
            bundle_dup = tmp / "bundle-dup.json"
            bundle_dup.write_text(
                '{"gate": "M1", "gate": "M4", "authority": false}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.ingest_verified_bundle(bundle_dup, root=repo, sync_manifest=False)

            bundle_nan = tmp / "bundle-nan.json"
            bundle_nan.write_text(
                '{"gate": "M1", "score": NaN}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.ingest_verified_bundle(bundle_nan, root=repo, sync_manifest=False)

            # 5. CLI build-m1 (--prereg-manifest-ref duplicate key & --trusted-base-manifest NaN)
            good_report = repo / "docs/evidence/2026-12-13-acme/GATE0-REPORT-acme.md"
            good_report.parent.mkdir(parents=True, exist_ok=True)
            good_report.write_text(_valid_gate0_report(), encoding="utf-8")

            dup_json = tmp / "dup.json"
            dup_json.write_text('{"k": 1, "k": 2}', encoding="utf-8")
            nan_json = tmp / "nan.json"
            nan_json.write_text('{"k": NaN}', encoding="utf-8")
            ok_json = tmp / "ok.json"
            ok_json.write_text('{"k": 1}', encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.main(
                    [
                        "build-m1",
                        "--report",
                        str(good_report),
                        "--root",
                        str(repo),
                        "--prereg-manifest-ref",
                        str(dup_json),
                        "--out",
                        str(tmp / "m1-out.json"),
                        "--signer-identity",
                        "auditor@acme.org",
                    ]
                )

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.main(
                    [
                        "build-m1",
                        "--report",
                        str(good_report),
                        "--root",
                        str(repo),
                        "--prereg-manifest-ref",
                        str(ok_json),
                        "--trusted-base-manifest",
                        str(nan_json),
                        "--out",
                        str(tmp / "m1-out.json"),
                        "--signer-identity",
                        "auditor@acme.org",
                    ]
                )

            # 6. CLI build-m4 (--prereg-manifest-ref duplicate key & --trusted-base-manifest NaN)
            m4_base_args = [
                "build-m4",
                "--invoice-id",
                "inv-1",
                "--payer-organization",
                "Acme Corp",
                "--payment-reference",
                "wire-1",
                "--settlement-adapter",
                "stripe-live",
                "--settled-at-utc",
                "2026-12-13T09:00:00Z",
                "--production-receipt-id",
                "rcpt-1",
                "--trust-root-purpose",
                "acme-prod-v1",
                "--witness",
                "CFO Acme",
                "--out",
                str(tmp / "m4-out.json"),
                "--signer-identity",
                "cfo@acme.org",
            ]
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.main(
                    [
                        *m4_base_args,
                        "--prereg-manifest-ref",
                        str(dup_json),
                        "--trusted-base-manifest",
                        str(ok_json),
                    ]
                )

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                intake.main(
                    [
                        *m4_base_args,
                        "--prereg-manifest-ref",
                        str(ok_json),
                        "--trusted-base-manifest",
                        str(nan_json),
                    ]
                )


if __name__ == "__main__":
    unittest.main()
