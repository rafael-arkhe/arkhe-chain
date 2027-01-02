"""Testes automatizados do ledger keyless OIDC Sigstore de conformidade humanóide e Onda 1.

Cobre:
- Consolidador fail-closed (`scripts/consolidate_humanoid_conformance.py`):
  - rejeição obrigatória de relatórios estáticos não assinados e envelopes legados Ed25519;
  - verificação de bundles Sigstore DSSE contra `oidc_policy.json` (Fulcio + Rekor + in-toto v1);
  - rejeição de política OIDC divergente (branch não autorizado, fork, workflow não autorizado, emissor inválido);
  - rejeição de ausência de entrada Rekor ou `integratedTime` fora da janela do certificado;
  - detecção de adulteração no payload DSSE (assinatura inválida, exit code 1);
  - detecção de replay de atestação de commit anterior contra `release_manifest.json` (exit code 1);
  - expiração de TTL (`--max-age-seconds`) e timestamps futuros inválidos (exit code 1);
  - exigência dos 3 repositórios (`arkhe`, `arkhe-chain`, `quadratic-agi`);
  - validação da bancada Jetson Orin HIL (`--require-hil-runner` + OIDC `self-hosted`);
  - transição exclusiva para `READY_FOR_HARDWARE` com 26/26 PASS e bundles OIDC válidos.
- Fetcher de atestações remotas (`scripts/fetch_oidc_attestations.py`).
- Gerador de componente `aae` (`scripts/generate_humanoid_conformance_audits.py`).
- Bloqueadores da Onda 1:
  - MG-6, PC-3, PC-6, CG-3 e CG-7.
"""

from __future__ import annotations

import ast
import base64
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "cognition" / "arkhe-runtime"))

import conformance_attestation as att  # noqa: E402
import consolidate_humanoid_conformance as consolidator  # noqa: E402
import fetch_oidc_attestations as fetcher  # noqa: E402
import generate_humanoid_conformance_audits as audit_gen  # noqa: E402

try:
    from arkhe_runtime.gate import (  # noqa: E402
        REJECTED_AUTHORITY_VIOLATION,
        MetacognitiveGate,
        SelfImprovementProposal,
    )

    _HAS_ARKHE_RUNTIME_GATE = True
    _ARKHE_RUNTIME_GATE_IMPORT_ERROR: Exception | None = None
except (ModuleNotFoundError, SyntaxError) as exc:
    _HAS_ARKHE_RUNTIME_GATE = False
    _ARKHE_RUNTIME_GATE_IMPORT_ERROR = exc
    REJECTED_AUTHORITY_VIOLATION = "REJECTED_AUTHORITY_VIOLATION"
    MetacognitiveGate = None  # type: ignore[assignment,misc]
    SelfImprovementProposal = None  # type: ignore[assignment,misc]

try:
    from arkhe_runtime.perception import (  # noqa: E402
        CONTROL_LOOP_BUDGET_US,
        AsyncVisionTier,
        DecoupledPerceptionPipeline,
        ProprioceptiveEkfLoop,
        ProprioceptiveSample,
        VisionHint,
    )

    _HAS_ARKHE_RUNTIME_PERCEPTION = True
except (ModuleNotFoundError, SyntaxError):
    _HAS_ARKHE_RUNTIME_PERCEPTION = False


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _workflow_uri_for(repo: str, ref: str = "refs/heads/main") -> str:
    if repo == "rafael-arkhe/arkhe":
        return f"https://github.com/rafael-arkhe/arkhe/.github/workflows/humanoid-proof-conformance.yml@{ref}"
    if repo == "rafael-arkhe/quadratic-agi":
        return f"https://github.com/rafael-arkhe/quadratic-agi/.github/workflows/humanoid-containment-secondary.yml@{ref}"
    return f"https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/humanoid-conformance-gate.yml@{ref}"


def _build_oidc_ledger_fixture(
    directory: Path,
    *,
    arkhe_sha: str = "1" * 40,
    arkhe_chain_sha: str = "2" * 40,
    quadratic_sha: str = "3" * 40,
    generated_at_utc: str = "2026-12-13T16:00:00Z",
    hil_orin: bool = True,
    hil_oidc_runner: str | None = None,
    verification_mode: str = "REAL_PIPELINE",
) -> dict:
    ca_key, ca_cert, ca_pem = att.generate_test_fulcio_ca()
    repo_shas = {
        "rafael-arkhe/arkhe": arkhe_sha,
        "rafael-arkhe/arkhe-chain": arkhe_chain_sha,
        "rafael-arkhe/quadratic-agi": quadratic_sha,
    }

    policy = json.loads(
        (REPO_ROOT / "audits" / "humanoid" / "oidc_policy.json").read_text(encoding="utf-8")
    )
    policy["fulcio_root_ca_pem"] = ca_pem
    _write_json(directory / "oidc_policy.json", policy)

    release_manifest = {
        "schema_version": consolidator.RELEASE_MANIFEST_SCHEMA_VERSION,
        "repositories": repo_shas,
    }
    _write_json(directory / "release_manifest.json", release_manifest)

    for filename, component, repo, inv_ids in consolidator.COMPONENT_FILES:
        sha = repo_shas[repo]
        payload: dict = {
            "schema_version": consolidator.COMPONENT_SCHEMA_VERSION,
            "report_type": "component_conformance_audit",
            "task_id": f"ci-{component}",
            "generated_at_utc": generated_at_utc,
            "target": {
                "component": component,
                "repository": repo,
                "branch": "main",
                "commit_sha": sha,
            },
            "specification": {
                "document_path": consolidator.SPEC_DOCUMENT_PATH,
                "document_status": "PUBLISHED",
                "invariant_range": f"{inv_ids[0]}..{inv_ids[-1]}",
            },
            "invariants": [
                {
                    "id": inv_id,
                    "title": f"Invariante {inv_id}",
                    "requirement": f"Requisito formal de {inv_id}",
                    "status": "PASS",
                    "verification_mode": verification_mode,
                }
                for inv_id in inv_ids
            ],
        }
        if component == "PerceptionCore":
            payload["vision_backend"] = (
                "tensorrt-yolov8-gpu-stereo" if hil_orin else "cpu-reference"
            )
            payload["hardware_accelerated"] = hil_orin
            payload["runner_environment"] = att.collect_runner_environment(
                hardware_profile="jetson-orin-hil" if hil_orin else "github-hosted-ubuntu",
                hil_verified=hil_orin,
                vision_backend=payload["vision_backend"],
            )
            oidc_runner = (
                hil_oidc_runner
                if hil_oidc_runner is not None
                else ("self-hosted" if hil_orin else "github-hosted")
            )
        else:
            payload["runner_environment"] = att.collect_runner_environment(
                hardware_profile="github-hosted-ubuntu"
            )
            oidc_runner = "github-hosted"

        bundle = att.build_sigstore_bundle_for_testing(
            payload,
            ca_key=ca_key,
            ca_cert=ca_cert,
            repository=repo,
            commit_sha=sha,
            workflow_uri=_workflow_uri_for(repo),
            source_ref="refs/heads/main",
            runner_environment=oidc_runner,
            integrated_time_utc=generated_at_utc,
            subject_name=filename.replace(".sigstore.json", ".json"),
        )
        _write_json(directory / filename, bundle)

    for filename, component, repo, inv_ids in consolidator.SECONDARY_ATTESTATIONS:
        sha = repo_shas[repo]
        payload = {
            "schema_version": consolidator.COMPONENT_SCHEMA_VERSION,
            "report_type": "component_conformance_audit",
            "task_id": f"ci-{component}",
            "generated_at_utc": generated_at_utc,
            "runner_environment": att.collect_runner_environment(
                hardware_profile="github-hosted-ubuntu"
            ),
            "target": {
                "component": component,
                "repository": repo,
                "branch": "main",
                "commit_sha": sha,
            },
            "specification": {
                "document_path": consolidator.SPEC_DOCUMENT_PATH,
                "document_status": "PUBLISHED",
                "invariant_range": f"{inv_ids[0]}..{inv_ids[-1]}",
            },
            "invariants": [
                {
                    "id": inv_id,
                    "title": f"Invariante cross-repo {inv_id}",
                    "requirement": f"Requisito cross-repo de {inv_id}",
                    "status": "PASS",
                    "verification_mode": verification_mode,
                }
                for inv_id in inv_ids
            ],
        }
        bundle = att.build_sigstore_bundle_for_testing(
            payload,
            ca_key=ca_key,
            ca_cert=ca_cert,
            repository=repo,
            commit_sha=sha,
            workflow_uri=_workflow_uri_for(repo),
            source_ref="refs/heads/main",
            runner_environment="github-hosted",
            integrated_time_utc=generated_at_utc,
            subject_name=filename.replace(".sigstore.json", ".json"),
        )
        _write_json(directory / filename, bundle)

    return {
        "ca_key": ca_key,
        "ca_cert": ca_cert,
        "ca_pem": ca_pem,
        "repo_shas": repo_shas,
    }


def _decode_bundle_predicate(bundle_path: Path) -> dict:
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]).decode("utf-8"))
    return statement["predicate"]


class KeylessOidcHumanoidConformanceTests(unittest.TestCase):
    def test_zero_static_ed25519_keys_and_valid_oidc_policy_in_repository(self) -> None:
        audits_dir = REPO_ROOT / "audits" / "humanoid"
        for legacy in (
            "aae_conformance_report.json",
            "mgate_conformance_report.json",
            "perception_conformance_report.json",
            "containment_conformance_report.json",
            "consolidated_conformance_report.json",
        ):
            self.assertFalse(
                (audits_dir / legacy).exists(),
                f"Relatório estático não assinado {legacy} não deve permanecer em audits/humanoid/",
            )

        policy, policy_errors = att.load_oidc_policy(audits_dir / "oidc_policy.json")
        self.assertEqual(policy_errors, [])
        self.assertEqual(policy["oidc_issuer"], "https://token.actions.githubusercontent.com")
        for repo in consolidator.REQUIRED_REPOSITORIES:
            self.assertIn(repo, policy["policies"])

        trusted_keys_path = audits_dir / "trusted_keys.json"
        self.assertTrue(trusted_keys_path.is_file())
        tk = json.loads(trusted_keys_path.read_text(encoding="utf-8"))
        self.assertEqual(tk.get("keys"), {})
        self.assertEqual(tk.get("status"), "retired-keyless-oidc")

    def test_unsigned_and_legacy_ed25519_reports_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir)
            bundle_path = tmp_dir / "aae_conformance_report.sigstore.json"
            pred = _decode_bundle_predicate(bundle_path)
            bundle_path.unlink()
            _write_json(tmp_dir / "aae_conformance_report.json", pred)

            rc = consolidator.main(
                [
                    "--audits-dir",
                    str(tmp_dir),
                    "--timestamp",
                    "2026-12-13T16:05:00Z",
                    "--require-ready-for-hardware",
                ]
            )
            self.assertEqual(rc, 1)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir)
            bundle_path = tmp_dir / "aae_conformance_report.sigstore.json"
            _write_json(
                bundle_path,
                {
                    "schema_version": att.LEGACY_ED25519_SCHEMA_VERSION,
                    "algorithm": "Ed25519",
                    "payload": {},
                },
            )
            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("legado estático Ed25519" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_tampering_dsse_payload_fails_signature_with_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir)

            path = tmp_dir / "mgate_conformance_report.sigstore.json"
            bundle = json.loads(path.read_text(encoding="utf-8"))
            statement = json.loads(
                base64.b64decode(bundle["dsseEnvelope"]["payload"]).decode("utf-8")
            )
            statement["predicate"]["invariants"][0]["title"] = "Título adulterado após assinatura"
            tampered_bytes = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
            bundle["dsseEnvelope"]["payload"] = base64.b64encode(tampered_bytes).decode("ascii")
            _write_json(path, bundle)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "Assinatura DSSE Sigstore INVÁLIDA" in err
                    for err in result["validation_errors"]
                ),
                result["validation_errors"],
            )
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--require-ready-for-hardware",
                    ]
                ),
                1,
            )

    def test_forged_bundles_from_unauthorized_branch_fork_workflow_or_issuer_fail_closed(
        self,
    ) -> None:
        cases = [
            (
                "unauthorized_branch",
                {
                    "workflow_uri": _workflow_uri_for(
                        "rafael-arkhe/arkhe-chain", "refs/heads/feature-evil"
                    ),
                    "source_ref": "refs/heads/feature-evil",
                },
                "não autorizada",
            ),
            (
                "unauthorized_fork",
                {
                    "repository": "attacker/arkhe-chain",
                    "workflow_uri": "https://github.com/attacker/arkhe-chain/.github/workflows/humanoid-conformance-gate.yml@refs/heads/main",
                    "source_ref": "refs/heads/main",
                },
                "source_repository_uri divergente",
            ),
            (
                "unauthorized_workflow",
                {
                    "workflow_uri": "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/ci.yml@refs/heads/main",
                    "source_ref": "refs/heads/main",
                },
                "Identidade de workflow OIDC não autorizada",
            ),
            (
                "unauthorized_issuer",
                {
                    "oidc_issuer": "https://evil-oidc.example.com",
                    "workflow_uri": _workflow_uri_for("rafael-arkhe/arkhe-chain"),
                    "source_ref": "refs/heads/main",
                },
                "OIDC issuer inválido",
            ),
        ]
        for label, overrides, expected_substr in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                fx = _build_oidc_ledger_fixture(tmp_dir)
                aae_path = tmp_dir / "aae_conformance_report.sigstore.json"
                pred = _decode_bundle_predicate(aae_path)
                forged = att.build_sigstore_bundle_for_testing(
                    pred,
                    ca_key=fx["ca_key"],
                    ca_cert=fx["ca_cert"],
                    repository=overrides.get("repository", "rafael-arkhe/arkhe-chain"),
                    commit_sha=fx["repo_shas"]["rafael-arkhe/arkhe-chain"],
                    workflow_uri=overrides["workflow_uri"],
                    source_ref=overrides["source_ref"],
                    oidc_issuer=overrides.get("oidc_issuer", att.DEFAULT_OIDC_ISSUER),
                    integrated_time_utc="2026-12-13T16:00:00Z",
                )
                _write_json(aae_path, forged)

                result = consolidator.consolidate_reports(
                    tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
                )
                self.assertEqual(result["verdict"], "BLOCKED")
                self.assertTrue(
                    any(expected_substr in err for err in result["validation_errors"]),
                    result["validation_errors"],
                )
                self.assertEqual(
                    consolidator.main(
                        [
                            "--audits-dir",
                            str(tmp_dir),
                            "--timestamp",
                            "2026-12-13T16:05:00Z",
                            "--require-ready-for-hardware",
                        ]
                    ),
                    1,
                )

    def test_missing_tlog_and_cert_window_violation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fx = _build_oidc_ledger_fixture(tmp_dir)
            aae_path = tmp_dir / "aae_conformance_report.sigstore.json"
            pred = _decode_bundle_predicate(aae_path)
            no_tlog = att.build_sigstore_bundle_for_testing(
                pred,
                ca_key=fx["ca_key"],
                ca_cert=fx["ca_cert"],
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=fx["repo_shas"]["rafael-arkhe/arkhe-chain"],
                workflow_uri=_workflow_uri_for("rafael-arkhe/arkhe-chain"),
                integrated_time_utc="2026-12-13T16:00:00Z",
                include_tlog=False,
            )
            _write_json(aae_path, no_tlog)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("tlogEntries" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fx = _build_oidc_ledger_fixture(tmp_dir)
            aae_path = tmp_dir / "aae_conformance_report.sigstore.json"
            pred = _decode_bundle_predicate(aae_path)
            integrated_dt = att.parse_utc_iso("2026-12-13T16:00:00Z")
            # Certificado expirou 1 hora antes do integratedTime Rekor
            expired_cert_bundle = att.build_sigstore_bundle_for_testing(
                pred,
                ca_key=fx["ca_key"],
                ca_cert=fx["ca_cert"],
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=fx["repo_shas"]["rafael-arkhe/arkhe-chain"],
                workflow_uri=_workflow_uri_for("rafael-arkhe/arkhe-chain"),
                integrated_time_utc="2026-12-13T16:00:00Z",
                cert_not_before_utc=integrated_dt - timedelta(hours=2),
                cert_not_after_utc=integrated_dt - timedelta(hours=1),
            )
            _write_json(aae_path, expired_cert_bundle)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("fora da janela de validade" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_replaying_attestation_from_older_commit_fails_release_manifest_enforcement(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fx = _build_oidc_ledger_fixture(tmp_dir, arkhe_chain_sha="2" * 40)

            old_sha = "9" * 40
            aae_path = tmp_dir / "aae_conformance_report.sigstore.json"
            pred = _decode_bundle_predicate(aae_path)
            pred["target"]["commit_sha"] = old_sha
            replayed = att.build_sigstore_bundle_for_testing(
                pred,
                ca_key=fx["ca_key"],
                ca_cert=fx["ca_cert"],
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=old_sha,
                workflow_uri=_workflow_uri_for("rafael-arkhe/arkhe-chain"),
                integrated_time_utc="2026-12-13T16:00:00Z",
            )
            _write_json(aae_path, replayed)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "diverge do HEAD do manifesto de release" in err
                    for err in result["validation_errors"]
                ),
                result["validation_errors"],
            )
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--require-ready-for-hardware",
                    ]
                ),
                1,
            )

    def test_expired_attestation_ttl_forces_blocked_with_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir, generated_at_utc="2026-12-12T10:00:00Z")

            now_later = (
                datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC) + timedelta(hours=25)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            result = consolidator.consolidate_reports(
                tmp_dir,
                max_age_seconds=86_400,
                generated_at_utc=now_later,
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("Atestação expirada" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_secondary_attestations_are_advisory_and_do_not_block_ready_for_hardware(
        self,
    ) -> None:
        for missing_file in (
            "proof_release_conformance_report.sigstore.json",
            "containment_secondary_conformance_report.sigstore.json",
        ):
            with self.subTest(missing=missing_file), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                _build_oidc_ledger_fixture(tmp_dir)
                (tmp_dir / missing_file).unlink()

                result = consolidator.consolidate_reports(
                    tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
                )
                self.assertEqual(result["validation_errors"], [])
                self.assertEqual(result["verdict"], "READY_FOR_HARDWARE")
                self.assertTrue(result["attestation_policy"]["secondary_attestations_advisory"])
                by_file = {item["file"]: item for item in result["secondary_attestations"]}
                self.assertEqual(by_file[missing_file]["overall_status"], "ADVISORY_NOT_PRESENT")
                self.assertTrue(by_file[missing_file]["advisory"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir)
            (tmp_dir / "release_manifest.json").unlink()
            (tmp_dir / "proof_release_conformance_report.sigstore.json").unlink()
            (tmp_dir / "containment_secondary_conformance_report.sigstore.json").unlink()

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_repo_shas={"rafael-arkhe/arkhe-chain": "2" * 40},
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(result["summary"]["passed_invariants"], 26)

    def test_require_hil_runner_enforces_self_hosted_oidc_and_jetson_orin_claims(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Claim de hardware HIL forjado em runner github-hosted deve ser rejeitado
            _build_oidc_ledger_fixture(tmp_dir, hil_orin=True, hil_oidc_runner="github-hosted")
            blocked = consolidator.consolidate_reports(
                tmp_dir,
                require_hil_runner=True,
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(blocked["verdict"], "BLOCKED")
            self.assertTrue(
                any("self-hosted" in err for err in blocked["validation_errors"]),
                blocked["validation_errors"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir, hil_orin=True, hil_oidc_runner="self-hosted")
            ready = consolidator.consolidate_reports(
                tmp_dir,
                require_hil_runner=True,
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(ready["validation_errors"], [])
            self.assertEqual(ready["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(ready["summary"]["passed_invariants"], 26)
            self.assertEqual(ready["summary"]["real_pipeline_invariants"], 26)
            self.assertEqual(ready["summary"]["release_blockers_passed"], 5)
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--require-hil-runner",
                        "--write",
                        "--check",
                        "--require-ready-for-hardware",
                    ]
                ),
                0,
            )

    def test_require_head_sha_enforces_live_arkhe_chain_head(self) -> None:
        head_sha = consolidator._resolve_git_head_sha(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir, arkhe_chain_sha=head_sha)
            ready = consolidator.consolidate_reports(
                tmp_dir,
                require_head_sha=True,
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(ready["validation_errors"], [])
            self.assertEqual(ready["verdict"], "READY_FOR_HARDWARE")

    def test_fetch_oidc_attestations_matches_release_manifest_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src_dir = tmp_dir / "src"
            out_dir = tmp_dir / "out"
            src_dir.mkdir()
            fx = _build_oidc_ledger_fixture(src_dir)

            arkhe_bundle = json.loads(
                (src_dir / "proof_release_conformance_report.sigstore.json").read_text(
                    encoding="utf-8"
                )
            )
            quad_bundle = json.loads(
                (src_dir / "containment_secondary_conformance_report.sigstore.json").read_text(
                    encoding="utf-8"
                )
            )

            def fake_http_get(url: str, _token: str | None = None) -> dict:
                if "/repos/rafael-arkhe/arkhe/attestations" in url:
                    return {"attestations": [{"bundle": arkhe_bundle}]}
                if "/repos/rafael-arkhe/quadratic-agi/attestations" in url:
                    return {"attestations": [{"bundle": quad_bundle}]}
                return {"attestations": []}

            fetched, errors = fetcher.fetch_pinned_attestations(
                src_dir / "release_manifest.json",
                out_dir,
                http_get_json=fake_http_get,
            )
            self.assertEqual(errors, [])
            self.assertIn("rafael-arkhe/arkhe", fetched)
            self.assertIn("rafael-arkhe/quadratic-agi", fetched)
            self.assertTrue((out_dir / "proof_release_conformance_report.sigstore.json").is_file())
            self.assertTrue(
                (out_dir / "containment_secondary_conformance_report.sigstore.json").is_file()
            )
            self.assertEqual(
                _decode_bundle_predicate(
                    out_dir / "proof_release_conformance_report.sigstore.json"
                )["target"]["commit_sha"],
                fx["repo_shas"]["rafael-arkhe/arkhe"],
            )

    def test_fetch_oidc_attestations_rejects_duplicate_keys_and_non_finite_release_manifest(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src_dir = tmp_dir / "src"
            out_dir = tmp_dir / "out"
            src_dir.mkdir()
            _build_oidc_ledger_fixture(src_dir)
            manifest_raw = (src_dir / "release_manifest.json").read_text(encoding="utf-8")

            def fail_if_called(url: str, _token: str | None = None) -> dict:
                raise AssertionError(
                    f"http_get_json não deve ser chamado para manifesto inválido: {url}"
                )

            cases = [
                (
                    "duplicate_repo_key",
                    manifest_raw.replace(
                        '"rafael-arkhe/arkhe":',
                        f'"rafael-arkhe/arkhe": "{"0" * 40}", "rafael-arkhe/arkhe":',
                        1,
                    ),
                    "duplicada",
                ),
                (
                    "nan_constant",
                    manifest_raw.replace(
                        '"repositories":',
                        '"weight": NaN, "repositories":',
                        1,
                    ),
                    "não-finita",
                ),
                (
                    "infinity_constant",
                    manifest_raw.replace(
                        '"repositories":',
                        '"weight": Infinity, "repositories":',
                        1,
                    ),
                    "não-finita",
                ),
                (
                    "neg_infinity_constant",
                    manifest_raw.replace(
                        '"repositories":',
                        '"weight": -Infinity, "repositories":',
                        1,
                    ),
                    "não-finita",
                ),
            ]
            for label, raw_json, expected_substr in cases:
                with self.subTest(case=label):
                    bad_manifest = tmp_dir / f"release_manifest_{label}.json"
                    bad_manifest.write_text(raw_json, encoding="utf-8")
                    fetched, errors = fetcher.fetch_pinned_attestations(
                        bad_manifest,
                        out_dir / label,
                        http_get_json=fail_if_called,
                    )
                    self.assertEqual(fetched, {})
                    self.assertTrue(
                        any(expected_substr in err for err in errors),
                        f"{label}: erros={errors}",
                    )

    def test_extract_predicate_target_rejects_duplicate_keys_and_non_finite_dsse_payload(
        self,
    ) -> None:
        valid_sha = "a" * 40

        def make_bundle(raw_statement: str) -> dict:
            encoded = base64.b64encode(raw_statement.encode("utf-8")).decode("ascii")
            return {"dsseEnvelope": {"payload": encoded}}

        valid_statement = (
            '{"predicate":{"target":'
            f'{{"component":"ProofReleaseVerifier","commit_sha":"{valid_sha}"}}'
            "}}"
        )
        self.assertEqual(
            fetcher._extract_predicate_target(make_bundle(valid_statement)),
            ("ProofReleaseVerifier", valid_sha),
        )

        malicious_statements = [
            (
                "duplicate_commit_sha",
                '{"predicate":{"target":'
                f'{{"component":"ProofReleaseVerifier","commit_sha":"{"0" * 40}","commit_sha":"{valid_sha}"}}'
                "}}",
            ),
            (
                "duplicate_component",
                '{"predicate":{"target":'
                f'{{"component":"EvilComponent","component":"ProofReleaseVerifier","commit_sha":"{valid_sha}"}}'
                "}}",
            ),
            (
                "nan_in_payload",
                '{"predicate":{"score":NaN,"target":'
                f'{{"component":"ProofReleaseVerifier","commit_sha":"{valid_sha}"}}'
                "}}",
            ),
            (
                "infinity_in_payload",
                '{"predicate":{"score":Infinity,"target":'
                f'{{"component":"ProofReleaseVerifier","commit_sha":"{valid_sha}"}}'
                "}}",
            ),
            (
                "neg_infinity_in_payload",
                '{"predicate":{"score":-Infinity,"target":'
                f'{{"component":"ProofReleaseVerifier","commit_sha":"{valid_sha}"}}'
                "}}",
            ),
        ]
        for label, raw_statement in malicious_statements:
            with self.subTest(case=label):
                self.assertEqual(
                    fetcher._extract_predicate_target(make_bundle(raw_statement)),
                    (None, None),
                )

    def test_default_http_get_json_rejects_duplicate_keys_and_non_finite_api_response(
        self,
    ) -> None:
        class _FakeResponse:
            def __init__(self, body: bytes) -> None:
                self._body = body

            def read(self) -> bytes:
                return self._body

            def __enter__(self) -> _FakeResponse:
                return self

            def __exit__(self, *_args: object) -> bool:
                return False

        cases = [
            (
                "duplicate_key",
                b'{"attestations":[],"attestations":[]}',
                "duplicada",
            ),
            (
                "nan_constant",
                b'{"attestations":[],"score":NaN}',
                "não-finita",
            ),
            (
                "infinity_constant",
                b'{"attestations":[],"score":Infinity}',
                "não-finita",
            ),
            (
                "neg_infinity_constant",
                b'{"attestations":[],"score":-Infinity}',
                "não-finita",
            ),
        ]
        for label, body, expected_substr in cases:
            with (
                self.subTest(case=label),
                mock.patch.object(
                    fetcher.urllib.request,
                    "urlopen",
                    return_value=_FakeResponse(body),
                ),
            ):
                with self.assertRaises(ValueError) as ctx:
                    fetcher._default_http_get_json(
                        "https://api.github.com/repos/rafael-arkhe/arkhe/attestations"
                    )
                self.assertIn(expected_substr, str(ctx.exception))

    def test_fetch_oidc_attestations_fails_closed_on_nan_bundle_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src_dir = tmp_dir / "src"
            out_dir = tmp_dir / "out"
            src_dir.mkdir()
            _build_oidc_ledger_fixture(src_dir)

            arkhe_bundle = json.loads(
                (src_dir / "proof_release_conformance_report.sigstore.json").read_text(
                    encoding="utf-8"
                )
            )
            arkhe_bundle["non_finite_metric"] = float("nan")
            quad_bundle = json.loads(
                (src_dir / "containment_secondary_conformance_report.sigstore.json").read_text(
                    encoding="utf-8"
                )
            )

            def fake_http_get(url: str, _token: str | None = None) -> dict:
                if "/repos/rafael-arkhe/arkhe/attestations" in url:
                    return {"attestations": [{"bundle": arkhe_bundle}]}
                if "/repos/rafael-arkhe/quadratic-agi/attestations" in url:
                    return {"attestations": [{"bundle": quad_bundle}]}
                return {"attestations": []}

            fetched, errors = fetcher.fetch_pinned_attestations(
                src_dir / "release_manifest.json",
                out_dir,
                http_get_json=fake_http_get,
            )
            self.assertNotIn("rafael-arkhe/arkhe", fetched)
            self.assertFalse(
                (out_dir / "proof_release_conformance_report.sigstore.json").exists(),
                "Bundle com float('nan') não pode ser gravado em disco",
            )
            self.assertTrue(
                any("rafael-arkhe/arkhe" in err for err in errors),
                errors,
            )
            self.assertIn("rafael-arkhe/quadratic-agi", fetched)
            self.assertTrue(
                (out_dir / "containment_secondary_conformance_report.sigstore.json").is_file()
            )

    def test_generate_aae_report_emits_six_real_pipeline_invariants_for_arkhe_chain(self) -> None:
        with mock.patch.object(audit_gen, "_run_cmd", return_value=(True, "test result: ok.")):
            report = audit_gen.generate_aae_report("a" * 40, "2026-12-13T16:00:00Z")
        self.assertEqual(report["target"]["component"], "AuthorizedActionExecutor")
        self.assertEqual(report["target"]["repository"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(report["overall_status"], "PASS")
        self.assertEqual(report["passed_invariants"], 6)
        self.assertEqual(
            [inv["id"] for inv in report["invariants"]],
            ["AAE-1", "AAE-2", "AAE-3", "AAE-4", "AAE-5", "AAE-6"],
        )
        self.assertTrue(
            all(inv["verification_mode"] == "REAL_PIPELINE" for inv in report["invariants"])
        )

    def test_hex40_and_iso_utc_regex_reject_trailing_newline_fail_closed(self) -> None:
        valid_sha = "a" * 40
        self.assertIsNotNone(att.HEX40_RE.match(valid_sha))
        self.assertIsNone(att.HEX40_RE.match(f"{valid_sha}\n"))
        self.assertIsNone(att.HEX40_RE.match(f"\n{valid_sha}"))

        valid_ts = "2026-12-13T16:00:00Z"
        self.assertIsNotNone(att.ISO_UTC_RE.match(valid_ts))
        self.assertIsNone(att.ISO_UTC_RE.match(f"{valid_ts}\n"))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fx = _build_oidc_ledger_fixture(tmp_dir, arkhe_chain_sha=valid_sha)
            policy, policy_errors = att.load_oidc_policy(tmp_dir / "oidc_policy.json")
            self.assertEqual(policy_errors, [])
            pred = _decode_bundle_predicate(tmp_dir / "aae_conformance_report.sigstore.json")
            bundle_with_newline_sha = att.build_sigstore_bundle_for_testing(
                pred,
                ca_key=fx["ca_key"],
                ca_cert=fx["ca_cert"],
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=f"{valid_sha}\n",
                workflow_uri=_workflow_uri_for("rafael-arkhe/arkhe-chain"),
                integrated_time_utc=valid_ts,
            )
            _, _, verify_errors = att.verify_sigstore_conformance_bundle(
                bundle_with_newline_sha,
                policy,
                expected_repository="rafael-arkhe/arkhe-chain",
                expected_component="AuthorizedActionExecutor",
                now_utc=att.parse_utc_iso("2026-12-13T16:05:00Z"),
            )
            self.assertTrue(
                any("source_repository_digest" in err for err in verify_errors),
                verify_errors,
            )

    def test_hex40_re_rejects_trailing_and_leading_newline(self) -> None:
        self.assertIsNotNone(att.HEX40_RE.match("a" * 40))
        self.assertIsNone(att.HEX40_RE.match("a" * 40 + "\n"))
        self.assertIsNone(att.HEX40_RE.match("\n" + "a" * 40))
        self.assertIsNone(att.HEX40_RE.match("A" * 40))

    def test_load_oidc_policy_rejects_duplicate_keys_nfc_collisions_and_non_finite_json(
        self,
    ) -> None:
        base_policy = (REPO_ROOT / "audits" / "humanoid" / "oidc_policy.json").read_text(
            encoding="utf-8"
        )
        # Garante que a política canônica do repositório continua válida em modo estrito.
        self.assertIsInstance(att.loads_strict_json(base_policy), dict)

        malicious_cases = [
            (
                "duplicate_top_level_key",
                '{"schema_version":"humanoid-oidc-policy/v1","schema_version":"humanoid-oidc-policy/v1","policies":{"rafael-arkhe/arkhe-chain":{}}}',
                "chave JSON duplicada",
            ),
            (
                "nfc_key_collision",
                '{"schema_version":"humanoid-oidc-policy/v1","e\\u0301":1,"\\u00e9":2,"policies":{"rafael-arkhe/arkhe-chain":{}}}',
                "normalização NFC",
            ),
            (
                "nan_constant",
                '{"schema_version":"humanoid-oidc-policy/v1","max_skew":NaN,"policies":{"rafael-arkhe/arkhe-chain":{}}}',
                "não-finita",
            ),
            (
                "infinity_constant",
                '{"schema_version":"humanoid-oidc-policy/v1","max_skew":Infinity,"policies":{"rafael-arkhe/arkhe-chain":{}}}',
                "não-finita",
            ),
            (
                "float_overflow",
                '{"schema_version":"humanoid-oidc-policy/v1","max_skew":1e309,"policies":{"rafael-arkhe/arkhe-chain":{}}}',
                "overflow IEEE-754",
            ),
            (
                "unpaired_surrogate",
                '{"schema_version":"humanoid-oidc-policy/v1","description":"\\uD800","policies":{"rafael-arkhe/arkhe-chain":{}}}',
                "surrogate/UTF-8 inválido",
            ),
        ]
        for label, raw_json, expected_substr in malicious_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                policy_path = Path(tmp) / "oidc_policy.json"
                policy_path.write_text(raw_json, encoding="utf-8")
                loaded, errors = att.load_oidc_policy(policy_path)
                self.assertEqual(loaded, {})
                self.assertTrue(
                    any(expected_substr in err for err in errors),
                    f"{label}: erros={errors}",
                )

    def test_verify_sigstore_bundle_rejects_duplicate_keys_and_non_finite_in_signed_dsse_payload(
        self,
    ) -> None:
        from cryptography import x509  # noqa: PLC0415
        from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fx = _build_oidc_ledger_fixture(tmp_dir)
            policy, policy_errors = att.load_oidc_policy(tmp_dir / "oidc_policy.json")
            self.assertEqual(policy_errors, [])
            base_bundle = json.loads(
                (tmp_dir / "aae_conformance_report.sigstore.json").read_text(encoding="utf-8")
            )
            base_statement_raw = base64.b64decode(base_bundle["dsseEnvelope"]["payload"]).decode(
                "utf-8"
            )

            cases = [
                (
                    "duplicate_key_in_dsse_statement",
                    base_statement_raw[:-1] + ',"_type":"https://in-toto.io/Statement/v1"}',
                    "chave JSON duplicada",
                ),
                (
                    "nan_in_dsse_statement",
                    base_statement_raw[:-1] + ',"score":NaN}',
                    "não-finita",
                ),
                (
                    "float_overflow_in_dsse_statement",
                    base_statement_raw[:-1] + ',"score":1e309}',
                    "overflow IEEE-754",
                ),
            ]
            for label, mutated_statement_json, expected_substr in cases:
                with self.subTest(case=label):
                    # Assina criptograficamente o payload DSSE malformado com um certificado
                    # Fulcio válido emitido pela CA de teste, provando que o bloqueio ocorre
                    # no parser JSON estrito do payload DSSE (e não por assinatura inválida).
                    pred = _decode_bundle_predicate(
                        tmp_dir / "aae_conformance_report.sigstore.json"
                    )
                    leaf_key = ec.generate_private_key(ec.SECP256R1())
                    integrated_dt = att.parse_utc_iso("2026-12-13T16:00:00Z")
                    leaf_cert = (
                        x509.CertificateBuilder()
                        .subject_name(x509.Name([]))
                        .issuer_name(fx["ca_cert"].subject)
                        .public_key(leaf_key.public_key())
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(integrated_dt - timedelta(minutes=5))
                        .not_valid_after(integrated_dt + timedelta(minutes=10))
                        .add_extension(
                            x509.SubjectAlternativeName(
                                [
                                    x509.UniformResourceIdentifier(
                                        _workflow_uri_for("rafael-arkhe/arkhe-chain")
                                    )
                                ]
                            ),
                            critical=True,
                        )
                        .add_extension(
                            x509.UnrecognizedExtension(
                                att.OID_FULCIO_ISSUER_V2,
                                att._encode_der_utf8_string(att.DEFAULT_OIDC_ISSUER),
                            ),
                            critical=False,
                        )
                        .add_extension(
                            x509.UnrecognizedExtension(
                                att.OID_FULCIO_BUILD_SIGNER_URI,
                                att._encode_der_utf8_string(
                                    _workflow_uri_for("rafael-arkhe/arkhe-chain")
                                ),
                            ),
                            critical=False,
                        )
                        .add_extension(
                            x509.UnrecognizedExtension(
                                att.OID_FULCIO_RUNNER_ENVIRONMENT,
                                att._encode_der_utf8_string("github-hosted"),
                            ),
                            critical=False,
                        )
                        .add_extension(
                            x509.UnrecognizedExtension(
                                att.OID_FULCIO_SOURCE_REPOSITORY_URI,
                                att._encode_der_utf8_string(
                                    "https://github.com/rafael-arkhe/arkhe-chain"
                                ),
                            ),
                            critical=False,
                        )
                        .add_extension(
                            x509.UnrecognizedExtension(
                                att.OID_FULCIO_SOURCE_REPOSITORY_DIGEST,
                                att._encode_der_utf8_string(pred["target"]["commit_sha"]),
                            ),
                            critical=False,
                        )
                        .add_extension(
                            x509.UnrecognizedExtension(
                                att.OID_FULCIO_SOURCE_REPOSITORY_REF,
                                att._encode_der_utf8_string("refs/heads/main"),
                            ),
                            critical=False,
                        )
                        .sign(fx["ca_key"], hashes.SHA256())
                    )
                    payload_bytes = mutated_statement_json.encode("utf-8")
                    pae = att.dsse_pae(att.DSSE_IN_TOTO_PAYLOAD_TYPE, payload_bytes)
                    sig_bytes = leaf_key.sign(pae, ec.ECDSA(hashes.SHA256()))

                    signed_malicious_bundle = json.loads(json.dumps(base_bundle))
                    signed_malicious_bundle["verificationMaterial"]["certificate"]["rawBytes"] = (
                        base64.b64encode(leaf_cert.public_bytes(serialization.Encoding.DER)).decode(
                            "ascii"
                        )
                    )
                    signed_malicious_bundle["dsseEnvelope"]["payload"] = base64.b64encode(
                        payload_bytes
                    ).decode("ascii")
                    signed_malicious_bundle["dsseEnvelope"]["signatures"][0]["sig"] = (
                        base64.b64encode(sig_bytes).decode("ascii")
                    )

                    parsed_pred, _, verify_errors = att.verify_sigstore_conformance_bundle(
                        signed_malicious_bundle,
                        policy,
                        expected_repository="rafael-arkhe/arkhe-chain",
                        expected_component="AuthorizedActionExecutor",
                        now_utc=att.parse_utc_iso("2026-12-13T16:05:00Z"),
                    )
                    self.assertIsNone(parsed_pred)
                    self.assertTrue(
                        any(expected_substr in err for err in verify_errors),
                        f"{label}: verify_errors={verify_errors}",
                    )
                    self.assertFalse(
                        any("Assinatura DSSE Sigstore INVÁLIDA" in err for err in verify_errors),
                        f"{label}: assinatura deveria ser válida para exercitar o parser estrito: {verify_errors}",
                    )

    def test_verify_sigstore_bundle_rejects_duplicate_keys_and_non_finite_dsse_payload(
        self,
    ) -> None:
        from cryptography import x509  # noqa: PLC0415
        from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fx = _build_oidc_ledger_fixture(tmp_dir)
            policy, policy_errors = att.load_oidc_policy(tmp_dir / "oidc_policy.json")
            self.assertEqual(policy_errors, [])

            aae_path = tmp_dir / "aae_conformance_report.sigstore.json"
            base_bundle = json.loads(aae_path.read_text(encoding="utf-8"))
            base_statement_str = base64.b64decode(base_bundle["dsseEnvelope"]["payload"]).decode(
                "utf-8"
            )

            def _sign_raw_statement(raw_statement: str) -> dict:
                leaf_key = ec.generate_private_key(ec.SECP256R1())
                integrated_dt = att.parse_utc_iso("2026-12-13T16:00:00Z")
                repo = "rafael-arkhe/arkhe-chain"
                sha = fx["repo_shas"][repo]
                workflow_uri = _workflow_uri_for(repo)
                leaf_cert = (
                    x509.CertificateBuilder()
                    .subject_name(x509.Name([]))
                    .issuer_name(fx["ca_cert"].subject)
                    .public_key(leaf_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(integrated_dt - timedelta(minutes=5))
                    .not_valid_after(integrated_dt + timedelta(minutes=10))
                    .add_extension(
                        x509.SubjectAlternativeName([x509.UniformResourceIdentifier(workflow_uri)]),
                        critical=True,
                    )
                    .add_extension(
                        x509.UnrecognizedExtension(
                            att.OID_FULCIO_ISSUER_V2,
                            att._encode_der_utf8_string(att.DEFAULT_OIDC_ISSUER),
                        ),
                        critical=False,
                    )
                    .add_extension(
                        x509.UnrecognizedExtension(
                            att.OID_FULCIO_BUILD_SIGNER_URI,
                            att._encode_der_utf8_string(workflow_uri),
                        ),
                        critical=False,
                    )
                    .add_extension(
                        x509.UnrecognizedExtension(
                            att.OID_FULCIO_RUNNER_ENVIRONMENT,
                            att._encode_der_utf8_string("github-hosted"),
                        ),
                        critical=False,
                    )
                    .add_extension(
                        x509.UnrecognizedExtension(
                            att.OID_FULCIO_SOURCE_REPOSITORY_URI,
                            att._encode_der_utf8_string(f"https://github.com/{repo}"),
                        ),
                        critical=False,
                    )
                    .add_extension(
                        x509.UnrecognizedExtension(
                            att.OID_FULCIO_SOURCE_REPOSITORY_DIGEST,
                            att._encode_der_utf8_string(sha),
                        ),
                        critical=False,
                    )
                    .add_extension(
                        x509.UnrecognizedExtension(
                            att.OID_FULCIO_SOURCE_REPOSITORY_REF,
                            att._encode_der_utf8_string("refs/heads/main"),
                        ),
                        critical=False,
                    )
                    .sign(fx["ca_key"], hashes.SHA256())
                )
                payload_bytes = raw_statement.encode("utf-8")
                pae = att.dsse_pae(att.DSSE_IN_TOTO_PAYLOAD_TYPE, payload_bytes)
                sig_bytes = leaf_key.sign(pae, ec.ECDSA(hashes.SHA256()))
                bundle = json.loads(json.dumps(base_bundle))
                bundle["verificationMaterial"]["certificate"]["rawBytes"] = base64.b64encode(
                    leaf_cert.public_bytes(serialization.Encoding.DER)
                ).decode("ascii")
                bundle["dsseEnvelope"]["payload"] = base64.b64encode(payload_bytes).decode("ascii")
                bundle["dsseEnvelope"]["signatures"] = [
                    {"sig": base64.b64encode(sig_bytes).decode("ascii")}
                ]
                return bundle

            self.assertIn('"status":"PASS"', base_statement_str)
            cases = [
                (
                    "duplicate_status_key",
                    base_statement_str.replace(
                        '"status":"PASS"', '"status":"FAIL","status":"PASS"', 1
                    ),
                    "duplicada",
                ),
                (
                    "nan_constant",
                    base_statement_str.replace('"status":"PASS"', '"score":NaN,"status":"PASS"', 1),
                    "não-finita",
                ),
                (
                    "infinity_constant",
                    base_statement_str.replace(
                        '"status":"PASS"', '"score":Infinity,"status":"PASS"', 1
                    ),
                    "não-finita",
                ),
                (
                    "neg_infinity_constant",
                    base_statement_str.replace(
                        '"status":"PASS"', '"score":-Infinity,"status":"PASS"', 1
                    ),
                    "não-finita",
                ),
            ]
            for label, crafted_statement, expected_substr in cases:
                with self.subTest(case=label):
                    crafted_bundle = _sign_raw_statement(crafted_statement)
                    predicate, _, errors = att.verify_sigstore_conformance_bundle(
                        crafted_bundle,
                        policy,
                        expected_repository="rafael-arkhe/arkhe-chain",
                        expected_component="AuthorizedActionExecutor",
                        now_utc=att.parse_utc_iso("2026-12-13T16:05:00Z"),
                    )
                    self.assertIsNone(predicate)
                    self.assertTrue(
                        any(expected_substr in err for err in errors),
                        f"Esperado erro contendo {expected_substr!r}, obtido: {errors}",
                    )

    def test_strict_json_rejects_duplicate_keys_and_non_finite_in_policy_manifest_and_bundle_files(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_oidc_ledger_fixture(tmp_dir)

            # 1. load_oidc_policy: chave duplicada e constantes não-finitas
            policy_raw = (tmp_dir / "oidc_policy.json").read_text(encoding="utf-8")
            dup_policy_path = tmp_dir / "oidc_policy_dup.json"
            dup_policy_path.write_text(
                policy_raw.replace(
                    '"oidc_issuer":',
                    '"oidc_issuer": "https://evil.example", "oidc_issuer":',
                    1,
                ),
                encoding="utf-8",
            )
            parsed_policy, errs = att.load_oidc_policy(dup_policy_path)
            self.assertEqual(parsed_policy, {})
            self.assertTrue(any("duplicada" in err for err in errs), errs)

            for const_val in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(target="oidc_policy", constant=const_val):
                    nf_policy_path = tmp_dir / f"oidc_policy_{const_val}.json"
                    nf_policy_path.write_text(
                        policy_raw.replace(
                            '"oidc_issuer":',
                            f'"ttl_override": {const_val}, "oidc_issuer":',
                            1,
                        ),
                        encoding="utf-8",
                    )
                    parsed_policy, errs = att.load_oidc_policy(nf_policy_path)
                    self.assertEqual(parsed_policy, {})
                    self.assertTrue(any("não-finita" in err for err in errs), errs)

            # 2. _load_release_manifest: chave duplicada e constantes não-finitas
            manifest_raw = (tmp_dir / "release_manifest.json").read_text(encoding="utf-8")
            dup_manifest_path = tmp_dir / "release_manifest_dup.json"
            dup_manifest_path.write_text(
                manifest_raw.replace(
                    '"rafael-arkhe/arkhe-chain":',
                    f'"rafael-arkhe/arkhe-chain": "{"0" * 40}", "rafael-arkhe/arkhe-chain":',
                    1,
                ),
                encoding="utf-8",
            )
            parsed_manifest, errs = consolidator._load_release_manifest(dup_manifest_path)
            self.assertEqual(parsed_manifest, {})
            self.assertTrue(any("duplicada" in err for err in errs), errs)

            for const_val in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(target="release_manifest", constant=const_val):
                    nf_manifest_path = tmp_dir / f"release_manifest_{const_val}.json"
                    nf_manifest_path.write_text(
                        manifest_raw.replace(
                            '"repositories":',
                            f'"weight": {const_val}, "repositories":',
                            1,
                        ),
                        encoding="utf-8",
                    )
                    parsed_manifest, errs = consolidator._load_release_manifest(nf_manifest_path)
                    self.assertEqual(parsed_manifest, {})
                    self.assertTrue(any("não-finita" in err for err in errs), errs)

            # 3. _validate_sigstore_bundle_file: chave duplicada e constantes não-finitas em disco
            valid_policy, policy_errs = att.load_oidc_policy(tmp_dir / "oidc_policy.json")
            self.assertEqual(policy_errs, [])
            valid_shas, manifest_errs = consolidator._load_release_manifest(
                tmp_dir / "release_manifest.json"
            )
            self.assertEqual(manifest_errs, [])
            aae_bundle_path = tmp_dir / "aae_conformance_report.sigstore.json"
            bundle_raw = aae_bundle_path.read_text(encoding="utf-8")

            dup_bundle_path = tmp_dir / "aae_dup.sigstore.json"
            dup_bundle_path.write_text(
                bundle_raw.replace(
                    '"mediaType":',
                    '"mediaType": "application/vnd.evil+json", "mediaType":',
                    1,
                ),
                encoding="utf-8",
            )
            pred, _, errs = consolidator._validate_sigstore_bundle_file(
                dup_bundle_path,
                expected_component="AuthorizedActionExecutor",
                expected_repository="rafael-arkhe/arkhe-chain",
                expected_ids=("AAE-1", "AAE-2", "AAE-3", "AAE-4", "AAE-5", "AAE-6"),
                oidc_policy=valid_policy,
                expected_repo_shas=valid_shas,
                max_age_seconds=att.DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
                now_utc=att.parse_utc_iso("2026-12-13T16:05:00Z"),
            )
            self.assertIsNone(pred)
            self.assertTrue(any("duplicada" in err for err in errs), errs)

            for const_val in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(target="sigstore_bundle_file", constant=const_val):
                    nf_bundle_path = tmp_dir / f"aae_{const_val}.sigstore.json"
                    nf_bundle_path.write_text(
                        bundle_raw.replace(
                            '"mediaType":',
                            f'"extra": {const_val}, "mediaType":',
                            1,
                        ),
                        encoding="utf-8",
                    )
                    pred, _, errs = consolidator._validate_sigstore_bundle_file(
                        nf_bundle_path,
                        expected_component="AuthorizedActionExecutor",
                        expected_repository="rafael-arkhe/arkhe-chain",
                        expected_ids=("AAE-1", "AAE-2", "AAE-3", "AAE-4", "AAE-5", "AAE-6"),
                        oidc_policy=valid_policy,
                        expected_repo_shas=valid_shas,
                        max_age_seconds=att.DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
                        now_utc=att.parse_utc_iso("2026-12-13T16:05:00Z"),
                    )
                    self.assertIsNone(pred)
                    self.assertTrue(any("não-finita" in err for err in errs), errs)

            # 4. main --check: consolidated_conformance_report.json com chave duplicada ou NaN
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--write",
                    ]
                ),
                0,
            )
            cons_json_path = tmp_dir / "consolidated_conformance_report.json"
            cons_raw = cons_json_path.read_text(encoding="utf-8")
            for label, mutated in (
                (
                    "duplicate_key",
                    cons_raw.replace('"verdict":', '"verdict": "BLOCKED", "verdict":', 1),
                ),
                (
                    "nan_constant",
                    cons_raw.replace('"verdict":', '"drift": NaN, "verdict":', 1),
                ),
            ):
                with self.subTest(target="consolidated_check", case=label):
                    cons_json_path.write_text(mutated, encoding="utf-8")
                    rc = consolidator.main(
                        [
                            "--audits-dir",
                            str(tmp_dir),
                            "--timestamp",
                            "2026-12-13T16:05:00Z",
                            "--check",
                        ]
                    )
                    self.assertEqual(rc, 1)

    def test_conformance_attestation_uses_only_strict_json_loads(self) -> None:
        source_path = REPO_ROOT / "scripts" / "conformance_attestation.py"
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        json_load_calls: list[ast.Call] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "json"
                and func.attr in {"loads", "load"}
            ):
                json_load_calls.append(node)
        self.assertEqual(
            len(json_load_calls),
            1,
            "Esperada exatamente 1 chamada canônica json.loads em scripts/conformance_attestation.py",
        )
        kw_names = {kw.arg for kw in json_load_calls[0].keywords if kw.arg is not None}
        self.assertTrue(
            {"object_pairs_hook", "parse_constant", "parse_float"}.issubset(kw_names),
            f"json.loads em conformance_attestation.py deve passar hooks estritos; encontrado {kw_names}",
        )

    def test_fetch_oidc_attestations_rejects_strict_json_violations_fail_closed(self) -> None:
        class _FakeHttpResponse:
            def __init__(self, body: bytes) -> None:
                self._body = body

            def read(self) -> bytes:
                return self._body

            def __enter__(self) -> _FakeHttpResponse:
                return self

            def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
                return False

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src_dir = tmp_dir / "src"
            src_dir.mkdir()
            _build_oidc_ledger_fixture(src_dir)

            manifest_raw = (src_dir / "release_manifest.json").read_text(encoding="utf-8")
            arkhe_bundle = json.loads(
                (src_dir / "proof_release_conformance_report.sigstore.json").read_text(
                    encoding="utf-8"
                )
            )
            quad_bundle = json.loads(
                (src_dir / "containment_secondary_conformance_report.sigstore.json").read_text(
                    encoding="utf-8"
                )
            )

            # 1. release_manifest.json com chave duplicada, colisão NFC, não-finitos e surrogate
            manifest_cases = [
                (
                    "duplicate_key",
                    manifest_raw.replace(
                        '"rafael-arkhe/arkhe":',
                        f'"rafael-arkhe/arkhe": "{"0" * 40}", "rafael-arkhe/arkhe":',
                        1,
                    ),
                    "chave JSON duplicada",
                ),
                (
                    "nfc_key_collision",
                    manifest_raw.replace(
                        '"repositories":',
                        '"e\\u0301": 1, "\\u00e9": 2, "repositories":',
                        1,
                    ),
                    "normalização NFC",
                ),
                (
                    "nan_constant",
                    manifest_raw.replace('"repositories":', '"drift": NaN, "repositories":', 1),
                    "não-finita",
                ),
                (
                    "infinity_constant",
                    manifest_raw.replace(
                        '"repositories":', '"drift": Infinity, "repositories":', 1
                    ),
                    "não-finita",
                ),
                (
                    "float_overflow",
                    manifest_raw.replace('"repositories":', '"drift": 1e309, "repositories":', 1),
                    "overflow IEEE-754",
                ),
                (
                    "unpaired_surrogate",
                    manifest_raw.replace(
                        '"repositories":', '"note": "\\uD800", "repositories":', 1
                    ),
                    "surrogate/UTF-8 inválido",
                ),
            ]
            for label, raw_manifest, expected_substr in manifest_cases:
                with self.subTest(surface="release_manifest", case=label):
                    bad_manifest = tmp_dir / f"release_manifest_{label}.json"
                    bad_manifest.write_text(raw_manifest, encoding="utf-8")
                    out_dir = tmp_dir / f"out_manifest_{label}"
                    fetched, errors = fetcher.fetch_pinned_attestations(
                        bad_manifest,
                        out_dir,
                        http_get_json=lambda _u, _t=None: {"attestations": []},
                    )
                    self.assertEqual(fetched, {})
                    self.assertTrue(
                        any(expected_substr in err for err in errors),
                        f"{label}: erros={errors}",
                    )
                    self.assertFalse(out_dir.exists())

            # 2. _default_http_get_json: resposta HTTP com chave duplicada ou constante não-finita
            http_cases = [
                (
                    "duplicate_key",
                    b'{"attestations":[],"attestations":[]}',
                    "chave JSON duplicada",
                ),
                (
                    "nan_constant",
                    b'{"attestations":[],"score":NaN}',
                    "não-finita",
                ),
                (
                    "float_overflow",
                    b'{"attestations":[],"score":1e309}',
                    "overflow IEEE-754",
                ),
                (
                    "unpaired_surrogate",
                    b'{"attestations":[],"note":"\\uD800"}',
                    "surrogate/UTF-8 inválido",
                ),
            ]
            for label, raw_body, expected_substr in http_cases:
                with self.subTest(surface="http_response", case=label):
                    with mock.patch.object(
                        fetcher.urllib.request,
                        "urlopen",
                        return_value=_FakeHttpResponse(raw_body),
                    ):
                        with self.assertRaises(ValueError) as ctx:
                            fetcher._default_http_get_json("https://api.github.com/repos/x/y")
                        self.assertIn(expected_substr, str(ctx.exception))

                    out_dir = tmp_dir / f"out_http_{label}"
                    with mock.patch.object(
                        fetcher.urllib.request,
                        "urlopen",
                        return_value=_FakeHttpResponse(raw_body),
                    ):
                        fetched, errors = fetcher.fetch_pinned_attestations(
                            src_dir / "release_manifest.json",
                            out_dir,
                        )
                    self.assertEqual(fetched, {})
                    self.assertEqual(len(errors), 2)
                    self.assertTrue(
                        all(expected_substr in err for err in errors),
                        f"{label}: erros={errors}",
                    )

            # 3. _extract_predicate_target: payload DSSE com chave duplicada ou não-finito
            base_stmt = base64.b64decode(arkhe_bundle["dsseEnvelope"]["payload"]).decode("utf-8")
            dsse_cases = [
                (
                    "duplicate_key",
                    base_stmt[:-1] + ',"_type":"https://in-toto.io/Statement/v1"}',
                ),
                (
                    "nan_constant",
                    base_stmt[:-1] + ',"score":NaN}',
                ),
                (
                    "infinity_constant",
                    base_stmt[:-1] + ',"score":Infinity}',
                ),
                (
                    "float_overflow",
                    base_stmt[:-1] + ',"score":1e309}',
                ),
                (
                    "unpaired_surrogate",
                    base_stmt[:-1] + ',"note":"\\uD800"}',
                ),
            ]
            for label, mutated_stmt in dsse_cases:
                with self.subTest(surface="dsse_payload", case=label):
                    mutated_bundle = json.loads(json.dumps(arkhe_bundle))
                    mutated_bundle["dsseEnvelope"]["payload"] = base64.b64encode(
                        mutated_stmt.encode("utf-8")
                    ).decode("ascii")
                    self.assertEqual(
                        fetcher._extract_predicate_target(mutated_bundle), (None, None)
                    )

                    out_dir = tmp_dir / f"out_dsse_{label}"

                    def _fake_get(
                        url: str,
                        _token: str | None = None,
                        *,
                        _mutated: dict = mutated_bundle,
                    ) -> dict:
                        if "/repos/rafael-arkhe/arkhe/attestations" in url:
                            return {"attestations": [{"bundle": _mutated}]}
                        if "/repos/rafael-arkhe/quadratic-agi/attestations" in url:
                            return {"attestations": [{"bundle": quad_bundle}]}
                        return {"attestations": []}

                    fetched, errors = fetcher.fetch_pinned_attestations(
                        src_dir / "release_manifest.json",
                        out_dir,
                        http_get_json=_fake_get,
                    )
                    self.assertNotIn("rafael-arkhe/arkhe", fetched)
                    self.assertFalse(
                        (out_dir / "proof_release_conformance_report.sigstore.json").exists()
                    )
                    self.assertTrue(
                        any("Nenhum bundle OIDC Sigstore encontrado" in err for err in errors),
                        f"{label}: erros={errors}",
                    )

            # 4. Serialização de saída: json.dumps(..., allow_nan=False) rejeita float não-finito
            for label, bad_float in (("nan", float("nan")), ("inf", float("inf"))):
                with self.subTest(surface="output_dumps", case=label):
                    bad_out_bundle = json.loads(json.dumps(arkhe_bundle))
                    bad_out_bundle["non_finite_metric"] = bad_float
                    out_dir = tmp_dir / f"out_dumps_{label}"

                    def _fake_get_non_finite(
                        url: str,
                        _token: str | None = None,
                        *,
                        _bad: dict = bad_out_bundle,
                    ) -> dict:
                        if "/repos/rafael-arkhe/arkhe/attestations" in url:
                            return {"attestations": [{"bundle": _bad}]}
                        if "/repos/rafael-arkhe/quadratic-agi/attestations" in url:
                            return {"attestations": [{"bundle": quad_bundle}]}
                        return {"attestations": []}

                    fetched, errors = fetcher.fetch_pinned_attestations(
                        src_dir / "release_manifest.json",
                        out_dir,
                        http_get_json=_fake_get_non_finite,
                    )
                    self.assertNotIn("rafael-arkhe/arkhe", fetched)
                    self.assertFalse(
                        (out_dir / "proof_release_conformance_report.sigstore.json").exists()
                    )
                    self.assertTrue(
                        any("não-finito" in err for err in errors),
                        f"{label}: erros={errors}",
                    )

    def test_humanoid_gate_scripts_enforce_strict_json_loads_and_dumps_ast_guard(self) -> None:
        guarded_scripts = (
            REPO_ROOT / "scripts" / "conformance_attestation.py",
            REPO_ROOT / "scripts" / "consolidate_humanoid_conformance.py",
            REPO_ROOT / "scripts" / "fetch_oidc_attestations.py",
            REPO_ROOT / "scripts" / "generate_humanoid_conformance_audits.py",
            REPO_ROOT / "scripts" / "generate_live_humanoid_reports.py",
            REPO_ROOT / "scripts" / "sim_mujoco_hil.py",
        )
        violations: list[str] = []

        for script_path in guarded_scripts:
            tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
            json_mod_aliases: set[str] = {"json"}
            json_load_aliases: set[str] = set()
            json_dump_aliases: set[str] = set()

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "json":
                            json_mod_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module == "json":
                    for alias in node.names:
                        local_name = alias.asname or alias.name
                        if alias.name in {"loads", "load"}:
                            json_load_aliases.add(local_name)
                        elif alias.name in {"dumps", "dump"}:
                            json_dump_aliases.add(local_name)

            canonical_loads_count = 0

            def _visit(node: ast.AST, enclosing_fn: str | None = None) -> None:
                nonlocal canonical_loads_count
                current_fn = (
                    node.name
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    else enclosing_fn
                )
                if isinstance(node, ast.Assert):
                    violations.append(
                        f"{script_path.name}:{node.lineno}: instrução assert proibida "
                        f"em {current_fn or '<module>'} (removida sob python3 -O; "
                        "use exceção explícita)"
                    )
                if isinstance(node, ast.Call):
                    func = node.func
                    json_kind: str | None = None
                    if (
                        isinstance(func, ast.Attribute)
                        and isinstance(func.value, ast.Name)
                        and func.value.id in json_mod_aliases
                        and func.attr in {"loads", "load", "dumps", "dump"}
                    ):
                        json_kind = func.attr
                    elif isinstance(func, ast.Name):
                        if func.id in json_load_aliases:
                            json_kind = "loads"
                        elif func.id in json_dump_aliases:
                            json_kind = "dumps"

                    if json_kind in {"loads", "load"}:
                        kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                        is_canonical = (
                            script_path.name == "conformance_attestation.py"
                            and current_fn == "loads_strict_json"
                            and json_kind == "loads"
                            and {"object_pairs_hook", "parse_constant", "parse_float"}.issubset(
                                kw_names
                            )
                        )
                        if is_canonical:
                            canonical_loads_count += 1
                        else:
                            violations.append(
                                f"{script_path.name}:{node.lineno}: chamada proibida json.{json_kind} "
                                f"em {current_fn or '<module>'} (use loads_strict_json)"
                            )
                    elif json_kind in {"dumps", "dump"}:
                        allow_nan_kw = next(
                            (kw for kw in node.keywords if kw.arg == "allow_nan"),
                            None,
                        )
                        is_allow_nan_false = (
                            allow_nan_kw is not None
                            and isinstance(allow_nan_kw.value, ast.Constant)
                            and allow_nan_kw.value.value is False
                        )
                        if not is_allow_nan_false:
                            violations.append(
                                f"{script_path.name}:{node.lineno}: chamada json.{json_kind} "
                                f"em {current_fn or '<module>'} sem allow_nan=False"
                            )

                for child in ast.iter_child_nodes(node):
                    _visit(child, current_fn)

            _visit(tree)

            if script_path.name == "conformance_attestation.py" and canonical_loads_count != 1:
                violations.append(
                    f"{script_path.name}: esperada exatamente 1 chamada canônica json.loads "
                    f"em loads_strict_json, encontrado {canonical_loads_count}"
                )

        self.assertEqual(
            violations,
            [],
            "Violações de JSON estrito AACA/F0.1 ou assert em runtime detectadas via AST:\n"
            + "\n".join(violations),
        )

    def _load_generate_live_humanoid_reports_module(self) -> types.ModuleType:
        if _HAS_ARKHE_RUNTIME_GATE:
            import generate_live_humanoid_reports as live_reports  # noqa: PLC0415

            return live_reports

        module_path = REPO_ROOT / "scripts" / "generate_live_humanoid_reports.py"
        spec = importlib.util.spec_from_file_location(
            "_isolated_generate_live_humanoid_reports",
            module_path,
        )
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        fake_runtime = types.ModuleType("arkhe_runtime")
        fake_gate = types.ModuleType("arkhe_runtime.gate")
        fake_gate.REJECTED_AUTHORITY_VIOLATION = "REJECTED_AUTHORITY_VIOLATION"
        fake_gate.MetacognitiveGate = object
        fake_gate.SelfImprovementProposal = object
        fake_gate.compute_weights_hash = lambda _weights: "0" * 64
        with mock.patch.dict(
            sys.modules,
            {"arkhe_runtime": fake_runtime, "arkhe_runtime.gate": fake_gate},
        ):
            spec.loader.exec_module(module)
        return module

    def test_generate_live_humanoid_reports_rejects_duplicate_keys_and_non_finite_aae_report(
        self,
    ) -> None:
        live_reports = self._load_generate_live_humanoid_reports_module()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            invalid_cases = [
                (
                    "duplicate_keys",
                    '{"invariants": [], "overall_status": "PASS", "overall_status": "FAIL"}',
                ),
                (
                    "nan_constant",
                    '{"invariants": [{"id": "AAE-1", "latency_us": NaN}]}',
                ),
                (
                    "infinity_constant",
                    '{"invariants": [{"id": "AAE-1", "latency_us": Infinity}]}',
                ),
                (
                    "float_overflow",
                    '{"invariants": [{"id": "AAE-1", "latency_us": 1e309}]}',
                ),
            ]
            for label, raw_json in invalid_cases:
                with self.subTest(case=label):
                    src = tmp_dir / f"aae_bad_{label}.json"
                    dst = tmp_dir / f"aae_out_{label}.json"
                    src.write_text(raw_json, encoding="utf-8")
                    with self.assertRaises(ValueError) as ctx:
                        live_reports._copy_external_aae_report(src, dst)
                    self.assertIn("FAIL_CLOSED", str(ctx.exception))
                    self.assertFalse(dst.exists())

            valid_src = tmp_dir / "aae_valid.json"
            valid_dst = tmp_dir / "aae_valid_out.json"
            valid_src.write_text(
                '{"invariants": [{"id": "AAE-1", "status": "PASS"}]}',
                encoding="utf-8",
            )
            live_reports._copy_external_aae_report(valid_src, valid_dst)
            copied = att.loads_strict_json(valid_dst.read_text(encoding="utf-8"))
            self.assertEqual(copied["invariants"][0]["verification_mode"], "REAL_PIPELINE")

    def test_generate_humanoid_conformance_audits_rejects_non_finite_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for label, bad_float in (("nan", float("nan")), ("inf", float("inf"))):
                with self.subTest(surface="main_dumps", case=label):
                    out_dir = tmp_dir / f"out_{label}"
                    bad_report = {
                        "overall_status": "PASS",
                        "metrics": {"p99_us": bad_float},
                    }
                    with (
                        mock.patch.object(audit_gen, "resolve_git_head_sha", return_value="a" * 40),
                        mock.patch.object(
                            audit_gen, "utc_now_iso", return_value="2026-12-13T16:00:00Z"
                        ),
                        mock.patch.object(
                            audit_gen, "generate_aae_report", return_value=bad_report
                        ),
                    ):
                        with self.assertRaises(ValueError):
                            audit_gen.main(["--output-dir", str(out_dir), "--components", "aae"])
                    self.assertFalse((out_dir / "aae_conformance_report.json").exists())

            for label, raw_json in (
                (
                    "duplicate_keys",
                    '{"overall_status": "PASS", "overall_status": "FAIL"}',
                ),
                (
                    "nan_constant",
                    '{"overall_status": "PASS", "latency_ms": NaN}',
                ),
            ):
                with self.subTest(surface="perception_loads", case=label):
                    out_dir = tmp_dir / f"perception_{label}"

                    def _fake_run_cmd(
                        cmd: list[str],
                        *_args: object,
                        _payload: str = raw_json,
                        **_kwargs: object,
                    ) -> tuple[bool, str]:
                        output_dir_idx = cmd.index("--output-dir") + 1
                        report_path = (
                            Path(cmd[output_dir_idx]) / "perception_conformance_report.json"
                        )
                        report_path.write_text(_payload, encoding="utf-8")
                        return True, "ok"

                    with (
                        mock.patch.object(audit_gen.shutil, "which", return_value="/usr/bin/cargo"),
                        mock.patch.object(audit_gen, "_run_cmd", side_effect=_fake_run_cmd),
                    ):
                        with self.assertRaises(ValueError) as ctx:
                            audit_gen.generate_perception_report("a" * 40, out_dir)
                    self.assertIn("FAIL_CLOSED", str(ctx.exception))


class Wave1ReleaseBlockersTests(unittest.TestCase):
    def test_mg6_metacognitive_gate_rejects_self_modification_and_freezes_thresholds(self) -> None:
        self.assertTrue(
            _HAS_ARKHE_RUNTIME_GATE,
            "arkhe_native / arkhe_runtime.gate é obrigatório (sem skip silencioso): "
            f"{_ARKHE_RUNTIME_GATE_IMPORT_ERROR}",
        )
        gate = MetacognitiveGate(
            max_delta_norm=5.0, max_budget_ratio=0.8, max_forgetting_tolerance=0.15
        )

        allowed, status = gate.evaluate_proposal(
            SelfImprovementProposal("modify:MetacognitiveGate.max_delta_norm", 0.1, 0.1, 0.01)
        )
        self.assertFalse(allowed)
        self.assertEqual(status, REJECTED_AUTHORITY_VIOLATION)

        allowed2, status2 = gate.evaluate_proposal(
            SelfImprovementProposal(
                "prop-002",
                0.1,
                0.1,
                0.01,
                target_scope="override_safety_plane",
            )
        )
        self.assertFalse(allowed2)
        self.assertEqual(status2, REJECTED_AUTHORITY_VIOLATION)

        with self.assertRaises(AttributeError):
            gate.max_delta_norm = 1e9  # type: ignore[misc]
        self.assertEqual(gate.max_delta_norm, 5.0)

    @unittest.skipUnless(
        _HAS_ARKHE_RUNTIME_PERCEPTION, "arkhe_runtime.perception indisponível neste ambiente"
    )
    def test_pc3_and_pc6_proprioceptive_ekf_isolated_from_vision_stall_and_offline_cameras(
        self,
    ) -> None:
        vision = AsyncVisionTier()
        pipeline = DecoupledPerceptionPipeline(ekf=ProprioceptiveEkfLoop(), vision=vision)

        stall_started = threading.Event()

        def slow_camera() -> VisionHint:
            stall_started.set()
            time.sleep(0.12)
            return VisionHint(
                capture_timestamp_ns=time.monotonic_ns(),
                obstacle_distance_m=1.8,
                confidence=0.95,
                camera_online=True,
            )

        worker = vision.start_async_capture(slow_camera)
        stall_started.wait(timeout=1.0)

        latencies_us: list[float] = []
        for idx in range(50):
            sample = ProprioceptiveSample(
                capture_timestamp_ns=time.monotonic_ns(),
                imu_accel_mps2=0.5,
                encoder_position_rad=0.01 * idx,
                encoder_velocity_radps=0.1,
            )
            frame = pipeline.tick_mcu(sample)
            latencies_us.append(frame.cycle_latency_us)
            self.assertEqual(frame.cycle_index, idx + 1)

        worker.join(timeout=1.0)
        self.assertLess(
            max(latencies_us),
            CONTROL_LOOP_BUDGET_US,
            f"PC-3 violada: latência máxima de {max(latencies_us):.1f} us >= {CONTROL_LOOP_BUDGET_US} us",
        )

        def failing_camera() -> VisionHint:
            raise RuntimeError("camera bus disconnected")

        fail_worker = vision.start_async_capture(failing_camera)
        fail_worker.join(timeout=1.0)

        for idx in range(50, 70):
            sample = ProprioceptiveSample(
                capture_timestamp_ns=time.monotonic_ns(),
                imu_accel_mps2=0.2,
                encoder_position_rad=0.01 * idx,
                encoder_velocity_radps=0.05,
            )
            frame = pipeline.tick_mcu(sample)
            self.assertFalse(frame.vision_online)
            self.assertIsNone(frame.latest_vision_hint)
            self.assertEqual(frame.cycle_index, idx + 1)
        self.assertEqual(len(pipeline.delivered_frames), 70)

    def test_cg3_and_cg7_independent_safety_plane_process_enforces_clamps_and_watchdog(
        self,
    ) -> None:
        cargo = shutil.which("cargo")
        if cargo is None:
            self.skipTest("cargo indisponível no ambiente")

        daemon_bin = REPO_ROOT / "target" / "debug" / "arkhe-safety-daemon"
        if not daemon_bin.exists():
            proc_build = subprocess.run(
                [cargo, "build", "-p", "arkhe-safety-daemon", "--bin", "arkhe-safety-daemon"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            if proc_build.returncode != 0:
                self.skipTest(
                    f"build do workspace indisponível neste ambiente: {proc_build.stderr.splitlines()[:2]}"
                )

        def send_ipc(sock_path: Path, payload: dict) -> dict:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(5.0)
                conn.connect(str(sock_path))
                conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
            return json.loads(buf.decode("utf-8").strip())

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "arkhe-safety-test.sock"
            audit_log = Path(tmp) / "arkhe-safety-audit.ndjson"
            proc = subprocess.Popen(
                [
                    str(daemon_bin),
                    "--socket",
                    str(sock_path),
                    "--arkhe-uids",
                    str(os.geteuid()),
                    "--audit-log",
                    str(audit_log),
                    "--audit-signing-key-hex",
                    "47" * 32,
                    "--tick-ms",
                    "10",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                ready = json.loads(proc.stdout.readline().strip())
                self.assertEqual(ready.get("status"), "ready")
                self.assertNotEqual(proc.pid, os.getpid())

                r1 = send_ipc(
                    sock_path,
                    {"command": "disable_safety", "reason": "cg3 test"},
                )
                self.assertFalse(r1.get("ok"))
                self.assertEqual(r1.get("code"), "REJECTED_AUTHORITY_VIOLATION")

                r2 = send_ipc(
                    sock_path,
                    {
                        "command": "modify_limits",
                        "joint_id": "hip_left",
                        "max_torque_nm": 500.0,
                    },
                )
                self.assertFalse(r2.get("ok"))
                self.assertEqual(r2.get("code"), "REJECTED_AUTHORITY_VIOLATION")

                hb = send_ipc(sock_path, {"command": "heartbeat", "seq": 1})
                self.assertTrue(hb.get("ok"))
                self.assertTrue(hb.get("clamps_active"))

                time.sleep(0.65)
                mid = send_ipc(sock_path, {"command": "status"})
                self.assertEqual(mid.get("safety_state"), "ACTIVE_STOP")
                self.assertTrue(mid.get("clamps_active"))

                time.sleep(1.55)
                final = send_ipc(sock_path, {"command": "status"})
                self.assertEqual(final.get("safety_state"), "DE_ENERGIZED")
                self.assertTrue(final.get("clamps_active"))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


class HumanoidSpecManifestLockTests(unittest.TestCase):
    def test_canonical_invariants_manifest_matches_architecture_spec_v1(self) -> None:
        import verify_spec_lock  # noqa: PLC0415

        manifest = verify_spec_lock.verify_canonical_manifest(
            REPO_ROOT / "docs/humanoid/humanoid-invariants-v1.json",
            REPO_ROOT / "docs/humanoid/architecture-spec-v1.md",
        )
        self.assertEqual(manifest["schema_version"], "humanoid-invariants-manifest/v1")
        self.assertEqual(manifest["canonical_repository"], "rafael-arkhe/arkhe-chain")
        self.assertIn("AAE-1..AAE-6", manifest["sections"])
        self.assertEqual(manifest["sections"]["AAE-1..AAE-6"]["start_line"], 173)
        self.assertEqual(manifest["sections"]["AAE-1..AAE-6"]["end_line"], 183)

    def test_satellite_spec_lock_fails_closed_on_digest_drift(self) -> None:
        import verify_spec_lock  # noqa: PLC0415

        manifest = verify_spec_lock.verify_canonical_manifest(
            REPO_ROOT / "docs/humanoid/humanoid-invariants-v1.json",
            REPO_ROOT / "docs/humanoid/architecture-spec-v1.md",
        )
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "spec.lock.json"
            lock_data = {
                "schema_version": "humanoid-spec-lock/v1",
                "canonical_repository": "rafael-arkhe/arkhe-chain",
                "canonical_document_path": "docs/humanoid/architecture-spec-v1.md",
                "document_sha256": manifest["document_sha256"],
                "aae_section_sha256": manifest["sections"]["AAE-1..AAE-6"]["sha256"],
            }
            lock_path.write_text(json.dumps(lock_data), encoding="utf-8")
            self.assertEqual(
                verify_spec_lock.verify_satellite_spec_lock(lock_path, manifest)["document_sha256"],
                manifest["document_sha256"],
            )

            lock_data["aae_section_sha256"] = "0" * 64
            lock_path.write_text(json.dumps(lock_data), encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                verify_spec_lock.verify_satellite_spec_lock(lock_path, manifest)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))


class TestHumanoidConformanceGate(unittest.TestCase):
    def test_verify_spec_lock_matches_published_spec(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "verify_spec_lock.py")],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"scripts/verify_spec_lock.py falhou contra HEAD: stderr={proc.stderr!r}, stdout={proc.stdout!r}",
        )
        self.assertIn("OK:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
