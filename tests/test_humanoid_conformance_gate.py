"""Testes automatizados do ledger assinado Ed25519 de conformidade humanóide e Onda 1.

Cobre:
- Consolidador fail-closed (`scripts/consolidate_humanoid_conformance.py`):
  - rejeição obrigatória de relatórios estáticos não assinados;
  - verificação de assinaturas Ed25519 contra `trusted_keys.json`;
  - detecção de adulteração em qualquer campo do relatório ou envelope (exit code 1);
  - detecção de replay de atestação de commit anterior contra manifesto de release (exit code 1);
  - expiração de TTL (`--max-age-seconds`) e timestamps futuros inválidos (exit code 1);
  - exigência dos 2 repositórios (`arkhe-chain`, `quadratic-agi`);
  - validação da bancada Jetson Orin HIL (`--require-hil-runner`);
  - transição exclusiva para `READY_FOR_HARDWARE` com 26/26 PASS e assinaturas válidas.
- Bloqueadores da Onda 1:
  - MG-6, PC-3, PC-6, CG-3 e CG-7.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "cognition" / "arkhe-runtime"))

import conformance_attestation as att  # noqa: E402
import consolidate_humanoid_conformance as consolidator  # noqa: E402
import generate_humanoid_conformance_audits as generator  # noqa: E402
from arkhe_runtime.gate import (  # noqa: E402
    REJECTED_AUTHORITY_VIOLATION,
    MetacognitiveGate,
    SelfImprovementProposal,
)
from arkhe_runtime.perception import (  # noqa: E402
    CONTROL_LOOP_BUDGET_US,
    AsyncVisionTier,
    DecoupledPerceptionPipeline,
    ProprioceptiveEkfLoop,
    ProprioceptiveSample,
    VisionHint,
)


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _build_signed_ledger_fixture(
    directory: Path,
    *,
    arkhe_chain_sha: str = "2" * 40,
    quadratic_sha: str = "3" * 40,
    generated_at_utc: str = "2026-12-13T16:00:00Z",
    hil_orin: bool = True,
    verification_mode: str = "REAL_PIPELINE",
) -> dict[str, Ed25519PrivateKey]:
    repo_shas = {
        "rafael-arkhe/arkhe-chain": arkhe_chain_sha,
        "rafael-arkhe/quadratic-agi": quadratic_sha,
    }
    keys = {
        "ci-arkhe-chain-ed25519-v1": Ed25519PrivateKey.generate(),
        "ci-quadratic-agi-ed25519-v1": Ed25519PrivateKey.generate(),
    }
    repo_to_key_id = {
        "rafael-arkhe/arkhe-chain": "ci-arkhe-chain-ed25519-v1",
        "rafael-arkhe/quadratic-agi": "ci-quadratic-agi-ed25519-v1",
    }

    trusted_keys = {
        "schema_version": consolidator.TRUSTED_KEYS_SCHEMA_VERSION,
        "keys": {
            "ci-arkhe-chain-ed25519-v1": {
                "algorithm": "Ed25519",
                "repositories": ["rafael-arkhe/arkhe-chain"],
                "components": [
                    "AuthorizedActionExecutor",
                    "MetacognitiveGate",
                    "PerceptionCore",
                    "ContainmentGate",
                ],
                "public_key_hex": att.public_key_to_hex(
                    keys["ci-arkhe-chain-ed25519-v1"].public_key()
                ),
                "status": "active",
            },
            "ci-quadratic-agi-ed25519-v1": {
                "algorithm": "Ed25519",
                "repositories": ["rafael-arkhe/quadratic-agi"],
                "components": ["ContainmentGateSecondary"],
                "public_key_hex": att.public_key_to_hex(
                    keys["ci-quadratic-agi-ed25519-v1"].public_key()
                ),
                "status": "active",
            },
        },
    }
    _write_json(directory / "trusted_keys.json", trusted_keys)

    release_manifest = {
        "schema_version": consolidator.RELEASE_MANIFEST_SCHEMA_VERSION,
        "repositories": repo_shas,
    }
    _write_json(directory / "release_manifest.json", release_manifest)

    for filename, component, repo, inv_ids in consolidator.COMPONENT_FILES:
        key_id = repo_to_key_id[repo]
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
            runner_env = att.collect_runner_environment(
                hardware_profile="jetson-orin-hil" if hil_orin else "github-hosted-ubuntu",
                hil_verified=hil_orin,
                vision_backend=payload["vision_backend"],
            )
        else:
            runner_env = att.collect_runner_environment(hardware_profile="github-hosted-ubuntu")

        envelope = att.sign_conformance_report(
            payload,
            repository=repo,
            commit_sha=sha,
            key_id=key_id,
            private_key=keys[key_id],
            generated_at_utc=generated_at_utc,
            runner_environment=runner_env,
        )
        _write_json(directory / filename, envelope)

    for filename, component, repo, inv_ids in consolidator.SECONDARY_ATTESTATIONS:
        key_id = repo_to_key_id[repo]
        sha = repo_shas[repo]
        payload = {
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
                    "title": f"Invariante secundária {inv_id}",
                    "requirement": f"Requisito secundário de {inv_id}",
                    "status": "PASS",
                    "verification_mode": verification_mode,
                }
                for inv_id in inv_ids
            ],
        }
        envelope = att.sign_conformance_report(
            payload,
            repository=repo,
            commit_sha=sha,
            key_id=key_id,
            private_key=keys[key_id],
            generated_at_utc=generated_at_utc,
            runner_environment=att.collect_runner_environment(
                hardware_profile="github-hosted-ubuntu"
            ),
        )
        _write_json(directory / filename, envelope)

    return keys


class SignedHumanoidConformanceLedgerTests(unittest.TestCase):
    def test_static_unsigned_reports_removed_from_repository_and_rejected_fail_closed(self) -> None:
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
        self.assertTrue((audits_dir / "trusted_keys.json").is_file())

        # Diretório com relatório não assinado legado é rejeitado fail-closed
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir)
            signed_path = tmp_dir / "aae_conformance_report.attestation.json"
            signed_env = json.loads(signed_path.read_text(encoding="utf-8"))
            signed_path.unlink()
            _write_json(tmp_dir / "aae_conformance_report.json", signed_env["payload"])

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

    def test_tampering_any_field_in_component_report_fails_signature_with_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir)

            path = tmp_dir / "mgate_conformance_report.attestation.json"
            tampered = json.loads(path.read_text(encoding="utf-8"))
            tampered["payload"]["invariants"][0]["title"] = "Título adulterado após assinatura"
            _write_json(path, tampered)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("Assinatura Ed25519 INVÁLIDA" in err for err in result["validation_errors"]),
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

    def test_pc5_pass_with_synthetic_stub_forces_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            keys = _build_signed_ledger_fixture(tmp_dir)
            perc_path = tmp_dir / "perception_conformance_report.attestation.json"
            perc_env = json.loads(perc_path.read_text(encoding="utf-8"))
            perc_payload = perc_env["payload"]
            for inv in perc_payload["invariants"]:
                if inv["id"] == "PC-5":
                    inv["status"] = "PASS"
                    inv["verification_mode"] = "SYNTHETIC_STUB"
            resigned = att.sign_conformance_report(
                perc_payload,
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=perc_env["commit_sha"],
                key_id="ci-arkhe-chain-ed25519-v1",
                private_key=keys["ci-arkhe-chain-ed25519-v1"],
                generated_at_utc=perc_env["generated_at_utc"],
                runner_environment=perc_env["runner_environment"],
            )
            _write_json(perc_path, resigned)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "PC-5" in err and "SYNTHETIC_STUB" in err for err in result["validation_errors"]
                ),
                result["validation_errors"],
            )

    def test_replaying_attestation_from_older_commit_fails_head_verification_with_exit_1(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            keys = _build_signed_ledger_fixture(tmp_dir, arkhe_chain_sha="2" * 40)

            # Reassina AAE com um commit antigo válido, mas divergente do release_manifest HEAD
            old_sha = "9" * 40
            aae_path = tmp_dir / "aae_conformance_report.attestation.json"
            old_env = json.loads(aae_path.read_text(encoding="utf-8"))
            old_payload = old_env["payload"]
            old_payload["target"]["commit_sha"] = old_sha
            replayed = att.sign_conformance_report(
                old_payload,
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=old_sha,
                key_id="ci-arkhe-chain-ed25519-v1",
                private_key=keys["ci-arkhe-chain-ed25519-v1"],
                generated_at_utc="2026-12-13T16:00:00Z",
                runner_environment=old_env["runner_environment"],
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
            _build_signed_ledger_fixture(tmp_dir, generated_at_utc="2026-12-12T10:00:00Z")

            now_later = (
                datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc) + timedelta(hours=25)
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
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--max-age-seconds",
                        "86400",
                        "--timestamp",
                        now_later,
                        "--require-ready-for-hardware",
                    ]
                ),
                1,
            )

    def test_missing_quadratic_agi_secondary_attestation_forces_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir)
            (tmp_dir / "containment_secondary_conformance_report.attestation.json").unlink()

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "quadratic-agi" in err or "containment_secondary" in err
                    for err in result["validation_errors"]
                ),
                result["validation_errors"],
            )

    def test_require_hil_runner_blocks_cpu_stub_and_accepts_jetson_orin_hil(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir, hil_orin=False)
            blocked = consolidator.consolidate_reports(
                tmp_dir,
                require_hil_runner=True,
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(blocked["verdict"], "BLOCKED")
            self.assertTrue(
                any("jetson-orin-hil" in err for err in blocked["validation_errors"]),
                blocked["validation_errors"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir, hil_orin=True)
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

    def test_require_head_sha_rejects_stale_reports_pinned_to_old_commit(self) -> None:
        stale_sha = "4a7e5bdcef287cf9e02ca73bbeab1c009cbbe99a"
        head_sha = consolidator._resolve_git_head_sha(REPO_ROOT)
        self.assertNotEqual(head_sha, stale_sha)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir, arkhe_chain_sha=stale_sha)

            result = consolidator.consolidate_reports(
                tmp_dir,
                require_head_sha=True,
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any(stale_sha in err and head_sha in err for err in result["validation_errors"]),
                result["validation_errors"],
            )
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--require-head-sha",
                    ]
                ),
                1,
            )

    def test_require_head_sha_accepts_reports_matching_current_head(self) -> None:
        head_sha = consolidator._resolve_git_head_sha(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir, arkhe_chain_sha=head_sha)

            result = consolidator.consolidate_reports(
                tmp_dir,
                require_head_sha=True,
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--require-head-sha",
                    ]
                ),
                0,
            )

    def test_expected_repo_sha_enforces_cross_repo_commit_pin(self) -> None:
        quadratic_sha = "3d8a7b7f377eb91195695670039670f553c93db9"
        expected_quadratic_sha = "1" * 40
        chain_sha = "2" * 40

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(
                tmp_dir,
                arkhe_chain_sha=chain_sha,
                quadratic_sha=quadratic_sha,
            )

            # Mismatched pinned SHA for rafael-arkhe/quadratic-agi forces BLOCKED and exit 1
            blocked = consolidator.consolidate_reports(
                tmp_dir,
                expected_repo_shas={"rafael-arkhe/quadratic-agi": expected_quadratic_sha},
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(blocked["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "rafael-arkhe/quadratic-agi" in err and quadratic_sha in err
                    for err in blocked["validation_errors"]
                ),
                blocked["validation_errors"],
            )
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--expected-repo-sha",
                        f"rafael-arkhe/quadratic-agi={expected_quadratic_sha}",
                    ]
                ),
                1,
            )

            # Matching pinned SHA for both repositories passes
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--expected-repo-sha",
                        f"rafael-arkhe/quadratic-agi={quadratic_sha}",
                        "--expected-repo-sha",
                        f"rafael-arkhe/arkhe-chain={chain_sha}",
                        "--require-ready-for-hardware",
                    ]
                ),
                0,
            )

    def test_missing_or_inactive_or_zero_key_forces_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir)
            keys_path = tmp_dir / "trusted_keys.json"
            raw_keys = json.loads(keys_path.read_text(encoding="utf-8"))

            # 1) Chave desconhecida/ausente
            del raw_keys["keys"]["ci-quadratic-agi-ed25519-v1"]
            _write_json(keys_path, raw_keys)
            missing = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(missing["verdict"], "BLOCKED")
            self.assertTrue(
                any("não confiável ou desconhecida" in err for err in missing["validation_errors"]),
                missing["validation_errors"],
            )

            # 2) Chave com status diferente de 'active'
            _build_signed_ledger_fixture(tmp_dir)
            raw_keys = json.loads(keys_path.read_text(encoding="utf-8"))
            raw_keys["keys"]["ci-arkhe-chain-ed25519-v1"]["status"] = "pending-kms-provisioning"
            _write_json(keys_path, raw_keys)
            inactive = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(inactive["verdict"], "BLOCKED")
            self.assertTrue(
                any("não está ativa" in err for err in inactive["validation_errors"]),
                inactive["validation_errors"],
            )

            # 3) Chave pública placeholder zerada
            _build_signed_ledger_fixture(tmp_dir)
            raw_keys = json.loads(keys_path.read_text(encoding="utf-8"))
            raw_keys["keys"]["ci-arkhe-chain-ed25519-v1"]["public_key_hex"] = "0" * 64
            _write_json(keys_path, raw_keys)
            zero_key = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(zero_key["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "placeholder" in err or "zerado" in err for err in zero_key["validation_errors"]
                ),
                zero_key["validation_errors"],
            )

    def test_repository_trusted_keys_registry_has_active_two_repo_keys(self) -> None:
        keys_path = REPO_ROOT / "audits" / "humanoid" / "trusted_keys.json"
        raw = json.loads(keys_path.read_text(encoding="utf-8"))
        keys = raw["keys"]
        self.assertNotIn("ci-arkhe-ed25519-v1", keys)
        self.assertIn("ci-arkhe-chain-ed25519-v1", keys)
        self.assertIn("ci-quadratic-agi-ed25519-v1", keys)

        chain_key = keys["ci-arkhe-chain-ed25519-v1"]
        self.assertEqual(chain_key["status"], "active")
        self.assertEqual(chain_key["repositories"], ["rafael-arkhe/arkhe-chain"])
        self.assertIn("AuthorizedActionExecutor", chain_key["components"])
        self.assertNotEqual(chain_key["public_key_hex"], "0" * 64)
        att.load_public_key(chain_key)

        quad_key = keys["ci-quadratic-agi-ed25519-v1"]
        self.assertEqual(quad_key["status"], "active")
        self.assertEqual(quad_key["repositories"], ["rafael-arkhe/quadratic-agi"])
        self.assertEqual(quad_key["components"], ["ContainmentGateSecondary"])
        self.assertNotEqual(quad_key["public_key_hex"], "0" * 64)
        self.assertNotEqual(chain_key["public_key_hex"], quad_key["public_key_hex"])
        att.load_public_key(quad_key)

    def test_generate_aae_report_records_real_pipeline_invariants_in_release_mode(self) -> None:
        fake_stdout = "\n".join(
            [
                "running 6 tests",
                "test aae_1_ed25519_verification_and_state_hash_mutation_block_without_consuming_nonce ... ok",
                "test aae_2_concurrent_16_threads_same_nonce_exactly_one_effect ... ok",
                "test aae_3_restart_rehydrates_nonce_db_and_blocks_replay ... ok",
                "test aae_4_safety_plane_clamps_torque_velocity_position_before_token_and_enforces_cg3 ... ok",
                "test aae_5_fail_closed_kill_switch_dependency_outage_and_watchdog_timeout ... ok",
                "test aae_6_release_latency_p99_under_100_us_with_16_threads ... ok",
                "test result: ok. 6 passed; 0 failed;",
            ]
        )
        with (
            mock.patch.object(generator.shutil, "which", return_value="/usr/bin/cargo"),
            mock.patch.object(generator, "_run_cmd", return_value=(True, fake_stdout)) as run_mock,
        ):
            report = generator.generate_aae_report("a" * 40, "2026-12-13T16:00:00Z")

        called_cmd = run_mock.call_args.args[0]
        self.assertIn("--release", called_cmd)
        self.assertIn("sqlite-broker", called_cmd)
        self.assertIn("authorized_action_executor", called_cmd)
        self.assertEqual(report["target"]["component"], "AuthorizedActionExecutor")
        self.assertEqual(report["target"]["repository"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(report["overall_status"], "PASS")
        self.assertEqual(report["passed_invariants"], 6)
        self.assertEqual(
            [inv["id"] for inv in report["invariants"]], [f"AAE-{i}" for i in range(1, 7)]
        )
        for inv in report["invariants"]:
            self.assertEqual(inv["status"], "PASS")
            self.assertEqual(inv["verification_mode"], "REAL_PIPELINE")

    def test_not_verified_invariant_forces_verdict_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            keys = _build_signed_ledger_fixture(tmp_dir)
            perc_path = tmp_dir / "perception_conformance_report.attestation.json"
            perc_env = json.loads(perc_path.read_text(encoding="utf-8"))
            perc_payload = perc_env["payload"]
            for inv in perc_payload["invariants"]:
                if inv["id"] == "PC-5":
                    inv["status"] = "NOT_VERIFIED"
                    inv["verification_mode"] = "SYNTHETIC_STUB"
            resigned = att.sign_conformance_report(
                perc_payload,
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=perc_env["commit_sha"],
                key_id="ci-arkhe-chain-ed25519-v1",
                private_key=keys["ci-arkhe-chain-ed25519-v1"],
                generated_at_utc=perc_env["generated_at_utc"],
                runner_environment=perc_env["runner_environment"],
            )
            _write_json(perc_path, resigned)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertEqual(result["summary"]["passed_invariants"], 25)
            self.assertEqual(result["summary"]["not_verified_invariants"], 1)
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


class Wave1ReleaseBlockersTests(unittest.TestCase):
    def test_mg6_metacognitive_gate_rejects_self_modification_and_freezes_thresholds(self) -> None:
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

        daemon_bin = REPO_ROOT / "target" / "debug" / "safety_plane_daemon"
        if not daemon_bin.exists():
            proc_build = subprocess.run(
                [cargo, "build", "-p", "arkhe-gate", "--bin", "safety_plane_daemon"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            if proc_build.returncode != 0:
                self.skipTest(
                    f"build do workspace indisponível neste ambiente: {proc_build.stderr.splitlines()[:2]}"
                )

        with tempfile.TemporaryDirectory() as tmp:
            status_file = Path(tmp) / "safety_plane.status"
            proc = subprocess.Popen(
                [str(daemon_bin), "--status-file", str(status_file)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            assert proc.stdin is not None and proc.stdout is not None
            self.assertNotEqual(proc.pid, os.getpid())

            proc.stdin.write("DISABLE\n")
            proc.stdin.flush()
            self.assertEqual(
                proc.stdout.readline().strip(),
                "REJECTED code=REJECTED_AUTHORITY_VIOLATION",
            )

            proc.stdin.write("MODIFY_LIMITS 500.0\n")
            proc.stdin.flush()
            self.assertEqual(
                proc.stdout.readline().strip(),
                "REJECTED code=REJECTED_AUTHORITY_VIOLATION",
            )

            proc.stdin.write("ACTUATE 200.0 15.0 5.0 0\n")
            proc.stdin.flush()
            self.assertEqual(
                proc.stdout.readline().strip(),
                "CLAMPED torque=60.000 vel=6.000 pos=2.500 stage=NOMINAL",
            )

            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=5), 0)
            proc.stdout.close()

            status_text = status_file.read_text(encoding="utf-8")
            self.assertIn("autonomous_active_stop=ACTIVE_STOP", status_text)
            self.assertIn("autonomous_final_stage=DE_ENERGIZED", status_text)
            self.assertIn("clamped_zero=true", status_text)
            self.assertIn("authority_violations=2", status_text)


if __name__ == "__main__":
    unittest.main()
