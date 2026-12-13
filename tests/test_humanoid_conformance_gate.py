"""Testes automatizados do ledger assinado Ed25519 de conformidade humanóide e Onda 1.

Cobre:
- Consolidador fail-closed (`scripts/consolidate_humanoid_conformance.py`):
  - rejeição obrigatória de relatórios estáticos não assinados;
  - verificação de assinaturas Ed25519 contra `trusted_keys.json` (`ci-arkhe-chain-ed25519-v1`);
  - detecção de adulteração em qualquer campo do relatório ou envelope (exit code 1);
  - detecção de replay de atestação de commit anterior contra manifesto de release (exit code 1);
  - expiração de TTL (`--max-age-seconds`) e timestamps futuros inválidos (exit code 1);
  - consolidação de repositório único (`rafael-arkhe/arkhe-chain`) com secundária advisory;
  - validação da bancada Jetson Orin HIL (`--require-hil-runner`);
  - transição exclusiva para `READY_FOR_HARDWARE` com 26/26 PASS e assinaturas válidas.
- Gerador de atestações (`scripts/generate_humanoid_conformance_audits.py`):
  - geração assinada de `mgate`, `containment` e `aae` (`AAE-1..AAE-6`).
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


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _build_signed_ledger_fixture(
    directory: Path,
    *,
    arkhe_chain_sha: str = "2" * 40,
    generated_at_utc: str = "2026-12-13T16:00:00Z",
    hil_orin: bool = True,
    verification_mode: str = "REAL_PIPELINE",
    include_secondary: bool = False,
) -> dict[str, Ed25519PrivateKey]:
    repo_shas = {
        "rafael-arkhe/arkhe-chain": arkhe_chain_sha,
    }
    keys = {
        "ci-arkhe-chain-ed25519-v1": Ed25519PrivateKey.generate(),
    }
    repo_to_key_id = {
        "rafael-arkhe/arkhe-chain": "ci-arkhe-chain-ed25519-v1",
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
                    "ContainmentGateSecondary",
                ],
                "public_key_hex": att.public_key_to_hex(
                    keys["ci-arkhe-chain-ed25519-v1"].public_key()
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

    if include_secondary:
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
        trusted_keys_path = audits_dir / "trusted_keys.json"
        self.assertTrue(trusted_keys_path.is_file())
        trusted_keys_data = json.loads(trusted_keys_path.read_text(encoding="utf-8"))
        self.assertEqual(
            list(trusted_keys_data["keys"].keys()),
            ["ci-arkhe-chain-ed25519-v1"],
        )
        chain_key = trusted_keys_data["keys"]["ci-arkhe-chain-ed25519-v1"]
        self.assertEqual(chain_key["status"], "active")
        self.assertNotEqual(chain_key["public_key_hex"], "0" * 64)
        self.assertEqual(len(bytes.fromhex(chain_key["public_key_hex"])), 32)
        att.load_public_key(chain_key)
        for required_component in (
            "AuthorizedActionExecutor",
            "MetacognitiveGate",
            "PerceptionCore",
            "ContainmentGate",
        ):
            self.assertIn(required_component, chain_key["components"])
        for key_entry in trusted_keys_data["keys"].values():
            self.assertNotEqual(key_entry.get("status"), "pending-kms-provisioning")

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

    def test_secondary_attestation_is_advisory_and_does_not_block_ready_for_hardware(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir, include_secondary=False)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(
                result["secondary_attestations"][0]["overall_status"],
                "ADVISORY_NOT_PRESENT",
            )
            self.assertTrue(result["secondary_attestations"][0]["advisory"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(tmp_dir, include_secondary=True)

            result = consolidator.consolidate_reports(
                tmp_dir, generated_at_utc="2026-12-13T16:05:00Z"
            )
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(result["secondary_attestations"][0]["overall_status"], "PASS")
            self.assertTrue(result["secondary_attestations"][0]["signature_verified"])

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

    def test_expected_repo_sha_enforces_single_repo_commit_pin(self) -> None:
        expected_chain_sha = "1" * 40
        chain_sha = "2" * 40

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _build_signed_ledger_fixture(
                tmp_dir,
                arkhe_chain_sha=chain_sha,
            )

            # Mismatched pinned SHA for rafael-arkhe/arkhe-chain forces BLOCKED and exit 1
            blocked = consolidator.consolidate_reports(
                tmp_dir,
                expected_repo_shas={"rafael-arkhe/arkhe-chain": expected_chain_sha},
                generated_at_utc="2026-12-13T16:05:00Z",
            )
            self.assertEqual(blocked["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "rafael-arkhe/arkhe-chain" in err and chain_sha in err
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
                        f"rafael-arkhe/arkhe-chain={expected_chain_sha}",
                    ]
                ),
                1,
            )

            # Matching pinned SHA passes (including when release_manifest.json is omitted)
            (tmp_dir / "release_manifest.json").unlink()
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--timestamp",
                        "2026-12-13T16:05:00Z",
                        "--expected-repo-sha",
                        f"rafael-arkhe/arkhe-chain={chain_sha}",
                        "--require-ready-for-hardware",
                    ]
                ),
                0,
            )

    def test_generate_audits_cli_signs_mgate_containment_and_aae_components(self) -> None:
        head_sha = consolidator._resolve_git_head_sha(REPO_ROOT)
        signing_key = Ed25519PrivateKey.generate()
        seed_hex = signing_key.private_bytes_raw().hex()
        fake_cargo_aae_output = "\n".join(
            [
                "test aae_1_ed25519_verification_and_state_hash_mutation_block_without_consuming_nonce ... ok",
                "test aae_2_concurrent_16_threads_same_nonce_exactly_one_effect ... ok",
                "test aae_3_restart_rehydrates_nonce_db_and_blocks_replay ... ok",
                "test aae_4_safety_plane_clamps_torque_velocity_position_before_token_and_enforces_cg3 ... ok",
                "test aae_5_fail_closed_kill_switch_dependency_outage_and_watchdog_timeout ... ok",
                "test aae_6_release_latency_p99_under_100_us_with_16_threads ... ok",
                "test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
            ]
        )

        def _fake_run_cmd(cmd: list[str], cwd: Path = REPO_ROOT) -> tuple[bool, str]:
            if "authorized_action_executor" in cmd:
                self.assertIn("--release", cmd)
                self.assertIn("sqlite-broker", cmd)
                return True, fake_cargo_aae_output
            return True, "test result: ok."

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX": seed_hex,
                        "ARKHE_COMMIT_SHA": head_sha,
                    },
                    clear=False,
                ),
                mock.patch.object(generator, "_run_cmd", side_effect=_fake_run_cmd),
                mock.patch.object(generator.shutil, "which", return_value="/usr/bin/cargo"),
            ):
                rc = generator.main(
                    [
                        "--output-dir",
                        str(tmp_dir),
                        "--key-id",
                        "ci-arkhe-chain-ed25519-v1",
                        "--components",
                        "mgate",
                        "containment",
                        "aae",
                    ]
                )
            self.assertEqual(rc, 0)

            for expected_file in (
                "mgate_conformance_report.attestation.json",
                "containment_conformance_report.attestation.json",
                "aae_conformance_report.attestation.json",
            ):
                self.assertTrue((tmp_dir / expected_file).is_file(), expected_file)

            # Add matching Jetson Orin HIL perception attestation and trusted_keys.json, then consolidate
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
                        "public_key_hex": att.public_key_to_hex(signing_key.public_key()),
                        "status": "active",
                    }
                },
            }
            _write_json(tmp_dir / "trusted_keys.json", trusted_keys)

            pc_payload = {
                "schema_version": consolidator.COMPONENT_SCHEMA_VERSION,
                "report_type": "component_conformance_audit",
                "task_id": "ci-audit-perception",
                "generated_at_utc": att.utc_now_iso(),
                "target": {
                    "component": "PerceptionCore",
                    "repository": "rafael-arkhe/arkhe-chain",
                    "branch": "main",
                    "commit_sha": head_sha,
                },
                "specification": {
                    "document_path": consolidator.SPEC_DOCUMENT_PATH,
                    "document_status": "PUBLISHED",
                    "invariant_range": "PC-1..PC-6",
                },
                "vision_backend": "tensorrt-yolov8-gpu-stereo",
                "hardware_accelerated": True,
                "invariants": [
                    {
                        "id": f"PC-{idx}",
                        "title": f"Invariante PC-{idx}",
                        "requirement": f"Requisito PC-{idx}",
                        "status": "PASS",
                        "verification_mode": "REAL_PIPELINE",
                    }
                    for idx in range(1, 7)
                ],
            }
            pc_env = att.sign_conformance_report(
                pc_payload,
                repository="rafael-arkhe/arkhe-chain",
                commit_sha=head_sha,
                key_id="ci-arkhe-chain-ed25519-v1",
                private_key=signing_key,
                runner_environment=att.collect_runner_environment(
                    hardware_profile="jetson-orin-hil",
                    hil_verified=True,
                    vision_backend="tensorrt-yolov8-gpu-stereo",
                ),
            )
            _write_json(tmp_dir / "perception_conformance_report.attestation.json", pc_env)

            consolidated = consolidator.consolidate_reports(
                tmp_dir,
                require_head_sha=True,
                expected_repo_shas={"rafael-arkhe/arkhe-chain": head_sha},
                require_hil_runner=True,
            )
            self.assertEqual(consolidated["validation_errors"], [])
            self.assertEqual(consolidated["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(consolidated["summary"]["passed_invariants"], 26)
            self.assertEqual(consolidated["summary"]["release_blockers_passed"], 5)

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
        from arkhe_runtime.gate import (
            REJECTED_AUTHORITY_VIOLATION,
            MetacognitiveGate,
            SelfImprovementProposal,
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

    def test_pc3_and_pc6_proprioceptive_ekf_isolated_from_vision_stall_and_offline_cameras(
        self,
    ) -> None:
        from arkhe_runtime.perception import (
            CONTROL_LOOP_BUDGET_US,
            AsyncVisionTier,
            DecoupledPerceptionPipeline,
            ProprioceptiveEkfLoop,
            ProprioceptiveSample,
            VisionHint,
        )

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
