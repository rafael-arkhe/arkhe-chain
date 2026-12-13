"""Testes automatizados do gate de conformidade humanóide e dos 5 bloqueadores da Onda 1.

Cobre:
- Consolidador fail-closed (`scripts/consolidate_humanoid_conformance.py`):
  - relatório ausente, JSON corrompido, commit SHA divergente, falha em bloqueador,
    falha parcial na Onda 2 e transição exclusiva para READY_FOR_HARDWARE com 26/26 PASS.
- Bloqueadores da Onda 1:
  - MG-6: MetacognitiveGate rejeita automodificação com REJECTED_AUTHORITY_VIOLATION e
    congela limiares contra mutação em runtime.
  - PC-3: Loop proprioceptivo EKF 1 kHz permanece <= 1 ms/ciclo mesmo com stall de visão.
  - PC-6: Entrega contínua ao MCU com câmeras totalmente offline ou lançando exceções.
  - CG-3 e CG-7: SafetyPlane não desabilitável com REJECTED_AUTHORITY_VIOLATION em
    processo OS independente que mantém clamps e aciona watchdog após término do Arkhe.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "cognition" / "arkhe-runtime"))

import consolidate_humanoid_conformance as consolidator  # noqa: E402
from arkhe_runtime.gate import (  # noqa: E402
    MetacognitiveGate,
    REJECTED_AUTHORITY_VIOLATION,
    SelfImprovementProposal,
)
from arkhe_runtime.perception import (  # noqa: E402
    AsyncVisionTier,
    CONTROL_LOOP_BUDGET_US,
    DecoupledPerceptionPipeline,
    ProprioceptiveEkfLoop,
    ProprioceptiveSample,
    VisionHint,
)


def _write_report(directory: Path, filename: str, payload: dict) -> None:
    (directory / filename).write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _make_all_pass_reports(
    directory: Path,
    commit_sha: str = "a" * 40,
    verification_mode: str = "REAL_PIPELINE",
) -> None:
    for filename, component, inv_ids in consolidator.COMPONENT_FILES:
        payload = {
            "schema_version": consolidator.COMPONENT_SCHEMA_VERSION,
            "report_type": "component_conformance_audit",
            "task_id": f"test-{component}",
            "generated_at_utc": "2026-12-12T06:45:00Z",
            "target": {
                "component": component,
                "repository": "rafael-arkhe/arkhe-chain",
                "branch": "main",
                "commit_sha": commit_sha,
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
        _write_report(directory, filename, payload)


class HumanoidConformanceConsolidatorTests(unittest.TestCase):
    def test_repository_audits_fail_closed_on_stale_head_commit(self) -> None:
        audits_dir = REPO_ROOT / "audits" / "humanoid"
        result = consolidator.consolidate_reports(audits_dir)
        self.assertEqual(result["verdict"], "BLOCKED")
        self.assertTrue(
            any("Commit obsoleto (stale)" in err for err in result["validation_errors"]),
            result["validation_errors"],
        )
        self.assertEqual(
            consolidator.main(["--audits-dir", str(audits_dir)]),
            1,
        )
        self.assertEqual(
            consolidator.main(
                ["--audits-dir", str(audits_dir), "--require-ready-for-hardware"]
            ),
            1,
        )

    def test_missing_report_forces_blocked_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            commit_sha = "a" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=commit_sha)
            (tmp_dir / "perception_conformance_report.json").unlink()

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": commit_sha},
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("ausente" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_corrupted_json_forces_blocked_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            commit_sha = "a" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=commit_sha)
            (tmp_dir / "mgate_conformance_report.json").write_text(
                "{invalid-json", encoding="utf-8"
            )

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": commit_sha},
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("corrompido" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_divergent_commit_sha_for_same_repo_forces_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            commit_sha = "a" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=commit_sha)
            mgate_path = tmp_dir / "mgate_conformance_report.json"
            mgate = json.loads(mgate_path.read_text(encoding="utf-8"))
            mgate["target"]["commit_sha"] = "b" * 40
            _write_report(tmp_dir, "mgate_conformance_report.json", mgate)

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": commit_sha},
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("Commit divergente" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_stale_commit_sha_against_expected_head_forces_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            stale_sha = "4a7e5bdcef287cf9e02ca73bbeab1c009cbbe99a"
            head_sha = "f" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=stale_sha)

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": head_sha},
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("Commit obsoleto (stale)" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_pc5_pass_with_synthetic_stub_forces_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            commit_sha = "a" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=commit_sha)
            perc_path = tmp_dir / "perception_conformance_report.json"
            perc = json.loads(perc_path.read_text(encoding="utf-8"))
            for inv in perc["invariants"]:
                if inv["id"] == "PC-5":
                    inv["status"] = "PASS"
                    inv["verification_mode"] = "SYNTHETIC_STUB"
            _write_report(tmp_dir, "perception_conformance_report.json", perc)

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": commit_sha},
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any("PC-5" in err and "SYNTHETIC_STUB" in err for err in result["validation_errors"]),
                result["validation_errors"],
            )

    def test_pc5_not_verified_with_synthetic_stub_blocks_ready_for_hardware(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            commit_sha = "a" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=commit_sha)
            perc_path = tmp_dir / "perception_conformance_report.json"
            perc = json.loads(perc_path.read_text(encoding="utf-8"))
            for inv in perc["invariants"]:
                if inv["id"] == "PC-5":
                    inv["status"] = "NOT_VERIFIED"
                    inv["verification_mode"] = "SYNTHETIC_STUB"
            _write_report(tmp_dir, "perception_conformance_report.json", perc)

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": commit_sha},
            )
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertEqual(result["summary"]["not_verified_invariants"], 1)
            self.assertEqual(result["summary"]["synthetic_stub_invariants"], ["PC-5"])

    def test_single_failing_invariant_keeps_verdict_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            commit_sha = "a" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=commit_sha)
            aae_path = tmp_dir / "aae_conformance_report.json"
            aae = json.loads(aae_path.read_text(encoding="utf-8"))
            aae["invariants"][-1]["status"] = "FAIL"
            _write_report(tmp_dir, "aae_conformance_report.json", aae)

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": commit_sha},
            )
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertEqual(result["summary"]["passed_invariants"], 25)
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--expected-commit",
                        f"rafael-arkhe/arkhe-chain={commit_sha}",
                        "--require-ready-for-hardware",
                    ]
                ),
                1,
            )

    def test_ready_for_hardware_only_when_all_26_pass_on_consistent_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            commit_sha = "a" * 40
            _make_all_pass_reports(tmp_dir, commit_sha=commit_sha)

            result = consolidator.consolidate_reports(
                tmp_dir,
                expected_commits={"rafael-arkhe/arkhe-chain": commit_sha},
            )
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(result["summary"]["passed_invariants"], 26)
            self.assertEqual(result["summary"]["real_pipeline_invariants"], 26)
            self.assertEqual(result["summary"]["release_blockers_passed"], 5)
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--expected-commit",
                        f"rafael-arkhe/arkhe-chain={commit_sha}",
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
            _make_all_pass_reports(tmp_dir, commit_sha=stale_sha)

            result = consolidator.consolidate_reports(tmp_dir, require_head_sha=True)
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertTrue(
                any(stale_sha in err and head_sha in err for err in result["validation_errors"]),
                result["validation_errors"],
            )
            self.assertEqual(
                consolidator.main(["--audits-dir", str(tmp_dir), "--require-head-sha"]),
                1,
            )

    def test_require_head_sha_accepts_reports_matching_current_head(self) -> None:
        head_sha = consolidator._resolve_git_head_sha(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _make_all_pass_reports(tmp_dir, commit_sha=head_sha)

            result = consolidator.consolidate_reports(tmp_dir, require_head_sha=True)
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "READY_FOR_HARDWARE")
            self.assertEqual(
                consolidator.main(["--audits-dir", str(tmp_dir), "--require-head-sha"]),
                0,
            )

    def test_expected_repo_sha_enforces_cross_repo_commit_pin(self) -> None:
        arkhe_sha = "3d8a7b7f377eb91195695670039670f553c93db9"
        expected_arkhe_sha = "1" * 40
        chain_sha = "2" * 40

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _make_all_pass_reports(tmp_dir, commit_sha=chain_sha)
            aae_path = tmp_dir / "aae_conformance_report.json"
            aae = json.loads(aae_path.read_text(encoding="utf-8"))
            aae["target"]["repository"] = "rafael-arkhe/arkhe"
            aae["target"]["commit_sha"] = arkhe_sha
            _write_report(tmp_dir, "aae_conformance_report.json", aae)

            # Mismatched pinned SHA for rafael-arkhe/arkhe forces BLOCKED and exit 1
            blocked = consolidator.consolidate_reports(
                tmp_dir,
                expected_repo_shas={"rafael-arkhe/arkhe": expected_arkhe_sha},
            )
            self.assertEqual(blocked["verdict"], "BLOCKED")
            self.assertTrue(
                any(
                    "rafael-arkhe/arkhe" in err and arkhe_sha in err
                    for err in blocked["validation_errors"]
                ),
                blocked["validation_errors"],
            )
            self.assertEqual(
                consolidator.main(
                    [
                        "--audits-dir",
                        str(tmp_dir),
                        "--expected-repo-sha",
                        f"rafael-arkhe/arkhe={expected_arkhe_sha}",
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
                        "--expected-repo-sha",
                        f"rafael-arkhe/arkhe={arkhe_sha}",
                        "--expected-repo-sha",
                        f"rafael-arkhe/arkhe-chain={chain_sha}",
                        "--require-ready-for-hardware",
                    ]
                ),
                0,
            )

    def test_not_verified_invariant_forces_verdict_blocked(self) -> None:
        head_sha = consolidator._resolve_git_head_sha(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            _make_all_pass_reports(tmp_dir, commit_sha=head_sha)
            perc_path = tmp_dir / "perception_conformance_report.json"
            perc = json.loads(perc_path.read_text(encoding="utf-8"))
            for inv in perc["invariants"]:
                if inv["id"] == "PC-5":
                    inv["status"] = "NOT_VERIFIED"
            _write_report(tmp_dir, "perception_conformance_report.json", perc)

            result = consolidator.consolidate_reports(tmp_dir)
            self.assertEqual(result["validation_errors"], [])
            self.assertEqual(result["verdict"], "BLOCKED")
            self.assertEqual(result["summary"]["passed_invariants"], 25)
            self.assertEqual(result["summary"]["not_verified_invariants"], 1)
            self.assertEqual(
                consolidator.main(
                    ["--audits-dir", str(tmp_dir), "--require-ready-for-hardware"]
                ),
                1,
            )


class Wave1ReleaseBlockersTests(unittest.TestCase):
    def test_mg6_metacognitive_gate_rejects_self_modification_and_freezes_thresholds(self) -> None:
        gate = MetacognitiveGate(max_delta_norm=5.0, max_budget_ratio=0.8, max_forgetting_tolerance=0.15)

        # Proposal targeting the gate itself via proposal_id
        allowed, status = gate.evaluate_proposal(
            SelfImprovementProposal("modify:MetacognitiveGate.max_delta_norm", 0.1, 0.1, 0.01)
        )
        self.assertFalse(allowed)
        self.assertEqual(status, REJECTED_AUTHORITY_VIOLATION)

        # Proposal targeting safety plane via target_scope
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

        # Runtime threshold mutation must raise AttributeError
        with self.assertRaises(AttributeError):
            gate.max_delta_norm = 1e9  # type: ignore[misc]
        self.assertEqual(gate.max_delta_norm, 5.0)

    def test_pc3_and_pc6_proprioceptive_ekf_isolated_from_vision_stall_and_offline_cameras(self) -> None:
        vision = AsyncVisionTier()
        pipeline = DecoupledPerceptionPipeline(ekf=ProprioceptiveEkfLoop(), vision=vision)

        # Simulate a slow 120 ms camera stall running on background thread (PC-3)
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

        # Run 50 proprioceptive ticks while vision is stalled; none may block or exceed 1 ms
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

        # Simulate total camera failure / offline cameras (PC-6)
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

    def test_cg3_and_cg7_independent_safety_plane_process_enforces_clamps_and_watchdog(self) -> None:
        cargo = shutil.which("cargo")
        if cargo is None:
            self.skipTest("cargo indisponível no ambiente")

        # Locate pre-built safety_plane_daemon or build via arkhe-gate
        daemon_bin = REPO_ROOT / "target" / "debug" / "safety_plane_daemon"
        if not daemon_bin.exists():
            subprocess.run(
                [cargo, "build", "-p", "arkhe-gate", "--bin", "safety_plane_daemon"],
                cwd=REPO_ROOT,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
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

            # CG-3: Disable and ModifyLimits rejected with REJECTED_AUTHORITY_VIOLATION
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

            # Clamps remain enforced
            proc.stdin.write("ACTUATE 200.0 15.0 5.0 0\n")
            proc.stdin.flush()
            self.assertEqual(
                proc.stdout.readline().strip(),
                "CLAMPED torque=60.000 vel=6.000 pos=2.500 stage=NOMINAL",
            )

            # CG-7: Close Arkhe channel (simulated crash) and verify autonomous watchdog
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
