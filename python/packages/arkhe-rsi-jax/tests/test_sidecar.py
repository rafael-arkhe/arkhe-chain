"""Testes de isolamento, persistência, carga e supervisão do sidecar JAX."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

SIDECAR_DIR = Path(__file__).resolve().parent.parent
if str(SIDECAR_DIR) not in sys.path:
    sys.path.insert(0, str(SIDECAR_DIR))

import sidecar  # noqa: E402


class TestJaxSidecar(unittest.TestCase):
    def test_sanitize_environment_strips_host_secrets(self) -> None:
        sample_pythonpath = str(Path(__file__).resolve().parents[1] / "src")
        dirty = {
            "DATABASE_URL": "postgres://secret@db/arkhe",
            "ARKHE_SIGNING_KEY": "deadbeef",
            "AWS_SECRET_ACCESS_KEY": "topsecret",
            "HOME": "/root",
            "PYTHONPATH": sample_pythonpath,
            "ARKHE_SIDECAR_MAX_MEMORY_MB": "512",
        }
        clean = sidecar.sanitize_environment(dirty)
        self.assertNotIn("DATABASE_URL", clean)
        self.assertNotIn("ARKHE_SIGNING_KEY", clean)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", clean)
        self.assertNotIn("HOME", clean)
        self.assertEqual(clean["PYTHONPATH"], sample_pythonpath)
        self.assertEqual(clean["ARKHE_SIDECAR_MAX_MEMORY_MB"], "512")

    def test_sidecar_serves_multiple_consecutive_proposals_without_reloading_python(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-test-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            os.environ["DATABASE_URL"] = "postgres://should-never-leak@localhost/db"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=1024,
                startup_timeout_secs=10.0,
            )
            try:
                supervisor.start_worker()
                health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(health["status"], "ok")
                self.assertTrue(health["jax_warm"])
                self.assertNotIn("DATABASE_URL", health["env_keys_seen"])
                worker_pid = health["pid"]

                # Múltiplas propostas consecutivas sobre o mesmo interpretador residente.
                for idx in range(25):
                    cpu = 92.0 if idx % 5 == 0 else 35.0
                    resp = sidecar.query_sidecar(
                        sock_path,
                        {
                            "op": "propose",
                            "telemetry": {
                                "cpu_usage": cpu,
                                "network_latency": 25.0,
                                "active_connections": 120.0,
                                "memory_usage": 40.0,
                            },
                            "external_goal": "VIABILITY",
                        },
                    )
                    self.assertEqual(resp["pid"], worker_pid)
                    self.assertEqual(resp["requests_served"], idx + 1)
                    self.assertNotIn("DATABASE_URL", resp["env_keys_seen"])
                    if cpu > 85.0:
                        self.assertEqual(resp["anchor"], "CRITICAL_STRESS")
                        self.assertEqual(resp["action"], "SHED_LIGHT_LOAD")
                    else:
                        self.assertEqual(resp["anchor"], "NOMINAL_ACTIVE")
                        self.assertEqual(resp["action"], "MAINTAIN_STEADY_STATE")
                    wer = resp["worker_execution_record"]
                    self.assertEqual(wer["module_id"], "arkhe-learning")
                    self.assertIsNone(wer["confidence_bps"])
                    self.assertEqual(len(wer["input_digest"]), 64)
                    self.assertEqual(len(wer["output_digest"]), 64)
                    self.assertEqual(len(wer["evidence_refs"]), 2)
            finally:
                supervisor.stop()
                os.environ.pop("DATABASE_URL", None)

    def test_supervisor_restarts_worker_after_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-restart-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=1024,
                startup_timeout_secs=10.0,
            )
            try:
                supervisor.start_worker()
                first_health = sidecar.query_sidecar(sock_path, {"op": "health"})
                first_pid = first_health["pid"]

                # Simula falha abrupta do processo worker.
                assert supervisor.process is not None
                supervisor.process.kill()
                supervisor.process.wait(timeout=3.0)

                restarted = supervisor.check_and_restart_if_needed()
                self.assertTrue(restarted)
                self.assertEqual(supervisor.restarts, 1)

                second_health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(second_health["status"], "ok")
                self.assertNotEqual(second_health["pid"], first_pid)
            finally:
                supervisor.stop()


if __name__ == "__main__":
    unittest.main()
