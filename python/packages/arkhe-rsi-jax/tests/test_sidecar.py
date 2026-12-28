"""Testes de isolamento, persistência, carga e supervisão do sidecar JAX."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

from arkhe_rsi_jax import sidecar
from arkhe_rsi_jax._canonical_jcs import (
    CanonicalJcsError,
    canonical_jcs_bytes,
    strict_json_loads,
)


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
                max_memory_mb=4096,
                startup_timeout_secs=15.0,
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
                max_memory_mb=4096,
                startup_timeout_secs=15.0,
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

    def test_sidecar_rejects_non_finite_telemetry_and_canonicalizes_nfc_jcs(self) -> None:
        """Teste consumidor fail-closed: falha se finitude, parse_constant ou NFC/JCS forem removidos."""
        engine = sidecar.ResidentJaxCognitionEngine()
        base_telemetry = {
            "cpu_usage": 10.0,
            "network_latency": 20.0,
            "active_connections": 30.0,
            "memory_usage": 40.0,
        }
        for key in ("cpu_usage", "network_latency", "active_connections", "memory_usage"):
            for bad_value in (float("nan"), float("inf"), float("-inf"), True, False):
                bad_telemetry = dict(base_telemetry)
                bad_telemetry[key] = bad_value
                with self.assertRaises(ValueError):
                    engine.propose({"telemetry": bad_telemetry, "external_goal": "VIABILITY"})

        nfc_local = engine.propose(
            {
                "telemetry": {
                    "cpu_usage": 0.0,
                    "network_latency": 0.0,
                    "active_connections": 0.0,
                    "memory_usage": 0.0,
                },
                "external_goal": "caf\u00e9",
            }
        )
        nfd_local = engine.propose(
            {
                "telemetry": {
                    "cpu_usage": -0.0,
                    "network_latency": -0.0,
                    "active_connections": -0.0,
                    "memory_usage": -0.0,
                },
                "external_goal": "cafe\u0301",
            }
        )
        self.assertEqual(
            nfc_local["worker_execution_record"],
            nfd_local["worker_execution_record"],
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-finite-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=4096,
                startup_timeout_secs=15.0,
            )
            try:
                supervisor.start_worker()

                # Cliente query_sidecar deve recusar NaN/Inf fail-closed (allow_nan=False).
                with self.assertRaises(ValueError):
                    sidecar.query_sidecar(
                        sock_path,
                        {
                            "op": "propose",
                            "telemetry": {
                                "cpu_usage": float("nan"),
                                "network_latency": 10.0,
                                "active_connections": 10.0,
                                "memory_usage": 10.0,
                            },
                        },
                    )

                # Servidor Unix socket deve rejeitar tokens JSON não padrão (NaN/Infinity/-Infinity).
                for bad_token in ("NaN", "Infinity", "-Infinity"):
                    raw_req = (
                        '{"op":"propose","telemetry":{"cpu_usage":'
                        + bad_token
                        + ',"network_latency":10.0,"active_connections":10.0,"memory_usage":10.0}}\n'
                    ).encode("utf-8")
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw_client:
                        raw_client.settimeout(5.0)
                        raw_client.connect(str(sock_path))
                        raw_client.sendall(raw_req)
                        raw_resp = raw_client.recv(65536).decode("utf-8").strip()
                    parsed_resp = json.loads(raw_resp)
                    self.assertIn("error", parsed_resp)
                    self.assertNotIn("worker_execution_record", parsed_resp)

                health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(health["requests_served"], 0)

                # Equivalência NFC vs NFD e -0.0 vs 0.0 via socket Unix do sidecar.
                resp_nfc = sidecar.query_sidecar(
                    sock_path,
                    {
                        "op": "propose",
                        "telemetry": {
                            "cpu_usage": 0.0,
                            "network_latency": 0.0,
                            "active_connections": 0.0,
                            "memory_usage": 0.0,
                        },
                        "external_goal": "caf\u00e9",
                    },
                )
                resp_nfd = sidecar.query_sidecar(
                    sock_path,
                    {
                        "op": "propose",
                        "telemetry": {
                            "cpu_usage": -0.0,
                            "network_latency": -0.0,
                            "active_connections": -0.0,
                            "memory_usage": -0.0,
                        },
                        "external_goal": "cafe\u0301",
                    },
                )
                self.assertEqual(
                    resp_nfc["worker_execution_record"],
                    resp_nfd["worker_execution_record"],
                )
            finally:
                supervisor.stop()

    def test_sidecar_rejects_duplicate_and_nfc_colliding_json_keys(self) -> None:
        """Servidor sidecar deve rejeitar chaves JSON duplicadas e colisões pós-NFC fail-closed."""
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-dupkeys-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=4096,
                startup_timeout_secs=15.0,
            )
            try:
                supervisor.start_worker()
                malicious_requests = (
                    (
                        '{"op":"health","op":"propose","telemetry":{"cpu_usage":10.0,'
                        '"network_latency":10.0,"active_connections":10.0,"memory_usage":10.0}}\n'
                    ),
                    (
                        '{"op":"propose","caf\\u00e9":1,"cafe\\u0301":2,'
                        '"telemetry":{"cpu_usage":10.0,"network_latency":10.0,'
                        '"active_connections":10.0,"memory_usage":10.0}}\n'
                    ),
                )
                for raw_req in malicious_requests:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw_client:
                        raw_client.settimeout(5.0)
                        raw_client.connect(str(sock_path))
                        raw_client.sendall(raw_req.encode("utf-8"))
                        raw_resp = raw_client.recv(65536).decode("utf-8").strip()
                    parsed_resp = json.loads(raw_resp)
                    self.assertIn("error", parsed_resp)
                    self.assertNotIn("worker_execution_record", parsed_resp)

                health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(health["requests_served"], 0)
            finally:
                supervisor.stop()

    def test_sidecar_rejects_unknown_keys_and_placeholders_fail_closed(self) -> None:
        """Teste consumidor F0.1: falha se a validação de conjunto fechado for removida."""
        self.assertEqual(sidecar.ALLOWED_CONTROL_KEYS, frozenset({"op"}))
        self.assertEqual(
            sidecar.ALLOWED_PROPOSE_KEYS,
            frozenset({"op", "telemetry", "external_goal"}),
        )
        self.assertEqual(
            sidecar.ALLOWED_TELEMETRY_KEYS,
            frozenset(
                {
                    "cpu_usage",
                    "network_latency",
                    "active_connections",
                    "memory_usage",
                }
            ),
        )

        valid_telemetry = {
            "cpu_usage": 25.0,
            "network_latency": 30.0,
            "active_connections": 50.0,
            "memory_usage": 40.0,
        }

        engine = sidecar.ResidentJaxCognitionEngine()
        server = sidecar.JaxSidecarServer("/tmp/unused-sidecar-unit.sock")
        server.engine = engine

        # 1. Validação direta em handle_message: chaves desconhecidas na raiz e em telemetry.
        invalid_handle_payloads: list[dict[str, object]] = [
            {"op": "health", "extra": True},
            {"op": "shutdown", "force": True},
            {"op": "propose", "telemetry": valid_telemetry, "unknown_root": 1},
            {"op": "propose", "telemetry": valid_telemetry, "seed": 42},
            {"op": "propose", "telemetry": {**valid_telemetry, "extra_metric": 1.0}},
            {"op": "propose", "telemetry": {**valid_telemetry, "cpu_usage": "TBD"}},
            {"op": "propose", "telemetry": {**valid_telemetry, "cpu_usage": "25.0"}},
            {"op": "propose", "telemetry": {**valid_telemetry, "network_latency": None}},
            {"op": 123},
        ]
        for bad_payload in invalid_handle_payloads:
            with self.assertRaises(ValueError, msg=f"deveria rejeitar {bad_payload!r}"):
                server.handle_message(bad_payload)  # type: ignore[arg-type]
        self.assertFalse(server._stop_requested)
        self.assertEqual(engine.requests_served, 0)

        # 2. Validação direta em ResidentJaxCognitionEngine.propose.
        invalid_propose_payloads: list[dict[str, object]] = [
            {"telemetry": valid_telemetry, "unexpected_key": "x"},
            {"op": "health", "telemetry": valid_telemetry},
            {"telemetry": {**valid_telemetry, "placeholder_field": 0.0}},
            {"telemetry": {**valid_telemetry, "memory_usage": "placeholder"}},
        ]
        for bad_payload in invalid_propose_payloads:
            with self.assertRaises(ValueError, msg=f"deveria rejeitar {bad_payload!r}"):
                engine.propose(bad_payload)  # type: ignore[arg-type]
        self.assertEqual(engine.requests_served, 0)

        # 3. Integração real sobre socket Unix: retorno fail-closed {"error": ..., "pid": ...}.
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-closed-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=4096,
                startup_timeout_secs=15.0,
            )
            try:
                supervisor.start_worker()
                for bad_ipc_payload in (
                    {"op": "health", "debug": True},
                    {"op": "shutdown", "force": True},
                    {"op": "propose", "telemetry": valid_telemetry, "extra_root": "nope"},
                    {"op": "propose", "telemetry": {**valid_telemetry, "extra_metric": 9.0}},
                    {"op": "propose", "telemetry": {**valid_telemetry, "cpu_usage": "TBD"}},
                    {"op": "propose", "telemetry": {**valid_telemetry, "memory_usage": None}},
                ):
                    resp = sidecar.query_sidecar(sock_path, bad_ipc_payload)
                    self.assertIn("error", resp, msg=f"esperado erro para {bad_ipc_payload!r}")
                    self.assertIn("pid", resp)
                    self.assertNotIn("worker_execution_record", resp)
                    self.assertNotEqual(resp.get("status"), "shutting_down")

                # Servidor continua vivo e sem requisições atendidas após rejeições fail-closed.
                health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["requests_served"], 0)
            finally:
                supervisor.stop()

    def test_sidecar_and_strict_json_reject_float_overflow_and_lone_surrogates(self) -> None:
        """Teste consumidor fail-closed: falha se parse_float ou validação UTF-8 estrita forem removidos."""
        # 1. Contrato direto de strict_json_loads: rejeita overflow IEEE-754 (str e bytes).
        for overflow_payload in (
            '{"cpu_usage": 1e309}',
            '{"cpu_usage": -1e309}',
            b'{"cpu_usage": 1e500}',
            "[1e309]",
        ):
            with self.assertRaises(CanonicalJcsError) as ctx:
                strict_json_loads(overflow_payload)
            self.assertEqual(ctx.exception.reason, "invalid_jcs_non_finite_number")

        # 2. Contrato direto de strict_json_loads: rejeita lone surrogates literais (str) e escapados.
        for surrogate_payload in (
            '{"external_goal": "\ud800"}',
            '{"external_goal": "\udfff"}',
            '{"external_goal": "\\ud800"}',
            b'{"external_goal": "\\udfff"}',
            '{"\\udc00": 1}',
            '["\\udc00"]',
            '"\\ud800"',
        ):
            with self.assertRaises(CanonicalJcsError) as ctx:
                strict_json_loads(surrogate_payload)
            self.assertEqual(ctx.exception.reason, "invalid_jcs_utf8_string")

        # 3. Par surrogate válido (emoji) e preservação de string NFD bruta na entrada.
        emoji_parsed = strict_json_loads('{"emoji": "\\ud83d\\ude00"}')
        self.assertEqual(emoji_parsed, {"emoji": "\U0001f600"})

        nfd_parsed = strict_json_loads('{"external_goal": "cafe\\u0301"}')
        nfc_parsed = strict_json_loads('{"external_goal": "caf\\u00e9"}')
        self.assertEqual(nfd_parsed["external_goal"], "cafe\u0301")
        self.assertNotEqual(nfd_parsed["external_goal"], nfc_parsed["external_goal"])
        self.assertEqual(canonical_jcs_bytes(nfd_parsed), canonical_jcs_bytes(nfc_parsed))

        # Duplicata literal em NFD continua levantando json_duplicate_key (não colisão pós-NFC).
        with self.assertRaises(CanonicalJcsError) as dup_ctx:
            strict_json_loads('{"cafe\\u0301": 1, "cafe\\u0301": 2}')
        self.assertEqual(dup_ctx.exception.reason, "json_duplicate_key")

        # 4. Integração real via Unix Domain Socket no sidecar: rejeição na fronteira de entrada.
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-overflow-surrogate-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=4096,
                startup_timeout_secs=15.0,
            )
            try:
                supervisor.start_worker()
                overflow_requests = (
                    (
                        '{"op":"propose","telemetry":{"cpu_usage":1e309,'
                        '"network_latency":10.0,"active_connections":10.0,"memory_usage":10.0}}\n'
                    ),
                    (
                        '{"op":"propose","telemetry":{"cpu_usage":-1e309,'
                        '"network_latency":10.0,"active_connections":10.0,"memory_usage":10.0}}\n'
                    ),
                )
                for raw_req in overflow_requests:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw_client:
                        raw_client.settimeout(5.0)
                        raw_client.connect(str(sock_path))
                        raw_client.sendall(raw_req.encode("utf-8"))
                        raw_resp = raw_client.recv(65536).decode("utf-8").strip()
                    parsed_resp = strict_json_loads(raw_resp)
                    self.assertIn("error", parsed_resp)
                    self.assertIn("overflow IEEE-754", parsed_resp["error"])
                    self.assertNotIn("worker_execution_record", parsed_resp)

                surrogate_requests = (
                    '{"op":"\\ud800"}\n',
                    (
                        '{"op":"propose","external_goal":"\\udfff","telemetry":{"cpu_usage":10.0,'
                        '"network_latency":10.0,"active_connections":10.0,"memory_usage":10.0}}\n'
                    ),
                )
                for raw_req in surrogate_requests:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw_client:
                        raw_client.settimeout(5.0)
                        raw_client.connect(str(sock_path))
                        raw_client.sendall(raw_req.encode("utf-8"))
                        raw_resp = raw_client.recv(65536).decode("utf-8").strip()
                    parsed_resp = strict_json_loads(raw_resp)
                    self.assertIn("error", parsed_resp)
                    self.assertIn("UTF-8", parsed_resp["error"])
                    self.assertNotIn("worker_execution_record", parsed_resp)

                health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["requests_served"], 0)
            finally:
                supervisor.stop()


if __name__ == "__main__":
    unittest.main()
