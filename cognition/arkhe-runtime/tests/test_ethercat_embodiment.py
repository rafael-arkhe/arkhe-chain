"""Testes de integração da incorporação EtherCAT de 33 DOF (18 superiores + 15 inferiores)
no runtime cognitivo (`embodiment.py` e `orchestrator.py`) via daemon RT + ponte nativa IPC.
"""

from __future__ import annotations

import ctypes
import inspect
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from arkhe_runtime import embodiment, orchestrator
from arkhe_runtime.embodiment import (
    DOF_COUNT,
    LOWER_DOF_COUNT,
    UPPER_DOF_COUNT,
    EtherCatHumanoidBody,
    EtherCatTransportError,
    _discover_bridge_library,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}

REPO_ROOT = Path(__file__).resolve().parents[3]


def _discover_daemon_binary() -> Path | None:
    env_bin = os.environ.get("ARKHE_ETHERCAT_DAEMON_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate
    for profile in ("release", "debug"):
        candidate = REPO_ROOT / "target" / profile / "arkhe-ethercat-daemon"
        if candidate.is_file():
            return candidate
    return None


def _build_dev_auth_bundle(lib_path: Path, socket_path: Path, signing_seed: bytes) -> dict:
    lib = ctypes.CDLL(str(lib_path))
    lib.arkhe_ethercat_build_dev_auth_json.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_int64,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    lib.arkhe_ethercat_build_dev_auth_json.restype = ctypes.c_int32

    sock_bytes = str(socket_path).encode("utf-8")
    buf = ctypes.create_string_buffer(262_144)
    uid = os.geteuid() if hasattr(os, "geteuid") else 1000
    written = lib.arkhe_ethercat_build_dev_auth_json(
        sock_bytes,
        len(sock_bytes),
        signing_seed,
        len(signing_seed),
        uid,
        int(time.time()),
        buf,
        len(buf),
    )
    if written <= 0:
        raise RuntimeError(f"falha ao gerar payload de teste dev-sim (código {written})")
    return json.loads(buf.raw[:written].decode("utf-8"))


class _SimDaemonFixture:
    """Inicia uma instância isolada do `arkhe-ethercat-daemon --simulate` para testes."""

    def __init__(self, *, watchdog_ms: int = 250):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="arkhe-ethercat-test-")
        self.socket_path = Path(self._tmpdir.name) / "ethercat-bridge.sock"
        self.lib_path = _discover_bridge_library()
        if self.lib_path is None:
            raise RuntimeError("libarkhe_python_bridge não encontrada para testes de integração")
        self.daemon_bin = _discover_daemon_binary()
        if self.daemon_bin is None:
            raise RuntimeError("binário arkhe-ethercat-daemon não encontrado para testes")

        bundle = _build_dev_auth_bundle(self.lib_path, self.socket_path, bytes([61] * 32))
        self.auth_payload = bundle["auth"]
        self.verifying_key_hex = bundle["verifying_key_hex"]
        self.proc: subprocess.Popen | None = None
        self.watchdog_ms = watchdog_ms

    def start(self) -> None:
        self.proc = subprocess.Popen(
            [
                str(self.daemon_bin),
                "--simulate",
                "--no-realtime",
                "--socket-path",
                str(self.socket_path),
                "--verifying-key-hex",
                self.verifying_key_hex,
                "--watchdog-ms",
                str(self.watchdog_ms),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.socket_path.exists():
                return
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
                raise RuntimeError(f"daemon encerrou prematuramente: {err}")
            time.sleep(0.02)
        raise RuntimeError(f"timeout aguardando socket do daemon em {self.socket_path}")

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3.0)
            self.proc = None
        self._tmpdir.cleanup()


class EtherCatEmbodimentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "ARKHE_ETHERCAT_SOCKET",
                "ARKHE_ETHERCAT_SIMULATION",
                "ARKHE_ETHERCAT_AUTH_JSON",
                "ARKHE_ETHERCAT_BRIDGE_LIB",
            )
        }
        self._fixture: _SimDaemonFixture | None = None

    def tearDown(self) -> None:
        if self._fixture is not None:
            self._fixture.stop()
            self._fixture = None
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _start_sim_daemon(self, *, watchdog_ms: int = 250, export_auth: bool = True) -> _SimDaemonFixture:
        fixture = _SimDaemonFixture(watchdog_ms=watchdog_ms)
        fixture.start()
        self._fixture = fixture
        os.environ["ARKHE_ETHERCAT_SOCKET"] = str(fixture.socket_path)
        os.environ["ARKHE_ETHERCAT_SIMULATION"] = "1"
        if export_auth:
            os.environ["ARKHE_ETHERCAT_AUTH_JSON"] = json.dumps(fixture.auth_payload)
        else:
            os.environ.pop("ARKHE_ETHERCAT_AUTH_JSON", None)
        return fixture

    def test_orchestrator_defaults_to_ethercat_33dof_body(self):
        self._start_sim_daemon(export_auth=True)
        cycle = AgenticCognitiveCycle()
        self.assertIsInstance(cycle.body, EtherCatHumanoidBody)
        report = cycle.step(NOMINAL)
        snap = report["embodiment_33dof"]
        self.assertIsNotNone(snap)
        self.assertEqual(snap["transport_mode"], "InMemorySimulation")
        self.assertEqual(snap["upper_dof_count"], UPPER_DOF_COUNT)
        self.assertEqual(snap["lower_dof_count"], LOWER_DOF_COUNT)
        self.assertEqual(len(snap["joints"]), DOF_COUNT)
        self.assertTrue(snap["energized"])
        self.assertTrue(snap["barrier_permitted"])
        self.assertEqual(snap["ring"]["reconciled_wkc"], 99)
        cycle.body.close()

    def test_python_runtime_does_not_access_raw_network_sockets(self):
        emb_src = inspect.getsource(embodiment)
        orch_src = inspect.getsource(orchestrator)
        for forbidden in ("import socket", "AF_PACKET", "SOCK_RAW"):
            self.assertNotIn(forbidden, emb_src)
            self.assertNotIn(forbidden, orch_src)

    def test_single_cable_break_and_barrier_preemption_via_bridge(self):
        self._start_sim_daemon(export_auth=True)
        body = EtherCatHumanoidBody()
        # Verifica se a biblioteca nativa Rust compilada foi carregada
        self.assertEqual(body.backend, "rust-ethercat-bridge")

        body.inject_cable_break(18)
        degraded = body.apply(NOMINAL, "SCALE_UP_RESOURCES")["ethercat_33dof"]
        self.assertEqual(degraded["ring"]["reconciled_wkc"], 99)
        self.assertTrue(degraded["ring"]["bidirectional_active"])
        self.assertEqual(len(degraded["joints"]), 33)

        body.repair_cable(18)
        recovered = body.apply(NOMINAL, "MAINTAIN_STEADY_STATE")["ethercat_33dof"]
        self.assertEqual(recovered["ring"]["health"], "Healthy")
        self.assertFalse(recovered["ring"]["bidirectional_active"])

        preempt = body.trigger_barrier_preemption()
        self.assertEqual(preempt["status"], "PreemptedUncertain")
        self.assertTrue(preempt["requires_reconciliation"])
        self.assertTrue(preempt["all_drives_safe"])
        body.close()

    def test_fails_closed_when_bridge_library_missing(self):
        os.environ.pop("ARKHE_ETHERCAT_SOCKET", None)
        os.environ.pop("ARKHE_ETHERCAT_SIMULATION", None)
        with self.assertRaises(EtherCatTransportError) as ctx:
            EtherCatHumanoidBody(library_path="/nonexistent/libarkhe_python_bridge.so")
        self.assertIn("libarkhe_python_bridge", str(ctx.exception))

    def test_fails_closed_when_daemon_socket_unreachable(self):
        os.environ.pop("ARKHE_ETHERCAT_SIMULATION", None)
        with self.assertRaises(EtherCatTransportError) as ctx:
            EtherCatHumanoidBody(socket_path="/tmp/arkhe-nonexistent-daemon-test.sock")
        self.assertIn("arkhe-ethercat-daemon", str(ctx.exception))

    def test_simulation_requires_explicit_opt_in_and_starts_deenergized(self):
        fixture = self._start_sim_daemon(export_auth=False)
        os.environ.pop("ARKHE_ETHERCAT_SIMULATION", None)

        # Sem opt-in explícito, conectar a um daemon --simulate falha fechado
        with self.assertRaises(EtherCatTransportError):
            EtherCatHumanoidBody(socket_path=fixture.socket_path, simulation=False)

        # Com opt-in explícito e sem qualificação, inicia desenergizado (fail-closed)
        body = EtherCatHumanoidBody(socket_path=fixture.socket_path, simulation=True)
        try:
            snap = body.snapshot()
            self.assertEqual(snap["transport_mode"], "InMemorySimulation")
            self.assertFalse(snap["energized"])
            self.assertFalse(snap["barrier_permitted"])

            # Qualificação sem assinatura é rejeitada pelo daemon
            bad_auth = json.loads(json.dumps(fixture.auth_payload))
            bad_auth["qualification"]["signature"] = ""
            with self.assertRaises(EtherCatTransportError):
                body.authorize(bad_auth)

            # Qualificação assinada externamente autoriza e energiza
            authorized = body.authorize(fixture.auth_payload)
            self.assertTrue(authorized["energized"])
            self.assertTrue(authorized["barrier_permitted"])
        finally:
            body.close()

    def test_client_disconnect_triggers_daemon_watchdog_sto(self):
        fixture = self._start_sim_daemon(watchdog_ms=150, export_auth=False)

        # Cliente energiza os 33 drives e encerra abruptamente (simulando crash do processo Python)
        body = EtherCatHumanoidBody(
            socket_path=fixture.socket_path,
            simulation=True,
            authorization_payload=fixture.auth_payload,
        )
        self.assertTrue(body.last_snapshot["energized"])
        body.close()

        # Aguarda o watchdog do daemon acionar Safe Torque Off
        time.sleep(0.08)

        observer = EtherCatHumanoidBody(socket_path=fixture.socket_path, simulation=True)
        try:
            snap = observer.snapshot()
            self.assertFalse(snap["energized"])
            self.assertFalse(snap["barrier_permitted"])
            self.assertGreaterEqual(snap["pending_reconciliations"], 1)
            for joint in snap["joints"]:
                self.assertEqual(joint["state"], "SwitchOnDisabled")
        finally:
            observer.close()


if __name__ == "__main__":
    unittest.main()
