"""Testes de integração da incorporação EtherCAT de 33 DOF (18 superiores + 15 inferiores)
no runtime cognitivo (`embodiment.py` e `orchestrator.py`) via daemon RT + ponte nativa IPC.
"""

from __future__ import annotations

import copy
import ctypes
import inspect
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from arkhe_runtime import embodiment, orchestrator
from arkhe_runtime.embodiment import (
    DOF_COUNT,
    LOWER_DOF_COUNT,
    UPPER_DOF_COUNT,
    EtherCatHumanoidBody,
    EtherCatTransportError,
    _discover_bridge_library,
    _InMemory33DofFallback,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.wormgraph_client import LocalActionGateClient

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}

# Vetor determinístico de teste assinado com chave efêmera exclusiva desta suíte.
_TEST_PROFILE_DIGEST = [
    255,
    239,
    81,
    190,
    200,
    99,
    165,
    182,
    69,
    21,
    101,
    55,
    129,
    31,
    219,
    209,
    243,
    169,
    209,
    145,
    123,
    129,
    187,
    10,
    114,
    51,
    85,
    140,
    136,
    174,
    29,
    160,
]
_TEST_QUALIFICATION_PUBKEY = [
    25,
    127,
    107,
    35,
    225,
    108,
    133,
    50,
    198,
    171,
    200,
    56,
    250,
    205,
    94,
    167,
    137,
    190,
    12,
    118,
    178,
    146,
    3,
    52,
    3,
    155,
    250,
    139,
    61,
    54,
    141,
    97,
]
_TEST_QUALIFICATION_SIGNATURE = (
    "06da537e67d942061a68a345b40a616fea5b83042a531a94bb19671590830e2a"
    "3b21eeff5a55e59e69d7581ff3d4528159eef812dcd418bccbed4ca9785fba0d"
)


def _build_test_barrier_auth_request() -> dict:
    image = "sha256:" + ("c" * 64)
    engine = [11] * 32
    binary = [12] * 32
    spec = {
        "rootless": True,
        "uid": 10001,
        "gid": 10001,
        "read_only_rootfs": True,
        "drop_all_caps": True,
        "no_new_privileges": True,
        "memory_limit_bytes": 1_610_612_736,
        "pids_limit": 128,
        "cpus": 2,
        "tmp_tmpfs_bytes": 67_108_864,
        "tmp_noexec": True,
        "network": "Disabled",
        "filesystem_mounts": [],
        "local_ipc": {
            "RestrictedUnixSocket": {
                "socket_path": "/run/arkhe-broker/ethercat-bridge.sock",
                "expected_peer_uid": 10001,
            }
        },
        "shared_memory": "Disabled",
    }
    vectors = {
        name: "PASS"
        for name in (
            "identity",
            "device-absence",
            "cgroup-enforcement",
            "mount-inventory",
            "socket-local-control",
            "tcp-egress",
            "udp-egress",
            "dns-egress",
            "image-read-control",
            "writable-control",
            "input-read-control",
            "input-write",
            "image-write",
            "outside-mount-canary",
            "traversal-and-symlink",
            "subprocess-control",
            "ffi-control",
            "mount-capability",
            "seccomp-inventory",
            "tmp-noexec",
            "memory-bounded",
            "cpu-bounded",
            "pids-bounded",
        )
    }
    return {
        "effect_id": "arkhe-python-ethercat-bridge-v1",
        "channel": "LocalIpc",
        "binding": {
            "policy_digest": [14] * 32,
            "image": image,
            "allowed_channels": ["LocalIpc"],
            "isolation": spec,
        },
        "qualification": {
            "version": 1,
            "image": image,
            "runtime_profile": list(_TEST_PROFILE_DIGEST),
            "engine_identity": engine,
            "executor_digest": binary,
            "issued_at": 1_000,
            "expires_at": 86_000,
            "evidence_digest": [13] * 32,
            "vectors": vectors,
            "signature": _TEST_QUALIFICATION_SIGNATURE,
        },
        "qualification_key": list(_TEST_QUALIFICATION_PUBKEY),
        "observed_engine": engine,
        "observed_binary": binary,
        "now": 5_000,
    }


def _ensure_bridge_library() -> Path:
    discovered = embodiment._discover_bridge_library()
    if discovered is not None:
        return discovered

    repo_root = Path(__file__).resolve().parents[3]
    cargo = shutil.which("cargo")
    if cargo and (repo_root / "Cargo.toml").is_file():
        subprocess.run(
            [cargo, "build", "-p", "arkhe-python-bridge"],
            cwd=repo_root,
            check=False,
        )
        discovered = embodiment._discover_bridge_library()
        if discovered is not None:
            return discovered

    raise RuntimeError(
        "Biblioteca nativa libarkhe_python_bridge não encontrada. "
        "Execute 'cargo build -p arkhe-python-bridge' na raiz do repositório "
        "ou defina ARKHE_ETHERCAT_BRIDGE_LIB antes de executar esta suíte."
    )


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

    def __init__(self, *, watchdog_ms: int = 250, cycle_period_us: int = 1000):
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
        self.cycle_period_us = cycle_period_us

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
                "--cycle-period-us",
                str(self.cycle_period_us),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.socket_path.exists():
                return
            if self.proc.poll() is not None:
                err = (
                    self.proc.stderr.read().decode("utf-8", errors="replace")
                    if self.proc.stderr
                    else ""
                )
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
            if self.proc.stderr is not None:
                self.proc.stderr.close()
            self.proc = None
        self._tmpdir.cleanup()


class EtherCatEmbodimentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bridge_library = _ensure_bridge_library()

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

    def _start_sim_daemon(
        self,
        *,
        watchdog_ms: int = 250,
        cycle_period_us: int = 1000,
        export_auth: bool = True,
    ) -> _SimDaemonFixture:
        fixture = _SimDaemonFixture(watchdog_ms=watchdog_ms, cycle_period_us=cycle_period_us)
        fixture.start()
        self._fixture = fixture
        os.environ["ARKHE_ETHERCAT_SOCKET"] = str(fixture.socket_path)
        os.environ["ARKHE_ETHERCAT_SIMULATION"] = "1"
        if export_auth:
            os.environ["ARKHE_ETHERCAT_AUTH_JSON"] = json.dumps(fixture.auth_payload)
        else:
            os.environ.pop("ARKHE_ETHERCAT_AUTH_JSON", None)
        return fixture

    def test_missing_bridge_library_fails_closed_by_default(self):
        with mock.patch.object(embodiment, "_discover_bridge_library", return_value=None):
            with self.assertRaises(RuntimeError):
                EtherCatHumanoidBody()

    def test_explicit_simulation_fallback_starts_deenergized_and_marks_simulated(self):
        direct = _InMemory33DofFallback()
        direct_snap = direct.step_action("MAINTAIN_STEADY_STATE")
        self.assertFalse(direct_snap["energized"])
        self.assertFalse(direct_snap["barrier_permitted"])
        self.assertEqual(direct_snap["transport_kind"], "in-memory-simulation")
        self.assertFalse(direct_snap["hardware_connected"])

        with mock.patch.object(embodiment, "_discover_bridge_library", return_value=None):
            body = EtherCatHumanoidBody(allow_simulation_fallback=True)
        self.assertEqual(body.backend, "in-memory-fallback")

        initial = body.apply(NOMINAL, "SCALE_UP_RESOURCES")["ethercat_33dof"]
        self.assertFalse(initial["energized"])
        self.assertFalse(initial["barrier_permitted"])
        self.assertEqual(initial["transport_kind"], "in-memory-simulation")
        self.assertFalse(initial["hardware_connected"])

        body.authorize_simulation()
        energized = body.apply(NOMINAL, "SCALE_UP_RESOURCES")["ethercat_33dof"]
        self.assertTrue(energized["energized"])
        self.assertTrue(energized["barrier_permitted"])
        self.assertEqual(energized["transport_kind"], "in-memory-simulation")
        self.assertFalse(energized["hardware_connected"])

    def test_orchestrator_defaults_to_ethercat_33dof_body(self):
        fixture = self._start_sim_daemon(export_auth=False)
        cycle = AgenticCognitiveCycle(
            action_gate_client=LocalActionGateClient(),
            strict_onchain_finality=False,
            require_authority_token=False,
        )
        self.assertIsInstance(cycle.body, EtherCatHumanoidBody)
        self.assertEqual(cycle.body.backend, "rust-ethercat-bridge")

        # Inicia em modo fail-closed (desenergizado) até autorização explícita
        report_before = cycle.step(NOMINAL)
        snap_before = report_before["embodiment_33dof"]
        self.assertIsNotNone(snap_before)
        self.assertEqual(snap_before["upper_dof_count"], UPPER_DOF_COUNT)
        self.assertEqual(snap_before["lower_dof_count"], LOWER_DOF_COUNT)
        self.assertEqual(len(snap_before["joints"]), DOF_COUNT)
        self.assertFalse(snap_before["energized"])
        self.assertFalse(snap_before["barrier_permitted"])
        self.assertEqual(snap_before["transport_kind"], "in-memory-simulation")
        self.assertFalse(snap_before["hardware_connected"])
        self.assertEqual(snap_before["ring"]["reconciled_wkc"], 99)

        cycle.body.authorize_barrier_json(fixture.auth_payload)
        report_after = cycle.step(NOMINAL)
        snap_after = report_after["embodiment_33dof"]
        self.assertTrue(snap_after["energized"])
        self.assertTrue(snap_after["barrier_permitted"])
        self.assertEqual(snap_after["transport_kind"], "in-memory-simulation")
        self.assertFalse(snap_after["hardware_connected"])
        cycle.body.close()

    def test_bridge_rejects_tampered_authorization_json(self):
        fixture = self._start_sim_daemon(export_auth=False)
        body = EtherCatHumanoidBody()
        try:
            tampered = copy.deepcopy(fixture.auth_payload)
            tampered["qualification"]["signature"] = "00" * 64
            with self.assertRaises(RuntimeError):
                body.authorize_barrier_json(tampered)
            snap = body.apply(NOMINAL, "MAINTAIN_STEADY_STATE")["ethercat_33dof"]
            self.assertFalse(snap["energized"])
            self.assertFalse(snap["barrier_permitted"])
        finally:
            body.close()

    def test_python_runtime_does_not_access_raw_network_sockets(self):
        emb_src = inspect.getsource(embodiment)
        orch_src = inspect.getsource(orchestrator)
        for forbidden in ("import socket", "AF_PACKET", "SOCK_RAW"):
            self.assertNotIn(forbidden, emb_src)
            self.assertNotIn(forbidden, orch_src)

    def test_missing_bridge_library_fails_closed_unless_fallback_opted_in(self):
        with mock.patch.object(embodiment, "_discover_bridge_library", return_value=None):
            with self.assertRaises(RuntimeError):
                EtherCatHumanoidBody()

            fallback_body = EtherCatHumanoidBody(allow_python_fallback=True)
            self.assertEqual(fallback_body.backend, "in-memory-fallback")
            snap = fallback_body.apply(NOMINAL, "MAINTAIN_STEADY_STATE")["ethercat_33dof"]
            self.assertEqual(snap["transport_mode"], "simulation")
            self.assertFalse(snap["energized"])
            self.assertFalse(snap["barrier_permitted"])

    def test_single_cable_break_and_barrier_preemption_via_bridge(self):
        fixture = self._start_sim_daemon(export_auth=False)
        body = EtherCatHumanoidBody()
        # Verifica se a biblioteca nativa Rust compilada foi carregada
        self.assertEqual(body.backend, "rust-ethercat-bridge")

        initial = body.apply(NOMINAL, "MAINTAIN_STEADY_STATE")["ethercat_33dof"]
        self.assertEqual(initial["transport_mode"], "InMemorySimulation")
        self.assertFalse(initial["energized"])
        self.assertFalse(initial["barrier_permitted"])

        body.authorize_barrier_json(fixture.auth_payload)

        body.inject_cable_break(18)
        degraded = body.apply(NOMINAL, "SCALE_UP_RESOURCES")["ethercat_33dof"]
        self.assertEqual(degraded["ring"]["reconciled_wkc"], 99)
        self.assertTrue(degraded["ring"]["bidirectional_active"])
        self.assertEqual(len(degraded["joints"]), 33)
        self.assertEqual(degraded["transport_kind"], "in-memory-simulation")
        self.assertFalse(degraded["hardware_connected"])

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
        fixture = self._start_sim_daemon(watchdog_ms=150, cycle_period_us=100, export_auth=False)

        # Cliente energiza os 33 drives e encerra abruptamente (simulando crash do processo Python)
        body = EtherCatHumanoidBody(
            socket_path=fixture.socket_path,
            simulation=True,
            authorization_payload=fixture.auth_payload,
        )
        self.assertTrue(body.last_snapshot["energized"])
        body.close()

        # Aguarda a escalada hierárquica (10 ms -> 500 ms -> 2000 ms) acionar DeEnergized/STO
        deadline = time.monotonic() + 2.0
        snap = None
        while time.monotonic() < deadline:
            time.sleep(0.05)
            observer = EtherCatHumanoidBody(socket_path=fixture.socket_path, simulation=True)
            try:
                snap = observer.snapshot()
            finally:
                observer.close()
            if not snap["energized"]:
                break

        self.assertIsNotNone(snap)
        self.assertFalse(snap["energized"])
        self.assertFalse(snap["barrier_permitted"])
        self.assertGreaterEqual(snap["pending_reconciliations"], 1)
        for joint in snap["joints"]:
            self.assertEqual(joint["state"], "SwitchOnDisabled")


class ActuationGrantTests(unittest.TestCase):
    """Testes de contrato para atuação com token ActuationGrant em EtherCatHumanoidBody."""

    def _make_gated_body(self, *, require_actuation_grant: bool = True) -> EtherCatHumanoidBody:
        with mock.patch.object(embodiment, "_discover_bridge_library", return_value=None):
            return EtherCatHumanoidBody(
                allow_simulation_fallback=True,
                require_actuation_grant=require_actuation_grant,
            )

    def test_missing_or_invalid_grant_raises_and_never_calls_bridge(self):
        body = self._make_gated_body(require_actuation_grant=True)
        with mock.patch.object(
            body._bridge, "step_action", wraps=body._bridge.step_action
        ) as step_spy:
            with self.assertRaises(embodiment.ActuationGateError):
                body.apply(NOMINAL, "SCALE_UP_RESOURCES")
            with self.assertRaises(embodiment.ActuationGateError):
                body.apply(
                    NOMINAL,
                    "SCALE_UP_RESOURCES",
                    grant=embodiment.ActuationGrant(
                        action="SCALE_UP_RESOURCES",
                        step_index=1,
                        receipt_hash="0x" + "ab" * 32,
                        approved=False,
                    ),
                )
            with self.assertRaises(embodiment.ActuationGateError):
                body.apply(
                    NOMINAL,
                    "SCALE_UP_RESOURCES",
                    grant=embodiment.ActuationGrant(
                        action="SHED_LIGHT_LOAD",
                        step_index=1,
                        receipt_hash="0x" + "ab" * 32,
                        approved=True,
                    ),
                )
            with self.assertRaises(embodiment.ActuationGateError):
                body.apply(
                    NOMINAL,
                    "SCALE_UP_RESOURCES",
                    grant=embodiment.ActuationGrant(
                        action="SCALE_UP_RESOURCES",
                        step_index=1,
                        receipt_hash="0x" + "00" * 32,
                        approved=True,
                    ),
                )
            self.assertEqual(step_spy.call_count, 0)

    def test_valid_grant_dispatches_once_and_rejects_replay(self):
        body = self._make_gated_body(require_actuation_grant=True)
        grant = embodiment.ActuationGrant(
            action="SCALE_UP_RESOURCES",
            step_index=1,
            receipt_hash="0x" + "cd" * 32,
            approved=True,
        )
        with mock.patch.object(
            body._bridge, "step_action", wraps=body._bridge.step_action
        ) as step_spy:
            result = body.apply(NOMINAL, "SCALE_UP_RESOURCES", grant=grant)
            self.assertIn("ethercat_33dof", result)
            self.assertEqual(step_spy.call_count, 1)
            with self.assertRaises(embodiment.ActuationGateError):
                body.apply(NOMINAL, "SCALE_UP_RESOURCES", grant=grant)
            self.assertEqual(step_spy.call_count, 1)


class RustEtherCatBridgeFailClosedJsonTests(unittest.TestCase):
    """Testes fail-closed de JSON FFI estrito (F0.1) e allow_nan=False em _RustEtherCatBridge."""

    def _make_fake_bridge(self, response_bytes: bytes):
        bridge = object.__new__(embodiment._RustEtherCatBridge)
        bridge._handle = 1
        bridge._buf = ctypes.create_string_buffer(4096)
        calls: list[str] = []

        def _write_resp(buf, capacity):
            n = len(response_bytes)
            assert n <= capacity
            buf[:n] = response_bytes
            return n

        class _FakeLib:
            def arkhe_ethercat_authorize_json(self, _h, _in, _in_len, buf, cap):
                calls.append("authorize_json")
                return _write_resp(buf, cap)

            def arkhe_ethercat_step_action_json(self, _h, _in, _in_len, buf, cap):
                calls.append("step_action")
                return _write_resp(buf, cap)

            def arkhe_ethercat_snapshot_json(self, _h, buf, cap):
                calls.append("snapshot")
                return _write_resp(buf, cap)

            def arkhe_ethercat_trigger_preempt_json(self, _h, buf, cap):
                calls.append("trigger_preemption")
                return _write_resp(buf, cap)

            def arkhe_ethercat_session_free(self, _h):
                return None

        bridge._lib = _FakeLib()
        return bridge, calls

    def test_ffi_json_rejects_duplicate_keys_nfc_collision_and_non_finite_numbers(self):
        malicious_payloads = {
            "duplicate_key": b'{"energized": true, "energized": false}',
            "nfc_nfd_collision": '{"caf\u00e9": 1, "cafe\u0301": 2}'.encode("utf-8"),
            "nan_value": b'{"value": NaN}',
            "infinity_value": b'{"value": Infinity}',
            "neg_infinity_value": b'{"value": -Infinity}',
        }
        methods = (
            ("authorize_json", lambda b: b.authorize_json("{}")),
            ("step_action", lambda b: b.step_action("NOOP")),
            ("snapshot", lambda b: b.snapshot()),
            ("trigger_preemption", lambda b: b.trigger_preemption()),
        )
        for case_name, raw_bytes in malicious_payloads.items():
            for method_name, invoker in methods:
                with self.subTest(case=case_name, method=method_name):
                    bridge, _calls = self._make_fake_bridge(raw_bytes)
                    try:
                        with self.assertRaises(EtherCatTransportError):
                            invoker(bridge)
                    finally:
                        bridge._handle = None

    def test_authorize_json_dict_rejects_nan_serialization_without_calling_ffi(self):
        bridge, calls = self._make_fake_bridge(b'{"ok": true}')
        try:
            for bad_val in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(bad_val=bad_val):
                    with self.assertRaises(ValueError):
                        bridge.authorize_json({"metric": bad_val})
            self.assertEqual(calls, [])
        finally:
            bridge._handle = None


if __name__ == "__main__":
    unittest.main()
