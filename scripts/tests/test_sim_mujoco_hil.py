"""Testes de contrato stdlib (`safety_daemon_bridge`) e integração HIL MuJoCo 33-DOF."""

from __future__ import annotations

import importlib.util
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

try:
    import mujoco
except ModuleNotFoundError:
    mujoco = None  # type: ignore[assignment]

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
BRIDGE_PATH = SCRIPTS_DIR / "safety_daemon_bridge.py"
RUNNER_PATH = SCRIPTS_DIR / "sim_mujoco_hil.py"

BRIDGE_SPEC = importlib.util.spec_from_file_location("safety_daemon_bridge", BRIDGE_PATH)
assert BRIDGE_SPEC is not None and BRIDGE_SPEC.loader is not None
bridge_mod: Any = importlib.util.module_from_spec(BRIDGE_SPEC)
sys.modules["safety_daemon_bridge"] = bridge_mod
BRIDGE_SPEC.loader.exec_module(bridge_mod)

RUNNER_SPEC = importlib.util.spec_from_file_location("sim_mujoco_hil", RUNNER_PATH)
assert RUNNER_SPEC is not None and RUNNER_SPEC.loader is not None
sim_hil: Any = importlib.util.module_from_spec(RUNNER_SPEC)
sys.modules["sim_mujoco_hil"] = sim_hil
RUNNER_SPEC.loader.exec_module(sim_hil)


def _write_executable_python_stub(path: Path, body: str) -> Path:
    """Cria script Python executável temporário simulando `arkhe-safety-daemon`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    script = f"#!{sys.executable}\n{body}\n"
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class TestSafetyDaemonBridgeStdlib(unittest.TestCase):
    """Testes puro-stdlib de `safety_daemon_bridge` (sem dependência de `mujoco`)."""

    def test_sim_mujoco_hil_imports_and_reexports_without_mujoco(self) -> None:
        self.assertTrue(callable(sim_hil.resolve_safety_daemon_binary))
        self.assertTrue(callable(sim_hil.parse_strict_json_object))
        self.assertEqual(sim_hil.DEFAULT_STEP_TIMEOUT_SECS, bridge_mod.DEFAULT_STEP_TIMEOUT_SECS)
        self.assertEqual(sim_hil.DEFAULT_MAX_RESPONSE_BYTES, bridge_mod.DEFAULT_MAX_RESPONSE_BYTES)
        self.assertEqual(sim_hil.DEFAULT_MAX_STDERR_BYTES, bridge_mod.DEFAULT_MAX_STDERR_BYTES)
        self.assertEqual(
            sim_hil.DEFAULT_STDERR_READ_TIMEOUT_SECS, bridge_mod.DEFAULT_STDERR_READ_TIMEOUT_SECS
        )
        self.assertEqual(sim_hil.MAX_IPC_LINE_BYTES, bridge_mod.DEFAULT_MAX_RESPONSE_BYTES)
        self.assertEqual(sim_hil.MAX_IPC_STDERR_BYTES, bridge_mod.DEFAULT_MAX_STDERR_BYTES)
        self.assertEqual(sim_hil.DEFAULT_IPC_STEP_TIMEOUT_S, bridge_mod.DEFAULT_STEP_TIMEOUT_SECS)
        if mujoco is None:
            with self.assertRaises(RuntimeError):
                sim_hil._require_mujoco()

    def test_parse_strict_json_object_accepts_valid_and_rejects_f01_violations(self) -> None:
        parsed_str = bridge_mod.parse_strict_json_object(
            '{"ok": true, "tick": 7, "torque": 12.5, "nested": {"stage": "NOMINAL"}}',
            source="unit-test",
        )
        self.assertEqual(parsed_str["tick"], 7)
        self.assertEqual(parsed_str["nested"]["stage"], "NOMINAL")

        parsed_bytes = bridge_mod.parse_strict_json_object(b'{"ok": false}\n', source="unit-test")
        self.assertEqual(parsed_bytes, {"ok": False})

        invalid_payloads: tuple[str | bytes, ...] = (
            '{"torque": NaN}',
            '{"torque": Infinity}',
            '{"torque": -Infinity}',
            '{"torque": 1e309}',
            '{"torque": -1e309}',
            '{"ok": true, "ok": false}',
            '{"outer": {"k": 1, "k": 2}}',
            '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            '{"bad": "\\uD800"}',
            b'{"bad": "\xff"}',
            '["not-an-object"]',
            '"string-root"',
            "42",
            "null",
            "{invalid-json",
        )
        for bad in invalid_payloads:
            with self.subTest(payload=bad):
                with self.assertRaises(ValueError):
                    bridge_mod.parse_strict_json_object(bad, source="unit-test")

    def test_resolve_safety_daemon_binary_respects_cargo_target_dir_and_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            abs_target = root / "custom-cargo-target"
            abs_release_bin = _write_executable_python_stub(
                abs_target / "release" / "arkhe-safety-daemon", "pass"
            )
            abs_debug_bin = _write_executable_python_stub(
                abs_target / "debug" / "arkhe-safety-daemon", "pass"
            )
            default_dir = root / "target" / "debug"
            _write_executable_python_stub(default_dir / "arkhe-safety-daemon", "pass")

            # 1. CARGO_TARGET_DIR absoluto tem precedência sobre target/ padrão (release > debug).
            with (
                mock.patch.dict(
                    os.environ,
                    {"CARGO_TARGET_DIR": str(abs_target), "ARKHE_SAFETY_DAEMON_BIN": ""},
                    clear=False,
                ),
                mock.patch.object(bridge_mod.subprocess, "run") as mock_run,
            ):
                resolved = bridge_mod.resolve_safety_daemon_binary(repo_root=root)
                self.assertEqual(resolved, abs_release_bin)
                mock_run.assert_not_called()

                # Binário não executável em release deve ser ignorado em favor de debug executável.
                abs_release_bin.chmod(0o644)
                resolved_debug = bridge_mod.resolve_safety_daemon_binary(repo_root=root)
                self.assertEqual(resolved_debug, abs_debug_bin)
                mock_run.assert_not_called()

            # 2. CARGO_TARGET_DIR relativo é resolvido a partir de repo_root.
            rel_release = root / "rel-target" / "release"
            rel_release.mkdir(parents=True, exist_ok=True)
            rel_bin = _write_executable_python_stub(rel_release / "arkhe-safety-daemon", "pass")
            with (
                mock.patch.dict(
                    os.environ,
                    {"CARGO_TARGET_DIR": "rel-target", "ARKHE_SAFETY_DAEMON_BIN": ""},
                    clear=False,
                ),
                mock.patch.object(bridge_mod.subprocess, "run") as mock_run,
            ):
                resolved = bridge_mod.resolve_safety_daemon_binary(repo_root=root)
                self.assertEqual(resolved, rel_bin)
                mock_run.assert_not_called()

            # 3. Precedência: explicit_path > ARKHE_SAFETY_DAEMON_BIN > CARGO_TARGET_DIR.
            env_bin = _write_executable_python_stub(root / "env-daemon", "pass")
            explicit_bin = _write_executable_python_stub(root / "explicit-daemon", "pass")
            with mock.patch.dict(
                os.environ,
                {"CARGO_TARGET_DIR": str(abs_target), "ARKHE_SAFETY_DAEMON_BIN": str(env_bin)},
                clear=False,
            ):
                self.assertEqual(
                    bridge_mod.resolve_safety_daemon_binary(repo_root=root),
                    env_bin,
                )
                self.assertEqual(
                    bridge_mod.resolve_safety_daemon_binary(explicit_bin, repo_root=root),
                    explicit_bin,
                )

    def test_resolve_safety_daemon_binary_cargo_build_uses_cargo_target_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            custom_target = root / "fresh-target"
            expected_built = custom_target / "debug" / "arkhe-safety-daemon"

            def _fake_cargo_build(*_args: Any, **_kwargs: Any) -> None:
                expected_built.parent.mkdir(parents=True, exist_ok=True)
                _write_executable_python_stub(expected_built, "pass")

            with (
                mock.patch.dict(
                    os.environ,
                    {"CARGO_TARGET_DIR": str(custom_target), "ARKHE_SAFETY_DAEMON_BIN": ""},
                    clear=False,
                ),
                mock.patch.object(
                    bridge_mod.subprocess, "run", side_effect=_fake_cargo_build
                ) as mock_run,
            ):
                resolved = bridge_mod.resolve_safety_daemon_binary(repo_root=root)
                self.assertEqual(resolved, expected_built)
                mock_run.assert_called_once()

    def test_bridge_roundtrip_and_f01_rejection_over_ipc(self) -> None:
        stub_code = """
import json, sys

argv = sys.argv[1:]
for raw_line in sys.stdin:
    req = json.loads(raw_line)
    mode = req.get("mode", "ok")
    if mode == "ok":
        resp = {"ok": True, "tick": req["tick"], "argv": argv}
        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\\n")
    elif mode == "nan":
        sys.stdout.write('{"ok":true,"torque":NaN}\\n')
    elif mode == "dup":
        sys.stdout.write('{"ok":true,"ok":false}\\n')
    sys.stdout.flush()
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            stub_bin = _write_executable_python_stub(Path(tmpdir) / "fake-daemon", stub_code)
            limits = bridge_mod.SafetyLimitsConfig(max_torque_nm=55.0)
            with bridge_mod.SafetyDaemonBridge(stub_bin, limits, step_timeout_secs=2.0) as bridge:
                resp = bridge.step({"tick": 1, "mode": "ok"})
                self.assertTrue(resp["ok"])
                self.assertEqual(resp["tick"], 1)
                self.assertIn("sim-bridge", resp["argv"])
                self.assertIn("--max-torque-nm=55.0", resp["argv"])

                # Outbound NaN deve ser rejeitado fail-closed antes de gravar no pipe.
                with self.assertRaises(ValueError):
                    bridge.step({"tick": 2, "torque": float("nan")})

                # Resposta com NaN ou chave duplicada deve falhar fechado (AACA/F0.1).
                with self.assertRaises(ValueError):
                    bridge.step({"tick": 3, "mode": "nan"})
                with self.assertRaises(ValueError):
                    bridge.step({"tick": 4, "mode": "dup"})

    def test_bridge_enforces_response_byte_cap_fail_closed(self) -> None:
        stub_code = """
import sys

for _ in sys.stdin:
    sys.stdout.write('{"pad":"' + ("x" * 512) + '"}\\n')
    sys.stdout.flush()
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            stub_bin = _write_executable_python_stub(Path(tmpdir) / "oversize-daemon", stub_code)
            with bridge_mod.SafetyDaemonBridge(
                stub_bin, step_timeout_secs=2.0, max_response_bytes=128
            ) as bridge:
                with self.assertRaisesRegex(RuntimeError, "128 bytes"):
                    bridge.step({"tick": 0})
                self.assertIsNotNone(bridge._proc)
                assert bridge._proc is not None
                self.assertIsNotNone(bridge._proc.poll())

    def test_bridge_enforces_step_timeout_fail_closed(self) -> None:
        stub_code = """
import sys, time

for _ in sys.stdin:
    time.sleep(10.0)
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            stub_bin = _write_executable_python_stub(Path(tmpdir) / "slow-daemon", stub_code)
            with bridge_mod.SafetyDaemonBridge(stub_bin, step_timeout_secs=0.15) as bridge:
                started = time.monotonic()
                with self.assertRaises(TimeoutError):
                    bridge.step({"tick": 0})
                elapsed = time.monotonic() - started
                self.assertLess(elapsed, 2.0)
                self.assertIsNotNone(bridge._proc)
                assert bridge._proc is not None
                self.assertIsNotNone(bridge._proc.poll())

    def test_bridge_bounds_stderr_on_unexpected_exit(self) -> None:
        stub_code = """
import sys

sys.stderr.write("E" * 8192)
sys.stderr.flush()
sys.exit(1)
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            stub_bin = _write_executable_python_stub(Path(tmpdir) / "crash-daemon", stub_code)
            with bridge_mod.SafetyDaemonBridge(
                stub_bin,
                step_timeout_secs=2.0,
                max_stderr_bytes=128,
                stderr_read_timeout_secs=0.3,
            ) as bridge:
                with self.assertRaises(RuntimeError) as ctx:
                    bridge.step({"tick": 0})
                msg = str(ctx.exception)
                self.assertIn("encerrou inesperadamente", msg)
                self.assertLess(len(msg), 512)

    def test_bridge_rejects_invalid_constructor_limits(self) -> None:
        dummy = Path("/bin/true")
        with self.assertRaises(ValueError):
            bridge_mod.SafetyDaemonBridge(dummy, step_timeout_secs=0.0)
        with self.assertRaises(ValueError):
            bridge_mod.SafetyDaemonBridge(dummy, step_timeout_secs=float("nan"))
        with self.assertRaises(ValueError):
            bridge_mod.SafetyDaemonBridge(dummy, step_timeout_s=0.0)
        with self.assertRaises(ValueError):
            bridge_mod.SafetyDaemonBridge(dummy, max_response_bytes=0)
        with self.assertRaises(ValueError):
            bridge_mod.SafetyDaemonBridge(dummy, max_stderr_bytes=True)  # type: ignore[arg-type]

    def test_safety_limits_and_perturbation_config_reject_non_finite_and_invalid_bounds(
        self,
    ) -> None:
        """Teste consumidor obrigatório: rejeição fail-closed em SafetyLimitsConfig e PerturbationConfig."""
        # Construções válidas (incluindo limites negativos válidos, torque zero e torque negativo finito).
        valid_limits = bridge_mod.SafetyLimitsConfig(
            max_torque_nm=60.0,
            max_velocity_radps=6.0,
            min_position_rad=-2.5,
            max_position_rad=-0.5,
        )
        self.assertEqual(valid_limits.max_torque_nm, 60.0)
        self.assertEqual(valid_limits.min_position_rad, -2.5)

        valid_default = sim_hil.PerturbationConfig()
        self.assertEqual(valid_default.mass_scale, 1.0)
        self.assertEqual(valid_default.friction_scale, 1.0)
        self.assertEqual(valid_default.latency_ms, 0)

        valid_pert = sim_hil.PerturbationConfig(
            mass_scale=1.25,
            friction_scale=0.5,
            latency_ms=0,
            heartbeat_dropout_at_tick=0,
            hardware_estop_at_tick=10,
            over_torque_command_nm=-120.0,
            over_torque_start_tick=0,
        )
        self.assertEqual(valid_pert.over_torque_command_nm, -120.0)
        self.assertEqual(
            sim_hil.PerturbationConfig(over_torque_command_nm=0.0).over_torque_command_nm, 0.0
        )

        invalid_safety_cases: tuple[dict[str, Any], ...] = (
            {"max_torque_nm": float("nan")},
            {"max_torque_nm": float("inf")},
            {"max_torque_nm": float("-inf")},
            {"max_torque_nm": 0.0},
            {"max_torque_nm": -10.0},
            {"max_torque_nm": True},
            {"max_torque_nm": False},
            {"max_velocity_radps": float("nan")},
            {"max_velocity_radps": float("inf")},
            {"max_velocity_radps": float("-inf")},
            {"max_velocity_radps": 0.0},
            {"max_velocity_radps": -1.0},
            {"max_velocity_radps": True},
            {"min_position_rad": float("nan")},
            {"min_position_rad": float("-inf")},
            {"min_position_rad": True},
            {"max_position_rad": float("nan")},
            {"max_position_rad": float("inf")},
            {"max_position_rad": False},
            {"min_position_rad": 1.0, "max_position_rad": 1.0},
            {"min_position_rad": 2.0, "max_position_rad": -2.0},
        )
        for kwargs in invalid_safety_cases:
            with self.subTest(safety_limits=kwargs):
                with self.assertRaises(ValueError):
                    bridge_mod.SafetyLimitsConfig(**kwargs)

        invalid_perturbation_cases: tuple[dict[str, Any], ...] = (
            {"mass_scale": float("nan")},
            {"mass_scale": float("inf")},
            {"mass_scale": float("-inf")},
            {"mass_scale": 0.0},
            {"mass_scale": -0.5},
            {"mass_scale": True},
            {"mass_scale": False},
            {"friction_scale": float("nan")},
            {"friction_scale": float("inf")},
            {"friction_scale": float("-inf")},
            {"friction_scale": 0.0},
            {"friction_scale": -0.1},
            {"friction_scale": True},
            {"friction_scale": False},
            {"over_torque_command_nm": float("nan")},
            {"over_torque_command_nm": float("inf")},
            {"over_torque_command_nm": float("-inf")},
            {"over_torque_command_nm": True},
            {"over_torque_command_nm": False},
            {"latency_ms": -1},
            {"latency_ms": True},
            {"latency_ms": False},
            {"latency_ms": 1.5},
            {"heartbeat_dropout_at_tick": -1},
            {"heartbeat_dropout_at_tick": True},
            {"heartbeat_dropout_at_tick": False},
            {"heartbeat_dropout_at_tick": 2.5},
            {"hardware_estop_at_tick": -1},
            {"hardware_estop_at_tick": True},
            {"hardware_estop_at_tick": False},
            {"hardware_estop_at_tick": 3.0},
            {"over_torque_start_tick": -1},
            {"over_torque_start_tick": True},
            {"over_torque_start_tick": False},
            {"over_torque_start_tick": 0.5},
        )
        for kwargs in invalid_perturbation_cases:
            with self.subTest(perturbation=kwargs):
                with self.assertRaises(ValueError):
                    sim_hil.PerturbationConfig(**kwargs)


@unittest.skipIf(mujoco is None, "dependência opcional 'mujoco' não instalada")
class TestSimMujocoHil(unittest.TestCase):
    """Valida malha fechada 1 kHz entre MuJoCo 33-DOF e `SafetyPlane33Dof`."""

    daemon_bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.daemon_bin = sim_hil.resolve_safety_daemon_binary()

    def test_mjcf_has_canonical_33_dof_actuators(self) -> None:
        model = mujoco.MjModel.from_xml_path(str(sim_hil.DEFAULT_MJCF_PATH))
        self.assertEqual(model.nu, 33)
        self.assertAlmostEqual(float(model.opt.timestep), 0.001, places=6)

        actuator_names = tuple(
            mujoco.mj_id2name(model, mujoco.mjtObj.mjOBJ_ACTUATOR, i) for i in range(model.nu)
        )
        self.assertEqual(actuator_names, sim_hil.CANONICAL_JOINT_IDS)

    def test_safety_plane_clamps_mujoco_actuators_and_triggers_estop(self) -> None:
        """Teste consumidor obrigatório: prova clamp pré-PWM em MuJoCo e E-stop fail-closed."""
        limits = sim_hil.SafetyLimitsConfig(max_torque_nm=60.0)
        runner = sim_hil.MujocoHilRunner(
            mjcf_path=sim_hil.DEFAULT_MJCF_PATH,
            daemon_bin=self.daemon_bin,
            limits=limits,
        )
        report = runner.run(
            "over_torque_clamp_and_estop",
            num_ticks=60,
            perturbation=sim_hil.PerturbationConfig(
                over_torque_command_nm=250.0,
                over_torque_start_tick=0,
                hardware_estop_at_tick=30,
            ),
            record_ticks=True,
        )

        self.assertEqual(report.ticks_executed, 60)
        self.assertGreater(report.total_clamped_joints, 0)
        self.assertGreater(report.max_commanded_torque_nm, 200.0)
        self.assertLessEqual(report.max_applied_torque_nm, 60.0)

        # Antes do E-stop (ticks 0..29): comando de 250 N·m deve ser limitado a exatamente 60 N·m.
        pre_estop = report.ticks[:30]
        self.assertTrue(all(t.ok for t in pre_estop))
        self.assertTrue(all(t.watchdog_stage == "NOMINAL" for t in pre_estop))
        self.assertTrue(all(t.clamped_count == 33 for t in pre_estop))
        self.assertTrue(all(abs(t.max_applied_torque_nm - 60.0) < 1e-9 for t in pre_estop))

        # A partir do tick 30: E-stop de hardware trava em DE_ENERGIZED com torque 0.0 N·m.
        post_estop = report.ticks[30:]
        self.assertTrue(report.estop_triggered)
        self.assertTrue(report.de_energized_latched)
        self.assertEqual(report.final_rejection_code, "REJECTED_HARDWARE_ESTOP")
        self.assertTrue(all(not t.ok for t in post_estop))
        self.assertTrue(all(t.estop_active for t in post_estop))
        self.assertTrue(all(t.watchdog_stage == "DE_ENERGIZED" for t in post_estop))
        self.assertTrue(all(t.max_applied_torque_nm == 0.0 for t in post_estop))

    def test_mass_friction_and_latency_perturbations(self) -> None:
        """Valida perturbações de massa, atrito e escalonamento hierárquico do watchdog por latência."""
        runner = sim_hil.MujocoHilRunner(
            mjcf_path=sim_hil.DEFAULT_MJCF_PATH,
            daemon_bin=self.daemon_bin,
            limits=sim_hil.SafetyLimitsConfig(max_torque_nm=60.0),
        )

        baseline = runner.run(
            "baseline",
            num_ticks=20,
            perturbation=sim_hil.PerturbationConfig(mass_scale=1.0, friction_scale=1.0),
            record_ticks=False,
        )
        perturbed = runner.run(
            "mass_friction",
            num_ticks=20,
            perturbation=sim_hil.PerturbationConfig(mass_scale=1.35, friction_scale=0.35),
            record_ticks=False,
        )
        self.assertAlmostEqual(perturbed.total_mass_kg, baseline.total_mass_kg * 1.35, places=3)
        self.assertAlmostEqual(
            perturbed.floor_sliding_friction,
            baseline.floor_sliding_friction * 0.35,
            places=5,
        )

        # Queda de heartbeat + latência de 5 ms deve percorrer os 4 estágios do watchdog (CG-4).
        latency_report = runner.run(
            "latency_watchdog",
            num_ticks=2020,
            perturbation=sim_hil.PerturbationConfig(
                latency_ms=5,
                heartbeat_dropout_at_tick=5,
                over_torque_command_nm=120.0,
            ),
            record_ticks=True,
        )
        self.assertEqual(
            latency_report.observed_watchdog_stages,
            ["NOMINAL", "ACTIVE_STOP", "GUIDED_FALLING", "DE_ENERGIZED"],
        )
        self.assertTrue(latency_report.de_energized_latched)

        # Verifica redução progressiva de torque: 60 N·m -> 30 N·m (50%) -> 15 N·m (25%) -> 0 N·m.
        nominal_tick = next(
            t for t in latency_report.ticks if t.watchdog_stage == "NOMINAL" and t.tick >= 5
        )
        active_tick = next(t for t in latency_report.ticks if t.watchdog_stage == "ACTIVE_STOP")
        falling_tick = next(t for t in latency_report.ticks if t.watchdog_stage == "GUIDED_FALLING")
        de_tick = next(t for t in latency_report.ticks if t.watchdog_stage == "DE_ENERGIZED")

        self.assertAlmostEqual(nominal_tick.max_applied_torque_nm, 60.0, places=6)
        self.assertAlmostEqual(active_tick.max_applied_torque_nm, 30.0, places=6)
        self.assertAlmostEqual(falling_tick.max_applied_torque_nm, 15.0, places=6)
        self.assertAlmostEqual(de_tick.max_applied_torque_nm, 0.0, places=6)


if __name__ == "__main__":
    unittest.main()
