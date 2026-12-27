"""Testes de integração HIL MuJoCo 33-DOF acoplados ao `arkhe-safety-daemon sim-bridge`."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any

try:
    import mujoco
except ModuleNotFoundError:
    mujoco = None  # type: ignore[assignment]

RUNNER_PATH = Path(__file__).resolve().parents[1] / "sim_mujoco_hil.py"
sim_hil: Any = None
if mujoco is not None:
    SPEC = importlib.util.spec_from_file_location("sim_mujoco_hil", RUNNER_PATH)
    assert SPEC is not None and SPEC.loader is not None
    sim_hil = importlib.util.module_from_spec(SPEC)
    sys.modules["sim_mujoco_hil"] = sim_hil
    SPEC.loader.exec_module(sim_hil)


@unittest.skipIf(mujoco is None, "dependência opcional 'mujoco' não instalada")
class TestSimMujocoHil(unittest.TestCase):
    """Valida malha fechada 1 kHz entre MuJoCo 33-DOF e `SafetyPlane33Dof`."""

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
