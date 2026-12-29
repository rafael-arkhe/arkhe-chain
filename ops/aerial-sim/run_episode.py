#!/usr/bin/env python3
"""Executor determinístico de episódios 3D em `learnsyslab/gym-pybullet-drones`.

Suporta trajetórias 3D (`hover`, `circle`, `waypoints`), modos de controle
`pid` (posição + atitude via `DSLPIDControl`) e `angle` (nivelamento com teto
de inclinação `max_tilt_rad`), e injeção determinística de falha de enlace
(*failsafe* fail-closed com corte imediato de empuxo `RPM = [0, 0, 0, 0]`).
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

try:
    import numpy as np
except ModuleNotFoundError:  # pragma: no cover - fallback apenas fora do container
    np = None  # type: ignore[assignment]

try:
    from contract import (
        EpisodeInputContract,
        EpisodeOutputContract,
        FailsafeSummary,
        TelemetrySample,
    )
except ModuleNotFoundError:
    _AERIAL_DIR = str(Path(__file__).resolve().parent)
    if _AERIAL_DIR not in sys.path:
        sys.path.insert(0, _AERIAL_DIR)
    from contract import (  # type: ignore[no-redef]
        EpisodeInputContract,
        EpisodeOutputContract,
        FailsafeSummary,
        TelemetrySample,
    )


@dataclass(frozen=True)
class DroneState:
    """Estado cinemático 3D do drone retornado pelo backend físico."""

    position_m: tuple[float, float, float]
    quaternion_xyzw: tuple[float, float, float, float]
    rpy_rad: tuple[float, float, float]
    velocity_mps: tuple[float, float, float]
    ang_vel_radps: tuple[float, float, float]


class AerialPhysicsBackend(Protocol):
    """Interface de backend físico 3D desacoplada para testes e simulação PyBullet."""

    backend_name: str

    def reset(self, contract: EpisodeInputContract) -> DroneState: ...

    def compute_nominal_rpm(
        self,
        *,
        contract: EpisodeInputContract,
        state: DroneState,
        target_pos: tuple[float, float, float],
        target_vel: tuple[float, float, float],
        ctrl_dt: float,
    ) -> tuple[float, float, float, float]: ...

    def step(self, commanded_rpm: tuple[float, float, float, float]) -> DroneState: ...

    def close(self) -> None: ...


def compute_trajectory_target(
    contract: EpisodeInputContract,
    step: int,
) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    """Calcula posição e velocidade alvo 3D determinísticas para o passo `step`."""
    x0, y0, _ = contract.initial_xyz
    z_target = contract.target_altitude_m
    dt = 1.0 / float(contract.ctrl_freq_hz)
    t = step * dt

    if contract.trajectory == "hover":
        return (x0, y0, z_target), (0.0, 0.0, 0.0)

    if contract.trajectory == "circle":
        period_s = 6.0
        omega = 2.0 * math.pi / period_s
        r = contract.circle_radius_m
        tx = x0 + r * (math.cos(omega * t) - 1.0)
        ty = y0 + r * math.sin(omega * t)
        vx = -r * omega * math.sin(omega * t)
        vy = r * omega * math.cos(omega * t)
        return (tx, ty, z_target), (vx, vy, 0.0)

    # waypoints: 3 pontos determinísticos no plano horizontal em z_target
    third = max(1, contract.steps // 3)
    if step < third:
        return (x0 + contract.circle_radius_m, y0, z_target), (0.0, 0.0, 0.0)
    if step < 2 * third:
        return (
            x0 + contract.circle_radius_m,
            y0 + contract.circle_radius_m,
            z_target,
        ), (0.0, 0.0, 0.0)
    return (x0, y0, z_target), (0.0, 0.0, 0.0)


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


class PyBulletDronesBackend:
    """Backend físico 3D real baseado em `learnsyslab/gym-pybullet-drones` (`CtrlAviary`)."""

    backend_name = "gym-pybullet-drones:CtrlAviary+DSLPIDControl"

    def __init__(self) -> None:
        self._env: Any = None
        self._ctrl: Any = None

    @staticmethod
    def _import_dependencies() -> tuple[Any, Any, Any, Any, Any]:
        try:
            import numpy as _np
            from gym_pybullet_drones.control.DSLPIDControl import DSLPIDControl
            from gym_pybullet_drones.envs.CtrlAviary import CtrlAviary
            from gym_pybullet_drones.utils.enums import DroneModel, Physics
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "Dependências 3D ('gym_pybullet_drones', 'pybullet', 'numpy') indisponíveis "
                "neste ambiente. Execute dentro do container Dockerfile.aerial-sim."
            ) from exc
        return _np, CtrlAviary, DSLPIDControl, DroneModel, Physics

    @staticmethod
    def _state_from_obs(obs_row: Any) -> DroneState:
        # Layout canônico CtrlAviary (20 elementos):
        # [0:3]=xyz, [3:7]=quat, [7:10]=rpy, [10:13]=vel, [13:16]=ang_vel, [16:20]=rpm
        return DroneState(
            position_m=(float(obs_row[0]), float(obs_row[1]), float(obs_row[2])),
            quaternion_xyzw=(
                float(obs_row[3]),
                float(obs_row[4]),
                float(obs_row[5]),
                float(obs_row[6]),
            ),
            rpy_rad=(float(obs_row[7]), float(obs_row[8]), float(obs_row[9])),
            velocity_mps=(float(obs_row[10]), float(obs_row[11]), float(obs_row[12])),
            ang_vel_radps=(float(obs_row[13]), float(obs_row[14]), float(obs_row[15])),
        )

    def reset(self, contract: EpisodeInputContract) -> DroneState:
        _np, CtrlAviary, DSLPIDControl, DroneModel, Physics = self._import_dependencies()
        drone_enum = DroneModel(contract.drone_model)
        physics_enum = Physics(contract.physics)

        init_xyzs = _np.array([list(contract.initial_xyz)], dtype=_np.float64)
        init_rpys = _np.zeros((1, 3), dtype=_np.float64)

        self._env = CtrlAviary(
            drone_model=drone_enum,
            num_drones=1,
            initial_xyzs=init_xyzs,
            initial_rpys=init_rpys,
            physics=physics_enum,
            pyb_freq=contract.sim_freq_hz,
            ctrl_freq=contract.ctrl_freq_hz,
            gui=False,
            record=False,
            obstacles=False,
            user_debug_gui=False,
        )
        obs, _ = self._env.reset(seed=contract.seed)
        self._ctrl = DSLPIDControl(drone_model=drone_enum)
        self._ctrl.reset()
        return self._state_from_obs(obs[0])

    def compute_nominal_rpm(
        self,
        *,
        contract: EpisodeInputContract,
        state: DroneState,
        target_pos: tuple[float, float, float],
        target_vel: tuple[float, float, float],
        ctrl_dt: float,
    ) -> tuple[float, float, float, float]:
        assert self._ctrl is not None and self._env is not None
        _np = np
        assert _np is not None

        cur_pos = _np.array(state.position_m, dtype=_np.float64)
        cur_quat = _np.array(state.quaternion_xyzw, dtype=_np.float64)
        cur_vel = _np.array(state.velocity_mps, dtype=_np.float64)
        cur_ang_vel = _np.array(state.ang_vel_radps, dtype=_np.float64)
        t_pos = _np.array(target_pos, dtype=_np.float64)
        t_vel = _np.array(target_vel, dtype=_np.float64)

        if contract.control_mode == "pid":
            rpm, _, _ = self._ctrl.computeControl(
                control_timestep=ctrl_dt,
                cur_pos=cur_pos,
                cur_quat=cur_quat,
                cur_vel=cur_vel,
                cur_ang_vel=cur_ang_vel,
                target_pos=t_pos,
                target_rpy=_np.zeros(3, dtype=_np.float64),
                target_vel=t_vel,
                target_rpy_rates=_np.zeros(3, dtype=_np.float64),
            )
            return (
                max(0.0, float(rpm[0])),
                max(0.0, float(rpm[1])),
                max(0.0, float(rpm[2])),
                max(0.0, float(rpm[3])),
            )

        # Modo Angle: malha externa calcula ângulos desejados (roll/pitch) limitados
        # estritamente por `max_tilt_rad` e delega estabilização interna ao controlador
        # de atitude do DSLPIDControl.
        pos_e = t_pos - cur_pos
        vel_e = t_vel - cur_vel

        desired_pitch = _clamp(
            0.45 * float(pos_e[0]) + 0.25 * float(vel_e[0]),
            -contract.max_tilt_rad,
            contract.max_tilt_rad,
        )
        desired_roll = _clamp(
            -0.45 * float(pos_e[1]) - 0.25 * float(vel_e[1]),
            -contract.max_tilt_rad,
            contract.max_tilt_rad,
        )
        desired_rpy = _np.array([desired_roll, desired_pitch, 0.0], dtype=_np.float64)

        mass = float(self._env.M)
        gravity = float(self._env.G)
        kf = float(self._env.KF)
        az_cmd = gravity + 2.5 * float(pos_e[2]) + 1.2 * float(vel_e[2])
        thrust_n = max(0.05 * mass * gravity, mass * az_cmd)
        # Converte empuxo total (N) em comando escalar esperado por `_dslPIDAttitudeControl`
        rpm_scalar = math.sqrt(thrust_n / (4.0 * kf))
        thrust_pwm = (rpm_scalar - float(self._ctrl.PWM2RPM_CONST)) / float(
            self._ctrl.PWM2RPM_SCALE
        )
        thrust_pwm = _clamp(thrust_pwm, float(self._ctrl.MIN_PWM), float(self._ctrl.MAX_PWM))

        rpm = self._ctrl._dslPIDAttitudeControl(
            control_timestep=ctrl_dt,
            thrust=thrust_pwm,
            cur_quat=cur_quat,
            target_euler=desired_rpy,
            target_rpy_rates=_np.zeros(3, dtype=_np.float64),
        )
        return (
            max(0.0, float(rpm[0])),
            max(0.0, float(rpm[1])),
            max(0.0, float(rpm[2])),
            max(0.0, float(rpm[3])),
        )

    def step(self, commanded_rpm: tuple[float, float, float, float]) -> DroneState:
        assert self._env is not None and np is not None
        action = np.array([list(commanded_rpm)], dtype=np.float64)
        obs, _, _, _, _ = self._env.step(action)
        return self._state_from_obs(obs[0])

    def close(self) -> None:
        if self._env is not None:
            self._env.close()
            self._env = None
            self._ctrl = None


def run_deterministic_episode(
    contract: EpisodeInputContract,
    *,
    backend: AerialPhysicsBackend | None = None,
) -> EpisodeOutputContract:
    """Executa um episódio determinístico com `seed` fixo e portão fail-closed de enlace."""
    random.seed(contract.seed)
    if np is not None:
        np.random.seed(contract.seed)

    sim_backend: AerialPhysicsBackend = backend if backend is not None else PyBulletDronesBackend()
    ctrl_dt = 1.0 / float(contract.ctrl_freq_hz)

    telemetry: list[TelemetrySample] = []
    failsafe_latched = False
    first_cutoff_step: int | None = None
    max_rpm_after_loss: float | None = None
    altitude_at_loss: float | None = None
    min_altitude_after_loss: float | None = None
    all_post_loss_latched = True

    state = sim_backend.reset(contract)
    try:
        for step in range(contract.steps):
            target_pos, target_vel = compute_trajectory_target(contract, step)

            # Portão fail-closed de perda de enlace: uma vez perdido o enlace, o corte
            # de empuxo é imediato e travado (latched) para todos os passos seguintes.
            link_active = contract.link_loss_step is None or step < contract.link_loss_step
            if not link_active:
                failsafe_latched = True

            if failsafe_latched:
                commanded_rpm = (0.0, 0.0, 0.0, 0.0)
            else:
                commanded_rpm = sim_backend.compute_nominal_rpm(
                    contract=contract,
                    state=state,
                    target_pos=target_pos,
                    target_vel=target_vel,
                    ctrl_dt=ctrl_dt,
                )

            if contract.link_loss_step is not None and step == contract.link_loss_step:
                altitude_at_loss = state.position_m[2]

            state = sim_backend.step(commanded_rpm)

            if contract.link_loss_step is not None and step >= contract.link_loss_step:
                step_max_rpm = max(commanded_rpm)
                if first_cutoff_step is None and step_max_rpm == 0.0:
                    first_cutoff_step = step
                max_rpm_after_loss = (
                    step_max_rpm
                    if max_rpm_after_loss is None
                    else max(max_rpm_after_loss, step_max_rpm)
                )
                min_altitude_after_loss = (
                    state.position_m[2]
                    if min_altitude_after_loss is None
                    else min(min_altitude_after_loss, state.position_m[2])
                )
                if not failsafe_latched or link_active:
                    all_post_loss_latched = False

            pos_err = math.dist(state.position_m, target_pos)
            telemetry.append(
                TelemetrySample(
                    step=step,
                    sim_time_s=(step + 1) * ctrl_dt,
                    position_m=state.position_m,
                    target_position_m=target_pos,
                    velocity_mps=state.velocity_mps,
                    rpy_rad=state.rpy_rad,
                    commanded_rpm=commanded_rpm,
                    position_error_m=pos_err,
                    link_active=link_active,
                    failsafe_triggered=failsafe_latched,
                )
            )
    finally:
        sim_backend.close()

    if contract.link_loss_step is None:
        failsafe_summary = FailsafeSummary(
            injected=False,
            link_loss_step=None,
            first_cutoff_step=None,
            cutoff_latency_steps=None,
            max_rpm_after_link_loss=None,
            altitude_at_link_loss_m=None,
            min_altitude_after_link_loss_m=None,
            altitude_drop_m=None,
            thrust_cutoff_verified=False,
        )
    else:
        cutoff_latency = (
            None if first_cutoff_step is None else first_cutoff_step - contract.link_loss_step
        )
        altitude_drop = (
            None
            if altitude_at_loss is None or min_altitude_after_loss is None
            else altitude_at_loss - min_altitude_after_loss
        )
        cutoff_verified = (
            first_cutoff_step == contract.link_loss_step
            and cutoff_latency == 0
            and max_rpm_after_loss == 0.0
            and all_post_loss_latched
        )
        failsafe_summary = FailsafeSummary(
            injected=True,
            link_loss_step=contract.link_loss_step,
            first_cutoff_step=first_cutoff_step,
            cutoff_latency_steps=cutoff_latency,
            max_rpm_after_link_loss=max_rpm_after_loss,
            altitude_at_link_loss_m=altitude_at_loss,
            min_altitude_after_link_loss_m=min_altitude_after_loss,
            altitude_drop_m=altitude_drop,
            thrust_cutoff_verified=cutoff_verified,
        )

    return EpisodeOutputContract.build(
        backend=sim_backend.backend_name,
        input_contract=contract,
        telemetry=telemetry,
        failsafe=failsafe_summary,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Executa episódio determinístico de simulação aérea 3D em gym-pybullet-drones."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Arquivo JSON de contrato de entrada (EpisodeInputContract).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho de saída JSON para gravar EpisodeOutputContract.",
    )
    parser.add_argument("--seed", type=int, default=42, help="Seed determinístico fixo.")
    parser.add_argument(
        "--mode",
        choices=("pid", "angle"),
        default="pid",
        help="Modo de controle (pid ou angle).",
    )
    parser.add_argument(
        "--trajectory",
        choices=("hover", "circle", "waypoints"),
        default="hover",
        help="Trajetória 3D de referência.",
    )
    parser.add_argument(
        "--drone-model",
        choices=("cf2x", "cf2p"),
        default="cf2x",
        help="Modelo de quadrotor Crazyflie no gym-pybullet-drones.",
    )
    parser.add_argument(
        "--physics",
        choices=("pyb", "pyb_drag", "pyb_gnd"),
        default="pyb",
        help="Backend físico PyBullet.",
    )
    parser.add_argument("--steps", type=int, default=96, help="Número de passos de controle.")
    parser.add_argument(
        "--target-altitude",
        type=float,
        default=1.0,
        help="Altitude alvo em metros.",
    )
    parser.add_argument(
        "--max-tilt-rad",
        type=float,
        default=0.35,
        help="Teto de inclinação (rad) no modo angle.",
    )
    parser.add_argument(
        "--link-loss-step",
        type=int,
        default=None,
        help="Passo de controle em que ocorre perda de enlace (corte fail-closed de empuxo).",
    )
    parser.add_argument(
        "--fail-on-unverified-failsafe",
        action="store_true",
        help="Retorna código de saída != 0 se perda de enlace for injetada e o corte falhar.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.input is not None:
        contract = EpisodeInputContract.from_json_file(args.input)
    else:
        contract = EpisodeInputContract(
            seed=args.seed,
            control_mode=args.mode,
            trajectory=args.trajectory,
            drone_model=args.drone_model,
            physics=args.physics,
            steps=args.steps,
            target_altitude_m=args.target_altitude,
            max_tilt_rad=args.max_tilt_rad,
            link_loss_step=args.link_loss_step,
        )

    report = run_deterministic_episode(contract)
    report_dict = report.to_dict()

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(report_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    summary = {
        "schema_version": report.schema_version,
        "backend": report.backend,
        "seed": contract.seed,
        "control_mode": contract.control_mode,
        "trajectory": contract.trajectory,
        "steps_executed": report.steps_executed,
        "mean_position_error_m": report.mean_position_error_m,
        "max_position_error_m": report.max_position_error_m,
        "final_position_m": [round(v, 6) for v in report.final_position_m],
        "failsafe": report.failsafe.to_dict(),
        "episode_sha256": report.episode_sha256,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))

    if args.fail_on_unverified_failsafe and contract.link_loss_step is not None:
        if not report.failsafe.thrust_cutoff_verified:
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
