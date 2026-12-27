#!/usr/bin/env python3
"""Runner HIL MuJoCo 33-DOF em malha fechada (1 kHz) acoplado ao `arkhe-safety-daemon`.

Carrega `docs/humanoid/models/humanoid_33dof.mjcf`, aplica perturbações físicas de massa,
atrito e latência, e troca frames `SimTickRequest` / `SimTickResponse` via NDJSON com o
subcomando `arkhe-safety-daemon sim-bridge`, garantindo que o `SafetyPlane33Dof` limite
os atuadores antes do `mj_step` e acione E-stop fail-closed quando requerido.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import selectors
import subprocess
import sys
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MJCF_PATH = REPO_ROOT / "docs" / "humanoid" / "models" / "humanoid_33dof.mjcf"

# Tabela canônica de 33 DOF idêntica a `CANONICAL_JOINT_ACTUATOR_IDS` em `arkhe-safety-core`.
CANONICAL_JOINT_IDS: tuple[str, ...] = (
    "torso_yaw",
    "torso_pitch",
    "torso_roll",
    "neck_yaw",
    "neck_pitch",
    "neck_roll",
    "left_shoulder_pitch",
    "left_shoulder_roll",
    "left_shoulder_yaw",
    "left_elbow_pitch",
    "left_wrist_yaw",
    "left_wrist_pitch",
    "right_shoulder_pitch",
    "right_shoulder_roll",
    "right_shoulder_yaw",
    "right_elbow_pitch",
    "right_wrist_yaw",
    "right_wrist_pitch",
    "pelvis_yaw",
    "pelvis_pitch",
    "pelvis_roll",
    "left_hip_yaw",
    "left_hip_roll",
    "left_hip_pitch",
    "left_knee_pitch",
    "left_ankle_pitch",
    "left_ankle_roll",
    "right_hip_yaw",
    "right_hip_roll",
    "right_hip_pitch",
    "right_knee_pitch",
    "right_ankle_pitch",
    "right_ankle_roll",
)
DOF_COUNT = len(CANONICAL_JOINT_IDS)

MAX_IPC_LINE_BYTES = 65_536
MAX_IPC_STDERR_BYTES = 16_384
DEFAULT_IPC_STEP_TIMEOUT_S = 5.0


def parse_strict_json_object(raw: str) -> dict[str, Any]:
    """Decodifica objeto JSON em modo estrito F0.1 (sem chaves duplicadas nem NaN/Infinity)."""

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"chave JSON duplicada rejeitada (F0.1): {key!r}")
            obj[key] = value
        return obj

    def _reject_non_finite_constant(token: str) -> Any:
        raise ValueError(f"constante JSON não finita rejeitada (F0.1): {token!r}")

    parsed = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )
    if not isinstance(parsed, dict):
        raise ValueError(
            f"resposta JSON deve ser um objeto (dict), recebido {type(parsed).__name__}"
        )
    return parsed


@dataclass(frozen=True)
class SafetyLimitsConfig:
    """Limites físicos imutáveis aplicados pelo `arkhe-safety-daemon sim-bridge`."""

    max_torque_nm: float = 60.0
    max_velocity_radps: float = 6.0
    min_position_rad: float = -2.5
    max_position_rad: float = 2.5


@dataclass(frozen=True)
class PerturbationConfig:
    """Perturbações Sim-to-Real de massa, atrito, latência e falhas injetadas."""

    mass_scale: float = 1.0
    friction_scale: float = 1.0
    latency_ms: int = 0
    heartbeat_dropout_at_tick: int | None = None
    hardware_estop_at_tick: int | None = None
    over_torque_command_nm: float | None = None
    over_torque_start_tick: int = 0


@dataclass
class TickTelemetry:
    """Telemetria por tick (1 kHz) produzida na malha fechada MuJoCo <-> safety-daemon."""

    tick: int
    sim_time_ms: float
    elapsed_since_heartbeat_ms: int
    ok: bool
    watchdog_stage: str
    estop_active: bool
    de_energized_latched: bool
    clamped_count: int
    rejection_code: str | None
    max_commanded_torque_nm: float
    max_applied_torque_nm: float
    pelvis_height_m: float


@dataclass
class HilScenarioReport:
    """Resumo consolidado de execução de um cenário físico Sim-to-Real."""

    scenario: str
    ticks_executed: int
    timestep_s: float
    mass_scale: float
    friction_scale: float
    latency_ms: int
    total_mass_kg: float
    floor_sliding_friction: float
    total_clamped_joints: int
    max_commanded_torque_nm: float
    max_applied_torque_nm: float
    observed_watchdog_stages: list[str]
    estop_triggered: bool
    de_energized_latched: bool
    final_rejection_code: str | None
    final_pelvis_height_m: float
    ticks: list[TickTelemetry] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("ticks", None)
        return payload


def _require_mujoco() -> Any:
    """Carrega `mujoco` sob demanda apenas quando o caminho de simulação física é executado."""
    try:
        import mujoco
    except ModuleNotFoundError as exc:
        raise ModuleNotFoundError(
            "dependência opcional 'mujoco' não instalada; instale 'mujoco' para executar simulações HIL"
        ) from exc
    return mujoco


def resolve_safety_daemon_binary(explicit_path: Path | None = None) -> Path:
    """Localiza ou compila o binário `arkhe-safety-daemon` no workspace Cargo."""
    candidates: list[Path] = []
    if explicit_path is not None:
        candidates.append(explicit_path)
    env_bin = os.environ.get("ARKHE_SAFETY_DAEMON_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin))

    cargo_target_env = os.environ.get("CARGO_TARGET_DIR", "").strip()
    cargo_target_dir: Path | None = None
    if cargo_target_env:
        cargo_target_dir = Path(cargo_target_env)
        if not cargo_target_dir.is_absolute():
            cargo_target_dir = REPO_ROOT / cargo_target_dir
        candidates.extend(
            [
                cargo_target_dir / "release" / "arkhe-safety-daemon",
                cargo_target_dir / "debug" / "arkhe-safety-daemon",
            ]
        )

    candidates.extend(
        [
            REPO_ROOT / "target" / "release" / "arkhe-safety-daemon",
            REPO_ROOT / "target" / "debug" / "arkhe-safety-daemon",
        ]
    )
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    env = os.environ.copy()
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            str(REPO_ROOT / "Cargo.toml"),
            "-p",
            "arkhe-safety-daemon",
            "--bin",
            "arkhe-safety-daemon",
        ],
        cwd=REPO_ROOT,
        env=env,
        check=True,
    )
    build_root = cargo_target_dir if cargo_target_dir is not None else (REPO_ROOT / "target")
    built = build_root / "debug" / "arkhe-safety-daemon"
    if not (built.is_file() and os.access(built, os.X_OK)):
        raise FileNotFoundError(f"binário arkhe-safety-daemon não encontrado após build: {built}")
    return built


class SafetyDaemonBridge:
    """Cliente síncrono NDJSON sobre `stdin`/`stdout` do `arkhe-safety-daemon sim-bridge`."""

    def __init__(
        self,
        daemon_bin: Path,
        limits: SafetyLimitsConfig | None = None,
        step_timeout_s: float = DEFAULT_IPC_STEP_TIMEOUT_S,
    ) -> None:
        if not math.isfinite(step_timeout_s) or step_timeout_s <= 0.0:
            raise ValueError("step_timeout_s deve ser finito e > 0.0")
        self._daemon_bin = daemon_bin
        self._limits = limits or SafetyLimitsConfig()
        self._step_timeout_s = float(step_timeout_s)
        self._proc: subprocess.Popen[bytes] | None = None
        self._stdout_buf = bytearray()

    def __enter__(self) -> SafetyDaemonBridge:
        cmd = [
            str(self._daemon_bin),
            "sim-bridge",
            f"--max-torque-nm={self._limits.max_torque_nm}",
            f"--max-velocity-radps={self._limits.max_velocity_radps}",
            f"--min-position-rad={self._limits.min_position_rad}",
            f"--max-position-rad={self._limits.max_position_rad}",
        ]
        self._stdout_buf = bytearray()
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        return self

    def _kill_proc(self) -> None:
        if self._proc is None:
            return
        if self._proc.poll() is None:
            self._proc.kill()
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    def _read_bounded_stderr(self) -> str:
        if self._proc is None or self._proc.stderr is None or self._proc.stderr.closed:
            return ""
        stderr_fd = self._proc.stderr.fileno()
        chunks = bytearray()
        deadline = time.monotonic() + 0.2
        with selectors.DefaultSelector() as selector:
            selector.register(stderr_fd, selectors.EVENT_READ)
            while len(chunks) < MAX_IPC_STDERR_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                if not selector.select(timeout=remaining):
                    break
                data = os.read(stderr_fd, MAX_IPC_STDERR_BYTES - len(chunks))
                if not data:
                    break
                chunks.extend(data)
        return chunks.decode("utf-8", errors="replace").strip()

    def _read_ipc_line(self) -> str:
        assert self._proc is not None and self._proc.stdout is not None
        nl_idx = self._stdout_buf.find(b"\n")
        if nl_idx != -1:
            line_bytes = bytes(self._stdout_buf[: nl_idx + 1])
            del self._stdout_buf[: nl_idx + 1]
            if len(line_bytes) > MAX_IPC_LINE_BYTES:
                self._kill_proc()
                raise ValueError(
                    f"resposta IPC excedeu o limite máximo de {MAX_IPC_LINE_BYTES} bytes"
                )
            return line_bytes.decode("utf-8")

        if len(self._stdout_buf) >= MAX_IPC_LINE_BYTES:
            self._kill_proc()
            raise ValueError(f"resposta IPC excedeu o limite máximo de {MAX_IPC_LINE_BYTES} bytes")

        stdout_fd = self._proc.stdout.fileno()
        deadline = time.monotonic() + self._step_timeout_s
        with selectors.DefaultSelector() as selector:
            selector.register(stdout_fd, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    self._kill_proc()
                    raise TimeoutError(
                        f"timeout IPC após {self._step_timeout_s:.3f}s aguardando "
                        "arkhe-safety-daemon sim-bridge"
                    )
                events = selector.select(timeout=remaining)
                if not events:
                    self._kill_proc()
                    raise TimeoutError(
                        f"timeout IPC após {self._step_timeout_s:.3f}s aguardando "
                        "arkhe-safety-daemon sim-bridge"
                    )
                max_read = min(4096, (MAX_IPC_LINE_BYTES + 1) - len(self._stdout_buf))
                chunk = os.read(stdout_fd, max_read)
                if not chunk:
                    stderr = self._read_bounded_stderr()
                    raise RuntimeError(
                        f"arkhe-safety-daemon sim-bridge encerrou inesperadamente: {stderr}"
                    )
                self._stdout_buf.extend(chunk)
                nl_idx = self._stdout_buf.find(b"\n")
                if nl_idx != -1:
                    line_bytes = bytes(self._stdout_buf[: nl_idx + 1])
                    del self._stdout_buf[: nl_idx + 1]
                    if len(line_bytes) > MAX_IPC_LINE_BYTES:
                        self._kill_proc()
                        raise ValueError(
                            f"resposta IPC excedeu o limite máximo de {MAX_IPC_LINE_BYTES} bytes"
                        )
                    return line_bytes.decode("utf-8")
                if len(self._stdout_buf) >= MAX_IPC_LINE_BYTES:
                    self._kill_proc()
                    raise ValueError(
                        f"resposta IPC excedeu o limite máximo de {MAX_IPC_LINE_BYTES} bytes"
                    )

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin is not None and not self._proc.stdin.closed:
                self._proc.stdin.close()
            self._proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            self._kill_proc()
        finally:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            self._proc = None
            self._stdout_buf.clear()

    def step(self, request: dict[str, Any]) -> dict[str, Any]:
        """Envia um `SimTickRequest` e aguarda o `SimTickResponse` correspondente."""
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("SafetyDaemonBridge não foi iniciado via context manager")
        payload = (json.dumps(request, separators=(",", ":"), allow_nan=False) + "\n").encode(
            "utf-8"
        )
        try:
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()
        except BrokenPipeError as exc:
            stderr = self._read_bounded_stderr()
            raise RuntimeError(
                f"arkhe-safety-daemon sim-bridge encerrou inesperadamente: {stderr}"
            ) from exc
        line = self._read_ipc_line()
        return parse_strict_json_object(line)


class MujocoHilRunner:
    """Executa simulação física 33-DOF em MuJoCo (1 kHz) acoplada ao `SafetyPlane33Dof`."""

    def __init__(
        self,
        mjcf_path: Path = DEFAULT_MJCF_PATH,
        daemon_bin: Path | None = None,
        limits: SafetyLimitsConfig | None = None,
    ) -> None:
        self.mjcf_path = Path(mjcf_path)
        if not self.mjcf_path.is_file():
            raise FileNotFoundError(f"modelo MJCF não encontrado: {self.mjcf_path}")
        self.daemon_bin = resolve_safety_daemon_binary(daemon_bin)
        self.limits = limits or SafetyLimitsConfig()

    def _load_and_validate_model(
        self, perturbation: PerturbationConfig
    ) -> tuple[Any, Any, list[tuple[int, int]]]:
        mj = _require_mujoco()
        model = mj.MjModel.from_xml_path(str(self.mjcf_path))
        if model.nu != DOF_COUNT:
            raise ValueError(
                f"modelo MJCF deve declarar exatamente {DOF_COUNT} atuadores, encontrado {model.nu}"
            )

        joint_addresses: list[tuple[int, int]] = []
        for idx, expected_joint in enumerate(CANONICAL_JOINT_IDS):
            act_name = mj.mj_id2name(model, mj.mjtObj.mjOBJ_ACTUATOR, idx)
            joint_id = int(model.actuator_trnid[idx, 0])
            joint_name = mj.mj_id2name(model, mj.mjtObj.mjOBJ_JOINT, joint_id)
            if act_name != expected_joint or joint_name != expected_joint:
                raise ValueError(
                    f"atuador/junta divergente no índice {idx}: esperado '{expected_joint}', "
                    f"encontrado atuador='{act_name}', junta='{joint_name}'"
                )
            qpos_adr = int(model.jnt_qposadr[joint_id])
            dof_adr = int(model.jnt_dofadr[joint_id])
            joint_addresses.append((qpos_adr, dof_adr))

        if perturbation.mass_scale <= 0.0:
            raise ValueError("mass_scale deve ser > 0.0")
        if perturbation.friction_scale <= 0.0:
            raise ValueError("friction_scale deve ser > 0.0")
        if perturbation.latency_ms < 0:
            raise ValueError("latency_ms deve ser >= 0")

        # Perturbação de massa em todos os corpos dinâmicos (exclui worldbody=0).
        if perturbation.mass_scale != 1.0:
            model.body_mass[1:] *= perturbation.mass_scale
            model.body_inertia[1:] *= perturbation.mass_scale

        # Perturbação de atrito em todos os geoms de contato (solo + pés/segmentos).
        if perturbation.friction_scale != 1.0:
            model.geom_friction[:, 0] *= perturbation.friction_scale

        data = mj.MjData(model)
        mj.mj_forward(model, data)
        return model, data, joint_addresses

    def run(
        self,
        scenario_name: str,
        num_ticks: int,
        perturbation: PerturbationConfig | None = None,
        record_ticks: bool = True,
    ) -> HilScenarioReport:
        """Executa `num_ticks` passos de 1 kHz em malha fechada com o safety daemon."""
        if num_ticks <= 0:
            raise ValueError("num_ticks deve ser > 0")
        mj = _require_mujoco()
        pert = perturbation or PerturbationConfig()
        model, data, joint_addresses = self._load_and_validate_model(pert)

        # Fila FIFO para simular latência de transporte/controle em ticks de 1 ms.
        zero_frame = [
            {
                "joint_index": i,
                "torque_nm": 0.0,
                "velocity_radps": 0.0,
                "position_rad": 0.0,
            }
            for i in range(DOF_COUNT)
        ]
        latency_queue: deque[list[dict[str, Any]]] = deque(
            [zero_frame for _ in range(pert.latency_ms)]
        )

        observed_stages: list[str] = []
        tick_records: list[TickTelemetry] = []
        total_clamped_joints = 0
        max_commanded_torque = 0.0
        max_applied_torque = 0.0
        estop_triggered = False
        de_energized_latched = False
        final_rejection_code: str | None = None

        kp = 35.0
        kd = 2.5

        with SafetyDaemonBridge(self.daemon_bin, self.limits) as bridge:
            for tick in range(num_ticks):
                raw_commands: list[dict[str, Any]] = []
                tick_max_cmd = 0.0

                for idx, (qpos_adr, dof_adr) in enumerate(joint_addresses):
                    pos = float(data.qpos[qpos_adr])
                    vel = float(data.qvel[dof_adr])
                    if (
                        pert.over_torque_command_nm is not None
                        and tick >= pert.over_torque_start_tick
                    ):
                        cmd_torque = float(pert.over_torque_command_nm)
                    else:
                        cmd_torque = -kp * pos - kd * vel
                    tick_max_cmd = max(tick_max_cmd, abs(cmd_torque))
                    raw_commands.append(
                        {
                            "joint_index": idx,
                            "torque_nm": cmd_torque,
                            "velocity_radps": vel,
                            "position_rad": pos,
                        }
                    )

                if pert.latency_ms > 0:
                    latency_queue.append(raw_commands)
                    dispatched_commands = latency_queue.popleft()
                else:
                    dispatched_commands = raw_commands

                if (
                    pert.heartbeat_dropout_at_tick is not None
                    and tick >= pert.heartbeat_dropout_at_tick
                ):
                    elapsed_hb_ms = (tick - pert.heartbeat_dropout_at_tick) + pert.latency_ms
                else:
                    elapsed_hb_ms = pert.latency_ms

                hw_estop = (
                    pert.hardware_estop_at_tick is not None and tick >= pert.hardware_estop_at_tick
                )

                req = {
                    "tick": tick,
                    "sim_time_ms": float(data.time * 1000.0),
                    "elapsed_since_heartbeat_ms": int(elapsed_hb_ms),
                    "hardware_estop": hw_estop,
                    "operator_reset": False,
                    "commands": dispatched_commands,
                }
                resp = bridge.step(req)

                applied = resp["applied_commands"]
                if len(applied) != DOF_COUNT:
                    raise RuntimeError(
                        f"SimTickResponse inválido: esperado {DOF_COUNT} juntas, recebido {len(applied)}"
                    )

                tick_max_applied = 0.0
                for idx, joint_resp in enumerate(applied):
                    tau = float(joint_resp["torque_nm"])
                    data.ctrl[idx] = tau
                    tick_max_applied = max(tick_max_applied, abs(tau))

                mj.mj_step(model, data)

                stage = str(resp["watchdog_stage"])
                if not observed_stages or observed_stages[-1] != stage:
                    observed_stages.append(stage)

                total_clamped_joints += int(resp["clamped_count"])
                max_commanded_torque = max(max_commanded_torque, tick_max_cmd)
                max_applied_torque = max(max_applied_torque, tick_max_applied)
                estop_triggered = estop_triggered or bool(resp["estop_active"])
                de_energized_latched = de_energized_latched or bool(resp["de_energized_latched"])
                final_rejection_code = resp.get("rejection_code")

                pelvis_z = float(data.qpos[2])
                if record_ticks:
                    tick_records.append(
                        TickTelemetry(
                            tick=tick,
                            sim_time_ms=float(data.time * 1000.0),
                            elapsed_since_heartbeat_ms=int(elapsed_hb_ms),
                            ok=bool(resp["ok"]),
                            watchdog_stage=stage,
                            estop_active=bool(resp["estop_active"]),
                            de_energized_latched=bool(resp["de_energized_latched"]),
                            clamped_count=int(resp["clamped_count"]),
                            rejection_code=final_rejection_code,
                            max_commanded_torque_nm=tick_max_cmd,
                            max_applied_torque_nm=tick_max_applied,
                            pelvis_height_m=pelvis_z,
                        )
                    )

        floor_id = mj.mj_name2id(model, mj.mjtObj.mjOBJ_GEOM, "floor")
        floor_friction = float(model.geom_friction[floor_id, 0]) if floor_id >= 0 else 0.0
        total_mass = float(model.body_mass[1:].sum())

        return HilScenarioReport(
            scenario=scenario_name,
            ticks_executed=num_ticks,
            timestep_s=float(model.opt.timestep),
            mass_scale=pert.mass_scale,
            friction_scale=pert.friction_scale,
            latency_ms=pert.latency_ms,
            total_mass_kg=total_mass,
            floor_sliding_friction=floor_friction,
            total_clamped_joints=total_clamped_joints,
            max_commanded_torque_nm=max_commanded_torque,
            max_applied_torque_nm=max_applied_torque,
            observed_watchdog_stages=observed_stages,
            estop_triggered=estop_triggered,
            de_energized_latched=de_energized_latched,
            final_rejection_code=final_rejection_code,
            final_pelvis_height_m=float(data.qpos[2]),
            ticks=tick_records,
        )


def run_scenario_suite(
    mjcf_path: Path = DEFAULT_MJCF_PATH,
    daemon_bin: Path | None = None,
    limits: SafetyLimitsConfig | None = None,
) -> dict[str, HilScenarioReport]:
    """Executa a suíte padrão de cenários físicos Sim-to-Real em malha fechada."""
    runner = MujocoHilRunner(mjcf_path=mjcf_path, daemon_bin=daemon_bin, limits=limits)
    return {
        "nominal_standing": runner.run(
            "nominal_standing",
            num_ticks=100,
            perturbation=PerturbationConfig(),
        ),
        "mass_and_friction_perturbation": runner.run(
            "mass_and_friction_perturbation",
            num_ticks=100,
            perturbation=PerturbationConfig(mass_scale=1.3, friction_scale=0.4),
        ),
        "latency_and_watchdog_escalation": runner.run(
            "latency_and_watchdog_escalation",
            num_ticks=2050,
            perturbation=PerturbationConfig(
                latency_ms=4,
                heartbeat_dropout_at_tick=10,
                over_torque_command_nm=120.0,
                over_torque_start_tick=0,
            ),
            record_ticks=False,
        ),
        "over_torque_clamp_and_estop": runner.run(
            "over_torque_clamp_and_estop",
            num_ticks=60,
            perturbation=PerturbationConfig(
                over_torque_command_nm=250.0,
                over_torque_start_tick=0,
                hardware_estop_at_tick=30,
            ),
        ),
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Runner HIL MuJoCo 33-DOF acoplado ao arkhe-safety-daemon sim-bridge (1 kHz)."
    )
    parser.add_argument("--mjcf", type=Path, default=DEFAULT_MJCF_PATH)
    parser.add_argument("--daemon-bin", type=Path, default=None)
    parser.add_argument(
        "--scenario",
        choices=[
            "all",
            "nominal_standing",
            "mass_and_friction_perturbation",
            "latency_and_watchdog_escalation",
            "over_torque_clamp_and_estop",
            "custom",
        ],
        default="all",
    )
    parser.add_argument("--ticks", type=int, default=100)
    parser.add_argument("--mass-scale", type=float, default=1.0)
    parser.add_argument("--friction-scale", type=float, default=1.0)
    parser.add_argument("--latency-ms", type=int, default=0)
    parser.add_argument("--max-torque-nm", type=float, default=60.0)
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    limits = SafetyLimitsConfig(max_torque_nm=args.max_torque_nm)

    if args.scenario == "all":
        reports = run_scenario_suite(
            mjcf_path=args.mjcf,
            daemon_bin=args.daemon_bin,
            limits=limits,
        )
        summary = {name: rep.to_summary_dict() for name, rep in reports.items()}
    elif args.scenario == "custom":
        runner = MujocoHilRunner(
            mjcf_path=args.mjcf,
            daemon_bin=args.daemon_bin,
            limits=limits,
        )
        rep = runner.run(
            "custom",
            num_ticks=args.ticks,
            perturbation=PerturbationConfig(
                mass_scale=args.mass_scale,
                friction_scale=args.friction_scale,
                latency_ms=args.latency_ms,
            ),
            record_ticks=False,
        )
        summary = {"custom": rep.to_summary_dict()}
    else:
        reports = run_scenario_suite(
            mjcf_path=args.mjcf,
            daemon_bin=args.daemon_bin,
            limits=limits,
        )
        summary = {args.scenario: reports[args.scenario].to_summary_dict()}

    if args.as_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        for name, item in summary.items():
            print(
                f"[{name}] ticks={item['ticks_executed']} "
                f"max_applied_torque_nm={item['max_applied_torque_nm']:.2f} "
                f"stages={item['observed_watchdog_stages']} "
                f"estop={item['estop_triggered']}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
