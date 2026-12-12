"""Incorporação motora de 33 DOF via ponte sem bloqueio para o mestre EtherCAT
em Rust (`arkhe-ethercat-bus`) e canais sensoriais auxiliares.

O código Python nunca abre sockets brutos de rede: toda comunicação com o
barramento EtherCAT ocorre exclusivamente por buffers sem bloqueio da biblioteca
nativa `arkhe-python-bridge` (`ctypes`), com fallback determinístico em memória
para ambientes Python puros sem artefato nativo compilado.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path

import numpy as np

UPPER_DOF_COUNT = 18
LOWER_DOF_COUNT = 15
DOF_COUNT = UPPER_DOF_COUNT + LOWER_DOF_COUNT

JOINT_NAMES: tuple[str, ...] = (
    # Grupo superior — 18 DOF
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
    # Grupo inferior — 15 DOF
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


def sensory_energy(modalities: dict | None) -> float:
    if not modalities:
        return 0.0
    pieces = []
    for value in modalities.values():
        array = np.asarray(value, dtype=float).ravel()
        if array.size:
            pieces.append(float(np.mean(np.abs(array))))
    if not pieces:
        return 0.0
    return float(np.mean(pieces))


def _discover_bridge_library(explicit_path: str | Path | None = None) -> Path | None:
    if explicit_path is not None:
        candidate = Path(explicit_path)
        return candidate if candidate.is_file() else None
    env_path = os.environ.get("ARKHE_ETHERCAT_BRIDGE_LIB")
    if env_path:
        candidate = Path(env_path)
        if candidate.is_file():
            return candidate
    if sys.platform.startswith("linux"):
        lib_name = "libarkhe_python_bridge.so"
    elif sys.platform == "darwin":
        lib_name = "libarkhe_python_bridge.dylib"
    else:
        lib_name = "arkhe_python_bridge.dll"

    repo_root = Path(__file__).resolve().parents[3]
    for profile in ("release", "debug"):
        candidate = repo_root / "target" / profile / lib_name
        if candidate.is_file():
            return candidate
    return None


class _RustEtherCatBridge:
    """Wrapper `ctypes` sem bloqueio para a ABI C de `arkhe-python-bridge`."""

    _BUFFER_CAPACITY = 262_144

    def __init__(self, library_path: Path):
        self._lib = ctypes.CDLL(str(library_path))
        self._lib.arkhe_ethercat_session_new.restype = ctypes.c_void_p
        self._lib.arkhe_ethercat_session_free.argtypes = [ctypes.c_void_p]
        self._lib.arkhe_ethercat_authorize_dev.argtypes = [ctypes.c_void_p]
        self._lib.arkhe_ethercat_authorize_dev.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_step_action_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_step_action_json.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_inject_cable_break.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_inject_cable_break.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_repair_cable.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_repair_cable.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_trigger_preempt_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_trigger_preempt_json.restype = ctypes.c_int32

        self._handle = self._lib.arkhe_ethercat_session_new()
        if not self._handle:
            raise RuntimeError("falha ao inicializar sessão EtherCAT nativa")
        self._buf = ctypes.create_string_buffer(self._BUFFER_CAPACITY)
        rc = self._lib.arkhe_ethercat_authorize_dev(self._handle)
        if rc != 0:
            self.close()
            raise RuntimeError(f"falha na concessão mediada da arkhe-barrier (código {rc})")

    def step_action(self, action: str) -> dict:
        encoded = action.encode("utf-8")
        written = self._lib.arkhe_ethercat_step_action_json(
            self._handle,
            encoded,
            len(encoded),
            self._buf,
            self._BUFFER_CAPACITY,
        )
        if written < 0:
            raise RuntimeError(f"erro no ciclo PDO da ponte EtherCAT (código {written})")
        return json.loads(self._buf.raw[:written].decode("utf-8"))

    def inject_cable_break(self, segment: int) -> None:
        rc = self._lib.arkhe_ethercat_inject_cable_break(self._handle, int(segment))
        if rc != 0:
            raise RuntimeError(f"falha ao injetar quebra de cabo (código {rc})")

    def repair_cable(self, segment: int) -> None:
        rc = self._lib.arkhe_ethercat_repair_cable(self._handle, int(segment))
        if rc != 0:
            raise RuntimeError(f"falha ao reparar cabo (código {rc})")

    def trigger_preemption(self) -> dict:
        written = self._lib.arkhe_ethercat_trigger_preempt_json(
            self._handle,
            self._buf,
            self._BUFFER_CAPACITY,
        )
        if written < 0:
            raise RuntimeError(f"falha ao preemptar barramento EtherCAT (código {written})")
        return json.loads(self._buf.raw[:written].decode("utf-8"))

    def close(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle:
            self._lib.arkhe_ethercat_session_free(handle)
            self._handle = None

    def __del__(self) -> None:
        self.close()


class _InMemory33DofFallback:
    """Fallback em memória sem sockets caso a biblioteca nativa ainda não esteja compilada."""

    def __init__(self) -> None:
        self._cycle_seq = 0
        self._broken_segments: set[int] = set()
        self._energized = True
        self._barrier_permitted = True
        self._positions = [0.0] * DOF_COUNT
        self._velocities = [0.0] * DOF_COUNT
        self._torques = [0.0] * DOF_COUNT
        self._temperatures = [29.0] * DOF_COUNT

    def step_action(self, action: str) -> dict:
        self._cycle_seq += 1
        if self._energized and self._barrier_permitted:
            delta = 0.01 if action in ("SCALE_UP_RESOURCES", "OPTIMIZE_CONGESTION") else 0.0
            for idx in range(DOF_COUNT):
                self._positions[idx] = float(np.clip(self._positions[idx] + delta, -0.7, 0.7))
                self._velocities[idx] = delta * 10.0
                self._torques[idx] = delta * 5.0
        state_name = "OperationEnabled" if self._energized else "QuickStopActive"
        degraded = len(self._broken_segments) == 1
        return {
            "cycle_seq": self._cycle_seq,
            "upper_dof_count": UPPER_DOF_COUNT,
            "lower_dof_count": LOWER_DOF_COUNT,
            "energized": self._energized,
            "barrier_permitted": self._barrier_permitted,
            "ring": {
                "cycle_seq": self._cycle_seq,
                "primary_wkc": 99 if not degraded else 54,
                "secondary_wkc": 99 if not degraded else 45,
                "reconciled_wkc": 99,
                "expected_wkc": 99,
                "health": "Healthy" if not degraded else {"DegradedSingleBreak": {"primary_wkc": 54, "secondary_wkc": 45}},
                "bidirectional_active": degraded,
                "dc_offset_ns": 850,
            },
            "last_cycle_duration_ns": 15_000,
            "max_jitter_ns": 15_000,
            "joints": [
                {
                    "joint": JOINT_NAMES[idx],
                    "state": state_name,
                    "position_rad": self._positions[idx],
                    "velocity_rad_s": self._velocities[idx],
                    "torque_nm": self._torques[idx],
                    "temperature_c": self._temperatures[idx],
                    "error_code": 0,
                }
                for idx in range(DOF_COUNT)
            ],
            "fault_events_recorded": 1 if degraded else 0,
            "pending_reconciliations": 0 if self._energized else 1,
        }

    def inject_cable_break(self, segment: int) -> None:
        self._broken_segments.add(int(segment))

    def repair_cable(self, segment: int) -> None:
        self._broken_segments.discard(int(segment))

    def trigger_preemption(self) -> dict:
        self._energized = False
        self._barrier_permitted = False
        for idx in range(DOF_COUNT):
            self._velocities[idx] = 0.0
            self._torques[idx] = 0.0
        return {
            "status": "PreemptedUncertain",
            "requires_reconciliation": True,
            "all_drives_safe": True,
            "target_id": "python-runtime-preempt",
            "reason": "preempção acionada no fallback em memória",
        }


class SimulatedBody:
    """Corpo simulado legado de 4 métricas de servidor (preservado para compatibilidade)."""

    def apply(self, telemetry: dict, action: str) -> dict:
        cpu = float(telemetry.get("cpu_usage", 0.0))
        latency = float(telemetry.get("network_latency", 0.0))
        connections = float(telemetry.get("active_connections", 0.0))
        memory = float(telemetry.get("memory_usage", 0.0))
        if action == "TRIGGER_AGRESSIVE_PURGE":
            memory *= 0.55
            cpu *= 0.90
        elif action == "SCALE_UP_RESOURCES":
            cpu *= 0.65
            latency *= 0.75
        elif action == "SHED_LIGHT_LOAD":
            connections *= 0.50
            latency *= 0.70
            cpu *= 0.80
        elif action == "OPTIMIZE_CONGESTION":
            latency *= 0.85
            connections *= 0.90
        next_state = {
            "cpu_usage": float(np.clip(cpu, 0.0, 100.0)),
            "network_latency": float(np.clip(latency, 0.0, 500.0)),
            "active_connections": float(np.clip(connections, 0.0, 1000.0)),
            "memory_usage": float(np.clip(memory, 0.0, 100.0)),
        }
        return next_state


class EtherCatHumanoidBody:
    """Incorporação humanóide de 33 DOF (18 superiores + 15 inferiores) acoplada
    ao mestre EtherCAT em Rust por buffers sem bloqueio.

    Substitui `SimulatedBody` no `AgenticCognitiveCycle` fornecendo telemetria
    articular real de 33 DOF, monitoramento de anel redundante e preempção via
    `arkhe-barrier`, preservando a projeção de 4 canais exigida pelo ciclo cognitivo.
    """

    def __init__(self, library_path: str | Path | None = None):
        self._legacy_projection = SimulatedBody()
        discovered = _discover_bridge_library(library_path)
        if discovered is not None:
            self._bridge: _RustEtherCatBridge | _InMemory33DofFallback = _RustEtherCatBridge(
                discovered
            )
            self.backend = "rust-ethercat-bridge"
        else:
            self._bridge = _InMemory33DofFallback()
            self.backend = "in-memory-fallback"
        self.last_snapshot: dict | None = None

    def apply(self, telemetry: dict, action: str) -> dict:
        snapshot = self._bridge.step_action(action or "")
        snapshot["backend"] = self.backend
        self.last_snapshot = snapshot

        projected = self._legacy_projection.apply(telemetry, action)
        projected["ethercat_33dof"] = snapshot
        return projected

    def inject_cable_break(self, segment: int) -> None:
        """Injeta ruptura física de cabo no anel simulado (`0..=33`)."""
        self._bridge.inject_cable_break(segment)

    def repair_cable(self, segment: int) -> None:
        """Restaura um segmento de cabo previamente rompido no anel simulado."""
        self._bridge.repair_cable(segment)

    def trigger_barrier_preemption(self) -> dict:
        """Aciona parada segura (Quick Stop) via `arkhe-barrier` com status `PreemptedUncertain`."""
        return self._bridge.trigger_preemption()
