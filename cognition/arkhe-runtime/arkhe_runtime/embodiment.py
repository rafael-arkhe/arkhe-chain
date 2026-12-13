"""Incorporação motora de 33 DOF via ponte nativa IPC fail-closed para o daemon
EtherCAT em Rust (`arkhe-ethercat-daemon` / `arkhe-ethercat-bus`), mapa estruturado
de obstáculos e canais sensoriais auxiliares.

O código Python nunca abre sockets brutos de rede: toda comunicação com o
daemon RT EtherCAT ocorre exclusivamente pela biblioteca nativa `arkhe-python-bridge`
(`ctypes`) sobre o socket Unix restrito (`IpcMediation::RestrictedUnixSocket`).
Quando a biblioteca nativa ou o daemon está indisponível, `EtherCatHumanoidBody`
falha de forma fechada (`EtherCatTransportError`) sem nunca energizar um mock.
Quando o barramento lock-free do `arkhe-perception` publica um snapshot estruturado
de obstáculos (estéreo + YOLOv8), `decode_obstacle_map` preserva distâncias,
azimutes e confianças em vez de reduzir tudo a um escalar simples.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import json
import math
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


@dataclass(frozen=True)
class ObstacleSummary:
    class_id: int
    confidence: float
    distance_m: float
    bearing_rad: float
    width_m: float = 0.0
    height_m: float = 0.0


@dataclass(frozen=True)
class ObstacleMapSnapshot:
    obstacles: tuple[ObstacleSummary, ...]
    nearest_distance_m: float
    vision_stale: bool = False
    captured_at_ns: int = 0


def decode_obstacle_map(modalities: dict | None) -> ObstacleMapSnapshot | None:
    """Decodifica um mapa de obstáculos estruturado publicado pelo tier de visão."""
    if not modalities:
        return None
    raw_map = modalities.get("obstacle_map") or modalities.get("vision_snapshot")
    if not isinstance(raw_map, dict):
        return None
    raw_obstacles = raw_map.get("obstacles") or ()
    count = int(raw_map.get("obstacle_count", len(raw_obstacles)))
    parsed: list[ObstacleSummary] = []
    nearest = float("inf")
    for item in list(raw_obstacles)[:count]:
        if not isinstance(item, dict):
            continue
        dist = float(item.get("distance_m", float("inf")))
        if math.isfinite(dist) and dist < nearest:
            nearest = dist
        parsed.append(
            ObstacleSummary(
                class_id=int(item.get("class_id", 0)),
                confidence=float(item.get("confidence", 0.0)),
                distance_m=dist,
                bearing_rad=float(item.get("bearing_rad", 0.0)),
                width_m=float(item.get("width_m", 0.0)),
                height_m=float(item.get("height_m", 0.0)),
            )
        )
    return ObstacleMapSnapshot(
        obstacles=tuple(parsed),
        nearest_distance_m=nearest,
        vision_stale=bool(raw_map.get("vision_stale", False)),
        captured_at_ns=int(raw_map.get("captured_at_ns", 0)),
    )


def sensory_energy(modalities: dict | None) -> float:
    if not modalities:
        return 0.0
    obstacle_map = decode_obstacle_map(modalities)
    pieces = []
    if obstacle_map is not None and not obstacle_map.vision_stale and obstacle_map.obstacles:
        # Saliência ponderada por proximidade e confiança dos obstáculos estruturados.
        proximity = [
            obs.confidence / max(obs.distance_m, 0.25)
            for obs in obstacle_map.obstacles
            if math.isfinite(obs.distance_m)
        ]
        if proximity:
            pieces.append(float(np.mean(proximity)))
    for key, value in modalities.items():
        if key in ("obstacle_map", "vision_snapshot"):
            continue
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


DEFAULT_ETHERCAT_SOCKET_PATH = "/run/arkhe-broker/ethercat-bridge.sock"


class EtherCatTransportError(RuntimeError):
    """Erro fail-closed quando a ponte nativa ou o daemon RT EtherCAT está indisponível."""


class _RustEtherCatBridge:
    """Wrapper `ctypes` fail-closed para o cliente IPC de `arkhe-python-bridge`.

    Toda comunicação com o daemon RT ocorre via socket Unix restrito dentro da
    biblioteca nativa Rust; o processo Python nunca abre sockets de rede.
    """

    _BUFFER_CAPACITY = 262_144

    def __init__(self, library_path: Path, socket_path: str | Path):
        self._lib = ctypes.CDLL(str(library_path))
        self._lib.arkhe_ethercat_connect.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        self._lib.arkhe_ethercat_connect.restype = ctypes.c_void_p
        self._lib.arkhe_ethercat_session_free.argtypes = [ctypes.c_void_p]
        self._lib.arkhe_ethercat_authorize_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_authorize_json.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_step_action_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_step_action_json.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_snapshot_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_snapshot_json.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_trigger_preempt_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        self._lib.arkhe_ethercat_trigger_preempt_json.restype = ctypes.c_int32
        self._lib.arkhe_ethercat_acknowledge_reconciliation.argtypes = [ctypes.c_void_p]
        self._lib.arkhe_ethercat_acknowledge_reconciliation.restype = ctypes.c_int32

        self._has_fault_injection = hasattr(
            self._lib, "arkhe_ethercat_inject_cable_break"
        ) and hasattr(self._lib, "arkhe_ethercat_repair_cable")
        if self._has_fault_injection:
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

        self._socket_path = str(socket_path)
        encoded_path = self._socket_path.encode("utf-8")
        self._handle = self._lib.arkhe_ethercat_connect(encoded_path, len(encoded_path))
        if not self._handle:
            raise EtherCatTransportError(
                f"daemon arkhe-ethercat-daemon inacessível no socket '{self._socket_path}' "
                "(fail-closed: nenhum fallback em memória permitido)"
            )
        self._buf = ctypes.create_string_buffer(self._BUFFER_CAPACITY)

    def authorize(self, payload: dict | str | bytes) -> dict:
        if isinstance(payload, dict):
            encoded = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            encoded = payload.encode("utf-8")
        else:
            encoded = bytes(payload)
        written = self._lib.arkhe_ethercat_authorize_json(
            self._handle,
            encoded,
            len(encoded),
            self._buf,
            self._BUFFER_CAPACITY,
        )
        if written < 0:
            raise EtherCatTransportError(
                f"autorização da arkhe-barrier rejeitada pelo daemon EtherCAT (código {written})"
            )
        return json.loads(self._buf.raw[:written].decode("utf-8"))

    def snapshot(self) -> dict:
        written = self._lib.arkhe_ethercat_snapshot_json(
            self._handle,
            self._buf,
            self._BUFFER_CAPACITY,
        )
        if written < 0:
            raise EtherCatTransportError(
                f"erro ao consultar snapshot do daemon EtherCAT (código {written})"
            )
        return json.loads(self._buf.raw[:written].decode("utf-8"))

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
            raise EtherCatTransportError(
                f"erro no ciclo PDO da ponte EtherCAT (código {written})"
            )
        return json.loads(self._buf.raw[:written].decode("utf-8"))

    def inject_cable_break(self, segment: int) -> None:
        if not self._has_fault_injection:
            raise EtherCatTransportError(
                "injeção de falha de cabo indisponível em build de produção "
                "(recompilar com feature dev-sim)"
            )
        rc = self._lib.arkhe_ethercat_inject_cable_break(self._handle, int(segment))
        if rc != 0:
            raise EtherCatTransportError(f"falha ao injetar quebra de cabo (código {rc})")

    def repair_cable(self, segment: int) -> None:
        if not self._has_fault_injection:
            raise EtherCatTransportError(
                "reparo simulado de cabo indisponível em build de produção "
                "(recompilar com feature dev-sim)"
            )
        rc = self._lib.arkhe_ethercat_repair_cable(self._handle, int(segment))
        if rc != 0:
            raise EtherCatTransportError(f"falha ao reparar cabo (código {rc})")

    def trigger_preemption(self) -> dict:
        written = self._lib.arkhe_ethercat_trigger_preempt_json(
            self._handle,
            self._buf,
            self._BUFFER_CAPACITY,
        )
        if written < 0:
            raise EtherCatTransportError(
                f"falha ao preemptar barramento EtherCAT (código {written})"
            )
        return json.loads(self._buf.raw[:written].decode("utf-8"))

    def acknowledge_reconciliation(self) -> None:
        rc = self._lib.arkhe_ethercat_acknowledge_reconciliation(self._handle)
        if rc != 0:
            raise EtherCatTransportError(
                f"falha ao registrar reconciliação pós-preempção (código {rc})"
            )

    def close(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle:
            self._lib.arkhe_ethercat_session_free(handle)
            self._handle = None

    def __del__(self) -> None:
        self.close()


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
    ao daemon RT `arkhe-ethercat-daemon` via ponte nativa `libarkhe_python_bridge`.

    Falha de forma fechada (`EtherCatTransportError`) sempre que a biblioteca nativa
    ou o socket Unix restrito do daemon estiver indisponível, sem nunca energizar
    um mock silencioso em memória.
    """

    def __init__(
        self,
        library_path: str | Path | None = None,
        socket_path: str | Path | None = None,
        *,
        simulation: bool | None = None,
        authorization_payload: dict | str | bytes | None = None,
    ):
        self._legacy_projection = SimulatedBody()
        discovered = _discover_bridge_library(library_path)
        if discovered is None:
            raise EtherCatTransportError(
                "biblioteca nativa libarkhe_python_bridge não encontrada "
                "(defina ARKHE_ETHERCAT_BRIDGE_LIB ou compile arkhe-python-bridge; "
                "fail-closed sem fallback em memória)"
            )

        resolved_socket = (
            str(socket_path)
            if socket_path is not None
            else os.environ.get("ARKHE_ETHERCAT_SOCKET", DEFAULT_ETHERCAT_SOCKET_PATH)
        )
        if simulation is None:
            simulation_opt_in = os.environ.get(
                "ARKHE_ETHERCAT_SIMULATION", ""
            ).strip().lower() in ("1", "true", "yes")
        else:
            simulation_opt_in = bool(simulation)

        self._bridge = _RustEtherCatBridge(discovered, resolved_socket)
        self.backend = "rust-ethercat-bridge"
        self.socket_path = resolved_socket

        try:
            initial = self._bridge.snapshot()
            transport_mode = initial.get("transport_mode")
            if transport_mode == "InMemorySimulation" and not simulation_opt_in:
                raise EtherCatTransportError(
                    "daemon EtherCAT operando em InMemorySimulation exige opt-in explícito "
                    "(simulation=True ou ARKHE_ETHERCAT_SIMULATION=1)"
                )
            if transport_mode == "EtherCrabHardware" and simulation_opt_in:
                raise EtherCatTransportError(
                    "modo simulation=True é incompatível com daemon em hardware real "
                    "(EtherCrabHardware)"
                )
            self.transport_mode = str(transport_mode or "Unknown")

            auth_source = authorization_payload
            if auth_source is None:
                env_auth = os.environ.get("ARKHE_ETHERCAT_AUTH_JSON", "").strip()
                if env_auth:
                    auth_source = env_auth
            if auth_source is not None:
                initial = self._bridge.authorize(auth_source)
            initial["backend"] = self.backend
            self.last_snapshot: dict | None = initial
        except Exception:
            self._bridge.close()
            raise

    def authorize(self, authorization_payload: dict | str | bytes) -> dict:
        """Envia `BarrierQualification` e `ChannelPolicyBinding` assinados ao daemon."""
        snapshot = self._bridge.authorize(authorization_payload)
        snapshot["backend"] = self.backend
        self.last_snapshot = snapshot
        return snapshot

    def snapshot(self) -> dict:
        """Lê o snapshot atual de telemetria de 33 DOF sem alterar comandos."""
        snap = self._bridge.snapshot()
        snap["backend"] = self.backend
        self.last_snapshot = snap
        return snap

    def apply(self, telemetry: dict, action: str) -> dict:
        snapshot = self._bridge.step_action(action or "")
        snapshot["backend"] = self.backend
        self.last_snapshot = snapshot

        projected = self._legacy_projection.apply(telemetry, action)
        projected["ethercat_33dof"] = snapshot
        return projected

    def inject_cable_break(self, segment: int) -> None:
        """Injeta ruptura física de cabo no anel simulado (`0..=33`, requer `dev-sim`)."""
        self._bridge.inject_cable_break(segment)

    def repair_cable(self, segment: int) -> None:
        """Restaura um segmento de cabo previamente rompido no anel simulado (`dev-sim`)."""
        self._bridge.repair_cable(segment)

    def trigger_barrier_preemption(self) -> dict:
        """Aciona parada segura (Quick Stop) via `arkhe-barrier` com status `PreemptedUncertain`."""
        return self._bridge.trigger_preemption()

    def acknowledge_reconciliation(self) -> None:
        """Registra reconciliação explícita de operador no daemon após preempção."""
        self._bridge.acknowledge_reconciliation()

    def close(self) -> None:
        """Encerra a conexão IPC com o daemon EtherCAT."""
        self._bridge.close()
