"""Incorporação motora de 33 DOF via ponte nativa IPC fail-closed para o daemon
EtherCAT em Rust (`arkhe-ethercat-daemon` / `arkhe-ethercat-bus`), mapa estruturado
de obstáculos e canais sensoriais auxiliares.

O código Python nunca abre sockets brutos de rede: toda comunicação com o
barramento EtherCAT ocorre exclusivamente por buffers sem bloqueio da biblioteca
nativa `arkhe-python-bridge` (`ctypes`). Caso a biblioteca nativa esteja ausente,
`EtherCatHumanoidBody` falha fechado (`RuntimeError`), exigindo opt-in explícito
(`allow_simulation_fallback=True`) para o simulador determinístico em memória.
Quando o barramento lock-free do `arkhe-perception` publica um snapshot estruturado
de obstáculos (estéreo + YOLOv8), `decode_obstacle_map` preserva distâncias,
azimutes e confianças em vez de reduzir tudo a um escalar simples.
"""

from __future__ import annotations

import ctypes
import json
import math
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from arkhe_runtime.experiment_contract import ExperimentContractError, strict_json_loads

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


class ActuationGateError(RuntimeError):
    """Erro fail-closed quando atuação física é tentada sem um ActuationGrant válido."""


@dataclass(frozen=True)
class ActuationGrant:
    """Token de capacidade de uso único emitido após aprovação do ActionGate."""

    action: str
    step_index: int
    receipt_hash: str
    approved: bool = True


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

    def __init__(
        self,
        library_path: Path,
        socket_path: str | Path | None = None,
        *,
        authorization_json: str | bytes | dict | None = None,
    ):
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
        self._authorize_dev_fn = getattr(self._lib, "arkhe_ethercat_authorize_dev", None)
        if self._authorize_dev_fn is not None:
            self._authorize_dev_fn.argtypes = [ctypes.c_void_p]
            self._authorize_dev_fn.restype = ctypes.c_int32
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

        resolved_socket = socket_path or os.environ.get(
            "ARKHE_ETHERCAT_SOCKET", DEFAULT_ETHERCAT_SOCKET_PATH
        )
        self._socket_path = str(resolved_socket)
        encoded_path = self._socket_path.encode("utf-8")
        self._handle = self._lib.arkhe_ethercat_connect(encoded_path, len(encoded_path))
        if not self._handle:
            raise EtherCatTransportError(
                f"daemon arkhe-ethercat-daemon inacessível no socket '{self._socket_path}' "
                "(fail-closed: nenhum fallback em memória permitido)"
            )
        self._buf = ctypes.create_string_buffer(self._BUFFER_CAPACITY)
        if authorization_json is not None:
            try:
                self.authorize_json(authorization_json)
            except Exception:
                self.close()
                raise

    def _decode_ffi_json(self, written: int, *, context: str) -> dict:
        try:
            raw_text = self._buf.raw[:written].decode("utf-8", errors="strict")
            decoded = strict_json_loads(raw_text)
        except (UnicodeDecodeError, ExperimentContractError, ValueError) as exc:
            raise EtherCatTransportError(
                f"FAIL_CLOSED: resposta JSON FFI inválida em {context}: {exc}"
            ) from exc
        if not isinstance(decoded, dict):
            raise EtherCatTransportError(
                f"FAIL_CLOSED: resposta JSON FFI em {context} deve ser objeto JSON, "
                f"recebido {type(decoded).__name__}"
            )
        return decoded

    def authorize_json(self, payload: str | bytes | dict) -> dict:
        if isinstance(payload, dict):
            encoded = json.dumps(payload, allow_nan=False).encode("utf-8")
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
        if written <= 0:
            raise EtherCatTransportError(
                f"falha na concessão mediada da arkhe-barrier (código {written})"
            )
        return self._decode_ffi_json(written, context="authorize_json")

    def authorize(self, payload: str | bytes | dict) -> dict:
        return self.authorize_json(payload)

    def authorize_dev(self) -> None:
        if self._authorize_dev_fn is None:
            raise RuntimeError(
                "biblioteca nativa compilada sem a feature não padrão 'dev-auth'; "
                "forneça uma qualificação assinada via authorize_barrier_json()"
            )
        rc = self._authorize_dev_fn(self._handle)
        if rc != 0:
            raise RuntimeError(
                f"falha na concessão de desenvolvimento da arkhe-barrier (código {rc})"
            )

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
            raise EtherCatTransportError(f"erro no ciclo PDO da ponte EtherCAT (código {written})")
        return self._decode_ffi_json(written, context="step_action")

    def snapshot(self) -> dict:
        written = self._lib.arkhe_ethercat_snapshot_json(
            self._handle,
            self._buf,
            self._BUFFER_CAPACITY,
        )
        if written < 0:
            raise RuntimeError(f"erro ao ler snapshot da ponte EtherCAT (código {written})")
        return self._decode_ffi_json(written, context="snapshot")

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
        return self._decode_ffi_json(written, context="trigger_preemption")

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


class _InMemory33DofFallback:
    """Fallback em memória sem sockets habilitado apenas por opt-in explícito."""

    def __init__(self) -> None:
        self._cycle_seq = 0
        self._broken_segments: set[int] = set()
        self._energized = False
        self._barrier_permitted = False
        self._preempted = False
        self._positions = [0.0] * DOF_COUNT
        self._velocities = [0.0] * DOF_COUNT
        self._torques = [0.0] * DOF_COUNT
        self._temperatures = [29.0] * DOF_COUNT

    def authorize_simulation(self) -> None:
        """Autoriza explicitamente a energização no simulador em memória."""
        self._preempted = False
        self._barrier_permitted = True
        self._energized = True

    def authorize_json(self, payload: str | bytes | dict) -> None:
        raise RuntimeError(
            "fallback em memória não verifica assinaturas criptográficas da arkhe-barrier; "
            "compile arkhe-python-bridge ou use authorize_simulation() em testes"
        )

    def step_action(self, action: str) -> dict:
        self._cycle_seq += 1
        if self._energized and self._barrier_permitted:
            delta = 0.01 if action in ("SCALE_UP_RESOURCES", "OPTIMIZE_CONGESTION") else 0.0
            for idx in range(DOF_COUNT):
                self._positions[idx] = float(np.clip(self._positions[idx] + delta, -0.7, 0.7))
                self._velocities[idx] = delta * 10.0
                self._torques[idx] = delta * 5.0
        if self._energized:
            state_name = "OperationEnabled"
        elif self._preempted:
            state_name = "QuickStopActive"
        else:
            state_name = "SwitchOnDisabled"
        degraded = len(self._broken_segments) == 1
        return {
            "cycle_seq": self._cycle_seq,
            "transport_mode": "simulation",
            "upper_dof_count": UPPER_DOF_COUNT,
            "lower_dof_count": LOWER_DOF_COUNT,
            "energized": self._energized,
            "barrier_permitted": self._barrier_permitted,
            "transport_kind": "in-memory-simulation",
            "hardware_connected": False,
            "ring": {
                "cycle_seq": self._cycle_seq,
                "primary_wkc": 99 if not degraded else 54,
                "secondary_wkc": 99 if not degraded else 45,
                "reconciled_wkc": 99,
                "expected_wkc": 99,
                "health": "Healthy"
                if not degraded
                else {"DegradedSingleBreak": {"primary_wkc": 54, "secondary_wkc": 45}},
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
            "pending_reconciliations": 1 if self._preempted else 0,
        }

    def inject_cable_break(self, segment: int) -> None:
        self._broken_segments.add(int(segment))

    def repair_cable(self, segment: int) -> None:
        self._broken_segments.discard(int(segment))

    def trigger_preemption(self) -> dict:
        self._energized = False
        self._barrier_permitted = False
        self._preempted = True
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

    def close(self) -> None:
        return None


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
        allow_simulation_fallback: bool = False,
        allow_python_fallback: bool = False,
        simulation: bool | None = None,
        authorization_json: str | bytes | dict | None = None,
        authorization_payload: str | bytes | dict | None = None,
        transport: str = "ipc",
        require_actuation_grant: bool = False,
    ):
        self._legacy_projection = SimulatedBody()
        self.transport = transport
        self.require_actuation_grant = bool(require_actuation_grant)
        self._consumed_grants: set[tuple[int, str, str]] = set()
        discovered = _discover_bridge_library(library_path)
        fallback_opted_in = bool(allow_simulation_fallback or allow_python_fallback)
        if discovered is not None:
            if simulation is None:
                simulation_opt_in = os.environ.get(
                    "ARKHE_ETHERCAT_SIMULATION", ""
                ).strip().lower() in ("1", "true", "yes")
            else:
                simulation_opt_in = bool(simulation)

            try:
                self._bridge: _RustEtherCatBridge | _InMemory33DofFallback = _RustEtherCatBridge(
                    discovered,
                    socket_path=socket_path,
                )
            except EtherCatTransportError:
                if fallback_opted_in and socket_path is None:
                    self._bridge = _InMemory33DofFallback()
                    self.backend = "in-memory-fallback"
                    self.transport_mode = "simulation"
                    self.last_snapshot = None
                    return
                raise
            self.backend = "rust-ethercat-bridge"
            self.socket_path = self._bridge._socket_path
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

                auth_source = (
                    authorization_payload
                    if authorization_payload is not None
                    else authorization_json
                )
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
        elif fallback_opted_in:
            self._bridge = _InMemory33DofFallback()
            self.backend = "in-memory-fallback"
            self.transport_mode = "simulation"
            self.last_snapshot = None
        else:
            raise EtherCatTransportError(
                "Biblioteca nativa libarkhe_python_bridge não encontrada (modo fail-closed). "
                "Compile com 'cargo build -p arkhe-python-bridge', defina "
                "ARKHE_ETHERCAT_BRIDGE_LIB ou passe allow_simulation_fallback=True "
                "explicitamente para simulação em memória."
            )

    def authorize(self, authorization_payload: str | bytes | dict) -> dict:
        """Envia `BarrierQualification` e `ChannelPolicyBinding` assinados ao daemon."""
        snapshot = self._bridge.authorize_json(authorization_payload)
        if isinstance(snapshot, dict):
            snapshot["backend"] = self.backend
            self.last_snapshot = snapshot
            return snapshot
        snap = self.snapshot()
        return snap

    def _verify_actuation_grant(self, action: str, grant: ActuationGrant | None) -> None:
        if not self.require_actuation_grant and grant is None:
            return
        if not isinstance(grant, ActuationGrant):
            raise ActuationGateError(
                "FAIL_CLOSED: ActuationGrant obrigatório para atuação em EtherCatHumanoidBody."
            )
        if grant.approved is not True:
            raise ActuationGateError(
                "FAIL_CLOSED: ActuationGrant não aprovado (approved deve ser True)."
            )
        expected_action = action or ""
        if (
            not isinstance(grant.action, str)
            or not grant.action.strip()
            or grant.action != expected_action
        ):
            raise ActuationGateError(
                f"FAIL_CLOSED: ActuationGrant incompatível com a ação solicitada "
                f"(grant={grant.action!r}, action={expected_action!r})."
            )
        if (
            isinstance(grant.step_index, bool)
            or not isinstance(grant.step_index, int)
            or grant.step_index < 0
        ):
            raise ActuationGateError(
                f"FAIL_CLOSED: ActuationGrant com step_index inválido ({grant.step_index!r})."
            )
        if not isinstance(grant.receipt_hash, str):
            raise ActuationGateError("FAIL_CLOSED: ActuationGrant sem receipt_hash válido.")
        normalized_hash = grant.receipt_hash.strip()
        hex_body = (
            normalized_hash[2:] if normalized_hash.startswith(("0x", "0X")) else normalized_hash
        )
        if not normalized_hash or (hex_body and set(hex_body) == {"0"}):
            raise ActuationGateError(
                f"FAIL_CLOSED: ActuationGrant com receipt_hash nulo ou vazio ({grant.receipt_hash!r})."
            )
        token_key = (grant.step_index, grant.action, normalized_hash)
        if token_key in self._consumed_grants:
            raise ActuationGateError(
                "FAIL_CLOSED: ActuationGrant já foi consumido (token de uso único)."
            )
        self._consumed_grants.add(token_key)

    def authorize_barrier_json(self, payload: str | bytes | dict) -> dict:
        """Verifica um payload JSON de `BarrierQualification` e energiza os 33 drives via ponte nativa."""
        return self.authorize(payload)

    def snapshot(self) -> dict:
        """Lê o snapshot atual de telemetria de 33 DOF sem alterar comandos."""
        snap = self._bridge.snapshot()
        snap["backend"] = self.backend
        self.last_snapshot = snap
        return snap

    def authorize_simulation(self) -> None:
        """Autoriza explicitamente a energização quando em modo `allow_simulation_fallback=True`."""
        if not isinstance(self._bridge, _InMemory33DofFallback):
            raise RuntimeError(
                "authorize_simulation() é permitido apenas no fallback explícito em memória; "
                "use authorize_barrier_json() com a ponte nativa"
            )
        self._bridge.authorize_simulation()

    def apply(
        self,
        telemetry: dict,
        action: str,
        *,
        grant: ActuationGrant | None = None,
    ) -> dict:
        self._verify_actuation_grant(action, grant)
        action_str = (action or "").strip()
        if isinstance(self._bridge, _RustEtherCatBridge) and not action_str.startswith("{"):
            snapshot = self._bridge.snapshot()
        else:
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
