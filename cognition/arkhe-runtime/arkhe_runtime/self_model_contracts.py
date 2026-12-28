"""Contratos, validadores estritos de tipo e payloads ACAL do `SelfModel`."""

from __future__ import annotations

import copy
import math
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, NotRequired, Protocol, TypedDict, runtime_checkable

ACAL_PROVENANCE_IN_MEMORY_SIMULATION = "in_memory_simulation"
ACAL_CONTROL_TRANSITIONS = ("Idle", "Acquire", "Maintain", "Shift", "Contested")
_VALID_ACAL_CONTROL_TRANSITIONS: frozenset[str] = frozenset(ACAL_CONTROL_TRANSITIONS)
ACAL_CONTROL_TRANSITIONS_SET: frozenset[str] = _VALID_ACAL_CONTROL_TRANSITIONS
ACAL_MODELING_SCOPES = ("ProcessDynamics", "StaticParametersOnly")

# Limiar de ruído derivado em simulação (τ: DERIVADO), alinhado a `gwt_hot.rs`.
DERIVED_NOISE_THRESHOLD = 0.177479194022
# Limite padrão da trilha longitudinal imutável de snapshots/deriva no SelfModel.
DEFAULT_SELF_MODEL_HISTORY_LIMIT = 128


@dataclass(frozen=True)
class SelfModelHistoryEntry:
    """Entrada imutável da trilha longitudinal de snapshots/deriva do SelfModel."""

    run_index: int
    step_index: int
    modeling_scope: str
    calibration_confidence_bps: int | None
    observed_domain_count: int
    state_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "calibration_confidence_bps": self.calibration_confidence_bps,
            "modeling_scope": self.modeling_scope,
            "observed_domain_count": self.observed_domain_count,
            "run_index": self.run_index,
            "state_digest": self.state_digest,
            "step_index": self.step_index,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SelfModelHistoryEntry:
        if not isinstance(data, dict):
            raise ValueError("SelfModelHistoryEntry requer dicionário JSON válido")
        raw_run = data.get("run_index")
        raw_step = data.get("step_index")
        raw_scope = data.get("modeling_scope")
        raw_conf = data.get("calibration_confidence_bps")
        raw_domains = data.get("observed_domain_count")
        raw_digest = data.get("state_digest")

        if isinstance(raw_run, bool) or not isinstance(raw_run, int) or raw_run < 0:
            raise ValueError("SelfModelHistoryEntry.run_index deve ser inteiro >= 0")
        if isinstance(raw_step, bool) or not isinstance(raw_step, int) or raw_step < 0:
            raise ValueError("SelfModelHistoryEntry.step_index deve ser inteiro >= 0")
        if not isinstance(raw_scope, str) or raw_scope not in ACAL_MODELING_SCOPES:
            raise ValueError(f"SelfModelHistoryEntry.modeling_scope inválido: {raw_scope!r}")
        if raw_conf is not None and (
            isinstance(raw_conf, bool)
            or not isinstance(raw_conf, int)
            or not (0 <= raw_conf <= 10_000)
        ):
            raise ValueError(
                "SelfModelHistoryEntry.calibration_confidence_bps deve ser None ou inteiro em [0, 10000]"
            )
        if isinstance(raw_domains, bool) or not isinstance(raw_domains, int) or raw_domains < 0:
            raise ValueError("SelfModelHistoryEntry.observed_domain_count deve ser inteiro >= 0")
        if (
            not isinstance(raw_digest, str)
            or len(raw_digest) != 64
            or not all(c in "0123456789abcdef" for c in raw_digest)
        ):
            raise ValueError("SelfModelHistoryEntry.state_digest deve ter 64 hex minúsculos")

        return cls(
            run_index=raw_run,
            step_index=raw_step,
            modeling_scope=raw_scope,
            calibration_confidence_bps=raw_conf,
            observed_domain_count=raw_domains,
            state_digest=raw_digest,
        )


def _validate_strict_bool(data: Mapping[str, Any], key: str, default: bool) -> bool:
    if key not in data:
        return default
    raw = data[key]
    if not isinstance(raw, bool):
        raise ValueError(
            f"SelfModelSnapshot.{key} deve ser bool estrito, recebido {type(raw).__name__}"
        )
    return raw


def _validate_strict_int(
    data: Mapping[str, Any],
    key: str,
    default: int,
    *,
    min_value: int = 0,
    max_value: int | None = None,
) -> int:
    raw = data.get(key, default) if key in data else default
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < min_value:
        raise ValueError(f"SelfModelSnapshot.{key} deve ser inteiro >= {min_value}")
    if max_value is not None and raw > max_value:
        raise ValueError(f"SelfModelSnapshot.{key} deve ser inteiro em [{min_value}, {max_value}]")
    return raw


def _validate_optional_int(
    data: Mapping[str, Any],
    key: str,
    *,
    min_value: int = 0,
    max_value: int | None = None,
) -> int | None:
    if key not in data or data[key] is None:
        return None
    raw = data[key]
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < min_value:
        raise ValueError(f"SelfModelSnapshot.{key} deve ser None ou inteiro >= {min_value}")
    if max_value is not None and raw > max_value:
        raise ValueError(
            f"SelfModelSnapshot.{key} deve ser None ou inteiro em [{min_value}, {max_value}]"
        )
    return raw


def _validate_strict_float(
    data: Mapping[str, Any],
    key: str,
    default: float,
    *,
    min_value: float | None = None,
    strictly_positive: bool = False,
    max_value: float | None = None,
) -> float:
    raw = data[key] if key in data else default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"SelfModelSnapshot.{key} deve ser número finito")
    try:
        val = float(raw)
    except OverflowError as exc:
        raise ValueError(f"SelfModelSnapshot.{key} excede limite finito de float") from exc
    if not math.isfinite(val):
        raise ValueError(f"SelfModelSnapshot.{key} deve ser número finito")
    if strictly_positive and val <= 0.0:
        raise ValueError(f"SelfModelSnapshot.{key} deve ser finito e > 0.0")
    if min_value is not None and val < min_value:
        raise ValueError(f"SelfModelSnapshot.{key} deve ser >= {min_value}")
    if max_value is not None and val > max_value:
        raise ValueError(f"SelfModelSnapshot.{key} deve ser <= {max_value}")
    return val


def _validate_optional_str(data: Mapping[str, Any], key: str) -> str | None:
    if key not in data or data[key] is None:
        return None
    raw = data[key]
    if not isinstance(raw, str):
        raise ValueError(f"SelfModelSnapshot.{key} deve ser None ou string")
    return raw


def _validate_optional_dict(data: Mapping[str, Any], key: str) -> dict[str, Any] | None:
    if key not in data or data[key] is None:
        return None
    raw = data[key]
    if not isinstance(raw, Mapping):
        raise ValueError(f"SelfModelSnapshot.{key} deve ser None ou dicionário JSON válido")
    return copy.deepcopy(dict(raw))


@dataclass(frozen=True)
class SelfModelSnapshot:
    """Snapshot imutável e validado (fail-closed) do estado serializável de `SelfModel`."""

    workspace: tuple[dict[str, Any], ...]
    attention_schema_active: bool
    process_self_model_active: bool
    broadcast_active: bool
    metacognition_active: bool
    step_index: int
    updates_processed: int
    tracked_focus_id: str | None
    last_actual_focus_id: str | None
    tracked_competitors: int
    estimated_focus_share_bps: float
    estimated_competition_bps: float
    focus_dwell_steps: int
    focus_transitions_tracked: int
    estimated_transition: str
    last_process_confidence_bps: int | None
    noise_threshold: float
    unregulated_noise_drift: float
    last_effective_noise: float
    monitored_events: int
    access_markers_emitted: int
    last_observation: AcalProcessObservationPayload | None
    last_broadcast_event: AcalBroadcastEventPayload | None
    last_task_domain_id: str | None
    last_task_schema_digest: str | None
    observed_task_schemas: Mapping[str, str]
    run_index: int
    max_history_entries: int
    longitudinal_history: tuple[SelfModelHistoryEntry, ...]
    self_modification_history: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "workspace": [copy.deepcopy(item) for item in self.workspace],
            "attention_schema_active": self.attention_schema_active,
            "process_self_model_active": self.process_self_model_active,
            "broadcast_active": self.broadcast_active,
            "metacognition_active": self.metacognition_active,
            "step_index": int(self.step_index),
            "updates_processed": int(self.updates_processed),
            "tracked_focus_id": self.tracked_focus_id,
            "last_actual_focus_id": self.last_actual_focus_id,
            "tracked_competitors": int(self.tracked_competitors),
            "estimated_focus_share_bps": float(self.estimated_focus_share_bps),
            "estimated_competition_bps": float(self.estimated_competition_bps),
            "focus_dwell_steps": int(self.focus_dwell_steps),
            "focus_transitions_tracked": int(self.focus_transitions_tracked),
            "estimated_transition": self.estimated_transition,
            "last_process_confidence_bps": self.last_process_confidence_bps,
            "noise_threshold": float(self.noise_threshold),
            "unregulated_noise_drift": float(self.unregulated_noise_drift),
            "last_effective_noise": float(self.last_effective_noise),
            "monitored_events": int(self.monitored_events),
            "access_markers_emitted": int(self.access_markers_emitted),
            "last_observation": copy.deepcopy(self.last_observation),
            "last_broadcast_event": copy.deepcopy(self.last_broadcast_event),
            "last_task_domain_id": self.last_task_domain_id,
            "last_task_schema_digest": self.last_task_schema_digest,
            "observed_task_schemas": dict(self.observed_task_schemas),
            "run_index": int(self.run_index),
            "max_history_entries": int(self.max_history_entries),
            "longitudinal_history": [entry.to_dict() for entry in self.longitudinal_history],
            "self_modification_history": [
                copy.deepcopy(item) for item in self.self_modification_history
            ],
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        default_max_history: int = DEFAULT_SELF_MODEL_HISTORY_LIMIT,
    ) -> SelfModelSnapshot:
        if not isinstance(data, Mapping):
            raise ValueError("SelfModelSnapshot requer dicionário JSON válido")
        if (
            isinstance(default_max_history, bool)
            or not isinstance(default_max_history, int)
            or default_max_history < 1
        ):
            raise ValueError("default_max_history deve ser inteiro >= 1")

        raw_workspace = data["workspace"] if "workspace" in data else []
        if not isinstance(raw_workspace, list):
            raise ValueError("SelfModelSnapshot.workspace deve ser uma lista de dicionários")
        validated_workspace: list[dict[str, Any]] = []
        for item in raw_workspace:
            if not isinstance(item, Mapping):
                raise ValueError("SelfModelSnapshot.workspace deve conter apenas dicionários")
            validated_workspace.append(copy.deepcopy(dict(item)))

        attention_schema_active = _validate_strict_bool(data, "attention_schema_active", True)
        process_self_model_active = _validate_strict_bool(data, "process_self_model_active", True)
        broadcast_active = _validate_strict_bool(data, "broadcast_active", True)
        metacognition_active = _validate_strict_bool(data, "metacognition_active", True)

        step_index = _validate_strict_int(data, "step_index", 0, min_value=0)
        updates_processed = _validate_strict_int(data, "updates_processed", 0, min_value=0)
        tracked_focus_id = _validate_optional_str(data, "tracked_focus_id")
        last_actual_focus_id = _validate_optional_str(data, "last_actual_focus_id")
        tracked_competitors = _validate_strict_int(data, "tracked_competitors", 0, min_value=0)

        estimated_focus_share_bps = _validate_strict_float(
            data,
            "estimated_focus_share_bps",
            0.0,
            min_value=0.0,
            max_value=10_000.0,
        )
        estimated_competition_bps = _validate_strict_float(
            data,
            "estimated_competition_bps",
            0.0,
            min_value=0.0,
            max_value=10_000.0,
        )
        focus_dwell_steps = _validate_strict_int(data, "focus_dwell_steps", 0, min_value=0)
        focus_transitions_tracked = _validate_strict_int(
            data, "focus_transitions_tracked", 0, min_value=0
        )

        raw_transition = data["estimated_transition"] if "estimated_transition" in data else "Idle"
        if (
            not isinstance(raw_transition, str)
            or raw_transition not in _VALID_ACAL_CONTROL_TRANSITIONS
        ):
            raise ValueError(f"SelfModelSnapshot.estimated_transition inválido: {raw_transition!r}")

        last_process_confidence_bps = _validate_optional_int(
            data, "last_process_confidence_bps", min_value=0, max_value=10_000
        )
        noise_threshold = _validate_strict_float(
            data,
            "noise_threshold",
            DERIVED_NOISE_THRESHOLD,
            strictly_positive=True,
        )
        unregulated_noise_drift = _validate_strict_float(
            data,
            "unregulated_noise_drift",
            0.0,
            min_value=0.0,
        )
        last_effective_noise = _validate_strict_float(
            data,
            "last_effective_noise",
            0.0,
            min_value=0.0,
        )
        monitored_events = _validate_strict_int(data, "monitored_events", 0, min_value=0)
        access_markers_emitted = _validate_strict_int(
            data, "access_markers_emitted", 0, min_value=0
        )

        last_observation = _validate_optional_dict(data, "last_observation")
        last_broadcast_event = _validate_optional_dict(data, "last_broadcast_event")
        last_task_domain_id = _validate_optional_str(data, "last_task_domain_id")
        last_task_schema_digest = _validate_optional_str(data, "last_task_schema_digest")

        raw_schemas = data["observed_task_schemas"] if "observed_task_schemas" in data else {}
        if not isinstance(raw_schemas, Mapping):
            raise ValueError(
                "SelfModelSnapshot.observed_task_schemas deve ser um dicionário str -> str"
            )
        validated_schemas: dict[str, str] = {}
        for key, value in raw_schemas.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValueError(
                    "SelfModelSnapshot.observed_task_schemas deve conter apenas chaves e valores string"
                )
            validated_schemas[key] = value

        run_index = _validate_strict_int(data, "run_index", 0, min_value=0)
        max_history_entries = _validate_strict_int(
            data, "max_history_entries", default_max_history, min_value=1
        )

        raw_history = data["longitudinal_history"] if "longitudinal_history" in data else []
        if not isinstance(raw_history, list):
            raise ValueError("SelfModelSnapshot.longitudinal_history deve ser uma lista")
        history_window: deque[SelfModelHistoryEntry] = deque(maxlen=max_history_entries)
        for item in raw_history:
            history_window.append(SelfModelHistoryEntry.from_dict(item))
        restored_history = list(history_window)

        raw_self_mod_history = (
            data["self_modification_history"] if "self_modification_history" in data else []
        )
        if not isinstance(raw_self_mod_history, list):
            raise ValueError("SelfModelSnapshot.self_modification_history deve ser uma lista")
        self_mod_window: deque[Mapping[str, Any]] = deque(maxlen=max_history_entries)
        for item in raw_self_mod_history:
            if not isinstance(item, Mapping):
                raise ValueError(
                    "SelfModelSnapshot.self_modification_history deve conter apenas dicionários"
                )
            self_mod_window.append(item)
        validated_self_mod = [copy.deepcopy(dict(item)) for item in self_mod_window]

        return cls(
            workspace=tuple(validated_workspace),
            attention_schema_active=attention_schema_active,
            process_self_model_active=process_self_model_active,
            broadcast_active=broadcast_active,
            metacognition_active=metacognition_active,
            step_index=step_index,
            updates_processed=updates_processed,
            tracked_focus_id=tracked_focus_id,
            last_actual_focus_id=last_actual_focus_id,
            tracked_competitors=tracked_competitors,
            estimated_focus_share_bps=estimated_focus_share_bps,
            estimated_competition_bps=estimated_competition_bps,
            focus_dwell_steps=focus_dwell_steps,
            focus_transitions_tracked=focus_transitions_tracked,
            estimated_transition=raw_transition,
            last_process_confidence_bps=last_process_confidence_bps,
            noise_threshold=noise_threshold,
            unregulated_noise_drift=unregulated_noise_drift,
            last_effective_noise=last_effective_noise,
            monitored_events=monitored_events,
            access_markers_emitted=access_markers_emitted,
            last_observation=last_observation,  # type: ignore[arg-type]
            last_broadcast_event=last_broadcast_event,  # type: ignore[arg-type]
            last_task_domain_id=last_task_domain_id,
            last_task_schema_digest=last_task_schema_digest,
            observed_task_schemas=MappingProxyType(validated_schemas),
            run_index=run_index,
            max_history_entries=max_history_entries,
            longitudinal_history=tuple(restored_history),
            self_modification_history=tuple(validated_self_mod),
        )


class AcalCompetingSignalPayload(TypedDict):
    signal_id: str
    label: str
    salience_bps: int
    noise_level: float


class AcalProcessObservationPayload(TypedDict):
    step_index: int
    competing_signals: list[AcalCompetingSignalPayload]
    attended_focus_id: str
    actual_focus_share_bps: int
    actual_competition_bps: int
    actual_transition: str
    first_order_task_succeeded: bool


class AcalSelfReportPayload(TypedDict):
    modeling_scope: str
    reported_focus_id: str | None
    reported_focus_share_bps: int
    reported_competition_bps: int
    reported_transition: str
    process_confidence_bps: int | None
    schema_active: bool
    process_model_active: bool
    reported_dwell_steps: int


class AcalBroadcastEventPayload(TypedDict):
    broadcast_id: str
    source_module: str
    salience_bps: int
    noise_level: float
    effective_noise: float
    calibrated_confidence_bps: int | None
    broadcast_active: bool
    metacognition_active: bool


class AcalTelemetryPayload(TypedDict):
    schema_version: str
    provenance: str
    attestation_digest: NotRequired[str]
    tau_status: str
    modeling_scope: str
    observation: AcalProcessObservationPayload
    self_report: AcalSelfReportPayload
    broadcast_event: AcalBroadcastEventPayload
    focus_dwell_steps: int
    focus_transitions_tracked: int


class SelfModelStateSnapshot(TypedDict, total=False):
    """Contrato serializado de snapshot aceito por `SelfModel.restore_state`."""

    workspace: list[Any]
    attention_schema_active: bool
    process_self_model_active: bool
    broadcast_active: bool
    metacognition_active: bool
    step_index: int
    updates_processed: int
    tracked_focus_id: str | None
    last_actual_focus_id: str | None
    tracked_competitors: int
    estimated_focus_share_bps: float
    estimated_competition_bps: float
    focus_dwell_steps: int
    focus_transitions_tracked: int
    estimated_transition: str
    last_process_confidence_bps: int | None
    noise_threshold: float
    unregulated_noise_drift: float
    last_effective_noise: float
    monitored_events: int
    access_markers_emitted: int
    last_observation: AcalProcessObservationPayload | None
    last_broadcast_event: AcalBroadcastEventPayload | None
    last_task_domain_id: str | None
    last_task_schema_digest: str | None
    observed_task_schemas: dict[str, str]
    run_index: int
    max_history_entries: int
    longitudinal_history: list[dict[str, Any]]
    self_modification_history: list[dict[str, Any]]


@runtime_checkable
class AblatableAcalSelfModel(Protocol):
    """Contrato Python ablatável de rastreamento de processos AST + GWT/HOT (protocolo ACAL)."""

    def broadcast(self, items: list[dict]) -> dict: ...

    def metacognitive_self_report(self) -> AcalSelfReportPayload: ...

    def export_acal_telemetry(
        self,
        *,
        tau_status: str = "DERIVADO",
        provenance: str = ACAL_PROVENANCE_IN_MEMORY_SIMULATION,
        attestation_digest: str | None = None,
    ) -> AcalTelemetryPayload: ...

    def lesion_metacognition(self) -> dict: ...

    def lesion_broadcast(self) -> dict: ...

    def lesion_attention_schema(self) -> dict: ...

    def lesion_process_self_model(self) -> dict: ...


__all__ = [
    "ACAL_CONTROL_TRANSITIONS",
    "ACAL_CONTROL_TRANSITIONS_SET",
    "ACAL_MODELING_SCOPES",
    "ACAL_PROVENANCE_IN_MEMORY_SIMULATION",
    "DEFAULT_SELF_MODEL_HISTORY_LIMIT",
    "DERIVED_NOISE_THRESHOLD",
    "AblatableAcalSelfModel",
    "AcalBroadcastEventPayload",
    "AcalCompetingSignalPayload",
    "AcalProcessObservationPayload",
    "AcalSelfReportPayload",
    "AcalTelemetryPayload",
    "SelfModelHistoryEntry",
    "SelfModelSnapshot",
    "SelfModelStateSnapshot",
]
