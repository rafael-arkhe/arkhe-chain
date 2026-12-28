"""Contratos, payloads ACAL e protocolo ablatável do `SelfModel`."""

from __future__ import annotations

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
    "SelfModelStateSnapshot",
]
