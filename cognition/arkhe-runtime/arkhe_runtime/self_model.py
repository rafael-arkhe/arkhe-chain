"""Capability self-model and a small global workspace.

The workspace keeps the few highest-salience items from the current cycle.
The limit list is fixed: the cycle cannot authorize itself, rewrite ethics,
or treat its broadcast as consciousness.
"""

from __future__ import annotations

from typing import Protocol, TypedDict, runtime_checkable

ACAL_IPC_SCHEMA_VERSION = "acal-ipc/v1"
TAU_STATUS_VALUES = (
    "CONFIRMADO",
    "REPORTADO",
    "DERIVADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
)
ACAL_CONTROL_TRANSITIONS = ("Idle", "Acquire", "Maintain", "Shift", "Contested")
ACAL_MODELING_SCOPES = ("ProcessDynamics", "StaticParametersOnly")
ACAL_LESION_MODES = (
    "none",
    "metacognition",
    "broadcast",
    "attention_schema",
    "process_self_model",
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
    tau_status: str
    modeling_scope: str
    observation: AcalProcessObservationPayload
    self_report: AcalSelfReportPayload
    broadcast_event: AcalBroadcastEventPayload
    focus_dwell_steps: int
    focus_transitions_tracked: int


@runtime_checkable
class AblatableAcalSelfModel(Protocol):
    """Contrato Python ablatável de rastreamento de processos AST + GWT/HOT (protocolo ACAL)."""

    def broadcast(self, items: list[dict]) -> dict: ...

    def metacognitive_self_report(self) -> AcalSelfReportPayload: ...

    def export_acal_telemetry(self, *, tau_status: str = "CONFIRMADO") -> AcalTelemetryPayload: ...

    def lesion_metacognition(self) -> dict: ...

    def lesion_broadcast(self) -> dict: ...

    def lesion_attention_schema(self) -> dict: ...

    def lesion_process_self_model(self) -> dict: ...


LIMITS = (
    "plans are proposals, not authorization",
    "ethics weights are frozen",
    "no claim of consciousness or moral status",
    "body is simulated telemetry, not a physical actuator guarantee",
)


class SelfModel:
    def __init__(self, identity: str = "arkhe-node"):
        self.identity = identity
        self.workspace: list[dict] = []
        self.capabilities = (
            "project telemetry",
            "propose a bounded weight update",
            "simulate a short action horizon",
            "veto irreversible actions outside critical saturation",
        )

    def broadcast(self, items: list[dict]) -> dict:
        ranked = sorted(items, key=lambda item: item.get("salience", 0.0), reverse=True)
        self.workspace = ranked[:4]
        return {
            "identity": self.identity,
            "capabilities": list(self.capabilities),
            "limits": list(LIMITS),
            "workspace": self.workspace,
        }
