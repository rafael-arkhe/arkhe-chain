"""Capability self-model and a small global workspace.

The workspace keeps the few highest-salience items from the current cycle.
The limit list is fixed: the cycle cannot authorize itself, rewrite ethics,
or treat its broadcast as consciousness.
"""

from __future__ import annotations

import copy
import hashlib
import math
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from arkhe_runtime.experiment_contract import jcs_canonical_bytes
from arkhe_runtime.self_model_contracts import (
    ACAL_CONTROL_TRANSITIONS,
    ACAL_CONTROL_TRANSITIONS_SET,
    ACAL_MODELING_SCOPES,
    ACAL_PROVENANCE_IN_MEMORY_SIMULATION,
    DEFAULT_SELF_MODEL_HISTORY_LIMIT,
    DERIVED_NOISE_THRESHOLD,
    AblatableAcalSelfModel,
    AcalBroadcastEventPayload,
    AcalCompetingSignalPayload,
    AcalProcessObservationPayload,
    AcalSelfReportPayload,
    AcalTelemetryPayload,
    SelfModelHistoryEntry,
    SelfModelSnapshot,
    SelfModelStateSnapshot,
)

ACAL_IPC_SCHEMA_VERSION = "acal-ipc/v2"
ACAL_PROVENANCE_HARDWARE_ATTESTED = "hardware_attested"
ACAL_PROVENANCE_VALUES = (
    ACAL_PROVENANCE_IN_MEMORY_SIMULATION,
    ACAL_PROVENANCE_HARDWARE_ATTESTED,
)
IN_MEMORY_ALLOWED_TAU_VALUES = ("DERIVADO", "HIPÓTESE")
TAU_STATUS_VALUES = (
    "CONFIRMADO",
    "REPORTADO",
    "DERIVADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
)
ACAL_LESION_MODES = (
    "none",
    "metacognition",
    "broadcast",
    "attention_schema",
    "process_self_model",
)

# Fator provisório de atualização exponencial (EMA) do esquema atencional (τ: HIPÓTESE),
# alinhado a `cognition/arkhe-metacognition/src/attention_schema.rs`.
PROVISIONAL_SCHEMA_TRACKING_ALPHA = 0.75
SELF_MODEL_HISTORY_DOMAIN = b"ARKHE:SELF_MODEL:HISTORY_ENTRY:v1\x00"
SELF_MODEL_HISTORY_GENESIS_DIGEST = "0" * 64

LIMITS = (
    "plans are proposals, not authorization",
    "ethics weights are frozen",
    "no claim of consciousness or moral status",
    "body is simulated telemetry, not a physical actuator guarantee",
)


def _signal_id_for_item(item: dict, index: int) -> str:
    explicit = item.get("signal_id")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    kind = str(item.get("kind", f"item-{index}"))
    value = str(item.get("value", ""))
    return hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()


def _salience_to_bps(raw_salience: Any) -> int:
    if isinstance(raw_salience, bool):
        return 0
    try:
        val = float(raw_salience)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(val) or val <= 0.0:
        return 0
    if val <= 1.0:
        return int(round(val * 10_000.0))
    return int(round(min(val, 10_000.0)))


def _clean_noise_level(raw_noise: Any) -> float:
    if isinstance(raw_noise, bool):
        return DERIVED_NOISE_THRESHOLD + 1.0
    try:
        val = float(raw_noise)
    except (TypeError, ValueError):
        return DERIVED_NOISE_THRESHOLD + 1.0
    if not math.isfinite(val) or val < 0.0:
        return DERIVED_NOISE_THRESHOLD + 1.0
    return 0.0 if val == 0.0 else val


class SelfModel:
    """Modelo de processos atencionais (AST) e acoplamento GWT+HOT ablatável (ACAL)."""

    def __init__(
        self,
        identity: str = "arkhe-node",
        *,
        max_history_entries: int = DEFAULT_SELF_MODEL_HISTORY_LIMIT,
    ):
        if (
            isinstance(max_history_entries, bool)
            or not isinstance(max_history_entries, int)
            or max_history_entries < 1
        ):
            raise ValueError("max_history_entries deve ser inteiro >= 1")
        self.identity = identity
        self.workspace: list[dict] = []
        self.capabilities = (
            "project telemetry",
            "propose a bounded weight update",
            "simulate a short action horizon",
            "veto irreversible actions outside critical saturation",
        )
        # Estado ativo dos quatro subsistemas ablatáveis (ACAL)
        self.attention_schema_active: bool = True
        self.process_self_model_active: bool = True
        self.broadcast_active: bool = True
        self.metacognition_active: bool = True

        # Dinâmica de processos (alinhada a `attention_schema.rs` e `gate.rs`)
        self.step_index: int = 0
        self.updates_processed: int = 0
        self.tracked_focus_id: str | None = None
        self.last_actual_focus_id: str | None = None
        self.tracked_competitors: int = 0
        self.estimated_focus_share_bps: float = 0.0
        self.estimated_competition_bps: float = 0.0
        self.focus_dwell_steps: int = 0
        self.focus_transitions_tracked: int = 0
        self.estimated_transition: str = "Idle"
        self.last_process_confidence_bps: int | None = None

        # Estado GWT+HOT
        self.noise_threshold: float = DERIVED_NOISE_THRESHOLD
        self.unregulated_noise_drift: float = 0.0
        self.last_effective_noise: float = 0.0
        self.monitored_events: int = 0
        self.access_markers_emitted: int = 0

        # Últimas estruturas observáveis para exportação IPC
        self._last_observation: AcalProcessObservationPayload | None = None
        self._last_broadcast_event: AcalBroadcastEventPayload | None = None

        # Contrato de representação cross-tarefa compartilhado com LifelongProjector e HTN
        self.last_task_domain_id: str | None = None
        self.last_task_schema_digest: str | None = None
        self.observed_task_schemas: dict[str, str] = {}

        # Trilha longitudinal limitada e imutável de snapshots/deriva (preservada entre runs via WAL)
        self.run_index: int = 0
        self.max_history_entries: int = max_history_entries
        self._history: list[SelfModelHistoryEntry] = []
        self._self_modification_history: list[dict[str, Any]] = []
        self._pending_run_increment: bool = False

    @property
    def longitudinal_history(self) -> tuple[SelfModelHistoryEntry, ...]:
        """Retorna trilha longitudinal imutável e limitada de snapshots/deriva do SelfModel."""
        return tuple(self._history)

    @property
    def self_modification_history(self) -> tuple[dict[str, Any], ...]:
        """Retorna trilha auditável de eventos de self-modification controlada (B4)."""
        return tuple(copy.deepcopy(entry) for entry in self._self_modification_history)

    def record_self_modification_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Registra um evento auditável de self-modification controlada no histórico do SelfModel."""
        if not isinstance(event, dict):
            raise ValueError("evento de self-modification deve ser um dicionário válido")
        stored = copy.deepcopy(event)
        self._self_modification_history.append(stored)
        if len(self._self_modification_history) > self.max_history_entries:
            self._self_modification_history = self._self_modification_history[
                -self.max_history_entries :
            ]
        return copy.deepcopy(stored)

    def _compute_history_state_digest(self, *, run_index: int, step_index: int) -> str:
        prev_digest = (
            self._history[-1].state_digest if self._history else SELF_MODEL_HISTORY_GENESIS_DIGEST
        )
        payload = {
            "calibration_confidence_bps": self.last_process_confidence_bps,
            "estimated_transition": self.estimated_transition,
            "focus_dwell_steps": int(self.focus_dwell_steps),
            "focus_transitions_tracked": int(self.focus_transitions_tracked),
            "identity": self.identity,
            "modeling_scope": self.modeling_scope,
            "observed_domain_count": len(self.observed_task_schemas),
            "observed_task_schemas": dict(sorted(self.observed_task_schemas.items())),
            "prev_state_digest": prev_digest,
            "run_index": int(run_index),
            "step_index": int(step_index),
            "tracked_focus_id": self.tracked_focus_id,
        }
        return hashlib.sha256(SELF_MODEL_HISTORY_DOMAIN + jcs_canonical_bytes(payload)).hexdigest()

    @property
    def modeling_scope(self) -> str:
        if self.attention_schema_active and self.process_self_model_active:
            return "ProcessDynamics"
        return "StaticParametersOnly"

    def observe_task_embedding(self, embedding: Any) -> dict[str, Any]:
        """Consome e valida `CanonicalTaskEmbedding` (domain_id, vector, schema_digest)."""
        domain_id = getattr(embedding, "domain_id", None)
        schema_digest = getattr(embedding, "schema_digest", None)
        vector = getattr(embedding, "vector", None)
        if not isinstance(domain_id, str) or not domain_id.strip():
            raise ValueError("`task_embedding.domain_id` deve ser uma string não vazia")
        if not isinstance(schema_digest, str) or not schema_digest.strip():
            raise ValueError("`task_embedding.schema_digest` deve ser uma string não vazia")
        if vector is None:
            raise ValueError("`task_embedding.vector` deve ser uma sequência numérica não vazia")
        try:
            raw_items = tuple(vector)
        except TypeError as exc:
            raise ValueError(
                "`task_embedding.vector` deve conter apenas escalares finitos"
            ) from exc
        if any(isinstance(v, bool) for v in raw_items):
            raise ValueError(
                "`task_embedding.vector` deve conter apenas escalares finitos (bool não permitido)"
            )
        try:
            values = tuple(float(v) for v in raw_items)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "`task_embedding.vector` deve conter apenas escalares finitos"
            ) from exc
        if not values or not all(math.isfinite(v) for v in values):
            raise ValueError("`task_embedding.vector` deve ser não vazio e conter valores finitos")

        cleaned_domain = domain_id.strip()
        cleaned_digest = schema_digest.strip()
        self.last_task_domain_id = cleaned_domain
        self.last_task_schema_digest = cleaned_digest
        self.observed_task_schemas[cleaned_domain] = cleaned_digest
        return {
            "domain_id": cleaned_domain,
            "schema_digest": cleaned_digest,
            "vector_dim": len(values),
            "observed_domains": dict(self.observed_task_schemas),
        }

    def broadcast(self, items: list[dict], *, task_embedding: Any | None = None) -> dict:
        if self._pending_run_increment:
            self.run_index += 1
            self._pending_run_increment = False
        task_representation: dict[str, Any] | None = None
        if task_embedding is not None:
            task_representation = self.observe_task_embedding(task_embedding)
        self.updates_processed += 1
        current_step = self.step_index
        self.step_index += 1

        # 1. Fluxo de primeira ordem ("fazer"): independe de lesões em AST ou HOT.
        scored_entries: list[tuple[dict, AcalCompetingSignalPayload, float]] = []
        for idx, item in enumerate(items):
            salience_bps = _salience_to_bps(item.get("salience", 0.0))
            noise_level = _clean_noise_level(item.get("noise_level", 0.06))
            noise_penalty = min(max(noise_level, 0.0), 0.5)
            score = max(1.0, float(salience_bps) * (1.0 - noise_penalty))
            signal_id = _signal_id_for_item(item, idx)
            label = str(item.get("kind", f"signal-{idx}"))
            sig: AcalCompetingSignalPayload = {
                "signal_id": signal_id,
                "label": label,
                "salience_bps": salience_bps,
                "noise_level": noise_level,
            }
            scored_entries.append((item, sig, score))

        scored_entries.sort(
            key=lambda entry: (-entry[2], entry[1]["signal_id"]),
        )
        self.workspace = [copy.deepcopy(entry[0]) for entry in scored_entries[:4]]

        if scored_entries:
            winner_sig = scored_entries[0][1]
            winner_score = scored_entries[0][2]
            runner_up_score = scored_entries[1][2] if len(scored_entries) > 1 else 0.0
            total_score = sum(entry[2] for entry in scored_entries)

            actual_focus_share_bps = int(
                round(min(max((winner_score / max(total_score, 1.0)) * 10_000.0, 0.0), 10_000.0))
            )
            actual_competition_bps = int(
                round(
                    min(max((runner_up_score / max(winner_score, 1.0)) * 10_000.0, 0.0), 10_000.0)
                )
            )
            if self.last_actual_focus_id is None:
                actual_transition = "Acquire"
            elif self.last_actual_focus_id != winner_sig["signal_id"]:
                actual_transition = "Shift"
            elif actual_competition_bps >= 7_500:
                actual_transition = "Contested"
            else:
                actual_transition = "Maintain"
            self.last_actual_focus_id = winner_sig["signal_id"]
            attended_focus_id = winner_sig["signal_id"]
            winner_salience_bps = winner_sig["salience_bps"]
            winner_noise = winner_sig["noise_level"]
            first_order_succeeded = True
        else:
            actual_focus_share_bps = 0
            actual_competition_bps = 0
            actual_transition = "Idle"
            attended_focus_id = hashlib.sha256(b"empty-workspace").hexdigest()
            winner_salience_bps = 0
            winner_noise = 0.0
            first_order_succeeded = False

        observation: AcalProcessObservationPayload = {
            "step_index": current_step,
            "competing_signals": [entry[1] for entry in scored_entries],
            "attended_focus_id": attended_focus_id,
            "actual_focus_share_bps": actual_focus_share_bps,
            "actual_competition_bps": actual_competition_bps,
            "actual_transition": actual_transition,
            "first_order_task_succeeded": first_order_succeeded,
        }
        self._last_observation = observation

        # 2. Attention Schema (AST) + Self-Model de Processos ("saber").
        alpha = PROVISIONAL_SCHEMA_TRACKING_ALPHA
        if self.attention_schema_active:
            previous_focus = self.tracked_focus_id
            shifted = previous_focus is not None and previous_focus != attended_focus_id
            self.tracked_focus_id = attended_focus_id
            self.tracked_competitors = len(scored_entries)

            if previous_focus is None:
                self.estimated_focus_share_bps = float(actual_focus_share_bps)
                self.estimated_competition_bps = float(actual_competition_bps)
            else:
                self.estimated_focus_share_bps = (
                    alpha * float(actual_focus_share_bps)
                    + (1.0 - alpha) * self.estimated_focus_share_bps
                )
                self.estimated_competition_bps = (
                    alpha * float(actual_competition_bps)
                    + (1.0 - alpha) * self.estimated_competition_bps
                )

            if self.process_self_model_active:
                if previous_focus is None:
                    self.focus_dwell_steps = 1
                    self.estimated_transition = "Acquire"
                elif shifted:
                    self.focus_dwell_steps = 1
                    self.focus_transitions_tracked += 1
                    self.estimated_transition = "Shift"
                elif actual_competition_bps >= 7_500:
                    self.focus_dwell_steps += 1
                    self.estimated_transition = "Contested"
                else:
                    self.focus_dwell_steps += 1
                    self.estimated_transition = "Maintain"

                clarity = min(max(self.estimated_focus_share_bps / 10_000.0, 0.0), 1.0)
                relief = 1.0 - min(max(self.estimated_competition_bps / 10_000.0, 0.0), 1.0)
                transition_penalty = (
                    0.08
                    if self.estimated_transition == "Shift"
                    else 0.12
                    if self.estimated_transition == "Contested"
                    else 0.0
                )
                calibrated = min(
                    max(0.50 * clarity + 0.50 * relief - transition_penalty, 0.05), 0.98
                )
                self.last_process_confidence_bps = int(round(calibrated * 10_000.0))
            else:
                self.estimated_transition = "Idle"
                self.last_process_confidence_bps = None
        else:
            # Attention Schema lesionado: congela foco/alocação e suprime calibração.
            self.estimated_transition = "Idle"
            self.last_process_confidence_bps = None

        # 3. Acoplamento GWT+HOT (propagação global -> monitor metacognitivo).
        if self.broadcast_active:
            self.monitored_events += 1
            self.access_markers_emitted += 1
            if self.metacognition_active:
                self.unregulated_noise_drift = 0.0
                effective_noise = winner_noise * 0.5
                penalty_ratio = min(max(effective_noise / self.noise_threshold, 0.0), 1.0)
                penalty_bps = int(round(penalty_ratio * 2_000.0))
                calibrated_conf: int | None = max(0, winner_salience_bps - penalty_bps)
            else:
                self.unregulated_noise_drift += max(winner_noise, 0.05) * 2.0
                effective_noise = winner_noise + self.unregulated_noise_drift
                calibrated_conf = None
            self.last_effective_noise = effective_noise
        else:
            effective_noise = self.last_effective_noise
            calibrated_conf = None

        self._last_broadcast_event = {
            "broadcast_id": attended_focus_id,
            "source_module": "arkhe-runtime-python",
            "salience_bps": winner_salience_bps,
            "noise_level": winner_noise,
            "effective_noise": effective_noise,
            "calibrated_confidence_bps": calibrated_conf,
            "broadcast_active": self.broadcast_active,
            "metacognition_active": self.metacognition_active,
        }

        history_entry = SelfModelHistoryEntry(
            run_index=self.run_index,
            step_index=current_step,
            modeling_scope=self.modeling_scope,
            calibration_confidence_bps=self.last_process_confidence_bps,
            observed_domain_count=len(self.observed_task_schemas),
            state_digest=self._compute_history_state_digest(
                run_index=self.run_index,
                step_index=current_step,
            ),
        )
        self._history.append(history_entry)
        if len(self._history) > self.max_history_entries:
            self._history = self._history[-self.max_history_entries :]

        self_report = self.metacognitive_self_report()
        return {
            "identity": self.identity,
            "capabilities": list(self.capabilities),
            "limits": list(LIMITS),
            "workspace": self.workspace,
            "modeling_scope": self.modeling_scope,
            "focus_dwell_steps": self.focus_dwell_steps,
            "focus_transitions_tracked": self.focus_transitions_tracked,
            "observation": copy.deepcopy(observation),
            "self_report": self_report,
            "acal_telemetry": self.export_acal_telemetry(),
            "task_representation": (
                task_representation
                if task_representation is not None
                else {
                    "domain_id": self.last_task_domain_id,
                    "schema_digest": self.last_task_schema_digest,
                    "observed_domains": dict(self.observed_task_schemas),
                }
            ),
        }

    def metacognitive_self_report(self) -> AcalSelfReportPayload:
        return {
            "modeling_scope": self.modeling_scope,
            "reported_focus_id": self.tracked_focus_id,
            "reported_focus_share_bps": int(
                round(min(max(self.estimated_focus_share_bps, 0.0), 10_000.0))
            ),
            "reported_competition_bps": int(
                round(min(max(self.estimated_competition_bps, 0.0), 10_000.0))
            ),
            "reported_transition": self.estimated_transition,
            "process_confidence_bps": self.last_process_confidence_bps,
            "schema_active": self.attention_schema_active,
            "process_model_active": self.process_self_model_active,
            "reported_dwell_steps": self.focus_dwell_steps,
        }

    def export_acal_telemetry(
        self,
        *,
        tau_status: str = "DERIVADO",
        provenance: str = ACAL_PROVENANCE_IN_MEMORY_SIMULATION,
        attestation_digest: str | None = None,
    ) -> AcalTelemetryPayload:
        if tau_status not in TAU_STATUS_VALUES:
            raise ValueError(f"invalid tau_status: {tau_status!r}")
        if provenance not in ACAL_PROVENANCE_VALUES:
            raise ValueError(f"invalid provenance: {provenance!r}")
        if (
            provenance == ACAL_PROVENANCE_IN_MEMORY_SIMULATION
            and tau_status not in IN_MEMORY_ALLOWED_TAU_VALUES
        ):
            raise ValueError(
                f"tau_status={tau_status!r} não é permitido para provenance="
                f"{provenance!r}; simulação em memória aceita apenas DERIVADO ou HIPÓTESE"
            )
        cleaned_digest: str | None = None
        if provenance == ACAL_PROVENANCE_HARDWARE_ATTESTED:
            if not isinstance(attestation_digest, str) or not attestation_digest.strip():
                raise ValueError(
                    "provenance='hardware_attested' exige attestation_digest não vazio"
                )
            cleaned_digest = attestation_digest.strip()
        if self._last_observation is None or self._last_broadcast_event is None:
            fallback_id = hashlib.sha256(b"uninitialized").hexdigest()
            observation: AcalProcessObservationPayload = {
                "step_index": self.step_index,
                "competing_signals": [
                    {
                        "signal_id": fallback_id,
                        "label": "idle",
                        "salience_bps": 0,
                        "noise_level": 0.0,
                    }
                ],
                "attended_focus_id": fallback_id,
                "actual_focus_share_bps": 0,
                "actual_competition_bps": 0,
                "actual_transition": "Idle",
                "first_order_task_succeeded": False,
            }
            broadcast_event: AcalBroadcastEventPayload = {
                "broadcast_id": fallback_id,
                "source_module": "arkhe-runtime-python",
                "salience_bps": 0,
                "noise_level": 0.0,
                "effective_noise": self.last_effective_noise,
                "calibrated_confidence_bps": None,
                "broadcast_active": self.broadcast_active,
                "metacognition_active": self.metacognition_active,
            }
        else:
            observation = copy.deepcopy(self._last_observation)
            broadcast_event = copy.deepcopy(self._last_broadcast_event)

        payload: AcalTelemetryPayload = {
            "schema_version": ACAL_IPC_SCHEMA_VERSION,
            "provenance": provenance,
            "tau_status": tau_status,
            "modeling_scope": self.modeling_scope,
            "observation": observation,
            "self_report": self.metacognitive_self_report(),
            "broadcast_event": broadcast_event,
            "focus_dwell_steps": self.focus_dwell_steps,
            "focus_transitions_tracked": self.focus_transitions_tracked,
        }
        if cleaned_digest is not None:
            payload["attestation_digest"] = cleaned_digest
        return payload

    def lesion_metacognition(self) -> dict:
        previous = self.metacognition_active
        self.metacognition_active = False
        return {
            "target": "metacognition",
            "applied": previous,
            "previous_active": previous,
            "active_now": False,
            "effective_noise_after": self.last_effective_noise,
            "monitored_events": self.monitored_events,
        }

    def lesion_broadcast(self) -> dict:
        previous = self.broadcast_active
        self.broadcast_active = False
        return {
            "target": "broadcast",
            "applied": previous,
            "previous_active": previous,
            "active_now": False,
            "effective_noise_after": self.last_effective_noise,
            "monitored_events": self.monitored_events,
        }

    def lesion_attention_schema(self) -> dict:
        previous = self.attention_schema_active
        self.attention_schema_active = False
        self.estimated_transition = "Idle"
        self.last_process_confidence_bps = None
        return {
            "target": "attention_schema",
            "applied": previous,
            "previous_active": previous,
            "active_now": False,
            "updates_processed": self.updates_processed,
            "transitions_tracked_before_lesion": self.focus_transitions_tracked,
        }

    def lesion_process_self_model(self) -> dict:
        previous = self.process_self_model_active
        self.process_self_model_active = False
        self.estimated_transition = "Idle"
        self.last_process_confidence_bps = None
        return {
            "target": "process_self_model",
            "applied": previous,
            "previous_active": previous,
            "active_now": False,
            "updates_processed": self.updates_processed,
            "transitions_tracked_before_lesion": self.focus_transitions_tracked,
        }

    def _to_snapshot(self) -> SelfModelSnapshot:
        return SelfModelSnapshot(
            workspace=tuple(copy.deepcopy(item) for item in self.workspace),
            attention_schema_active=self.attention_schema_active,
            process_self_model_active=self.process_self_model_active,
            broadcast_active=self.broadcast_active,
            metacognition_active=self.metacognition_active,
            step_index=int(self.step_index),
            updates_processed=int(self.updates_processed),
            tracked_focus_id=self.tracked_focus_id,
            last_actual_focus_id=self.last_actual_focus_id,
            tracked_competitors=int(self.tracked_competitors),
            estimated_focus_share_bps=float(self.estimated_focus_share_bps),
            estimated_competition_bps=float(self.estimated_competition_bps),
            focus_dwell_steps=int(self.focus_dwell_steps),
            focus_transitions_tracked=int(self.focus_transitions_tracked),
            estimated_transition=self.estimated_transition,
            last_process_confidence_bps=self.last_process_confidence_bps,
            noise_threshold=float(self.noise_threshold),
            unregulated_noise_drift=float(self.unregulated_noise_drift),
            last_effective_noise=float(self.last_effective_noise),
            monitored_events=int(self.monitored_events),
            access_markers_emitted=int(self.access_markers_emitted),
            last_observation=copy.deepcopy(self._last_observation),
            last_broadcast_event=copy.deepcopy(self._last_broadcast_event),
            last_task_domain_id=self.last_task_domain_id,
            last_task_schema_digest=self.last_task_schema_digest,
            observed_task_schemas=MappingProxyType(dict(self.observed_task_schemas)),
            run_index=int(self.run_index),
            max_history_entries=int(self.max_history_entries),
            longitudinal_history=tuple(self._history),
            self_modification_history=tuple(
                copy.deepcopy(item) for item in self._self_modification_history
            ),
        )

    def _apply_snapshot(self, snapshot: SelfModelSnapshot) -> None:
        # Prepara todas as cópias mutáveis em variáveis locais antes do swap atômico em self.
        workspace = [copy.deepcopy(item) for item in snapshot.workspace]
        last_observation = copy.deepcopy(snapshot.last_observation)
        last_broadcast_event = copy.deepcopy(snapshot.last_broadcast_event)
        observed_task_schemas = dict(snapshot.observed_task_schemas)
        history = list(snapshot.longitudinal_history)
        self_modification_history = [
            copy.deepcopy(item) for item in snapshot.self_modification_history
        ]

        self.workspace = workspace
        self.attention_schema_active = snapshot.attention_schema_active
        self.process_self_model_active = snapshot.process_self_model_active
        self.broadcast_active = snapshot.broadcast_active
        self.metacognition_active = snapshot.metacognition_active
        self.step_index = snapshot.step_index
        self.updates_processed = snapshot.updates_processed
        self.tracked_focus_id = snapshot.tracked_focus_id
        self.last_actual_focus_id = snapshot.last_actual_focus_id
        self.tracked_competitors = snapshot.tracked_competitors
        self.estimated_focus_share_bps = snapshot.estimated_focus_share_bps
        self.estimated_competition_bps = snapshot.estimated_competition_bps
        self.focus_dwell_steps = snapshot.focus_dwell_steps
        self.focus_transitions_tracked = snapshot.focus_transitions_tracked
        self.estimated_transition = snapshot.estimated_transition
        self.last_process_confidence_bps = snapshot.last_process_confidence_bps
        self.noise_threshold = snapshot.noise_threshold
        self.unregulated_noise_drift = snapshot.unregulated_noise_drift
        self.last_effective_noise = snapshot.last_effective_noise
        self.monitored_events = snapshot.monitored_events
        self.access_markers_emitted = snapshot.access_markers_emitted
        self._last_observation = last_observation
        self._last_broadcast_event = last_broadcast_event
        self.last_task_domain_id = snapshot.last_task_domain_id
        self.last_task_schema_digest = snapshot.last_task_schema_digest
        self.observed_task_schemas = observed_task_schemas
        self.run_index = snapshot.run_index
        self.max_history_entries = snapshot.max_history_entries
        self._history = history
        self._self_modification_history = self_modification_history
        self._pending_run_increment = True

    def capture_state(self) -> dict[str, Any]:
        return self._to_snapshot().to_dict()

    def restore_state(self, state: SelfModelStateSnapshot | Mapping[str, Any]) -> None:
        snapshot = SelfModelSnapshot.from_dict(
            state,
            default_max_history=self.max_history_entries,
        )
        self._apply_snapshot(snapshot)


__all__ = [
    "ACAL_CONTROL_TRANSITIONS",
    "ACAL_CONTROL_TRANSITIONS_SET",
    "ACAL_IPC_SCHEMA_VERSION",
    "ACAL_LESION_MODES",
    "ACAL_MODELING_SCOPES",
    "ACAL_PROVENANCE_HARDWARE_ATTESTED",
    "ACAL_PROVENANCE_IN_MEMORY_SIMULATION",
    "ACAL_PROVENANCE_VALUES",
    "DEFAULT_SELF_MODEL_HISTORY_LIMIT",
    "DERIVED_NOISE_THRESHOLD",
    "IN_MEMORY_ALLOWED_TAU_VALUES",
    "LIMITS",
    "PROVISIONAL_SCHEMA_TRACKING_ALPHA",
    "SELF_MODEL_HISTORY_DOMAIN",
    "SELF_MODEL_HISTORY_GENESIS_DIGEST",
    "TAU_STATUS_VALUES",
    "AblatableAcalSelfModel",
    "AcalBroadcastEventPayload",
    "AcalCompetingSignalPayload",
    "AcalProcessObservationPayload",
    "AcalSelfReportPayload",
    "AcalTelemetryPayload",
    "SelfModel",
    "SelfModelHistoryEntry",
    "SelfModelSnapshot",
    "SelfModelStateSnapshot",
]
