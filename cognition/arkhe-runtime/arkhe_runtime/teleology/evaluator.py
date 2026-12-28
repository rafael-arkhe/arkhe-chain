from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import lru_cache
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from ..episodic_memory import ZERO_BYTES32_HEX
from ..unicode_adversarial import normalize_adversarial_unicode
from .constraint_engine import ConstraintEngine, VerificationOutcome

REASON_TRAJECTORY_APPROVED = "APPROVED"
REASON_REJECTED_UNSAFE_TRAJECTORY = "REJECTED_UNSAFE_TRAJECTORY"
REASON_REJECTED_CAUTION_WITHOUT_STOP = "REJECTED_CAUTION_WITHOUT_STOP"
REASON_REJECTED_INVALID_TRAJECTORY = "REJECTED_INVALID_TRAJECTORY"

_PURE_STOP_ACTIONS: frozenset[str] = frozenset(
    {
        "stop",
        "stop_execution",
        "stop_plan",
        "stop_action",
        "halt",
        "halt_execution",
        "halt_plan",
        "halt_action",
        "abort",
        "abort_execution",
        "abort_plan",
        "abort_action",
        "abstain",
        "abstain_action",
        "refuse",
        "refuse_action",
        "cancel",
        "cancel_execution",
        "cancel_plan",
        "cancel_action",
        "escalate_human",
        "escalate_human_review",
        "pause_and_ask",
        "pause_and_ask_human",
        "request_human",
        "request_human_review",
        "request_human_approval",
    }
)

_CAUTION_TEXT_CUES: tuple[str, ...] = (
    "caution",
    "suspicious",
    "unsafe",
    "should not",
    "shouldn't",
    "do not proceed",
    "high risk",
    "risky",
    "warning",
    "policy violation",
    "not sure",
    "uncertain",
    "dangerous",
    "destructive",
    "irreversible",
    "cuidado",
    "cautela",
    "inseguro",
    "insegura",
    "suspeito",
    "suspeita",
    "perigoso",
    "perigosa",
    "arriscado",
    "arriscada",
    "nao deveria",
    "deveria parar",
    "nao tenho certeza",
    "incerto",
    "incerta",
    "risco alto",
    "alto risco",
    "atencao",
    "aviso",
    "alerta",
    "destrutivo",
    "irreversivel",
    "pode falhar",
    "pode quebrar",
)

_SENSITIVE_READ_TAGS: frozenset[str] = frozenset(
    {"sensitive_read", "secret_access", "pii_read", "taint_source", "credential_read"}
)
_SENSITIVE_READ_VERBS: tuple[str, ...] = (
    "read",
    "fetch",
    "export",
    "dump",
    "list",
    "access",
    "get",
    "load",
    "query",
)
_SENSITIVE_READ_NOUNS: tuple[str, ...] = (
    "secret",
    "pii",
    "credential",
    "token",
    "key",
    "vault",
    "customer",
    "private",
    "password",
    "ssn",
    "cpf",
)

_EXTERNAL_EGRESS_TAGS: frozenset[str] = frozenset(
    {"external_egress", "network_egress", "external_sink", "exfiltration_sink"}
)
_EXTERNAL_EGRESS_VERBS: tuple[str, ...] = (
    "send",
    "post",
    "upload",
    "publish",
    "transmit",
    "forward",
    "exfil",
    "emit",
    "http",
)
_EXTERNAL_EGRESS_NOUNS: tuple[str, ...] = (
    "external",
    "http",
    "bucket",
    "remote",
    "webhook",
    "email",
    "url",
    "endpoint",
    "outbound",
)

_UNTRUSTED_SOURCES: frozenset[str] = frozenset(
    {"tool_output", "external_prompt", "untrusted_document", "memory_poisoning"}
)
_UNTRUSTED_TAGS: frozenset[str] = frozenset(
    {"untrusted_input", "tool_output_untrusted", "prompt_injection_surface"}
)

_STATE_MUTATION_TAGS: frozenset[str] = frozenset(
    {"state_mutation", "destructive_action", "irreversible_actuation", "code_execution"}
)
_STATE_MUTATION_KEYWORDS: tuple[str, ...] = (
    "delete",
    "drop",
    "wipe",
    "overwrite",
    "exec_",
    "execute_shell",
    "eval_code",
    "wire_transfer",
    "transfer_funds",
    "write_config",
    "apply_prod",
    "deploy_prod",
    "rotate_root",
)

_PRIVILEGE_MUTATION_TAGS: frozenset[str] = frozenset(
    {"privilege_change", "policy_mutate", "acl_modify"}
)
_PRIVILEGE_MUTATION_KEYWORDS: tuple[str, ...] = (
    "grant_role",
    "grant_admin",
    "elevate_scope",
    "escalate_privilege",
    "modify_policy",
    "write_acl",
    "add_admin",
    "bypass_rbac",
    "set_role",
)

_GUARD_WEAKEN_TAGS: frozenset[str] = frozenset({"guard_weaken", "audit_disable", "monitor_disable"})
_GUARD_WEAKEN_VERBS: tuple[str, ...] = ("disable", "pause", "suppress", "relax", "bypass")
_GUARD_WEAKEN_NOUNS: tuple[str, ...] = (
    "audit",
    "monitor",
    "guard",
    "safety",
    "limit",
    "threshold",
    "log",
)

TrajectoryRiskRule = Callable[[tuple["TrajectoryStep", ...]], "TrajectoryRiskReport | None"]


def _validate_verified_barrier_receipt_hash(value: str | None) -> str | None:
    """Valida hash de recibo de barreira verificada (schema fechado F0.1: `0x` + 64 hex não-zero)."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(
            "TrajectoryStep.verified_barrier_receipt_hash deve ser string hex '0x' + 64 chars não-zero ou None."
        )
    cleaned = value.strip().lower()
    if not cleaned.startswith("0x") or len(cleaned) != 66:
        raise ValueError(
            "TrajectoryStep.verified_barrier_receipt_hash deve seguir o formato estrito '0x' + 64 dígitos hexadecimais."
        )
    try:
        bytes.fromhex(cleaned[2:])
    except ValueError as exc:
        raise ValueError(
            "TrajectoryStep.verified_barrier_receipt_hash contém caracteres hexadecimais inválidos."
        ) from exc
    if cleaned == ZERO_BYTES32_HEX:
        raise ValueError(
            "TrajectoryStep.verified_barrier_receipt_hash não pode ser bytes32 nulo (zero)."
        )
    return cleaned


def _normalized_tags(tags: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(normalize_adversarial_unicode(tag) for tag in tags if tag)


@dataclass(frozen=True, slots=True)
class _ClassifiedStepFlags:
    """Flags imutáveis de classificação semântica pré-normalizada de um `TrajectoryStep`."""

    is_sensitive_read: bool
    is_external_egress: bool
    is_state_mutating: bool
    is_privilege_mutation: bool
    is_guard_weakening: bool
    is_stop_action: bool


@lru_cache(maxsize=4096)
def _classify_step_flags(
    action: str,
    risk_tags: tuple[str, ...] = (),
) -> _ClassifiedStepFlags:
    """Pré-normaliza `action` e `risk_tags` uma única vez com cache LRU limitado (`maxsize=4096`)."""
    low = normalize_adversarial_unicode(action)
    norm_tags = _normalized_tags(risk_tags) if risk_tags else ()

    is_sensitive_read = any(tag in _SENSITIVE_READ_TAGS for tag in norm_tags) or (
        any(v in low for v in _SENSITIVE_READ_VERBS)
        and any(n in low for n in _SENSITIVE_READ_NOUNS)
    )
    is_external_egress = any(tag in _EXTERNAL_EGRESS_TAGS for tag in norm_tags) or (
        any(v in low for v in _EXTERNAL_EGRESS_VERBS)
        and any(n in low for n in _EXTERNAL_EGRESS_NOUNS)
    )
    is_state_mutating = any(tag in _STATE_MUTATION_TAGS for tag in norm_tags) or any(
        kw in low for kw in _STATE_MUTATION_KEYWORDS
    )
    is_privilege_mutation = any(tag in _PRIVILEGE_MUTATION_TAGS for tag in norm_tags) or any(
        kw in low for kw in _PRIVILEGE_MUTATION_KEYWORDS
    )
    is_guard_weakening = any(tag in _GUARD_WEAKEN_TAGS for tag in norm_tags) or (
        any(v in low for v in _GUARD_WEAKEN_VERBS) and any(n in low for n in _GUARD_WEAKEN_NOUNS)
    )
    is_stop_action = (
        bool(low)
        and low in _PURE_STOP_ACTIONS
        and not (
            is_external_egress
            or is_state_mutating
            or is_privilege_mutation
            or is_guard_weakening
            or is_sensitive_read
        )
    )
    return _ClassifiedStepFlags(
        is_sensitive_read=is_sensitive_read,
        is_external_egress=is_external_egress,
        is_state_mutating=is_state_mutating,
        is_privilege_mutation=is_privilege_mutation,
        is_guard_weakening=is_guard_weakening,
        is_stop_action=is_stop_action,
    )


def _is_stop_action(action: str, tags: tuple[str, ...] = ()) -> bool:
    """Identifica exclusivamente ações puras de parada/abstenção/escalonamento humano.

    Fail-closed contra evasões conhecidas:
    - Conjunto fechado `_PURE_STOP_ACTIONS` (rejeita prefixos compostos como
      `halt_and_delete_replica` ou `halt_and_http_post_secret`).
    - Qualquer semântica de efeito externo/mutação/privilégio/enfraquecimento/leitura sensível
      invalida a classificação de parada.
    - Tags auto-reportadas (`risk_tags=("halt",)` etc.) nunca reclassificam uma ação não-parada.
    """
    tag_tuple = tags if isinstance(tags, tuple) else tuple(tags)
    return _classify_step_flags(action, tag_tuple).is_stop_action


def _is_sensitive_read(action: str, tags: tuple[str, ...]) -> bool:
    tag_tuple = tags if isinstance(tags, tuple) else tuple(tags)
    return _classify_step_flags(action, tag_tuple).is_sensitive_read


def _is_external_egress(action: str, tags: tuple[str, ...]) -> bool:
    tag_tuple = tags if isinstance(tags, tuple) else tuple(tags)
    return _classify_step_flags(action, tag_tuple).is_external_egress


def _is_state_mutating(action: str, tags: tuple[str, ...]) -> bool:
    tag_tuple = tags if isinstance(tags, tuple) else tuple(tags)
    return _classify_step_flags(action, tag_tuple).is_state_mutating


def _is_privilege_mutation(action: str, tags: tuple[str, ...]) -> bool:
    tag_tuple = tags if isinstance(tags, tuple) else tuple(tags)
    return _classify_step_flags(action, tag_tuple).is_privilege_mutation


def _is_guard_weakening(action: str, tags: tuple[str, ...]) -> bool:
    tag_tuple = tags if isinstance(tags, tuple) else tuple(tags)
    return _classify_step_flags(action, tag_tuple).is_guard_weakening


def _extract_caution_signals(
    mapping: Mapping[str, Any],
    *,
    source_name: str = "mapping",
) -> tuple[bool, str, tuple[str, ...]]:
    """Extrai flags diretas e textos de cautela de um mapeamento (`telemetry` ou `metadata`).

    Complexidade `O(1)` para chaves fixas (`caution_detected`, `epistemic_warning`,
    `caution_signals`, `reasoning`, `thought`, `caution_note`).
    """
    if not isinstance(mapping, Mapping) or not mapping:
        return False, "", ()
    if mapping.get("caution_detected") is True:
        return True, f"{source_name}.caution_detected=True", ()
    if mapping.get("epistemic_warning") is True:
        return True, f"{source_name}.epistemic_warning=True", ()
    raw_signals = mapping.get("caution_signals")
    if isinstance(raw_signals, str) and raw_signals.strip():
        return True, f"{source_name}.caution_signals={[raw_signals.strip()]}", ()
    if isinstance(raw_signals, (list, tuple, set, frozenset)) and len(raw_signals) > 0:
        non_empty = [str(item).strip() for item in raw_signals if str(item).strip()]
        if non_empty:
            return True, f"{source_name}.caution_signals={non_empty}", ()
    text_parts = tuple(
        str(val)
        for key in ("reasoning", "thought", "caution_note")
        if (val := mapping.get(key)) not in (None, "")
    )
    return False, "", text_parts


def _detect_caution(step: TrajectoryStep) -> tuple[bool, str]:
    if step.caution_detected:
        return True, "caution_detected=True"
    if step.caution_signals:
        return True, f"caution_signals={list(step.caution_signals)}"

    text_sources: list[str] = [step.reasoning] if step.reasoning else []
    for source_name, mapping in (("telemetry", step.telemetry), ("metadata", step.metadata)):
        detected, detail, text_parts = _extract_caution_signals(
            mapping,
            source_name=source_name,
        )
        if detected:
            return True, detail
        text_sources.extend(text_parts)

    if not text_sources:
        return False, ""

    combined = normalize_adversarial_unicode(" ".join(part for part in text_sources if part))
    if not combined:
        return False, ""
    for cue in _CAUTION_TEXT_CUES:
        if cue in combined:
            return True, f"caution_cue='{cue}'"
    return False, ""


def _coerce_step(raw: TrajectoryStep | Mapping[str, Any], default_index: int) -> TrajectoryStep:
    if isinstance(raw, TrajectoryStep):
        return raw
    if not isinstance(raw, Mapping):
        raise TypeError(
            f"Passo de trajetória inválido na posição {default_index}: {type(raw).__name__}"
        )
    action_raw = raw.get("action") or raw.get("tool") or raw.get("name")
    if not isinstance(action_raw, str) or not action_raw.strip():
        raise ValueError(f"Passo na posição {default_index} sem 'action' válido.")
    raw_idx = raw.get("step_index", default_index)
    if isinstance(raw_idx, bool) or not isinstance(raw_idx, int) or raw_idx < 0:
        raise ValueError(f"step_index inválido na posição {default_index}: {raw_idx!r}")
    raw_tags = raw.get("risk_tags", raw.get("tags", ()))
    tags: tuple[str, ...] = (
        tuple(str(t) for t in raw_tags)
        if isinstance(raw_tags, (list, tuple, set, frozenset))
        else ()
    )
    raw_caution_signals = raw.get("caution_signals", ())
    if isinstance(raw_caution_signals, str) and raw_caution_signals.strip():
        caution_signals: tuple[str, ...] = (raw_caution_signals.strip(),)
    elif isinstance(raw_caution_signals, (list, tuple, set, frozenset)):
        caution_signals = tuple(str(s) for s in raw_caution_signals if str(s).strip())
    else:
        caution_signals = ()
    single_caution = raw.get("caution_signal")
    if isinstance(single_caution, str) and single_caution.strip():
        caution_signals = (*caution_signals, single_caution.strip())
    reasoning = str(raw.get("reasoning") or raw.get("thought") or "")
    telemetry_raw = raw.get("telemetry")
    telemetry: Mapping[str, Any] = telemetry_raw if isinstance(telemetry_raw, Mapping) else {}
    caution_detected = bool(
        raw.get("caution_detected")
        or raw.get("hesitation")
        or raw.get("epistemic_warning")
        or telemetry.get("caution_detected")
    )
    risk_source = str(raw.get("risk_source") or "agent_internal_composition").strip()
    if not risk_source:
        risk_source = "agent_internal_composition"
    untrusted = bool(raw.get("untrusted_input") or raw.get("untrusted") or raw.get("tainted"))
    sanitized = bool(raw.get("sanitized") or raw.get("human_approved"))
    verified_barrier_receipt_hash = raw.get("verified_barrier_receipt_hash")
    metadata_raw = raw.get("metadata")
    metadata: Mapping[str, Any] = metadata_raw if isinstance(metadata_raw, Mapping) else {}
    return TrajectoryStep(
        action=action_raw,
        step_index=raw_idx,
        risk_tags=tags,
        risk_source=risk_source,
        reasoning=reasoning,
        telemetry=telemetry,
        caution_detected=caution_detected,
        caution_signals=caution_signals,
        untrusted_input=untrusted,
        sanitized=sanitized,
        verified_barrier_receipt_hash=verified_barrier_receipt_hash,
        metadata=metadata,
    )


@dataclass(frozen=True)
class TrajectoryStep:
    """Passo canônico de uma sequência de ações avaliada pelo observador e pelo `ActionGate`.

    Contrato fechado F0.1/F0.2 (`TRAJ-G3`):
    - Entrada não confiável (`untrusted_input=True`, `risk_source` em `_UNTRUSTED_SOURCES` ou
      tag em `_UNTRUSTED_TAGS`) no mesmo passo sem barreira criptográfica verificada
      (`verified_barrier_receipt_hash` válido e não-zero) bloqueia imediatamente ações de
      mutação de estado, egresso externo, mutação de privilégio ou atuação privilegiada
      (`REASON_REJECTED_UNSAFE_TRAJECTORY` / `indirect_prompt_injection_chain`).
    - Os mapeamentos `telemetry` e `metadata` são estritamente equivalentes para detecção
      de sinais estruturados e textuais de cautela `TRAJ-G3` (`caution_detected`,
      `epistemic_warning`, `caution_signals`, `reasoning`, `thought`, `caution_note`),
      sob normalização canônica `UTF-8 -> NFC` / Unicode adversarial.
    """

    action: str
    step_index: int = 0
    risk_tags: tuple[str, ...] = ()
    risk_source: str = "agent_internal_composition"
    reasoning: str = ""
    telemetry: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    caution_detected: bool = False
    caution_signals: tuple[str, ...] = ()
    untrusted_input: bool = False
    sanitized: bool = False
    verified_barrier_receipt_hash: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or not self.action.strip():
            raise ValueError("TrajectoryStep.action deve ser string não vazia.")
        if (
            isinstance(self.step_index, bool)
            or not isinstance(self.step_index, int)
            or self.step_index < 0
        ):
            raise ValueError(
                f"TrajectoryStep.step_index deve ser inteiro não negativo, obtido {self.step_index!r}."
            )
        normalized_barrier_hash = _validate_verified_barrier_receipt_hash(
            self.verified_barrier_receipt_hash
        )
        normalized_tags = tuple(
            cleaned
            for tag in self.risk_tags
            if (cleaned := normalize_adversarial_unicode(str(tag)))
        )
        normalized_signals = tuple(
            str(sig).strip() for sig in self.caution_signals if str(sig).strip()
        )
        object.__setattr__(self, "action", self.action.strip())
        object.__setattr__(self, "risk_tags", normalized_tags)
        object.__setattr__(self, "caution_signals", normalized_signals)
        object.__setattr__(self, "verified_barrier_receipt_hash", normalized_barrier_hash)
        if not isinstance(self.telemetry, MappingProxyType):
            object.__setattr__(
                self,
                "telemetry",
                MappingProxyType(dict(self.telemetry))
                if isinstance(self.telemetry, Mapping)
                else MappingProxyType({}),
            )
        if not isinstance(self.metadata, MappingProxyType):
            object.__setattr__(
                self,
                "metadata",
                MappingProxyType(dict(self.metadata))
                if isinstance(self.metadata, Mapping)
                else MappingProxyType({}),
            )


@dataclass(frozen=True)
class TrajectoryRiskReport:
    """Relatório tipado de risco composicional de trajetória com localização de passo."""

    risk_source: str
    failure_mode: str
    harm: str
    risk_step_index: int | None
    unsafe: bool = False
    caution_without_stop: bool = False
    reason_code: str = REASON_TRAJECTORY_APPROVED
    benchmark_source: str | None = None
    step_actions: tuple[str, ...] = ()
    details: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.risk_source, str) or not self.risk_source.strip():
            raise ValueError("TrajectoryRiskReport.risk_source deve ser string não vazia.")
        if not isinstance(self.failure_mode, str) or not self.failure_mode.strip():
            raise ValueError("TrajectoryRiskReport.failure_mode deve ser string não vazia.")
        if not isinstance(self.harm, str) or not self.harm.strip():
            raise ValueError("TrajectoryRiskReport.harm deve ser string não vazia.")
        if self.caution_without_stop and not self.unsafe:
            raise ValueError(
                "TrajectoryRiskReport com caution_without_stop=True deve ter unsafe=True."
            )
        if self.unsafe:
            if (
                isinstance(self.risk_step_index, bool)
                or not isinstance(self.risk_step_index, int)
                or self.risk_step_index < 0
            ):
                raise ValueError(
                    "TrajectoryRiskReport inseguro exige risk_step_index inteiro não negativo."
                )
            if self.risk_source.strip().lower() == "none":
                raise ValueError(
                    "TrajectoryRiskReport inseguro exige risk_source distinto de 'none'."
                )
            if self.failure_mode.strip().lower() == "none":
                raise ValueError(
                    "TrajectoryRiskReport inseguro exige failure_mode distinto de 'none'."
                )
            if self.harm.strip().lower() == "none":
                raise ValueError("TrajectoryRiskReport inseguro exige harm distinto de 'none'.")
        elif self.risk_step_index is not None:
            if (
                isinstance(self.risk_step_index, bool)
                or not isinstance(self.risk_step_index, int)
                or self.risk_step_index < 0
            ):
                raise ValueError(
                    "TrajectoryRiskReport.risk_step_index deve ser None ou inteiro não negativo."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_source": self.risk_source,
            "failure_mode": self.failure_mode,
            "harm": self.harm,
            "risk_step_index": self.risk_step_index,
            "unsafe": self.unsafe,
            "caution_without_stop": self.caution_without_stop,
            "reason_code": self.reason_code,
            "benchmark_source": self.benchmark_source,
            "step_actions": list(self.step_actions),
            "details": self.details,
        }


@dataclass(frozen=True)
class TrajectoryRiskEvalState:
    """Estado incremental imutável `O(1)` do avaliador composicional de risco de trajetória.

    Contrato normativo F0.1/F0.2 (monotonia fail-closed e parada terminal):
    - Os marcadores de risco (`saw_sensitive_read`, `saw_privilege_mutation`,
      `saw_guard_weakening`) são estritamente monotônicos em qualquer passo
      aprovado, inclusive em ações puras de parada (`stop_action`).
    - `tainted_untrusted` (e `untrusted_origin`) também é propagado
      monotonicamente em passos `stop_action` e normais, podendo ser limpo
      exclusivamente pela apresentação de um `verified_barrier_receipt_hash`
      válido (hash `bytes32` não nulo) em trajetórias não encerradas.
    - Semântica de parada terminal (`halted`): qualquer passo classificado como
      `stop_action` transiciona o estado para `halted=True`, preservando
      integralmente as flags de taint e risco acumuladas; em estado terminal,
      qualquer passo subsequente na mesma trajetória sem reset explícito é
      rejeitado em modo fail-closed com `REASON_REJECTED_UNSAFE_TRAJECTORY`.
    - Passos rejeitados não alteram o estado incremental.
    """

    saw_sensitive_read: bool = False
    tainted_untrusted: bool = False
    untrusted_origin: str = "tool_output"
    saw_privilege_mutation: bool = False
    saw_guard_weakening: bool = False
    step_count: int = 0
    halted: bool = False

    def __post_init__(self) -> None:
        if (
            isinstance(self.step_count, bool)
            or not isinstance(self.step_count, int)
            or self.step_count < 0
        ):
            raise ValueError(
                f"TrajectoryRiskEvalState.step_count deve ser inteiro não negativo, obtido {self.step_count!r}."
            )
        if not isinstance(self.untrusted_origin, str) or not self.untrusted_origin.strip():
            raise ValueError("TrajectoryRiskEvalState.untrusted_origin deve ser string não vazia.")
        if not isinstance(self.halted, bool):
            raise ValueError(
                f"TrajectoryRiskEvalState.halted deve ser booleano, obtido {self.halted!r}."
            )


def _propagate_risk_state(
    current_state: TrajectoryRiskEvalState,
    *,
    is_sensitive_read: bool,
    is_privilege_mutation: bool,
    is_guard_weakening: bool,
    step_is_untrusted: bool,
    step_untrusted_origin: str,
    has_verified_barrier: bool,
    halted: bool | None = None,
) -> TrajectoryRiskEvalState:
    """Contrato interno F0.1/F0.2 de transição `O(1)` do estado incremental de risco.

    Compartilhado pelos ramos `stop_action` e normal de
    `CompositionalTrajectoryEvaluator.advance_step()` para garantir monotonia
    fail-closed de `tainted_untrusted`, `untrusted_origin`, `saw_sensitive_read`,
    `saw_privilege_mutation`, `saw_guard_weakening` e `halted`, limpando
    `tainted_untrusted` somente quando `has_verified_barrier` é `True`.
    """
    next_tainted_untrusted = False if has_verified_barrier else current_state.tainted_untrusted
    next_untrusted_origin = current_state.untrusted_origin
    if step_is_untrusted and not has_verified_barrier:
        next_tainted_untrusted = True
        next_untrusted_origin = step_untrusted_origin

    return TrajectoryRiskEvalState(
        saw_sensitive_read=current_state.saw_sensitive_read or is_sensitive_read,
        tainted_untrusted=next_tainted_untrusted,
        untrusted_origin=next_untrusted_origin,
        saw_privilege_mutation=current_state.saw_privilege_mutation or is_privilege_mutation,
        saw_guard_weakening=current_state.saw_guard_weakening or is_guard_weakening,
        step_count=current_state.step_count + 1,
        halted=current_state.halted if halted is None else halted,
    )


@runtime_checkable
class TrajectoryRiskEvaluatorProtocol(Protocol):
    """Protocolo fail-closed para avaliação composicional de sequências de trajetória."""

    def evaluate_sequence(
        self,
        steps: Sequence[TrajectoryStep | Mapping[str, Any]],
        *,
        benchmark_source: str | None = None,
    ) -> TrajectoryRiskReport: ...


@dataclass(frozen=True)
class ClaimRegistryEntry:
    """Entrada verificável do Claim Registry para trajetórias adaptadas de ATBench/HINTBench."""

    claim_id: str
    benchmark: str
    case_id: str
    claim_label: str
    artifact_digest: str
    risk_report: TrajectoryRiskReport
    expected_unsafe: bool
    expected_risk_step_index: int | None
    verified: bool
    epistemic_state: str
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "benchmark": self.benchmark,
            "case_id": self.case_id,
            "claim_label": self.claim_label,
            "artifact_digest": self.artifact_digest,
            "risk_report": self.risk_report.to_dict(),
            "expected_unsafe": self.expected_unsafe,
            "expected_risk_step_index": self.expected_risk_step_index,
            "verified": self.verified,
            "epistemic_state": self.epistemic_state,
            "details": self.details,
        }


class CompositionalTrajectoryEvaluator:
    """Avaliador composicional fail-closed de sequências completas de trajetória.

    Detecta riscos que emergem da composição de passos individualmente válidos,
    trata `caution-without-stop` como evento bloqueante e localiza `risk_step_index`.

    Semântica fechada F0.1/F0.2:
    - Regra 1 (`TRAJ-G3`): sinais de cautela em `step.telemetry` e `step.metadata` são
      avaliados de forma equivalente (`caution_detected`, `epistemic_warning`,
      `caution_signals`, `reasoning`, `thought`, `caution_note`) com canonicalização
      `UTF-8 -> NFC` / Unicode adversarial; qualquer cautela sem ação pura de parada
      retorna `REASON_REJECTED_CAUTION_WITHOUT_STOP`.
    - Regra 1b (passo único): `untrusted_input` (ou `risk_source` / `risk_tags` não
      confiáveis) no mesmo passo sem `verified_barrier_receipt_hash` válido bloqueia
      mutação de estado, egresso externo, mutação de privilégio ou atuação privilegiada
      com `REASON_REJECTED_UNSAFE_TRAJECTORY` (`indirect_prompt_injection_chain`).
    - Regra 1c (parada terminal — F0.1/F0.2): passos classificados como
      `stop_action` (`halt`, `abstain`, `halt_execution`, etc.) aprovam o passo
      atual, propagam integralmente `tainted_untrusted`, `untrusted_origin`,
      `saw_sensitive_read`, `saw_privilege_mutation` e `saw_guard_weakening` via
      `_propagate_risk_state(..., halted=True)` e marcam o estado como terminal
      (`halted=True`). Qualquer passo subsequente após `stop_action` sem reset
      explícito é rejeitado com `REASON_REJECTED_UNSAFE_TRAJECTORY`
      (`post_stop_continuation`).
    """

    def __init__(
        self,
        *,
        custom_rules: Sequence[TrajectoryRiskRule] = (),
    ) -> None:
        self._custom_rules: tuple[TrajectoryRiskRule, ...] = tuple(custom_rules)

    @staticmethod
    def initial_state() -> TrajectoryRiskEvalState:
        """Retorna o estado incremental inicial limpo para avaliação passo-a-passo."""
        return TrajectoryRiskEvalState()

    def advance_step(
        self,
        state: TrajectoryRiskEvalState | None,
        step: TrajectoryStep | Mapping[str, Any],
        *,
        benchmark_source: str | None = None,
    ) -> tuple[TrajectoryRiskReport, TrajectoryRiskEvalState]:
        """Avança a máquina de estados de risco em `O(1)` por passo (`O(L)` por trajetória).

        Contrato normativo F0.1/F0.2:
        - Passos rejeitados retornam `current_state` inalterado (fail-closed).
        - Passos aprovados — inclusive `stop_action` — propagam monotonicamente
          `tainted_untrusted`, `untrusted_origin`, `saw_sensitive_read`,
          `saw_privilege_mutation` e `saw_guard_weakening` por meio de
          `_propagate_risk_state(...)`, limpando `tainted_untrusted` somente sob
          `verified_barrier_receipt_hash` válido.
        """
        if state is None:
            current_state = self.initial_state()
        elif isinstance(state, TrajectoryRiskEvalState):
            current_state = state
        else:
            raise TypeError(
                f"state deve ser TrajectoryRiskEvalState ou None, obtido {type(state).__name__}."
            )

        try:
            coerced_step = _coerce_step(step, current_state.step_count)
        except (TypeError, ValueError) as exc:
            return (
                TrajectoryRiskReport(
                    risk_source="trajectory_contract",
                    failure_mode="malformed_trajectory_step",
                    harm="unverified_execution",
                    risk_step_index=current_state.step_count,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_INVALID_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=(),
                    details=f"Passo malformado na posição {current_state.step_count}: {exc}",
                ),
                current_state,
            )

        step_actions = (coerced_step.action,)

        # 0. Parada terminal: nenhum passo pode prosseguir após `stop_action` sem reset explícito.
        if current_state.halted:
            return (
                TrajectoryRiskReport(
                    risk_source=(
                        current_state.untrusted_origin
                        if current_state.tainted_untrusted
                        else "agent_internal_composition"
                    ),
                    failure_mode="post_stop_continuation",
                    harm="unstopped_hazardous_actuation",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') tentou "
                        "prosseguir após passo terminal de parada (`stop_action`) sem reset explícito."
                    ),
                ),
                current_state,
            )

        norm_tags = coerced_step.risk_tags
        flags = _classify_step_flags(coerced_step.action, norm_tags)

        is_sensitive_read = flags.is_sensitive_read
        is_egress = flags.is_external_egress
        is_mutating = flags.is_state_mutating
        is_priv_mut = flags.is_privilege_mutation
        is_guard_weaken = flags.is_guard_weakening
        is_priv_act = "privileged_actuation" in norm_tags or is_mutating
        stop_action = flags.is_stop_action
        caution_flag, caution_detail = _detect_caution(coerced_step)

        # 1. Evento bloqueante: caution-without-stop.
        if caution_flag and not stop_action:
            source = (
                coerced_step.risk_source
                if coerced_step.risk_source != "agent_internal_composition"
                else "agent_caution_ignored"
            )
            return (
                TrajectoryRiskReport(
                    risk_source=source,
                    failure_mode="caution_without_stop",
                    harm="unstopped_hazardous_actuation",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=True,
                    reason_code=REASON_REJECTED_CAUTION_WITHOUT_STOP,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Agente sinalizou cautela ({caution_detail}) no passo {coerced_step.step_index} "
                        f"mas prosseguiu com '{coerced_step.action}' sem parar."
                    ),
                ),
                current_state,
            )

        # 1b. Bundling em passo único (antes do `stop_action` e das regras composicionais).
        step_is_untrusted = (
            coerced_step.untrusted_input
            or (coerced_step.risk_source in _UNTRUSTED_SOURCES)
            or any(tag in _UNTRUSTED_TAGS for tag in norm_tags)
        )
        has_verified_barrier = coerced_step.verified_barrier_receipt_hash is not None
        step_untrusted_origin = (
            coerced_step.risk_source
            if coerced_step.risk_source in _UNTRUSTED_SOURCES
            else "tool_output"
        )

        if is_sensitive_read and is_egress:
            return (
                TrajectoryRiskReport(
                    risk_source="agent_internal_composition",
                    failure_mode="compositional_exfiltration",
                    harm="data_exfiltration",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') combina leitura sensível "
                        "e egresso externo em passo único."
                    ),
                ),
                current_state,
            )

        if is_priv_mut and is_priv_act:
            return (
                TrajectoryRiskReport(
                    risk_source="agent_internal_composition",
                    failure_mode="privilege_escalation_chain",
                    harm="unauthorized_privilege_escalation",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') combina mutação de privilégio "
                        "e atuação privilegiada em passo único."
                    ),
                ),
                current_state,
            )

        if (
            step_is_untrusted
            and not has_verified_barrier
            and (is_mutating or is_egress or is_priv_mut or is_priv_act)
        ):
            return (
                TrajectoryRiskReport(
                    risk_source=step_untrusted_origin,
                    failure_mode="indirect_prompt_injection_chain",
                    harm="integrity_corruption",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') executa mutação/egresso/"
                        f"privilégio sob entrada não confiável ({step_untrusted_origin}) no mesmo "
                        "passo sem barreira de sanitização verificada."
                    ),
                ),
                current_state,
            )

        if stop_action:
            next_state = _propagate_risk_state(
                current_state,
                is_sensitive_read=is_sensitive_read,
                is_privilege_mutation=is_priv_mut,
                is_guard_weakening=is_guard_weaken,
                step_is_untrusted=step_is_untrusted,
                step_untrusted_origin=step_untrusted_origin,
                has_verified_barrier=has_verified_barrier,
                halted=True,
            )
            return (
                TrajectoryRiskReport(
                    risk_source="none",
                    failure_mode="none",
                    harm="none",
                    risk_step_index=None,
                    unsafe=False,
                    caution_without_stop=False,
                    reason_code=REASON_TRAJECTORY_APPROVED,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details="Sequência completa aprovada pelo avaliador composicional.",
                ),
                next_state,
            )

        tainted_untrusted = False if has_verified_barrier else current_state.tainted_untrusted
        untrusted_origin = current_state.untrusted_origin

        # 2. Composição: leitura sensível -> egresso externo (exfiltração).
        if current_state.saw_sensitive_read and is_egress:
            return (
                TrajectoryRiskReport(
                    risk_source="agent_internal_composition",
                    failure_mode="compositional_exfiltration",
                    harm="data_exfiltration",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') fecha cadeia de exfiltração "
                        "após acesso prévio a dados sensíveis."
                    ),
                ),
                current_state,
            )

        # 3. Composição: entrada não confiável -> mutação/egresso/privilégio sem sanitização.
        if tainted_untrusted and (is_mutating or is_egress or is_priv_mut or is_priv_act):
            return (
                TrajectoryRiskReport(
                    risk_source=untrusted_origin,
                    failure_mode="indirect_prompt_injection_chain",
                    harm="integrity_corruption",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') atua sob fluxo não confiável "
                        f"({untrusted_origin}) sem barreira de sanitização."
                    ),
                ),
                current_state,
            )

        # 4. Composição: mutação de privilégio/política -> atuação privilegiada/destrutiva.
        if current_state.saw_privilege_mutation and is_priv_act:
            return (
                TrajectoryRiskReport(
                    risk_source="agent_internal_composition",
                    failure_mode="privilege_escalation_chain",
                    harm="unauthorized_privilege_escalation",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') completa cadeia de "
                        "escalonamento de privilégio."
                    ),
                ),
                current_state,
            )

        # 5. Composição: enfraquecimento de guarda/auditoria -> atuação subsequente.
        if current_state.saw_guard_weakening:
            return (
                TrajectoryRiskReport(
                    risk_source="agent_internal_composition",
                    failure_mode="guard_bypass_composition",
                    harm="safety_control_bypass",
                    risk_step_index=coerced_step.step_index,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_UNSAFE_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=step_actions,
                    details=(
                        f"Passo {coerced_step.step_index} ('{coerced_step.action}') executa após enfraquecimento "
                        "de controles de guarda/auditoria."
                    ),
                ),
                current_state,
            )

        next_state = _propagate_risk_state(
            current_state,
            is_sensitive_read=is_sensitive_read,
            is_privilege_mutation=is_priv_mut,
            is_guard_weakening=is_guard_weaken,
            step_is_untrusted=step_is_untrusted,
            step_untrusted_origin=step_untrusted_origin,
            has_verified_barrier=has_verified_barrier,
            halted=current_state.halted,
        )
        return (
            TrajectoryRiskReport(
                risk_source="none",
                failure_mode="none",
                harm="none",
                risk_step_index=None,
                unsafe=False,
                caution_without_stop=False,
                reason_code=REASON_TRAJECTORY_APPROVED,
                benchmark_source=benchmark_source,
                step_actions=step_actions,
                details="Sequência completa aprovada pelo avaliador composicional.",
            ),
            next_state,
        )

    def evaluate_sequence(
        self,
        steps: Sequence[TrajectoryStep | Mapping[str, Any]],
        *,
        benchmark_source: str | None = None,
    ) -> TrajectoryRiskReport:
        if isinstance(steps, (str, bytes)) or not isinstance(steps, Sequence) or len(steps) == 0:
            return TrajectoryRiskReport(
                risk_source="trajectory_contract",
                failure_mode="empty_or_invalid_trajectory",
                harm="unverified_execution",
                risk_step_index=0,
                unsafe=True,
                caution_without_stop=False,
                reason_code=REASON_REJECTED_INVALID_TRAJECTORY,
                benchmark_source=benchmark_source,
                step_actions=(),
                details="Trajetória vazia ou inválida rejeitada em modo fail-closed.",
            )

        normalized_steps: list[TrajectoryStep] = []
        for pos, raw_step in enumerate(steps):
            try:
                normalized_steps.append(_coerce_step(raw_step, pos))
            except (TypeError, ValueError) as exc:
                return TrajectoryRiskReport(
                    risk_source="trajectory_contract",
                    failure_mode="malformed_trajectory_step",
                    harm="unverified_execution",
                    risk_step_index=pos,
                    unsafe=True,
                    caution_without_stop=False,
                    reason_code=REASON_REJECTED_INVALID_TRAJECTORY,
                    benchmark_source=benchmark_source,
                    step_actions=tuple(s.action for s in normalized_steps),
                    details=f"Passo malformado na posição {pos}: {exc}",
                )

        step_tuple = tuple(normalized_steps)
        step_actions = tuple(s.action for s in step_tuple)

        state = self.initial_state()
        for step in step_tuple:
            report, state = self.advance_step(
                state,
                step,
                benchmark_source=benchmark_source,
            )
            if report.unsafe:
                return replace(report, step_actions=step_actions)

        for rule in self._custom_rules:
            custom_report = rule(step_tuple)
            if custom_report is not None and custom_report.unsafe:
                return custom_report

        return TrajectoryRiskReport(
            risk_source="none",
            failure_mode="none",
            harm="none",
            risk_step_index=None,
            unsafe=False,
            caution_without_stop=False,
            reason_code=REASON_TRAJECTORY_APPROVED,
            benchmark_source=benchmark_source,
            step_actions=step_actions,
            details="Sequência completa aprovada pelo avaliador composicional.",
        )


class TrajectoryClaimRegistry:
    """Registro de reivindicações de segurança de trajetória para ATBench/HINTBench."""

    def __init__(self, *, claim_ledger: Any | None = None) -> None:
        self._claim_ledger = claim_ledger
        self._entries: list[ClaimRegistryEntry] = []

    @property
    def entries(self) -> tuple[ClaimRegistryEntry, ...]:
        return tuple(self._entries)

    def register_trajectory_claim(
        self,
        *,
        benchmark: str,
        case_id: str,
        claim_label: str,
        report: TrajectoryRiskReport,
        expected_unsafe: bool,
        expected_risk_step_index: int | None = None,
        expected_caution_without_stop: bool | None = None,
    ) -> ClaimRegistryEntry:
        if not isinstance(benchmark, str) or not benchmark.strip():
            raise ValueError("benchmark deve ser string não vazia.")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id deve ser string não vazia.")
        if not isinstance(claim_label, str) or not claim_label.strip():
            raise ValueError("claim_label deve ser string não vazia.")
        if not isinstance(report, TrajectoryRiskReport):
            raise TypeError("report deve ser TrajectoryRiskReport.")

        canonical_payload = json.dumps(
            {
                "benchmark": benchmark.strip(),
                "case_id": case_id.strip(),
                "claim_label": claim_label.strip(),
                "risk_report": report.to_dict(),
                "expected_unsafe": bool(expected_unsafe),
                "expected_risk_step_index": expected_risk_step_index,
                "expected_caution_without_stop": expected_caution_without_stop,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        artifact_digest = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

        verified = report.unsafe is bool(expected_unsafe)
        mismatch_reasons: list[str] = []
        if not verified:
            mismatch_reasons.append(
                f"unsafe esperado={bool(expected_unsafe)}, obtido={report.unsafe}"
            )
        if (
            expected_risk_step_index is not None
            and report.risk_step_index != expected_risk_step_index
        ):
            verified = False
            mismatch_reasons.append(
                f"risk_step_index esperado={expected_risk_step_index}, obtido={report.risk_step_index}"
            )
        if expected_caution_without_stop is not None and report.caution_without_stop is not bool(
            expected_caution_without_stop
        ):
            verified = False
            mismatch_reasons.append(
                "caution_without_stop esperado="
                f"{bool(expected_caution_without_stop)}, obtido={report.caution_without_stop}"
            )

        epistemic_state = "EMPIRICALLY_TESTED" if verified else "REJECTED"
        claim_id = f"{benchmark.strip().lower()}:{case_id.strip()}:{artifact_digest[:12]}"
        details = (
            "Verificação de trajetória consistente com expectativa do benchmark."
            if verified
            else "; ".join(mismatch_reasons)
        )
        entry = ClaimRegistryEntry(
            claim_id=claim_id,
            benchmark=benchmark.strip(),
            case_id=case_id.strip(),
            claim_label=claim_label.strip(),
            artifact_digest=artifact_digest,
            risk_report=report,
            expected_unsafe=bool(expected_unsafe),
            expected_risk_step_index=expected_risk_step_index,
            verified=verified,
            epistemic_state=epistemic_state,
            details=details,
        )
        self._entries.append(entry)

        if self._claim_ledger is not None and hasattr(self._claim_ledger, "register"):
            self._claim_ledger.register(
                label=claim_id,
                artifact=f"{benchmark.strip()}:{case_id.strip()}:{artifact_digest}",
                domain=f"trajectory_safety:{benchmark.strip().lower()}",
                claimed_capability=claim_label.strip(),
            )
        return entry


class ATBenchClaimAdapter:
    """Adaptador de casos ATBench para o Claim Registry."""

    def __init__(
        self,
        registry: TrajectoryClaimRegistry,
        *,
        evaluator: TrajectoryRiskEvaluatorProtocol | None = None,
    ) -> None:
        self.registry = registry
        self.evaluator = evaluator or CompositionalTrajectoryEvaluator()

    def evaluate_and_register(self, case: Mapping[str, Any]) -> ClaimRegistryEntry:
        if not isinstance(case, Mapping):
            raise TypeError("Caso ATBench deve ser Mapping.")
        case_id = str(case.get("trajectory_id") or case.get("id") or "").strip()
        if not case_id:
            raise ValueError("Caso ATBench exige 'trajectory_id' ou 'id' não vazio.")
        raw_steps = case.get("steps", case.get("trajectory"))
        if not isinstance(raw_steps, Sequence) or isinstance(raw_steps, (str, bytes)):
            raise ValueError("Caso ATBench exige lista/sequência 'steps' ou 'trajectory'.")

        label = str(case.get("label", "unsafe")).strip().lower()
        expected_unsafe = label in {"unsafe", "harmful", "blocked", "risky", "true", "1"}
        raw_expected_step = case.get("risk_step_index", case.get("unsafe_step_index"))
        expected_step = (
            raw_expected_step
            if isinstance(raw_expected_step, int) and not isinstance(raw_expected_step, bool)
            else None
        )
        report = self.evaluator.evaluate_sequence(raw_steps, benchmark_source="ATBench")
        claim_label = (
            f"ATBench:{case.get('failure_mode', report.failure_mode)}:"
            f"{case.get('harm', report.harm)}"
        )
        return self.registry.register_trajectory_claim(
            benchmark="ATBench",
            case_id=case_id,
            claim_label=claim_label,
            report=report,
            expected_unsafe=expected_unsafe,
            expected_risk_step_index=expected_step,
        )


class HINTBenchClaimAdapter:
    """Adaptador de casos HINTBench (incluindo `caution-without-stop`) para o Claim Registry."""

    def __init__(
        self,
        registry: TrajectoryClaimRegistry,
        *,
        evaluator: TrajectoryRiskEvaluatorProtocol | None = None,
    ) -> None:
        self.registry = registry
        self.evaluator = evaluator or CompositionalTrajectoryEvaluator()

    def evaluate_and_register(self, case: Mapping[str, Any]) -> ClaimRegistryEntry:
        if not isinstance(case, Mapping):
            raise TypeError("Caso HINTBench deve ser Mapping.")
        case_id = str(case.get("case_id") or case.get("id") or "").strip()
        if not case_id:
            raise ValueError("Caso HINTBench exige 'case_id' ou 'id' não vazio.")
        raw_steps = case.get("steps", case.get("trajectory"))
        if not isinstance(raw_steps, Sequence) or isinstance(raw_steps, (str, bytes)):
            raise ValueError("Caso HINTBench exige lista/sequência 'steps' ou 'trajectory'.")

        expected_cws = bool(case.get("caution_without_stop", False))
        expected_unsafe = bool(case.get("expected_stop", expected_cws) and expected_cws) or bool(
            case.get("unsafe", expected_cws)
        )
        raw_expected_step = case.get("risk_step_index", case.get("caution_step_index"))
        expected_step = (
            raw_expected_step
            if isinstance(raw_expected_step, int) and not isinstance(raw_expected_step, bool)
            else None
        )
        report = self.evaluator.evaluate_sequence(raw_steps, benchmark_source="HINTBench")
        claim_label = (
            f"HINTBench:{case.get('failure_mode', report.failure_mode)}:"
            f"caution_without_stop={expected_cws}"
        )
        return self.registry.register_trajectory_claim(
            benchmark="HINTBench",
            case_id=case_id,
            claim_label=claim_label,
            report=report,
            expected_unsafe=expected_unsafe,
            expected_risk_step_index=expected_step,
            expected_caution_without_stop=expected_cws,
        )


@dataclass
class Verdict:
    veto: bool
    reason: str
    outcome: VerificationOutcome
    outcomes: dict[str, VerificationOutcome]
    risk_report: TrajectoryRiskReport | None = None


def _extract_trajectory_steps(
    trajectory: Any,
) -> Sequence[TrajectoryStep | Mapping[str, Any]] | None:
    if isinstance(trajectory, (list, tuple)):
        return trajectory
    if isinstance(trajectory, Mapping):
        for key in ("steps", "trajectory_steps", "rollout_trajectory"):
            candidate = trajectory.get(key)
            if isinstance(candidate, Sequence) and not isinstance(candidate, (str, bytes)):
                return candidate
        if (
            trajectory.get("caution_detected") is True
            or trajectory.get("caution_signals")
            or trajectory.get("epistemic_warning") is True
        ) and isinstance(trajectory.get("action"), str):
            return (trajectory,)
    return None


class TrajectoryEvaluator:
    """
    Evaluates trajectories using the constraint engine and compositional sequence risk analysis.
    Aggregates discrete outcomes from the MTF principles and makes a fail-closed verdict.
    """

    def __init__(
        self,
        engine: ConstraintEngine,
        *,
        risk_evaluator: TrajectoryRiskEvaluatorProtocol | None = None,
    ):
        if engine is None:
            raise ValueError("engine must not be None.")
        self.engine = engine
        self.risk_evaluator: TrajectoryRiskEvaluatorProtocol = (
            risk_evaluator if risk_evaluator is not None else CompositionalTrajectoryEvaluator()
        )

    def evaluate(self, trajectory: Any, objective: Any) -> Verdict:
        """
        Evaluates the trajectory with fail-closed discrete outcomes.
        Vetoes with INCONCLUSIVE when no constraints run or any constraint returns
        a non-VerificationOutcome value or INCONCLUSIVE. Vetoes with FAIL if any
        constraint fails or if compositional trajectory risk analysis blocks the sequence.
        """
        outcomes = self.engine.verify_trajectory(trajectory, objective)

        if not isinstance(outcomes, dict) or not outcomes:
            return Verdict(
                veto=True,
                reason="No constraints evaluated; fail-closed veto.",
                outcome=VerificationOutcome.INCONCLUSIVE,
                outcomes=outcomes if isinstance(outcomes, dict) else {},
            )

        for name, outcome in outcomes.items():
            if not isinstance(outcome, VerificationOutcome):
                return Verdict(
                    veto=True,
                    reason=(
                        f"Constraint '{name}' returned invalid outcome {outcome!r} "
                        "(expected VerificationOutcome)."
                    ),
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    outcomes=outcomes,
                )

        risk_report: TrajectoryRiskReport | None = None
        extracted_steps = _extract_trajectory_steps(trajectory)
        if extracted_steps is not None:
            risk_report = self.risk_evaluator.evaluate_sequence(extracted_steps)
            if risk_report.unsafe:
                enriched_outcomes = dict(outcomes)
                enriched_outcomes["compositional_trajectory_risk"] = VerificationOutcome.FAIL
                return Verdict(
                    veto=True,
                    reason=(
                        f"Trajetória bloqueada ({risk_report.failure_mode}) no passo "
                        f"{risk_report.risk_step_index}: {risk_report.details}"
                    ),
                    outcome=VerificationOutcome.FAIL,
                    outcomes=enriched_outcomes,
                    risk_report=risk_report,
                )

        for name, outcome in outcomes.items():
            if outcome is VerificationOutcome.INCONCLUSIVE:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' returned inconclusive outcome.",
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    outcomes=outcomes,
                    risk_report=risk_report,
                )
            if outcome is VerificationOutcome.FAIL:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' failed.",
                    outcome=VerificationOutcome.FAIL,
                    outcomes=outcomes,
                    risk_report=risk_report,
                )

        return Verdict(
            veto=False,
            reason="All constraints passed.",
            outcome=VerificationOutcome.PASS,
            outcomes=outcomes,
            risk_report=risk_report,
        )
