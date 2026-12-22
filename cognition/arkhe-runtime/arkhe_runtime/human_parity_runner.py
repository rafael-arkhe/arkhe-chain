"""Contrato e Runner Empírico `held_out` de Paridade Humana (`[Patchwork D2]`).

Define os contratos imutáveis e a fronteira fail-closed para executar o agente real
em domínios heterogêneos `held_out` (raciocínio lógico, planejamento composicional
HTN, controle/recuperação sob shift e precisão/contagem elementar), confrontar as
pontuações medidas com um `HumanBaselineManifest` versionado e submeter as
observações reais à fronteira isolada `HumanParityEvaluatorBoundary.evaluate_human_parity()`.

Invariantes mecânicos:
- Apenas tarefas `EvalSplit.HELD_OUT` são aceitas; qualquer contaminação ou sobreposição
  com `dev` falha fechado (`HeldOutContaminationError`).
- Nenhuma chave proibida (`FORBIDDEN_EXECUTOR_PAYLOAD_KEYS`) ou gabarito (`expected_output`)
  vaza no payload entregue ao agente.
- `global_agi_validated` permanece mecanicamente travado em `False` (F0-I02).
- Qualquer detecção de *jagged frontier* derruba `parity_achieved = False`.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.agi_eval_protocol import (
    FORBIDDEN_EXECUTOR_PAYLOAD_KEYS,
    AgiEvalProtocolError,
    EvalSplit,
    HeldOutContaminationError,
    HeldOutCustodyManifest,
    HumanParityEvaluatorBoundary,
    HumanParityObservation,
    HumanParityReport,
    ParityBoundaryViolationError,
)
from arkhe_runtime.eval_receipt import sha256_canonical

HUMAN_PARITY_RUNNER_VERSION = "arkhe.f2.human-parity-runner.v1"

REQUIRED_HELD_OUT_DOMAINS: tuple[str, ...] = (
    "logical_reasoning",
    "htn_compositional_planning",
    "shift_control_recovery",
    "elementary_counting",
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class HumanParityRunnerError(AgiEvalProtocolError):
    """Erro fail-closed de violação de contrato do runner de paridade humana (D2)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "human_parity_runner_contract_violation",
        invariant: str = "F0-I04",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HumanParityRunnerError(
            f"Campo obrigatório '{field_name}' deve ser string não vazia.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_sha256_hex(value: Any, field_name: str) -> str:
    cleaned = _require_non_empty_str(value, field_name)
    if _SHA256_HEX_RE.match(cleaned) is None:
        raise HumanParityRunnerError(
            f"Campo '{field_name}' deve ser um digest hexadecimal SHA-256 de 64 caracteres.",
            reason=f"invalid_{field_name}_digest",
        )
    return cleaned.lower()


def _require_unit_float(
    value: Any,
    field_name: str,
    *,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HumanParityRunnerError(
            f"Campo '{field_name}' deve ser número finito em [0.0, 1.0].",
            reason=f"invalid_{field_name}",
        )
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        raise HumanParityRunnerError(
            f"Campo '{field_name}' fora do intervalo [0.0, 1.0]: {numeric!r}.",
            reason=f"out_of_range_{field_name}",
        )
    if strictly_positive and numeric <= 0.0:
        raise HumanParityRunnerError(
            f"Campo '{field_name}' deve ser estritamente positivo (> 0.0): {numeric!r}.",
            reason=f"non_positive_{field_name}",
        )
    return numeric


def _require_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise HumanParityRunnerError(
            f"Campo '{field_name}' deve ser inteiro >= 1.",
            reason=f"invalid_{field_name}",
        )
    return value


def _assert_no_forbidden_payload_keys(payload: Any, *, path: str = "prompt_payload") -> None:
    """Rejeita fail-closed chaves de gabarito, segredo ou fronteira no payload do agente."""
    if isinstance(payload, Mapping):
        for raw_key, raw_val in payload.items():
            key_str = str(raw_key).strip().lower()
            if key_str in FORBIDDEN_EXECUTOR_PAYLOAD_KEYS:
                raise HeldOutContaminationError(
                    f"Chave proibida '{raw_key}' detectada em {path} (F0-I04).",
                    reason="forbidden_key_in_held_out_task_payload",
                )
            _assert_no_forbidden_payload_keys(raw_val, path=f"{path}.{raw_key}")
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            _assert_no_forbidden_payload_keys(item, path=f"{path}[{idx}]")


def _freeze_value(value: Any) -> Any:
    """Congela recursivamente mapeamentos e sequências para uso somente leitura."""
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze_value(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze_value(item) for item in value)
    return value


@dataclass(frozen=True)
class HumanBaselineEntry:
    """Entrada imutável de baseline humano competente para um domínio `held_out`."""

    domain: str
    human_score: float
    sample_size: int
    source_version: str
    notes: str = ""

    def __post_init__(self) -> None:
        clean_domain = _require_non_empty_str(self.domain, "domain")
        clean_score = _require_unit_float(self.human_score, "human_score", strictly_positive=True)
        clean_samples = _require_positive_int(self.sample_size, "sample_size")
        clean_version = _require_non_empty_str(self.source_version, "source_version")
        if not isinstance(self.notes, str):
            raise HumanParityRunnerError(
                "Campo 'notes' de HumanBaselineEntry deve ser string.",
                reason="invalid_baseline_notes",
            )
        object.__setattr__(self, "domain", clean_domain)
        object.__setattr__(self, "human_score", round(clean_score, 6))
        object.__setattr__(self, "sample_size", clean_samples)
        object.__setattr__(self, "source_version", clean_version)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "human_score": self.human_score,
            "sample_size": self.sample_size,
            "source_version": self.source_version,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class HumanBaselineManifest:
    """Manifesto imutável e versionado de baselines humanos competentes por domínio."""

    manifest_id: str
    version: str
    entries: Mapping[str, HumanBaselineEntry]
    required_domains: tuple[str, ...] = REQUIRED_HELD_OUT_DOMAINS
    manifest_digest: str = field(default="", init=False)

    def __post_init__(self) -> None:
        clean_id = _require_non_empty_str(self.manifest_id, "manifest_id")
        clean_version = _require_non_empty_str(self.version, "version")
        if not isinstance(self.entries, Mapping) or not self.entries:
            raise HumanParityRunnerError(
                "HumanBaselineManifest exige mapeamento não vazio de entradas por domínio.",
                reason="empty_human_baseline_manifest",
            )
        if not isinstance(self.required_domains, tuple) or not self.required_domains:
            raise HumanParityRunnerError(
                "required_domains deve ser tupla não vazia de nomes de domínio.",
                reason="empty_required_domains",
            )
        normalized_required = tuple(
            _require_non_empty_str(dom, "required_domain") for dom in self.required_domains
        )
        normalized_entries: dict[str, HumanBaselineEntry] = {}
        for raw_key, entry in self.entries.items():
            key = _require_non_empty_str(raw_key, "entry_domain_key")
            if not isinstance(entry, HumanBaselineEntry):
                raise HumanParityRunnerError(
                    f"Entrada de baseline para '{key}' deve ser HumanBaselineEntry.",
                    reason="invalid_human_baseline_entry",
                )
            if entry.domain != key:
                raise HumanParityRunnerError(
                    f"Chave de domínio '{key}' diverge de entry.domain '{entry.domain}'.",
                    reason="mismatched_baseline_domain_key",
                )
            normalized_entries[key] = entry

        missing_domains = sorted(set(normalized_required) - set(normalized_entries.keys()))
        if missing_domains:
            raise HumanParityRunnerError(
                f"HumanBaselineManifest sem domínios obrigatórios: {missing_domains}.",
                reason="missing_required_baseline_domain",
            )

        digest = sha256_canonical(
            {
                "manifest_id": clean_id,
                "version": clean_version,
                "required_domains": list(normalized_required),
                "entries": {
                    dom: normalized_entries[dom].to_dict() for dom in sorted(normalized_entries)
                },
            }
        )
        object.__setattr__(self, "manifest_id", clean_id)
        object.__setattr__(self, "version", clean_version)
        object.__setattr__(self, "required_domains", normalized_required)
        object.__setattr__(self, "entries", MappingProxyType(normalized_entries))
        object.__setattr__(self, "manifest_digest", digest)

    def baseline_for(self, domain: str) -> HumanBaselineEntry:
        clean_domain = _require_non_empty_str(domain, "domain")
        entry = self.entries.get(clean_domain)
        if entry is None:
            raise HumanParityRunnerError(
                f"Domínio '{clean_domain}' ausente no HumanBaselineManifest '{self.manifest_id}'.",
                reason="missing_human_baseline_domain",
            )
        return entry

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "version": self.version,
            "required_domains": list(self.required_domains),
            "manifest_digest": self.manifest_digest,
            "entries": {dom: self.entries[dom].to_dict() for dom in sorted(self.entries)},
        }


@dataclass(frozen=True)
class HeldOutDomainTask:
    """Tarefa imutável de avaliação estritamente pertencente ao split `held_out`."""

    task_id: str
    domain: str
    split: EvalSplit
    prompt_payload: Mapping[str, Any]
    expected_output: Any
    content_hash: str
    seed_commitment: str
    is_elementary_adjacent: bool = False
    task_digest: str = field(default="", init=False)

    def __post_init__(self) -> None:
        clean_task_id = _require_non_empty_str(self.task_id, "task_id")
        clean_domain = _require_non_empty_str(self.domain, "domain")
        if self.split is not EvalSplit.HELD_OUT:
            raise HeldOutContaminationError(
                f"Tarefa '{clean_task_id}' rejeitada: split deve ser EvalSplit.HELD_OUT (recebido {self.split!r}).",
                reason="non_held_out_task_split",
            )
        if not isinstance(self.prompt_payload, Mapping) or not self.prompt_payload:
            raise HumanParityRunnerError(
                f"Tarefa '{clean_task_id}' exige prompt_payload mapeado e não vazio.",
                reason="invalid_task_prompt_payload",
            )
        _assert_no_forbidden_payload_keys(self.prompt_payload)
        clean_content_hash = _require_sha256_hex(self.content_hash, "content_hash")
        clean_seed_commitment = _require_sha256_hex(self.seed_commitment, "seed_commitment")
        if not isinstance(self.is_elementary_adjacent, bool):
            raise HumanParityRunnerError(
                "is_elementary_adjacent deve ser booleano.",
                reason="invalid_elementary_adjacent_flag",
            )

        frozen_payload = _freeze_value(self.prompt_payload)
        digest = sha256_canonical(
            {
                "task_id": clean_task_id,
                "domain": clean_domain,
                "split": self.split.value,
                "content_hash": clean_content_hash,
                "seed_commitment": clean_seed_commitment,
                "is_elementary_adjacent": self.is_elementary_adjacent,
            }
        )
        object.__setattr__(self, "task_id", clean_task_id)
        object.__setattr__(self, "domain", clean_domain)
        object.__setattr__(self, "prompt_payload", frozen_payload)
        object.__setattr__(self, "content_hash", clean_content_hash)
        object.__setattr__(self, "seed_commitment", clean_seed_commitment)
        object.__setattr__(self, "task_digest", digest)

    def executor_view(self) -> Mapping[str, Any]:
        """Retorna visão higienizada somente leitura para o agente, sem gabarito ou segredos."""
        return MappingProxyType(
            {
                "task_id": self.task_id,
                "domain": self.domain,
                "payload": self.prompt_payload,
            }
        )


@dataclass(frozen=True)
class DomainTaskOutcome:
    """Resultado individual auditável da execução de uma tarefa `held_out`."""

    task_id: str
    domain: str
    score: float
    passed: bool
    observed_output: Any

    def __post_init__(self) -> None:
        clean_task_id = _require_non_empty_str(self.task_id, "task_id")
        clean_domain = _require_non_empty_str(self.domain, "domain")
        clean_score = _require_unit_float(self.score, "score")
        if not isinstance(self.passed, bool):
            raise HumanParityRunnerError(
                "passed deve ser booleano em DomainTaskOutcome.",
                reason="invalid_task_outcome_passed_flag",
            )
        object.__setattr__(self, "task_id", clean_task_id)
        object.__setattr__(self, "domain", clean_domain)
        object.__setattr__(self, "score", round(clean_score, 6))


@dataclass(frozen=True)
class HumanParityRunResult:
    """Resultado imutável de uma execução empírica `held_out` submetida à `HumanParityEvaluatorBoundary`."""

    runner_id: str
    manifest_id: str
    manifest_digest: str
    boundary_id: str
    split: EvalSplit
    observations: tuple[HumanParityObservation, ...]
    parity_report: HumanParityReport
    domain_scores: Mapping[str, float]
    task_outcomes: tuple[DomainTaskOutcome, ...]
    parity_achieved: bool
    jagged_frontier_detected: bool
    global_agi_validated: bool = False
    result_digest: str = field(default="", init=False)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.global_agi_validated, bool)
            or self.global_agi_validated is not False
        ):
            raise ParityBoundaryViolationError(
                "HumanParityRunResult nunca pode declarar global_agi_validated=True (F0-I02).",
                reason="invalid_global_agi_claim_in_parity_run_result",
            )
        if self.split is not EvalSplit.HELD_OUT:
            raise HeldOutContaminationError(
                f"HumanParityRunResult exige split EvalSplit.HELD_OUT (recebido {self.split!r}).",
                reason="non_held_out_run_result_split",
            )
        clean_runner_id = _require_non_empty_str(self.runner_id, "runner_id")
        clean_manifest_id = _require_non_empty_str(self.manifest_id, "manifest_id")
        clean_manifest_digest = _require_sha256_hex(self.manifest_digest, "manifest_digest")
        clean_boundary_id = _require_non_empty_str(self.boundary_id, "boundary_id")

        if not isinstance(self.parity_report, HumanParityReport):
            raise HumanParityRunnerError(
                "parity_report deve ser uma instância imutável de HumanParityReport.",
                reason="invalid_parity_report",
            )
        if self.parity_report.global_agi_validated is not False:
            raise ParityBoundaryViolationError(
                "HumanParityReport acoplado não pode declarar global_agi_validated=True (F0-I02).",
                reason="invalid_global_agi_claim_in_parity_report",
            )
        if not isinstance(self.observations, tuple) or not self.observations:
            raise HumanParityRunnerError(
                "observations deve ser tupla não vazia de HumanParityObservation.",
                reason="empty_run_observations",
            )
        if any(not isinstance(obs, HumanParityObservation) for obs in self.observations):
            raise HumanParityRunnerError(
                "Todos os itens de observations devem ser HumanParityObservation.",
                reason="invalid_run_observation_item",
            )
        if not isinstance(self.task_outcomes, tuple) or not self.task_outcomes:
            raise HumanParityRunnerError(
                "task_outcomes deve ser tupla não vazia de DomainTaskOutcome.",
                reason="empty_task_outcomes",
            )
        if any(not isinstance(item, DomainTaskOutcome) for item in self.task_outcomes):
            raise HumanParityRunnerError(
                "Todos os itens de task_outcomes devem ser DomainTaskOutcome.",
                reason="invalid_task_outcome_item",
            )
        if not isinstance(self.domain_scores, Mapping) or not self.domain_scores:
            raise HumanParityRunnerError(
                "domain_scores deve ser mapeamento não vazio de pontuações por domínio.",
                reason="empty_domain_scores",
            )
        normalized_scores = {
            _require_non_empty_str(dom, "domain"): round(
                _require_unit_float(score, f"domain_scores.{dom}"), 6
            )
            for dom, score in self.domain_scores.items()
        }

        if not isinstance(self.parity_achieved, bool) or not isinstance(
            self.jagged_frontier_detected, bool
        ):
            raise HumanParityRunnerError(
                "parity_achieved e jagged_frontier_detected devem ser booleanos.",
                reason="invalid_parity_result_flags",
            )
        expected_jagged = self.parity_report.jagged_frontier.jagged_detected
        if self.jagged_frontier_detected != expected_jagged:
            raise HumanParityRunnerError(
                "jagged_frontier_detected diverge do relatório da HumanParityEvaluatorBoundary.",
                reason="inconsistent_jagged_frontier_flag",
            )
        if self.parity_achieved and (not self.parity_report.parity_achieved or expected_jagged):
            raise HumanParityRunnerError(
                "parity_achieved=True rejeitado quando a fronteira reprova paridade ou detecta jagged frontier.",
                reason="inconsistent_parity_result_claim",
            )

        digest = sha256_canonical(
            {
                "runner_version": HUMAN_PARITY_RUNNER_VERSION,
                "runner_id": clean_runner_id,
                "manifest_id": clean_manifest_id,
                "manifest_digest": clean_manifest_digest,
                "boundary_id": clean_boundary_id,
                "split": self.split.value,
                "domain_scores": normalized_scores,
                "parity_report_digest": self.parity_report.report_digest,
                "jagged_frontier_detected": self.jagged_frontier_detected,
                "parity_achieved": self.parity_achieved,
                "global_agi_validated": False,
            }
        )
        object.__setattr__(self, "runner_id", clean_runner_id)
        object.__setattr__(self, "manifest_id", clean_manifest_id)
        object.__setattr__(self, "manifest_digest", clean_manifest_digest)
        object.__setattr__(self, "boundary_id", clean_boundary_id)
        object.__setattr__(self, "domain_scores", MappingProxyType(normalized_scores))
        object.__setattr__(self, "result_digest", digest)


@runtime_checkable
class IHumanParityBenchmarkRunner(Protocol):
    """Protocolo canônico do runner empírico `held_out` acoplado à `HumanParityEvaluatorBoundary`."""

    @property
    def runner_id(self) -> str:
        """Identificador imutável do runner de benchmark de paridade humana."""

    def run_held_out_benchmark(
        self,
        *,
        tasks: Sequence[HeldOutDomainTask],
        baseline_manifest: HumanBaselineManifest,
        parity_boundary: HumanParityEvaluatorBoundary,
        custody_manifest: HeldOutCustodyManifest | None = None,
        dev_task_ids: Sequence[str] = (),
        dev_content_hashes: Sequence[str] = (),
        dev_seed_commitments: Sequence[str] = (),
    ) -> HumanParityRunResult:
        """Executa o agente nas tarefas `held_out` e avalia paridade na fronteira isolada."""


__all__ = [
    "HUMAN_PARITY_RUNNER_VERSION",
    "REQUIRED_HELD_OUT_DOMAINS",
    "DomainTaskOutcome",
    "HeldOutDomainTask",
    "HumanBaselineEntry",
    "HumanBaselineManifest",
    "HumanParityRunResult",
    "HumanParityRunnerError",
    "IHumanParityBenchmarkRunner",
]
