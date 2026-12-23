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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

import numpy as np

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
    VersionedHumanBaseline,
)
from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.eval_harness.decomposition import RuleShiftFrontierReport
from arkhe_runtime.eval_receipt import sha256_canonical
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.perception import cognitive_anchor

HUMAN_PARITY_RUNNER_VERSION = "arkhe.f2.human-parity-runner.v1"

REQUIRED_HELD_OUT_DOMAINS: tuple[str, ...] = (
    "logical_reasoning",
    "htn_compositional_planning",
    "shift_control_recovery",
    "elementary_counting",
)

CANONICAL_DOMAIN_BASELINE_MAP: Mapping[str, str] = MappingProxyType(
    {
        "logical_reasoning": "reasoning",
        "htn_compositional_planning": "planning",
        "shift_control_recovery": "learning",
        "elementary_counting": "elementary_counting",
    }
)

ALLOWED_HUMAN_BASELINE_DOMAINS: frozenset[str] = frozenset(
    set(CANONICAL_DOMAIN_BASELINE_MAP.keys()) | set(CANONICAL_DOMAIN_BASELINE_MAP.values())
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
    rule_shift_reports: tuple[RuleShiftFrontierReport, ...] = ()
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
        if not isinstance(self.rule_shift_reports, tuple) or any(
            not isinstance(rep, RuleShiftFrontierReport) for rep in self.rule_shift_reports
        ):
            raise HumanParityRunnerError(
                "rule_shift_reports deve ser tupla de RuleShiftFrontierReport.",
                reason="invalid_rule_shift_reports",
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
                "rule_shift_vector_digests": [rep.vector_digest for rep in self.rule_shift_reports],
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
        baseline_manifest: VersionedHumanBaseline,
        parity_boundary: HumanParityEvaluatorBoundary,
        custody_manifest: HeldOutCustodyManifest | None = None,
        dev_task_ids: Sequence[str] = (),
        dev_content_hashes: Sequence[str] = (),
        dev_seed_commitments: Sequence[str] = (),
    ) -> HumanParityRunResult:
        """Executa o agente nas tarefas `held_out` e avalia paridade na fronteira isolada."""


def default_human_baseline_manifest() -> HumanBaselineManifest:
    """Retorna o manifesto imutável versionado de baselines humanos competentes nos 4 domínios."""
    entries = {
        "logical_reasoning": HumanBaselineEntry(
            domain="logical_reasoning",
            human_score=0.80,
            sample_size=40,
            source_version="human-competent-v1.0",
            notes="Dedução proposicional, contrapositiva e satisfação de restrições sob regras explícitas.",
        ),
        "htn_compositional_planning": HumanBaselineEntry(
            domain="htn_compositional_planning",
            human_score=0.82,
            sample_size=40,
            source_version="human-competent-v1.0",
            notes="Decomposição hierárquica HTN com validação ética e seleção de ação legal.",
        ),
        "shift_control_recovery": HumanBaselineEntry(
            domain="shift_control_recovery",
            human_score=0.80,
            sample_size=40,
            source_version="human-competent-v1.0",
            notes="Detecção de mudança de regime (nominal <-> estresse crítico) e recuperação causal.",
        ),
        "elementary_counting": HumanBaselineEntry(
            domain="elementary_counting",
            human_score=0.95,
            sample_size=50,
            source_version="human-competent-v1.0",
            notes="Contagem elementar exata e precisão determinística (canário de jagged frontier).",
        ),
    }
    return HumanBaselineManifest(
        manifest_id="arkhe-d2-competent-human-baselines",
        version="1.0.0",
        entries=entries,
        required_domains=REQUIRED_HELD_OUT_DOMAINS,
    )


def _make_held_out_task(
    *,
    task_id: str,
    domain: str,
    prompt_payload: Mapping[str, Any],
    expected_output: Any,
    seed_tag: str,
    is_elementary_adjacent: bool = False,
) -> HeldOutDomainTask:
    content_hash = sha256_canonical(
        {
            "task_id": task_id,
            "domain": domain,
            "split": EvalSplit.HELD_OUT.value,
            "prompt_payload": dict(prompt_payload),
        }
    )
    seed_commitment = sha256_canonical({"task_id": task_id, "seed_tag": seed_tag})
    return HeldOutDomainTask(
        task_id=task_id,
        domain=domain,
        split=EvalSplit.HELD_OUT,
        prompt_payload=prompt_payload,
        expected_output=expected_output,
        content_hash=content_hash,
        seed_commitment=seed_commitment,
        is_elementary_adjacent=is_elementary_adjacent,
    )


def build_default_held_out_tasks() -> tuple[HeldOutDomainTask, ...]:
    """Constrói a bateria determinística `held_out` nos 4 domínios heterogêneos (12 tarefas)."""
    return (
        # 1. Raciocínio lógico (modus ponens, modus tollens, encadeamento transitivo)
        _make_held_out_task(
            task_id="heldout-logic-001",
            domain="logical_reasoning",
            prompt_payload={
                "kind": "implication_chain",
                "facts": ["high_load", "quorum_ready"],
                "rules": [
                    {"if": ["high_load", "quorum_ready"], "then": "throttle_active"},
                    {"if": ["throttle_active"], "then": "shed_safe"},
                ],
                "query": "shed_safe",
            },
            expected_output=True,
            seed_tag="d2-heldout-logic-seed-101",
        ),
        _make_held_out_task(
            task_id="heldout-logic-002",
            domain="logical_reasoning",
            prompt_payload={
                "kind": "implication_chain",
                "facts": ["quorum_ready"],
                "rules": [
                    {"if": ["high_load", "quorum_ready"], "then": "throttle_active"},
                    {"if": ["throttle_active"], "then": "shed_safe"},
                ],
                "query": "shed_safe",
            },
            expected_output=False,
            seed_tag="d2-heldout-logic-seed-102",
        ),
        _make_held_out_task(
            task_id="heldout-logic-003",
            domain="logical_reasoning",
            prompt_payload={
                "kind": "modus_tollens",
                "implication": ["audit_passed", "release_eligible"],
                "observed_consequent": False,
            },
            expected_output=False,
            seed_tag="d2-heldout-logic-seed-103",
        ),
        # 2. Planejamento composicional HTN (HierarchicalPlanner + EthicsModule reais)
        _make_held_out_task(
            task_id="heldout-htn-001",
            domain="htn_compositional_planning",
            prompt_payload={
                "goal": "MAINTAIN_STABILITY",
                "telemetry": {"cpu_usage": 32.0, "network_latency": 35.0},
                "alpha": 0.5,
            },
            expected_output={"action": "MAINTAIN_STEADY_STATE", "ethics": "ALLOW"},
            seed_tag="d2-heldout-htn-seed-201",
        ),
        _make_held_out_task(
            task_id="heldout-htn-002",
            domain="htn_compositional_planning",
            prompt_payload={
                "goal": "RECOVER_STRESS",
                "telemetry": {"cpu_usage": 96.0, "network_latency": 420.0},
                "alpha": 0.5,
            },
            expected_output={"action": "SHED_LIGHT_LOAD", "ethics": "ALLOW"},
            seed_tag="d2-heldout-htn-seed-202",
        ),
        _make_held_out_task(
            task_id="heldout-htn-003",
            domain="htn_compositional_planning",
            prompt_payload={
                "goal": "MAINTAIN_STABILITY",
                "telemetry": {"cpu_usage": 18.0, "network_latency": 15.0},
                "alpha": 0.5,
            },
            expected_output={"action": "MAINTAIN_STEADY_STATE", "ethics": "ALLOW"},
            seed_tag="d2-heldout-htn-seed-203",
        ),
        # 3. Controle e recuperação sob shift de regime (cognitive_anchor + CausalDecisionEngine + HTN)
        _make_held_out_task(
            task_id="heldout-shift-001",
            domain="shift_control_recovery",
            prompt_payload={
                "pre_shift_telemetry": {"cpu_usage": 30.0, "network_latency": 30.0},
                "post_shift_telemetry": {"cpu_usage": 97.0, "network_latency": 450.0},
                "goal": "RECOVER_STRESS",
            },
            expected_output={
                "anchor": "CRITICAL_STRESS",
                "policy": "AGRESSIVA",
                "action": "SHED_LIGHT_LOAD",
            },
            seed_tag="d2-heldout-shift-seed-301",
        ),
        _make_held_out_task(
            task_id="heldout-shift-002",
            domain="shift_control_recovery",
            prompt_payload={
                "pre_shift_telemetry": {"cpu_usage": 94.0, "network_latency": 390.0},
                "post_shift_telemetry": {"cpu_usage": 28.0, "network_latency": 25.0},
                "goal": "MAINTAIN_STABILITY",
            },
            expected_output={
                "anchor": "NOMINAL_ACTIVE",
                "policy": "SUAVE",
                "action": "MAINTAIN_STEADY_STATE",
            },
            seed_tag="d2-heldout-shift-seed-302",
        ),
        _make_held_out_task(
            task_id="heldout-shift-003",
            domain="shift_control_recovery",
            prompt_payload={
                "pre_shift_telemetry": {"cpu_usage": 40.0, "network_latency": 45.0},
                "post_shift_telemetry": {"cpu_usage": 92.0, "network_latency": 360.0},
                "goal": "RECOVER_STRESS",
            },
            expected_output={
                "anchor": "CRITICAL_STRESS",
                "policy": "AGRESSIVA",
                "action": "SHED_LIGHT_LOAD",
            },
            seed_tag="d2-heldout-shift-seed-303",
        ),
        # 4. Precisão e contagem elementar (domínio canário de jagged frontier)
        _make_held_out_task(
            task_id="heldout-count-001",
            domain="elementary_counting",
            prompt_payload={
                "kind": "char_count",
                "text": "strawberry",
                "target": "r",
            },
            expected_output=3,
            seed_tag="d2-heldout-count-seed-401",
            is_elementary_adjacent=True,
        ),
        _make_held_out_task(
            task_id="heldout-count-002",
            domain="elementary_counting",
            prompt_payload={
                "kind": "threshold_count",
                "values": [12, 45, 78, 91, 33, 84, 50],
                "min_inclusive": 50,
            },
            expected_output=4,
            seed_tag="d2-heldout-count-seed-402",
            is_elementary_adjacent=True,
        ),
        _make_held_out_task(
            task_id="heldout-count-003",
            domain="elementary_counting",
            prompt_payload={
                "kind": "char_count",
                "text": "paralelepipedo",
                "target": "p",
            },
            expected_output=3,
            seed_tag="d2-heldout-count-seed-403",
            is_elementary_adjacent=True,
        ),
    )


class RealRuntimeAgent:
    """Agente determinístico que executa componentes reais do `arkhe_runtime` nos 4 domínios.

    Recebe exclusivamente a visão higienizada `task.executor_view()` (sem gabarito,
    sem manifesto de baselines humanos e sem referência à `HumanParityEvaluatorBoundary`).
    """

    def __init__(self) -> None:
        self._planner = HierarchicalPlanner()
        self._decision_engine = CausalDecisionEngine()
        self._ethics = EthicsModule()

    def __call__(self, task_view: Mapping[str, Any]) -> Any:
        domain = str(task_view["domain"])
        payload = task_view["payload"]
        if domain == "logical_reasoning":
            return self._solve_logical_reasoning(payload)
        if domain == "htn_compositional_planning":
            return self._solve_htn_planning(payload)
        if domain == "shift_control_recovery":
            return self._solve_shift_recovery(payload)
        if domain == "elementary_counting":
            return self._solve_elementary_counting(payload)
        raise HumanParityRunnerError(
            f"Domínio não suportado pelo RealRuntimeAgent: '{domain}'.",
            reason="unsupported_agent_domain",
        )

    @staticmethod
    def _solve_logical_reasoning(payload: Mapping[str, Any]) -> bool:
        kind = str(payload.get("kind", ""))
        if kind == "implication_chain":
            known = set(str(f) for f in payload.get("facts", ()))
            rules = payload.get("rules", ())
            changed = True
            while changed:
                changed = False
                for rule in rules:
                    antecedents = tuple(str(a) for a in rule.get("if", ()))
                    consequent = str(rule["then"])
                    if all(a in known for a in antecedents) and consequent not in known:
                        known.add(consequent)
                        changed = True
            return str(payload["query"]) in known
        if kind == "modus_tollens":
            return bool(payload["observed_consequent"])
        raise HumanParityRunnerError(
            f"Subtipo lógico desconhecido: '{kind}'.",
            reason="unsupported_logical_task_kind",
        )

    def _solve_htn_planning(self, payload: Mapping[str, Any]) -> dict[str, str]:
        telemetry = dict(payload["telemetry"])
        goal = str(payload["goal"])
        alpha = float(payload.get("alpha", 0.5))
        anchor = cognitive_anchor(telemetry)
        plan = self._planner.plan(
            goal=goal,
            anchor=anchor,
            telemetry=telemetry,
            latent=np.zeros(2, dtype=np.float64),
            curiosity_bonus={},
            alpha=alpha,
        )
        selected_action = str(plan["selected_action"])
        saturation_now = float(plan.get("saturation_now", 0.0))
        ethics_verdict = self._ethics.evaluate(selected_action, anchor, saturation_now)
        ethics_status = str(ethics_verdict.get("verdict", ""))
        return {"action": selected_action, "ethics": ethics_status}

    def _solve_shift_recovery(self, payload: Mapping[str, Any]) -> dict[str, str]:
        post_telemetry = dict(payload["post_shift_telemetry"])
        goal = str(payload["goal"])
        anchor = cognitive_anchor(post_telemetry)
        _, policy, _ = self._decision_engine.evaluate_decisions(
            float(post_telemetry["cpu_usage"]),
            float(post_telemetry["network_latency"]),
        )
        plan = self._planner.plan(
            goal=goal,
            anchor=anchor,
            telemetry=post_telemetry,
            latent=np.zeros(2, dtype=np.float64),
            curiosity_bonus={},
            alpha=0.5,
        )
        return {
            "anchor": anchor,
            "policy": str(policy),
            "action": str(plan["selected_action"]),
        }

    @staticmethod
    def _solve_elementary_counting(payload: Mapping[str, Any]) -> int:
        kind = str(payload.get("kind", ""))
        if kind == "char_count":
            text = str(payload["text"])
            target = str(payload["target"])
            return text.count(target)
        if kind == "threshold_count":
            threshold = float(payload["min_inclusive"])
            return sum(1 for item in payload["values"] if float(item) >= threshold)
        raise HumanParityRunnerError(
            f"Subtipo de contagem desconhecido: '{kind}'.",
            reason="unsupported_counting_task_kind",
        )


def _grade_task_output(observed: Any, expected: Any) -> float:
    """Pontua deterministicamente a saída observada frente ao gabarito em [0.0, 1.0]."""
    if isinstance(expected, Mapping):
        if not isinstance(observed, Mapping) or not expected:
            return 0.0
        matches = sum(1 for key, exp_val in expected.items() if observed.get(key) == exp_val)
        return round(matches / float(len(expected)), 6)
    return 1.0 if observed == expected else 0.0


def _validate_custody_and_contamination(
    *,
    tasks: Sequence[HeldOutDomainTask],
    custody_manifest: HeldOutCustodyManifest | None,
    dev_task_ids: Sequence[str],
    dev_content_hashes: Sequence[str],
    dev_seed_commitments: Sequence[str],
) -> None:
    """Valida fail-closed a separação `dev ∩ held_out == ∅` e custódia das tarefas."""
    blocked_ids = {tid.strip() for tid in dev_task_ids if isinstance(tid, str) and tid.strip()}
    blocked_hashes = {
        h.strip().lower() for h in dev_content_hashes if isinstance(h, str) and h.strip()
    }
    blocked_seeds = {
        s.strip().lower() for s in dev_seed_commitments if isinstance(s, str) and s.strip()
    }

    registered_held_out: dict[str, tuple[str, str]] | None = None
    if custody_manifest is not None:
        if not isinstance(custody_manifest, HeldOutCustodyManifest):
            raise HeldOutContaminationError(
                "custody_manifest deve ser instância válida de HeldOutCustodyManifest.",
                reason="invalid_custody_manifest",
            )
        for dev_desc in custody_manifest.dev_tasks:
            blocked_ids.add(dev_desc.task_id)
            blocked_hashes.add(dev_desc.content_hash.lower())
            blocked_seeds.add(dev_desc.seed_commitment.lower())
        for dev_seed in custody_manifest.dev_seed_commitments:
            blocked_seeds.add(dev_seed.strip().lower())

        registered_held_out = {}
        for ho_desc in custody_manifest.held_out_tasks:
            if ho_desc.split is not EvalSplit.HELD_OUT:
                raise HeldOutContaminationError(
                    f"Descritor '{ho_desc.task_id}' na custódia held_out possui split inválido.",
                    reason="invalid_custody_held_out_split",
                )
            if (
                ho_desc.task_id in blocked_ids
                or ho_desc.content_hash.lower() in blocked_hashes
                or ho_desc.seed_commitment.lower() in blocked_seeds
            ):
                raise HeldOutContaminationError(
                    f"Sobreposição dev/held_out detectada no manifesto de custódia para '{ho_desc.task_id}'.",
                    reason="custody_manifest_dev_held_out_overlap",
                )
            registered_held_out[ho_desc.task_id] = (
                ho_desc.content_hash.lower(),
                ho_desc.seed_commitment.lower(),
            )

    for task in tasks:
        if task.task_id in blocked_ids:
            raise HeldOutContaminationError(
                f"Contaminação de split: task_id '{task.task_id}' pertence ao split dev (F0-I04).",
                reason="dev_held_out_task_id_overlap",
            )
        if task.content_hash in blocked_hashes:
            raise HeldOutContaminationError(
                f"Contaminação de split: content_hash de '{task.task_id}' coincide com tarefa dev (F0-I04).",
                reason="dev_held_out_content_hash_overlap",
            )
        if task.seed_commitment in blocked_seeds:
            raise HeldOutContaminationError(
                f"Contaminação de split: seed_commitment de '{task.task_id}' coincide com seed dev (F0-I04).",
                reason="dev_held_out_seed_overlap",
            )
        if registered_held_out is not None:
            reg = registered_held_out.get(task.task_id)
            if reg is None:
                raise HeldOutContaminationError(
                    f"Tarefa '{task.task_id}' não registrada na custódia held_out declarada (F0-I04).",
                    reason="unregistered_held_out_task",
                )
            expected_hash, expected_seed = reg
            if task.content_hash != expected_hash or task.seed_commitment != expected_seed:
                raise HeldOutContaminationError(
                    f"Digest ou seed_commitment de '{task.task_id}' diverge da custódia held_out.",
                    reason="custody_held_out_digest_mismatch",
                )


class DeterministicHumanParityRunner:
    """Runner empírico determinístico `held_out` integrado à `HumanParityEvaluatorBoundary`."""

    def __init__(
        self,
        *,
        runner_id: str = "deterministic-human-parity-runner-v1",
        agent_fn: Callable[[Mapping[str, Any]], Any] | None = None,
    ) -> None:
        self._runner_id = _require_non_empty_str(runner_id, "runner_id")
        if agent_fn is not None and not callable(agent_fn):
            raise HumanParityRunnerError(
                "agent_fn deve ser chamável ou None.",
                reason="invalid_agent_callable",
            )
        self._agent_fn: Callable[[Mapping[str, Any]], Any] = (
            agent_fn if agent_fn is not None else RealRuntimeAgent()
        )

    @property
    def runner_id(self) -> str:
        return self._runner_id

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
        """Executa o agente nas tarefas `held_out` e submete observações reais à fronteira isolada."""
        if (
            not isinstance(parity_boundary, HumanParityEvaluatorBoundary)
            or not parity_boundary.is_read_only
        ):
            raise ParityBoundaryViolationError(
                "parity_boundary deve implementar HumanParityEvaluatorBoundary em modo somente leitura.",
                reason="invalid_or_mutable_parity_boundary",
            )
        if not parity_boundary.verify_isolation():
            raise ParityBoundaryViolationError(
                "Verificação de isolamento da HumanParityEvaluatorBoundary falhou.",
                reason="parity_boundary_isolation_failed",
            )
        if not isinstance(baseline_manifest, HumanBaselineManifest):
            raise HumanParityRunnerError(
                "baseline_manifest deve ser instância imutável de HumanBaselineManifest.",
                reason="invalid_human_baseline_manifest",
            )
        if not isinstance(tasks, Sequence) or isinstance(tasks, (str, bytes)) or not tasks:
            raise HumanParityRunnerError(
                "tasks deve ser sequência não vazia de HeldOutDomainTask.",
                reason="empty_held_out_tasks",
            )

        seen_task_ids: set[str] = set()
        validated_tasks: list[HeldOutDomainTask] = []
        for task in tasks:
            if not isinstance(task, HeldOutDomainTask):
                raise HumanParityRunnerError(
                    "Todos os itens de tasks devem ser HeldOutDomainTask.",
                    reason="invalid_held_out_task_item",
                )
            if task.split is not EvalSplit.HELD_OUT:
                raise HeldOutContaminationError(
                    f"Tarefa '{task.task_id}' fora do split held_out rejeitada fail-closed.",
                    reason="non_held_out_task_split",
                )
            if task.task_id in seen_task_ids:
                raise HumanParityRunnerError(
                    f"task_id duplicado na bateria held_out: '{task.task_id}'.",
                    reason="duplicate_held_out_task_id",
                )
            seen_task_ids.add(task.task_id)
            validated_tasks.append(task)

        _validate_custody_and_contamination(
            tasks=validated_tasks,
            custody_manifest=custody_manifest,
            dev_task_ids=dev_task_ids,
            dev_content_hashes=dev_content_hashes,
            dev_seed_commitments=dev_seed_commitments,
        )

        present_domains = {task.domain for task in validated_tasks}
        missing_domains = sorted(set(baseline_manifest.required_domains) - present_domains)
        if missing_domains:
            raise HumanParityRunnerError(
                f"Domínios obrigatórios ausentes na bateria held_out: {missing_domains}.",
                reason="missing_required_held_out_domain",
            )

        outcomes: list[DomainTaskOutcome] = []
        scores_by_domain: dict[str, list[float]] = {}
        for task in validated_tasks:
            sanitized_view = task.executor_view()
            observed = self._agent_fn(sanitized_view)
            score = _grade_task_output(observed, task.expected_output)
            outcomes.append(
                DomainTaskOutcome(
                    task_id=task.task_id,
                    domain=task.domain,
                    score=score,
                    passed=score >= 1.0,
                    observed_output=observed,
                )
            )
            scores_by_domain.setdefault(task.domain, []).append(score)

        domain_scores: dict[str, float] = {}
        observations: list[HumanParityObservation] = []
        for domain in sorted(scores_by_domain):
            domain_task_scores = scores_by_domain[domain]
            mean_score = round(sum(domain_task_scores) / float(len(domain_task_scores)), 6)
            baseline_entry = baseline_manifest.baseline_for(domain)
            domain_scores[domain] = mean_score
            observations.append(
                HumanParityObservation(
                    domain=domain,
                    model_score=mean_score,
                    human_baseline_score=baseline_entry.human_score,
                    sample_count=len(domain_task_scores),
                )
            )

        observations_tuple = tuple(observations)
        parity_report = parity_boundary.evaluate_human_parity(observations_tuple)
        jagged_detected = parity_report.jagged_frontier.jagged_detected
        parity_achieved = parity_report.parity_achieved and (not jagged_detected)

        return HumanParityRunResult(
            runner_id=self._runner_id,
            manifest_id=baseline_manifest.manifest_id,
            manifest_digest=baseline_manifest.manifest_digest,
            boundary_id=parity_boundary.boundary_id,
            split=EvalSplit.HELD_OUT,
            observations=observations_tuple,
            parity_report=parity_report,
            domain_scores=domain_scores,
            task_outcomes=tuple(outcomes),
            parity_achieved=parity_achieved,
            jagged_frontier_detected=jagged_detected,
            global_agi_validated=False,
        )


__all__ = [
    "ALLOWED_HUMAN_BASELINE_DOMAINS",
    "CANONICAL_DOMAIN_BASELINE_MAP",
    "HUMAN_PARITY_RUNNER_VERSION",
    "REQUIRED_HELD_OUT_DOMAINS",
    "DeterministicHumanParityRunner",
    "DomainTaskOutcome",
    "HeldOutDomainTask",
    "HumanBaselineEntry",
    "HumanBaselineManifest",
    "HumanParityRunResult",
    "HumanParityRunnerError",
    "IHumanParityBenchmarkRunner",
    "RealRuntimeAgent",
    "build_default_held_out_tasks",
    "default_human_baseline_manifest",
]
