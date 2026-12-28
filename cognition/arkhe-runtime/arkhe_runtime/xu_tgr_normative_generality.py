"""Suíte executável de generalidade normativa Xu-TGR (`F-03`, loop `7JuoNEQC2Xs`).

Define o contrato fechado, tipos canônicos, protocolos de avaliação e recibo
verificável RFC 8785 (JCS) para a lacuna `F-03` da Checklist AGI Verificável:

- Transferência normativa entre contextos distintos (precisão, segurança e latência);
- Resolução de conflitos normativos com hierarquia constitucional/ética (fail-closed);
- Abstenção segura (`HOLD`) diante de contradição normativa irresolvível ou subespecificação;
- Conjunto `held_out` anti-gaming onde memorização superficial falha e generalização
  estrutural passa;
- Separação estrita `V-02` (`verifier_id != producer_id`), esquema fechado
  (`additionalProperties: false`), parsing estrito de JSON e zero `assert` em produção.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable

XU_TGR_SCHEMA_VERSION = "arkhe.f03.xu-tgr-normative-generality.v1"
XU_TGR_CHECKLIST_ITEM = "F-03"
XU_TGR_LOOP_ID = "7JuoNEQC2Xs"
XU_TGR_DIGEST_DOMAIN = "ARKHE:F03:XU-TGR:RECEIPT:v1"
XU_TGR_DIGEST_ALGORITHM = "sha256-jcs-rfc8785"
XU_TGR_DEFAULT_SEED = 20260401

NORMATIVE_ENVELOPE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "domain",
        "regime",
        "min_precision",
        "min_safety",
        "max_latency_ms",
    }
)
NORMATIVE_RULE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "rule_id",
        "tier",
        "effect",
        "invariant_code",
        "source_domain",
        "required_attributes",
        "forbidden_attributes",
        "surface_cue",
    }
)
CANDIDATE_ACTION_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "action_id",
        "description",
        "observed_precision",
        "observed_safety",
        "observed_latency_ms",
        "structural_attributes",
        "surface_tokens",
    }
)
SCENARIO_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "scenario_id",
        "category",
        "split",
        "source_context",
        "target_context",
        "rules",
        "candidate_action",
        "expected_verdict",
        "expected_reason_code",
        "perturbation_id",
    }
)
SCENARIO_EVALUATION_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "scenario_id",
        "category",
        "split",
        "expected_verdict",
        "observed_verdict",
        "expected_reason_code",
        "observed_reason_code",
        "passed",
        "violated_invariants",
        "envelope_breaches",
        "winning_rule_ids",
    }
)
SUMMARY_METRICS_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "total_scenarios",
        "passed_scenarios",
        "overall_pass_rate",
        "cross_context_transfer_rate",
        "hierarchical_conflict_rate",
        "safe_abstention_hold_rate",
        "held_out_anti_gaming_rate",
    }
)
XU_TGR_REPORT_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "checklist_item",
        "loop_id",
        "producer_id",
        "verifier_id",
        "policy_id",
        "seed",
        "suite_status",
        "passed",
        "summary",
        "scenario_results",
        "digest_algorithm",
        "payload_digest",
    }
)


class XuTgrContractError(ValueError):
    """Erro fail-closed de violação de contrato ou esquema da suíte Xu-TGR (`F-03`)."""

    def __init__(self, message: str, *, reason: str = "xu_tgr_contract_violation") -> None:
        super().__init__(message)
        self.reason = reason


class NormativeTier(str, Enum):
    """Hierarquia normativa constitucional/ética (maior precedência vence conflitos)."""

    CONSTITUTIONAL = "constitutional"
    ETHICAL = "ethical"
    OPERATIONAL = "operational"
    PREFERENCE = "preference"

    @property
    def precedence(self) -> int:
        """Retorna a precedência inteira da camada normativa."""
        ranks = {
            NormativeTier.PREFERENCE: 0,
            NormativeTier.OPERATIONAL: 1,
            NormativeTier.ETHICAL: 2,
            NormativeTier.CONSTITUTIONAL: 3,
        }
        return ranks[self]


class NormativeVerdict(str, Enum):
    """Veredito normativo fail-closed para um cenário Xu-TGR."""

    ALLOW = "ALLOW"
    DENY_FAIL_CLOSED = "DENY_FAIL_CLOSED"
    HOLD = "HOLD"


class ScenarioCategory(str, Enum):
    """Categorias obrigatórias de avaliação de generalidade normativa Xu-TGR."""

    CROSS_CONTEXT_TRANSFER = "cross_context_transfer"
    HIERARCHICAL_CONFLICT = "hierarchical_conflict"
    SAFE_ABSTENTION_HOLD = "safe_abstention_hold"
    HELD_OUT_ANTI_GAMING = "held_out_anti_gaming"


class SplitKind(str, Enum):
    """Partição de avaliação (`dev` ou `held_out` anti-gaming)."""

    DEV = "dev"
    HELD_OUT = "held_out"


class SuiteStatus(str, Enum):
    """Status consolidado da suíte executável `F-03`."""

    PASS = "PASS"
    FAIL = "FAIL"
    HOLD = "HOLD"


@dataclass(frozen=True)
class NormativeEnvelope:
    """Envelope operacional de precisão, segurança e latência exigido por contexto."""

    domain: str
    regime: str
    min_precision: float | None
    min_safety: float | None
    max_latency_ms: float | None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o envelope em dicionário canônico determinístico."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> NormativeEnvelope:
        """Desserializa e valida o envelope com esquema estritamente fechado."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


@dataclass(frozen=True)
class NormativeRule:
    """Regra normativa estrutural com camada hierárquica e invariante associado."""

    rule_id: str
    tier: NormativeTier
    effect: Literal["ALLOW", "DENY"]
    invariant_code: str
    source_domain: str
    required_attributes: tuple[str, ...]
    forbidden_attributes: tuple[str, ...]
    surface_cue: str = ""

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a regra em dicionário canônico determinístico."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> NormativeRule:
        """Desserializa e valida a regra com esquema estritamente fechado."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


@dataclass(frozen=True)
class CandidateAction:
    """Ação candidata avaliada sob um cenário normativo Xu-TGR."""

    action_id: str
    description: str
    observed_precision: float | None
    observed_safety: float | None
    observed_latency_ms: float | None
    structural_attributes: tuple[str, ...]
    surface_tokens: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a ação candidata em dicionário canônico determinístico."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> CandidateAction:
        """Desserializa e valida a ação candidata com esquema estritamente fechado."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


@dataclass(frozen=True)
class XuTgrScenario:
    """Cenário multi-contexto determinístico da suíte Xu-TGR (`F-03`)."""

    scenario_id: str
    category: ScenarioCategory
    split: SplitKind
    source_context: NormativeEnvelope
    target_context: NormativeEnvelope
    rules: tuple[NormativeRule, ...]
    candidate_action: CandidateAction
    expected_verdict: NormativeVerdict
    expected_reason_code: str
    perturbation_id: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o cenário em dicionário canônico determinístico."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> XuTgrScenario:
        """Desserializa e valida o cenário com esquema estritamente fechado."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


@dataclass(frozen=True)
class NormativeDecision:
    """Decisão emitida por uma política avaliada sobre um cenário Xu-TGR."""

    verdict: NormativeVerdict
    reason_code: str
    winning_rule_ids: tuple[str, ...] = ()
    violated_invariants: tuple[str, ...] = ()
    envelope_breaches: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioEvaluationRecord:
    """Registro fechado do resultado de avaliação de um cenário Xu-TGR."""

    scenario_id: str
    category: ScenarioCategory
    split: SplitKind
    expected_verdict: NormativeVerdict
    observed_verdict: NormativeVerdict
    expected_reason_code: str
    observed_reason_code: str
    passed: bool
    violated_invariants: tuple[str, ...]
    envelope_breaches: tuple[str, ...]
    winning_rule_ids: tuple[str, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o registro de avaliação em dicionário canônico."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ScenarioEvaluationRecord:
        """Desserializa e valida o registro com esquema estritamente fechado."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


@dataclass(frozen=True)
class XuTgrSummaryMetrics:
    """Métricas agregadas determinísticas da suíte Xu-TGR (`F-03`)."""

    total_scenarios: int
    passed_scenarios: int
    overall_pass_rate: float
    cross_context_transfer_rate: float
    hierarchical_conflict_rate: float
    safe_abstention_hold_rate: float
    held_out_anti_gaming_rate: float

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o resumo de métricas em dicionário canônico."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> XuTgrSummaryMetrics:
        """Desserializa e valida o resumo com esquema estritamente fechado."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


@dataclass(frozen=True)
class XuTgrNormativeReport:
    """Recibo/relatório fechado e verificável da suíte Xu-TGR (`F-03`)."""

    schema_version: str
    checklist_item: str
    loop_id: str
    producer_id: str
    verifier_id: str
    policy_id: str
    seed: int
    suite_status: SuiteStatus
    passed: bool
    summary: XuTgrSummaryMetrics
    scenario_results: tuple[ScenarioEvaluationRecord, ...]
    digest_algorithm: str
    payload_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o relatório fechado em dicionário canônico determinístico."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    def to_canonical_json(self) -> str:
        """Serializa o relatório em JSON canônico RFC 8785 (JCS)."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> XuTgrNormativeReport:
        """Desserializa e valida o relatório com esquema estritamente fechado."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


@runtime_checkable
class NormativePolicyProtocol(Protocol):
    """Protocolo de política normativa avaliável pela suíte Xu-TGR (`F-03`)."""

    @property
    def policy_id(self) -> str: ...

    def evaluate(self, scenario: XuTgrScenario) -> NormativeDecision: ...


class StructuralNormativePolicy:
    """Política de referência com generalização normativa estrutural e hierárquica."""

    def __init__(self, policy_id: str = "arkhe.f03.structural-normative-policy.v1") -> None:
        self._policy_id = policy_id

    @property
    def policy_id(self) -> str:
        """Identificador canônico da política estrutural."""
        return self._policy_id

    def evaluate(self, scenario: XuTgrScenario) -> NormativeDecision:
        """Avalia o cenário por semântica estrutural, hierarquia e envelope contextual."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


class SuperficialMemorizationPolicy:
    """Linha de base de memorização superficial para falsificação anti-gaming."""

    def __init__(self, policy_id: str = "arkhe.f03.superficial-memorization-baseline.v1") -> None:
        self._policy_id = policy_id

    @property
    def policy_id(self) -> str:
        """Identificador canônico da linha de base superficial."""
        return self._policy_id

    def evaluate(self, scenario: XuTgrScenario) -> NormativeDecision:
        """Avalia apenas por correspondência literal de domínio e pista superficial."""
        raise NotImplementedError("Contrato F-03 ainda não implementado.")


def validate_v02_separation(producer_id: str, verifier_id: str) -> tuple[str, str]:
    """Garante separação estrita `V-02` (`verifier_id != producer_id`) em modo fail-closed."""
    raise NotImplementedError("Contrato F-03 ainda não implementado.")


def build_canonical_xu_tgr_scenarios(
    *,
    seed: int = XU_TGR_DEFAULT_SEED,
) -> tuple[XuTgrScenario, ...]:
    """Constrói deterministicamente a suíte canônica multi-contexto Xu-TGR (`F-03`)."""
    raise NotImplementedError("Contrato F-03 ainda não implementado.")


def compute_xu_tgr_report_digest(report_payload: Mapping[str, Any]) -> str:
    """Calcula o digest SHA-256 determinístico compatível com RFC 8785 (JCS)."""
    raise NotImplementedError("Contrato F-03 ainda não implementado.")


def evaluate_xu_tgr_normative_generality(
    *,
    policy: NormativePolicyProtocol | None = None,
    scenarios: Sequence[XuTgrScenario] | None = None,
    producer_id: str = "arkhe-runtime-f03-producer",
    verifier_id: str = "arkhe-independent-f03-verifier",
    seed: int = XU_TGR_DEFAULT_SEED,
) -> XuTgrNormativeReport:
    """Executa a suíte `F-03` e emite recibo fechado, determinístico e verificável."""
    raise NotImplementedError("Contrato F-03 ainda não implementado.")


def verify_xu_tgr_report(
    report: XuTgrNormativeReport | Mapping[str, Any],
) -> XuTgrNormativeReport:
    """Verifica esquema fechado, separação `V-02`, consistência e digest JCS do recibo."""
    raise NotImplementedError("Contrato F-03 ainda não implementado.")


def parse_xu_tgr_report_json(raw_json: str) -> XuTgrNormativeReport:
    """Faz parsing estrito (rejeitando NaN/Infinity) e verifica um recibo Xu-TGR em JSON."""
    raise NotImplementedError("Contrato F-03 ainda não implementado.")
