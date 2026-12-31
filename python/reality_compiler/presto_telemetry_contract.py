"""Contrato canônico de telemetria SDLC PRESTO, adaptadores de proxy e trava anti-overclaim.

Define no domínio do Reality Compiler (stdlib-only):
- A taxonomia fechada **PRESTO** com exatamente **164 métricas únicas** distribuídas em
  **8 fases SDLC** (`SdlcPhase`);
- Os **4 adaptadores de proxy reais** com validação de schema fechado
  (`TravisTorrent`, `Perfherder`, `GHALogs`, `SQuaD`) e o marcador explícito para
  dados sintéticos (`SYNTHETIC_GAUSSIAN_COPULA`);
- Uma **ponte somente leitura para `dora-report.v1`** que projeta os 4 indicadores DORA
  para IDs do catálogo PRESTO sem duplicar a lógica de coleta de `scripts/dora_metrics.py`;
- A **trava epistêmica fail-closed anti-overclaim** (`PrestoClaimBoundaryError`, subclasse
  de `EpistemicLaunderingError`) que bloqueia qualquer tentativa de promover evidência de
  proxy ou sintética como predição causal de uptime em produção (`PRODUCTION_UPTIME_CAUSAL`).
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    CanonicalizationError,
    DataOrigin,
    EpistemicLaunderingError,
    RealityCompilerError,
    sha256_jcs_digest,
)

PRESTO_CONTRACT_VERSION = "presto-telemetry-contract.v1"
PRESTO_MAPPING_SCHEMA_VERSION = "presto-sdlc-mapping.v1"
PRESTO_SCOPE_BOUNDARY_PROXY_ONLY = "ci_delivery_proxy_only"
REALITY_COMPILER_INVARIANTS: tuple[str, ...] = ("RC-I01", "RC-I15")
EXPECTED_SDLC_PHASE_COUNT = 8
EXPECTED_PRESTO_METRIC_COUNT = 164
DORA_REPORT_SCHEMA_VERSION = "dora-report.v1"
PRESTO_MAPPING_SCHEMA_VERSION = "presto-sdlc-mapping.v1"


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class PrestoClaimBoundaryError(EpistemicLaunderingError):
    """Lançada quando há tentativa de promover evidência de proxy/sintético como predição causal de uptime em produção."""


class PrestoSchemaValidationError(RealityCompilerError):
    """Lançada quando um registro de proxy real ou payload `dora-report.v1` viola o schema fechado."""


# ---------------------------------------------------------------------------
# Enumerações canônicas
# ---------------------------------------------------------------------------


class SdlcPhase(str, Enum):
    """As 8 fases canônicas do ciclo de vida de desenvolvimento de software (SDLC) na taxonomia PRESTO."""

    PLANNING = "planning"
    DESIGN = "design"
    IMPLEMENTATION = "implementation"
    CODE_REVIEW = "code_review"
    BUILD_CI = "build_ci"
    TESTING_QA = "testing_qa"
    RELEASE_DEPLOYMENT = "release_deployment"
    OPERATIONS_MAINTENANCE = "operations_maintenance"


CANONICAL_SDLC_PHASES: tuple[SdlcPhase, ...] = tuple(SdlcPhase)


class ProxyDatasetKind(str, Enum):
    """Datasets de proxy reais e gerador sintético governados pela fronteira epistêmica PRESTO."""

    TRAVIS_TORRENT = "travis_torrent"
    PERFHERDER = "perfherder"
    GHALOGS = "ghalogs"
    SQUAD = "squad"
    SYNTHETIC_GAUSSIAN_COPULA = "synthetic_gaussian_copula"


class ClaimScope(str, Enum):
    """Escopo epistêmico declarado por um relatório, avaliação ou modelo sobre métricas PRESTO."""

    DESCRIPTIVE_PROXY_CORRELATION = "DESCRIPTIVE_PROXY_CORRELATION"
    BENCHMARK_DIAGNOSTIC = "BENCHMARK_DIAGNOSTIC"
    SYNTHETIC_STRESS_TEST = "SYNTHETIC_STRESS_TEST"
    CI_OBSERVATIONAL_TELEMETRY = "CI_OBSERVATIONAL_TELEMETRY"
    PRODUCTION_UPTIME_CAUSAL = "PRODUCTION_UPTIME_CAUSAL"


REAL_PROXY_DATASETS: frozenset[ProxyDatasetKind] = frozenset(
    {
        ProxyDatasetKind.TRAVIS_TORRENT,
        ProxyDatasetKind.PERFHERDER,
        ProxyDatasetKind.GHALOGS,
        ProxyDatasetKind.SQUAD,
    }
)

NON_PRODUCTION_CAUSAL_DATASETS: frozenset[ProxyDatasetKind] = frozenset(
    {
        ProxyDatasetKind.TRAVIS_TORRENT,
        ProxyDatasetKind.PERFHERDER,
        ProxyDatasetKind.GHALOGS,
        ProxyDatasetKind.SQUAD,
        ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA,
    }
)

PROXY_DATASET_DEFAULT_ORIGIN: Mapping[ProxyDatasetKind, DataOrigin] = MappingProxyType(
    {
        ProxyDatasetKind.TRAVIS_TORRENT: DataOrigin.DERIVED,
        ProxyDatasetKind.PERFHERDER: DataOrigin.DERIVED,
        ProxyDatasetKind.GHALOGS: DataOrigin.DERIVED,
        ProxyDatasetKind.SQUAD: DataOrigin.DERIVED,
        ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA: DataOrigin.SYNTHETIC,
    }
)

# Tabela explícita de tradução incremental entre `PrestoSdlcPhase` (`rafael-arkhe/arkhe`)
# e `SdlcPhase` canônico do Reality Compiler (`rafael-arkhe/arkhe-chain`).
ARKHE_TO_RC_PHASE_ALIAS: Mapping[str, SdlcPhase] = MappingProxyType(
    {
        "requirements": SdlcPhase.PLANNING,
        "design": SdlcPhase.DESIGN,
        "implementation": SdlcPhase.IMPLEMENTATION,
        "build": SdlcPhase.BUILD_CI,
        "testing": SdlcPhase.TESTING_QA,
        "release": SdlcPhase.RELEASE_DEPLOYMENT,
        "deployment": SdlcPhase.RELEASE_DEPLOYMENT,
        "operations": SdlcPhase.OPERATIONS_MAINTENANCE,
    }
)


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PrestoMetricSpec:
    """Especificação normativa imutável de uma métrica da taxonomia PRESTO."""

    metric_id: str
    name: str
    phase: SdlcPhase
    unit: str
    description: str
    dora_equivalent: str | None = None
    proxy_datasets: tuple[ProxyDatasetKind, ...] = ()


@dataclass(frozen=True)
class ProxyEvidenceRecord:
    """Registro normalizado e auditável validado por um dos 4 adaptadores de proxy reais."""

    dataset_kind: ProxyDatasetKind
    data_origin: DataOrigin
    record_id: str
    observed_at_utc: str
    phase: SdlcPhase
    metrics: Mapping[str, float | int | str | bool | None]
    raw_digest_sha256: str


@dataclass(frozen=True)
class PrestoClaimAssessment:
    """Resultado auditável da verificação da fronteira epistêmica anti-overclaim."""

    model_or_report_id: str
    dataset_kind: ProxyDatasetKind
    data_origin: DataOrigin
    claimed_scope: ClaimScope
    metric_ids: tuple[str, ...]
    allowed: bool
    boundary_note: str


@dataclass(frozen=True)
class DoraProjectedMetric:
    """Projeção somente leitura de um valor `dora-report.v1` em uma métrica do catálogo PRESTO."""

    repository: str
    window_key: str
    dora_metric: str
    presto_metric_id: str
    value: float | int | None
    data_origin: DataOrigin = DataOrigin.DERIVED
    claim_scope: ClaimScope = ClaimScope.CI_OBSERVATIONAL_TELEMETRY


@dataclass(frozen=True)
class TranslatedPrestoPhaseEntry:
    """Entrada traduzida de fase SDLC (`PrestoSdlcPhase` do `arkhe` -> `SdlcPhase` canônico)."""

    arkhe_phase: str
    rc_phase: SdlcPhase
    catalog_metric_count: int
    mapped_dora_metrics: tuple[str, ...]
    coverage_status: str
    proxy_adapter: str | None
    production_uptime_claim_allowed: bool


@dataclass(frozen=True)
class TranslatedPrestoPhaseMapping:
    """Resumo imutável e validado do bloco opcional `sdlc_presto_phase_mapping` traduzido."""

    schema_version: str
    taxonomy_total_metrics: int
    taxonomy_phases_count: int
    evidence_origin: str
    active_proxy_adapters: tuple[str, ...]
    phases: tuple[TranslatedPrestoPhaseEntry, ...]
    dora_metric_rc_phases: Mapping[str, SdlcPhase]


@dataclass(frozen=True)
class DoraV1BridgeProjection:
    """Resultado imutável da ponte somente leitura de `dora-report.v1` para a taxonomia PRESTO."""

    schema_version: str
    generated_at: str
    repositories_count: int
    projected_metrics: tuple[DoraProjectedMetric, ...]
    source_digest_sha256: str
    presto_phase_mapping_validated: bool = False
    translated_presto_mapping: TranslatedPrestoPhaseMapping | None = None


@runtime_checkable
class ProxyDatasetAdapterProtocol(Protocol):
    """Protocolo fechado para adaptadores de datasets de proxy reais PRESTO."""

    @property
    def dataset_kind(self) -> ProxyDatasetKind: ...

    @property
    def required_keys(self) -> frozenset[str]: ...

    @property
    def allowed_keys(self) -> frozenset[str]: ...

    def validate_and_normalize(self, payload: Mapping[str, Any]) -> ProxyEvidenceRecord: ...


# ---------------------------------------------------------------------------
# Catálogo fechado da Taxonomia PRESTO (164 métricas únicas em 8 fases SDLC)
# Distribuição: 18 + 18 + 24 + 20 + 22 + 22 + 20 + 20 = 164
# ---------------------------------------------------------------------------


def _build_phase_specs(
    phase: SdlcPhase,
    entries: Sequence[tuple[str, str, str, str, str | None, tuple[ProxyDatasetKind, ...]]],
) -> tuple[PrestoMetricSpec, ...]:
    prefix = f"presto.{phase.value}."
    return tuple(
        PrestoMetricSpec(
            metric_id=f"{prefix}{slug}",
            name=name,
            phase=phase,
            unit=unit,
            description=description,
            dora_equivalent=dora_eq,
            proxy_datasets=proxies,
        )
        for slug, name, unit, description, dora_eq, proxies in entries
    )


_PLANNING_METRICS = _build_phase_specs(
    SdlcPhase.PLANNING,
    (
        (
            "backlog_item_count",
            "Contagem de itens no backlog",
            "count",
            "Total de itens ativos no backlog de produto.",
            None,
            (),
        ),
        (
            "backlog_age_median_hours",
            "Idade mediana do backlog",
            "hours",
            "Tempo mediano de permanência de itens no backlog.",
            None,
            (),
        ),
        (
            "requirement_churn_rate",
            "Taxa de churn de requisitos",
            "ratio",
            "Proporção de requisitos alterados após aprovação inicial.",
            None,
            (),
        ),
        (
            "scope_creep_ratio",
            "Razão de aumento de escopo",
            "ratio",
            "Incremento líquido de escopo durante uma iteração.",
            None,
            (),
        ),
        (
            "story_point_volatility",
            "Volatilidade de estimativas",
            "ratio",
            "Desvio relativo de pontos estimados entre refinamentos.",
            None,
            (),
        ),
        (
            "sprint_commitment_ratio",
            "Taxa de cumprimento de sprint",
            "ratio",
            "Proporção de itens planejados concluídos no ciclo.",
            None,
            (),
        ),
        (
            "epic_lead_time_hours",
            "Lead time de épicos",
            "hours",
            "Tempo decorrido entre abertura e conclusão de um épico.",
            None,
            (),
        ),
        (
            "issue_triage_latency_minutes",
            "Latência de triagem de issues",
            "minutes",
            "Tempo até classificação inicial de uma issue.",
            None,
            (),
        ),
        (
            "dependency_blocking_ratio",
            "Taxa de bloqueio por dependência",
            "ratio",
            "Proporção de itens bloqueados por dependências externas.",
            None,
            (),
        ),
        (
            "spec_ambiguity_index",
            "Índice de ambiguidade de especificação",
            "score",
            "Pontuação de lacunas ou critérios não testáveis em specs.",
            None,
            (),
        ),
        (
            "milestone_slip_days",
            "Desvio de marco em dias",
            "days",
            "Diferença entre data prevista e real de marcos.",
            None,
            (),
        ),
        (
            "ticket_reopen_rate",
            "Taxa de reabertura de tickets",
            "ratio",
            "Proporção de tickets reabertos após fechamento.",
            None,
            (),
        ),
        (
            "feature_request_arrival_rate",
            "Taxa de chegada de features",
            "rate_per_day",
            "Demandas novas de funcionalidades recebidas por dia.",
            None,
            (),
        ),
        (
            "defect_to_feature_ratio",
            "Razão defeitos por feature",
            "ratio",
            "Proporção entre itens de defeito e novas funcionalidades.",
            None,
            (),
        ),
        (
            "priority_inversion_count",
            "Contagem de inversões de prioridade",
            "count",
            "Ocorrências em que itens de menor prioridade preteriram críticos.",
            None,
            (),
        ),
        (
            "work_in_progress_limit_breaches",
            "Violações de limite WIP",
            "count",
            "Número de vezes em que o limite de trabalho em curso foi excedido.",
            None,
            (),
        ),
        (
            "estimation_error_ratio",
            "Erro relativo de estimativa",
            "ratio",
            "Desvio médio absoluto entre esforço estimado e realizado.",
            None,
            (),
        ),
        (
            "roadmap_stability_score",
            "Estabilidade de roadmap",
            "score",
            "Índice de consistência dos compromissos trimestrais.",
            None,
            (),
        ),
    ),
)

_DESIGN_METRICS = _build_phase_specs(
    SdlcPhase.DESIGN,
    (
        (
            "adr_coverage_ratio",
            "Cobertura de ADRs",
            "ratio",
            "Proporção de decisões arquiteturais relevantes documentadas em ADR.",
            None,
            (),
        ),
        (
            "api_breaking_change_count",
            "Contagem de breaking changes de API",
            "count",
            "Alterações incompatíveis introduzidas em contratos públicos.",
            None,
            (),
        ),
        (
            "module_afferent_coupling",
            "Acoplamento aferente de módulos",
            "count",
            "Quantidade de módulos dependentes de um componente alvo.",
            None,
            (),
        ),
        (
            "module_efferent_coupling",
            "Acoplamento eferente de módulos",
            "count",
            "Quantidade de dependências externas consumidas por um módulo.",
            None,
            (),
        ),
        (
            "dependency_cycle_count",
            "Contagem de ciclos de dependência",
            "count",
            "Número de ciclos estruturais no grafo de módulos.",
            None,
            (),
        ),
        (
            "interface_stability_index",
            "Índice de estabilidade de interface",
            "score",
            "Medida de estabilidade de assinaturas e schemas versionados.",
            None,
            (),
        ),
        (
            "schema_evolution_churn",
            "Churn de evolução de schemas",
            "count",
            "Número de revisões incompatíveis ou migrações de schema.",
            None,
            (),
        ),
        (
            "threat_model_coverage_ratio",
            "Cobertura de modelagem de ameaças",
            "ratio",
            "Proporção de superfícies críticas cobertas por threat model.",
            None,
            (),
        ),
        (
            "rfc_review_cycle_hours",
            "Ciclo de revisão de RFC",
            "hours",
            "Tempo mediano para deliberação de propostas técnicas.",
            None,
            (),
        ),
        (
            "architectural_drift_score",
            "Pontuação de deriva arquitetural",
            "score",
            "Desvio entre dependências reais e fronteiras declaradas.",
            None,
            (),
        ),
        (
            "service_fan_out_max",
            "Fan-out máximo de serviço",
            "count",
            "Maior número de chamadas síncronas encadeadas a partir de um serviço.",
            None,
            (),
        ),
        (
            "contract_spec_completeness",
            "Completude de especificação de contrato",
            "ratio",
            "Proporção de endpoints/mensagens com schema formal fechado.",
            None,
            (),
        ),
        (
            "data_lineage_traceability_ratio",
            "Rastreabilidade de linhagem de dados",
            "ratio",
            "Proporção de fluxos de dados com proveniência declarada.",
            None,
            (),
        ),
        (
            "abstraction_instability_distance",
            "Distância da sequência principal",
            "score",
            "Equilíbrio entre abstração e instabilidade estrutural.",
            None,
            (),
        ),
        (
            "boundary_violation_count",
            "Contagem de violações de fronteira",
            "count",
            "Importações que cruzam fronteiras de domínio proibidas.",
            None,
            (),
        ),
        (
            "protocol_version_skew",
            "Assimetria de versão de protocolo",
            "count",
            "Diferença máxima de versões simultâneas em produção/staging.",
            None,
            (),
        ),
        (
            "security_control_mapping_ratio",
            "Mapeamento de controles de segurança",
            "ratio",
            "Proporção de requisitos críticos vinculados a controles verificáveis.",
            None,
            (),
        ),
        (
            "design_doc_freshness_days",
            "Atualidade de documentos de design",
            "days",
            "Idade mediana dos documentos arquiteturais ativos.",
            None,
            (),
        ),
    ),
)

_IMPLEMENTATION_METRICS = _build_phase_specs(
    SdlcPhase.IMPLEMENTATION,
    (
        (
            "commit_frequency_per_day",
            "Frequência diária de commits",
            "rate_per_day",
            "Número médio de commits integrados por dia.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "commit_size_lines_median",
            "Tamanho mediano de commit",
            "lines",
            "Mediana de linhas adicionadas e removidas por commit.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT,),
        ),
        (
            "source_code_churn_lines",
            "Churn de código-fonte",
            "lines",
            "Total de linhas alteradas em arquivos de código-fonte.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT,),
        ),
        (
            "test_code_churn_lines",
            "Churn de código de teste",
            "lines",
            "Total de linhas alteradas em suítes de teste.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT,),
        ),
        (
            "files_modified_per_commit",
            "Arquivos modificados por commit",
            "count",
            "Mediana de arquivos tocados por alteração.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT,),
        ),
        (
            "cyclomatic_complexity_mean",
            "Complexidade ciclomática média",
            "score",
            "Média de caminhos independentes por função/método.",
            None,
            (),
        ),
        (
            "cognitive_complexity_p95",
            "Complexidade cognitiva p95",
            "score",
            "Percentil 95 de complexidade cognitiva no repositório.",
            None,
            (),
        ),
        (
            "code_duplication_ratio",
            "Taxa de duplicação de código",
            "ratio",
            "Proporção de blocos duplicados na base de código.",
            None,
            (),
        ),
        (
            "static_analysis_warning_density",
            "Densidade de avisos estáticos",
            "score",
            "Avisos de análise estática por mil linhas de código.",
            None,
            (),
        ),
        (
            "type_annotation_coverage_ratio",
            "Cobertura de tipagem estática",
            "ratio",
            "Proporção de assinaturas tipadas verificadas por type checker.",
            None,
            (),
        ),
        (
            "dependency_outdated_ratio",
            "Taxa de dependências desatualizadas",
            "ratio",
            "Proporção de dependências abaixo da versão estável suportada.",
            None,
            (),
        ),
        (
            "vulnerable_dependency_count",
            "Contagem de dependências vulneráveis",
            "count",
            "Dependências com CVE conhecido acima do limiar configurado.",
            None,
            (),
        ),
        (
            "secret_leak_alert_count",
            "Alertas de vazamento de segredos",
            "count",
            "Ocorrências detectadas por scanners de credenciais.",
            None,
            (),
        ),
        (
            "branch_lifetime_hours",
            "Tempo de vida de branches",
            "hours",
            "Duração mediana entre criação e merge/exclusão de branches.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "merge_conflict_rate",
            "Taxa de conflito de merge",
            "ratio",
            "Proporção de integrações que exigiram resolução manual de conflito.",
            None,
            (),
        ),
        (
            "author_bus_factor",
            "Fator de concentração de autoria",
            "count",
            "Número mínimo de autores responsáveis por 50% do código crítico.",
            None,
            (),
        ),
        (
            "code_ownership_entropy",
            "Entropia de propriedade de código",
            "score",
            "Distribuição de contribuições por módulo.",
            None,
            (),
        ),
        (
            "hotfix_commit_ratio",
            "Taxa de commits de hotfix",
            "ratio",
            "Proporção de commits emergenciais fora do fluxo padrão.",
            None,
            (),
        ),
        (
            "rework_line_ratio",
            "Taxa de retrabalho em linhas",
            "ratio",
            "Linhas reescritas em menos de 14 dias após introdução.",
            None,
            (),
        ),
        (
            "dead_code_ratio",
            "Taxa de código morto",
            "ratio",
            "Proporção de símbolos inalcançáveis identificados estaticamente.",
            None,
            (),
        ),
        (
            "technical_debt_minutes",
            "Dívida técnica estimada",
            "minutes",
            "Esforço estimado de remediação de débitos estáticos.",
            None,
            (),
        ),
        (
            "linter_rule_suppression_count",
            "Supressões de regras de linter",
            "count",
            "Quantidade de diretivas noqa/allow suprimindo avisos.",
            None,
            (),
        ),
        (
            "binary_artifact_size_bytes",
            "Tamanho de artefato binário",
            "bytes",
            "Tamanho do artefato compilado ou pacote distribuível.",
            None,
            (ProxyDatasetKind.PERFHERDER,),
        ),
        (
            "refactor_commit_ratio",
            "Taxa de commits de refatoração",
            "ratio",
            "Proporção de commits estruturais sem alteração de comportamento externo.",
            None,
            (),
        ),
    ),
)

_CODE_REVIEW_METRICS = _build_phase_specs(
    SdlcPhase.CODE_REVIEW,
    (
        (
            "pr_lead_time_minutes",
            "Lead time de alterações (PR)",
            "minutes",
            "Tempo mediano entre primeiro commit/abertura do PR e merge (ponte DORA lead_time).",
            "lead_time",
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "pr_time_to_first_review_minutes",
            "Tempo até primeira revisão",
            "minutes",
            "Latência entre abertura do PR e primeiro comentário humano.",
            None,
            (),
        ),
        (
            "pr_review_iterations_mean",
            "Rodadas médias de revisão",
            "count",
            "Número médio de ciclos de revisão antes da aprovação.",
            None,
            (),
        ),
        (
            "pr_size_lines_p95",
            "Tamanho p95 de PR",
            "lines",
            "Percentil 95 de linhas modificadas por pull request.",
            None,
            (),
        ),
        (
            "pr_approval_latency_minutes",
            "Latência até aprovação de PR",
            "minutes",
            "Tempo decorrido entre abertura e aprovação final.",
            None,
            (),
        ),
        (
            "pr_comment_density_per_kloc",
            "Densidade de comentários por kLOC",
            "score",
            "Comentários de revisão por mil linhas alteradas.",
            None,
            (),
        ),
        (
            "pr_merge_rate",
            "Taxa de merge de PRs",
            "ratio",
            "Proporção de PRs abertos que chegam ao merge.",
            None,
            (),
        ),
        (
            "pr_abandonment_rate",
            "Taxa de abandono de PRs",
            "ratio",
            "Proporção de PRs fechados sem merge.",
            None,
            (),
        ),
        (
            "pr_rubber_stamp_ratio",
            "Taxa de aprovação sem revisão substantiva",
            "ratio",
            "Proporção de PRs aprovados sem comentários em tempo mínimo.",
            None,
            (),
        ),
        (
            "reviewer_load_gini",
            "Índice de Gini da carga de revisão",
            "score",
            "Desigualdade na distribuição de revisões entre mantenedores.",
            None,
            (),
        ),
        (
            "reviewer_participation_count",
            "Participação de revisores",
            "count",
            "Número médio de revisores distintos por PR.",
            None,
            (),
        ),
        (
            "change_request_rate",
            "Taxa de solicitação de mudanças",
            "ratio",
            "Proporção de revisões que bloqueiam merge com mudanças requeridas.",
            None,
            (),
        ),
        (
            "post_review_commit_count",
            "Commits pós-revisão",
            "count",
            "Número médio de commits adicionados após início da revisão.",
            None,
            (),
        ),
        (
            "review_depth_score",
            "Índice de profundidade da revisão",
            "score",
            "Pontuação composta de comentários técnicos acionáveis.",
            None,
            (),
        ),
        (
            "cross_team_review_ratio",
            "Taxa de revisão entre times",
            "ratio",
            "Proporção de PRs revisados por membros fora do time autor.",
            None,
            (),
        ),
        (
            "security_reviewer_signoff_ratio",
            "Cobertura de aprovação de segurança",
            "ratio",
            "Proporção de PRs sensíveis com revisão formal de segurança.",
            None,
            (),
        ),
        (
            "pr_queue_length",
            "Tamanho da fila de PRs abertos",
            "count",
            "Quantidade de PRs aguardando revisão ou merge.",
            None,
            (),
        ),
        (
            "pr_staleness_hours",
            "Estagnação mediana de PRs",
            "hours",
            "Tempo mediano sem atividade em PRs abertos.",
            None,
            (),
        ),
        (
            "bot_review_comment_ratio",
            "Proporção de comentários automatizados",
            "ratio",
            "Fração de comentários de revisão emitidos por bots/CI.",
            None,
            (),
        ),
        (
            "merge_queue_wait_minutes",
            "Espera em fila de merge",
            "minutes",
            "Tempo gasto por PRs aprovados na fila de merge.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
    ),
)

_BUILD_CI_METRICS = _build_phase_specs(
    SdlcPhase.BUILD_CI,
    (
        (
            "build_duration_seconds",
            "Duração de build CI",
            "seconds",
            "Tempo total de execução de um build de integração contínua.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "build_success_rate",
            "Taxa de sucesso de build",
            "ratio",
            "Proporção de builds concluídos com sucesso.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "build_failure_rate",
            "Taxa bruta de falha de build",
            "ratio",
            "Proporção total de builds com falha ou erro.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "change_failure_rate",
            "Taxa de falha de mudança (CFR)",
            "ratio",
            "Proporção de regressões de código sobre execuções efetivas (ponte DORA change_failure_rate).",
            "change_failure_rate",
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "infra_failure_rate",
            "Taxa de falha de infraestrutura CI",
            "ratio",
            "Proporção de falhas causadas por runner/infraestrutura sem regressão de código.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "ci_queue_wait_seconds",
            "Tempo de espera em fila CI",
            "seconds",
            "Latência antes da alocação de runner para o job.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "ci_cache_hit_ratio",
            "Taxa de acerto de cache CI",
            "ratio",
            "Proporção de execuções que reutilizam cache de build/dependências.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "ci_runner_utilization_ratio",
            "Utilização de runners CI",
            "ratio",
            "Fração de capacidade ativa dos runners disponíveis.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "ci_job_retry_rate",
            "Taxa de reexecução de jobs CI",
            "ratio",
            "Proporção de jobs que precisaram de retry manual ou automático.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "ci_cancellation_rate",
            "Taxa de cancelamento de pipelines",
            "ratio",
            "Proporção de execuções canceladas antes da conclusão.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "ci_timeout_rate",
            "Taxa de timeout em CI",
            "ratio",
            "Proporção de execuções encerradas por estouro de tempo limite.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "build_reproducibility_rate",
            "Taxa de reprodutibilidade de build",
            "ratio",
            "Proporção de builds bit-a-bit determinísticos.",
            None,
            (),
        ),
        (
            "artifact_upload_duration_seconds",
            "Duração de upload de artefatos",
            "seconds",
            "Tempo gasto publicando artefatos intermediários de CI.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "compiler_warning_count",
            "Contagem de avisos de compilador",
            "count",
            "Número de warnings emitidos durante a compilação.",
            None,
            (),
        ),
        (
            "dependency_fetch_duration_seconds",
            "Tempo de resolução de dependências",
            "seconds",
            "Duração da etapa de download e resolução de pacotes.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "workflow_step_failure_count",
            "Contagem de passos falhos em workflow",
            "count",
            "Número de steps individuais que falharam por execução.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "pipeline_concurrency_saturation",
            "Saturação de concorrência de pipeline",
            "ratio",
            "Relação entre jobs simultâneos e limite de concorrência.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "broken_main_duration_minutes",
            "Duração de branch principal quebrada",
            "minutes",
            "Tempo contínuo em que a branch principal permaneceu vermelha.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.GHALOGS),
        ),
        (
            "green_main_streak_runs",
            "Sequência verde na branch principal",
            "count",
            "Número consecutivo de execuções verdes na branch principal.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "ci_compute_minutes_per_pr",
            "Minutos de computação CI por PR",
            "minutes",
            "Consumo agregado de minutos de runner por pull request.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "sbom_generation_success_rate",
            "Taxa de geração de SBOM",
            "ratio",
            "Proporção de builds com geração válida de SBOM.",
            None,
            (),
        ),
        (
            "provenance_attestation_coverage",
            "Cobertura de atestação de proveniência",
            "ratio",
            "Proporção de artefatos com atestação criptográfica de build.",
            None,
            (),
        ),
    ),
)

_TESTING_QA_METRICS = _build_phase_specs(
    SdlcPhase.TESTING_QA,
    (
        (
            "unit_test_pass_rate",
            "Taxa de aprovação de testes unitários",
            "ratio",
            "Proporção de testes unitários aprovados.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.SQUAD),
        ),
        (
            "integration_test_pass_rate",
            "Taxa de aprovação de testes de integração",
            "ratio",
            "Proporção de testes de integração aprovados.",
            None,
            (ProxyDatasetKind.SQUAD,),
        ),
        (
            "e2e_test_pass_rate",
            "Taxa de aprovação de testes E2E",
            "ratio",
            "Proporção de cenários ponta a ponta aprovados.",
            None,
            (ProxyDatasetKind.SQUAD,),
        ),
        (
            "flaky_test_rate",
            "Taxa de testes intermitentes (flaky)",
            "ratio",
            "Proporção de testes com resultados não determinísticos no mesmo commit.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.SQUAD),
        ),
        (
            "test_execution_duration_seconds",
            "Duração de execução de testes",
            "seconds",
            "Tempo total de execução das suítes automatizadas.",
            None,
            (ProxyDatasetKind.TRAVIS_TORRENT, ProxyDatasetKind.SQUAD),
        ),
        (
            "line_coverage_ratio",
            "Cobertura de linhas",
            "ratio",
            "Proporção de linhas executadas durante testes automatizados.",
            None,
            (),
        ),
        (
            "branch_coverage_ratio",
            "Cobertura de ramificações",
            "ratio",
            "Proporção de desvios condicionais exercitados por testes.",
            None,
            (),
        ),
        (
            "mutation_score_ratio",
            "Pontuação de teste de mutação",
            "ratio",
            "Proporção de mutantes eliminados pela suíte de testes.",
            None,
            (),
        ),
        (
            "perf_regression_alert_count",
            "Contagem de alertas de regressão de performance",
            "count",
            "Alertas de regressão detectados em benchmarks contínuos.",
            None,
            (ProxyDatasetKind.PERFHERDER,),
        ),
        (
            "perf_benchmark_pct_change",
            "Variação percentual em benchmark de performance",
            "percent",
            "Mudança percentual observada em série de benchmark.",
            None,
            (ProxyDatasetKind.PERFHERDER,),
        ),
        (
            "perf_noise_coefficient_variation",
            "Coeficiente de variação de ruído de benchmark",
            "ratio",
            "Dispersão relativa das medições repetidas de performance.",
            None,
            (ProxyDatasetKind.PERFHERDER,),
        ),
        (
            "fuzz_crash_count",
            "Contagem de falhas encontradas por fuzzing",
            "count",
            "Entradas inéditas que causaram crash ou pânico em fuzzers.",
            None,
            (),
        ),
        (
            "property_test_counterexample_count",
            "Contraexemplos de testes baseados em propriedades",
            "count",
            "Violações de invariantes encontradas por property-based testing.",
            None,
            (),
        ),
        (
            "contract_test_pass_rate",
            "Taxa de aprovação de testes de contrato",
            "ratio",
            "Proporção de testes consumidor-provedor aprovados.",
            None,
            (ProxyDatasetKind.SQUAD,),
        ),
        (
            "skipped_test_ratio",
            "Taxa de testes ignorados (skipped)",
            "ratio",
            "Proporção de casos de teste pulados na execução.",
            None,
            (ProxyDatasetKind.SQUAD,),
        ),
        (
            "xfail_test_ratio",
            "Taxa de falhas esperadas (xfail)",
            "ratio",
            "Proporção de testes marcados como falha esperada.",
            None,
            (ProxyDatasetKind.SQUAD,),
        ),
        (
            "defect_escape_rate",
            "Taxa de escape de defeitos",
            "ratio",
            "Proporção de defeitos descobertos apenas após o estágio de QA.",
            None,
            (),
        ),
        (
            "qa_environment_availability",
            "Disponibilidade de ambiente de QA",
            "ratio",
            "Fração de tempo em que o ambiente de QA esteve operacional.",
            None,
            (ProxyDatasetKind.SQUAD,),
        ),
        (
            "test_suite_growth_rate",
            "Taxa de crescimento da suíte de testes",
            "ratio",
            "Variação relativa do número total de casos de teste.",
            None,
            (ProxyDatasetKind.SQUAD,),
        ),
        (
            "security_dast_finding_count",
            "Achados de segurança DAST",
            "count",
            "Vulnerabilidades detectadas por testes dinâmicos de segurança.",
            None,
            (),
        ),
        (
            "accessibility_violation_count",
            "Violações de acessibilidade",
            "count",
            "Falhas WCAG detectadas em verificações automatizadas.",
            None,
            (),
        ),
        (
            "regression_bisection_time_minutes",
            "Tempo de bisseção de regressão",
            "minutes",
            "Tempo necessário para isolar o commit culpado por regressão.",
            None,
            (ProxyDatasetKind.PERFHERDER,),
        ),
    ),
)

_RELEASE_DEPLOYMENT_METRICS = _build_phase_specs(
    SdlcPhase.RELEASE_DEPLOYMENT,
    (
        (
            "deployment_frequency_per_day",
            "Frequência de deployments por dia",
            "rate_per_day",
            "Número de entregas válidas por dia na janela analisada (ponte DORA deployment_frequency).",
            "deployment_frequency",
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "release_count",
            "Contagem de releases publicadas",
            "count",
            "Total de releases/tags publicadas na janela.",
            None,
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "deployment_duration_seconds",
            "Duração de deployment",
            "seconds",
            "Tempo decorrido do início à conclusão do rollout.",
            None,
            (),
        ),
        (
            "deployment_success_rate",
            "Taxa de sucesso de deployment",
            "ratio",
            "Proporção de rollouts concluídos sem aborto ou rollback.",
            None,
            (),
        ),
        (
            "rollback_rate",
            "Taxa de rollback",
            "ratio",
            "Proporção de deployments revertidos após promoção.",
            None,
            (),
        ),
        (
            "canary_promotion_rate",
            "Taxa de promoção de canário",
            "ratio",
            "Proporção de execuções canário promovidas a 100% do tráfego.",
            None,
            (),
        ),
        (
            "canary_abort_rate",
            "Taxa de aborto de canário",
            "ratio",
            "Proporção de canários interrompidos automaticamente por violação de SLO.",
            None,
            (),
        ),
        (
            "release_lead_time_hours",
            "Lead time de release",
            "hours",
            "Tempo entre congelamento de corte e disponibilização final.",
            None,
            (),
        ),
        (
            "artifact_signature_verification_rate",
            "Verificação de assinatura de artefato",
            "ratio",
            "Proporção de artefatos com assinatura criptográfica válida no deploy.",
            None,
            (),
        ),
        (
            "migration_execution_seconds",
            "Duração de migração de banco",
            "seconds",
            "Tempo gasto executando migrações de schema durante release.",
            None,
            (),
        ),
        (
            "feature_flag_rollout_ratio",
            "Cobertura de rollout por feature flag",
            "ratio",
            "Proporção de mudanças protegidas por flags progressivas.",
            None,
            (),
        ),
        (
            "release_freeze_violation_count",
            "Violações de congelamento de release",
            "count",
            "Alterações promovidas durante janelas de freeze.",
            None,
            (),
        ),
        (
            "deployment_batch_size_commits",
            "Tamanho do lote de deployment",
            "count",
            "Número mediano de commits agrupados em cada release.",
            None,
            (),
        ),
        (
            "config_drift_count",
            "Contagem de deriva de configuração",
            "count",
            "Divergências detectadas entre manifesto GitOps e estado ativo.",
            None,
            (),
        ),
        (
            "environment_parity_score",
            "Pontuação de paridade entre ambientes",
            "score",
            "Similaridade estrutural entre staging e produção.",
            None,
            (),
        ),
        (
            "blue_green_switchover_seconds",
            "Tempo de comutação blue-green",
            "seconds",
            "Latência de virada de tráfego entre revisões.",
            None,
            (),
        ),
        (
            "release_gate_rejection_rate",
            "Taxa de rejeição em portões de release",
            "ratio",
            "Proporção de candidatos barrados em gates pré-deploy.",
            None,
            (),
        ),
        (
            "hotfix_release_ratio",
            "Taxa de releases de hotfix",
            "ratio",
            "Proporção de releases emergenciais sobre o total.",
            None,
            (),
        ),
        (
            "helm_manifest_validation_rate",
            "Taxa de validação de manifestos",
            "ratio",
            "Proporção de manifestos/charts aprovados sem erro de política.",
            None,
            (),
        ),
        (
            "supply_chain_policy_pass_rate",
            "Conformidade de política de cadeia de suprimentos",
            "ratio",
            "Proporção de releases aderentes a políticas de proveniência e licenças.",
            None,
            (),
        ),
    ),
)

_OPERATIONS_MAINTENANCE_METRICS = _build_phase_specs(
    SdlcPhase.OPERATIONS_MAINTENANCE,
    (
        (
            "mttr_minutes",
            "Tempo médio de recuperação (MTTR)",
            "minutes",
            "Tempo de recuperação após incidente ou regressão de código (ponte DORA mttr).",
            "mttr",
            (ProxyDatasetKind.GHALOGS,),
        ),
        (
            "mttd_minutes",
            "Tempo médio de detecção (MTTD)",
            "minutes",
            "Tempo decorrido entre início de falha e disparo de alerta.",
            None,
            (),
        ),
        (
            "incident_count",
            "Contagem total de incidentes",
            "count",
            "Número de incidentes operacionais registrados no período.",
            None,
            (),
        ),
        (
            "sev1_incident_count",
            "Contagem de incidentes SEV-1",
            "count",
            "Número de incidentes críticos de severidade máxima.",
            None,
            (),
        ),
        (
            "slo_error_budget_burn_rate",
            "Taxa de queima de error budget",
            "ratio",
            "Velocidade de consumo do orçamento de erro frente ao SLO.",
            None,
            (),
        ),
        (
            "service_availability_ratio",
            "Disponibilidade observada de serviço",
            "ratio",
            "Proporção de janelas/requisições boas observadas diretamente em produção.",
            None,
            (),
        ),
        (
            "request_latency_p99_ms",
            "Latência p99 de requisições",
            "milliseconds",
            "Percentil 99 do tempo de resposta em produção.",
            None,
            (),
        ),
        (
            "request_error_5xx_ratio",
            "Taxa de erros HTTP 5xx",
            "ratio",
            "Proporção de respostas de erro interno do servidor.",
            None,
            (),
        ),
        (
            "alert_noise_ratio",
            "Taxa de ruído de alertas",
            "ratio",
            "Proporção de alertas sem ação humana necessária.",
            None,
            (),
        ),
        (
            "oncall_page_count",
            "Contagem de acionamentos de plantão",
            "count",
            "Número de páginas/escalonamentos enviados ao plantão.",
            None,
            (),
        ),
        (
            "postmortem_completion_rate",
            "Taxa de conclusão de postmortems",
            "ratio",
            "Proporção de incidentes elegíveis com análise pós-incidente concluída.",
            None,
            (),
        ),
        (
            "runbook_automation_ratio",
            "Taxa de automação de runbooks",
            "ratio",
            "Proporção de procedimentos operacionais automatizados.",
            None,
            (),
        ),
        (
            "pod_restart_rate",
            "Taxa de reinício de contêineres/pods",
            "rate_per_day",
            "Frequência de reinícios inesperados de cargas de trabalho.",
            None,
            (),
        ),
        (
            "cpu_saturation_ratio",
            "Razão de saturação de CPU",
            "ratio",
            "Fração de tempo com fila de CPU acima do limiar operacional.",
            None,
            (),
        ),
        (
            "memory_saturation_ratio",
            "Razão de saturação de memória",
            "ratio",
            "Fração de utilização de memória frente aos limites alocados.",
            None,
            (),
        ),
        (
            "disk_io_wait_ratio",
            "Razão de espera de I/O em disco",
            "ratio",
            "Percentual de tempo de CPU aguardando operações de armazenamento.",
            None,
            (),
        ),
        (
            "backup_restore_verification_rate",
            "Taxa de verificação de restauração de backup",
            "ratio",
            "Proporção de testes periódicos de restore bem-sucedidos.",
            None,
            (),
        ),
        (
            "log_ingestion_drop_rate",
            "Taxa de descarte na ingestão de logs",
            "ratio",
            "Proporção de eventos de log descartados por sobrecarga.",
            None,
            (),
        ),
        (
            "trace_sampling_coverage_ratio",
            "Cobertura de amostragem de tracing",
            "ratio",
            "Proporção de fluxos críticos instrumentados com tracing distribuído.",
            None,
            (),
        ),
        (
            "capacity_headroom_ratio",
            "Margem de capacidade (headroom)",
            "ratio",
            "Capacidade ociosa disponível para absorção de picos.",
            None,
            (),
        ),
    ),
)

PRESTO_METRIC_CATALOG: tuple[PrestoMetricSpec, ...] = (
    _PLANNING_METRICS
    + _DESIGN_METRICS
    + _IMPLEMENTATION_METRICS
    + _CODE_REVIEW_METRICS
    + _BUILD_CI_METRICS
    + _TESTING_QA_METRICS
    + _RELEASE_DEPLOYMENT_METRICS
    + _OPERATIONS_MAINTENANCE_METRICS
)

PRESTO_METRICS_BY_ID: Mapping[str, PrestoMetricSpec] = MappingProxyType(
    {spec.metric_id: spec for spec in PRESTO_METRIC_CATALOG}
)

DORA_TO_PRESTO_METRIC_ID: Mapping[str, str] = MappingProxyType(
    {
        spec.dora_equivalent: spec.metric_id
        for spec in PRESTO_METRIC_CATALOG
        if spec.dora_equivalent is not None
    }
)

DORA_TO_PRESTO_PHASE_MAP: Mapping[str, SdlcPhase] = MappingProxyType(
    {
        dora_metric: PRESTO_METRICS_BY_ID[metric_id].phase
        for dora_metric, metric_id in DORA_TO_PRESTO_METRIC_ID.items()
    }
)


def validate_presto_taxonomy_catalog(
    catalog: Sequence[PrestoMetricSpec] = PRESTO_METRIC_CATALOG,
) -> Mapping[SdlcPhase, int]:
    """Valida invariantes estruturais da taxonomia PRESTO (8 fases SDLC e 164 métricas únicas)."""
    if len(SdlcPhase) != EXPECTED_SDLC_PHASE_COUNT:
        raise PrestoSchemaValidationError(
            f"Número de fases SDLC inválido: esperado {EXPECTED_SDLC_PHASE_COUNT}, "
            f"obtido {len(SdlcPhase)}."
        )
    if len(catalog) != EXPECTED_PRESTO_METRIC_COUNT:
        raise PrestoSchemaValidationError(
            f"Catálogo PRESTO deve conter exatamente {EXPECTED_PRESTO_METRIC_COUNT} métricas, "
            f"obtido {len(catalog)}."
        )

    seen_ids: set[str] = set()
    counts: dict[SdlcPhase, int] = {phase: 0 for phase in SdlcPhase}
    for spec in catalog:
        if not isinstance(spec, PrestoMetricSpec):
            raise PrestoSchemaValidationError(
                f"Entrada inválida no catálogo PRESTO: {type(spec).__name__}."
            )
        if not spec.metric_id or spec.metric_id in seen_ids:
            raise PrestoSchemaValidationError(
                f"Métrica duplicada ou vazia no catálogo PRESTO: {spec.metric_id!r}."
            )
        expected_prefix = f"presto.{spec.phase.value}."
        if not spec.metric_id.startswith(expected_prefix):
            raise PrestoSchemaValidationError(
                f"Métrica {spec.metric_id!r} não respeita prefixo da fase {expected_prefix!r}."
            )
        seen_ids.add(spec.metric_id)
        counts[spec.phase] += 1

    empty_phases = [phase.value for phase, total in counts.items() if total == 0]
    if empty_phases:
        raise PrestoSchemaValidationError(
            f"Fases SDLC sem métricas no catálogo PRESTO: {empty_phases}."
        )
    return MappingProxyType(counts)


PRESTO_PHASE_METRIC_COUNTS: Mapping[SdlcPhase, int] = validate_presto_taxonomy_catalog(
    PRESTO_METRIC_CATALOG
)


def get_presto_metric_spec(metric_id: str) -> PrestoMetricSpec:
    """Consulta fail-closed de uma métrica no catálogo fechado PRESTO."""
    if not isinstance(metric_id, str) or metric_id not in PRESTO_METRICS_BY_ID:
        raise PrestoSchemaValidationError(
            f"Métrica desconhecida fora do catálogo fechado PRESTO: {metric_id!r}."
        )
    return PRESTO_METRICS_BY_ID[metric_id]


def get_metrics_by_phase(phase: SdlcPhase) -> tuple[PrestoMetricSpec, ...]:
    """Retorna todas as especificações de métricas pertencentes a uma fase SDLC."""
    if not isinstance(phase, SdlcPhase):
        raise PrestoSchemaValidationError(f"Fase SDLC inválida: {phase!r}.")
    return tuple(spec for spec in PRESTO_METRIC_CATALOG if spec.phase is phase)


# ---------------------------------------------------------------------------
# Interfaces / Stubs (Commit 1 fail-first — implementados no Commit 2)
# ---------------------------------------------------------------------------


class TravisTorrentAdapter:
    """Adaptador de schema fechado para registros do dataset proxy TravisTorrent."""

    dataset_kind = ProxyDatasetKind.TRAVIS_TORRENT
    required_keys: frozenset[str] = frozenset(
        {
            "tr_build_id",
            "gh_project_name",
            "tr_status",
            "tr_duration",
            "gh_build_started_at",
        }
    )
    allowed_keys: frozenset[str] = required_keys | frozenset(
        {
            "gh_is_pr",
            "git_num_all_built_commits",
            "tr_tests_run",
            "tr_tests_failed",
            "git_diff_src_churn",
            "git_diff_test_churn",
        }
    )

    def validate_and_normalize(self, payload: Mapping[str, Any]) -> ProxyEvidenceRecord:
        mapping = _require_mapping(payload, "TravisTorrent")
        _validate_closed_keys(mapping, self.required_keys, self.allowed_keys, "TravisTorrent")
        build_id = _require_strict_int(mapping["tr_build_id"], "tr_build_id", min_value=1)
        project = _require_non_empty_str(mapping["gh_project_name"], "gh_project_name")
        status = _require_enum_str(mapping["tr_status"], _TRAVIS_STATUSES, "tr_status")
        duration = _require_finite_number(mapping["tr_duration"], "tr_duration", min_value=0.0)
        observed_at = _require_utc_iso_timestamp(
            mapping["gh_build_started_at"], "gh_build_started_at"
        )

        metrics: dict[str, float | int | str | bool | None] = {
            "presto.build_ci.build_duration_seconds": duration,
            "presto.build_ci.build_success_rate": 1.0 if status == "passed" else 0.0,
            "presto.build_ci.build_failure_rate": 1.0 if status in {"failed", "errored"} else 0.0,
        }
        if "gh_is_pr" in mapping:
            _require_bool(mapping["gh_is_pr"], "gh_is_pr")
        if "git_num_all_built_commits" in mapping:
            _require_strict_int(
                mapping["git_num_all_built_commits"],
                "git_num_all_built_commits",
                min_value=0,
            )
        if "tr_tests_run" in mapping:
            tests_run = _require_strict_int(mapping["tr_tests_run"], "tr_tests_run", min_value=0)
            tests_failed = 0
            if "tr_tests_failed" in mapping:
                tests_failed = _require_strict_int(
                    mapping["tr_tests_failed"], "tr_tests_failed", min_value=0
                )
            if tests_failed > tests_run:
                raise PrestoSchemaValidationError(
                    "Campo 'tr_tests_failed' não pode exceder 'tr_tests_run' em TravisTorrent."
                )
            if tests_run > 0:
                metrics["presto.testing_qa.unit_test_pass_rate"] = round(
                    (tests_run - tests_failed) / float(tests_run), 6
                )
        elif "tr_tests_failed" in mapping:
            _require_strict_int(mapping["tr_tests_failed"], "tr_tests_failed", min_value=0)
        if "git_diff_src_churn" in mapping:
            metrics["presto.implementation.source_code_churn_lines"] = _require_strict_int(
                mapping["git_diff_src_churn"], "git_diff_src_churn", min_value=0
            )
        if "git_diff_test_churn" in mapping:
            metrics["presto.implementation.test_code_churn_lines"] = _require_strict_int(
                mapping["git_diff_test_churn"], "git_diff_test_churn", min_value=0
            )

        return ProxyEvidenceRecord(
            dataset_kind=self.dataset_kind,
            data_origin=DataOrigin.DERIVED,
            record_id=f"travis_torrent:{project}:{build_id}",
            observed_at_utc=observed_at,
            phase=SdlcPhase.BUILD_CI,
            metrics=MappingProxyType(metrics),
            raw_digest_sha256=_compute_digest_fail_closed(mapping, "TravisTorrent"),
        )


class PerfherderAdapter:
    """Adaptador de schema fechado para registros do dataset proxy Mozilla Perfherder."""

    dataset_kind = ProxyDatasetKind.PERFHERDER
    required_keys: frozenset[str] = frozenset(
        {
            "signature_id",
            "framework_id",
            "suite",
            "value",
            "push_timestamp",
        }
    )
    allowed_keys: frozenset[str] = required_keys | frozenset(
        {
            "test",
            "platform",
            "lower_is_better",
            "alert_status",
            "pct_change",
        }
    )

    def validate_and_normalize(self, payload: Mapping[str, Any]) -> ProxyEvidenceRecord:
        mapping = _require_mapping(payload, "Perfherder")
        _validate_closed_keys(mapping, self.required_keys, self.allowed_keys, "Perfherder")
        signature_id = _require_strict_int(mapping["signature_id"], "signature_id", min_value=1)
        framework_id = _require_strict_int(mapping["framework_id"], "framework_id", min_value=1)
        suite = _require_non_empty_str(mapping["suite"], "suite")
        _require_finite_number(mapping["value"], "value")
        observed_at = _require_utc_iso_timestamp(mapping["push_timestamp"], "push_timestamp")

        metrics: dict[str, float | int | str | bool | None] = {}
        if "test" in mapping:
            _require_non_empty_str(mapping["test"], "test")
        if "platform" in mapping:
            _require_non_empty_str(mapping["platform"], "platform")
        if "lower_is_better" in mapping:
            _require_bool(mapping["lower_is_better"], "lower_is_better")
        if "alert_status" in mapping:
            alert_status = _require_enum_str(
                mapping["alert_status"], _PERFHERDER_ALERT_STATUSES, "alert_status"
            )
            metrics["presto.testing_qa.perf_regression_alert_count"] = (
                1 if alert_status in {"investigating", "untriaged", "acknowledged"} else 0
            )
        if "pct_change" in mapping:
            metrics["presto.testing_qa.perf_benchmark_pct_change"] = _require_finite_number(
                mapping["pct_change"], "pct_change"
            )

        return ProxyEvidenceRecord(
            dataset_kind=self.dataset_kind,
            data_origin=DataOrigin.DERIVED,
            record_id=f"perfherder:{framework_id}:{signature_id}:{suite}",
            observed_at_utc=observed_at,
            phase=SdlcPhase.TESTING_QA,
            metrics=MappingProxyType(metrics),
            raw_digest_sha256=_compute_digest_fail_closed(mapping, "Perfherder"),
        )


class GHALogsAdapter:
    """Adaptador de schema fechado para registros do dataset proxy GHALogs (GitHub Actions)."""

    dataset_kind = ProxyDatasetKind.GHALOGS
    required_keys: frozenset[str] = frozenset(
        {
            "run_id",
            "repository",
            "workflow_name",
            "conclusion",
            "duration_seconds",
            "completed_at",
        }
    )
    allowed_keys: frozenset[str] = required_keys | frozenset(
        {
            "head_branch",
            "head_sha",
            "jobs_count",
            "failed_steps_count",
            "queue_wait_seconds",
        }
    )

    def validate_and_normalize(self, payload: Mapping[str, Any]) -> ProxyEvidenceRecord:
        mapping = _require_mapping(payload, "GHALogs")
        _validate_closed_keys(mapping, self.required_keys, self.allowed_keys, "GHALogs")
        run_id = _require_strict_int(mapping["run_id"], "run_id", min_value=1)
        repository = _require_non_empty_str(mapping["repository"], "repository")
        _require_non_empty_str(mapping["workflow_name"], "workflow_name")
        conclusion = _require_enum_str(mapping["conclusion"], _GHA_CONCLUSIONS, "conclusion")
        duration = _require_finite_number(
            mapping["duration_seconds"], "duration_seconds", min_value=0.0
        )
        observed_at = _require_utc_iso_timestamp(mapping["completed_at"], "completed_at")

        metrics: dict[str, float | int | str | bool | None] = {
            "presto.build_ci.build_duration_seconds": duration,
            "presto.build_ci.build_success_rate": 1.0 if conclusion == "success" else 0.0,
            "presto.build_ci.build_failure_rate": (
                1.0 if conclusion in {"failure", "timed_out", "startup_failure"} else 0.0
            ),
        }
        if "head_branch" in mapping:
            _require_non_empty_str(mapping["head_branch"], "head_branch")
        if "head_sha" in mapping:
            _require_non_empty_str(mapping["head_sha"], "head_sha")
        if "jobs_count" in mapping:
            _require_strict_int(mapping["jobs_count"], "jobs_count", min_value=0)
        if "failed_steps_count" in mapping:
            metrics["presto.build_ci.workflow_step_failure_count"] = _require_strict_int(
                mapping["failed_steps_count"], "failed_steps_count", min_value=0
            )
        if "queue_wait_seconds" in mapping:
            metrics["presto.build_ci.ci_queue_wait_seconds"] = _require_finite_number(
                mapping["queue_wait_seconds"], "queue_wait_seconds", min_value=0.0
            )

        return ProxyEvidenceRecord(
            dataset_kind=self.dataset_kind,
            data_origin=DataOrigin.DERIVED,
            record_id=f"ghalogs:{repository}:{run_id}",
            observed_at_utc=observed_at,
            phase=SdlcPhase.BUILD_CI,
            metrics=MappingProxyType(metrics),
            raw_digest_sha256=_compute_digest_fail_closed(mapping, "GHALogs"),
        )


class SQuaDAdapter:
    """Adaptador de schema fechado para registros do dataset proxy SQuaD (QA/Testes)."""

    dataset_kind = ProxyDatasetKind.SQUAD
    required_keys: frozenset[str] = frozenset(
        {
            "build_version",
            "project_slug",
            "environment",
            "tests_pass",
            "tests_fail",
            "created_at",
        }
    )
    allowed_keys: frozenset[str] = required_keys | frozenset(
        {
            "tests_skip",
            "tests_xfail",
            "metrics_count",
            "pass_rate",
        }
    )

    def validate_and_normalize(self, payload: Mapping[str, Any]) -> ProxyEvidenceRecord:
        mapping = _require_mapping(payload, "SQuaD")
        _validate_closed_keys(mapping, self.required_keys, self.allowed_keys, "SQuaD")
        build_version = _require_non_empty_str(mapping["build_version"], "build_version")
        project_slug = _require_non_empty_str(mapping["project_slug"], "project_slug")
        environment = _require_non_empty_str(mapping["environment"], "environment")
        tests_pass = _require_strict_int(mapping["tests_pass"], "tests_pass", min_value=0)
        tests_fail = _require_strict_int(mapping["tests_fail"], "tests_fail", min_value=0)
        observed_at = _require_utc_iso_timestamp(mapping["created_at"], "created_at")

        tests_skip = (
            _require_strict_int(mapping["tests_skip"], "tests_skip", min_value=0)
            if "tests_skip" in mapping
            else 0
        )
        tests_xfail = (
            _require_strict_int(mapping["tests_xfail"], "tests_xfail", min_value=0)
            if "tests_xfail" in mapping
            else 0
        )
        if "metrics_count" in mapping:
            _require_strict_int(mapping["metrics_count"], "metrics_count", min_value=0)

        total_executed = tests_pass + tests_fail
        total_all = total_executed + tests_skip + tests_xfail
        computed_pass_rate = (
            round(tests_pass / float(total_executed), 6) if total_executed > 0 else 0.0
        )
        pass_rate = (
            _require_finite_number(mapping["pass_rate"], "pass_rate", min_value=0.0, max_value=1.0)
            if "pass_rate" in mapping
            else computed_pass_rate
        )
        metrics: dict[str, float | int | str | bool | None] = {
            "presto.testing_qa.unit_test_pass_rate": pass_rate,
            "presto.testing_qa.skipped_test_ratio": (
                round(tests_skip / float(total_all), 6) if total_all > 0 else 0.0
            ),
            "presto.testing_qa.xfail_test_ratio": (
                round(tests_xfail / float(total_all), 6) if total_all > 0 else 0.0
            ),
        }

        return ProxyEvidenceRecord(
            dataset_kind=self.dataset_kind,
            data_origin=DataOrigin.DERIVED,
            record_id=f"squad:{project_slug}:{environment}:{build_version}",
            observed_at_utc=observed_at,
            phase=SdlcPhase.TESTING_QA,
            metrics=MappingProxyType(metrics),
            raw_digest_sha256=_compute_digest_fail_closed(mapping, "SQuaD"),
        )


PROXY_ADAPTERS: Mapping[ProxyDatasetKind, ProxyDatasetAdapterProtocol] = MappingProxyType(
    {
        ProxyDatasetKind.TRAVIS_TORRENT: TravisTorrentAdapter(),
        ProxyDatasetKind.PERFHERDER: PerfherderAdapter(),
        ProxyDatasetKind.GHALOGS: GHALogsAdapter(),
        ProxyDatasetKind.SQUAD: SQuaDAdapter(),
    }
)


_TRAVIS_STATUSES: frozenset[str] = frozenset({"passed", "failed", "errored", "canceled"})
_PERFHERDER_ALERT_STATUSES: frozenset[str] = frozenset(
    {
        "untriaged",
        "downstream",
        "reassigned",
        "invalid",
        "improvement",
        "investigating",
        "wontfix",
        "fixed",
        "backedout",
        "acknowledged",
    }
)
_GHA_CONCLUSIONS: frozenset[str] = frozenset(
    {
        "success",
        "failure",
        "cancelled",
        "timed_out",
        "skipped",
        "neutral",
        "startup_failure",
        "action_required",
    }
)
_DORA_REPORT_ROOT_KEYS: frozenset[str] = frozenset(
    {"schema_version", "generated_at", "windows_days", "repositories", "summary"}
)
_DORA_REPORT_OPTIONAL_ROOT_KEYS: frozenset[str] = frozenset({"sdlc_presto_phase_mapping"})
_DORA_REPORT_ALLOWED_ROOT_KEYS: frozenset[str] = (
    _DORA_REPORT_ROOT_KEYS | _DORA_REPORT_OPTIONAL_ROOT_KEYS
)
_PRESTO_MAPPING_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "taxonomy_total_metrics",
        "taxonomy_phases_count",
        "registered_proxy_adapters",
        "active_proxy_adapters",
        "evidence_origin",
        "epistemic_guard",
        "phases",
        "dora_metric_bindings",
    }
)
_PRESTO_EPISTEMIC_GUARD_KEYS: frozenset[str] = frozenset(
    {
        "anti_overclaim_enforced",
        "production_uptime_supported",
        "production_uptime_claim_status",
        "scope_boundary",
        "reality_compiler_invariants",
        "forbids_origins_for_production_uptime",
    }
)
_PRESTO_PHASE_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "phase",
        "catalog_metric_count",
        "mapped_dora_metrics",
        "coverage_status",
        "proxy_adapter",
        "production_uptime_claim_allowed",
    }
)
_PRESTO_METRIC_BINDING_KEYS: frozenset[str] = frozenset(
    {
        "dora_metric",
        "presto_phase",
        "proxy_adapter",
        "evidence_origin",
        "is_proxy",
        "allows_production_uptime_claim",
        "repositories_observed",
        "windows_observed",
    }
)
_PRESTO_MAPPING_PROXY_ADAPTER_NAMES: tuple[str, ...] = (
    "GHALogs",
    "Perfherder",
    "SQuaD",
    "TravisTorrent",
)
_PRESTO_MAPPING_NON_PRODUCTION_ORIGINS: frozenset[str] = frozenset(
    {"github_proxy", "external_proxy", "fixture", "synthetic"}
)
_PRESTO_MAPPING_VALID_ORIGINS: frozenset[str] = _PRESTO_MAPPING_NON_PRODUCTION_ORIGINS | frozenset(
    {"production_telemetry"}
)
_PRESTO_MAPPING_CLAIM_STATUSES: frozenset[str] = frozenset(
    {"forbidden_proxy_only", "unverified_out_of_scope", "production_uptime_claimed"}
)
_WINDOW_KEY_PATTERN = re.compile(r"^[1-9]\d*d$")
_CLAIM_ITEM_REQUIRED_KEYS: frozenset[str] = frozenset({"dataset_kind", "claimed_scope"})
_CLAIM_ITEM_ALLOWED_KEYS: frozenset[str] = _CLAIM_ITEM_REQUIRED_KEYS | frozenset(
    {"data_origin", "metric_ids"}
)


def _require_mapping(value: Any, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PrestoSchemaValidationError(
            f"Payload de {context} deve ser um mapeamento JSON; recebido {type(value).__name__}."
        )
    return value


def _validate_closed_keys(
    mapping: Mapping[str, Any],
    required: frozenset[str],
    allowed: frozenset[str],
    context: str,
) -> None:
    keys = set(mapping.keys())
    unknown = sorted(keys - allowed)
    if unknown:
        raise PrestoSchemaValidationError(
            f"Chave(s) desconhecida(s) proibida(s) no schema fechado de {context}: {unknown}."
        )
    missing = sorted(required - keys)
    if missing:
        raise PrestoSchemaValidationError(
            f"Chave(s) obrigatória(s) ausente(s) no schema fechado de {context}: {missing}."
        )


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} deve ser string não vazia; recebido {value!r}."
        )
    return value.strip()


def _require_strict_int(value: Any, field_name: str, *, min_value: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} deve ser inteiro >= {min_value} (não booleano); recebido {value!r}."
        )
    return value


def _require_finite_number(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} deve ser número finito (não booleano); recebido {value!r}."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} rejeita valor não-finito (NaN/Infinity): {value!r}."
        )
    if min_value is not None and numeric < min_value:
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} deve ser >= {min_value}; recebido {numeric}."
        )
    if max_value is not None and numeric > max_value:
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} deve ser <= {max_value}; recebido {numeric}."
        )
    return numeric


def _require_optional_finite_number(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float | None:
    if value is None:
        return None
    return _require_finite_number(value, field_name, min_value=min_value, max_value=max_value)


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} deve ser booleano; recebido {type(value).__name__}."
        )
    return value


def _require_enum_str(value: Any, allowed: frozenset[str], field_name: str) -> str:
    raw = _require_non_empty_str(value, field_name).lower()
    if raw not in allowed:
        raise PrestoSchemaValidationError(
            f"Valor inválido em {field_name!r}: {value!r}; permitido: {sorted(allowed)}."
        )
    return raw


def _require_utc_iso_timestamp(value: Any, field_name: str) -> str:
    raw = _require_non_empty_str(value, field_name)
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise PrestoSchemaValidationError(
            f"Timestamp ISO-8601 inválido em {field_name!r}: {value!r}."
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PrestoSchemaValidationError(
            f"Timestamp em {field_name!r} deve declarar fuso horário explícito (UTC): {value!r}."
        )
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _compute_digest_fail_closed(payload: Mapping[str, Any], context: str) -> str:
    try:
        return sha256_jcs_digest(payload)
    except CanonicalizationError as exc:
        raise PrestoSchemaValidationError(
            f"Falha ao canonicalizar payload de {context} em RFC 8785 JCS: {exc}"
        ) from exc


def validate_proxy_record(
    dataset_kind: ProxyDatasetKind,
    payload: Mapping[str, Any],
) -> ProxyEvidenceRecord:
    """Valida e normaliza um registro de um dos 4 datasets de proxy reais em modo fail-closed."""
    if not isinstance(dataset_kind, ProxyDatasetKind):
        raise PrestoSchemaValidationError(f"Tipo de dataset proxy inválido: {dataset_kind!r}.")
    if dataset_kind is ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA:
        raise PrestoClaimBoundaryError(
            "Dataset sintético SYNTHETIC_GAUSSIAN_COPULA não pode ser ingerido como adaptador de proxy real."
        )
    adapter = PROXY_ADAPTERS.get(dataset_kind)
    if adapter is None:
        raise PrestoSchemaValidationError(
            f"Adaptador ausente para o dataset proxy: {dataset_kind.value!r}."
        )
    return adapter.validate_and_normalize(payload)


def enforce_presto_claim_boundary(
    *,
    model_or_report_id: str,
    dataset_kind: ProxyDatasetKind,
    claimed_scope: ClaimScope,
    data_origin: DataOrigin | None = None,
    metric_ids: Sequence[str] = (),
) -> PrestoClaimAssessment:
    """Aplica trava epistêmica fail-closed impedindo overclaim de proxy/sintético para uptime causal."""
    report_id = _require_non_empty_str(model_or_report_id, "model_or_report_id")
    if not isinstance(dataset_kind, ProxyDatasetKind):
        raise PrestoSchemaValidationError(f"dataset_kind inválido: {dataset_kind!r}.")
    if not isinstance(claimed_scope, ClaimScope):
        raise PrestoSchemaValidationError(f"claimed_scope inválido: {claimed_scope!r}.")

    resolved_origin = (
        PROXY_DATASET_DEFAULT_ORIGIN[dataset_kind] if data_origin is None else data_origin
    )
    if not isinstance(resolved_origin, DataOrigin):
        raise PrestoSchemaValidationError(f"data_origin inválido: {resolved_origin!r}.")

    validated_metrics = tuple(get_presto_metric_spec(mid).metric_id for mid in metric_ids)

    if dataset_kind is ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA and resolved_origin not in {
        DataOrigin.SYNTHETIC,
        DataOrigin.SIMULATION,
    }:
        raise PrestoClaimBoundaryError(
            f"FAIL_CLOSED: relatório {report_id!r} tentou rotular dataset sintético "
            f"{dataset_kind.value!r} com origem não-sintética {resolved_origin.value!r}."
        )

    if dataset_kind in REAL_PROXY_DATASETS and resolved_origin in {
        DataOrigin.SENSOR,
        DataOrigin.EXPERIMENT,
    }:
        raise PrestoClaimBoundaryError(
            f"FAIL_CLOSED: relatório {report_id!r} tentou promover dataset proxy "
            f"{dataset_kind.value!r} como sensor/experimento direto ({resolved_origin.value!r})."
        )

    if (
        dataset_kind is ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA
        and claimed_scope is ClaimScope.CI_OBSERVATIONAL_TELEMETRY
    ):
        raise PrestoClaimBoundaryError(
            f"FAIL_CLOSED: dataset sintético {dataset_kind.value!r} não pode reivindicar "
            "escopo CI_OBSERVATIONAL_TELEMETRY."
        )

    if claimed_scope is ClaimScope.PRODUCTION_UPTIME_CAUSAL and (
        dataset_kind in NON_PRODUCTION_CAUSAL_DATASETS
        or resolved_origin not in {DataOrigin.SENSOR, DataOrigin.EXPERIMENT}
    ):
        raise PrestoClaimBoundaryError(
            f"FAIL_CLOSED: overclaim epistêmico bloqueado em {report_id!r} — evidência de "
            f"{dataset_kind.value!r} (origem={resolved_origin.value!r}) não pode sustentar "
            "predição causal de uptime em produção (PRODUCTION_UPTIME_CAUSAL)."
        )

    return PrestoClaimAssessment(
        model_or_report_id=report_id,
        dataset_kind=dataset_kind,
        data_origin=resolved_origin,
        claimed_scope=claimed_scope,
        metric_ids=validated_metrics,
        allowed=True,
        boundary_note=(
            f"Escopo {claimed_scope.value} permitido para {dataset_kind.value} "
            f"(origem={resolved_origin.value}); causalidade de uptime em produção bloqueada."
        ),
    )


def validate_report_epistemic_claims(
    *,
    report_id: str,
    claims: Sequence[Mapping[str, Any]],
) -> tuple[PrestoClaimAssessment, ...]:
    """Valida todas as alegações epistêmicas de um relatório/modelo em lote (fail-closed)."""
    normalized_report_id = _require_non_empty_str(report_id, "report_id")
    if isinstance(claims, (str, bytes)) or not isinstance(claims, Sequence) or not claims:
        raise PrestoSchemaValidationError(
            "Lista 'claims' deve ser uma sequência não vazia de alegações epistêmicas."
        )

    assessments: list[PrestoClaimAssessment] = []
    for idx, raw_claim in enumerate(claims):
        claim = _require_mapping(raw_claim, f"claims[{idx}]")
        _validate_closed_keys(
            claim,
            _CLAIM_ITEM_REQUIRED_KEYS,
            _CLAIM_ITEM_ALLOWED_KEYS,
            f"claims[{idx}]",
        )
        raw_metrics = claim.get("metric_ids", ())
        if isinstance(raw_metrics, (str, bytes)) or not isinstance(raw_metrics, Sequence):
            raise PrestoSchemaValidationError(
                f"Campo 'metric_ids' em claims[{idx}] deve ser uma sequência de strings."
            )
        assessments.append(
            enforce_presto_claim_boundary(
                model_or_report_id=f"{normalized_report_id}#claim-{idx}",
                dataset_kind=claim["dataset_kind"],
                claimed_scope=claim["claimed_scope"],
                data_origin=claim.get("data_origin"),
                metric_ids=raw_metrics,
            )
        )
    return tuple(assessments)


def validate_sdlc_presto_phase_mapping(
    mapping_payload: Mapping[str, Any],
) -> None:
    """Valida o bloco opcional `sdlc_presto_phase_mapping` em `dora-report.v1` (fail-closed)."""
    ctx = "sdlc_presto_phase_mapping"
    mapping = _require_mapping(mapping_payload, ctx)
    _validate_closed_keys(mapping, _PRESTO_MAPPING_ROOT_KEYS, _PRESTO_MAPPING_ROOT_KEYS, ctx)

    schema_version = _require_non_empty_str(mapping["schema_version"], f"{ctx}.schema_version")
    if schema_version != PRESTO_MAPPING_SCHEMA_VERSION:
        raise PrestoSchemaValidationError(
            f"{ctx}.schema_version inválido: esperado {PRESTO_MAPPING_SCHEMA_VERSION!r}, "
            f"obtido {schema_version!r}."
        )

    total_metrics = _require_strict_int(
        mapping["taxonomy_total_metrics"], f"{ctx}.taxonomy_total_metrics", min_value=1
    )
    if total_metrics != EXPECTED_PRESTO_METRIC_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.taxonomy_total_metrics deve ser exatamente {EXPECTED_PRESTO_METRIC_COUNT}, "
            f"obtido {total_metrics}."
        )

    phases_count = _require_strict_int(
        mapping["taxonomy_phases_count"], f"{ctx}.taxonomy_phases_count", min_value=1
    )
    if phases_count != EXPECTED_SDLC_PHASE_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.taxonomy_phases_count deve ser exatamente {EXPECTED_SDLC_PHASE_COUNT}, "
            f"obtido {phases_count}."
        )

    registered = mapping["registered_proxy_adapters"]
    if registered != list(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES):
        raise PrestoSchemaValidationError(
            f"{ctx}.registered_proxy_adapters deve ser exatamente "
            f"{list(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES)}."
        )

    valid_adapter_names = set(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES)
    active = mapping["active_proxy_adapters"]
    if (
        not isinstance(active, list)
        or not active
        or not all(isinstance(item, str) and item in valid_adapter_names for item in active)
        or active != sorted(set(active))
    ):
        raise PrestoSchemaValidationError(
            f"{ctx}.active_proxy_adapters deve ser lista ordenada sem duplicatas de "
            f"{list(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES)}."
        )

    evidence_origin = _require_non_empty_str(mapping["evidence_origin"], f"{ctx}.evidence_origin")
    if evidence_origin not in _PRESTO_MAPPING_VALID_ORIGINS:
        raise PrestoSchemaValidationError(
            f"{ctx}.evidence_origin inválido: {evidence_origin!r}; "
            f"permitido: {sorted(_PRESTO_MAPPING_VALID_ORIGINS)}."
        )

    guard_ctx = f"{ctx}.epistemic_guard"
    guard = _require_mapping(mapping["epistemic_guard"], guard_ctx)
    _validate_closed_keys(
        guard, _PRESTO_EPISTEMIC_GUARD_KEYS, _PRESTO_EPISTEMIC_GUARD_KEYS, guard_ctx
    )

    anti_overclaim = _require_bool(
        guard["anti_overclaim_enforced"], f"{guard_ctx}.anti_overclaim_enforced"
    )
    if not anti_overclaim:
        raise PrestoSchemaValidationError(f"{guard_ctx}.anti_overclaim_enforced deve ser True.")

    uptime_supported = _require_bool(
        guard["production_uptime_supported"], f"{guard_ctx}.production_uptime_supported"
    )
    claim_status = _require_non_empty_str(
        guard["production_uptime_claim_status"], f"{guard_ctx}.production_uptime_claim_status"
    )
    if claim_status not in _PRESTO_MAPPING_CLAIM_STATUSES:
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.production_uptime_claim_status inválido: {claim_status!r}."
        )

    if guard["scope_boundary"] != PRESTO_SCOPE_BOUNDARY_PROXY_ONLY:
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.scope_boundary deve ser {PRESTO_SCOPE_BOUNDARY_PROXY_ONLY!r}."
        )
    if guard["reality_compiler_invariants"] != list(REALITY_COMPILER_INVARIANTS):
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.reality_compiler_invariants deve ser {list(REALITY_COMPILER_INVARIANTS)}."
        )
    expected_forbidden_origins = sorted(_PRESTO_MAPPING_NON_PRODUCTION_ORIGINS)
    if guard["forbids_origins_for_production_uptime"] != expected_forbidden_origins:
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.forbids_origins_for_production_uptime deve ser "
            f"{expected_forbidden_origins}."
        )

    # Trava epistêmica fail-closed anti-overclaim (RC-I01 / RC-I15)
    has_proxy_adapter = len(active) > 0
    if evidence_origin == "production_telemetry" and has_proxy_adapter:
        raise PrestoClaimBoundaryError(
            "FAIL_CLOSED: lavagem epistêmica bloqueada (RC-I01/RC-I15) — origem "
            f"'production_telemetry' não pode coexistir com adaptadores proxy {active}."
        )
    if evidence_origin in _PRESTO_MAPPING_NON_PRODUCTION_ORIGINS or has_proxy_adapter:
        if uptime_supported:
            raise PrestoClaimBoundaryError(
                "FAIL_CLOSED: overclaim epistêmico bloqueado (RC-I01/RC-I15) — telemetria de "
                f"origem {evidence_origin!r} com adaptadores proxy {active} não sustenta "
                "production_uptime_supported=True."
            )
        if claim_status == "production_uptime_claimed":
            raise PrestoClaimBoundaryError(
                "FAIL_CLOSED: overclaim epistêmico bloqueado (RC-I01/RC-I15) — telemetria de "
                f"origem {evidence_origin!r} com adaptadores proxy {active} não pode declarar "
                "production_uptime_claim_status='production_uptime_claimed'."
            )

    phases = mapping["phases"]
    if not isinstance(phases, list) or len(phases) != EXPECTED_SDLC_PHASE_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.phases deve ser lista com exatamente {EXPECTED_SDLC_PHASE_COUNT} fases SDLC."
        )

    expected_metrics_by_phase: dict[str, list[str]] = {
        phase.value: [] for phase in CANONICAL_SDLC_PHASES
    }
    for dora_metric, phase in DORA_TO_PRESTO_PHASE_MAP.items():
        expected_metrics_by_phase[phase.value].append(dora_metric)

    observed_phase_names: list[str] = []
    observed_metric_sum = 0
    for idx, raw_phase in enumerate(phases):
        p_ctx = f"{ctx}.phases[{idx}]"
        entry = _require_mapping(raw_phase, p_ctx)
        _validate_closed_keys(entry, _PRESTO_PHASE_ENTRY_KEYS, _PRESTO_PHASE_ENTRY_KEYS, p_ctx)

        phase_name = _require_non_empty_str(entry["phase"], f"{p_ctx}.phase")
        if phase_name not in expected_metrics_by_phase:
            raise PrestoSchemaValidationError(
                f"{p_ctx}.phase desconhecida na taxonomia canônica PRESTO: {phase_name!r}."
            )
        observed_phase_names.append(phase_name)
        phase_enum = SdlcPhase(phase_name)

        metric_count = _require_strict_int(
            entry["catalog_metric_count"], f"{p_ctx}.catalog_metric_count", min_value=1
        )
        expected_count = PRESTO_PHASE_METRIC_COUNTS[phase_enum]
        if metric_count != expected_count:
            raise PrestoSchemaValidationError(
                f"{p_ctx}.catalog_metric_count inválido para {phase_name!r}: "
                f"esperado {expected_count}, obtido {metric_count}."
            )
        observed_metric_sum += metric_count

        mapped_metrics = entry["mapped_dora_metrics"]
        expected_mapped = expected_metrics_by_phase[phase_name]
        if not isinstance(mapped_metrics, list) or sorted(mapped_metrics) != sorted(
            expected_mapped
        ):
            raise PrestoSchemaValidationError(
                f"{p_ctx}.mapped_dora_metrics inválido para {phase_name!r}: "
                f"esperado {expected_mapped}, obtido {mapped_metrics!r}."
            )

        expected_status = "proxy_mapped" if expected_mapped else "unmapped_in_dora"
        if entry["coverage_status"] != expected_status:
            raise PrestoSchemaValidationError(
                f"{p_ctx}.coverage_status inválido para {phase_name!r}: "
                f"esperado {expected_status!r}, obtido {entry['coverage_status']!r}."
            )

        adapter = entry["proxy_adapter"]
        if expected_mapped:
            if not isinstance(adapter, str) or adapter not in active:
                raise PrestoSchemaValidationError(
                    f"{p_ctx}.proxy_adapter deve pertencer a active_proxy_adapters."
                )
        elif adapter is not None:
            raise PrestoSchemaValidationError(
                f"{p_ctx}.proxy_adapter deve ser None para fase sem métrica DORA mapeada."
            )

        phase_uptime_allowed = _require_bool(
            entry["production_uptime_claim_allowed"], f"{p_ctx}.production_uptime_claim_allowed"
        )
        if phase_uptime_allowed:
            raise PrestoClaimBoundaryError(
                f"FAIL_CLOSED: {p_ctx}.production_uptime_claim_allowed não pode ser True "
                "(trava anti-overclaim PRESTO)."
            )

    expected_order = [phase.value for phase in CANONICAL_SDLC_PHASES]
    if observed_phase_names != expected_order:
        raise PrestoSchemaValidationError(
            f"{ctx}.phases deve seguir exatamente a ordem canônica {expected_order}; "
            f"obtido {observed_phase_names}."
        )
    if observed_metric_sum != EXPECTED_PRESTO_METRIC_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.phases soma {observed_metric_sum} métricas; "
            f"esperado {EXPECTED_PRESTO_METRIC_COUNT}."
        )

    bindings = mapping["dora_metric_bindings"]
    if not isinstance(bindings, list) or len(bindings) != len(DORA_TO_PRESTO_PHASE_MAP):
        raise PrestoSchemaValidationError(
            f"{ctx}.dora_metric_bindings deve conter exatamente "
            f"{len(DORA_TO_PRESTO_PHASE_MAP)} vínculos DORA."
        )

    seen_metrics: list[str] = []
    for idx, raw_binding in enumerate(bindings):
        b_ctx = f"{ctx}.dora_metric_bindings[{idx}]"
        binding = _require_mapping(raw_binding, b_ctx)
        _validate_closed_keys(
            binding, _PRESTO_METRIC_BINDING_KEYS, _PRESTO_METRIC_BINDING_KEYS, b_ctx
        )

        metric_name = _require_non_empty_str(binding["dora_metric"], f"{b_ctx}.dora_metric")
        if metric_name not in DORA_TO_PRESTO_PHASE_MAP:
            raise PrestoSchemaValidationError(f"{b_ctx}.dora_metric inválido: {metric_name!r}.")
        seen_metrics.append(metric_name)

        expected_phase = DORA_TO_PRESTO_PHASE_MAP[metric_name].value
        if binding["presto_phase"] != expected_phase:
            raise PrestoSchemaValidationError(
                f"{b_ctx}.presto_phase inválido para {metric_name!r}: "
                f"esperado {expected_phase!r}, obtido {binding['presto_phase']!r}."
            )

        b_adapter = binding["proxy_adapter"]
        if not isinstance(b_adapter, str) or b_adapter not in active:
            raise PrestoSchemaValidationError(
                f"{b_ctx}.proxy_adapter deve pertencer a active_proxy_adapters."
            )

        if binding["evidence_origin"] != evidence_origin:
            raise PrestoSchemaValidationError(
                f"{b_ctx}.evidence_origin deve coincidir com {ctx}.evidence_origin."
            )

        is_proxy = _require_bool(binding["is_proxy"], f"{b_ctx}.is_proxy")
        if not is_proxy:
            raise PrestoSchemaValidationError(
                f"{b_ctx}.is_proxy deve ser True para adaptadores proxy PRESTO."
            )

        allows_uptime = _require_bool(
            binding["allows_production_uptime_claim"], f"{b_ctx}.allows_production_uptime_claim"
        )
        if allows_uptime:
            raise PrestoClaimBoundaryError(
                f"FAIL_CLOSED: {b_ctx}.allows_production_uptime_claim não pode ser True "
                "(trava anti-overclaim PRESTO)."
            )

        _require_strict_int(
            binding["repositories_observed"], f"{b_ctx}.repositories_observed", min_value=0
        )

        wins_obs = binding["windows_observed"]
        if (
            not isinstance(wins_obs, list)
            or not wins_obs
            or not all(isinstance(w, str) and _WINDOW_KEY_PATTERN.match(w) for w in wins_obs)
        ):
            raise PrestoSchemaValidationError(
                f"{b_ctx}.windows_observed deve ser lista não vazia de janelas no formato '<N>d'."
            )

    if sorted(seen_metrics) != sorted(DORA_TO_PRESTO_PHASE_MAP.keys()):
        raise PrestoSchemaValidationError(
            f"{ctx}.dora_metric_bindings deve cobrir exatamente "
            f"{sorted(DORA_TO_PRESTO_PHASE_MAP.keys())} sem duplicatas."
        )


def _is_arkhe_legacy_presto_mapping(mapping_payload: Any) -> bool:
    """Identifica de forma estrita se `phases` usa exclusivamente o conjunto legado `ARKHE_TO_RC_PHASE_ALIAS`."""
    if not isinstance(mapping_payload, Mapping):
        return False
    raw_phases = mapping_payload.get("phases")
    if not isinstance(raw_phases, list) or len(raw_phases) != EXPECTED_SDLC_PHASE_COUNT:
        return False
    phase_names: list[str] = []
    for entry in raw_phases:
        if not isinstance(entry, Mapping):
            return False
        name = entry.get("phase")
        if not isinstance(name, str):
            return False
        phase_names.append(name)
    return set(phase_names) == set(ARKHE_TO_RC_PHASE_ALIAS.keys())


def _build_translated_canonical_presto_mapping(
    mapping_payload: Mapping[str, Any],
) -> TranslatedPrestoPhaseMapping:
    """Constrói `TranslatedPrestoPhaseMapping` a partir de um bloco canônico já validado."""
    translated_phases = tuple(
        TranslatedPrestoPhaseEntry(
            arkhe_phase=str(entry["phase"]),
            rc_phase=SdlcPhase(str(entry["phase"])),
            catalog_metric_count=int(entry["catalog_metric_count"]),
            mapped_dora_metrics=tuple(entry["mapped_dora_metrics"]),
            coverage_status=str(entry["coverage_status"]),
            proxy_adapter=entry["proxy_adapter"],
            production_uptime_claim_allowed=bool(entry["production_uptime_claim_allowed"]),
        )
        for entry in mapping_payload["phases"]
    )
    dora_metric_rc_phases = MappingProxyType(
        {
            str(binding["dora_metric"]): SdlcPhase(str(binding["presto_phase"]))
            for binding in mapping_payload["dora_metric_bindings"]
        }
    )
    return TranslatedPrestoPhaseMapping(
        schema_version=str(mapping_payload["schema_version"]),
        taxonomy_total_metrics=int(mapping_payload["taxonomy_total_metrics"]),
        taxonomy_phases_count=int(mapping_payload["taxonomy_phases_count"]),
        evidence_origin=str(mapping_payload["evidence_origin"]),
        active_proxy_adapters=tuple(mapping_payload["active_proxy_adapters"]),
        phases=translated_phases,
        dora_metric_rc_phases=dora_metric_rc_phases,
    )


def _validate_and_translate_arkhe_presto_mapping(
    raw_mapping: Any,
) -> TranslatedPrestoPhaseMapping:
    """Valida e traduz `sdlc_presto_phase_mapping` (`arkhe`) para `SdlcPhase` canônico."""
    ctx = "dora-report.v1.sdlc_presto_phase_mapping"
    mapping = _require_mapping(raw_mapping, ctx)
    _validate_closed_keys(mapping, _PRESTO_MAPPING_ROOT_KEYS, _PRESTO_MAPPING_ROOT_KEYS, ctx)

    schema_version = _require_non_empty_str(mapping["schema_version"], f"{ctx}.schema_version")
    if schema_version != PRESTO_MAPPING_SCHEMA_VERSION:
        raise PrestoSchemaValidationError(
            f"{ctx}.schema_version inválido: esperado {PRESTO_MAPPING_SCHEMA_VERSION!r}, "
            f"obtido {schema_version!r}."
        )

    total_metrics = _require_strict_int(
        mapping["taxonomy_total_metrics"], f"{ctx}.taxonomy_total_metrics", min_value=1
    )
    if total_metrics != EXPECTED_PRESTO_METRIC_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.taxonomy_total_metrics deve ser exatamente {EXPECTED_PRESTO_METRIC_COUNT}, "
            f"obtido {total_metrics}."
        )

    phases_count = _require_strict_int(
        mapping["taxonomy_phases_count"], f"{ctx}.taxonomy_phases_count", min_value=1
    )
    if phases_count != EXPECTED_SDLC_PHASE_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.taxonomy_phases_count deve ser exatamente {EXPECTED_SDLC_PHASE_COUNT}, "
            f"obtido {phases_count}."
        )

    registered = mapping["registered_proxy_adapters"]
    if not isinstance(registered, list) or registered != list(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES):
        raise PrestoSchemaValidationError(
            f"{ctx}.registered_proxy_adapters deve ser exatamente "
            f"{list(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES)}."
        )

    valid_adapters = set(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES)
    active = mapping["active_proxy_adapters"]
    if (
        not isinstance(active, list)
        or not active
        or not all(isinstance(item, str) and item in valid_adapters for item in active)
        or active != sorted(set(active))
    ):
        raise PrestoSchemaValidationError(
            f"{ctx}.active_proxy_adapters deve ser lista ordenada sem duplicatas de "
            f"{list(_PRESTO_MAPPING_PROXY_ADAPTER_NAMES)}."
        )
    active_adapters = tuple(active)

    evidence_origin = _require_non_empty_str(mapping["evidence_origin"], f"{ctx}.evidence_origin")
    if evidence_origin not in _PRESTO_MAPPING_VALID_ORIGINS:
        raise PrestoSchemaValidationError(
            f"{ctx}.evidence_origin inválido: {evidence_origin!r}; "
            f"permitido: {sorted(_PRESTO_MAPPING_VALID_ORIGINS)}."
        )

    # Validação da trava epistêmica anti-overclaim (RC-I01 / RC-I15)
    guard_ctx = f"{ctx}.epistemic_guard"
    guard = _require_mapping(mapping["epistemic_guard"], guard_ctx)
    _validate_closed_keys(
        guard, _PRESTO_EPISTEMIC_GUARD_KEYS, _PRESTO_EPISTEMIC_GUARD_KEYS, guard_ctx
    )

    anti_overclaim = _require_bool(
        guard["anti_overclaim_enforced"], f"{guard_ctx}.anti_overclaim_enforced"
    )
    if not anti_overclaim:
        raise PrestoClaimBoundaryError(
            f"FAIL_CLOSED: {guard_ctx}.anti_overclaim_enforced deve ser True."
        )

    uptime_supported = _require_bool(
        guard["production_uptime_supported"], f"{guard_ctx}.production_uptime_supported"
    )
    claim_status = _require_non_empty_str(
        guard["production_uptime_claim_status"], f"{guard_ctx}.production_uptime_claim_status"
    )
    if claim_status not in _PRESTO_MAPPING_CLAIM_STATUSES:
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.production_uptime_claim_status inválido: {claim_status!r}."
        )
    if guard["scope_boundary"] != PRESTO_SCOPE_BOUNDARY_PROXY_ONLY:
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.scope_boundary deve ser {PRESTO_SCOPE_BOUNDARY_PROXY_ONLY!r}."
        )
    if guard["reality_compiler_invariants"] != list(REALITY_COMPILER_INVARIANTS):
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.reality_compiler_invariants deve ser {list(REALITY_COMPILER_INVARIANTS)}."
        )
    expected_forbidden_origins = sorted(_PRESTO_MAPPING_NON_PRODUCTION_ORIGINS)
    if guard["forbids_origins_for_production_uptime"] != expected_forbidden_origins:
        raise PrestoSchemaValidationError(
            f"{guard_ctx}.forbids_origins_for_production_uptime deve ser "
            f"{expected_forbidden_origins}."
        )

    if evidence_origin == "production_telemetry" and active_adapters:
        raise PrestoClaimBoundaryError(
            "FAIL_CLOSED: lavagem epistêmica bloqueada em sdlc_presto_phase_mapping — "
            f"evidence_origin='production_telemetry' com adaptadores proxy {list(active_adapters)}."
        )
    if uptime_supported or claim_status == "production_uptime_claimed":
        raise PrestoClaimBoundaryError(
            "FAIL_CLOSED: overclaim epistêmico bloqueado em sdlc_presto_phase_mapping — "
            "telemetria proxy/fixture/sintética não sustenta uptime em produção."
        )

    # Validação e tradução das 8 fases SDLC (`PrestoSdlcPhase` -> `SdlcPhase`)
    raw_phases = mapping["phases"]
    if not isinstance(raw_phases, list) or len(raw_phases) != EXPECTED_SDLC_PHASE_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.phases deve ser uma lista com exatamente {EXPECTED_SDLC_PHASE_COUNT} fases."
        )

    translated_phases: list[TranslatedPrestoPhaseEntry] = []
    seen_arkhe_phases: set[str] = set()
    observed_metric_sum = 0
    for idx, raw_entry in enumerate(raw_phases):
        p_ctx = f"{ctx}.phases[{idx}]"
        entry = _require_mapping(raw_entry, p_ctx)
        _validate_closed_keys(entry, _PRESTO_PHASE_ENTRY_KEYS, _PRESTO_PHASE_ENTRY_KEYS, p_ctx)
        arkhe_phase = _require_non_empty_str(entry["phase"], f"{p_ctx}.phase")
        rc_phase = translate_arkhe_phase_to_rc(arkhe_phase)
        if arkhe_phase in seen_arkhe_phases:
            raise PrestoSchemaValidationError(
                f"{p_ctx}.phase duplicada em sdlc_presto_phase_mapping: {arkhe_phase!r}."
            )
        seen_arkhe_phases.add(arkhe_phase)

        metric_count = _require_strict_int(
            entry["catalog_metric_count"], f"{p_ctx}.catalog_metric_count", min_value=1
        )
        observed_metric_sum += metric_count

        mapped_raw = entry["mapped_dora_metrics"]
        if not isinstance(mapped_raw, list) or not all(
            isinstance(m, str) and m in DORA_TO_PRESTO_METRIC_ID for m in mapped_raw
        ):
            raise PrestoSchemaValidationError(
                f"{p_ctx}.mapped_dora_metrics deve ser lista de métricas DORA válidas."
            )

        expected_cov = "proxy_mapped" if mapped_raw else "unmapped_in_dora"
        coverage_status = _require_non_empty_str(
            entry["coverage_status"], f"{p_ctx}.coverage_status"
        )
        if coverage_status != expected_cov:
            raise PrestoSchemaValidationError(
                f"{p_ctx}.coverage_status inválido para {arkhe_phase!r}: "
                f"esperado {expected_cov!r}, obtido {coverage_status!r}."
            )

        proxy_adapter = entry["proxy_adapter"]
        if mapped_raw:
            if not isinstance(proxy_adapter, str) or proxy_adapter not in active_adapters:
                raise PrestoSchemaValidationError(
                    f"{p_ctx}.proxy_adapter deve pertencer a active_proxy_adapters."
                )
        elif proxy_adapter is not None:
            raise PrestoSchemaValidationError(
                f"{p_ctx}.proxy_adapter deve ser None para fase não mapeada."
            )

        phase_uptime_allowed = _require_bool(
            entry["production_uptime_claim_allowed"], f"{p_ctx}.production_uptime_claim_allowed"
        )
        if phase_uptime_allowed:
            raise PrestoClaimBoundaryError(
                f"FAIL_CLOSED: {p_ctx}.production_uptime_claim_allowed não pode ser True."
            )

        translated_phases.append(
            TranslatedPrestoPhaseEntry(
                arkhe_phase=arkhe_phase,
                rc_phase=rc_phase,
                catalog_metric_count=metric_count,
                mapped_dora_metrics=tuple(mapped_raw),
                coverage_status=coverage_status,
                proxy_adapter=proxy_adapter,
                production_uptime_claim_allowed=phase_uptime_allowed,
            )
        )

    if seen_arkhe_phases != set(ARKHE_TO_RC_PHASE_ALIAS.keys()):
        raise PrestoSchemaValidationError(
            f"{ctx}.phases deve cobrir exatamente {sorted(ARKHE_TO_RC_PHASE_ALIAS.keys())}."
        )
    if observed_metric_sum != EXPECTED_PRESTO_METRIC_COUNT:
        raise PrestoSchemaValidationError(
            f"{ctx}.phases soma {observed_metric_sum} métricas; "
            f"esperado {EXPECTED_PRESTO_METRIC_COUNT}."
        )

    # Validação e tradução dos 4 vínculos DORA -> fase PRESTO
    raw_bindings = mapping["dora_metric_bindings"]
    if not isinstance(raw_bindings, list) or len(raw_bindings) != len(DORA_TO_PRESTO_METRIC_ID):
        raise PrestoSchemaValidationError(
            f"{ctx}.dora_metric_bindings deve conter exatamente "
            f"{len(DORA_TO_PRESTO_METRIC_ID)} vínculos DORA."
        )

    dora_metric_rc_phases: dict[str, SdlcPhase] = {}
    for idx, raw_binding in enumerate(raw_bindings):
        b_ctx = f"{ctx}.dora_metric_bindings[{idx}]"
        binding = _require_mapping(raw_binding, b_ctx)
        _validate_closed_keys(
            binding, _PRESTO_METRIC_BINDING_KEYS, _PRESTO_METRIC_BINDING_KEYS, b_ctx
        )
        dora_metric = _require_non_empty_str(binding["dora_metric"], f"{b_ctx}.dora_metric")
        if dora_metric not in DORA_TO_PRESTO_METRIC_ID or dora_metric in dora_metric_rc_phases:
            raise PrestoSchemaValidationError(
                f"{b_ctx}.dora_metric inválido ou duplicado: {dora_metric!r}."
            )

        arkhe_binding_phase = _require_non_empty_str(
            binding["presto_phase"], f"{b_ctx}.presto_phase"
        )
        dora_metric_rc_phases[dora_metric] = translate_arkhe_phase_to_rc(arkhe_binding_phase)

        b_adapter = _require_non_empty_str(binding["proxy_adapter"], f"{b_ctx}.proxy_adapter")
        if b_adapter not in active_adapters:
            raise PrestoSchemaValidationError(
                f"{b_ctx}.proxy_adapter deve pertencer a active_proxy_adapters."
            )

        b_origin = _require_non_empty_str(binding["evidence_origin"], f"{b_ctx}.evidence_origin")
        if b_origin != evidence_origin:
            raise PrestoSchemaValidationError(
                f"{b_ctx}.evidence_origin deve coincidir com {ctx}.evidence_origin."
            )

        is_proxy = _require_bool(binding["is_proxy"], f"{b_ctx}.is_proxy")
        if not is_proxy:
            raise PrestoClaimBoundaryError(
                f"FAIL_CLOSED: {b_ctx}.is_proxy deve ser True para adaptadores proxy PRESTO."
            )

        allows_uptime = _require_bool(
            binding["allows_production_uptime_claim"],
            f"{b_ctx}.allows_production_uptime_claim",
        )
        if allows_uptime:
            raise PrestoClaimBoundaryError(
                f"FAIL_CLOSED: {b_ctx}.allows_production_uptime_claim não pode ser True."
            )

        _require_strict_int(
            binding["repositories_observed"], f"{b_ctx}.repositories_observed", min_value=0
        )
        wins_obs = binding["windows_observed"]
        if (
            not isinstance(wins_obs, list)
            or not wins_obs
            or not all(isinstance(w, str) and _WINDOW_KEY_PATTERN.match(w) for w in wins_obs)
        ):
            raise PrestoSchemaValidationError(
                f"{b_ctx}.windows_observed deve ser lista não vazia de janelas no formato '<N>d'."
            )

    return TranslatedPrestoPhaseMapping(
        schema_version=schema_version,
        taxonomy_total_metrics=total_metrics,
        taxonomy_phases_count=phases_count,
        evidence_origin=evidence_origin,
        active_proxy_adapters=active_adapters,
        phases=tuple(translated_phases),
        dora_metric_rc_phases=MappingProxyType(dora_metric_rc_phases),
    )


def project_dora_v1_report_readonly(
    report_payload: Mapping[str, Any],
) -> DoraV1BridgeProjection:
    """Ponte somente leitura de `dora-report.v1` para métricas do catálogo PRESTO."""
    root = _require_mapping(report_payload, "dora-report.v1")
    _validate_closed_keys(
        root, _DORA_REPORT_ROOT_KEYS, _DORA_REPORT_ALLOWED_ROOT_KEYS, "dora-report.v1"
    )

    has_presto_mapping = "sdlc_presto_phase_mapping" in root
    translated_mapping: TranslatedPrestoPhaseMapping | None = None
    if has_presto_mapping:
        raw_presto_mapping = root["sdlc_presto_phase_mapping"]
        if _is_arkhe_legacy_presto_mapping(raw_presto_mapping):
            translated_mapping = _validate_and_translate_arkhe_presto_mapping(raw_presto_mapping)
        else:
            validate_sdlc_presto_phase_mapping(raw_presto_mapping)
            translated_mapping = _build_translated_canonical_presto_mapping(raw_presto_mapping)

    schema_version = _require_non_empty_str(root["schema_version"], "schema_version")
    if schema_version != DORA_REPORT_SCHEMA_VERSION:
        raise PrestoSchemaValidationError(
            f"schema_version inválido na ponte DORA: esperado {DORA_REPORT_SCHEMA_VERSION!r}, "
            f"obtido {schema_version!r}."
        )
    generated_at = _require_utc_iso_timestamp(root["generated_at"], "generated_at")

    windows_days = root["windows_days"]
    if (
        not isinstance(windows_days, list)
        or not windows_days
        or not all(
            not isinstance(item, bool) and isinstance(item, int) and item > 0
            for item in windows_days
        )
    ):
        raise PrestoSchemaValidationError(
            "Campo 'windows_days' deve ser lista não vazia de inteiros positivos."
        )

    repositories = root["repositories"]
    if not isinstance(repositories, list):
        raise PrestoSchemaValidationError("Campo 'repositories' deve ser uma lista.")
    _require_mapping(root["summary"], "dora-report.v1.summary")

    projected: list[DoraProjectedMetric] = []
    for repo_idx, raw_repo in enumerate(repositories):
        repo_ctx = f"repositories[{repo_idx}]"
        repo_entry = _require_mapping(raw_repo, repo_ctx)
        repo_name = _require_non_empty_str(repo_entry.get("repository"), f"{repo_ctx}.repository")
        windows = _require_mapping(repo_entry.get("windows"), f"{repo_ctx}.windows")
        for win_key in sorted(windows.keys()):
            win_ctx = f"{repo_ctx}.windows[{win_key!r}]"
            win_data = _require_mapping(windows[win_key], win_ctx)
            df = _require_mapping(
                win_data.get("deployment_frequency"), f"{win_ctx}.deployment_frequency"
            )
            lt = _require_mapping(win_data.get("lead_time"), f"{win_ctx}.lead_time")
            cfr = _require_mapping(
                win_data.get("change_failure_rate"), f"{win_ctx}.change_failure_rate"
            )
            mttr = _require_mapping(win_data.get("mttr"), f"{win_ctx}.mttr")

            values: tuple[tuple[str, float | None], ...] = (
                (
                    "deployment_frequency",
                    _require_finite_number(
                        df.get("deployments_per_day"),
                        f"{win_ctx}.deployment_frequency.deployments_per_day",
                        min_value=0.0,
                    ),
                ),
                (
                    "lead_time",
                    _require_optional_finite_number(
                        lt.get("median_minutes"),
                        f"{win_ctx}.lead_time.median_minutes",
                        min_value=0.0,
                    ),
                ),
                (
                    "change_failure_rate",
                    _require_optional_finite_number(
                        cfr.get("rate"),
                        f"{win_ctx}.change_failure_rate.rate",
                        min_value=0.0,
                        max_value=1.0,
                    ),
                ),
                (
                    "mttr",
                    _require_optional_finite_number(
                        mttr.get("median_minutes"),
                        f"{win_ctx}.mttr.median_minutes",
                        min_value=0.0,
                    ),
                ),
            )
            for dora_name, metric_val in values:
                projected.append(
                    DoraProjectedMetric(
                        repository=repo_name,
                        window_key=str(win_key),
                        dora_metric=dora_name,
                        presto_metric_id=DORA_TO_PRESTO_METRIC_ID[dora_name],
                        value=metric_val,
                    )
                )

    return DoraV1BridgeProjection(
        schema_version=schema_version,
        generated_at=generated_at,
        repositories_count=len(repositories),
        projected_metrics=tuple(projected),
        source_digest_sha256=_compute_digest_fail_closed(root, "dora-report.v1"),
        presto_phase_mapping_validated=has_presto_mapping,
        translated_presto_mapping=translated_mapping,
    )


def translate_arkhe_phase_to_rc(arkhe_phase: str) -> SdlcPhase:
    """Traduz uma fase `PrestoSdlcPhase` (`arkhe`) para `SdlcPhase` canônico (fail-closed)."""
    if not isinstance(arkhe_phase, str) or arkhe_phase not in ARKHE_TO_RC_PHASE_ALIAS:
        raise PrestoSchemaValidationError(
            f"Fase SDLC desconhecida em ARKHE_TO_RC_PHASE_ALIAS: {arkhe_phase!r}; "
            f"esperado um de {sorted(ARKHE_TO_RC_PHASE_ALIAS)}."
        )
    return ARKHE_TO_RC_PHASE_ALIAS[arkhe_phase]


# ---------------------------------------------------------------------------
# Submódulo lógico: Contrato Epistêmico Fail-Closed PdM Indústria 4.0 / Arez 2026
# Separa benchmarks laboratoriais de validação longitudinal em campo, KPIs
# operacionais industriais e explicabilidade (XAI) sem adicionar arquivos novos.
# ---------------------------------------------------------------------------

PDM_CONTRACT_VERSION = "pdm-epistemic-boundary-arez2026.v1"
PDM_MIN_LONGITUDINAL_DAYS = 90
PDM_MIN_OBSERVED_FAILURE_CYCLES = 1
PDM_CRITICAL_MIN_LONGITUDINAL_DAYS = 180
PDM_CRITICAL_MIN_OBSERVED_FAILURE_CYCLES = 3
PDM_CRITICAL_MIN_ASSET_COHORT = 2


class PdmEpistemicBoundaryError(PrestoClaimBoundaryError):
    """Lançada quando uma alegação PdM Indústria 4.0 viola a fronteira epistêmica fail-closed.

    Bloqueia overclaim de benchmarks laboratoriais, simulações sintéticas ou pilotos curtos
    como validação longitudinal em campo, ganho de KPI operacional, causa raiz causal via
    XAI post-hoc ou prontidão para domínios industriais críticos.
    """


class PdmClaimScope(str, Enum):
    """Escopo epistêmico declarado por um modelo, avaliação ou relatório de Manutenção Preditiva (PdM)."""

    LAB_BENCHMARK_DIAGNOSTIC = "LAB_BENCHMARK_DIAGNOSTIC"
    SYNTHETIC_FAULT_STRESS_TEST = "SYNTHETIC_FAULT_STRESS_TEST"
    XAI_CORRELATIONAL_EXPLANATION = "XAI_CORRELATIONAL_EXPLANATION"
    XAI_CAUSAL_ROOT_CAUSE = "XAI_CAUSAL_ROOT_CAUSE"
    OPERATIONAL_KPI_IMPACT = "OPERATIONAL_KPI_IMPACT"
    CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT = "CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT"


class PdmEvidenceSourceKind(str, Enum):
    """Origem empírica da evidência usada para sustentar uma alegação de PdM Indústria 4.0."""

    LAB_BENCHMARK = "lab_benchmark"
    SYNTHETIC_SIMULATION = "synthetic_simulation"
    SHORT_TERM_PILOT = "short_term_pilot"
    LONGITUDINAL_FIELD_VALIDATION = "longitudinal_field_validation"


class PdmDomainCriticality(str, Enum):
    """Criticidade operacional do domínio industrial alvo da alegação PdM."""

    NON_CRITICAL_SANDBOX = "non_critical_sandbox"
    STANDARD_INDUSTRIAL = "standard_industrial"
    CRITICAL_INFRASTRUCTURE = "critical_infrastructure"


class PdmOperationalKpiKind(str, Enum):
    """KPIs operacionais industriais que exigem validação longitudinal em campo."""

    MTBF = "mtbf"
    MTTR = "mttr"
    OEE = "oee"
    UNPLANNED_DOWNTIME_RATE = "unplanned_downtime_rate"
    MAINTENANCE_COST_RATIO = "maintenance_cost_ratio"
    FALSE_ALARM_RATE = "false_alarm_rate"


class PdmXaiMethodKind(str, Enum):
    """Categoria epistêmica do método de explicabilidade (XAI) empregado em PdM."""

    NONE = "none"
    POST_HOC_ATTRIBUTION = "post_hoc_attribution"
    COUNTERFACTUAL_SIMULATED = "counterfactual_simulated"
    CAUSAL_FIELD_VERIFIED = "causal_field_verified"


PDM_NON_FIELD_SOURCES: frozenset[PdmEvidenceSourceKind] = frozenset(
    {
        PdmEvidenceSourceKind.LAB_BENCHMARK,
        PdmEvidenceSourceKind.SYNTHETIC_SIMULATION,
        PdmEvidenceSourceKind.SHORT_TERM_PILOT,
    }
)

PDM_FIELD_REQUIRED_SCOPES: frozenset[PdmClaimScope] = frozenset(
    {
        PdmClaimScope.OPERATIONAL_KPI_IMPACT,
        PdmClaimScope.CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT,
        PdmClaimScope.XAI_CAUSAL_ROOT_CAUSE,
    }
)

PDM_POST_HOC_XAI_METHODS: frozenset[PdmXaiMethodKind] = frozenset(
    {
        PdmXaiMethodKind.POST_HOC_ATTRIBUTION,
        PdmXaiMethodKind.COUNTERFACTUAL_SIMULATED,
    }
)

PDM_SOURCE_DEFAULT_ORIGIN: Mapping[PdmEvidenceSourceKind, DataOrigin] = MappingProxyType(
    {
        PdmEvidenceSourceKind.LAB_BENCHMARK: DataOrigin.DERIVED,
        PdmEvidenceSourceKind.SYNTHETIC_SIMULATION: DataOrigin.SIMULATION,
        PdmEvidenceSourceKind.SHORT_TERM_PILOT: DataOrigin.DERIVED,
        PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION: DataOrigin.SENSOR,
    }
)


@dataclass(frozen=True)
class PdmFieldValidationEvidence:
    """Metadados auditáveis de validação longitudinal em campo para ativos industriais."""

    asset_cohort_size: int
    longitudinal_duration_days: int
    observed_failure_cycles: int
    field_evidence_digest_sha256: str
    independent_maintenance_log_verified: bool = False


@dataclass(frozen=True)
class PdmEpistemicClaimSpec:
    """Especificação imutável de uma alegação PdM Indústria 4.0 submetida ao portão epistêmico."""

    model_or_report_id: str
    evidence_source: PdmEvidenceSourceKind
    claimed_scope: PdmClaimScope
    domain_criticality: PdmDomainCriticality = PdmDomainCriticality.NON_CRITICAL_SANDBOX
    data_origin: DataOrigin | None = None
    operational_kpis: tuple[PdmOperationalKpiKind, ...] = ()
    xai_method: PdmXaiMethodKind = PdmXaiMethodKind.NONE
    field_validation: PdmFieldValidationEvidence | None = None
    benchmark_name: str | None = None


@dataclass(frozen=True)
class PdmEpistemicAssessment:
    """Resultado auditável da verificação da fronteira epistêmica PdM (Arez 2026)."""

    contract_version: str
    model_or_report_id: str
    evidence_source: PdmEvidenceSourceKind
    data_origin: DataOrigin
    claimed_scope: PdmClaimScope
    domain_criticality: PdmDomainCriticality
    operational_kpis: tuple[PdmOperationalKpiKind, ...]
    xai_method: PdmXaiMethodKind
    longitudinal_field_verified: bool
    allowed: bool
    boundary_note: str
    assessment_digest_sha256: str


_PDM_UNSET: Any = object()
_HEX_LOWER_CHARS: frozenset[str] = frozenset("0123456789abcdef")


def _require_sha256_hex(value: Any, field_name: str) -> str:
    raw = _require_non_empty_str(value, field_name)
    if len(raw) != 64 or any(ch not in _HEX_LOWER_CHARS for ch in raw):
        raise PrestoSchemaValidationError(
            f"Campo {field_name!r} deve ser digest SHA-256 hexadecimal minúsculo de 64 caracteres; "
            f"recebido {value!r}."
        )
    return raw


def _validate_pdm_field_validation(
    evidence: Any,
) -> PdmFieldValidationEvidence:
    if not isinstance(evidence, PdmFieldValidationEvidence):
        raise PrestoSchemaValidationError(
            "Campo 'field_validation' deve ser instância de PdmFieldValidationEvidence; "
            f"recebido {type(evidence).__name__}."
        )
    cohort = _require_strict_int(
        evidence.asset_cohort_size, "field_validation.asset_cohort_size", min_value=1
    )
    days = _require_strict_int(
        evidence.longitudinal_duration_days,
        "field_validation.longitudinal_duration_days",
        min_value=1,
    )
    cycles = _require_strict_int(
        evidence.observed_failure_cycles,
        "field_validation.observed_failure_cycles",
        min_value=0,
    )
    digest = _require_sha256_hex(
        evidence.field_evidence_digest_sha256,
        "field_validation.field_evidence_digest_sha256",
    )
    verified = _require_bool(
        evidence.independent_maintenance_log_verified,
        "field_validation.independent_maintenance_log_verified",
    )
    return PdmFieldValidationEvidence(
        asset_cohort_size=cohort,
        longitudinal_duration_days=days,
        observed_failure_cycles=cycles,
        field_evidence_digest_sha256=digest,
        independent_maintenance_log_verified=verified,
    )


def enforce_pdm_epistemic_boundary(
    claim: PdmEpistemicClaimSpec | None = None,
    *,
    model_or_report_id: Any = _PDM_UNSET,
    evidence_source: Any = _PDM_UNSET,
    claimed_scope: Any = _PDM_UNSET,
    domain_criticality: Any = _PDM_UNSET,
    data_origin: Any = _PDM_UNSET,
    operational_kpis: Any = _PDM_UNSET,
    xai_method: Any = _PDM_UNSET,
    field_validation: Any = _PDM_UNSET,
    benchmark_name: Any = _PDM_UNSET,
) -> PdmEpistemicAssessment:
    """Aplica a trava epistêmica fail-closed PdM Indústria 4.0 / Arez 2026.

    Separa rigorosamente benchmarks laboratoriais, simulações sintéticas e pilotos curtos
    de validação longitudinal em campo, KPIs operacionais industriais, explicabilidade
    causal (XAI) e prontidão para domínios industriais críticos.
    """
    kwarg_values = (
        model_or_report_id,
        evidence_source,
        claimed_scope,
        domain_criticality,
        data_origin,
        operational_kpis,
        xai_method,
        field_validation,
        benchmark_name,
    )
    if claim is not None:
        if not isinstance(claim, PdmEpistemicClaimSpec):
            raise PrestoSchemaValidationError(
                "Parâmetro 'claim' deve ser instância de PdmEpistemicClaimSpec; "
                f"recebido {type(claim).__name__}."
            )
        if any(item is not _PDM_UNSET for item in kwarg_values):
            raise PrestoSchemaValidationError(
                "Forneça 'claim' (PdmEpistemicClaimSpec) ou argumentos nomeados, não ambos."
            )
        raw_report_id: Any = claim.model_or_report_id
        raw_source: Any = claim.evidence_source
        raw_scope: Any = claim.claimed_scope
        raw_criticality: Any = claim.domain_criticality
        raw_origin: Any = claim.data_origin
        raw_kpis: Any = claim.operational_kpis
        raw_xai: Any = claim.xai_method
        raw_field_validation: Any = claim.field_validation
        raw_benchmark_name: Any = claim.benchmark_name
    else:
        if (
            model_or_report_id is _PDM_UNSET
            or evidence_source is _PDM_UNSET
            or claimed_scope is _PDM_UNSET
        ):
            raise PrestoSchemaValidationError(
                "Argumentos obrigatórios ausentes: 'model_or_report_id', 'evidence_source' e 'claimed_scope'."
            )
        raw_report_id = model_or_report_id
        raw_source = evidence_source
        raw_scope = claimed_scope
        raw_criticality = (
            PdmDomainCriticality.NON_CRITICAL_SANDBOX
            if domain_criticality is _PDM_UNSET
            else domain_criticality
        )
        raw_origin = None if data_origin is _PDM_UNSET else data_origin
        raw_kpis = () if operational_kpis is _PDM_UNSET else operational_kpis
        raw_xai = PdmXaiMethodKind.NONE if xai_method is _PDM_UNSET else xai_method
        raw_field_validation = None if field_validation is _PDM_UNSET else field_validation
        raw_benchmark_name = None if benchmark_name is _PDM_UNSET else benchmark_name

    report_id = _require_non_empty_str(raw_report_id, "model_or_report_id")
    if not isinstance(raw_source, PdmEvidenceSourceKind):
        raise PrestoSchemaValidationError(f"evidence_source inválido: {raw_source!r}.")
    if not isinstance(raw_scope, PdmClaimScope):
        raise PrestoSchemaValidationError(f"claimed_scope inválido: {raw_scope!r}.")
    if not isinstance(raw_criticality, PdmDomainCriticality):
        raise PrestoSchemaValidationError(f"domain_criticality inválido: {raw_criticality!r}.")
    if not isinstance(raw_xai, PdmXaiMethodKind):
        raise PrestoSchemaValidationError(f"xai_method inválido: {raw_xai!r}.")

    resolved_origin = PDM_SOURCE_DEFAULT_ORIGIN[raw_source] if raw_origin is None else raw_origin
    if not isinstance(resolved_origin, DataOrigin):
        raise PrestoSchemaValidationError(f"data_origin inválido: {resolved_origin!r}.")

    if isinstance(raw_kpis, (str, bytes)) or not isinstance(raw_kpis, Sequence):
        raise PrestoSchemaValidationError(
            "Campo 'operational_kpis' deve ser sequência de PdmOperationalKpiKind."
        )
    validated_kpi_list: list[PdmOperationalKpiKind] = []
    for kpi in raw_kpis:
        if not isinstance(kpi, PdmOperationalKpiKind):
            raise PrestoSchemaValidationError(f"KPI operacional inválido: {kpi!r}.")
        if kpi not in validated_kpi_list:
            validated_kpi_list.append(kpi)
    validated_kpis = tuple(validated_kpi_list)

    normalized_benchmark = (
        None
        if raw_benchmark_name is None
        else _require_non_empty_str(raw_benchmark_name, "benchmark_name")
    )
    validated_field = (
        None
        if raw_field_validation is None
        else _validate_pdm_field_validation(raw_field_validation)
    )

    # 1. Anti-spoofing de DataOrigin por categoria de fonte empírica
    if raw_source is PdmEvidenceSourceKind.SYNTHETIC_SIMULATION and resolved_origin not in {
        DataOrigin.SYNTHETIC,
        DataOrigin.SIMULATION,
    }:
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: relatório PdM {report_id!r} tentou rotular fonte sintética/simulada "
            f"{raw_source.value!r} com origem não-sintética {resolved_origin.value!r}."
        )

    if raw_source in {
        PdmEvidenceSourceKind.LAB_BENCHMARK,
        PdmEvidenceSourceKind.SHORT_TERM_PILOT,
    } and resolved_origin in {DataOrigin.SENSOR, DataOrigin.EXPERIMENT}:
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: relatório PdM {report_id!r} tentou promover {raw_source.value!r} "
            f"como telemetria direta de sensor/experimento em campo ({resolved_origin.value!r})."
        )

    if (
        raw_source is PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION
        and resolved_origin not in {DataOrigin.SENSOR, DataOrigin.EXPERIMENT}
    ):
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: validação longitudinal em campo em {report_id!r} exige origem "
            f"empírica SENSOR ou EXPERIMENT; recebido {resolved_origin.value!r}."
        )

    # 2. Restrições de validação longitudinal em campo vs. fontes não-campo
    if raw_source in PDM_NON_FIELD_SOURCES and validated_field is not None:
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: fonte não-campo {raw_source.value!r} em {report_id!r} não pode "
            "anexar evidência de validação longitudinal em campo."
        )

    if raw_source is PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION:
        if validated_field is None:
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: {report_id!r} declarou LONGITUDINAL_FIELD_VALIDATION sem "
                "fornecer metadados auditáveis de 'field_validation'."
            )
        if not validated_field.independent_maintenance_log_verified:
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: validação longitudinal em {report_id!r} exige registro "
                "independente de manutenção verificado (independent_maintenance_log_verified=True)."
            )
        if validated_field.longitudinal_duration_days < PDM_MIN_LONGITUDINAL_DAYS:
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: validação longitudinal em {report_id!r} durou "
                f"{validated_field.longitudinal_duration_days} dias (< mínimo de "
                f"{PDM_MIN_LONGITUDINAL_DAYS} dias)."
            )
        if validated_field.observed_failure_cycles < PDM_MIN_OBSERVED_FAILURE_CYCLES:
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: validação longitudinal em {report_id!r} observou "
                f"{validated_field.observed_failure_cycles} ciclos de falha (< mínimo de "
                f"{PDM_MIN_OBSERVED_FAILURE_CYCLES})."
            )

    # 3. Separação entre simulação sintética e benchmark laboratorial real
    if (
        raw_source is PdmEvidenceSourceKind.SYNTHETIC_SIMULATION
        and raw_scope is PdmClaimScope.LAB_BENCHMARK_DIAGNOSTIC
    ):
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: fonte sintética {raw_source.value!r} em {report_id!r} não pode "
            "reivindicar escopo LAB_BENCHMARK_DIAGNOSTIC; utilize SYNTHETIC_FAULT_STRESS_TEST."
        )

    # 4. Bloqueio fail-closed contra overclaim em domínios industriais críticos
    if (
        raw_criticality is PdmDomainCriticality.CRITICAL_INFRASTRUCTURE
        or raw_scope is PdmClaimScope.CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT
    ):
        if raw_source in PDM_NON_FIELD_SOURCES:
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: overclaim epistêmico em domínio crítico bloqueado em {report_id!r} "
                f"— evidência de {raw_source.value!r} (origem={resolved_origin.value!r}) não pode "
                "sustentar alegação ou implantação em domínio industrial crítico sem validação "
                "longitudinal em campo."
            )
        if validated_field is None or (
            validated_field.longitudinal_duration_days < PDM_CRITICAL_MIN_LONGITUDINAL_DAYS
            or validated_field.observed_failure_cycles < PDM_CRITICAL_MIN_OBSERVED_FAILURE_CYCLES
            or validated_field.asset_cohort_size < PDM_CRITICAL_MIN_ASSET_COHORT
        ):
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: domínio industrial crítico em {report_id!r} exige validação "
                f"longitudinal reforçada (>= {PDM_CRITICAL_MIN_LONGITUDINAL_DAYS} dias, "
                f">= {PDM_CRITICAL_MIN_OBSERVED_FAILURE_CYCLES} ciclos de falha observados e "
                f"coorte >= {PDM_CRITICAL_MIN_ASSET_COHORT} ativos)."
            )

    # 5. Separação estrita entre métricas de benchmark e KPIs operacionais industriais
    if raw_scope is PdmClaimScope.OPERATIONAL_KPI_IMPACT and not validated_kpis:
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: alegação OPERATIONAL_KPI_IMPACT em {report_id!r} exige ao menos "
            "um KPI operacional explícito (MTBF, MTTR, OEE, parada não planejada, custo ou falso alarme)."
        )

    if (
        raw_scope is PdmClaimScope.OPERATIONAL_KPI_IMPACT or validated_kpis
    ) and raw_source in PDM_NON_FIELD_SOURCES:
        kpi_names = ", ".join(kpi.value for kpi in validated_kpis) or "operational_kpi"
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: overclaim de KPI operacional ({kpi_names}) bloqueado em {report_id!r} "
            f"— evidência de {raw_source.value!r} não substitui validação longitudinal em campo."
        )

    # 6. Separação epistêmica de XAI (atribuição correlacional post-hoc != causa raiz causal)
    if (
        raw_scope is PdmClaimScope.XAI_CORRELATIONAL_EXPLANATION
        and raw_xai is PdmXaiMethodKind.NONE
    ):
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: alegação XAI_CORRELATIONAL_EXPLANATION em {report_id!r} exige "
            "declaração explícita do método XAI (xai_method != NONE)."
        )

    if raw_scope is PdmClaimScope.XAI_CAUSAL_ROOT_CAUSE:
        if raw_source in PDM_NON_FIELD_SOURCES:
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: alegação XAI_CAUSAL_ROOT_CAUSE bloqueada em {report_id!r} — "
                f"fonte {raw_source.value!r} não sustenta diagnóstico causal de causa raiz em campo."
            )
        if raw_xai is not PdmXaiMethodKind.CAUSAL_FIELD_VERIFIED:
            raise PdmEpistemicBoundaryError(
                f"FAIL_CLOSED: explicação XAI {raw_xai.value!r} em {report_id!r} é correlacional "
                "ou não verificada em campo e não pode sustentar XAI_CAUSAL_ROOT_CAUSE."
            )

    if raw_xai is PdmXaiMethodKind.CAUSAL_FIELD_VERIFIED and raw_source in PDM_NON_FIELD_SOURCES:
        raise PdmEpistemicBoundaryError(
            f"FAIL_CLOSED: método XAI CAUSAL_FIELD_VERIFIED incompatível com fonte não-campo "
            f"{raw_source.value!r} em {report_id!r}."
        )

    longitudinal_verified = raw_source is PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION
    digest_payload: dict[str, Any] = {
        "contract_version": PDM_CONTRACT_VERSION,
        "model_or_report_id": report_id,
        "evidence_source": raw_source.value,
        "data_origin": resolved_origin.value,
        "claimed_scope": raw_scope.value,
        "domain_criticality": raw_criticality.value,
        "operational_kpis": [kpi.value for kpi in validated_kpis],
        "xai_method": raw_xai.value,
        "longitudinal_field_verified": longitudinal_verified,
        "benchmark_name": normalized_benchmark,
        "field_evidence_digest_sha256": (
            None if validated_field is None else validated_field.field_evidence_digest_sha256
        ),
    }

    boundary_note = (
        f"Escopo PdM {raw_scope.value} permitido para {raw_source.value} "
        f"(origem={resolved_origin.value}, criticidade={raw_criticality.value}, "
        f"xai={raw_xai.value}); validação longitudinal em campo="
        f"{'verificada' if longitudinal_verified else 'ausente (overclaim operacional/crítico bloqueado)'}."
    )

    return PdmEpistemicAssessment(
        contract_version=PDM_CONTRACT_VERSION,
        model_or_report_id=report_id,
        evidence_source=raw_source,
        data_origin=resolved_origin,
        claimed_scope=raw_scope,
        domain_criticality=raw_criticality,
        operational_kpis=validated_kpis,
        xai_method=raw_xai,
        longitudinal_field_verified=longitudinal_verified,
        allowed=True,
        boundary_note=boundary_note,
        assessment_digest_sha256=_compute_digest_fail_closed(
            digest_payload, "PdmEpistemicAssessment"
        ),
    )


__all__ = [
    "ARKHE_TO_RC_PHASE_ALIAS",
    "CANONICAL_SDLC_PHASES",
    "DORA_REPORT_SCHEMA_VERSION",
    "DORA_TO_PRESTO_METRIC_ID",
    "DORA_TO_PRESTO_PHASE_MAP",
    "EXPECTED_PRESTO_METRIC_COUNT",
    "EXPECTED_SDLC_PHASE_COUNT",
    "NON_PRODUCTION_CAUSAL_DATASETS",
    "PDM_CONTRACT_VERSION",
    "PDM_CRITICAL_MIN_ASSET_COHORT",
    "PDM_CRITICAL_MIN_LONGITUDINAL_DAYS",
    "PDM_CRITICAL_MIN_OBSERVED_FAILURE_CYCLES",
    "PDM_FIELD_REQUIRED_SCOPES",
    "PDM_MIN_LONGITUDINAL_DAYS",
    "PDM_MIN_OBSERVED_FAILURE_CYCLES",
    "PDM_NON_FIELD_SOURCES",
    "PDM_POST_HOC_XAI_METHODS",
    "PDM_SOURCE_DEFAULT_ORIGIN",
    "PRESTO_CONTRACT_VERSION",
    "PRESTO_MAPPING_SCHEMA_VERSION",
    "PRESTO_METRICS_BY_ID",
    "PRESTO_METRIC_CATALOG",
    "PRESTO_PHASE_METRIC_COUNTS",
    "PRESTO_SCOPE_BOUNDARY_PROXY_ONLY",
    "PROXY_ADAPTERS",
    "PROXY_DATASET_DEFAULT_ORIGIN",
    "REALITY_COMPILER_INVARIANTS",
    "REAL_PROXY_DATASETS",
    "ClaimScope",
    "DoraProjectedMetric",
    "DoraV1BridgeProjection",
    "GHALogsAdapter",
    "PdmClaimScope",
    "PdmDomainCriticality",
    "PdmEpistemicAssessment",
    "PdmEpistemicBoundaryError",
    "PdmEpistemicClaimSpec",
    "PdmEvidenceSourceKind",
    "PdmFieldValidationEvidence",
    "PdmOperationalKpiKind",
    "PdmXaiMethodKind",
    "PerfherderAdapter",
    "PrestoClaimAssessment",
    "PrestoClaimBoundaryError",
    "PrestoMetricSpec",
    "PrestoSchemaValidationError",
    "ProxyDatasetAdapterProtocol",
    "ProxyDatasetKind",
    "ProxyEvidenceRecord",
    "SQuaDAdapter",
    "SdlcPhase",
    "TranslatedPrestoPhaseEntry",
    "TranslatedPrestoPhaseMapping",
    "TravisTorrentAdapter",
    "enforce_pdm_epistemic_boundary",
    "enforce_presto_claim_boundary",
    "get_metrics_by_phase",
    "get_presto_metric_spec",
    "project_dora_v1_report_readonly",
    "translate_arkhe_phase_to_rc",
    "validate_presto_taxonomy_catalog",
    "validate_proxy_record",
    "validate_report_epistemic_claims",
    "validate_sdlc_presto_phase_mapping",
]
