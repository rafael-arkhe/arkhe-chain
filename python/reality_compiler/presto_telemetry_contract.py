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

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    DataOrigin,
    EpistemicLaunderingError,
    RealityCompilerError,
)

PRESTO_CONTRACT_VERSION = "presto-telemetry-contract.v1"
EXPECTED_SDLC_PHASE_COUNT = 8
EXPECTED_PRESTO_METRIC_COUNT = 164
DORA_REPORT_SCHEMA_VERSION = "dora-report.v1"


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
class DoraV1BridgeProjection:
    """Resultado imutável da ponte somente leitura de `dora-report.v1` para a taxonomia PRESTO."""

    schema_version: str
    generated_at: str
    repositories_count: int
    projected_metrics: tuple[DoraProjectedMetric, ...]
    source_digest_sha256: str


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
        raise NotImplementedError(
            "TravisTorrentAdapter.validate_and_normalize pendente (Commit 2)."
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
        raise NotImplementedError("PerfherderAdapter.validate_and_normalize pendente (Commit 2).")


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
        raise NotImplementedError("GHALogsAdapter.validate_and_normalize pendente (Commit 2).")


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
        raise NotImplementedError("SQuaDAdapter.validate_and_normalize pendente (Commit 2).")


PROXY_ADAPTERS: Mapping[ProxyDatasetKind, ProxyDatasetAdapterProtocol] = MappingProxyType(
    {
        ProxyDatasetKind.TRAVIS_TORRENT: TravisTorrentAdapter(),
        ProxyDatasetKind.PERFHERDER: PerfherderAdapter(),
        ProxyDatasetKind.GHALOGS: GHALogsAdapter(),
        ProxyDatasetKind.SQUAD: SQuaDAdapter(),
    }
)


def validate_proxy_record(
    dataset_kind: ProxyDatasetKind,
    payload: Mapping[str, Any],
) -> ProxyEvidenceRecord:
    """Valida e normaliza um registro de um dos 4 datasets de proxy reais em modo fail-closed."""
    raise NotImplementedError("validate_proxy_record pendente (Commit 2).")


def enforce_presto_claim_boundary(
    *,
    model_or_report_id: str,
    dataset_kind: ProxyDatasetKind,
    claimed_scope: ClaimScope,
    data_origin: DataOrigin | None = None,
    metric_ids: Sequence[str] = (),
) -> PrestoClaimAssessment:
    """Aplica trava epistêmica fail-closed impedindo overclaim de proxy/sintético para uptime causal."""
    raise NotImplementedError("enforce_presto_claim_boundary pendente (Commit 2).")


def validate_report_epistemic_claims(
    *,
    report_id: str,
    claims: Sequence[Mapping[str, Any]],
) -> tuple[PrestoClaimAssessment, ...]:
    """Valida todas as alegações epistêmicas de um relatório/modelo em lote (fail-closed)."""
    raise NotImplementedError("validate_report_epistemic_claims pendente (Commit 2).")


def project_dora_v1_report_readonly(
    report_payload: Mapping[str, Any],
) -> DoraV1BridgeProjection:
    """Ponte somente leitura de `dora-report.v1` para métricas do catálogo PRESTO."""
    raise NotImplementedError("project_dora_v1_report_readonly pendente (Commit 2).")


__all__ = [
    "DORA_REPORT_SCHEMA_VERSION",
    "DORA_TO_PRESTO_METRIC_ID",
    "EXPECTED_PRESTO_METRIC_COUNT",
    "EXPECTED_SDLC_PHASE_COUNT",
    "NON_PRODUCTION_CAUSAL_DATASETS",
    "PRESTO_CONTRACT_VERSION",
    "PRESTO_METRICS_BY_ID",
    "PRESTO_METRIC_CATALOG",
    "PROXY_ADAPTERS",
    "PROXY_DATASET_DEFAULT_ORIGIN",
    "REAL_PROXY_DATASETS",
    "ClaimScope",
    "DoraProjectedMetric",
    "DoraV1BridgeProjection",
    "GHALogsAdapter",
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
    "TravisTorrentAdapter",
    "enforce_presto_claim_boundary",
    "get_metrics_by_phase",
    "get_presto_metric_spec",
    "project_dora_v1_report_readonly",
    "validate_presto_taxonomy_catalog",
    "validate_proxy_record",
    "validate_report_epistemic_claims",
]
