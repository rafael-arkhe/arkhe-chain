#![forbid(unsafe_code)]
//! Shared Prometheus metrics exposition and low-cardinality HTTP/TCP instrumentation
//! for Arkhe runtime services.
//!
//! Guardrails:
//! - Metric labels never include query strings, tenant identifiers, JWTs, wallet
//!   addresses, or raw unmatched URL paths.
//! - Route labels always use Axum's `MatchedPath` template with `"unmatched"` fallback.
//! - HTTP methods are normalized to RFC verbs with `"_OTHER"` fallback.

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use opentelemetry::{
    global,
    metrics::{Counter, Gauge, Meter},
    KeyValue,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use std::thread::JoinHandle;
use std::time::Duration;
use subtle::ConstantTimeEq;

/// Standard latency histogram buckets (in seconds) shared across all Arkhe services.
pub const STANDARD_HTTP_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Canonical Prometheus text exposition content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Canonical Prometheus gauge name for ACAL calibration error (`[0.0, 1.0]`).
pub const ACAL_CALIBRATION_ERROR_METRIC: &str = "arkhe_acal_calibration_error";

/// Canonical Prometheus gauge name for ACAL metacognitive noise (`[0.0, 1.0]`).
pub const ACAL_METACOGNITIVE_NOISE_METRIC: &str = "arkhe_acal_metacognitive_noise";

/// Canonical Prometheus gauge name for ACAL ablation module liveness (`1` active, `0` lesioned).
pub const ACAL_ABLATION_MODULE_ACTIVE_METRIC: &str = "arkhe_acal_ablation_module_active";

/// Canonical Prometheus counter name for fail-closed `ACAL_SCHEMA_INVALID` rejections.
pub const ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC: &str = "arkhe_acal_schema_rejections_total";

/// Canonical Prometheus counter name for ACAL epistemic `τ` decisions.
pub const ACAL_TAU_DECISIONS_TOTAL_METRIC: &str = "arkhe_acal_tau_decisions_total";

/// Canonical Prometheus/OTLP gauge name for ACAL out-of-distribution (OOD) shift distance.
pub const ACAL_OOD_DISTANCE_METRIC: &str = "arkhe_acal_ood_distance";

/// Canonical Prometheus/OTLP counter name for fail-closed ACAL transitions into `HOLD` on OOD shift.
pub const ACAL_OOD_HOLD_TOTAL_METRIC: &str = "arkhe_acal_ood_hold_total";

/// Nome canônico do gauge Prometheus/OTLP para índice HHI `POL-G1` em inteiros `bps` (`0..=10_000`).
pub const POL_G1_HHI_BPS_METRIC: &str = "arkhe_pol_g1_hhi_bps";

/// Nome canônico do gauge Prometheus/OTLP para participação do maior ator `POL-G1` em `bps` (`0..=10_000`).
pub const POL_G1_TOP_SHARE_BPS_METRIC: &str = "arkhe_pol_g1_top_share_bps";

/// Nome canônico do contador Prometheus/OTLP para rejeições fail-closed de snapshots `POL-G1`.
pub const POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC: &str = "arkhe_pol_g1_snapshot_rejections_total";

/// Nome canônico do `Meter` OpenTelemetry usado para exportar as séries `arkhe_pol_g1_*`.
pub const POL_G1_OTLP_METER_NAME: &str = "arkhe-pol-g1";

/// Atributo OTLP/Prometheus de região (allowlist estrita `POL_G1_ALLOWED_REGIONS`).
pub const POL_G1_REGION_ATTR: &str = "region";

/// Atributo OTLP/Prometheus de setor (allowlist estrita `POL_G1_ALLOWED_SECTORS`).
pub const POL_G1_SECTOR_ATTR: &str = "sector";

/// Atributo OTLP/Prometheus de dimensão de poder (`market`, `compute`, `data`, `bargaining_power`).
pub const POL_G1_DIMENSION_ATTR: &str = "dimension";

/// Limite máximo em pontos-base inteiros (`10_000 bps = 100,00%`).
pub const POL_G1_BPS_MAX: u32 = 10_000;

/// Códigos não segmentados explicitamente proibidos em rótulos `POL-G1`.
pub const POL_G1_FORBIDDEN_UNSEGMENTED_CODES: &[&str] = &[
    "",
    "001",
    "ALL",
    "ANY",
    "GLOBAL",
    "WORLD",
    "UNSEGMENTED",
    "UNKNOWN",
    "GENERAL",
    "N/A",
    "NA",
    "NONE",
    "TBD",
    "TODO",
    "PLACEHOLDER",
];

/// Allowlist estrita de regiões segmentadas (ISO-3166 alpha-2/subdivisão e UN M49,
/// proibindo `"global"`, `"na"` e `"001"`) alinhada a `scripts/release_governance_contract.py`.
pub const POL_G1_ALLOWED_REGIONS: &[&str] = &[
    "142", "150", "419", "AU", "BR", "BR-SP", "CA", "DE", "EU", "FR", "GB", "IN", "JP", "MX", "SG",
    "US",
];

/// Allowlist estrita de setores padronizados (`CNAE-*`/`ISIC-*`, proibindo slugs livres)
/// alinhada a `scripts/release_governance_contract.py`.
pub const POL_G1_ALLOWED_SECTORS: &[&str] = &[
    "CNAE-3511",
    "CNAE-6110",
    "CNAE-6201",
    "CNAE-6311",
    "CNAE-6421",
    "CNAE-8411",
    "CNAE-8610",
    "ISIC-D35",
    "ISIC-J61",
    "ISIC-J62",
    "ISIC-J63",
    "ISIC-K64",
    "ISIC-O84",
    "ISIC-Q86",
];

/// Nome canônico do `Meter` OpenTelemetry usado para exportar as séries `arkhe_acal_*`.
pub const ACAL_OTLP_METER_NAME: &str = "arkhe-acal";

/// Atributo OTLP/Prometheus de serviço preservado nas regras de `ops/prometheus/slo-rules.yml`.
pub const ACAL_SERVICE_ATTR: &str = "service";

/// Contador Prometheus canônico para compensações/quarentenas Saga entre `arkhe-ask`, `arkhe-custody` e âncoras.
pub const SAGA_COMPENSATION_TOTAL_METRIC: &str = "arkhe_saga_compensation_total";

/// Atributo OTLP/Prometheus de módulo ablatável (`arkhe_acal_ablation_module_active`).
pub const ACAL_MODULE_ATTR: &str = "module";

/// Atributo OTLP/Prometheus de motivo de rejeição (`arkhe_acal_schema_rejections_total`).
pub const ACAL_REASON_ATTR: &str = "reason";

/// Atributo OTLP/Prometheus de status epistêmico `τ` (`arkhe_acal_tau_decisions_total`).
pub const ACAL_STATUS_ATTR: &str = "status";

/// Conjunto obrigatório de atributos de baixa cardinalidade preservados pelo pipeline OTLP.
pub const ACAL_OTLP_REQUIRED_ATTRIBUTES: [&str; 4] = [
    ACAL_SERVICE_ATTR,
    ACAL_MODULE_ATTR,
    ACAL_REASON_ATTR,
    ACAL_STATUS_ATTR,
];

/// Nome canônico do span estruturado de saúde e probes ACAL.
pub const HEALTH_PROBE_SPAN_NAME: &str = "arkhe.health.probe";

/// Atributo de span para o digest imutável SHA-256 (64 caracteres hexadecimais) do harness.
pub const REPLICATION_HARNESS_DIGEST_ATTR: &str = "arkhe.replication.harness_digest";

/// Atributo de span para a versão do modelo em execução.
pub const REPLICATION_MODEL_VERSION_ATTR: &str = "arkhe.replication.model_version";

/// Atributo de span para a seed determinística de execução.
pub const REPLICATION_EXECUTION_SEED_ATTR: &str = "arkhe.replication.execution_seed";

/// Contexto obrigatório de replicação determinística anexado aos spans de saúde e probes ACAL.
///
/// Mantido exclusivamente em atributos de span (nunca como label de métrica Prometheus) para
/// permitir replicação determinística de incidentes por auditores externos independentes sem
/// explodir a cardinalidade de séries temporais nem vazar PII/segredos.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReplicationContext {
    /// Digest imutável SHA-256 do harness em formato hexadecimal de 64 caracteres.
    pub harness_digest: String,
    /// Versão não vazia do modelo em execução.
    pub model_version: String,
    /// Seed determinística de execução.
    pub execution_seed: u64,
}

impl ReplicationContext {
    /// Constrói um [`ReplicationContext`] validado de forma fail-closed.
    ///
    /// Rejeita `harness_digest` vazio ou fora do formato SHA-256 hexadecimal (64 caracteres
    /// ASCII hex) e `model_version` vazio, composto apenas por espaços ou com caracteres de
    /// controle.
    pub fn new(
        harness_digest: impl Into<String>,
        model_version: impl Into<String>,
        execution_seed: u64,
    ) -> Result<Self, &'static str> {
        let ctx = Self {
            harness_digest: harness_digest.into(),
            model_version: model_version.into(),
            execution_seed,
        };
        ctx.validate()?;
        Ok(ctx)
    }

    /// Revalida os invariantes fail-closed do contexto de replicação.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.harness_digest.is_empty() {
            return Err("harness_digest não pode ser vazio");
        }
        if self.harness_digest.len() != 64
            || !self.harness_digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("harness_digest deve ser um SHA-256 hexadecimal válido de 64 caracteres");
        }
        if self.model_version.trim().is_empty() {
            return Err("model_version não pode ser vazio");
        }
        if self.model_version.chars().any(char::is_control) {
            return Err("model_version não pode conter caracteres de controle");
        }
        Ok(())
    }
}

/// Contrato de instrumentos OpenTelemetry (`opentelemetry::metrics`) correspondente às
/// séries canônicas `arkhe_acal_*` exigidas por `ops/prometheus/slo-rules.yml` e telemetria OOD.
#[derive(Debug, Clone)]
pub struct AcalOtlpInstruments {
    calibration_error: Gauge<f64>,
    metacognitive_noise: Gauge<f64>,
    ablation_module_active: Gauge<f64>,
    schema_rejections_total: Counter<u64>,
    tau_decisions_total: Counter<u64>,
    ood_distance: Gauge<f64>,
    ood_hold_total: Counter<u64>,
}

impl AcalOtlpInstruments {
    /// Instancia os instrumentos `arkhe_acal_*` a partir de um [`Meter`] explícito.
    pub fn from_meter(meter: &Meter) -> Self {
        Self {
            calibration_error: meter
                .f64_gauge(ACAL_CALIBRATION_ERROR_METRIC)
                .with_description(
                    "Latest ACAL calibration error in [0.0, 1.0], labeled by service.",
                )
                .build(),
            metacognitive_noise: meter
                .f64_gauge(ACAL_METACOGNITIVE_NOISE_METRIC)
                .with_description(
                    "Latest ACAL metacognitive noise level in [0.0, 1.0], labeled by service.",
                )
                .build(),
            ablation_module_active: meter
                .f64_gauge(ACAL_ABLATION_MODULE_ACTIVE_METRIC)
                .with_description(
                    "ACAL ablation module status (1 = active, 0 = lesioned/inactive), labeled by service and module.",
                )
                .build(),
            schema_rejections_total: meter
                .u64_counter(ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC)
                .with_description(
                    "Total fail-closed ACAL_SCHEMA_INVALID rejections, labeled by service and bounded reason.",
                )
                .build(),
            tau_decisions_total: meter
                .u64_counter(ACAL_TAU_DECISIONS_TOTAL_METRIC)
                .with_description(
                    "Total ACAL evaluations classified by epistemic tau status, labeled by service and status.",
                )
                .build(),
            ood_distance: meter
                .f64_gauge(ACAL_OOD_DISTANCE_METRIC)
                .with_description(
                    "Latest ACAL out-of-distribution (OOD) shift distance, labeled by service.",
                )
                .build(),
            ood_hold_total: meter
                .u64_counter(ACAL_OOD_HOLD_TOTAL_METRIC)
                .with_description(
                    "Total fail-closed ACAL transitions into HOLD due to OOD regime shift, labeled by service.",
                )
                .build(),
        }
    }

    /// Instancia os cinco instrumentos `arkhe_acal_*` a partir do `Meter` global
    /// `global::meter("arkhe-acal")`.
    pub fn global() -> Self {
        let meter = global::meter(ACAL_OTLP_METER_NAME);
        Self::from_meter(&meter)
    }

    /// Registra o gauge `arkhe_acal_calibration_error` com o atributo `service`.
    pub fn record_calibration_error(&self, service: &'static str, value: f64) {
        self.calibration_error.record(
            sanitize_unit_interval(value),
            &[KeyValue::new(ACAL_SERVICE_ATTR, service)],
        );
    }

    /// Registra o gauge `arkhe_acal_metacognitive_noise` com o atributo `service`.
    pub fn record_metacognitive_noise(&self, service: &'static str, value: f64) {
        self.metacognitive_noise.record(
            sanitize_unit_interval(value),
            &[KeyValue::new(ACAL_SERVICE_ATTR, service)],
        );
    }

    /// Registra o gauge `arkhe_acal_ablation_module_active` com os atributos `service` e `module`.
    pub fn record_ablation_state(
        &self,
        service: &'static str,
        module: AcalAblationModule,
        active: bool,
    ) {
        self.ablation_module_active.record(
            if active { 1.0 } else { 0.0 },
            &[
                KeyValue::new(ACAL_SERVICE_ATTR, service),
                KeyValue::new(ACAL_MODULE_ATTR, module.as_str()),
            ],
        );
    }

    /// Incrementa o contador `arkhe_acal_schema_rejections_total` com os atributos `service` e `reason`.
    pub fn record_schema_rejection(
        &self,
        service: &'static str,
        reason: AcalSchemaRejectionReason,
    ) {
        self.schema_rejections_total.add(
            1,
            &[
                KeyValue::new(ACAL_SERVICE_ATTR, service),
                KeyValue::new(ACAL_REASON_ATTR, reason.as_str()),
            ],
        );
    }

    /// Incrementa o contador `arkhe_acal_tau_decisions_total` com os atributos `service` e `status`.
    pub fn record_tau_decision(&self, service: &'static str, status: AcalTauDecisionStatus) {
        self.tau_decisions_total.add(
            1,
            &[
                KeyValue::new(ACAL_SERVICE_ATTR, service),
                KeyValue::new(ACAL_STATUS_ATTR, status.as_str()),
            ],
        );
    }

    /// Registra o gauge `arkhe_acal_ood_distance` com o atributo `service`.
    pub fn record_ood_distance(&self, service: &'static str, distance: f64) {
        self.ood_distance.record(
            sanitize_ood_distance(distance),
            &[KeyValue::new(ACAL_SERVICE_ATTR, service)],
        );
    }

    /// Incrementa o contador `arkhe_acal_ood_hold_total` com o atributo `service`.
    pub fn record_ood_hold(&self, service: &'static str) {
        self.ood_hold_total
            .add(1, &[KeyValue::new(ACAL_SERVICE_ATTR, service)]);
    }
}

/// Bounded low-cardinality label values for `arkhe_acal_ablation_module_active{module}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AcalAblationModule {
    AttentionSchema,
    ProcessSelfModel,
    Broadcast,
    Metacognition,
}

impl AcalAblationModule {
    /// All canonical ACAL ablation modules in deterministic order.
    pub const ALL: [Self; 4] = [
        Self::AttentionSchema,
        Self::ProcessSelfModel,
        Self::Broadcast,
        Self::Metacognition,
    ];

    /// Returns the canonical low-cardinality Prometheus label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttentionSchema => "attention_schema",
            Self::ProcessSelfModel => "process_self_model",
            Self::Broadcast => "broadcast",
            Self::Metacognition => "metacognition",
        }
    }
}

/// Bounded low-cardinality label values for `arkhe_acal_schema_rejections_total{reason}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AcalSchemaRejectionReason {
    InvalidSchemaVersion,
    InvalidProvenanceTau,
    MalformedField,
    Other,
}

impl AcalSchemaRejectionReason {
    /// Returns the canonical low-cardinality Prometheus label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSchemaVersion => "invalid_schema_version",
            Self::InvalidProvenanceTau => "invalid_provenance_tau",
            Self::MalformedField => "malformed_field",
            Self::Other => "other",
        }
    }
}

/// Bounded low-cardinality label values for `arkhe_acal_tau_decisions_total{status}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AcalTauDecisionStatus {
    Confirmado,
    Reportado,
    Derivado,
    Hipotese,
    NaoEncontrado,
    Hold,
    Unknown,
}

impl AcalTauDecisionStatus {
    /// Normalizes a raw `τ` epistemic label into a bounded low-cardinality Prometheus label value.
    pub fn from_label(raw: &str) -> Self {
        match raw.trim() {
            "CONFIRMADO" | "confirmado" => Self::Confirmado,
            "REPORTADO" | "reportado" => Self::Reportado,
            "DERIVADO" | "derivado" => Self::Derivado,
            "HIPÓTESE" | "HIPOTESE" | "hipótese" | "hipotese" => Self::Hipotese,
            "NÃO ENCONTRADO" | "NAO ENCONTRADO" | "NAO_ENCONTRADO" | "nao_encontrado" => {
                Self::NaoEncontrado
            }
            "HOLD" | "hold" => Self::Hold,
            _ => Self::Unknown,
        }
    }

    /// Returns the canonical low-cardinality Prometheus label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmado => "CONFIRMADO",
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPOTESE",
            Self::NaoEncontrado => "NAO_ENCONTRADO",
            Self::Hold => "HOLD",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Canonical observational snapshot exported as ACAL Prometheus time series.
#[derive(Debug, Clone, PartialEq)]
pub struct AcalMetricSnapshot {
    /// Normalized calibration error in `[0.0, 1.0]` (non-finite values fail closed to `1.0`).
    pub calibration_error: f64,
    /// Derived or effective metacognitive noise in `[0.0, 1.0]` (non-finite values fail closed to `1.0`).
    pub metacognitive_noise: f64,
    /// Whether the Attention Schema (AST) module is active.
    pub schema_active: bool,
    /// Whether the Process Self-Model module is active.
    pub process_model_active: bool,
    /// Whether the Global Workspace broadcast (GWT) channel is active.
    pub broadcast_active: bool,
    /// Whether the Metacognitive monitor (HOT) is active.
    pub metacognition_active: bool,
    /// Epistemic `τ` status associated with this evaluation, if available.
    pub tau_status: Option<AcalTauDecisionStatus>,
}

/// Dimensões de poder de baixa cardinalidade exportadas nas séries `arkhe_pol_g1_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolG1PowerDimension {
    Market,
    Compute,
    Data,
    BargainingPower,
}

impl PolG1PowerDimension {
    /// Todas as dimensões `POL-G1` em ordem determinística.
    pub const ALL: [Self; 4] = [
        Self::Market,
        Self::Compute,
        Self::Data,
        Self::BargainingPower,
    ];

    /// Retorna o rótulo canônico de baixa cardinalidade para Prometheus/OTLP.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Market => "market",
            Self::Compute => "compute",
            Self::Data => "data",
            Self::BargainingPower => "bargaining_power",
        }
    }
}

/// Erros fail-closed de validação de snapshots `POL-G1` em `arkhe-observability`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolG1ValidationError {
    /// Região fora da allowlist estrita [`POL_G1_ALLOWED_REGIONS`].
    UnlistedRegion { region: String },
    /// Setor fora da allowlist estrita [`POL_G1_ALLOWED_SECTORS`].
    UnlistedSector { sector: String },
    /// Valor em `bps` fora do intervalo fechado `[1, 10_000]`.
    OutOfRangeBps { field: &'static str, value: u32 },
    /// Soma das participações individuais em `bps` difere de `10_000`.
    InvalidSharesSum { expected: u32, actual: u64 },
    /// Vetor de participações vazio ao calcular HHI.
    EmptyShares,
}

impl PolG1ValidationError {
    /// Retorna um rótulo limitado de baixa cardinalidade para o contador de rejeições,
    /// sem jamais expor valores arbitrários de `region` ou `sector`.
    pub const fn reason_label(&self) -> &'static str {
        match self {
            Self::UnlistedRegion { .. } => "unlisted_region",
            Self::UnlistedSector { .. } => "unlisted_sector",
            Self::OutOfRangeBps { .. } => "out_of_range_bps",
            Self::InvalidSharesSum { .. } => "invalid_shares_sum",
            Self::EmptyShares => "empty_shares",
        }
    }
}

impl std::fmt::Display for PolG1ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnlistedRegion { region } => {
                write!(f, "região fora da allowlist POL-G1: {region}")
            }
            Self::UnlistedSector { sector } => {
                write!(f, "setor fora da allowlist POL-G1: {sector}")
            }
            Self::OutOfRangeBps { field, value } => {
                write!(
                    f,
                    "valor em bps fora do intervalo [1, {POL_G1_BPS_MAX}] em {field}: {value}"
                )
            }
            Self::InvalidSharesSum { expected, actual } => {
                write!(
                    f,
                    "soma das participações em bps inválida: esperado {expected}, obtido {actual}"
                )
            }
            Self::EmptyShares => {
                write!(f, "lista de participações em bps não pode ser vazia")
            }
        }
    }
}

impl std::error::Error for PolG1ValidationError {}

/// Snapshot observacional `POL-G1` (paralelo a [`AcalMetricSnapshot`]) exportado em
/// Prometheus e OpenTelemetry com allowlist estrita de `region` e `sector` e valores em `bps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolG1MetricSnapshot {
    /// Região canônica pertencente a [`POL_G1_ALLOWED_REGIONS`].
    pub region: String,
    /// Setor canônico pertencente a [`POL_G1_ALLOWED_SECTORS`].
    pub sector: String,
    /// Índice HHI de mercado em inteiros `bps` (`1..=10_000`).
    pub market_hhi_bps: u32,
    /// Índice HHI de compute em inteiros `bps` (`1..=10_000`).
    pub compute_hhi_bps: u32,
    /// Índice HHI de dados em inteiros `bps` (`1..=10_000`).
    pub data_hhi_bps: u32,
    /// Índice HHI de poder de barganha em inteiros `bps` (`1..=10_000`).
    pub bargaining_power_hhi_bps: u32,
    /// Participação do maior ator em mercado em inteiros `bps` (`1..=10_000`).
    pub market_top_share_bps: u32,
    /// Participação do maior ator em compute em inteiros `bps` (`1..=10_000`).
    pub compute_top_share_bps: u32,
    /// Participação do maior ator em dados em inteiros `bps` (`1..=10_000`).
    pub data_top_share_bps: u32,
    /// Participação do maior ator em poder de barganha em inteiros `bps` (`1..=10_000`).
    pub bargaining_power_top_share_bps: u32,
}

impl PolG1MetricSnapshot {
    /// Valida de forma fail-closed allowlists de `region`/`sector` e limites `1..=10_000` em `bps`.
    pub fn validate(&self) -> Result<(&'static str, &'static str), PolG1ValidationError> {
        let region = validate_pol_g1_region(&self.region)?;
        let sector = validate_pol_g1_sector(&self.sector)?;

        for (field, value) in [
            ("market_hhi_bps", self.market_hhi_bps),
            ("compute_hhi_bps", self.compute_hhi_bps),
            ("data_hhi_bps", self.data_hhi_bps),
            ("bargaining_power_hhi_bps", self.bargaining_power_hhi_bps),
            ("market_top_share_bps", self.market_top_share_bps),
            ("compute_top_share_bps", self.compute_top_share_bps),
            ("data_top_share_bps", self.data_top_share_bps),
            (
                "bargaining_power_top_share_bps",
                self.bargaining_power_top_share_bps,
            ),
        ] {
            if value == 0 || value > POL_G1_BPS_MAX {
                return Err(PolG1ValidationError::OutOfRangeBps { field, value });
            }
        }

        Ok((region, sector))
    }

    /// Retorna o HHI em `bps` para a dimensão solicitada.
    pub const fn hhi_for(&self, dimension: PolG1PowerDimension) -> u32 {
        match dimension {
            PolG1PowerDimension::Market => self.market_hhi_bps,
            PolG1PowerDimension::Compute => self.compute_hhi_bps,
            PolG1PowerDimension::Data => self.data_hhi_bps,
            PolG1PowerDimension::BargainingPower => self.bargaining_power_hhi_bps,
        }
    }

    /// Retorna a participação do maior ator em `bps` para a dimensão solicitada.
    pub const fn top_share_for(&self, dimension: PolG1PowerDimension) -> u32 {
        match dimension {
            PolG1PowerDimension::Market => self.market_top_share_bps,
            PolG1PowerDimension::Compute => self.compute_top_share_bps,
            PolG1PowerDimension::Data => self.data_top_share_bps,
            PolG1PowerDimension::BargainingPower => self.bargaining_power_top_share_bps,
        }
    }
}

/// Instrumentos OpenTelemetry (`opentelemetry::metrics`) para as séries canônicas `arkhe_pol_g1_*`.
#[derive(Debug, Clone)]
pub struct PolG1OtlpInstruments {
    hhi_bps: Gauge<u64>,
    top_share_bps: Gauge<u64>,
    snapshot_rejections_total: Counter<u64>,
}

impl PolG1OtlpInstruments {
    /// Instancia os instrumentos `arkhe_pol_g1_*` a partir de um [`Meter`] explícito.
    pub fn from_meter(meter: &Meter) -> Self {
        Self {
            hhi_bps: meter
                .u64_gauge(POL_G1_HHI_BPS_METRIC)
                .with_description(
                    "Índice HHI POL-G1 em inteiros bps [1, 10000], rotulado por service, region, sector e dimension.",
                )
                .build(),
            top_share_bps: meter
                .u64_gauge(POL_G1_TOP_SHARE_BPS_METRIC)
                .with_description(
                    "Participação do maior ator POL-G1 em inteiros bps [1, 10000], rotulada por service, region, sector e dimension.",
                )
                .build(),
            snapshot_rejections_total: meter
                .u64_counter(POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC)
                .with_description(
                    "Total de rejeições fail-closed de snapshots POL-G1, rotulado por service e reason limitado.",
                )
                .build(),
        }
    }

    /// Instancia os instrumentos `arkhe_pol_g1_*` a partir do `Meter` global `arkhe-pol-g1`.
    pub fn global() -> Self {
        let meter = global::meter(POL_G1_OTLP_METER_NAME);
        Self::from_meter(&meter)
    }

    /// Registra gauges de HHI e participação máxima para uma dimensão `POL-G1`.
    pub fn record_dimension(
        &self,
        service: &'static str,
        region: &'static str,
        sector: &'static str,
        dimension: PolG1PowerDimension,
        hhi_bps: u32,
        top_share_bps: u32,
    ) {
        let attrs = [
            KeyValue::new(ACAL_SERVICE_ATTR, service),
            KeyValue::new(POL_G1_REGION_ATTR, region),
            KeyValue::new(POL_G1_SECTOR_ATTR, sector),
            KeyValue::new(POL_G1_DIMENSION_ATTR, dimension.as_str()),
        ];
        self.hhi_bps.record(u64::from(hhi_bps), &attrs);
        self.top_share_bps.record(u64::from(top_share_bps), &attrs);
    }

    /// Incrementa o contador de rejeições fail-closed de snapshots `POL-G1`.
    pub fn record_rejection(&self, service: &'static str, reason: &'static str) {
        self.snapshot_rejections_total.add(
            1,
            &[
                KeyValue::new(ACAL_SERVICE_ATTR, service),
                KeyValue::new(ACAL_REASON_ATTR, reason),
            ],
        );
    }
}

/// Valida `region` contra [`POL_G1_ALLOWED_REGIONS`] retornando a referência estática canônica
/// e rejeitando explicitamente códigos não segmentados (`"global"`, `"na"`, `"001"`, etc.).
pub fn validate_pol_g1_region(region: &str) -> Result<&'static str, PolG1ValidationError> {
    let upper = region.trim().to_ascii_uppercase();
    if POL_G1_FORBIDDEN_UNSEGMENTED_CODES.contains(&upper.as_str()) {
        return Err(PolG1ValidationError::UnlistedRegion {
            region: region.to_string(),
        });
    }
    POL_G1_ALLOWED_REGIONS
        .iter()
        .copied()
        .find(|allowed| *allowed == region)
        .ok_or_else(|| PolG1ValidationError::UnlistedRegion {
            region: region.to_string(),
        })
}

/// Valida `sector` contra [`POL_G1_ALLOWED_SECTORS`] retornando a referência estática canônica
/// e rejeitando códigos não segmentados ou slugs fora de `CNAE-*`/`ISIC-*`.
pub fn validate_pol_g1_sector(sector: &str) -> Result<&'static str, PolG1ValidationError> {
    let upper = sector.trim().to_ascii_uppercase();
    if POL_G1_FORBIDDEN_UNSEGMENTED_CODES.contains(&upper.as_str()) {
        return Err(PolG1ValidationError::UnlistedSector {
            sector: sector.to_string(),
        });
    }
    POL_G1_ALLOWED_SECTORS
        .iter()
        .copied()
        .find(|allowed| *allowed == sector)
        .ok_or_else(|| PolG1ValidationError::UnlistedSector {
            sector: sector.to_string(),
        })
}

/// Calcula o índice HHI em inteiros `bps` (`1..=10_000`) a partir de participações em `bps` (`1..=10_000`).
pub fn compute_pol_g1_hhi_bps(shares_bps: &[u32]) -> Result<u32, PolG1ValidationError> {
    if shares_bps.is_empty() {
        return Err(PolG1ValidationError::EmptyShares);
    }

    let mut total: u64 = 0;
    let mut sum_sq: u128 = 0;
    for &share in shares_bps {
        if share == 0 || share > POL_G1_BPS_MAX {
            return Err(PolG1ValidationError::OutOfRangeBps {
                field: "shares_bps",
                value: share,
            });
        }
        total += u64::from(share);
        let s = u128::from(share);
        sum_sq += s * s;
    }

    if total != u64::from(POL_G1_BPS_MAX) {
        return Err(PolG1ValidationError::InvalidSharesSum {
            expected: POL_G1_BPS_MAX,
            actual: total,
        });
    }

    let scale = u128::from(POL_G1_BPS_MAX);
    let rounded = (sum_sq + (scale / 2)) / scale;
    let hhi_bps = u32::try_from(rounded)
        .unwrap_or(POL_G1_BPS_MAX)
        .min(POL_G1_BPS_MAX);
    Ok(hhi_bps)
}

/// Registra um [`PolG1MetricSnapshot`] validado de forma fail-closed no Prometheus e no OTLP.
///
/// Quando a validação falha, apenas o contador de rejeições com motivo limitado (`reason`) é
/// incrementado, impedindo vazamento de valores fora da allowlist para rótulos de séries temporais.
pub fn record_pol_g1_snapshot(
    service: &'static str,
    snapshot: &PolG1MetricSnapshot,
) -> Result<(), PolG1ValidationError> {
    let _ = prometheus_handle();
    let otlp = PolG1OtlpInstruments::global();

    let (region, sector) = match snapshot.validate() {
        Ok(pair) => pair,
        Err(err) => {
            let reason = err.reason_label();
            metrics::counter!(
                POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC,
                "service" => service,
                "reason" => reason,
            )
            .increment(1);
            otlp.record_rejection(service, reason);
            return Err(err);
        }
    };

    for dimension in PolG1PowerDimension::ALL {
        let hhi_bps = snapshot.hhi_for(dimension);
        let top_share_bps = snapshot.top_share_for(dimension);
        let dim_label = dimension.as_str();

        metrics::gauge!(
            POL_G1_HHI_BPS_METRIC,
            "service" => service,
            "region" => region,
            "sector" => sector,
            "dimension" => dim_label,
        )
        .set(f64::from(hhi_bps));

        metrics::gauge!(
            POL_G1_TOP_SHARE_BPS_METRIC,
            "service" => service,
            "region" => region,
            "sector" => sector,
            "dimension" => dim_label,
        )
        .set(f64::from(top_share_bps));

        otlp.record_dimension(service, region, sector, dimension, hhi_bps, top_share_bps);
    }

    Ok(())
}

fn sanitize_unit_interval(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        1.0
    }
}

fn sanitize_ood_distance(value: f64) -> f64 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        f64::MAX
    }
}

/// Initializes and returns the process-wide Prometheus recorder handle.
///
/// Safe to call multiple times from different routers or services in the same process.
pub fn prometheus_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        let handle = PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full("http_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid http_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("axum_http_requests_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid axum_http_requests_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("arkhe_evidence_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid arkhe_evidence_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("omninode_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid omninode_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("hyperspace_message_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid hyperspace_message_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("rpc_server_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid rpc_server_duration_seconds buckets")
            .install_recorder()
            .expect("metrics recorder installation failed");

        metrics::describe_counter!(
            "http_requests_total",
            "Total HTTP requests served, labeled by service, method, matched path, and status code."
        );
        metrics::describe_histogram!(
            "http_request_duration_seconds",
            "HTTP request latency in seconds, labeled by service, method, matched path, and status code."
        );
        metrics::describe_counter!(
            "rpc_requests_total",
            "Total RPC/IPC/P2P requests served, labeled by service, rpc_method, and rpc_status."
        );
        metrics::describe_histogram!(
            "rpc_server_duration_seconds",
            "RPC/IPC/P2P server request latency in seconds, labeled by service, rpc_method, and rpc_status."
        );
        metrics::describe_gauge!(
            ACAL_CALIBRATION_ERROR_METRIC,
            "Latest ACAL calibration error in [0.0, 1.0], labeled by service."
        );
        metrics::describe_gauge!(
            ACAL_METACOGNITIVE_NOISE_METRIC,
            "Latest ACAL metacognitive noise level in [0.0, 1.0], labeled by service."
        );
        metrics::describe_gauge!(
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            "ACAL ablation module status (1 = active, 0 = lesioned/inactive), labeled by service and module."
        );
        metrics::describe_counter!(
            ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
            "Total fail-closed ACAL_SCHEMA_INVALID rejections, labeled by service and bounded reason."
        );
        metrics::describe_counter!(
            ACAL_TAU_DECISIONS_TOTAL_METRIC,
            "Total ACAL evaluations classified by epistemic tau status, labeled by service and status."
        );
        metrics::describe_gauge!(
            ACAL_OOD_DISTANCE_METRIC,
            "Latest ACAL out-of-distribution (OOD) shift distance, labeled by service."
        );
        metrics::describe_counter!(
            ACAL_OOD_HOLD_TOTAL_METRIC,
            "Total fail-closed ACAL transitions into HOLD due to OOD regime shift, labeled by service."
        );
        metrics::describe_gauge!(
            POL_G1_HHI_BPS_METRIC,
            "Índice HHI POL-G1 em inteiros bps [0, 10000], rotulado por service, region, sector e dimension."
        );
        metrics::describe_gauge!(
            POL_G1_TOP_SHARE_BPS_METRIC,
            "Participação do maior ator POL-G1 em inteiros bps [0, 10000], rotulada por service, region, sector e dimension."
        );
        metrics::describe_counter!(
            POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC,
            "Total de rejeições fail-closed de snapshots POL-G1, rotulado por service e reason limitado."
        );
        handle
    })
}

/// Renders the current Prometheus text exposition payload from the shared recorder.
pub fn render_metrics() -> String {
    let handle = prometheus_handle();
    handle.run_upkeep();
    handle.render()
}

/// Normalizes an HTTP method string into a bounded low-cardinality label.
pub fn normalize_http_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "_OTHER",
    }
}

/// Constant-time verification of an `Authorization: Bearer <token>` header value.
pub fn verify_bearer_header(auth_header: Option<&str>, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(header_val) = auth_header else {
        return false;
    };
    let Some(provided) = header_val.strip_prefix("Bearer ") else {
        return false;
    };
    provided.len() == expected_token.len()
        && bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

/// Records an HTTP request counter and duration histogram sample directly.
pub fn record_http_request(
    service: &'static str,
    method: &str,
    matched_path: Option<&str>,
    status_code: u16,
    duration: Duration,
) {
    let _ = prometheus_handle();
    let method_label = normalize_http_method(method);
    let path_label = matched_path.unwrap_or("unmatched").to_string();
    let status_label = status_code.to_string();

    metrics::counter!(
        "http_requests_total",
        "service" => service,
        "method" => method_label,
        "path" => path_label.clone(),
        "status" => status_label.clone(),
    )
    .increment(1);

    metrics::histogram!(
        "http_request_duration_seconds",
        "service" => service,
        "method" => method_label,
        "path" => path_label,
        "status" => status_label,
    )
    .record(duration.as_secs_f64());
}

/// Records a canonical RPC/IPC/P2P request counter and duration histogram sample
/// with bounded low-cardinality labels (`service`, `rpc_method`, `rpc_status`).
pub fn record_rpc_request(
    service: &'static str,
    rpc_method: &'static str,
    rpc_status: &'static str,
    duration: Duration,
) {
    let _ = prometheus_handle();
    let normalized_status = match rpc_status {
        "ok" => "ok",
        _ => "error",
    };

    metrics::counter!(
        "rpc_requests_total",
        "service" => service,
        "rpc_method" => rpc_method,
        "rpc_status" => normalized_status,
    )
    .increment(1);

    metrics::histogram!(
        "rpc_server_duration_seconds",
        "service" => service,
        "rpc_method" => rpc_method,
        "rpc_status" => normalized_status,
    )
    .record(duration.as_secs_f64());
}

/// Registra incremento da métrica Prometheus `arkhe_saga_compensation_total{stage,reason}`
/// com rótulos de baixa cardinalidade para divergências/compensações Saga.
pub fn record_saga_compensation(stage: &'static str, reason: &'static str) {
    let _ = prometheus_handle();
    static DESCRIBED: OnceLock<()> = OnceLock::new();
    DESCRIBED.get_or_init(|| {
        metrics::describe_counter!(
            SAGA_COMPENSATION_TOTAL_METRIC,
            "Total de transições de compensação/quarentena Saga entre arkhe-ask, arkhe-custody e âncoras externas"
        );
    });
    metrics::counter!(
        SAGA_COMPENSATION_TOTAL_METRIC,
        "stage" => stage,
        "reason" => reason,
    )
    .increment(1);
}

/// Records the active/lesioned gauge for a single canonical ACAL ablation module
/// on both the local Prometheus recorder and the global OpenTelemetry `arkhe-acal` meter.
pub fn record_acal_ablation_state(service: &'static str, module: AcalAblationModule, active: bool) {
    let _ = prometheus_handle();
    metrics::gauge!(
        ACAL_ABLATION_MODULE_ACTIVE_METRIC,
        "service" => service,
        "module" => module.as_str(),
    )
    .set(if active { 1.0 } else { 0.0 });
    AcalOtlpInstruments::global().record_ablation_state(service, module, active);
}

/// Records a fail-closed `ACAL_SCHEMA_INVALID` rejection with a bounded reason label
/// on both the local Prometheus recorder and the global OpenTelemetry `arkhe-acal` meter.
pub fn record_acal_schema_rejection(service: &'static str, reason: AcalSchemaRejectionReason) {
    let _ = prometheus_handle();
    metrics::counter!(
        ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
        "service" => service,
        "reason" => reason.as_str(),
    )
    .increment(1);
    AcalOtlpInstruments::global().record_schema_rejection(service, reason);
}

/// Records an ACAL epistemic `τ` decision with a bounded status label
/// on both the local Prometheus recorder and the global OpenTelemetry `arkhe-acal` meter.
pub fn record_acal_tau_decision(service: &'static str, status: AcalTauDecisionStatus) {
    let _ = prometheus_handle();
    metrics::counter!(
        ACAL_TAU_DECISIONS_TOTAL_METRIC,
        "service" => service,
        "status" => status.as_str(),
    )
    .increment(1);
    AcalOtlpInstruments::global().record_tau_decision(service, status);
}

/// Registra a distância distribucional OOD (`arkhe_acal_ood_distance`) no recorder
/// Prometheus compartilhado e no `Meter` OpenTelemetry `arkhe-acal`.
pub fn record_acal_ood_distance(service: &'static str, distance: f64) {
    let _ = prometheus_handle();
    let sanitized = sanitize_ood_distance(distance);
    metrics::gauge!(
        ACAL_OOD_DISTANCE_METRIC,
        "service" => service,
    )
    .set(sanitized);
    AcalOtlpInstruments::global().record_ood_distance(service, sanitized);
}

/// Incrementa o contador de transições fail-closed para `HOLD` por shift OOD
/// (`arkhe_acal_ood_hold_total`) no Prometheus e no `Meter` OpenTelemetry `arkhe-acal`.
pub fn record_acal_ood_hold(service: &'static str) {
    let _ = prometheus_handle();
    metrics::counter!(
        ACAL_OOD_HOLD_TOTAL_METRIC,
        "service" => service,
    )
    .increment(1);
    AcalOtlpInstruments::global().record_ood_hold(service);
}

/// Records a full canonical ACAL metric snapshot with bounded low-cardinality labels
/// on both the local Prometheus recorder and the global OpenTelemetry `arkhe-acal` meter.
pub fn record_acal_snapshot(service: &'static str, snapshot: &AcalMetricSnapshot) {
    let _ = prometheus_handle();
    let calibration_error = sanitize_unit_interval(snapshot.calibration_error);
    let metacognitive_noise = sanitize_unit_interval(snapshot.metacognitive_noise);

    metrics::gauge!(
        ACAL_CALIBRATION_ERROR_METRIC,
        "service" => service,
    )
    .set(calibration_error);

    metrics::gauge!(
        ACAL_METACOGNITIVE_NOISE_METRIC,
        "service" => service,
    )
    .set(metacognitive_noise);

    let otlp = AcalOtlpInstruments::global();
    otlp.record_calibration_error(service, calibration_error);
    otlp.record_metacognitive_noise(service, metacognitive_noise);

    record_acal_ablation_state(
        service,
        AcalAblationModule::AttentionSchema,
        snapshot.schema_active,
    );
    record_acal_ablation_state(
        service,
        AcalAblationModule::ProcessSelfModel,
        snapshot.process_model_active,
    );
    record_acal_ablation_state(
        service,
        AcalAblationModule::Broadcast,
        snapshot.broadcast_active,
    );
    record_acal_ablation_state(
        service,
        AcalAblationModule::Metacognition,
        snapshot.metacognition_active,
    );

    if let Some(status) = snapshot.tau_status {
        record_acal_tau_decision(service, status);
    }
}

/// Constrói um span estruturado de saúde/probe anexando obrigatoriamente o [`ReplicationContext`].
///
/// Rejeita de forma fail-closed qualquer [`ReplicationContext`] inválido (mesmo quando construído
/// fora de [`ReplicationContext::new`]) e nunca propaga os atributos de replicação para labels de
/// métricas Prometheus, preservando baixa cardinalidade e evitando vazamento de PII/segredos.
pub fn health_probe_span(
    service: &'static str,
    probe: &'static str,
    replication: &ReplicationContext,
) -> Result<tracing::Span, &'static str> {
    replication.validate()?;
    Ok(tracing::info_span!(
        HEALTH_PROBE_SPAN_NAME,
        service = service,
        probe = probe,
        "arkhe.replication.harness_digest" = replication.harness_digest.as_str(),
        "arkhe.replication.model_version" = replication.model_version.as_str(),
        "arkhe.replication.execution_seed" = replication.execution_seed,
    ))
}

/// Registra um [`AcalMetricSnapshot`] dentro de um span de saúde com [`ReplicationContext`]
/// obrigatório.
///
/// Os atributos de replicação ficam restritos ao span estruturado; as séries Prometheus/OTLP
/// preservam apenas os labels de baixa cardinalidade canônicos (`service`, `module`, `status`).
pub fn record_acal_snapshot_with_replication(
    service: &'static str,
    snapshot: &AcalMetricSnapshot,
    replication: &ReplicationContext,
) -> Result<(), &'static str> {
    let span = health_probe_span(service, "acal_snapshot", replication)?;
    let _guard = span.enter();
    record_acal_snapshot(service, snapshot);
    Ok(())
}

/// Handle to a background synchronous loopback HTTP `/metrics` listener.
pub struct SyncMetricsServerHandle {
    local_addr: SocketAddr,
    thread_id: std::thread::ThreadId,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl SyncMetricsServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Retorna o identificador da thread OS dedicada que atende requisições `/metrics`.
    pub fn thread_id(&self) -> std::thread::ThreadId {
        self.thread_id
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SyncMetricsServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns a lightweight synchronous HTTP `/metrics` listener for TCP/non-Axum services.
///
/// Serves `GET /metrics` with Prometheus text exposition and returns `404` for other paths.
pub fn spawn_sync_metrics_server(
    bind_addr: &str,
    service: &'static str,
) -> std::io::Result<SyncMetricsServerHandle> {
    let _ = prometheus_handle();
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let join = std::thread::Builder::new()
        .name(format!("{service}-metrics"))
        .spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let start = std::time::Instant::now();
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let req_line = String::from_utf8_lossy(&buf[..n]);
                        let mut parts = req_line.lines().next().unwrap_or("").split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let raw_path = parts.next().unwrap_or("");
                        let path_only = raw_path.split('?').next().unwrap_or("");

                        if method == "GET" && path_only == "/metrics" {
                            record_http_request(
                                service,
                                "GET",
                                Some("/metrics"),
                                200,
                                start.elapsed(),
                            );
                            let body = render_metrics();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else if method == "GET" && path_only == "/health" {
                            record_http_request(
                                service,
                                "GET",
                                Some("/health"),
                                200,
                                start.elapsed(),
                            );
                            let body = "ok\n";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else {
                            record_http_request(service, method, None, 404, start.elapsed());
                            let body = "not found\n";
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                }
            }
        })?;

    let thread_id = join.thread().id();
    Ok(SyncMetricsServerHandle {
        local_addr,
        thread_id,
        stop,
        join: Some(join),
    })
}

/// Atomically updates a heartbeat timestamp file for `arkhe-health-agent` probes.
pub fn touch_heartbeat_file(path: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let payload = format!("{now}\n");
    let tmp = path.with_extension("heartbeat.tmp");
    if std::fs::write(&tmp, &payload).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return Ok(());
    }
    std::fs::write(path, payload)
}

/// Spawns a synchronous HTTP `/metrics` listener strictly bound to a loopback address.
pub fn spawn_loopback_sync_metrics_server(
    bind_addr: &str,
    service: &'static str,
) -> std::io::Result<SyncMetricsServerHandle> {
    let addr: SocketAddr = bind_addr.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid loopback metrics address `{bind_addr}`: {e}"),
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("metrics address must be loopback, got `{addr}`"),
        ));
    }
    spawn_sync_metrics_server(&addr.to_string(), service)
}

/// Resolve o endereço opcional de loopback para exposição `/metrics` de um daemon,
/// priorizando argumento explícito, depois variável de ambiente e por fim padrão opcional.
///
/// Valores vazios ou `"off"` / `"disabled"` / `"none"` desabilitam o listener.
pub fn resolve_loopback_metrics_bind(
    explicit: Option<&str>,
    env_var: Option<&str>,
    default_addr: Option<&str>,
) -> Option<String> {
    let normalize = |raw: &str| -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
            || trimmed.eq_ignore_ascii_case("none")
        {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };

    if let Some(raw) = explicit {
        return normalize(raw);
    }
    if let Some(var) = env_var {
        if let Ok(val) = std::env::var(var) {
            return normalize(&val);
        }
    }
    default_addr.and_then(normalize)
}

/// Inicializa o gravador Prometheus global e, quando `bind_addr` estiver definido, sobe um
/// servidor `/metrics` síncrono estritamente em loopback em uma thread OS dedicada (sem `axum`).
///
/// Seguro para daemons com afinidade de CPU isolada (ex.: `arkhe-safety-daemon`) quando chamado
/// antes do pinning da thread de segurança, evitando que scrapes atrasem ticks determinísticos.
pub fn bootstrap_daemon_metrics_sync(
    service: &'static str,
    bind_addr: Option<&str>,
) -> std::io::Result<Option<SyncMetricsServerHandle>> {
    let _ = prometheus_handle();
    let Some(addr) = bind_addr.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    spawn_loopback_sync_metrics_server(addr, service).map(Some)
}

#[cfg(feature = "axum")]
pub mod axum_metrics {
    use super::*;
    use axum::{
        extract::{MatchedPath, Request},
        http::{header, HeaderMap, StatusCode},
        middleware::{self, Next},
        response::{IntoResponse, Response},
        routing::get,
        Router,
    };
    use std::time::Instant;

    /// Axum middleware that records `http_requests_total` and `http_request_duration_seconds`
    /// using low-cardinality matched route templates (`unmatched` fallback).
    pub async fn track_http_metrics(
        service: &'static str,
        request: Request,
        next: Next,
    ) -> Response {
        let method = normalize_http_method(request.method().as_str());
        let matched_path = request
            .extensions()
            .get::<MatchedPath>()
            .map(|p| p.as_str().to_string());
        let start = Instant::now();
        let response = next.run(request).await;
        record_http_request(
            service,
            method,
            matched_path.as_deref(),
            response.status().as_u16(),
            start.elapsed(),
        );
        response
    }

    /// Serves the shared Prometheus text exposition format.
    pub async fn metrics_handler() -> Response {
        (
            [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
            render_metrics(),
        )
            .into_response()
    }

    /// Serves the shared Prometheus text exposition format, enforcing Bearer token auth
    /// when `expected_token` is `Some(...)`.
    pub async fn metrics_handler_with_bearer(
        headers: HeaderMap,
        expected_token: Option<Arc<String>>,
    ) -> Response {
        if let Some(expected) = expected_token.as_deref() {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !verify_bearer_header(auth, expected) {
                return (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
            }
        }
        metrics_handler().await
    }

    /// Attaches HTTP request counter and latency histogram middleware to a router
    /// without registering a `/metrics` route (useful for sub-routers merged into a parent).
    pub fn apply_http_metrics_layer<S>(router: Router<S>, service: &'static str) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let _ = prometheus_handle();
        router.layer(middleware::from_fn(move |req: Request, next: Next| async move {
            track_http_metrics(service, req, next).await
        }))
    }

    /// Aplica o bootstrap canônico de observabilidade HTTP ao [`Router`], montando `GET /metrics`
    /// (com autenticação Bearer opcional) e middleware de contadores e histogramas de baixa cardinalidade.
    pub fn bootstrap_http_router<S>(
        router: Router<S>,
        service: &'static str,
        bearer_token: Option<String>,
    ) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_router_with_bearer(router, service, bearer_token)
    }

    /// Registers `GET /metrics` and attaches low-cardinality HTTP metrics middleware.
    pub fn instrument_router<S>(router: Router<S>, service: &'static str) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_router_at(router, "/metrics", service, None)
    }

    /// Registers `GET /metrics` with optional Bearer token authentication and attaches
    /// low-cardinality HTTP metrics middleware.
    pub fn instrument_router_with_bearer<S>(
        router: Router<S>,
        service: &'static str,
        bearer_token: Option<String>,
    ) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_router_at(router, "/metrics", service, bearer_token)
    }

    /// Registers a metrics endpoint at a custom path (e.g. `/v1/governed/metrics`)
    /// with optional Bearer token authentication and attaches HTTP metrics middleware.
    pub fn instrument_router_at<S>(
        router: Router<S>,
        metrics_path: &str,
        service: &'static str,
        bearer_token: Option<String>,
    ) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let _ = prometheus_handle();
        let token = bearer_token.map(Arc::new);
        let instrumented = router.route(
            metrics_path,
            get(move |headers: HeaderMap| {
                let token = token.clone();
                async move { metrics_handler_with_bearer(headers, token).await }
            }),
        );
        apply_http_metrics_layer(instrumented, service)
    }
}

#[cfg(feature = "axum")]
pub use axum_metrics::{
    apply_http_metrics_layer, bootstrap_http_router, instrument_router, instrument_router_at,
    instrument_router_with_bearer, metrics_handler, metrics_handler_with_bearer,
    track_http_metrics,
};

#[cfg(feature = "tokio-server")]
pub mod tokio_server {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    /// Spawns a Tokio background task serving `GET /metrics` on `bind_addr`.
    pub async fn spawn_metrics_http_server(
        bind_addr: SocketAddr,
        service: &'static str,
    ) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let _ = prometheus_handle();
        let listener = TokioTcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let start = std::time::Instant::now();
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req_line = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = req_line.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let raw_path = parts.next().unwrap_or("");
                    let path_only = raw_path.split('?').next().unwrap_or("");

                    if method == "GET" && path_only == "/metrics" {
                        record_http_request(service, "GET", Some("/metrics"), 200, start.elapsed());
                        let body = render_metrics();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "GET" && path_only == "/health" {
                        record_http_request(service, "GET", Some("/health"), 200, start.elapsed());
                        let body = "ok\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        record_http_request(service, method, None, 404, start.elapsed());
                        let body = "not found\n";
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        Ok((local_addr, task))
    }
    /// Inicializa o gravador Prometheus global e, quando `bind_addr` estiver definido, sobe um
    /// servidor `/metrics` assíncrono estritamente em loopback via Tokio (sem `axum`).
    pub async fn bootstrap_daemon_metrics_tokio(
        service: &'static str,
        bind_addr: Option<&str>,
    ) -> std::io::Result<Option<(SocketAddr, tokio::task::JoinHandle<()>)>> {
        let _ = prometheus_handle();
        let Some(raw) = bind_addr.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let addr: SocketAddr = raw.parse().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid loopback metrics address `{raw}`: {e}"),
            )
        })?;
        if !addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("metrics address must be loopback, got `{addr}`"),
            ));
        }
        spawn_metrics_http_server(addr, service).await.map(Some)
    }
}

#[cfg(feature = "tokio-server")]
pub use tokio_server::{bootstrap_daemon_metrics_tokio, spawn_metrics_http_server};

#[cfg(all(test, feature = "axum"))]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get, Router};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn emits_standard_counters_histograms_and_blocks_pii_labels() {
        let app = instrument_router(
            Router::new().route("/v1/items/{id}", get(|| async { "ok" })),
            "test-obs-svc",
        );

        let resp = app
            .clone()
            .oneshot(
                Request::get("/v1/items/secret-wallet-123?jwt=secret-jwt&tenant=acme")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let unmatched = app
            .clone()
            .oneshot(
                Request::get("/unknown/sensitive-raw-path")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unmatched.status(), axum::http::StatusCode::NOT_FOUND);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), axum::http::StatusCode::OK);
        let body = String::from_utf8(
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();

        assert!(body.contains("http_requests_total"));
        assert!(body.contains("http_request_duration_seconds_bucket"));
        assert!(body.contains("service=\"test-obs-svc\""));
        assert!(body.contains("path=\"/v1/items/{id}\""));
        assert!(body.contains("path=\"unmatched\""));
        for forbidden in [
            "secret-wallet-123",
            "secret-jwt",
            "acme",
            "sensitive-raw-path",
        ] {
            assert!(!body.contains(forbidden), "metrics leaked {forbidden}");
        }
    }

    #[tokio::test]
    async fn bearer_protected_metrics_enforces_token() {
        let app = instrument_router_with_bearer(
            Router::new().route("/health", get(|| async { "ok" })),
            "test-bearer-svc",
            Some("super-secret-metrics-token".to_string()),
        );

        let unauth = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), axum::http::StatusCode::UNAUTHORIZED);

        let auth = app
            .oneshot(
                Request::get("/metrics")
                    .header("authorization", "Bearer super-secret-metrics-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn sync_metrics_server_serves_prometheus_text() {
        let handle = spawn_sync_metrics_server("127.0.0.1:0", "test-sync-svc").unwrap();
        let addr = handle.local_addr();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("http_requests_total"));
        assert!(resp.contains("http_request_duration_seconds_bucket"));
        handle.shutdown();
    }

    #[test]
    fn records_rpc_counters_and_250ms_bucket_histograms() {
        record_rpc_request(
            "test-rpc-svc",
            "route_inference",
            "ok",
            Duration::from_millis(42),
        );
        record_rpc_request(
            "test-rpc-svc",
            "route_inference",
            "error",
            Duration::from_millis(310),
        );
        let body = render_metrics();
        assert!(body.contains("rpc_requests_total"));
        assert!(body.contains("rpc_server_duration_seconds_bucket"));
        assert!(body.contains("service=\"test-rpc-svc\""));
        assert!(body.contains("rpc_method=\"route_inference\""));
        assert!(body.contains("rpc_status=\"ok\""));
        assert!(body.contains("rpc_status=\"error\""));
        assert!(body.contains("le=\"0.25\""));
    }

    #[test]
    fn records_canonical_acal_metrics_with_bounded_labels() {
        let snapshot = AcalMetricSnapshot {
            calibration_error: 0.125,
            metacognitive_noise: 0.375,
            schema_active: true,
            process_model_active: true,
            broadcast_active: true,
            metacognition_active: false,
            tau_status: Some(AcalTauDecisionStatus::from_label("HIPÓTESE")),
        };
        record_acal_snapshot("test-acal-svc", &snapshot);
        record_acal_schema_rejection(
            "test-acal-svc",
            AcalSchemaRejectionReason::InvalidSchemaVersion,
        );
        record_acal_tau_decision(
            "test-acal-svc",
            AcalTauDecisionStatus::from_label("free-form-untrusted-label"),
        );

        let body = render_metrics();
        assert!(body.contains(ACAL_CALIBRATION_ERROR_METRIC));
        assert!(body.contains(ACAL_METACOGNITIVE_NOISE_METRIC));
        assert!(body.contains(ACAL_ABLATION_MODULE_ACTIVE_METRIC));
        assert!(body.contains(ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC));
        assert!(body.contains(ACAL_TAU_DECISIONS_TOTAL_METRIC));
        assert!(body.contains("service=\"test-acal-svc\""));
        assert!(body.contains("module=\"attention_schema\""));
        assert!(body.contains("module=\"process_self_model\""));
        assert!(body.contains("module=\"broadcast\""));
        assert!(body.contains("module=\"metacognition\""));
        assert!(body.contains("reason=\"invalid_schema_version\""));
        assert!(body.contains("status=\"HIPOTESE\""));
        assert!(body.contains("status=\"UNKNOWN\""));
        assert!(!body.contains("free-form-untrusted-label"));
    }

    #[test]
    fn exports_all_five_acal_metrics_via_otlp_meter() {
        use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};

        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_periodic_exporter(exporter.clone())
            .build();
        global::set_meter_provider(provider.clone());

        let snapshot = AcalMetricSnapshot {
            calibration_error: 0.25,
            metacognitive_noise: 0.5,
            schema_active: true,
            process_model_active: true,
            broadcast_active: true,
            metacognition_active: false,
            tau_status: Some(AcalTauDecisionStatus::Derivado),
        };
        record_acal_snapshot("test-acal-otlp-svc", &snapshot);
        record_acal_schema_rejection(
            "test-acal-otlp-svc",
            AcalSchemaRejectionReason::InvalidProvenanceTau,
        );
        record_acal_ood_distance("test-acal-otlp-svc", 0.92);
        record_acal_ood_hold("test-acal-otlp-svc");

        provider
            .force_flush()
            .expect("force_flush OTLP deve concluir");
        let finished = exporter
            .get_finished_metrics()
            .expect("exporter em memória deve retornar métricas");

        let mut exported_names = std::collections::BTreeSet::new();
        for rm in &finished {
            for sm in rm.scope_metrics() {
                if sm.scope().name() == ACAL_OTLP_METER_NAME {
                    for metric in sm.metrics() {
                        exported_names.insert(metric.name().to_string());
                    }
                }
            }
        }

        for expected in [
            ACAL_CALIBRATION_ERROR_METRIC,
            ACAL_METACOGNITIVE_NOISE_METRIC,
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
            ACAL_TAU_DECISIONS_TOTAL_METRIC,
            ACAL_OOD_DISTANCE_METRIC,
            ACAL_OOD_HOLD_TOTAL_METRIC,
        ] {
            assert!(
                exported_names.contains(expected),
                "esperava métrica OTLP `{expected}` no meter `{ACAL_OTLP_METER_NAME}`; obtido: {exported_names:?}"
            );
        }

        let _ = provider.shutdown();
    }

    #[test]
    fn records_ood_distance_and_hold_total_on_prometheus() {
        record_acal_ood_distance("test-ood-svc", 0.875);
        record_acal_ood_hold("test-ood-svc");
        record_acal_tau_decision("test-ood-svc", AcalTauDecisionStatus::from_label("HOLD"));

        let body = render_metrics();
        assert!(body.contains(ACAL_OOD_DISTANCE_METRIC));
        assert!(body.contains(ACAL_OOD_HOLD_TOTAL_METRIC));
        assert!(body.contains("service=\"test-ood-svc\""));
        assert!(body.contains("status=\"HOLD\""));
    }

    #[test]
    fn exports_pol_g1_metrics_via_otlp_meter() {
        use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};

        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_periodic_exporter(exporter.clone())
            .build();
        let meter = opentelemetry::metrics::MeterProvider::meter(&provider, POL_G1_OTLP_METER_NAME);
        let instruments = PolG1OtlpInstruments::from_meter(&meter);

        instruments.record_dimension(
            "test-pol-g1-otlp-svc",
            "BR",
            "CNAE-6201",
            PolG1PowerDimension::Market,
            3_800,
            5_000,
        );
        instruments.record_rejection("test-pol-g1-otlp-svc", "unlisted_region");

        provider
            .force_flush()
            .expect("force_flush OTLP POL-G1 deve concluir");
        let finished = exporter
            .get_finished_metrics()
            .expect("exporter em memória deve retornar métricas POL-G1");

        let mut exported_names = std::collections::BTreeSet::new();
        for rm in &finished {
            for sm in rm.scope_metrics() {
                if sm.scope().name() == POL_G1_OTLP_METER_NAME {
                    for metric in sm.metrics() {
                        exported_names.insert(metric.name().to_string());
                    }
                }
            }
        }

        for expected in [
            POL_G1_HHI_BPS_METRIC,
            POL_G1_TOP_SHARE_BPS_METRIC,
            POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC,
        ] {
            assert!(
                exported_names.contains(expected),
                "esperava métrica OTLP `{expected}` no meter `{POL_G1_OTLP_METER_NAME}`; obtido: {exported_names:?}"
            );
        }

        let _ = provider.shutdown();
    }
}
