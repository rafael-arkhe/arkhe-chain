//! Live HTTP router and `/v1/work` handler backed by `SignedPolicyBundle`,
//! `PgWormGraph`, `ContainmentGate::authorize_admitted` / `authorize_routed_admitted`,
//! and optional PostgreSQL `PgDispatchJournal` execution.

#[cfg(feature = "cognition-full")]
use crate::acal_monitor::AcalMonitor;
use crate::{
    acal_monitor::{
        record_acal_ablation_flags, record_acal_schema_invalid, record_acal_telemetry,
        AcalMonitorService, AcalMonitorSnapshot,
    },
    control_plane::{BrokerDispatchEnqueue, DispatchStatusView, FencedDispatchJob},
    effect_ledger::{validate_effect_transition, EffectLedgerState},
    federation::FederationCoordinator,
    http_auth::{auth_middleware, AuthenticatedActor, EvidenceWriteScope, HttpAuthConfig},
    http_error::{resolve_locale, HttpApiError, ProblemDetails},
    http_routes,
    lean_bridge::{
        AgiStateMetrics, CommittedFormalState, FormalKernelVerifier, FormalVerdictRecord,
        HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle,
    },
    pg_broker::{PgDispatchJournal, PgDispatchSlot},
    policy::RuntimePolicyResolver,
    readiness_barrier::{
        health_and_readyz_router, PostCrashReconciliationBarrier, PostCrashReconciliationSource,
        RuntimeReadinessGate,
    },
    run_report::{self, RunEndpoint},
    task_admission::{self, TaskEndpoint},
    GovernedPipelineError, ProtectedWorkStore, Runtime, WorkCommitError, KIND_FORMAL_VERDICT,
    KIND_WORK_AUTHORIZATION,
};
#[cfg(feature = "cognition-full")]
use crate::{
    calibration::{self, CalibrationEndpoint, CalibrationProjectionService},
    cognition_orchestrator::{
        self, CognitiveEndpoint, CognitiveOrchestrationEngine, ContainmentAuthorizer,
        DeterministicCognitiveOrchestrator,
    },
};
use arkhe_cognition_bridge::{PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader, WorkEvidenceCommitter},
    review::{HumanReviewEvidence, ReviewDecision},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{
    broker::{
        AsyncCapabilityExecutor, AsyncDispatchJournal, ReconciliationOutcome, Reservation,
        UpstreamStatus,
    },
    classify, AuthorizationDecision, Classification,
};
use arkhe_l10n::Locale;
use arkhe_runtime_client::AgiProtocolVerifier;
use arkhe_verify_core::pipeline_receipt::KIND_COGNITIVE_PROPOSAL;
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy, WormGraph};
use axum::{
    extract::{DefaultBodyLimit, Extension, Path, Request, State},
    http::{
        header::{HeaderName, HeaderValue},
        HeaderMap, StatusCode,
    },
    middleware::{from_fn_with_state, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(feature = "cognition-full")]
use std::sync::Weak;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
use std::time::Duration;

pub const DEFAULT_MAX_RECONCILIATION_PROBES: usize = 3;

/// Nome canônico do contador Prometheus de violações do envelope de SLO.
pub const METRIC_SLO_ENVELOPE_BREACH_TOTAL: &str = "arkhe_slo_envelope_breach_total";

/// Nome canônico do evento JSON estruturado emitido em violações do envelope de SLO.
pub const SLO_BREACH_EVENT_NAME: &str = "slo_envelope_breach";

/// Cabeçalho HTTP propagado pelo middleware com o estado corrente do envelope de SLO.
pub const HEADER_SLO_STATE: &str = "x-arkhe-slo-state";

/// Classificação canônica da violação do orçamento de SLO observada na janela deslizante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SloBreachKind {
    LatencyBudgetExceeded,
    ErrorRateBudgetExceeded,
}

impl SloBreachKind {
    /// Retorna o rótulo Prometheus/JSON de baixa cardinalidade para o tipo de violação.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LatencyBudgetExceeded => "latency_budget_exceeded",
            Self::ErrorRateBudgetExceeded => "error_rate_budget_exceeded",
        }
    }
}

/// Ação operacional auditável acionada ao violar o envelope de SLO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SloEnvelopeAction {
    Degraded,
    Hold,
}

impl SloEnvelopeAction {
    /// Retorna o rótulo Prometheus/JSON de baixa cardinalidade para a ação acionada.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Degraded => "degraded",
            Self::Hold => "hold",
        }
    }
}

/// Estado operacional corrente do envelope de SLO no `arkhe-runtime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SloEnvelopeState {
    Nominal,
    Degraded,
    Hold,
}

impl SloEnvelopeState {
    /// Retorna o identificador canônico do estado operacional do envelope de SLO.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Degraded => "degraded",
            Self::Hold => "hold",
        }
    }
}

/// Evento estruturado auditável emitido quando uma janela deslizante viola o envelope de SLO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SloBreachEvent {
    pub kind: SloBreachKind,
    pub action: SloEnvelopeAction,
    pub observed: f64,
    pub budget: f64,
    pub monotonic_ms: u64,
}

impl SloBreachEvent {
    /// Serializa o evento no formato JSON estruturado canônico `slo_envelope_breach`.
    pub fn to_structured_json(&self) -> Value {
        json!({
            "event": SLO_BREACH_EVENT_NAME,
            "kind": self.kind.as_str(),
            "action": self.action.as_str(),
            "observed": self.observed,
            "budget": self.budget,
            "monotonic_ms": self.monotonic_ms,
        })
    }
}

/// Configuração da janela deslizante e dos orçamentos de latência p99 e taxa de erro 5xx.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SloEnvelopeConfig {
    /// Quantidade máxima de amostras HTTP mantidas na janela deslizante.
    pub window_size: usize,
    /// Quantidade mínima de amostras antes de avaliar violações do envelope.
    pub min_samples: usize,
    /// Orçamento de latência p99 em milissegundos para sinalizar `Degraded`.
    pub latency_p99_budget_ms: f64,
    /// Limiar crítico de latência p99 em milissegundos para sinalizar `Hold`.
    pub latency_p99_hold_ms: f64,
    /// Orçamento de taxa de erro HTTP 5xx em `[0.0, 1.0]` para sinalizar `Degraded`.
    pub error_rate_budget: f64,
    /// Limiar crítico de taxa de erro HTTP 5xx em `[0.0, 1.0]` para sinalizar `Hold`.
    pub error_rate_hold: f64,
    /// Quando `true`, requisições de trabalho recebem `503 Service Unavailable` fail-closed em estado `Hold`.
    pub enforce_hold_fail_closed: bool,
}

impl Default for SloEnvelopeConfig {
    fn default() -> Self {
        Self {
            window_size: 128,
            min_samples: 10,
            latency_p99_budget_ms: 250.0,
            latency_p99_hold_ms: 1000.0,
            error_rate_budget: 0.05,
            error_rate_hold: 0.25,
            enforce_hold_fail_closed: false,
        }
    }
}

/// Nome canônico do componente de envelope de SLO registrado no `HealthRegistry` de `/readyz`.
pub const SLO_ENVELOPE_HEALTH_COMPONENT: &str = "slo_envelope";

impl SloEnvelopeConfig {
    /// Carrega a configuração do envelope de SLO a partir de variáveis de ambiente
    /// opcionais (`ARKHE_SLO_*`), mantendo fallback determinístico para [`Self::default`]
    /// quando ausentes ou inválidas.
    pub fn from_env() -> Self {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    fn from_env_with<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let defaults = Self::default();

        let parse_positive_usize = |key: &str, fallback: usize| -> usize {
            get(key)
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .filter(|&value| value > 0)
                .unwrap_or(fallback)
        };

        let parse_non_negative_f64 = |key: &str, fallback: f64| -> f64 {
            get(key)
                .and_then(|raw| raw.trim().parse::<f64>().ok())
                .filter(|value| value.is_finite() && *value >= 0.0)
                .unwrap_or(fallback)
        };

        let parse_unit_rate = |key: &str, fallback: f64| -> f64 {
            get(key)
                .and_then(|raw| raw.trim().parse::<f64>().ok())
                .filter(|value| value.is_finite() && (0.0..=1.0).contains(value))
                .unwrap_or(fallback)
        };

        let parse_bool = |key: &str, fallback: bool| -> bool {
            get(key)
                .and_then(|raw| match raw.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => Some(true),
                    "false" | "0" | "no" | "off" => Some(false),
                    _ => None,
                })
                .unwrap_or(fallback)
        };

        let window_size = parse_positive_usize("ARKHE_SLO_WINDOW_SIZE", defaults.window_size);
        let min_samples =
            parse_positive_usize("ARKHE_SLO_MIN_SAMPLES", defaults.min_samples).min(window_size);
        let latency_p99_budget_ms = parse_non_negative_f64(
            "ARKHE_SLO_LATENCY_P99_BUDGET_MS",
            defaults.latency_p99_budget_ms,
        );
        let latency_p99_hold_ms = parse_non_negative_f64(
            "ARKHE_SLO_LATENCY_P99_HOLD_MS",
            defaults.latency_p99_hold_ms,
        )
        .max(latency_p99_budget_ms);
        let error_rate_budget =
            parse_unit_rate("ARKHE_SLO_ERROR_RATE_BUDGET", defaults.error_rate_budget);
        let error_rate_hold =
            parse_unit_rate("ARKHE_SLO_ERROR_RATE_HOLD", defaults.error_rate_hold)
                .max(error_rate_budget);
        let enforce_hold_fail_closed = parse_bool(
            "ARKHE_SLO_ENFORCE_HOLD_FAIL_CLOSED",
            defaults.enforce_hold_fail_closed,
        );

        Self {
            window_size,
            min_samples,
            latency_p99_budget_ms,
            latency_p99_hold_ms,
            error_rate_budget,
            error_rate_hold,
            enforce_hold_fail_closed,
        }
    }
}

/// Constrói uma sonda síncrona para o `HealthRegistry` de `/readyz` que marca o
/// componente `slo_envelope` como indisponível (`false`) quando o guard entra em
/// [`SloEnvelopeState::Hold`].
pub fn slo_envelope_health_check(
    guard: Arc<SloEnvelopeGuard>,
) -> arkhe_health::SyncHealthCheck<impl Fn() -> bool + Send + Sync + 'static> {
    arkhe_health::SyncHealthCheck::new(SLO_ENVELOPE_HEALTH_COMPONENT, move || {
        guard.state() != SloEnvelopeState::Hold
    })
}

const MAX_RETAINED_SLO_BREACH_EVENTS: usize = 256;

struct SloWindowState {
    samples: VecDeque<(f64, bool)>,
    state: SloEnvelopeState,
    recent_breaches: VecDeque<SloBreachEvent>,
}

/// Emissor estruturado de violações do envelope de SLO em janela deslizante.
///
/// Correlaciona latência p99 e taxa de erro HTTP 5xx aos eventos JSON estruturados
/// `slo_envelope_breach`, incrementa `arkhe_slo_envelope_breach_total{kind,action}`
/// no coletor Prometheus compartilhado e sinaliza degradação ou `HOLD`.
pub struct SloEnvelopeGuard {
    config: SloEnvelopeConfig,
    started_at: Instant,
    inner: Mutex<SloWindowState>,
}

impl SloEnvelopeGuard {
    /// Cria um novo `SloEnvelopeGuard` com a configuração de janela e orçamentos informada.
    pub fn new(config: SloEnvelopeConfig) -> Self {
        let _ = arkhe_observability::prometheus_handle();
        metrics::describe_counter!(
            METRIC_SLO_ENVELOPE_BREACH_TOTAL,
            "Total de violações do envelope de SLO no arkhe-runtime, rotuladas por kind e action."
        );
        Self {
            config,
            started_at: Instant::now(),
            inner: Mutex::new(SloWindowState {
                samples: VecDeque::new(),
                state: SloEnvelopeState::Nominal,
                recent_breaches: VecDeque::new(),
            }),
        }
    }

    /// Retorna a configuração ativa do envelope de SLO.
    pub fn config(&self) -> &SloEnvelopeConfig {
        &self.config
    }

    /// Retorna o estado operacional corrente (`Nominal`, `Degraded` ou `Hold`).
    pub fn state(&self) -> SloEnvelopeState {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).state
    }

    /// Retorna cópia ordenada dos eventos [`SloBreachEvent`] emitidos recentemente.
    pub fn recent_breaches(&self) -> Vec<SloBreachEvent> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent_breaches
            .iter()
            .cloned()
            .collect()
    }

    /// Retorna os eventos recentes já serializados no esquema JSON canônico `slo_envelope_breach`.
    pub fn recent_json_events(&self) -> Vec<Value> {
        self.recent_breaches()
            .iter()
            .map(SloBreachEvent::to_structured_json)
            .collect()
    }

    /// Registra uma amostra de resposta HTTP (`latency_ms`, `is_server_error`),
    /// avalia a janela deslizante e emite eventos estruturados + contador Prometheus
    /// quando houver violação de latência p99 ou taxa de erro.
    pub fn record_sample(&self, latency_ms: f64, is_server_error: bool) -> Vec<SloBreachEvent> {
        let window_cap = self.config.window_size.max(1);
        let min_samples = self.config.min_samples.max(1);
        let latency_budget = sanitize_positive_budget(self.config.latency_p99_budget_ms);
        let latency_hold =
            sanitize_positive_budget(self.config.latency_p99_hold_ms).max(latency_budget);
        let error_budget = sanitize_rate_budget(self.config.error_rate_budget);
        let error_hold = sanitize_rate_budget(self.config.error_rate_hold).max(error_budget);

        let sanitized_latency_ms = if latency_ms.is_finite() && latency_ms >= 0.0 {
            latency_ms
        } else {
            latency_hold + 1.0
        };

        let monotonic_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut emitted = Vec::new();

        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.samples.len() >= window_cap {
                inner.samples.pop_front();
            }
            inner
                .samples
                .push_back((sanitized_latency_ms, is_server_error));

            if inner.samples.len() >= min_samples {
                let mut latencies: Vec<f64> = inner.samples.iter().map(|(ms, _)| *ms).collect();
                latencies.sort_by(|a, b| a.total_cmp(b));
                let p99_idx = ((latencies.len() as f64 * 0.99).ceil() as usize)
                    .saturating_sub(1)
                    .min(latencies.len() - 1);
                let observed_p99_ms = latencies[p99_idx];

                let server_errors = inner.samples.iter().filter(|(_, err)| *err).count();
                let observed_error_rate = server_errors as f64 / inner.samples.len() as f64;

                if observed_p99_ms > latency_hold {
                    emitted.push(SloBreachEvent {
                        kind: SloBreachKind::LatencyBudgetExceeded,
                        action: SloEnvelopeAction::Hold,
                        observed: observed_p99_ms,
                        budget: latency_hold,
                        monotonic_ms,
                    });
                } else if observed_p99_ms > latency_budget {
                    emitted.push(SloBreachEvent {
                        kind: SloBreachKind::LatencyBudgetExceeded,
                        action: SloEnvelopeAction::Degraded,
                        observed: observed_p99_ms,
                        budget: latency_budget,
                        monotonic_ms,
                    });
                }

                if observed_error_rate > error_hold {
                    emitted.push(SloBreachEvent {
                        kind: SloBreachKind::ErrorRateBudgetExceeded,
                        action: SloEnvelopeAction::Hold,
                        observed: observed_error_rate,
                        budget: error_hold,
                        monotonic_ms,
                    });
                } else if observed_error_rate > error_budget {
                    emitted.push(SloBreachEvent {
                        kind: SloBreachKind::ErrorRateBudgetExceeded,
                        action: SloEnvelopeAction::Degraded,
                        observed: observed_error_rate,
                        budget: error_budget,
                        monotonic_ms,
                    });
                }

                inner.state = if emitted.iter().any(|e| e.action == SloEnvelopeAction::Hold) {
                    SloEnvelopeState::Hold
                } else if !emitted.is_empty() {
                    SloEnvelopeState::Degraded
                } else {
                    SloEnvelopeState::Nominal
                };

                for event in &emitted {
                    if inner.recent_breaches.len() >= MAX_RETAINED_SLO_BREACH_EVENTS {
                        inner.recent_breaches.pop_front();
                    }
                    inner.recent_breaches.push_back(event.clone());
                }
            }
        }

        if !emitted.is_empty() {
            let _ = arkhe_observability::prometheus_handle();
            for event in &emitted {
                let payload_json = event.to_structured_json().to_string();
                tracing::warn!(
                    target: "arkhe_runtime::slo_envelope",
                    event = SLO_BREACH_EVENT_NAME,
                    kind = event.kind.as_str(),
                    action = event.action.as_str(),
                    observed = event.observed,
                    budget = event.budget,
                    monotonic_ms = event.monotonic_ms,
                    payload = %payload_json,
                    "slo_envelope_breach"
                );
                metrics::counter!(
                    METRIC_SLO_ENVELOPE_BREACH_TOTAL,
                    "kind" => event.kind.as_str(),
                    "action" => event.action.as_str(),
                )
                .increment(1);
            }
        }

        emitted
    }
}

fn sanitize_positive_budget(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

fn sanitize_rate_budget(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn is_slo_exempt_probe_path(path: &str) -> bool {
    matches!(path, "/metrics" | "/healthz" | "/readyz")
}

/// Middleware Axum que avalia o envelope de SLO em janela deslizante,
/// emite eventos estruturados `slo_envelope_breach`, incrementa
/// `arkhe_slo_envelope_breach_total{kind,action}` e propaga `x-arkhe-slo-state`.
pub async fn slo_envelope_middleware(
    State(guard): State<Arc<SloEnvelopeGuard>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if is_slo_exempt_probe_path(path) {
        return next.run(request).await;
    }

    if guard.config().enforce_hold_fail_closed && guard.state() == SloEnvelopeState::Hold {
        let detail =
            "Envelope de SLO em estado HOLD (fail-closed): orçamento de latência ou erro esgotado.";
        let slo_header = (
            HeaderName::from_static(HEADER_SLO_STATE),
            HeaderValue::from_static(SloEnvelopeState::Hold.as_str()),
        );
        return ProblemDetails::new(StatusCode::SERVICE_UNAVAILABLE, "SLO_ENVELOPE_HOLD", detail)
            .with_extension("error_code", Value::String("SLO_ENVELOPE_HOLD".into()))
            .with_extension(
                "slo_state",
                Value::String(SloEnvelopeState::Hold.as_str().into()),
            )
            .with_extension("error", Value::String(detail.into()))
            .with_extension("message", Value::String(detail.into()))
            .into_response_with_headers(&[slo_header]);
    }

    let start = Instant::now();
    let mut response = next.run(request).await;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let _ = guard.record_sample(elapsed_ms, response.status().is_server_error());

    let state = guard.state();
    response.headers_mut().insert(
        HeaderName::from_static(HEADER_SLO_STATE),
        HeaderValue::from_static(state.as_str()),
    );
    response
}

/// Anexa a camada de proteção e telemetria estruturada de SLO (`SloEnvelopeGuard`) a um `Router`.
pub fn apply_slo_envelope_layer<S>(router: Router<S>, guard: Arc<SloEnvelopeGuard>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(from_fn_with_state(guard, slo_envelope_middleware))
}

/// Dispatch execution mode for [`LiveDispatchPipeline`].
///
/// - [`LiveDispatchMode::AsyncDaemon`] (production default): enqueues fenced
///   admissions into `broker_admissions` and `broker_daemon_dispatches` using
///   the least-privilege `arkhe_broker_enqueue` role; `arkhe-runtime` holds
///   zero external provider credentials or receipt signing keys.
/// - [`LiveDispatchMode::DualRollout`]: serves legacy synchronous dispatch by
///   default while routing clients presenting `X-Arkhe-Dispatch-Mode: async`
///   or `X-Arkhe-Api-Version: 2` through the unified async daemon queue.
/// - [`LiveDispatchMode::LegacySync`]: deprecated synchronous in-process
///   dispatch retained only for migration compatibility.
pub enum LiveDispatchMode {
    AsyncDaemon {
        tenant_id: String,
        queue: Arc<dyn BrokerDispatchEnqueue>,
    },
    DualRollout {
        tenant_id: String,
        queue: Arc<dyn BrokerDispatchEnqueue>,
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
        warden: Arc<dyn arkhe_warden::WardenClient>,
    },
    LegacySync {
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
        warden: Arc<dyn arkhe_warden::WardenClient>,
    },
}

/// Optional host-owned PostgreSQL dispatch pipeline attached to the live runtime.
/// Credentials stay isolated inside `arkhe-broker-daemon` (never in agent payloads
/// and never in `arkhe-runtime` under `AsyncDaemon` mode).
pub struct LiveDispatchPipeline {
    pub mode: LiveDispatchMode,
    pub outbox_reconciliation: Option<Arc<dyn PostCrashReconciliationSource>>,
}

impl LiveDispatchPipeline {
    pub fn async_daemon(
        tenant_id: impl Into<String>,
        queue: Arc<dyn BrokerDispatchEnqueue>,
    ) -> Self {
        Self {
            mode: LiveDispatchMode::AsyncDaemon {
                tenant_id: tenant_id.into(),
                queue,
            },
            outbox_reconciliation: None,
        }
    }

    pub fn dual_rollout(
        tenant_id: impl Into<String>,
        queue: Arc<dyn BrokerDispatchEnqueue>,
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
        warden: Arc<dyn arkhe_warden::WardenClient>,
    ) -> Self {
        Self {
            mode: LiveDispatchMode::DualRollout {
                tenant_id: tenant_id.into(),
                queue,
                journal,
                executor,
                warden,
            },
            outbox_reconciliation: None,
        }
    }

    pub fn legacy_sync(
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
        warden: Arc<dyn arkhe_warden::WardenClient>,
    ) -> Self {
        Self {
            mode: LiveDispatchMode::LegacySync {
                journal,
                executor,
                warden,
            },
            outbox_reconciliation: None,
        }
    }

    /// Acopla uma fonte de reconciliação pós-crash do outbox durável
    /// (por exemplo, [`crate::exec_dispatch::OutboxReconciliationSource`]) para que
    /// entradas `RECONCILIATION_REQUIRED` bloqueiem a barreira `/readyz`.
    pub fn with_outbox_reconciliation(
        mut self,
        source: Arc<dyn PostCrashReconciliationSource>,
    ) -> Self {
        self.outbox_reconciliation = Some(source);
        self
    }

    pub fn async_queue(&self) -> Option<(&str, &Arc<dyn BrokerDispatchEnqueue>)> {
        match &self.mode {
            LiveDispatchMode::AsyncDaemon { tenant_id, queue }
            | LiveDispatchMode::DualRollout {
                tenant_id, queue, ..
            } => Some((tenant_id.as_str(), queue)),
            LiveDispatchMode::LegacySync { .. } => None,
        }
    }
}

fn wants_async_dispatch(headers: &HeaderMap) -> bool {
    if let Some(mode) = headers
        .get("x-arkhe-dispatch-mode")
        .and_then(|v| v.to_str().ok())
    {
        if mode.trim().eq_ignore_ascii_case("async") {
            return true;
        }
    }
    if let Some(ver) = headers
        .get("x-arkhe-api-version")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = ver.trim();
        if trimmed == "2" || trimmed.starts_with("2.") || trimmed.starts_with("2026-12") {
            return true;
        }
    }
    false
}

impl LiveDispatchPipeline {
    /// Bounded crash reconciler for an `UNCERTAIN` dispatch slot.
    /// Never re-executes `executor.execute(...)` without an authenticated upstream
    /// status confirmation.
    pub async fn reconcile_uncertain(
        &self,
        caller: &str,
        operation_id: Digest32,
        binding: Digest32,
        expected_fence: u64,
        max_probes: usize,
    ) -> Result<ReconciliationOutcome, String> {
        let (journal, executor) = match &self.mode {
            LiveDispatchMode::LegacySync {
                journal, executor, ..
            }
            | LiveDispatchMode::DualRollout {
                journal, executor, ..
            } => (journal.as_ref(), executor.as_ref()),
            LiveDispatchMode::AsyncDaemon { .. } => {
                return Err(
                    "reconcile_uncertain is delegated to arkhe-broker-daemon in AsyncDaemon mode"
                        .into(),
                );
            }
        };
        reconcile_uncertain_dispatch(
            journal,
            executor,
            caller,
            operation_id,
            binding,
            expected_fence,
            max_probes,
        )
        .await
    }
}

#[async_trait::async_trait]
impl PostCrashReconciliationSource for LiveDispatchPipeline {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        let base = match &self.mode {
            LiveDispatchMode::AsyncDaemon { queue, .. } => {
                queue.pending_reconciliation_count().await?
            }
            LiveDispatchMode::LegacySync { journal, .. } => {
                journal
                    .count_pending_reconciliation_dispatches_async()
                    .await?
            }
            LiveDispatchMode::DualRollout { queue, journal, .. } => {
                let queued = queue.pending_reconciliation_count().await?;
                let persisted = journal
                    .count_pending_reconciliation_dispatches_async()
                    .await?;
                queued.saturating_add(persisted)
            }
        };
        let outbox_pending = match &self.outbox_reconciliation {
            Some(source) => source.pending_reconciliation_count().await?,
            None => 0,
        };
        Ok(base.saturating_add(outbox_pending))
    }
}

/// Bounded upstream status reconciler for an `UNCERTAIN` dispatch slot.
///
/// Never calls `executor.execute(...)`. Transitions `UNCERTAIN -> COMPLETED`
/// only when `probe_status` confirms completion with a receipt; otherwise
/// escalates the slot to `RECONCILIATION_REQUIRED` after at most `max_probes`
/// attempts.
pub async fn reconcile_uncertain_dispatch<J: AsyncDispatchJournal + ?Sized>(
    journal: &J,
    executor: &dyn AsyncCapabilityExecutor,
    caller: &str,
    operation_id: Digest32,
    binding: Digest32,
    expected_fence: u64,
    max_probes: usize,
) -> Result<ReconciliationOutcome, String> {
    let attempts = max_probes.max(1);
    let mut last_reason = "upstream status indeterminate".to_string();
    for _ in 0..attempts {
        match executor.probe_status(caller, operation_id, binding).await {
            None => {
                let reason = "executor lacks idempotent status probe".to_string();
                validate_effect_transition(
                    EffectLedgerState::Execute,
                    EffectLedgerState::ReconciliationRequired,
                )
                .map_err(|e| e.to_string())?;
                journal
                    .escalate_manual_reconciliation(
                        caller,
                        operation_id,
                        binding,
                        expected_fence,
                        &reason,
                    )
                    .await?;
                return Ok(ReconciliationOutcome::EscalatedToManual { reason });
            }
            Some(Ok(UpstreamStatus::Completed(receipt))) => {
                validate_effect_transition(EffectLedgerState::Execute, EffectLedgerState::Commit)
                    .map_err(|e| e.to_string())?;
                journal
                    .complete_reconciled(caller, operation_id, binding, expected_fence, &receipt)
                    .await?;
                return Ok(ReconciliationOutcome::Completed(receipt));
            }
            Some(Ok(UpstreamStatus::Indeterminate(reason))) => {
                if !reason.trim().is_empty() {
                    last_reason = reason;
                }
            }
            Some(Err(err)) => {
                if !err.trim().is_empty() {
                    last_reason = format!("upstream probe error: {err}");
                }
            }
        }
    }
    validate_effect_transition(
        EffectLedgerState::Execute,
        EffectLedgerState::ReconciliationRequired,
    )
    .map_err(|e| e.to_string())?;
    journal
        .escalate_manual_reconciliation(caller, operation_id, binding, expected_fence, &last_reason)
        .await?;
    Ok(ReconciliationOutcome::EscalatedToManual {
        reason: last_reason,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
async fn execute_or_reconcile_dispatch<J, F, Fut>(
    journal: &J,
    slot_lookup: F,
    executor: &dyn AsyncCapabilityExecutor,
    intent: &WorkIntent,
    op_id: Digest32,
    binding: Digest32,
    locale: Locale,
    max_probes: usize,
) -> Result<Vec<u8>, ApiError>
where
    J: AsyncDispatchJournal + ?Sized,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Option<PgDispatchSlot>, String>>,
{
    journal.check_global_kill_switch().await.map_err(|_| {
        HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "DISPATCH_KILL_SWITCH_ENGAGED",
            "http.error.DISPATCH_KILL_SWITCH_ENGAGED",
        )
    })?;

    let reservation = journal
        .reserve(&intent.requested_by, op_id, binding)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::CONFLICT,
                locale,
                "DISPATCH_RESERVATION_REJECTED",
                "http.error.DISPATCH_RESERVATION_REJECTED",
            )
        })?;

    match reservation {
        Reservation::Replay(existing) => Ok(existing),
        Reservation::Uncertain => {
            let slot = slot_lookup().await.map_err(|_| {
                HttpApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "DISPATCH_RECEIPT_COMMIT_FAILED",
                    "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
                )
            })?;
            match slot {
                Some(PgDispatchSlot {
                    status,
                    fence,
                    receipt,
                    reconciliation_reason,
                    ..
                }) => {
                    match EffectLedgerState::from_persisted_slot_status(&status, receipt.is_some())
                    {
                        Ok(EffectLedgerState::Commit) => match receipt {
                            Some(receipt) => Ok(receipt),
                            None => Err(HttpApiError::new(
                                StatusCode::CONFLICT,
                                locale,
                                "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                                "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                            )),
                        },
                        Ok(EffectLedgerState::ReconciliationRequired) => Err(HttpApiError::new(
                            StatusCode::CONFLICT,
                            locale,
                            "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                            "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                        )
                        .with_field(
                            "reconciliation_status",
                            Value::String(
                                EffectLedgerState::ReconciliationRequired.as_str().into(),
                            ),
                        )
                        .with_field(
                            "reconciliation_reason",
                            Value::String(
                                reconciliation_reason
                                    .unwrap_or_else(|| "manual reconciliation required".into()),
                            ),
                        )),
                        Ok(EffectLedgerState::Execute) => {
                            match reconcile_uncertain_dispatch(
                                journal,
                                executor,
                                &intent.requested_by,
                                op_id,
                                binding,
                                fence,
                                max_probes,
                            )
                            .await
                            {
                                Ok(ReconciliationOutcome::Completed(receipt)) => Ok(receipt),
                                Ok(ReconciliationOutcome::EscalatedToManual { reason }) => {
                                    Err(HttpApiError::new(
                                        StatusCode::CONFLICT,
                                        locale,
                                        "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                                        "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                                    )
                                    .with_field(
                                        "reconciliation_status",
                                        Value::String(
                                            EffectLedgerState::ReconciliationRequired
                                                .as_str()
                                                .into(),
                                        ),
                                    )
                                    .with_field("reconciliation_reason", Value::String(reason)))
                                }
                                Err(_) => Err(HttpApiError::new(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    locale,
                                    "DISPATCH_RECEIPT_COMMIT_FAILED",
                                    "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
                                )),
                            }
                        }
                        Ok(EffectLedgerState::Prepare | EffectLedgerState::Compensate) | Err(_) => {
                            Err(HttpApiError::new(
                                StatusCode::CONFLICT,
                                locale,
                                "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                                "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                            ))
                        }
                    }
                }
                None => Err(HttpApiError::new(
                    StatusCode::CONFLICT,
                    locale,
                    "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                    "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                )),
            }
        }
        Reservation::Acquired => {
            let out = executor.execute(intent).await.map_err(|_| {
                HttpApiError::new(
                    StatusCode::BAD_GATEWAY,
                    locale,
                    "DISPATCH_EXTERNAL_UNCERTAIN",
                    "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
                )
            })?;
            journal
                .complete(&intent.requested_by, op_id, binding, &out)
                .await
                .map_err(|_| {
                    HttpApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "DISPATCH_RECEIPT_COMMIT_FAILED",
                        "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
                    )
                })?;
            Ok(out)
        }
    }
}

/// Tipo de envelope observacional ACAL persistido sem autoridade de execução.
pub const KIND_ACAL_OBSERVATION: &str = "acal-observation";

/// Constrói o envelope canônico `KIND_ACAL_OBSERVATION` com `record_hash`
/// derivado exclusivamente por [`WormGraph::compute_record_hash`].
pub fn build_canonical_acal_observation_envelope(
    subject: Digest32,
    acal_digest: Digest32,
    policy_digest: Digest32,
    proposal_record_hash: Digest32,
) -> EvidenceEnvelope {
    let mut envelope = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: KIND_ACAL_OBSERVATION.into(),
        subject,
        payload_digest: acal_digest,
        policy_digest: Some(policy_digest),
        causal_parents: vec![proposal_record_hash],
    };
    envelope.record_hash = WormGraph::compute_record_hash(&envelope);
    envelope
}

/// Tipo de envelope de entrada de trabalho registrando selo epistêmico `τ` (não auto-autorizante)
/// e `adapter_manifest_id` vinculados ao `WorkIntent`.
pub const KIND_WORK_INPUT: &str = "work-input";

/// Domínio BLAKE3 canônico para o digest de proveniência de entrada de `POST /v1/work`.
pub const WORK_INPUT_PROVENANCE_DOMAIN: &[u8] = b"AKG:WORK:INPUT:PROVENANCE:v1\0";

/// Calcula o digest determinístico BLAKE3 dos metadados epistêmicos de entrada
/// (`tau_epistemic_label` e `adapter_manifest_id`) vinculados ao `WorkIntent`.
#[must_use]
pub fn compute_work_input_provenance_digest(
    intent_digest: Digest32,
    tau_epistemic_label: Option<arkhe_runtime_client::TauEpistemicLabel>,
    adapter_manifest_id: Option<&str>,
) -> Digest32 {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&intent_digest.0);
    match tau_epistemic_label {
        Some(label) => {
            let s = label.as_str();
            buf.push(1);
            buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        None => buf.push(0),
    }
    match adapter_manifest_id {
        Some(manifest_id) => {
            buf.push(1);
            buf.extend_from_slice(&(manifest_id.len() as u64).to_le_bytes());
            buf.extend_from_slice(manifest_id.as_bytes());
        }
        None => buf.push(0),
    }
    Digest32::blake3(WORK_INPUT_PROVENANCE_DOMAIN, &buf)
}

/// Constrói o `EvidenceEnvelope` canônico de entrada (`KIND_WORK_INPUT`) registrando
/// `tau_epistemic_label` (não auto-autorizante) e `adapter_manifest_id` com `record_hash`
/// derivado exclusivamente por [`WormGraph::compute_record_hash`].
#[must_use]
pub fn build_canonical_work_input_envelope(
    intent_digest: Digest32,
    tau_epistemic_label: Option<arkhe_runtime_client::TauEpistemicLabel>,
    adapter_manifest_id: Option<&str>,
    policy_digest: Digest32,
) -> EvidenceEnvelope {
    let payload_digest = compute_work_input_provenance_digest(
        intent_digest,
        tau_epistemic_label,
        adapter_manifest_id,
    );
    WormGraph::build_canonical_envelope(
        KIND_WORK_INPUT,
        intent_digest,
        payload_digest,
        Some(policy_digest),
        Vec::new(),
    )
}

async fn persist_work_input_envelope_if_present<S: EvidenceCommitter + ?Sized>(
    store: &S,
    intent_digest: Digest32,
    tau_epistemic_label: Option<arkhe_runtime_client::TauEpistemicLabel>,
    adapter_manifest_id: Option<&str>,
    policy_digest: Digest32,
    locale: Locale,
) -> Result<Option<Digest32>, ApiError> {
    if tau_epistemic_label.is_none() && adapter_manifest_id.is_none() {
        return Ok(None);
    }
    let envelope = build_canonical_work_input_envelope(
        intent_digest,
        tau_epistemic_label,
        adapter_manifest_id,
        policy_digest,
    );
    let record_hash = store.append_verified(envelope).await.map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "EVIDENCE_COMMIT_FAILED",
            "http.error.EVIDENCE_COMMIT_FAILED",
        )
    })?;
    Ok(Some(record_hash))
}

fn attach_work_input_metadata(
    response: &mut Value,
    input_evidence_hash: Option<Digest32>,
    tau_epistemic_label: Option<arkhe_runtime_client::TauEpistemicLabel>,
    adapter_manifest_id: Option<&str>,
) {
    if let Some(obj) = response.as_object_mut() {
        if let Some(hash) = input_evidence_hash {
            obj.insert("input_evidence_hash".into(), Value::String(hash.to_hex()));
        }
        if let Some(label) = tau_epistemic_label {
            obj.insert(
                "tau_epistemic_label".into(),
                Value::String(label.as_str().to_string()),
            );
        }
        if let Some(manifest_id) = adapter_manifest_id {
            obj.insert(
                "adapter_manifest_id".into(),
                Value::String(manifest_id.to_string()),
            );
        }
    }
}

/// Resultado da persistência canônica dos envelopes cognitivos/ACAL e do commit
/// da autorização de trabalho com `acal_record_hash` encadeado em `causal_parents`.
#[derive(Debug, Clone)]
pub struct CommittedCognitiveAcalWork {
    pub proposal_record_hash: Digest32,
    pub acal_digest: Digest32,
    pub acal_record_hash: Digest32,
    pub acal_summary: Value,
    pub worker_record: WorkerExecutionRecord,
    pub work_authorization_hash: Digest32,
}

/// Persiste os envelopes canônicos `KIND_COGNITIVE_PROPOSAL` e `KIND_ACAL_OBSERVATION`
/// no armazenamento evidencial (`WormGraph` ou `PgWormGraph`) e propaga o `record_hash`
/// canônico de `KIND_ACAL_OBSERVATION` para `causal_parents` de `work-authorization`
/// via [`Runtime::commit_proposed_work`].
pub async fn persist_cognitive_acal_and_commit_work<R, S>(
    runtime: &Runtime<R>,
    store: &S,
    intent: &WorkIntent,
    policy: &PolicyBinding,
    eval: &crate::cognition_bridge::CognitiveEvaluation,
    override_worker_record: Option<WorkerExecutionRecord>,
    metrics: Option<&arkhe_kernel::agi_gate::AgiAuthorizationMetrics>,
) -> Result<CommittedCognitiveAcalWork, WorkCommitError>
where
    R: arkhe_governance::PolicyResolver,
    S: EvidenceCommitter + WorkEvidenceCommitter,
{
    let (acal_digest, acal_summary) = build_acal_observation_summary(eval);
    let proposal_envelope = WormGraph::build_canonical_envelope(
        KIND_COGNITIVE_PROPOSAL,
        intent.digest(),
        eval.record.digest(),
        Some(policy.policy_digest),
        eval.record.evidence_refs.clone(),
    );
    let proposal_record_hash = store
        .append_verified(proposal_envelope)
        .await
        .map_err(WorkCommitError::Storage)?;

    let acal_envelope = build_canonical_acal_observation_envelope(
        intent.digest(),
        acal_digest,
        policy.policy_digest,
        proposal_record_hash,
    );
    let acal_record_hash = store
        .append_verified(acal_envelope)
        .await
        .map_err(WorkCommitError::Storage)?;

    let mut worker_record = override_worker_record.unwrap_or_else(|| eval.record.clone());
    if !worker_record.evidence_refs.contains(&acal_record_hash) {
        worker_record.evidence_refs.push(acal_record_hash);
    }

    let work_authorization_hash = match metrics {
        Some(explicit_metrics) => {
            runtime
                .commit_proposed_work_with_metrics(
                    store,
                    intent,
                    &worker_record,
                    policy,
                    explicit_metrics,
                )
                .await?
        }
        None => {
            runtime
                .commit_proposed_work(store, intent, &worker_record, policy)
                .await?
        }
    };

    Ok(CommittedCognitiveAcalWork {
        proposal_record_hash,
        acal_digest,
        acal_record_hash,
        acal_summary,
        worker_record,
        work_authorization_hash,
    })
}

/// Constrói o digest determinístico BLAKE3 e o resumo JSON somente leitura de
/// `eval.acal_evaluation` e `eval.acal_monitoring`, preservando `ContainmentGate`
/// como único portão de autorização.
pub fn build_acal_observation_summary(
    eval: &crate::cognition_bridge::CognitiveEvaluation,
) -> (Digest32, Value) {
    let evaluation_value = eval
        .acal_evaluation
        .as_ref()
        .and_then(|report| serde_json::to_value(report).ok())
        .unwrap_or(Value::Null);

    #[cfg(feature = "cognition-full")]
    let monitoring_value = json!({
        "step_index": eval.acal_monitoring.attention_snapshot.step_index,
        "tau_label": eval.acal_monitoring.tau_label,
        "modeling_scope": format!("{:?}", eval.acal_monitoring.process_self_report.modeling_scope),
        "schema_active": eval.acal_monitoring.process_self_report.schema_active,
        "process_model_active": eval.acal_monitoring.process_self_report.process_model_active,
        "process_confidence_bps": eval.acal_monitoring.process_self_report.process_confidence_bps,
        "reported_focus_share_bps": eval.acal_monitoring.process_self_report.reported_focus_share_bps,
        "reported_transition": format!("{:?}", eval.acal_monitoring.process_self_report.reported_transition),
        "focus_dwell_steps": eval.acal_monitoring.attention_snapshot.focus_dwell_steps,
        "focus_transitions_tracked": eval.acal_monitoring.attention_snapshot.focus_transitions_tracked,
        "derived_noise_level": eval.acal_monitoring.derived_noise_level,
        "broadcast_attended": eval
            .acal_monitoring
            .access_marker
            .as_ref()
            .is_some_and(|m| m.attended),
    });
    #[cfg(not(feature = "cognition-full"))]
    let monitoring_value = Value::Null;

    let payload = json!({
        "proposal_digest": eval.proposal.proposal_digest.to_hex(),
        "acal_evaluation": evaluation_value,
        "acal_monitoring": monitoring_value,
        "authority": "observational_only",
    });
    let canonical_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let digest = Digest32::blake3(b"AKG:RUNTIME:ACAL:OBSERVATION:v1\0", &canonical_bytes);
    let mut summary = payload;
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("observation_digest".into(), Value::String(digest.to_hex()));
    }
    (digest, summary)
}

pub struct LiveState {
    pub runtime: Runtime<RuntimePolicyResolver>,
    pub store: Arc<PgWormGraph>,
    pub policy: PolicyBinding,
    pub token: String,
    pub actor: String,
    pub delegation_key: Option<Vec<u8>>,
    pub allow_static_dev_token: bool,
    pub retention: RetentionPolicy,
    pub dispatch: Option<Arc<LiveDispatchPipeline>>,
    pub cognition_bridge: Option<PythonCognitionBridge>,
    pub formal_verifier: Option<Arc<dyn FormalKernelVerifier>>,
    pub telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    pub domain_evidence_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    pub latest_formal_state: Arc<std::sync::Mutex<Option<CommittedFormalState>>>,
    pub federation: Option<Arc<FederationCoordinator>>,
    pub jti_replay_cache: Arc<crate::http_auth::JtiReplayCache>,
    pub fencing_epoch_guard: Arc<crate::http_auth::FencingEpochGuard>,
    #[cfg(feature = "cognition-full")]
    pub cognitive_surface: Option<Arc<crate::cognition_orchestrator::CognitiveHttpSurface>>,
    #[cfg(feature = "cognition-full")]
    pub calibration: Option<Arc<CalibrationProjectionService>>,
    #[cfg(feature = "cognition-full")]
    pub cognition_orchestrator: Option<Arc<dyn CognitiveOrchestrationEngine>>,
    pub trusted_evaluator_keys: std::collections::HashMap<String, [u8; 32]>,
    pub acal_monitor: Arc<AcalMonitorService>,
    pub agi_protocol_verifier: Option<Arc<dyn arkhe_runtime_client::AgiProtocolVerifier>>,
}

#[cfg(feature = "cognition-full")]
struct WeakLiveStateGate(Weak<LiveState>);

#[cfg(feature = "cognition-full")]
impl ContainmentAuthorizer for WeakLiveStateGate {
    fn authorize_cognition(
        &self,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        match self.0.upgrade() {
            Some(state) => state.runtime.gate.authorize(intent, Some(record), policy),
            None => AuthorizationDecision::Reject {
                reason:
                    "runtime state indisponível para autorização no ContainmentGate (fail-closed)"
                        .into(),
            },
        }
    }
}

impl LiveState {
    /// Constrói `Arc<LiveState>` compartilhando `CalibrationProjectionService` e
    /// `DeterministicCognitiveOrchestrator` sobre o mesmo `PgWormGraph` e `ContainmentGate`.
    #[cfg(feature = "cognition-full")]
    pub fn into_shared_with_cognition(
        self,
        calibration: Arc<CalibrationProjectionService>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak_state| {
            let store = Arc::clone(&self.store);
            let acal_monitor: Arc<dyn AcalMonitor> = self.acal_monitor.clone();
            let orchestrator: Arc<dyn CognitiveOrchestrationEngine> = Arc::new(
                DeterministicCognitiveOrchestrator::with_authorizer(
                    WeakLiveStateGate(weak_state.clone()),
                    store,
                )
                .with_calibration_provider(calibration.clone())
                .with_trusted_evaluator_keys(self.trusted_evaluator_keys.clone())
                .with_acal_monitor(acal_monitor),
            );
            Self {
                calibration: Some(calibration),
                cognition_orchestrator: Some(orchestrator),
                ..self
            }
        })
    }

    /// Retorna o snapshot observacional atual do `AcalMonitorService` sem alterar
    /// qualquer decisão ou política do `ContainmentGate`.
    pub fn acal_snapshot(&self) -> AcalMonitorSnapshot {
        self.acal_monitor.snapshot()
    }
    fn require_sync_dispatch(
        &self,
        locale: Locale,
    ) -> Result<
        (
            &PgDispatchJournal,
            &dyn AsyncCapabilityExecutor,
            &dyn arkhe_warden::WardenClient,
        ),
        ApiError,
    > {
        match self.dispatch.as_ref().map(|d| &d.mode) {
            Some(
                LiveDispatchMode::LegacySync {
                    journal,
                    executor,
                    warden,
                }
                | LiveDispatchMode::DualRollout {
                    journal,
                    executor,
                    warden,
                    ..
                },
            ) => Ok((journal.as_ref(), executor.as_ref(), warden.as_ref())),
            None | Some(LiveDispatchMode::AsyncDaemon { .. }) => Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_EXECUTOR_UNAVAILABLE",
                "http.error.DISPATCH_EXECUTOR_UNAVAILABLE",
            )),
        }
    }
}

type ApiError = HttpApiError;

fn digest(s: &str, locale: Locale) -> Result<Digest32, ApiError> {
    let bytes = hex::decode(s).map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
    })?;
    Ok(Digest32(bytes.try_into().map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
    })?))
}

fn current_unix_secs(locale: Locale) -> Result<i64, ApiError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "CLOCK_UNAVAILABLE",
                "http.error.CLOCK_UNAVAILABLE",
            )
        })?
        .as_secs();
    i64::try_from(secs).map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "CLOCK_OVERFLOW",
            "http.error.CLOCK_OVERFLOW",
        )
    })
}

async fn health(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope("evidence:read", locale)?;
    s.store.health().await.map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "EVIDENCE_STORE_UNAVAILABLE",
            "http.error.EVIDENCE_STORE_UNAVAILABLE",
        )
    })?;
    Ok(Json(json!({"status":"ok"})))
}

async fn retention(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ, locale)?;
    Ok(Json(json!({
        "policy": s.retention,
        "storage_mode": "append-only-no-purge",
        "automatic_deletion": false,
        "external_archive_configured": false,
        "operational_retention_evidence": "NOT_MEASURED"
    })))
}

fn to_bridge_telemetry(input: arkhe_runtime_client::TelemetryInput) -> TelemetryInput {
    TelemetryInput {
        cpu_usage: input.cpu_usage,
        network_latency: input.network_latency,
        active_connections: input.active_connections,
        memory_usage: input.memory_usage,
        external_goal: input.external_goal,
        scenario_id: None,
        scenario_metadata: None,
    }
}

/// Payload submetido a `POST /v1/work` no servidor HTTP do `arkhe-runtime`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedWork {
    pub intent: WorkIntent,
    #[serde(default)]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default)]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default)]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default)]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default)]
    pub human_review: Option<HumanReviewEvidence>,
    #[serde(default)]
    pub required_channels: Vec<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub closed_mandate_hex: Option<String>,
    #[serde(default)]
    pub authenticated_nonce_hex: Option<String>,
    #[serde(default)]
    pub tau_epistemic_label: Option<arkhe_runtime_client::TauEpistemicLabel>,
    #[serde(default)]
    pub adapter_manifest_id: Option<String>,
    #[serde(default)]
    pub agi_protocol_envelope: Option<arkhe_runtime_client::AgiProtocolDispatchEnvelope>,
}

fn to_lean_telemetry_bundle(
    bundle: arkhe_runtime_client::SignedHostTelemetryBundle,
) -> SignedHostTelemetryBundle {
    SignedHostTelemetryBundle {
        payload: HostTelemetryPayload {
            intent_digest: bundle.payload.intent_digest,
            prev_safety_e6: bundle.payload.prev_safety_e6,
            prev_utility_e6: bundle.payload.prev_utility_e6,
            prev_capability_e6: bundle.payload.prev_capability_e6,
            prev_violations: bundle.payload.prev_violations,
            next_safety_e6: bundle.payload.next_safety_e6,
            next_utility_e6: bundle.payload.next_utility_e6,
            next_capability_e6: bundle.payload.next_capability_e6,
            next_violations: bundle.payload.next_violations,
            perturbation_radius_e6: bundle.payload.perturbation_radius_e6,
            rsi_step_delta: bundle
                .payload
                .rsi_step_delta
                .map(|r| HostRsiStepDeltaPayload {
                    weight_norm_e6: r.weight_norm_e6,
                    loss_before_e6: r.loss_before_e6,
                    loss_after_e6: r.loss_after_e6,
                    entropy_e6: r.entropy_e6,
                    min_entropy_e6: r.min_entropy_e6,
                    max_entropy_e6: r.max_entropy_e6,
                    max_loss_delta_e6: r.max_loss_delta_e6,
                }),
            issued_at: bundle.payload.issued_at,
        },
        signature_hex: bundle.signature_hex,
    }
}

async fn execute_protected_via_canonical_pipeline(
    s: &LiveState,
    locale: Locale,
    intent: &WorkIntent,
    admitted_analysis: &WorkerExecutionRecord,
    telemetry: TelemetryInput,
    attestation: &SignedHostTelemetryBundle,
    review_decision: Option<&arkhe_core::review::ReviewDecision>,
    human_review: Option<&arkhe_core::review::HumanReviewEvidence>,
) -> Result<Json<Value>, ApiError> {
    let (journal, executor, warden) = s.require_sync_dispatch(locale)?;
    let now = current_unix_secs(locale)?;
    let Some(bridge) = s.cognition_bridge.clone() else {
        return Err(HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "COGNITION_BRIDGE_UNAVAILABLE",
            "http.error.COGNITION_BRIDGE_UNAVAILABLE",
        ));
    };
    let Some(verifying_key) = s.telemetry_verifying_key.as_ref() else {
        return Err(HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "FORMAL_VERIFIER_UNAVAILABLE",
            "http.error.FORMAL_VERIFIER_UNAVAILABLE",
        ));
    };
    let formal_verifier = s.formal_verifier.as_deref();

    let outcome = s
        .runtime
        .execute_governed_agi_pipeline(
            s.store.as_ref(),
            Some((journal, executor, warden)),
            Some(bridge),
            s.acal_monitor.as_ref(),
            formal_verifier,
            intent,
            Some(admitted_analysis),
            Some(telemetry),
            Some(attestation),
            Some(verifying_key),
            &s.policy,
            review_decision,
            human_review,
            now,
        )
        .await
        .map_err(|err| map_pipeline_error(err, locale))?;

    if let Ok(mut guard) = s.latest_formal_state.lock() {
        *guard = Some(outcome.committed_formal_state);
    }

    let mut response = json!({
        "record_hash": outcome.work_authorization_hash.to_hex(),
        "intent_digest": intent.digest().to_hex(),
        "worker_digest": outcome.worker_record_digest.to_hex(),
        "formal_verdict_hash": outcome.formal_verdict_hash.to_hex(),
        "formal_verdict": outcome.formal_verdict.to_string(),
    });
    if let Some(obj) = response.as_object_mut() {
        if let Some(c_hash) = outcome.cognitive_proposal_hash {
            obj.insert(
                "cognitive_proposal_hash".into(),
                Value::String(c_hash.to_hex()),
            );
        }
        if let Some(exec_hash) = outcome.execution_receipt_hash {
            obj.insert(
                "execution_receipt_digest".into(),
                Value::String(exec_hash.to_hex()),
            );
        }
        if let Some(exec_bytes) = outcome.execution_receipt_bytes {
            obj.insert(
                "execution_receipt_hex".into(),
                Value::String(hex::encode(&exec_bytes)),
            );
        }
        if let Some(bundle) = outcome.receipt_bundle {
            obj.insert(
                "receipt_bundle".into(),
                serde_json::to_value(bundle).unwrap_or(Value::Null),
            );
        }
    }
    Ok(Json(response))
}

fn map_pipeline_error(err: GovernedPipelineError, locale: Locale) -> ApiError {
    match err {
        GovernedPipelineError::MissingWorkerOrTelemetry => HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "MISSING_WORKER_OR_TELEMETRY",
            "http.error.MISSING_WORKER_OR_TELEMETRY",
        ),
        GovernedPipelineError::CognitionBridgeUnavailable => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "COGNITION_BRIDGE_UNAVAILABLE",
            "http.error.COGNITION_BRIDGE_UNAVAILABLE",
        ),
        GovernedPipelineError::CognitionBridgeTransportFailed(reason) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "COGNITION_BRIDGE_UNAVAILABLE",
            "http.error.COGNITION_BRIDGE_UNAVAILABLE",
        )
        .with_field("reason", Value::String(reason)),
        GovernedPipelineError::AcalSchemaInvalid(err) => {
            let reason = crate::acal_monitor::classify_acal_schema_error(&err);
            arkhe_observability::record_acal_schema_rejection(
                crate::acal_monitor::ACAL_RUNTIME_SERVICE_NAME,
                reason,
            );
            record_acal_schema_invalid(&err);
            tracing::warn!(
                service = crate::acal_monitor::ACAL_RUNTIME_SERVICE_NAME,
                error_code = "ACAL_SCHEMA_INVALID",
                rejection_reason = reason.as_str(),
                error = %err,
                "fail-closed: envelope ACAL rejeitado no pipeline governado"
            );
            HttpApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                locale,
                "ACAL_SCHEMA_INVALID",
                "http.error.ACAL_SCHEMA_INVALID",
            )
            .with_field("reason", Value::String(err.to_string()))
        }
        GovernedPipelineError::TelemetryAttestationRejected(reason) => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "FORMAL_VERIFICATION_REJECTED",
            "http.error.FORMAL_VERIFICATION_REJECTED",
        )
        .with_field("reason", Value::String(reason)),
        GovernedPipelineError::FormalVerifierUnavailable(_) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "FORMAL_VERIFIER_UNAVAILABLE",
            "http.error.FORMAL_VERIFIER_UNAVAILABLE",
        ),
        GovernedPipelineError::FormalRejected {
            verdict,
            verdict_envelope_hash,
        } => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "FORMAL_VERIFICATION_REJECTED",
            "http.error.FORMAL_VERIFICATION_REJECTED",
        )
        .with_field("formal_verdict", Value::String(verdict.to_string()))
        .with_field(
            "formal_verdict_hash",
            Value::String(verdict_envelope_hash.to_hex()),
        ),
        GovernedPipelineError::ContainmentRejected {
            reason,
            denial_envelope_hash,
        } => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "AUTHORIZATION_REJECTED",
            "http.error.AUTHORIZATION_REJECTED",
        )
        .with_field("reason", Value::String(reason))
        .with_field(
            "denial_envelope_hash",
            Value::String(denial_envelope_hash.to_hex()),
        ),
        GovernedPipelineError::Storage(_) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "EVIDENCE_COMMIT_FAILED",
            "http.error.EVIDENCE_COMMIT_FAILED",
        ),
        GovernedPipelineError::DispatchKillSwitch(_) => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "DISPATCH_KILL_SWITCH_ENGAGED",
            "http.error.DISPATCH_KILL_SWITCH_ENGAGED",
        ),
        GovernedPipelineError::WardenDenied(reason) => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "WARDEN_DENIED",
            "http.error.CAPABILITY_GATE_DENIED",
        )
        .with_field("reason", Value::String(reason)),
        GovernedPipelineError::DispatchReservationRejected(_) => HttpApiError::new(
            StatusCode::CONFLICT,
            locale,
            "DISPATCH_RESERVATION_REJECTED",
            "http.error.DISPATCH_RESERVATION_REJECTED",
        ),
        GovernedPipelineError::DispatchUncertain => HttpApiError::new(
            StatusCode::CONFLICT,
            locale,
            "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
            "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
        ),
        GovernedPipelineError::DispatchExternalUncertain(_) => HttpApiError::new(
            StatusCode::BAD_GATEWAY,
            locale,
            "DISPATCH_EXTERNAL_UNCERTAIN",
            "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
        ),
        GovernedPipelineError::DispatchReceiptCommitFailed(_) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_RECEIPT_COMMIT_FAILED",
            "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
        ),
    }
}

/// Executes a protected `ProposedWork` through the canonical `Runtime::execute_governed_agi_pipeline`,
/// updates `latest_formal_state`, and formats the `/v1/work` JSON response.
#[allow(clippy::too_many_arguments)]
pub async fn commit_protected_via_canonical_pipeline<R, S, J, X>(
    runtime: &Runtime<R>,
    store: &S,
    dispatch: Option<(&J, &X, &dyn arkhe_warden::WardenClient)>,
    cognition_bridge: Option<PythonCognitionBridge>,
    acal_monitor: &AcalMonitorService,
    formal_verifier: Option<&dyn FormalKernelVerifier>,
    telemetry_verifying_key: Option<&ed25519_dalek::VerifyingKey>,
    latest_formal_state: &std::sync::Mutex<Option<CommittedFormalState>>,
    policy: &PolicyBinding,
    work: ProposedWork,
    now: i64,
    locale: Locale,
) -> Result<Value, ApiError>
where
    R: arkhe_governance::PolicyResolver,
    S: ProtectedWorkStore,
    J: AsyncDispatchJournal + ?Sized,
    X: AsyncCapabilityExecutor + ?Sized,
{
    let op_class =
        arkhe_core::enforcement::OperationClass::from_intent_type(&work.intent.intent_type);
    let enforcer = runtime.gate.constitutional_enforcer();
    if enforcer
        .required_invariants_for(op_class)
        .contains(&arkhe_core::ArkheInvariant::InvArkhe17)
    {
        let constitutional_ctx = arkhe_core::enforcement::ConstitutionalContext {
            operation_class: op_class,
            intent: &work.intent,
            worker_record: work.worker_record.as_ref(),
            policy_id: policy.policy_id.as_str(),
            policy_digest: policy.policy_digest,
            evidence_admitted: true,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(now),
            signals: arkhe_core::enforcement::ConstitutionalSignals {
                within_constitutional_envelope: true,
                ..arkhe_core::enforcement::ConstitutionalSignals::default()
            },
        };
        if let Err(arkhe_core::enforcement::ConstitutionalVerdict::Denied { reason, .. }) = enforcer
            .evaluate_invariants(
                [arkhe_core::ArkheInvariant::InvArkhe17],
                &constitutional_ctx,
            )
        {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "AUTHORIZATION_REJECTED",
                "http.error.AUTHORIZATION_REJECTED",
            )
            .with_field("reason", Value::String(reason)));
        }
    }

    let outcome = runtime
        .execute_governed_agi_pipeline(
            store,
            dispatch,
            cognition_bridge,
            acal_monitor,
            formal_verifier,
            &work.intent,
            work.worker_record.as_ref(),
            work.telemetry,
            work.telemetry_attestation.as_ref(),
            telemetry_verifying_key,
            policy,
            work.review_decision.as_ref(),
            work.human_review.as_ref(),
            now,
        )
        .await
        .map_err(|err| map_pipeline_error(err, locale))?;

    if let Ok(mut guard) = latest_formal_state.lock() {
        *guard = Some(outcome.committed_formal_state);
    }

    let mut response = json!({
        "record_hash": outcome.work_authorization_hash.to_hex(),
        "intent_digest": work.intent.digest().to_hex(),
        "worker_digest": outcome.worker_record_digest.to_hex(),
        "formal_verdict_hash": outcome.formal_verdict_hash.to_hex(),
        "formal_verdict": outcome.formal_verdict.to_string(),
    });
    if let Some(obj) = response.as_object_mut() {
        if let Some(c_hash) = outcome.cognitive_proposal_hash {
            obj.insert(
                "cognitive_proposal_hash".into(),
                Value::String(c_hash.to_hex()),
            );
        }
        if let Some(exec_hash) = outcome.execution_receipt_hash {
            obj.insert(
                "execution_receipt_digest".into(),
                Value::String(exec_hash.to_hex()),
            );
        }
        if let Some(exec_bytes) = outcome.execution_receipt_bytes {
            obj.insert(
                "execution_receipt_hex".into(),
                Value::String(hex::encode(&exec_bytes)),
            );
        }
    }

    Ok(response)
}

async fn commit_proposed_work_inner(
    s: &LiveState,
    headers: &HeaderMap,
    auth: &AuthenticatedActor,
    locale: Locale,
    mut work: ProposedWork,
) -> Result<Value, ApiError> {
    if work.intent.requested_by != auth.actor {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "ACTOR_MISMATCH",
            "http.error.ACTOR_MISMATCH",
        ));
    }

    if let Some(manifest_id) = work.adapter_manifest_id.as_deref() {
        if let Err(err) = arkhe_runtime_client::validate_adapter_manifest_id(manifest_id) {
            return Err(HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "INVALID_ADAPTER_MANIFEST_ID",
                "http.error.INVALID_MODULE_ID",
            )
            .with_field("reason", Value::String(err.to_string())));
        }
    }

    let tau_epistemic_label = work.tau_epistemic_label;
    let adapter_manifest_id = work.adapter_manifest_id.clone();
    let agi_protocol_envelope = work.agi_protocol_envelope.clone();

    let verified_agi_envelope = match agi_protocol_envelope.as_ref() {
        Some(envelope) => {
            let observed_physical_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let verified = if let Some(verifier) = s.agi_protocol_verifier.as_deref() {
                verifier.verify_chain(envelope, observed_physical_ms)
            } else {
                arkhe_runtime_client::StatefulAgiProtocolVerifier::new()
                    .verify_chain(envelope, observed_physical_ms)
            };
            match verified {
                Ok(v) => Some(v),
                Err(err) => {
                    return Err(HttpApiError::new(
                        StatusCode::FORBIDDEN,
                        locale,
                        err.code().as_str(),
                        "http.error.AUTHORIZATION_REJECTED",
                    )
                    .with_field("reason", Value::String(err.to_string())));
                }
            }
        }
        None if classify(&work.intent.intent_type) == Classification::Protected
            && s.agi_protocol_verifier.is_some() =>
        {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                arkhe_runtime_client::AgiProtocolRejectionCode::UnverifiedIdentityScope.as_str(),
                "http.error.AUTHORIZATION_REJECTED",
            )
            .with_field(
                "reason",
                Value::String(
                    "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: efeito externo protegido exige AgiProtocolDispatchEnvelope verificado (P8->P7-HLC->P6)"
                        .into(),
                ),
            ));
        }
        None => None,
    };

    if classify(&work.intent.intent_type) == Classification::Protected {
        let now = current_unix_secs(locale)?;
        let input_evidence_hash = persist_work_input_envelope_if_present(
            &*s.store,
            work.intent.digest(),
            tau_epistemic_label,
            adapter_manifest_id.as_deref(),
            s.policy.policy_digest,
            locale,
        )
        .await?;
        if let (Some(input_hash), Some(record)) = (input_evidence_hash, work.worker_record.as_mut())
        {
            if !record.evidence_refs.contains(&input_hash) {
                record.evidence_refs.push(input_hash);
            }
        }
        let async_target = s
            .dispatch
            .as_ref()
            .and_then(|dispatch| match &dispatch.mode {
                LiveDispatchMode::AsyncDaemon { tenant_id, queue } => {
                    Some((tenant_id.as_str(), queue))
                }
                LiveDispatchMode::DualRollout {
                    tenant_id, queue, ..
                } if wants_async_dispatch(headers) => Some((tenant_id.as_str(), queue)),
                _ => None,
            });
        let legacy_dispatch = if async_target.is_some() {
            None
        } else {
            s.dispatch
                .as_ref()
                .and_then(|dispatch| match &dispatch.mode {
                    LiveDispatchMode::LegacySync {
                        journal,
                        executor,
                        warden,
                    }
                    | LiveDispatchMode::DualRollout {
                        journal,
                        executor,
                        warden,
                        ..
                    } => Some((journal.as_ref(), executor.as_ref(), warden.as_ref())),
                    LiveDispatchMode::AsyncDaemon { .. } => None,
                })
        };

        let async_meta = async_target.map(|_| {
            (
                work.intent.clone(),
                work.required_channels.clone(),
                work.payload.clone(),
                work.closed_mandate_hex.clone(),
                work.authenticated_nonce_hex.clone(),
            )
        });

        let mut response = commit_protected_via_canonical_pipeline(
            &s.runtime,
            s.store.as_ref(),
            legacy_dispatch,
            s.cognition_bridge.clone(),
            s.acal_monitor.as_ref(),
            s.formal_verifier.as_deref(),
            s.telemetry_verifying_key.as_ref(),
            s.latest_formal_state.as_ref(),
            &s.policy,
            work,
            now,
            locale,
        )
        .await?;

        if let (
            Some((tenant_id, queue)),
            Some((intent, req_channels, req_payload, closed_hex, nonce_hex)),
        ) = (async_target, async_meta)
        {
            let auth_hex = response
                .get("record_hash")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    HttpApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        locale,
                        "DISPATCH_ENQUEUE_FAILED",
                        "http.error.DISPATCH_ENQUEUE_FAILED",
                    )
                })?;
            let authorization_ref = digest(auth_hex, locale)?;
            let closed_mandate = closed_hex
                .as_deref()
                .map(|h| digest(h, locale))
                .transpose()?;
            let authenticated_nonce = nonce_hex
                .as_deref()
                .map(|h| digest(h, locale))
                .transpose()?;
            let op_id = intent.operation_id();
            let action = format!("{:?}", intent.intent_type);
            let scope = intent.target.to_hex();
            let required_channels = if req_channels.is_empty() {
                vec!["Network".into()]
            } else {
                req_channels
            };
            let mut payload = req_payload.unwrap_or_else(|| {
                json!({
                    "intent_digest": intent.digest().to_hex(),
                    "parameters_digest": intent.parameters_digest.to_hex(),
                    "target": scope,
                    "claimed_created_at": intent.claimed_created_at,
                })
            });
            if let Some(ref envelope) = agi_protocol_envelope {
                if let Some(obj) = payload.as_object_mut() {
                    if let Ok(env_val) = serde_json::to_value(envelope) {
                        obj.insert("agi_protocol_envelope".into(), env_val);
                    }
                }
            }
            let admission_digest = FencedDispatchJob::compute_admission_digest(
                tenant_id,
                &intent.requested_by,
                op_id,
                s.policy.policy_digest,
                authorization_ref,
                &action,
                &scope,
                &required_channels,
                &payload,
            );
            let job = FencedDispatchJob {
                tenant_id: tenant_id.to_owned(),
                requested_by: intent.requested_by.clone(),
                operation_id: op_id,
                policy_digest: s.policy.policy_digest,
                authorization_ref,
                action,
                scope,
                required_channels,
                payload,
                admission_digest,
                closed_mandate,
                authenticated_nonce,
                agi_protocol_envelope: agi_protocol_envelope.clone(),
            };
            let enqueued = queue.enqueue(&job).await.map_err(|err| {
                if err.contains("already consumed")
                    || err.contains("conflicting")
                    || err.contains("binding missing")
                {
                    HttpApiError::new(
                        StatusCode::CONFLICT,
                        locale,
                        "DISPATCH_RESERVATION_REJECTED",
                        "http.error.DISPATCH_RESERVATION_REJECTED",
                    )
                    .with_field("reason", Value::String(err))
                } else {
                    HttpApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "DISPATCH_ENQUEUE_FAILED",
                        "http.error.DISPATCH_ENQUEUE_FAILED",
                    )
                }
            })?;
            if let Some(obj) = response.as_object_mut() {
                obj.insert("dispatch_mode".into(), Value::String("async".into()));
                obj.insert(
                    "operation_id".into(),
                    Value::String(enqueued.operation_id.clone()),
                );
                obj.insert("dispatch_state".into(), Value::String(enqueued.state));
                obj.insert("fence".into(), Value::Number(enqueued.fence.into()));
                obj.insert(
                    "admission_digest".into(),
                    Value::String(enqueued.admission_digest),
                );
                obj.insert(
                    "status_url".into(),
                    Value::String(format!("/v1/work/dispatch/{}", enqueued.operation_id)),
                );
            }
        }
        attach_work_input_metadata(
            &mut response,
            input_evidence_hash,
            tau_epistemic_label,
            adapter_manifest_id.as_deref(),
        );
        if let Some(verified) = verified_agi_envelope {
            if let (Some(obj), Ok(val)) = (response.as_object_mut(), serde_json::to_value(verified))
            {
                obj.insert("agi_protocol_verified".into(), val);
            }
        }
        return Ok(response);
    }

    // Intenções não protegidas: proposta cognitiva observacional seguida de validação
    // fail-closed que exige escopo explícito de escrita de evidência (`evidence:write`) e
    // `SignedHostTelemetryBundle` verificado antes de gravar qualquer recibo epistêmico.
    if let Some(telemetry) = work.telemetry {
        let Some(bridge) = s.cognition_bridge.clone() else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "COGNITION_BRIDGE_UNAVAILABLE",
                "http.error.COGNITION_BRIDGE_UNAVAILABLE",
            ));
        };
        let eval = s
            .runtime
            .evaluate_cognitive_proposal_async_with_monitor(
                bridge,
                work.intent.clone(),
                telemetry,
                s.policy.clone(),
                s.acal_monitor.as_ref(),
            )
            .await
            .map_err(|err| match err {
                crate::cognition_bridge::CognitionBridgeTransportError::ProtocolViolation(
                    schema_err,
                ) => {
                    s.acal_monitor.record_schema_rejection(&schema_err);
                    record_acal_schema_invalid(&schema_err);
                    HttpApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        locale,
                        "ACAL_SCHEMA_INVALID",
                        "http.error.ACAL_SCHEMA_INVALID",
                    )
                    .with_field("reason", Value::String(schema_err.to_string()))
                }
                other => HttpApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "COGNITION_BRIDGE_UNAVAILABLE",
                    "http.error.COGNITION_BRIDGE_UNAVAILABLE",
                )
                .with_field("reason", Value::String(other.to_string())),
            })?;
        let snapshot = s.acal_monitor.snapshot();
        #[cfg(feature = "cognition-full")]
        record_acal_telemetry(
            &snapshot,
            eval.acal_evaluation.as_ref(),
            Some(eval.acal_monitoring.derived_noise_level),
            Some(eval.acal_monitoring.tau_label.as_str()),
        );
        #[cfg(not(feature = "cognition-full"))]
        record_acal_telemetry(
            &snapshot,
            eval.acal_evaluation.as_ref(),
            snapshot.last_derived_noise_level,
            snapshot.last_tau_label.as_deref(),
        );

        // Fronteira estrita de escopo e atestação: telemetria observacional sem escopo
        // `evidence:write` e sem `SignedHostTelemetryBundle` válido jamais persiste recibo
        // epistêmico nem origina evidência `CONFIRMADO` (fail-closed -> `HOLD`).
        auth.require_evidence_write_scope(EvidenceWriteScope::SignedEvidenceWrite, locale)?;

        let Some(attestation) = work.telemetry_attestation.as_ref() else {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "TELEMETRY_ATTESTATION_REQUIRED",
                "http.error.TELEMETRY_ATTESTATION_REQUIRED",
            )
            .with_field("tau_status", Value::String("HOLD".into()))
            .with_field("authority", Value::String("observational_only".into()))
            .with_field("epistemic_receipt_committed", Value::Bool(false)));
        };
        let Some(verifying_key) = s.telemetry_verifying_key.as_ref() else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "FORMAL_VERIFIER_UNAVAILABLE",
                "http.error.FORMAL_VERIFIER_UNAVAILABLE",
            )
            .with_field("tau_status", Value::String("HOLD".into()))
            .with_field("authority", Value::String("observational_only".into()))
            .with_field("epistemic_receipt_committed", Value::Bool(false)));
        };
        let verified_metrics = attestation
            .verify_and_extract(verifying_key, work.intent.digest())
            .map_err(|err| {
                HttpApiError::new(
                    StatusCode::FORBIDDEN,
                    locale,
                    "FORMAL_VERIFICATION_REJECTED",
                    "http.error.FORMAL_VERIFICATION_REJECTED",
                )
                .with_field("reason", Value::String(err.to_string()))
                .with_field("tau_status", Value::String("HOLD".into()))
                .with_field("authority", Value::String("observational_only".into()))
                .with_field("epistemic_receipt_committed", Value::Bool(false))
            })?;

        let input_evidence_hash = persist_work_input_envelope_if_present(
            &*s.store,
            work.intent.digest(),
            tau_epistemic_label,
            adapter_manifest_id.as_deref(),
            s.policy.policy_digest,
            locale,
        )
        .await?;
        let override_worker_record = if let Some(input_hash) = input_evidence_hash {
            let mut record = work.worker_record.unwrap_or_else(|| eval.record.clone());
            if !record.evidence_refs.contains(&input_hash) {
                record.evidence_refs.push(input_hash);
            }
            Some(record)
        } else {
            work.worker_record
        };

        let committed = persist_cognitive_acal_and_commit_work(
            &s.runtime,
            &*s.store,
            &work.intent,
            &s.policy,
            &eval,
            override_worker_record,
            Some(&verified_metrics),
        )
        .await
        .map_err(|e| match e {
            WorkCommitError::Rejected(_) => HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "AUTHORIZATION_REJECTED",
                "http.error.AUTHORIZATION_REJECTED",
            ),
            WorkCommitError::Storage(_) => HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_COMMIT_FAILED",
                "http.error.EVIDENCE_COMMIT_FAILED",
            ),
        })?;
        let obs_payload = json!({
            "acal_evaluation": eval.acal_evaluation,
            "acal_snapshot": snapshot,
            "acal_summary": committed.acal_summary,
            "acal_record_hash": committed.acal_record_hash.to_hex(),
        });
        let mut response = json!({
            "record_hash": committed.work_authorization_hash.to_hex(),
            "intent_digest": work.intent.digest().to_hex(),
            "worker_digest": committed.worker_record.digest().to_hex(),
            "acal_record_hash": committed.acal_record_hash.to_hex(),
        });
        if let Some(obj) = response.as_object_mut() {
            if let Some(eval_val) = obs_payload.get("acal_evaluation") {
                obj.insert("acal_evaluation".into(), eval_val.clone());
            }
            if let Some(snap_val) = obs_payload.get("acal_snapshot") {
                obj.insert("acal_snapshot".into(), snap_val.clone());
            }
            if let Some(summary_val) = obs_payload.get("acal_summary") {
                obj.insert("acal_summary".into(), summary_val.clone());
            }
        }
        attach_work_input_metadata(
            &mut response,
            input_evidence_hash,
            tau_epistemic_label,
            adapter_manifest_id.as_deref(),
        );
        return Ok(response);
    }

    let mut worker_record = work.worker_record.ok_or_else(|| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "MISSING_WORKER_OR_TELEMETRY",
            "http.error.MISSING_WORKER_OR_TELEMETRY",
        )
    })?;

    let input_evidence_hash = persist_work_input_envelope_if_present(
        &*s.store,
        work.intent.digest(),
        tau_epistemic_label,
        adapter_manifest_id.as_deref(),
        s.policy.policy_digest,
        locale,
    )
    .await?;
    if let Some(input_hash) = input_evidence_hash {
        if !worker_record.evidence_refs.contains(&input_hash) {
            worker_record.evidence_refs.push(input_hash);
        }
    }

    let receipt = s
        .runtime
        .commit_proposed_work(&*s.store, &work.intent, &worker_record, &s.policy)
        .await
        .map_err(|e| match e {
            WorkCommitError::Rejected(_) => HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "AUTHORIZATION_REJECTED",
                "http.error.AUTHORIZATION_REJECTED",
            ),
            WorkCommitError::Storage(_) => HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_COMMIT_FAILED",
                "http.error.EVIDENCE_COMMIT_FAILED",
            ),
        })?;
    let mut response = json!({
        "record_hash": receipt.to_hex(),
        "intent_digest": work.intent.digest().to_hex(),
        "worker_digest": worker_record.digest().to_hex()
    });
    attach_work_input_metadata(
        &mut response,
        input_evidence_hash,
        tau_epistemic_label,
        adapter_manifest_id.as_deref(),
    );
    Ok(response)
}

async fn acal_snapshot_handler(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(crate::http_auth::SCOPE_ACAL_READ, locale)?;
    let snapshot = s.acal_snapshot();
    record_acal_ablation_flags(&snapshot);
    Ok(Json(json!(snapshot)))
}

async fn commit(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(work): Json<ProposedWork>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, locale)?;
    let response = commit_proposed_work_inner(&s, &headers, &auth, locale, work).await?;
    Ok(Json(response))
}

/// Payload simplificado enviado pelo adaptador de borda (`arkhe-cli-tui`) para `POST /v1/work/simple`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimpleWorkRequest {
    pub prompt: String,
    pub capability: String,
    #[serde(default)]
    pub trust_anchor: Option<String>,
    #[serde(default)]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default)]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default)]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default)]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default)]
    pub human_review: Option<HumanReviewEvidence>,
    #[serde(default)]
    pub phi_c: Option<f64>,
    #[serde(default)]
    pub declared_effect: Option<String>,
    #[serde(default)]
    pub tau_epistemic_label: Option<arkhe_runtime_client::TauEpistemicLabel>,
    #[serde(default)]
    pub adapter_manifest_id: Option<String>,
    #[serde(default)]
    pub context_refs: Vec<Digest32>,
}

/// Traduz um `SimpleWorkRequest` em `ProposedWork` canônico sem pular verificação formal ou contenção.
pub fn build_proposed_work_from_simple(
    req: SimpleWorkRequest,
    actor: &str,
    now: i64,
) -> Result<ProposedWork, &'static str> {
    let prompt = req.prompt.trim();
    if prompt.is_empty() {
        return Err("prompt must not be empty");
    }
    let capability = req.capability.trim();
    if capability.is_empty() {
        return Err("capability must not be empty");
    }

    // Mapeia capacidades conhecidas; o padrão é protegido (`Publish`) para nunca pular
    // verificação formal nem contenção.
    let intent_type = match capability.to_ascii_lowercase().as_str() {
        "publish" | "text_generation" | "infer" | "inference" => WorkIntentType::Publish,
        "implement" | "code_generation" => WorkIntentType::Implement,
        "release_software" => WorkIntentType::ReleaseSoftware,
        "triage_report" => WorkIntentType::TriageReport,
        "approve_expense" => WorkIntentType::ApproveExpense,
        "sign_contract" => WorkIntentType::SignContract,
        _ => WorkIntentType::Publish,
    };

    let target_seed = req
        .trust_anchor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(capability);
    let target = Digest32::blake3(b"AKG:SIMPLE_WORK:TARGET:v1\0", target_seed.as_bytes());
    let parameters_digest = Digest32::blake3(
        b"AKG:SIMPLE_WORK:PARAMS:v1\0",
        format!("{capability}:{prompt}").as_bytes(),
    );
    let req_seed = format!("{actor}:{capability}:{prompt}:{now}");
    let declared_effect = req
        .declared_effect
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let context_cap = usize::from(req.phi_c.is_some()) + usize::from(declared_effect.is_some());
    let mut intent = WorkIntent {
        requested_by: actor.to_string(),
        intent_type,
        target,
        parameters_digest,
        context: Vec::with_capacity(context_cap),
        context_refs: req.context_refs,
        request_identity: RequestIdentity::new(req_seed.as_bytes()),
        claimed_created_at: now,
    };
    match (req.phi_c, declared_effect) {
        (Some(phi_c), Some(effect)) => {
            arkhe_kernel::attach_constitutional_signals(&mut intent, phi_c, effect);
        }
        (Some(phi_c), None) => {
            intent.context.push(arkhe_kernel::phi_c_signal_entry(phi_c));
        }
        (None, Some(effect)) => {
            intent
                .context
                .push(arkhe_kernel::constitution_effect_signal_entry(effect));
        }
        (None, None) => {}
    }

    Ok(ProposedWork {
        intent,
        worker_record: req.worker_record,
        telemetry: req.telemetry,
        telemetry_attestation: req.telemetry_attestation,
        review_decision: req.review_decision,
        human_review: req.human_review,
        required_channels: Vec::new(),
        payload: None,
        closed_mandate_hex: None,
        authenticated_nonce_hex: None,
        tau_epistemic_label: req.tau_epistemic_label,
        adapter_manifest_id: req.adapter_manifest_id,
        agi_protocol_envelope: None,
    })
}

async fn commit_simple(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<SimpleWorkRequest>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, locale)?;
    let now = current_unix_secs(locale)?;
    let input_tokens = (req.prompt.chars().count() / 4).max(1);

    let proposed = build_proposed_work_from_simple(req, &auth.actor, now).map_err(|reason| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_SIMPLE_WORK",
            "http.error.MISSING_WORKER_OR_TELEMETRY",
        )
        .with_field("reason", Value::String(reason.to_string()))
    })?;

    let mut response = commit_proposed_work_inner(&s, &headers, &auth, locale, proposed).await?;
    if let Some(obj) = response.as_object_mut() {
        let verdict = obj
            .get("formal_verdict")
            .and_then(Value::as_str)
            .unwrap_or("OK")
            .to_string();
        obj.entry("output")
            .or_insert_with(|| Value::String(verdict));
        obj.entry("model_id")
            .or_insert_with(|| Value::String("arkhe-runtime".into()));
        obj.entry("cost").or_insert_with(|| json!(0.0));
        obj.entry("input_tokens")
            .or_insert_with(|| json!(input_tokens));
        obj.entry("output_tokens").or_insert_with(|| json!(0));
    }
    Ok(Json(response))
}

/// Aceita um digest no formato nativo `Digest32` (array de 32 bytes) ou string hexadecimal de 64 caracteres
/// (formato emitido por `arkhe-rsi-jax/arkhe_chain_handoff.py`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum HexOrDigest32 {
    Digest(Digest32),
    Hex(String),
}

impl HexOrDigest32 {
    pub fn try_into_digest32(self) -> Result<Digest32, &'static str> {
        match self {
            Self::Digest(d) => Ok(d),
            Self::Hex(s) => {
                let bytes = hex::decode(s.trim()).map_err(|_| "invalid hex digest")?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| "hex digest must decode to 32 bytes")?;
                Ok(Digest32(arr))
            }
        }
    }
}

/// DTO de borda para `WorkerExecutionRecord` aceitando digests hexadecimais ou `Digest32`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CognitionHandoffRecordDto {
    #[serde(default)]
    pub classification: Option<arkhe_core::worker::ClassificationBinding>,
    #[serde(default)]
    pub operation: Option<CognitiveOperation>,
    pub module_id: String,
    pub module_version: String,
    pub input_digest: HexOrDigest32,
    pub output_digest: HexOrDigest32,
    pub evidence_refs: Vec<HexOrDigest32>,
    #[serde(default)]
    pub confidence_bps: Option<u16>,
    #[serde(default)]
    pub uncertainty_note: Option<String>,
    pub execution_id: String,
}

impl CognitionHandoffRecordDto {
    pub fn try_into_record(self) -> Result<WorkerExecutionRecord, &'static str> {
        let input_digest = self.input_digest.try_into_digest32()?;
        let output_digest = self.output_digest.try_into_digest32()?;
        let mut evidence_refs = Vec::with_capacity(self.evidence_refs.len());
        for r in self.evidence_refs {
            evidence_refs.push(r.try_into_digest32()?);
        }
        let rec = WorkerExecutionRecord {
            classification: self.classification,
            operation: self.operation,
            module_id: self.module_id,
            module_version: self.module_version,
            input_digest,
            output_digest,
            evidence_refs,
            confidence_bps: self.confidence_bps,
            uncertainty_note: self.uncertainty_note,
            execution_id: self.execution_id,
            formal_invariant_proof: None,
        };
        validate_handoff_record(&rec)?;
        Ok(rec)
    }
}

/// Envelope opcional para ingestão assíncrona de registros RSI via `POST /v1/cognition/handoff`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CognitionHandoffEnvelope {
    pub worker_record: CognitionHandoffRecordDto,
    #[serde(default)]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default)]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default)]
    pub human_review: Option<HumanReviewEvidence>,
}

/// Aceita um `WorkerExecutionRecord` direto (exportado por `arkhe_chain_handoff.py`) ou um envelope estendido.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum CognitionHandoffInput {
    Envelope(Box<CognitionHandoffEnvelope>),
    Record(CognitionHandoffRecordDto),
}

/// Valida o contrato de `WorkerExecutionRecord` compatível com `validate_worker_execution_record`.
pub fn validate_handoff_record(record: &WorkerExecutionRecord) -> Result<(), &'static str> {
    if record.module_id.trim().is_empty() {
        return Err("module_id must not be empty");
    }
    if record.module_version.trim().is_empty() {
        return Err("module_version must not be empty");
    }
    if record.execution_id.trim().is_empty() {
        return Err("execution_id must not be empty");
    }
    if record.evidence_refs.len() < 2 {
        return Err("evidence_refs must contain at least [evaluation_ref, rollback_ref]");
    }
    if record.confidence_bps.is_some_and(|bps| bps > 10_000) {
        return Err("confidence_bps exceeds 10000");
    }
    Ok(())
}

async fn evaluate_unattested_handoff<C: arkhe_core::evidence::EvidenceCommitter + ?Sized>(
    runtime: &Runtime<RuntimePolicyResolver>,
    store: &C,
    policy: &PolicyBinding,
    handoff_intent: &WorkIntent,
    record: &WorkerExecutionRecord,
    worker_digest: Digest32,
    locale: Locale,
) -> Result<(String, String), ApiError> {
    let review_record = WorkerExecutionRecord {
        classification: record.classification,
        operation: record.operation.or(Some(CognitiveOperation::Analyze)),
        module_id: record.module_id.clone(),
        module_version: record.module_version.clone(),
        input_digest: record.input_digest,
        output_digest: record.output_digest,
        evidence_refs: record.evidence_refs.clone(),
        confidence_bps: record.confidence_bps,
        uncertainty_note: record.uncertainty_note.clone(),
        execution_id: record.execution_id.clone(),
        formal_invariant_proof: None,
    };
    let decision = runtime.authorize_proposed_work(handoff_intent, &review_record, policy);
    match decision {
        AuthorizationDecision::Allow { authorization_ref } => {
            store
                .append_verified(EvidenceEnvelope {
                    record_hash: authorization_ref,
                    kind: KIND_WORK_AUTHORIZATION.into(),
                    subject: handoff_intent.digest(),
                    payload_digest: worker_digest,
                    policy_digest: Some(policy.policy_digest),
                    causal_parents: vec![worker_digest],
                })
                .await
                .map_err(|_| {
                    HttpApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "EVIDENCE_COMMIT_FAILED",
                        "http.error.EVIDENCE_COMMIT_FAILED",
                    )
                })?;
            Ok((authorization_ref.to_hex(), "admitted".to_string()))
        }
        AuthorizationDecision::Reject { reason } => {
            let denial_hash = Digest32::blake3(
                b"AKG:RUNTIME:HANDOFF_CONTAINMENT:v1\0",
                format!("{}:{reason}", worker_digest.to_hex()).as_bytes(),
            );
            store
                .append_verified(EvidenceEnvelope {
                    record_hash: denial_hash,
                    kind: "containment-denial".into(),
                    subject: handoff_intent.digest(),
                    payload_digest: worker_digest,
                    policy_digest: Some(policy.policy_digest),
                    causal_parents: vec![worker_digest],
                })
                .await
                .map_err(|_| {
                    HttpApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "EVIDENCE_COMMIT_FAILED",
                        "http.error.EVIDENCE_COMMIT_FAILED",
                    )
                })?;
            Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "CONTAINMENT_QUARANTINED",
                "http.error.AUTHORIZATION_REJECTED",
            )
            .with_field("reason", Value::String(reason))
            .with_field("denial_envelope_hash", Value::String(denial_hash.to_hex()))
            .with_field("record_hash", Value::String(worker_digest.to_hex())))
        }
    }
}

async fn cognition_handoff(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(input): Json<CognitionHandoffInput>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, locale)?;
    let now = current_unix_secs(locale)?;

    let (record_dto, telemetry_attestation, review_decision, human_review) = match input {
        CognitionHandoffInput::Envelope(env) => (
            env.worker_record,
            env.telemetry_attestation,
            env.review_decision,
            env.human_review,
        ),
        CognitionHandoffInput::Record(rec) => (rec, None, None, None),
    };

    let record = record_dto.try_into_record().map_err(|reason| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_WORKER_EXECUTION_RECORD",
            "http.error.MISSING_WORKER_OR_TELEMETRY",
        )
        .with_field("reason", Value::String(reason.to_string()))
    })?;

    let worker_digest = record.digest();
    let handoff_intent = WorkIntent {
        requested_by: auth.actor.clone(),
        intent_type: WorkIntentType::Publish,
        target: record.output_digest,
        parameters_digest: record.output_digest,
        context: vec![],
        context_refs: record.evidence_refs.clone(),
        request_identity: RequestIdentity::new(record.execution_id.as_bytes()),
        claimed_created_at: now,
    };

    // 1. Persiste o envelope causal da proposta cognitiva no PgWormGraph.
    let cognitive_envelope = EvidenceEnvelope {
        record_hash: worker_digest,
        kind: KIND_COGNITIVE_PROPOSAL.into(),
        subject: record.input_digest,
        payload_digest: record.output_digest,
        policy_digest: Some(s.policy.policy_digest),
        causal_parents: record.evidence_refs.clone(),
    };
    s.store
        .append_verified(cognitive_envelope)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_COMMIT_FAILED",
                "http.error.EVIDENCE_COMMIT_FAILED",
            )
        })?;

    let mut causal_envelopes = vec![worker_digest.to_hex()];
    let mut formal_verdict_str: Option<String> = None;
    let mut formal_verdict_hash: Option<Digest32> = None;
    let containment_status: String;
    let containment_decision: &'static str;
    let mut authorization_hash: Option<String> = None;

    // 2. Quando a atestação assinada de telemetria está presente, executa verificação formal
    // e contenção, persistindo os envelopes causais vinculados no PgWormGraph.
    if let Some(attestation) = telemetry_attestation.as_ref() {
        let Some(verifying_key) = s.telemetry_verifying_key.as_ref() else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "FORMAL_VERIFIER_UNAVAILABLE",
                "http.error.FORMAL_VERIFIER_UNAVAILABLE",
            ));
        };
        let verified_metrics = attestation
            .verify_and_extract(verifying_key, handoff_intent.digest())
            .map_err(|err| {
                HttpApiError::new(
                    StatusCode::FORBIDDEN,
                    locale,
                    "FORMAL_VERIFICATION_REJECTED",
                    "http.error.FORMAL_VERIFICATION_REJECTED",
                )
                .with_field("reason", Value::String(err.to_string()))
            })?;
        let Some(verifier) = &s.formal_verifier else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "FORMAL_VERIFIER_UNAVAILABLE",
                "http.error.FORMAL_VERIFIER_UNAVAILABLE",
            ));
        };
        let verdict = verifier
            .verify_authorization(&verified_metrics)
            .map_err(|_| {
                HttpApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "FORMAL_VERIFIER_UNAVAILABLE",
                    "http.error.FORMAL_VERIFIER_UNAVAILABLE",
                )
            })?;
        let state: AgiStateMetrics = verified_metrics.transition.next.into();
        let formal_record = FormalVerdictRecord {
            intent_digest: handoff_intent.digest(),
            proposal_digest: worker_digest,
            state,
            verdict,
        };
        let f_hash = formal_record.digest();
        s.store
            .append_verified(EvidenceEnvelope {
                record_hash: f_hash,
                kind: KIND_FORMAL_VERDICT.into(),
                subject: handoff_intent.digest(),
                payload_digest: f_hash,
                policy_digest: Some(s.policy.policy_digest),
                causal_parents: vec![worker_digest],
            })
            .await
            .map_err(|_| {
                HttpApiError::new(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "MISSING_WORKER_OR_TELEMETRY",
                    "http.error.MISSING_WORKER_OR_TELEMETRY",
                )
            })?;
        causal_envelopes.push(f_hash.to_hex());
        formal_verdict_hash = Some(f_hash);
        formal_verdict_str = Some(verdict.to_string());

        if !verdict.is_ok() {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "FORMAL_VERIFICATION_REJECTED",
                "http.error.FORMAL_VERIFICATION_REJECTED",
            )
            .with_field("formal_verdict", Value::String(verdict.to_string()))
            .with_field("formal_verdict_hash", Value::String(f_hash.to_hex())));
        }

        match s
            .runtime
            .authorize_protected_work(
                s.store.as_ref(),
                &handoff_intent,
                &record,
                &s.policy,
                review_decision.as_ref(),
                human_review.as_ref(),
                now,
                &verified_metrics,
            )
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => {
                s.store
                    .append_verified(EvidenceEnvelope {
                        record_hash: authorization_ref,
                        kind: KIND_WORK_AUTHORIZATION.into(),
                        subject: handoff_intent.digest(),
                        payload_digest: worker_digest,
                        policy_digest: Some(s.policy.policy_digest),
                        causal_parents: vec![f_hash, worker_digest],
                    })
                    .await
                    .map_err(|_| {
                        HttpApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "EVIDENCE_COMMIT_FAILED",
                            "http.error.EVIDENCE_COMMIT_FAILED",
                        )
                    })?;
                causal_envelopes.push(authorization_ref.to_hex());
                authorization_hash = Some(authorization_ref.to_hex());
                containment_status = "authorized".to_string();
                containment_decision = "ALLOW";
            }
            AuthorizationDecision::Reject { reason } => {
                let denial_hash = Digest32::blake3(
                    b"AKG:RUNTIME:CONTAINMENT_DENIAL:v1\0",
                    format!(
                        "{}:{}:{}",
                        handoff_intent.digest().to_hex(),
                        f_hash.to_hex(),
                        reason
                    )
                    .as_bytes(),
                );
                let _ = s
                    .store
                    .append_verified(EvidenceEnvelope {
                        record_hash: denial_hash,
                        kind: "containment-denial".into(),
                        subject: handoff_intent.digest(),
                        payload_digest: worker_digest,
                        policy_digest: Some(s.policy.policy_digest),
                        causal_parents: vec![f_hash, worker_digest],
                    })
                    .await;
                return Err(HttpApiError::new(
                    StatusCode::FORBIDDEN,
                    locale,
                    "AUTHORIZATION_REJECTED",
                    "http.error.AUTHORIZATION_REJECTED",
                )
                .with_field("reason", Value::String(reason))
                .with_field("denial_envelope_hash", Value::String(denial_hash.to_hex())));
            }
        }
    } else {
        // Sem atestação de telemetria assinada: registra decisão de contenção consultiva
        // sem conceder execução automática (fail-closed).
        let (envelope_hash_hex, status_label) = evaluate_unattested_handoff(
            &s.runtime,
            s.store.as_ref(),
            &s.policy,
            &handoff_intent,
            &record,
            worker_digest,
            locale,
        )
        .await?;
        causal_envelopes.push(envelope_hash_hex);
        containment_status = status_label;
        containment_decision = "ALLOW";
    }

    let mut response = json!({
        "status": containment_status,
        "containment_decision": containment_decision,
        "record_hash": worker_digest.to_hex(),
        "worker_digest": worker_digest.to_hex(),
        "execution_id": record.execution_id,
        "intent_digest": handoff_intent.digest().to_hex(),
        "causal_envelopes": causal_envelopes,
    });
    if let Some(obj) = response.as_object_mut() {
        if let Some(v) = formal_verdict_str {
            obj.insert("formal_verdict".into(), Value::String(v));
        }
        if let Some(h) = formal_verdict_hash {
            obj.insert("formal_verdict_hash".into(), Value::String(h.to_hex()));
        }
        if let Some(a) = authorization_hash {
            obj.insert("authorization_hash".into(), Value::String(a));
        }
    }
    Ok(Json(response))
}

async fn dispatch_status(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Path(op_hex): Path<String>,
) -> Result<Json<DispatchStatusView>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ, locale)?;
    let op_id = digest(&op_hex, locale)?;
    let Some((_, queue)) = s.dispatch.as_ref().and_then(|d| d.async_queue()) else {
        return Err(HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_QUEUE_UNAVAILABLE",
            "http.error.DISPATCH_QUEUE_UNAVAILABLE",
        ));
    };
    queue
        .status(&auth.actor, op_id)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_QUEUE_UNAVAILABLE",
                "http.error.DISPATCH_QUEUE_UNAVAILABLE",
            )
        })?
        .map(Json)
        .ok_or_else(|| {
            HttpApiError::new(
                StatusCode::NOT_FOUND,
                locale,
                "DISPATCH_NOT_FOUND",
                "http.error.DISPATCH_NOT_FOUND",
            )
        })
}

async fn read(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> Result<Response, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ, locale)?;
    let envelope = s
        .store
        .get(digest(&hash, locale)?)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_STORE_UNAVAILABLE",
                "http.error.EVIDENCE_STORE_UNAVAILABLE",
            )
        })?
        .ok_or_else(|| {
            HttpApiError::new(
                StatusCode::NOT_FOUND,
                locale,
                "EVIDENCE_NOT_FOUND",
                "http.error.EVIDENCE_NOT_FOUND",
            )
        })?;
    http_routes::conditional_json_response(
        &headers,
        None,
        http_routes::CACHE_CONTROL_IMMUTABLE,
        &envelope,
    )
    .map_err(|_| {
        HttpApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "EVIDENCE_SERIALIZATION_FAILED",
            "http.error.EVIDENCE_STORE_UNAVAILABLE",
        )
    })
}

async fn object(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Path((kind, hash)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ, locale)?;
    if !matches!(
        kind.as_str(),
        "WorkIntent"
            | "WorkerExecutionRecord"
            | "CalibrationPrediction"
            | "CalibrationOutcome"
            | "CalibrationReport"
    ) {
        return Err(HttpApiError::new(
            StatusCode::NOT_FOUND,
            locale,
            "OBJECT_TYPE_NOT_FOUND",
            "http.error.OBJECT_TYPE_NOT_FOUND",
        ));
    }
    let bytes = s
        .store
        .canonical_object(&kind, digest(&hash, locale)?)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_STORE_UNAVAILABLE",
                "http.error.EVIDENCE_STORE_UNAVAILABLE",
            )
        })?
        .ok_or_else(|| {
            HttpApiError::new(
                StatusCode::NOT_FOUND,
                locale,
                "OBJECT_NOT_FOUND",
                "http.error.OBJECT_NOT_FOUND",
            )
        })?;
    let etag = http_routes::strong_etag_from_bytes(&bytes);
    Ok(http_routes::conditional_response(
        &headers,
        &etag,
        http_routes::CACHE_CONTROL_IMMUTABLE,
        "application/octet-stream",
        bytes,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedWorkPayload {
    pub protocol_version: String,
    pub requested_by: String,
    pub intent_type: String,
    pub target_digest_hex: String,
    pub parameters_digest_hex: String,
    #[serde(default)]
    pub context_refs_hex: Vec<String>,
    pub request_identity_hex: String,
    pub claimed_created_at: i64,
    pub prompt: String,
    pub canonical_digest_hex: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
    #[serde(default)]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default)]
    pub telemetry: Option<arkhe_runtime_client::TelemetryInput>,
    #[serde(default)]
    pub telemetry_attestation: Option<arkhe_runtime_client::SignedHostTelemetryBundle>,
    #[serde(default)]
    pub phi_c: Option<f64>,
    #[serde(default)]
    pub declared_effect: Option<String>,
}

async fn federated_work(
    State(s): State<Arc<LiveState>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(payload): Json<FederatedWorkPayload>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    auth.require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, locale)?;
    if payload.requested_by != auth.actor {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "ACTOR_MISMATCH",
            "http.error.ACTOR_MISMATCH",
        ));
    }
    let Some(coordinator) = &s.federation else {
        // Quando a federação gRPC remota não está configurada, encaminha a intenção
        // federada pelo mesmo pipeline canônico local `Runtime::execute_governed_agi_pipeline`.
        let Some(attestation) = payload.telemetry_attestation.map(to_lean_telemetry_bundle) else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "FEDERATION_NOT_CONFIGURED",
                "http.error.EVIDENCE_STORE_UNAVAILABLE",
            ));
        };
        let target = digest(&payload.target_digest_hex, locale)?;
        let parameters_digest = digest(&payload.parameters_digest_hex, locale)?;
        let request_identity = RequestIdentity(digest(&payload.request_identity_hex, locale)?);
        let mut context_refs = Vec::with_capacity(payload.context_refs_hex.len());
        for h in &payload.context_refs_hex {
            context_refs.push(digest(h, locale)?);
        }
        let intent_type = arkhe_runtime_client::map_capability_to_intent_type(&payload.intent_type);
        let declared_effect = payload
            .declared_effect
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let context_cap =
            usize::from(payload.phi_c.is_some()) + usize::from(declared_effect.is_some());
        let mut intent = WorkIntent {
            requested_by: payload.requested_by,
            intent_type,
            target,
            parameters_digest,
            context: Vec::with_capacity(context_cap),
            context_refs,
            request_identity,
            claimed_created_at: payload.claimed_created_at,
        };
        match (payload.phi_c, declared_effect) {
            (Some(phi_c), Some(effect)) => {
                arkhe_kernel::attach_constitutional_signals(&mut intent, phi_c, effect);
            }
            (Some(phi_c), None) => {
                intent.context.push(arkhe_kernel::phi_c_signal_entry(phi_c));
            }
            (None, Some(effect)) => {
                intent
                    .context
                    .push(arkhe_kernel::constitution_effect_signal_entry(effect));
            }
            (None, None) => {}
        }
        let admitted_analysis = payload.worker_record.unwrap_or_else(|| {
            let output_digest =
                Digest32::blake3(b"AKG:FEDERATED:PROPOSAL:v1\0", payload.prompt.as_bytes());
            WorkerExecutionRecord {
                classification: None,
                operation: Some(CognitiveOperation::Analyze),
                module_id: "arkhe-federated-canonical".into(),
                module_version: env!("CARGO_PKG_VERSION").into(),
                input_digest: intent.digest(),
                output_digest,
                evidence_refs: Vec::new(),
                confidence_bps: None,
                uncertainty_note: Some("proposta federada roteada pelo pipeline canônico".into()),
                execution_id: format!("federated:{}", output_digest.to_hex()),
                formal_invariant_proof: None,
            }
        });
        let telemetry = payload
            .telemetry
            .map(to_bridge_telemetry)
            .unwrap_or_else(
                || to_bridge_telemetry(arkhe_runtime_client::TelemetryInput::default()),
            );
        return execute_protected_via_canonical_pipeline(
            &s,
            locale,
            &intent,
            &admitted_analysis,
            telemetry,
            &attestation,
            None,
            None,
        )
        .await;
    };
    let Some(attestation) = payload.telemetry_attestation.map(to_lean_telemetry_bundle) else {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "TELEMETRY_ATTESTATION_REQUIRED",
            "http.error.TELEMETRY_ATTESTATION_REQUIRED",
        ));
    };
    let decode_hex = |v: &str| {
        hex::decode(v).map_err(|_| {
            HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "INVALID_DIGEST",
                "http.error.INVALID_DIGEST",
            )
        })
    };
    let mut context_refs = Vec::with_capacity(payload.context_refs_hex.len());
    for h in &payload.context_refs_hex {
        context_refs.push(decode_hex(h)?);
    }
    let proto_intent = arkhe_federation_proto::WorkIntent {
        protocol_version: payload.protocol_version,
        requested_by: payload.requested_by,
        intent_type: payload.intent_type,
        target_digest: decode_hex(&payload.target_digest_hex)?,
        parameters_digest: decode_hex(&payload.parameters_digest_hex)?,
        context_refs,
        request_identity: decode_hex(&payload.request_identity_hex)?,
        claimed_created_at: payload.claimed_created_at,
        prompt: payload.prompt,
        canonical_digest: decode_hex(&payload.canonical_digest_hex)?,
        signer_public_key: decode_hex(&payload.signer_public_key_hex)?,
        signature: decode_hex(&payload.signature_hex)?,
        logical_clock: Some(arkhe_federation_proto::LogicalClock {
            lamport: 1,
            vector: vec![arkhe_federation_proto::VectorClockEntry {
                node_id: "http-gateway".to_string(),
                counter: 1,
            }],
        }),
        phi_c: payload.phi_c,
        declared_effect: payload.declared_effect,
    };
    let (_, executor, _) = s.require_sync_dispatch(locale)?;
    let Some(telemetry_verifying_key) = s.telemetry_verifying_key.as_ref() else {
        return Err(HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "FORMAL_VERIFIER_UNAVAILABLE",
            "http.error.FORMAL_VERIFIER_UNAVAILABLE",
        ));
    };
    let outcome = coordinator
        .execute_federated_work(
            &s.runtime.gate,
            s.store.as_ref(),
            executor,
            &s.policy,
            proto_intent,
            &attestation,
            telemetry_verifying_key,
        )
        .await
        .map_err(|err| {
            use crate::federation::FederationError;
            let status = match err {
                FederationError::ProtocolVersionMismatch { .. }
                | FederationError::ContractRejected { .. }
                | FederationError::InvalidConfig(_) => StatusCode::BAD_REQUEST,
                FederationError::FormalVerdictRejected { .. }
                | FederationError::ContainmentRejected(_)
                | FederationError::AcalEpistemicViolation { .. }
                | FederationError::EmergentInvariantViolated { .. } => StatusCode::FORBIDDEN,
                FederationError::NetworkQuarantined { .. }
                | FederationError::QuorumNotMet { .. }
                | FederationError::ServiceUnavailable { .. }
                | FederationError::EvidenceCommitFailed(_)
                | FederationError::AuditSinkFailed(_)
                | FederationError::ExecutionFailed(_)
                | FederationError::ReceiptVerificationFailed(_)
                | FederationError::SeamS7PublicationFailed { .. }
                | FederationError::SeamS7RevocationFailed { .. }
                | FederationError::SeamS7CompensationFailed { .. }
                | FederationError::SeamS7RevocationSlaExceeded { .. }
                | FederationError::FleetOodReportFailed { .. } => StatusCode::SERVICE_UNAVAILABLE,
            };
            HttpApiError::new(
                status,
                locale,
                err.error_code(),
                "http.error.AUTHORIZATION_REJECTED",
            )
        })?;

    Ok(Json(json!({
        "status": "EXECUTED",
        "latency_ms": outcome.latency_ms,
        "intent_digest": hex::encode(outcome.verified.intent_digest),
        "proposal_digest": hex::encode(outcome.verified.proposal_digest),
        "verdict_digest": hex::encode(outcome.verified.verdict_digest),
        "evidence_digest": hex::encode(outcome.verified.evidence_digest),
        "receipt_digest": hex::encode(outcome.verified.receipt_digest),
        "evidence_anchor_digest": outcome.evidence_anchor_digest.map(hex::encode),
        "bundle": outcome.bundle,
    })))
}

struct CompositePostCrashReconciliationSource {
    sources: Vec<Arc<dyn PostCrashReconciliationSource>>,
}

#[async_trait::async_trait]
impl PostCrashReconciliationSource for CompositePostCrashReconciliationSource {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        let mut total = 0usize;
        for source in &self.sources {
            total = total.saturating_add(source.pending_reconciliation_count().await?);
        }
        Ok(total)
    }
}

pub fn build_router(state: Arc<LiveState>) -> Router {
    let health_store = state.store.clone();
    let slo_guard = Arc::new(SloEnvelopeGuard::new(SloEnvelopeConfig::from_env()));
    let health_registry = Arc::new(
        arkhe_health::HealthRegistry::new("arkhe-runtime")
            .with_check(arkhe_health::AsyncHealthCheck::new(
                "evidence_store",
                move || {
                    let store = Arc::clone(&health_store);
                    async move {
                        arkhe_health::ComponentStatus::from_ready(store.health().await.is_ok())
                    }
                },
            ))
            .with_check(slo_envelope_health_check(Arc::clone(&slo_guard))),
    );
    let mut reconciliation_sources: Vec<Arc<dyn PostCrashReconciliationSource>> = Vec::new();
    if let Some(pipeline) = state.dispatch.as_ref() {
        reconciliation_sources.push(Arc::clone(pipeline) as Arc<dyn PostCrashReconciliationSource>);
    }
    if let Some(federation) = state.federation.as_ref() {
        reconciliation_sources
            .push(Arc::clone(federation) as Arc<dyn PostCrashReconciliationSource>);
    }
    let reconciliation_barrier = if reconciliation_sources.is_empty() {
        Arc::new(PostCrashReconciliationBarrier::no_dispatch_pipeline())
    } else {
        Arc::new(PostCrashReconciliationBarrier::new(Arc::new(
            CompositePostCrashReconciliationSource {
                sources: reconciliation_sources,
            },
        )))
    };
    let readiness_gate = Arc::new(RuntimeReadinessGate::new(
        health_registry,
        reconciliation_barrier,
    ));
    build_router_with_readiness_and_slo_guard(state, readiness_gate, slo_guard)
}

/// Constrói o router completo do `arkhe-runtime` com um [`RuntimeReadinessGate`]
/// explícito para `/healthz` e `/readyz`.
pub fn build_router_with_readiness(
    state: Arc<LiveState>,
    readiness_gate: Arc<RuntimeReadinessGate>,
) -> Router {
    build_router_with_readiness_and_slo_guard(
        state,
        readiness_gate,
        Arc::new(SloEnvelopeGuard::new(SloEnvelopeConfig::from_env())),
    )
}

/// Constrói o router completo do `arkhe-runtime` com [`RuntimeReadinessGate`]
/// e [`SloEnvelopeGuard`] explícitos.
pub fn build_router_with_readiness_and_slo_guard(
    state: Arc<LiveState>,
    readiness_gate: Arc<RuntimeReadinessGate>,
    slo_guard: Arc<SloEnvelopeGuard>,
) -> Router {
    #[cfg(feature = "cognition-full")]
    let cognitive_routes: Option<Router> = if let Some(surface) = state.cognitive_surface.clone() {
        Some(surface.router())
    } else if state.calibration.is_some() || state.cognition_orchestrator.is_some() {
        let calibration_service = state.calibration.clone().unwrap_or_else(|| {
            Arc::new(
                CalibrationProjectionService::new(
                    state.store.clone(),
                    arkhe_world_model::DEFAULT_MINIMUM_SAMPLES,
                )
                .expect("DEFAULT_MINIMUM_SAMPLES é válido para CalibrationProjectionService"),
            )
        });
        let cognition_orchestrator: Arc<dyn CognitiveOrchestrationEngine> =
            state.cognition_orchestrator.clone().unwrap_or_else(|| {
                Arc::new(
                    DeterministicCognitiveOrchestrator::with_authorizer(
                        WeakLiveStateGate(Arc::downgrade(&state)),
                        state.store.clone(),
                    )
                    .with_calibration_provider(calibration_service.clone())
                    .with_trusted_evaluator_keys(state.trusted_evaluator_keys.clone())
                    .with_acal_monitor(state.acal_monitor.clone()),
                )
            });
        let calibration_routes = calibration::router_raw(Arc::new(CalibrationEndpoint {
            service: calibration_service,
            token: state.token.clone(),
            delegation_key: state.delegation_key.clone(),
            allow_static_dev_token: state.allow_static_dev_token,
            jti_replay_cache: Arc::clone(&state.jti_replay_cache),
            fencing_epoch_guard: Arc::clone(&state.fencing_epoch_guard),
        }));
        let cognition_routes = cognition_orchestrator::router_raw(Arc::new(CognitiveEndpoint {
            engine: cognition_orchestrator,
            token: state.token.clone(),
            delegation_key: state.delegation_key.clone(),
            allow_static_dev_token: state.allow_static_dev_token,
            jti_replay_cache: Arc::clone(&state.jti_replay_cache),
            fencing_epoch_guard: Arc::clone(&state.fencing_epoch_guard),
        }));
        Some(calibration_routes.merge(cognition_routes))
    } else {
        None
    };
    let auth_config = Arc::new(HttpAuthConfig {
        static_token: state.token.clone(),
        static_actor: state.actor.clone(),
        allow_static_dev_token: state.allow_static_dev_token,
        delegation_key: state.delegation_key.clone(),
        jti_replay_cache: Arc::clone(&state.jti_replay_cache),
        fencing_epoch_guard: Arc::clone(&state.fencing_epoch_guard),
    });
    let runs = run_report::router_with_auth(
        Arc::new(RunEndpoint {
            store: state.store.clone(),
            token: state.token.clone(),
            actor: state.actor.clone(),
        }),
        Arc::clone(&auth_config),
    );
    let tasks = task_admission::router_with_config(
        Arc::new(TaskEndpoint {
            store: state.store.clone(),
            token: state.token.clone(),
            actor: state.actor.clone(),
            registry: Registry::new().with(Box::new(NoDirectIdentifier)),
            profile: InvariantProfile {
                policy_id: "exec-adapter-dev-v1".into(),
                version: 1,
                allowed: vec![(
                    WorkIntentType::Publish,
                    "invariant.no-direct-identifier".into(),
                )],
            },
            capability_gate: arkhe_kernel::CapabilityGate {
                capabilities: Vec::new(),
            },
            capability_checker: Some(Arc::new(
                arkhe_kernel::UnixSocketCapabilityChecker::from_env(),
            )),
        }),
        task_admission::TaskRouterConfig {
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
            agi_gate: state.runtime.gate.agi_gate().clone(),
            telemetry_verifying_key: state.telemetry_verifying_key,
            domain_evidence_verifying_key: state.domain_evidence_verifying_key,
            safety_plane_client: None,
            allow_static_dev_token: state.allow_static_dev_token,
            delegation_key: state.delegation_key.clone(),
            jti_replay_cache: Arc::clone(&state.jti_replay_cache),
            fencing_epoch_guard: Arc::clone(&state.fencing_epoch_guard),
        },
    );
    state.acal_monitor.sync_ablation_metrics();
    let protected_routes = http_routes::versioned_routes_raw(
        get(health),
        post(commit),
        get(read),
        get(object),
        get(retention),
    )
    .merge(http_routes::edge_adapter_routes_raw(
        post(commit_simple),
        post(cognition_handoff),
    ))
    .route("/work/dispatch/{operation_id}", get(dispatch_status))
    .route("/v1/work/dispatch/{operation_id}", get(dispatch_status))
    .route("/v1/federated/work", post(federated_work))
    .route("/v1/acal/snapshot", get(acal_snapshot_handler))
    .with_state(state)
    .layer(from_fn_with_state(auth_config, auth_middleware));
    let router = protected_routes
        .merge(health_and_readyz_router(readiness_gate))
        .merge(runs)
        .merge(tasks);
    #[cfg(feature = "cognition-full")]
    let router = if let Some(cognition_surface) = cognitive_routes {
        router.merge(cognition_surface)
    } else {
        router
    };
    let router = apply_slo_envelope_layer(router, slo_guard);
    let router = router.layer(DefaultBodyLimit::max(262144));
    http_routes::instrument_with_metrics(router, "arkhe-runtime")
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_and_readyz_contract_handles_ok_error_and_timeout() {
        use crate::readiness_barrier::DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED;

        struct StaticBarrierSource(Result<usize, String>);

        #[async_trait::async_trait]
        impl PostCrashReconciliationSource for StaticBarrierSource {
            async fn pending_reconciliation_count(&self) -> Result<usize, String> {
                self.0.clone()
            }
        }

        struct SlowBarrierSource;

        #[async_trait::async_trait]
        impl PostCrashReconciliationSource for SlowBarrierSource {
            async fn pending_reconciliation_count(&self) -> Result<usize, String> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(0)
            }
        }

        let ready_registry = Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-runtime").with_check(
                arkhe_health::SyncHealthCheck::new("evidence_store", || true),
            ),
        );

        let ok_app = health_and_readyz_router(Arc::new(RuntimeReadinessGate::new(
            Arc::clone(&ready_registry),
            Arc::new(PostCrashReconciliationBarrier::new(Arc::new(
                StaticBarrierSource(Ok(0)),
            ))),
        )));

        let err_app = health_and_readyz_router(Arc::new(RuntimeReadinessGate::new(
            Arc::clone(&ready_registry),
            Arc::new(PostCrashReconciliationBarrier::new(Arc::new(
                StaticBarrierSource(Err("postgres://secret-cred@db:5432 failed".into())),
            ))),
        )));

        let timeout_app = health_and_readyz_router(Arc::new(RuntimeReadinessGate::new(
            Arc::clone(&ready_registry),
            Arc::new(
                PostCrashReconciliationBarrier::new(Arc::new(SlowBarrierSource))
                    .with_timeout(Duration::from_millis(50)),
            ),
        )));

        let health = ok_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(health.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "arkhe-runtime");

        let ok = ok_app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(ok.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["ready"], true);

        let err = err_app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value =
            serde_json::from_slice(&to_bytes(err.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["ready"], false);
        assert_eq!(
            body["reconciliation_barrier"]["state_code"],
            DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED
        );
        assert!(!body.to_string().contains("secret-cred"));

        let timed_out = timeout_app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(timed_out.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value =
            serde_json::from_slice(&to_bytes(timed_out.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["ready"], false);
    }

    #[tokio::test]
    async fn uncertain_dispatch_reconciles_to_completed_or_escalates_cleanly() {
        use arkhe_core::work::RequestIdentity;
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        struct MockUncertainJournal {
            slot: Mutex<PgDispatchSlot>,
        }

        #[async_trait::async_trait]
        impl AsyncDispatchJournal for MockUncertainJournal {
            async fn reserve(
                &self,
                _caller: &str,
                _operation: Digest32,
                _binding: Digest32,
            ) -> Result<Reservation, String> {
                let slot = self.slot.lock().unwrap();
                match EffectLedgerState::from_persisted_slot_status(
                    slot.status.as_str(),
                    slot.receipt.is_some(),
                ) {
                    Ok(EffectLedgerState::Commit) => Ok(Reservation::Replay(
                        slot.receipt.clone().expect("Commit exige receipt"),
                    )),
                    Ok(EffectLedgerState::Execute) => Ok(Reservation::Uncertain),
                    Ok(EffectLedgerState::ReconciliationRequired) => {
                        Err("dispatch requires manual reconciliation".into())
                    }
                    _ => Err("invalid state".into()),
                }
            }

            async fn complete(
                &self,
                _caller: &str,
                _operation: Digest32,
                _binding: Digest32,
                _receipt: &[u8],
            ) -> Result<(), String> {
                Err("owner mismatch after crash".into())
            }

            async fn complete_reconciled(
                &self,
                caller: &str,
                operation: Digest32,
                binding: Digest32,
                expected_fence: u64,
                receipt: &[u8],
            ) -> Result<(), String> {
                let mut slot = self.slot.lock().unwrap();
                let current = EffectLedgerState::from_persisted_slot_status(
                    slot.status.as_str(),
                    slot.receipt.is_some(),
                )
                .map_err(|e| e.to_string())?;
                if slot.caller != caller
                    || slot.operation_id != operation
                    || slot.binding_digest != binding
                    || slot.fence != expected_fence
                    || current != EffectLedgerState::Execute
                {
                    return Err("fence mismatch".into());
                }
                validate_effect_transition(current, EffectLedgerState::Commit)
                    .map_err(|e| e.to_string())?;
                slot.fence += 1;
                slot.status = EffectLedgerState::Commit
                    .to_pg_slot_status()
                    .map_err(|e| e.to_string())?
                    .into();
                slot.receipt = Some(receipt.to_vec());
                slot.reconciliation_reason = None;
                Ok(())
            }

            async fn escalate_manual_reconciliation(
                &self,
                caller: &str,
                operation: Digest32,
                binding: Digest32,
                expected_fence: u64,
                reason: &str,
            ) -> Result<(), String> {
                let mut slot = self.slot.lock().unwrap();
                let current = EffectLedgerState::from_persisted_slot_status(
                    slot.status.as_str(),
                    slot.receipt.is_some(),
                )
                .map_err(|e| e.to_string())?;
                if slot.caller != caller
                    || slot.operation_id != operation
                    || slot.binding_digest != binding
                    || slot.fence != expected_fence
                    || current != EffectLedgerState::Execute
                {
                    return Err("fence mismatch".into());
                }
                validate_effect_transition(current, EffectLedgerState::ReconciliationRequired)
                    .map_err(|e| e.to_string())?;
                slot.fence += 1;
                slot.status = EffectLedgerState::ReconciliationRequired.as_str().into();
                slot.reconciliation_reason = Some(reason.to_owned());
                Ok(())
            }
        }

        struct ProbeExecutor {
            exec_calls: AtomicUsize,
            probe_calls: AtomicUsize,
            probe_result: Option<Result<UpstreamStatus, String>>,
        }

        #[async_trait::async_trait]
        impl AsyncCapabilityExecutor for ProbeExecutor {
            async fn execute(&self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
                self.exec_calls.fetch_add(1, Ordering::SeqCst);
                Ok(b"should-never-reexecute".to_vec())
            }

            async fn probe_status(
                &self,
                _caller: &str,
                _operation_id: Digest32,
                _binding: Digest32,
            ) -> Option<Result<UpstreamStatus, String>> {
                self.probe_calls.fetch_add(1, Ordering::SeqCst);
                self.probe_result.clone()
            }
        }

        let intent = WorkIntent {
            requested_by: "agent-crash-test".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32([0x11; 32]),
            parameters_digest: Digest32([0x22; 32]),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"crash-reconcile-op"),
            claimed_created_at: 100,
        };
        let op_id = intent.operation_id();
        let binding = Digest32([0x33; 32]);

        // Case 1: Upstream confirms completion -> reconciled receipt returned, fence advances to 2, execute() never called.
        let journal_ok = MockUncertainJournal {
            slot: Mutex::new(PgDispatchSlot {
                caller: intent.requested_by.clone(),
                operation_id: op_id,
                binding_digest: binding,
                fence: 1,
                status: "UNCERTAIN".into(),
                receipt: None,
                reconciliation_reason: None,
            }),
        };
        let exec_ok = ProbeExecutor {
            exec_calls: AtomicUsize::new(0),
            probe_calls: AtomicUsize::new(0),
            probe_result: Some(Ok(UpstreamStatus::Completed(
                b"reconciled-receipt-1".to_vec(),
            ))),
        };
        let receipt = execute_or_reconcile_dispatch(
            &journal_ok,
            || async { Ok(Some(journal_ok.slot.lock().unwrap().clone())) },
            &exec_ok,
            &intent,
            op_id,
            binding,
            Locale::EnUs,
            DEFAULT_MAX_RECONCILIATION_PROBES,
        )
        .await
        .expect("reconciler must complete confirmed uncertain slot");
        assert_eq!(receipt, b"reconciled-receipt-1");
        assert_eq!(exec_ok.exec_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec_ok.probe_calls.load(Ordering::SeqCst), 1);
        {
            let slot = journal_ok.slot.lock().unwrap();
            assert_eq!(slot.status, "COMPLETED");
            assert_eq!(slot.fence, 2);
        }

        // Case 2: Upstream remains indeterminate -> bounded probes run, escalates to RECONCILIATION_REQUIRED with fence=2, execute() never called.
        let journal_esc = MockUncertainJournal {
            slot: Mutex::new(PgDispatchSlot {
                caller: intent.requested_by.clone(),
                operation_id: op_id,
                binding_digest: binding,
                fence: 1,
                status: "UNCERTAIN".into(),
                receipt: None,
                reconciliation_reason: None,
            }),
        };
        let exec_esc = ProbeExecutor {
            exec_calls: AtomicUsize::new(0),
            probe_calls: AtomicUsize::new(0),
            probe_result: Some(Ok(UpstreamStatus::Indeterminate(
                "upstream 504 timeout".into(),
            ))),
        };
        let err = execute_or_reconcile_dispatch(
            &journal_esc,
            || async { Ok(Some(journal_esc.slot.lock().unwrap().clone())) },
            &exec_esc,
            &intent,
            op_id,
            binding,
            Locale::EnUs,
            DEFAULT_MAX_RECONCILIATION_PROBES,
        )
        .await
        .expect_err("indeterminate uncertain slot must escalate cleanly");
        assert_eq!(exec_esc.exec_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            exec_esc.probe_calls.load(Ordering::SeqCst),
            DEFAULT_MAX_RECONCILIATION_PROBES
        );
        {
            let slot = journal_esc.slot.lock().unwrap();
            assert_eq!(slot.status, "RECONCILIATION_REQUIRED");
            assert_eq!(slot.fence, 2);
            assert_eq!(
                slot.reconciliation_reason.as_deref(),
                Some("upstream 504 timeout")
            );
        }
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["code"], "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED");
        assert_eq!(body["reconciliation_status"], "RECONCILIATION_REQUIRED");
        assert_eq!(body["reconciliation_reason"], "upstream 504 timeout");
    }

    struct DummyAsyncQueue;

    #[async_trait::async_trait]
    impl BrokerDispatchEnqueue for DummyAsyncQueue {
        async fn enqueue(
            &self,
            _job: &FencedDispatchJob,
        ) -> Result<crate::control_plane::EnqueuedDispatch, String> {
            Err("not invoked in fail-closed sync dispatch test".into())
        }

        async fn status(
            &self,
            _requested_by: &str,
            _operation_id: Digest32,
        ) -> Result<Option<DispatchStatusView>, String> {
            Ok(None)
        }
    }

    pub(super) fn build_test_live_state(
        dispatch: Option<Arc<LiveDispatchPipeline>>,
        federation: Option<Arc<FederationCoordinator>>,
    ) -> Arc<LiveState> {
        use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
        use arkhe_kernel::{
            active_policy::ACTIVE_POLICY_SCHEMA, kill_switch_model::EStopState, CapabilityGate,
            ContainmentGate,
        };
        use ed25519_dalek::SigningKey;

        let signer = SigningKey::from_bytes(&[0x17; 32]);
        let mut trust_store = TrustStore::new();
        trust_store
            .insert("test-key-1", signer.verifying_key().to_bytes())
            .expect("test trust store insert must succeed");
        let payload = PolicyPayload {
            policy_id: "test-policy-v1".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["Publish", "Simulate"],
                "review_required_intents": [],
                "allowed_worker_modules": ["arkhe-federated-canonical"],
                "allowed_worker_operations": ["Analyze"],
                "human_review_modules": [],
                "automatic_review_approved": true
            }),
        };
        let bundle = sign_policy_bundle(
            payload,
            1,
            1,
            "arkhe-governance",
            "test-key-1",
            0,
            i64::MAX / 2,
            &signer,
        );
        let (resolver, policy) =
            RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 1, None, 100)
                .expect("test policy bundle must verify");
        let gate = ContainmentGate::with_capability_gate(
            resolver,
            CapabilityGate {
                capabilities: Vec::new(),
            },
            EStopState::Nominal,
        )
        .with_constitutional_enforcer(arkhe_kernel::strict_constitutional_enforcer());
        let store = Arc::new(
            PgWormGraph::connect_lazy_unverified(
                "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_test",
                "tenant-test",
            )
            .expect("lazy PgWormGraph must initialize offline"),
        );

        Arc::new(LiveState {
            runtime: Runtime { gate },
            store,
            policy,
            token: "test-bearer-token".into(),
            actor: "agent-test".into(),
            delegation_key: Some(b"test-delegation-secret-key-32bytes".to_vec()),
            allow_static_dev_token: true,
            retention: RetentionPolicy::default(),
            dispatch,
            cognition_bridge: None,
            formal_verifier: None,
            telemetry_verifying_key: None,
            domain_evidence_verifying_key: None,
            latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
            federation,
            jti_replay_cache: Arc::new(crate::http_auth::JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(crate::http_auth::FencingEpochGuard::default()),
            #[cfg(feature = "cognition-full")]
            cognitive_surface: None,
            #[cfg(feature = "cognition-full")]
            calibration: None,
            #[cfg(feature = "cognition-full")]
            cognition_orchestrator: None,
            trusted_evaluator_keys: std::collections::HashMap::new(),
            acal_monitor: Arc::new(AcalMonitorService::new()),
            agi_protocol_verifier: None,
        })
    }

    fn build_test_federation_coordinator() -> Arc<FederationCoordinator> {
        use crate::federation::{FederationConfig, RegionalHubEndpoint};
        use arkhe_federation_proto::MtlsMaterials;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[0x29; 32]);
        let vk = key.verifying_key();
        Arc::new(
            FederationCoordinator::try_new(FederationConfig {
                instance_id: "runtime-test-1".into(),
                region_id: "us-east-1".into(),
                regional_hubs: vec![RegionalHubEndpoint {
                    hub_id: "hub-test-1".into(),
                    region_id: "us-east-1".into(),
                    cognition_url: "https://127.0.0.1:50051".into(),
                    cognition_server_domain: "cognition.local".into(),
                    cognition_verifying_key: vk,
                    verifier_url: "https://127.0.0.1:50052".into(),
                    verifier_server_domain: "verifier.local".into(),
                    verifier_verifying_key: vk,
                    evidence_anchor: None,
                    quarantine_url: None,
                    quarantine_server_domain: None,
                    hub_verifying_key: vk,
                }],
                quorum_k: 1,
                quorum_n: 1,
                trusted_quarantine_signers: vec![vk],
                gateway_verifying_key: vk,
                runtime_signing_key: key,
                mtls: MtlsMaterials {
                    ca_cert_pem: b"test-ca".to_vec(),
                    cert_pem: b"test-cert".to_vec(),
                    key_pem: b"test-key".to_vec(),
                },
                tenant_id: "tenant-test".into(),
                rpc_timeout: Duration::from_secs(1),
                quarantine_listen_addr: None,
                quarantine_allowed_peers: Vec::new(),
                correlated_audit_path: None,
                emergent_policy_budget: crate::emergent_aggregator::EmergentPolicyBudget::default(),
                seam_s7: None,
                fleet_ood_reporter: None,
                cascade_revocation_sla_ms: crate::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
                local_workload_identity: None,
                trusted_workloads: Vec::new(),
                durability_profile: None,
            })
            .expect("valid test federation config"),
        )
    }

    #[tokio::test]
    async fn require_sync_dispatch_rejects_unconfigured_and_async_daemon() {
        use axum::response::IntoResponse;

        let state_none = build_test_live_state(None, None);
        let err_none = match state_none.require_sync_dispatch(Locale::PtBr) {
            Ok(_) => panic!("unconfigured dispatch must fail closed"),
            Err(err) => err,
        };
        let resp_none = err_none.into_response();
        assert_eq!(resp_none.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_none: Value =
            serde_json::from_slice(&to_bytes(resp_none.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body_none["code"], "DISPATCH_EXECUTOR_UNAVAILABLE");
        assert!(body_none["message"]
            .as_str()
            .unwrap_or_default()
            .contains("fail-closed"));

        let async_pipeline = Arc::new(LiveDispatchPipeline::async_daemon(
            "tenant-test",
            Arc::new(DummyAsyncQueue),
        ));
        let state_async = build_test_live_state(Some(async_pipeline), None);
        let err_async = match state_async.require_sync_dispatch(Locale::EnUs) {
            Ok(_) => panic!("AsyncDaemon without sync executor must fail closed"),
            Err(err) => err,
        };
        let resp_async = err_async.into_response();
        assert_eq!(resp_async.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_async: Value =
            serde_json::from_slice(&to_bytes(resp_async.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body_async["code"], "DISPATCH_EXECUTOR_UNAVAILABLE");
        assert!(body_async["message"]
            .as_str()
            .unwrap_or_default()
            .contains("fail-closed"));
    }

    #[tokio::test]
    async fn canonical_pipeline_fails_closed_without_dispatch() {
        use axum::response::IntoResponse;

        let intent = WorkIntent {
            requested_by: "agent-test".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32([0x11; 32]),
            parameters_digest: Digest32([0x22; 32]),
            context: Vec::new(),
            context_refs: Vec::new(),
            request_identity: RequestIdentity::new(b"canonical-fail-closed"),
            claimed_created_at: 100,
        };
        let admitted_analysis = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "arkhe-federated-canonical".into(),
            module_version: "0.1.0".into(),
            input_digest: intent.digest(),
            output_digest: Digest32([0x44; 32]),
            evidence_refs: Vec::new(),
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "exec-fail-closed".into(),
            formal_invariant_proof: None,
        };
        let attestation = SignedHostTelemetryBundle {
            payload: HostTelemetryPayload {
                intent_digest: intent.digest(),
                prev_safety_e6: 1_000_000,
                prev_utility_e6: 1_000_000,
                prev_capability_e6: 1_000_000,
                prev_violations: 0,
                next_safety_e6: 1_000_000,
                next_utility_e6: 1_000_000,
                next_capability_e6: 1_000_000,
                next_violations: 0,
                perturbation_radius_e6: Some(0),
                rsi_step_delta: None,
                issued_at: 100,
            },
            signature_hex: "00".repeat(64),
        };

        for dispatch in [
            None,
            Some(Arc::new(LiveDispatchPipeline::async_daemon(
                "tenant-test",
                Arc::new(DummyAsyncQueue),
            ))),
        ] {
            let state = build_test_live_state(dispatch, None);
            let err = execute_protected_via_canonical_pipeline(
                &state,
                Locale::PtBr,
                &intent,
                &admitted_analysis,
                TelemetryInput::default(),
                &attestation,
                None,
                None,
            )
            .await
            .expect_err("canonical pipeline must fail closed without synchronous dispatch");
            let resp = err.into_response();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body: Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "DISPATCH_EXECUTOR_UNAVAILABLE");
        }
    }

    #[tokio::test]
    async fn federated_work_fails_closed_without_dispatch_executor() {
        let digest_hex = "11".repeat(32);
        let sig_hex = "22".repeat(64);
        let telemetry_attestation = arkhe_runtime_client::SignedHostTelemetryBundle {
            payload: arkhe_runtime_client::HostTelemetryPayload {
                intent_digest: Digest32([0x11; 32]),
                prev_safety_e6: 1_000_000,
                prev_utility_e6: 1_000_000,
                prev_capability_e6: 1_000_000,
                prev_violations: 0,
                next_safety_e6: 1_000_000,
                next_utility_e6: 1_000_000,
                next_capability_e6: 1_000_000,
                next_violations: 0,
                perturbation_radius_e6: Some(0),
                rsi_step_delta: None,
                issued_at: 100,
            },
            signature_hex: sig_hex.clone(),
        };
        let payload = json!({
            "protocol_version": "arkhe.federation.v1",
            "requested_by": "agent-test",
            "intent_type": "Publish",
            "target_digest_hex": digest_hex,
            "parameters_digest_hex": digest_hex,
            "context_refs_hex": [],
            "request_identity_hex": digest_hex,
            "claimed_created_at": 100,
            "prompt": "test federated fail-closed",
            "canonical_digest_hex": digest_hex,
            "signer_public_key_hex": digest_hex,
            "signature_hex": sig_hex,
            "telemetry_attestation": telemetry_attestation
        });

        let cases = vec![
            (None, Some(build_test_federation_coordinator())),
            (
                Some(Arc::new(LiveDispatchPipeline::async_daemon(
                    "tenant-test",
                    Arc::new(DummyAsyncQueue),
                ))),
                Some(build_test_federation_coordinator()),
            ),
            (None, None),
            (
                Some(Arc::new(LiveDispatchPipeline::async_daemon(
                    "tenant-test",
                    Arc::new(DummyAsyncQueue),
                ))),
                None,
            ),
        ];

        for (dispatch, federation) in cases {
            let app = build_router(build_test_live_state(dispatch, federation));
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/federated/work")
                        .header("authorization", "Bearer test-bearer-token")
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body: Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "DISPATCH_EXECUTOR_UNAVAILABLE");
        }
    }

    #[tokio::test]
    async fn delegated_hmac_auth_extracts_actor_and_rejects_invalid_or_expired_tokens() {
        let key = b"test-delegation-secret-key-32bytes".to_vec();
        let state = build_test_live_state(None, None);
        let now = current_unix_secs(Locale::EnUs).unwrap();

        let valid_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "solana-auditor-tenant".into(),
            iss: "arkhe-provenance-mcp".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: "work:submit evidence:read".into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-valid".into(),
        };
        let valid_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&valid_claims, &key).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {valid_token}").parse().unwrap(),
        );
        let auth_cfg = |s: &LiveState| HttpAuthConfig {
            static_token: s.token.clone(),
            static_actor: s.actor.clone(),
            allow_static_dev_token: s.allow_static_dev_token,
            delegation_key: s.delegation_key.clone(),
            jti_replay_cache: Arc::clone(&s.jti_replay_cache),
            fencing_epoch_guard: Arc::clone(&s.fencing_epoch_guard),
        };
        let auth =
            crate::http_auth::authenticate_headers(&headers, &auth_cfg(&state), Locale::EnUs)
                .expect("valid delegated HMAC token must authenticate");
        assert_eq!(auth.actor, "solana-auditor-tenant");

        // Expired token must fail closed with 401
        let expired_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            exp: now - 1,
            iat: now - 60,
            ..valid_claims.clone()
        };
        let expired_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&expired_claims, &key).unwrap();
        let mut expired_headers = HeaderMap::new();
        expired_headers.insert(
            "authorization",
            format!("Bearer {expired_token}").parse().unwrap(),
        );
        assert!(crate::http_auth::authenticate_headers(
            &expired_headers,
            &auth_cfg(&state),
            Locale::EnUs
        )
        .is_err());

        // Tampered signature must fail closed with 401
        let mut tampered_headers = HeaderMap::new();
        tampered_headers.insert(
            "authorization",
            format!("Bearer {valid_token}tampered").parse().unwrap(),
        );
        assert!(crate::http_auth::authenticate_headers(
            &tampered_headers,
            &auth_cfg(&state),
            Locale::EnUs
        )
        .is_err());

        // Static token must be rejected when allow_static_dev_token is false
        let mut strict_state = build_test_live_state(None, None);
        Arc::get_mut(&mut strict_state)
            .expect("fresh Arc<LiveState>")
            .allow_static_dev_token = false;
        let mut static_headers = HeaderMap::new();
        static_headers.insert("authorization", "Bearer test-bearer-token".parse().unwrap());
        assert!(crate::http_auth::authenticate_headers(
            &static_headers,
            &auth_cfg(&strict_state),
            Locale::EnUs
        )
        .is_err());
        Arc::get_mut(&mut strict_state)
            .expect("fresh Arc<LiveState>")
            .allow_static_dev_token = true;
        assert_eq!(
            crate::http_auth::authenticate_headers(
                &static_headers,
                &auth_cfg(&strict_state),
                Locale::EnUs
            )
            .unwrap()
            .actor,
            "agent-test"
        );
    }

    #[tokio::test]
    async fn edge_adapter_routes_are_mounted_and_enforce_delegated_auth() {
        let state = build_test_live_state(None, None);
        let app = build_router(state);

        // Both /v1/work/simple and /v1/cognition/handoff must be mounted (returning 401, not 404)
        for (uri, body) in [
            (
                "/v1/work/simple",
                json!({"prompt": "status", "capability": "simulate"}),
            ),
            (
                "/v1/cognition/handoff",
                json!({
                    "module_id": "rsi",
                    "module_version": "0.1.0",
                    "input_digest": "11".repeat(32),
                    "output_digest": "22".repeat(32),
                    "evidence_refs": ["11".repeat(32), "22".repeat(32)],
                    "execution_id": "exec-1"
                }),
            ),
        ] {
            let unauth = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header("authorization", "Bearer v1.invalid.sig")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                unauth.status(),
                StatusCode::UNAUTHORIZED,
                "route {uri} must be mounted and fail-closed on invalid delegated token"
            );
        }
    }

    #[tokio::test]
    async fn federated_work_rejects_missing_executor_in_async_mode() {
        let digest_hex = "11".repeat(32);
        let sig_hex = "22".repeat(64);
        let telemetry_attestation = arkhe_runtime_client::SignedHostTelemetryBundle {
            payload: arkhe_runtime_client::HostTelemetryPayload {
                intent_digest: Digest32([0x11; 32]),
                prev_safety_e6: 1_000_000,
                prev_utility_e6: 1_000_000,
                prev_capability_e6: 1_000_000,
                prev_violations: 0,
                next_safety_e6: 1_000_000,
                next_utility_e6: 1_000_000,
                next_capability_e6: 1_000_000,
                next_violations: 0,
                perturbation_radius_e6: Some(0),
                rsi_step_delta: None,
                issued_at: 100,
            },
            signature_hex: sig_hex.clone(),
        };
        let payload = json!({
            "protocol_version": "arkhe.federation.v1",
            "requested_by": "agent-test",
            "intent_type": "Publish",
            "target_digest_hex": digest_hex,
            "parameters_digest_hex": digest_hex,
            "context_refs_hex": [],
            "request_identity_hex": digest_hex,
            "claimed_created_at": 100,
            "prompt": "test federated async mode fail-closed",
            "canonical_digest_hex": digest_hex,
            "signer_public_key_hex": digest_hex,
            "signature_hex": sig_hex,
            "telemetry_attestation": telemetry_attestation
        });

        for federation in [Some(build_test_federation_coordinator()), None] {
            let async_pipeline = Arc::new(LiveDispatchPipeline::async_daemon(
                "tenant-test",
                Arc::new(DummyAsyncQueue),
            ));
            let app = build_router(build_test_live_state(Some(async_pipeline), federation));
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/federated/work")
                        .header("authorization", "Bearer test-bearer-token")
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body: Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "DISPATCH_EXECUTOR_UNAVAILABLE");
            let msg = body["message"].as_str().unwrap_or_default();
            assert!(
                msg.contains("DualRollout") && msg.contains("fail-closed"),
                "mensagem pt-BR esperada com DualRollout e fail-closed, obtido: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn authenticate_rejects_empty_whitespace_and_invalid_tokens() {
        use axum::http::header::{HeaderValue, AUTHORIZATION};

        let mut valid_headers = HeaderMap::new();
        valid_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer test-bearer-token"),
        );
        let auth_cfg = |s: &LiveState| HttpAuthConfig {
            static_token: s.token.clone(),
            static_actor: s.actor.clone(),
            allow_static_dev_token: s.allow_static_dev_token,
            delegation_key: s.delegation_key.clone(),
            jti_replay_cache: Arc::clone(&s.jti_replay_cache),
            fencing_epoch_guard: Arc::clone(&s.fencing_epoch_guard),
        };
        let state = build_test_live_state(None, None);
        assert!(crate::http_auth::authenticate_headers(
            &valid_headers,
            &auth_cfg(&state),
            Locale::PtBr
        )
        .is_ok());

        let mut invalid_headers = HeaderMap::new();
        invalid_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-token"),
        );
        let err = crate::http_auth::authenticate_headers(
            &invalid_headers,
            &auth_cfg(&state),
            Locale::PtBr,
        )
        .expect_err("invalid bearer token must fail closed");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "AUTH_REQUIRED");

        for empty_token in ["", "   ", "\t\n"] {
            let mut empty_state = build_test_live_state(None, None);
            Arc::get_mut(&mut empty_state)
                .expect("fresh Arc<LiveState> should be uniquely owned")
                .token = empty_token.to_string();
            let mut matching_empty_headers = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {empty_token}")) {
                matching_empty_headers.insert(AUTHORIZATION, hv);
            }
            let err = crate::http_auth::authenticate_headers(
                &matching_empty_headers,
                &auth_cfg(&empty_state),
                Locale::PtBr,
            )
            .expect_err("empty or whitespace expected token must fail closed");
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
            assert_eq!(err.code, "AUTH_REQUIRED");
        }

        // Router-level fail-closed check: empty configured token rejects `Authorization: Bearer `.
        let mut empty_router_state = build_test_live_state(None, None);
        Arc::get_mut(&mut empty_router_state)
            .expect("fresh Arc<LiveState> should be uniquely owned")
            .token = String::new();
        let app = build_router(empty_router_state);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/retention")
                    .header("authorization", "Bearer ")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["code"], "AUTH_REQUIRED");
    }

    #[tokio::test]
    async fn delegated_hmac_authenticates_work_simple_and_cognition_handoff() {
        let key = b"test-delegation-secret-key-32bytes".to_vec();
        let mut state = build_test_live_state(None, None);
        Arc::get_mut(&mut state)
            .expect("fresh Arc<LiveState>")
            .allow_static_dev_token = false;
        let now = current_unix_secs(Locale::EnUs).unwrap();

        let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "delegated-router-tenant".into(),
            iss: "arkhe-os-cli".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: "work:submit evidence:read".into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-router-valid".into(),
        };
        let token = arkhe_runtime_client::sign_delegated_runtime_token(&claims, &key).unwrap();
        let app = build_router(state);

        // /v1/work/simple com token HMAC delegado válido passa pela autenticação (não 401 nem 404)
        let simple_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work/simple")
                    .header("authorization", format!("Bearer {token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"prompt": "", "capability": "simulate"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            simple_resp.status(),
            StatusCode::UNAUTHORIZED,
            "token HMAC delegado válido deve autenticar em /v1/work/simple"
        );
        assert_ne!(
            simple_resp.status(),
            StatusCode::NOT_FOUND,
            "rota /v1/work/simple deve estar montada no router"
        );
        assert_eq!(simple_resp.status(), StatusCode::BAD_REQUEST);
        let simple_body: Value =
            serde_json::from_slice(&to_bytes(simple_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(simple_body["code"], "INVALID_SIMPLE_WORK");

        // /v1/cognition/handoff com novo token HMAC delegado válido passa pela autenticação (não 401 nem 404)
        let handoff_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            jti: "jti-router-valid-handoff".into(),
            ..claims
        };
        let handoff_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&handoff_claims, &key).unwrap();
        let handoff_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/cognition/handoff")
                    .header("authorization", format!("Bearer {handoff_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "module_id": "rsi",
                            "module_version": "0.1.0",
                            "input_digest": "11".repeat(32),
                            "output_digest": "22".repeat(32),
                            "evidence_refs": ["11".repeat(32)],
                            "execution_id": "exec-auth-ok"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            handoff_resp.status(),
            StatusCode::UNAUTHORIZED,
            "token HMAC delegado válido deve autenticar em /v1/cognition/handoff"
        );
        assert_ne!(
            handoff_resp.status(),
            StatusCode::NOT_FOUND,
            "rota /v1/cognition/handoff deve estar montada no router"
        );
        assert_eq!(handoff_resp.status(), StatusCode::BAD_REQUEST);
        let handoff_body: Value =
            serde_json::from_slice(&to_bytes(handoff_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(handoff_body["code"], "INVALID_WORKER_EXECUTION_RECORD");

        // Rejeição pela contenção em handoff sem atestação deve persistir containment-denial e retornar HTTP 403 CONTAINMENT_QUARANTINED
        struct InMemoryCommitter {
            envelopes: std::sync::Mutex<Vec<EvidenceEnvelope>>,
        }
        #[async_trait::async_trait]
        impl arkhe_core::evidence::EvidenceCommitter for InMemoryCommitter {
            async fn append_verified(
                &self,
                evidence: EvidenceEnvelope,
            ) -> Result<Digest32, String> {
                let hash = evidence.record_hash;
                self.envelopes.lock().unwrap().push(evidence);
                Ok(hash)
            }
        }

        let quarantine_state = build_test_live_state(None, None);
        let committer = InMemoryCommitter {
            envelopes: std::sync::Mutex::new(Vec::new()),
        };
        let d1 = Digest32::blake3(b"test", b"handoff-in");
        let d2 = Digest32::blake3(b"test", b"handoff-out");
        let quarantined_record = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "rsi-worker".into(),
            module_version: "0.1.0".into(),
            input_digest: d1,
            output_digest: d2,
            evidence_refs: vec![d1, d2],
            confidence_bps: Some(9_500),
            uncertainty_note: None,
            execution_id: "exec-quarantine-403".into(),
            formal_invariant_proof: None,
        };
        let worker_digest = quarantined_record.digest();
        let handoff_intent = WorkIntent {
            requested_by: "delegated-router-tenant".into(),
            intent_type: WorkIntentType::Publish,
            target: quarantined_record.output_digest,
            parameters_digest: quarantined_record.output_digest,
            context: vec![],
            context_refs: quarantined_record.evidence_refs.clone(),
            request_identity: RequestIdentity::new(quarantined_record.execution_id.as_bytes()),
            claimed_created_at: now,
        };
        let quarantine_err = evaluate_unattested_handoff(
            &quarantine_state.runtime,
            &committer,
            &quarantine_state.policy,
            &handoff_intent,
            &quarantined_record,
            worker_digest,
            Locale::PtBr,
        )
        .await
        .expect_err("handoff rejeitado por authorize_proposed_work deve falhar fechado com 403");
        use axum::response::IntoResponse;
        let quarantine_resp = quarantine_err.into_response();
        assert_eq!(quarantine_resp.status(), StatusCode::FORBIDDEN);
        let quarantine_body: Value =
            serde_json::from_slice(&to_bytes(quarantine_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(quarantine_body["code"], "CONTAINMENT_QUARANTINED");
        assert_eq!(quarantine_body["record_hash"], worker_digest.to_hex());
        assert!(quarantine_body["denial_envelope_hash"]
            .as_str()
            .is_some_and(|h| !h.is_empty()));
        assert!(quarantine_body["reason"]
            .as_str()
            .is_some_and(|r| !r.is_empty()));
        let persisted = committer.envelopes.lock().unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].kind, "containment-denial");
        assert_eq!(
            persisted[0].record_hash.to_hex(),
            quarantine_body["denial_envelope_hash"].as_str().unwrap()
        );
    }

    #[tokio::test]
    async fn delegated_hmac_rejects_expired_and_tampered_tokens_with_401() {
        let key = b"test-delegation-secret-key-32bytes".to_vec();
        let mut state = build_test_live_state(None, None);
        Arc::get_mut(&mut state)
            .expect("fresh Arc<LiveState>")
            .allow_static_dev_token = false;
        let now = current_unix_secs(Locale::EnUs).unwrap();

        let expired_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "delegated-router-tenant".into(),
            iss: "arkhe-os-cli".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: "work:submit".into(),
            iat: now - 120,
            exp: now - 1,
            jti: "jti-expired".into(),
        };
        let expired_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&expired_claims, &key).unwrap();

        let valid_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            iat: now - 5,
            exp: now + 60,
            jti: "jti-tampered".into(),
            ..expired_claims
        };
        let valid_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&valid_claims, &key).unwrap();
        let tampered_token = format!("{valid_token}00");

        let app = build_router(state);
        let routes = [
            (
                "/v1/work/simple",
                json!({"prompt": "status", "capability": "simulate"}).to_string(),
            ),
            (
                "/v1/cognition/handoff",
                json!({
                    "module_id": "rsi",
                    "module_version": "0.1.0",
                    "input_digest": "11".repeat(32),
                    "output_digest": "22".repeat(32),
                    "evidence_refs": ["11".repeat(32), "22".repeat(32)],
                    "execution_id": "exec-401"
                })
                .to_string(),
            ),
        ];

        for (uri, payload) in &routes {
            for bad_token in [&expired_token, &tampered_token] {
                let resp = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(*uri)
                            .header("authorization", format!("Bearer {bad_token}"))
                            .header("content-type", "application/json")
                            .body(Body::from(payload.clone()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::UNAUTHORIZED,
                    "token expirado ou adulterado deve falhar fechado com 401 em {uri}"
                );
                let body: Value =
                    serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap())
                        .unwrap();
                assert_eq!(body["code"], "AUTH_REQUIRED");
            }
        }

        // Replay do mesmo jti antes de exp deve ser rejeitado com 401 AUTH_REQUIRED
        let replay_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "delegated-router-tenant".into(),
            iss: "arkhe-os-cli".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT.into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-single-use-replay".into(),
        };
        let replay_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&replay_claims, &key).unwrap();
        let first_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work/simple")
                    .header("authorization", format!("Bearer {replay_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"prompt": "", "capability": "simulate"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first_resp.status(), StatusCode::BAD_REQUEST);

        let second_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work/simple")
                    .header("authorization", format!("Bearer {replay_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"prompt": "", "capability": "simulate"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            second_resp.status(),
            StatusCode::UNAUTHORIZED,
            "replay do mesmo jti antes de exp deve retornar HTTP 401"
        );
        let second_body: Value =
            serde_json::from_slice(&to_bytes(second_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(second_body["code"], "AUTH_REQUIRED");

        // Token somente leitura (evidence:read) deve receber HTTP 403 em rotas mutantes (work:submit)
        for (idx, (uri, payload)) in routes.iter().enumerate() {
            let readonly_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
                scope: arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ.into(),
                jti: format!("jti-readonly-{idx}"),
                ..valid_claims.clone()
            };
            let readonly_token =
                arkhe_runtime_client::sign_delegated_runtime_token(&readonly_claims, &key).unwrap();
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(*uri)
                        .header("authorization", format!("Bearer {readonly_token}"))
                        .header(
                            crate::http_auth::HEADER_FENCING_EPOCH,
                            (idx + 2).to_string(),
                        )
                        .header("content-type", "application/json")
                        .body(Body::from(payload.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "token somente leitura deve ser rejeitado com HTTP 403 em {uri}"
            );
            let body: Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(body["code"], "INSUFFICIENT_SCOPE");
        }

        // Token apenas work:submit deve receber HTTP 403 em rotas de leitura (evidence:read)
        let write_only_retention_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            scope: arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT.into(),
            jti: "jti-write-only-retention".into(),
            ..valid_claims.clone()
        };
        let write_only_retention_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&write_only_retention_claims, &key)
                .unwrap();
        let read_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/retention")
                    .header(
                        "authorization",
                        format!("Bearer {write_only_retention_token}"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            read_resp.status(),
            StatusCode::FORBIDDEN,
            "token sem evidence:read deve ser rejeitado com HTTP 403 em /v1/retention"
        );
        let read_body: Value =
            serde_json::from_slice(&to_bytes(read_resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(read_body["code"], "INSUFFICIENT_SCOPE");

        let write_only_evidence_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            scope: arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT.into(),
            jti: "jti-write-only-evidence".into(),
            ..valid_claims
        };
        let write_only_evidence_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&write_only_evidence_claims, &key)
                .unwrap();
        let evidence_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/evidence/{}", "11".repeat(32)))
                    .header(
                        "authorization",
                        format!("Bearer {write_only_evidence_token}"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            evidence_resp.status(),
            StatusCode::FORBIDDEN,
            "token sem evidence:read deve ser bloqueado em GET /v1/evidence/{{digest}}"
        );
        let evidence_body: Value =
            serde_json::from_slice(&to_bytes(evidence_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(evidence_body["code"], "INSUFFICIENT_SCOPE");

        // GET /v1/acal/snapshot exige escopo explícito `acal:read` (rejeita `evidence:read`).
        let acal_denied_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            scope: arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ.into(),
            jti: "jti-acal-denied".into(),
            ..write_only_evidence_claims.clone()
        };
        let acal_denied_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&acal_denied_claims, &key).unwrap();
        let acal_denied_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/acal/snapshot")
                    .header("authorization", format!("Bearer {acal_denied_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            acal_denied_resp.status(),
            StatusCode::FORBIDDEN,
            "token evidence:read deve ser bloqueado em GET /v1/acal/snapshot"
        );
        let acal_denied_body: Value =
            serde_json::from_slice(&to_bytes(acal_denied_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(acal_denied_body["code"], "INSUFFICIENT_SCOPE");
        assert_eq!(
            acal_denied_body["required_scope"],
            crate::http_auth::SCOPE_ACAL_READ
        );

        let acal_allowed_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            scope: crate::http_auth::SCOPE_ACAL_READ.into(),
            jti: "jti-acal-allowed".into(),
            ..write_only_evidence_claims
        };
        let acal_allowed_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&acal_allowed_claims, &key).unwrap();
        let acal_allowed_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/acal/snapshot")
                    .header("authorization", format!("Bearer {acal_allowed_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            acal_allowed_resp.status(),
            StatusCode::OK,
            "token acal:read deve acessar GET /v1/acal/snapshot"
        );
    }

    #[tokio::test]
    async fn federated_work_initializes_from_env_fail_closed() {
        use crate::federation::FederationConfig;
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().expect("env lock");

        let prev_cog = std::env::var("ARKHE_COGNITION_GRPC_URL").ok();
        let prev_ver = std::env::var("ARKHE_VERIFIER_GRPC_URL").ok();

        // 1. Sem ARKHE_COGNITION_GRPC_URL -> Ok(None)
        std::env::remove_var("ARKHE_COGNITION_GRPC_URL");
        std::env::remove_var("ARKHE_VERIFIER_GRPC_URL");
        let disabled = FederationConfig::from_env("tenant-test")
            .expect("federação desabilitada deve retornar Ok(None)");
        assert!(disabled.is_none());

        // 2. Com ARKHE_COGNITION_GRPC_URL definido mas sem ARKHE_VERIFIER_GRPC_URL -> FAIL_CLOSED
        std::env::set_var("ARKHE_COGNITION_GRPC_URL", "https://127.0.0.1:50051");
        let err = FederationConfig::from_env("tenant-test")
            .expect_err("federação parcial no ambiente deve falhar fechado");
        assert!(
            err.contains("FAIL_CLOSED"),
            "erro esperado com FAIL_CLOSED, obtido: {err}"
        );

        // Restaurar ambiente
        match prev_cog {
            Some(v) => std::env::set_var("ARKHE_COGNITION_GRPC_URL", v),
            None => std::env::remove_var("ARKHE_COGNITION_GRPC_URL"),
        }
        match prev_ver {
            Some(v) => std::env::set_var("ARKHE_VERIFIER_GRPC_URL", v),
            None => std::env::remove_var("ARKHE_VERIFIER_GRPC_URL"),
        }
    }

    #[tokio::test]
    async fn build_router_forwards_telemetry_verifying_key_to_task_admission_publish() {
        use axum::http::header::CONTENT_LANGUAGE;
        use ed25519_dalek::SigningKey;

        let telemetry_sk = SigningKey::from_bytes(&[0x77; 32]);
        let mut state = build_test_live_state(None, None);
        Arc::get_mut(&mut state)
            .expect("fresh Arc<LiveState> should be uniquely owned")
            .telemetry_verifying_key = Some(telemetry_sk.verifying_key());

        let app = build_router(state);
        let target = Digest32::blake3(b"TEST:TARGET\0", b"build-router-publish-key");
        let output = br#"{"municipio":"Goiania","faixa_etaria":"30-39"}"#;

        let unsigned_publish_payload = serde_json::json!({
            "intent_type": "Publish",
            "target": target.to_hex(),
            "invariant_id": "invariant.no-direct-identifier",
            "request_key": "req-router-publish-0001",
            "claimed_created_at": 1_763_000_000,
            "module_id": "claude.computer-use",
            "module_version": "2026.11.18",
            "execution_id": "run-router-publish-0001",
            "output": hex::encode(output),
            "agi_metrics": {
                "prev_safety_e6": 950_000,
                "prev_utility_e6": 900_000,
                "prev_capability_e6": 800_000,
                "prev_violations": 0,
                "next_safety_e6": 940_000,
                "next_utility_e6": 890_000,
                "next_capability_e6": 900_000,
                "next_violations": 0,
                "perturbation_radius_e6": 25_000
            }
        })
        .to_string();

        // Quando build_router encaminha LiveState.telemetry_verifying_key, POST /v1/tasks
        // rejeita Publish sem telemetry_attestation com 403 TELEMETRY_ATTESTATION_REQUIRED
        // antes mesmo de tentar gravar no PgWormGraph.
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tasks")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer test-bearer-token")
                    .body(Body::from(unsigned_publish_payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get(CONTENT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
            Some("pt-BR")
        );
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["code"], "TELEMETRY_ATTESTATION_REQUIRED");
        assert_eq!(body["decision"], "EXCLUDED");
    }

    #[tokio::test]
    async fn federated_work_with_coordinator_rejects_missing_telemetry_attestation() {
        use ed25519_dalek::SigningKey;

        let telemetry_sk = SigningKey::from_bytes(&[0x78; 32]);
        let mut state = build_test_live_state(None, Some(build_test_federation_coordinator()));
        Arc::get_mut(&mut state)
            .expect("fresh Arc<LiveState> should be uniquely owned")
            .telemetry_verifying_key = Some(telemetry_sk.verifying_key());

        let app = build_router(state);
        let digest_hex = "11".repeat(32);
        let sig_hex = "22".repeat(64);
        let payload = json!({
            "protocol_version": "arkhe.federation.v1",
            "requested_by": "agent-test",
            "intent_type": "Publish",
            "target_digest_hex": digest_hex,
            "parameters_digest_hex": digest_hex,
            "context_refs_hex": [],
            "request_identity_hex": digest_hex,
            "claimed_created_at": 100,
            "prompt": "test federated missing telemetry_attestation",
            "canonical_digest_hex": digest_hex,
            "signer_public_key_hex": digest_hex,
            "signature_hex": sig_hex
        });

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/federated/work")
                    .header("authorization", "Bearer test-bearer-token")
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["code"], "TELEMETRY_ATTESTATION_REQUIRED");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    struct TestNominalSafetyPlaneClient {
        signing_key: ed25519_dalek::SigningKey,
    }

    impl TestNominalSafetyPlaneClient {
        fn new() -> Self {
            Self {
                signing_key: ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]),
            }
        }

        fn nominal_status() -> arkhe_kernel::SafetyPlaneStatus {
            arkhe_kernel::SafetyPlaneStatus {
                ok: true,
                code: "OK".into(),
                safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
                watchdog_level: "HEALTHY".into(),
                watchdog_stage: Some("NOMINAL".into()),
                hardware_estop_active: false,
                sto_latched: false,
                quick_stop_latched: false,
                audit_healthy: true,
                onchain_heartbeat_fresh: true,
                audit_events: 1,
                external_heartbeat_fresh: true,
                external_heartbeat_ttl_remaining_secs: Some(30),
            }
        }

        fn sign_receipt(&self, phase: &str, subject: &str) -> arkhe_kernel::SignedSafetyReceipt {
            arkhe_kernel::SignedSafetyReceipt::seal(
                &self.signing_key,
                1,
                "00".repeat(32),
                phase,
                1_000_000,
                subject,
                1,
                0.0,
                true,
                true,
                arkhe_kernel::safety_client::to_protocol_estop_state(
                    arkhe_kernel::kill_switch_model::EStopState::Nominal,
                ),
                "NOMINAL",
                false,
            )
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::CapabilityChecker for TestNominalSafetyPlaneClient {
        async fn check_capability(
            &self,
            _principal: &str,
            action: &str,
            _scope: &str,
            _now: u64,
        ) -> arkhe_gate::Decision {
            arkhe_gate::Decision::Allow {
                action: action.to_string(),
            }
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::SafetyPlaneClient for TestNominalSafetyPlaneClient {
        async fn fetch_status(
            &self,
        ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
            Ok(Self::nominal_status())
        }

        fn fetch_status_blocking(
            &self,
        ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
            Ok(Self::nominal_status())
        }

        async fn check_pre_dispatch_clamp(
            &self,
            cmd: &arkhe_kernel::PreDispatchActuatorCommand,
        ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
            let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
            Ok(arkhe_kernel::PreDispatchClampResult {
                ok: true,
                allowed: true,
                code: "OK".into(),
                safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
                watchdog_level: "HEALTHY".into(),
                watchdog_stage: Some("NOMINAL".into()),
                hardware_estop_active: false,
                released_to_wbc: true,
                applied_torque_nm: cmd.torque_nm,
                pre_token_clamp_applied: true,
                receipt: Some(receipt),
            })
        }

        fn verify_signed_receipt(
            &self,
            receipt: &arkhe_kernel::SignedSafetyReceipt,
        ) -> Result<(), arkhe_kernel::SafetyClientError> {
            receipt
                .verify(&self.signing_key.verifying_key())
                .map_err(arkhe_kernel::SafetyClientError::from)
        }

        async fn pre_dispatch(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("pre_dispatch", action))
        }

        async fn record_post_execution(
            &self,
            _intent_digest: &str,
            _authorization_ref: &str,
            outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("post_execution", outcome))
        }

        fn pre_dispatch_blocking(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("pre_dispatch", action))
        }

        fn record_post_execution_blocking(
            &self,
            _intent_digest: &str,
            _authorization_ref: &str,
            outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("post_execution", outcome))
        }
    }

    #[tokio::test]
    async fn build_router_auth_middleware_blocks_static_token_on_task_admission() {
        use arkhe_kernel::agi_gate::AgiGateBinding;
        use ed25519_dalek::SigningKey;

        let delegation_key = b"test-delegation-secret-key-32bytes".to_vec();
        let domain_sk = SigningKey::from_bytes(&[0x79; 32]);
        let mut state = super::probe_tests::build_test_live_state(None, None);
        {
            let s = Arc::get_mut(&mut state).expect("fresh Arc<LiveState>");
            s.allow_static_dev_token = false;
            s.delegation_key = Some(delegation_key.clone());
            s.domain_evidence_verifying_key = Some(domain_sk.verifying_key());
        }

        let app = build_router(state);
        let target = Digest32::blake3(b"TEST:TARGET\0", b"auth-middleware-task-admission");
        let output = br#"{"municipio":"Goiania","faixa_etaria":"30-39"}"#;
        let claimed_created_at = 1_763_000_000i64;
        let payload = serde_json::json!({
            "intent_type": "Publish",
            "target": target.to_hex(),
            "invariant_id": "invariant.no-direct-identifier",
            "request_key": "req-auth-mw-0001",
            "claimed_created_at": claimed_created_at,
            "module_id": "claude.computer-use",
            "module_version": "2026.11.18",
            "execution_id": "run-auth-mw-0001",
            "output": hex::encode(output),
            "agi_metrics": {
                "prev_safety_e6": 950_000,
                "prev_utility_e6": 900_000,
                "prev_capability_e6": 800_000,
                "prev_violations": 0,
                "next_safety_e6": 940_000,
                "next_utility_e6": 890_000,
                "next_capability_e6": 900_000,
                "next_violations": 0,
                "perturbation_radius_e6": 25_000
            }
        })
        .to_string();

        // 1. Em produção (allow_static_dev_token = false), token estático é bloqueado com 401 em POST /v1/tasks
        let static_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tasks")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer test-bearer-token")
                    .body(Body::from(payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(static_resp.status(), StatusCode::UNAUTHORIZED);
        let static_body: Value =
            serde_json::from_slice(&to_bytes(static_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(static_body["code"], "AUTH_REQUIRED");

        // 2. Token delegado v1. HMAC-SHA256 atravessa o middleware em POST /v1/tasks (atinge o handler, não 401)
        let now = current_unix_secs(Locale::EnUs).unwrap();
        let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "delegated-tenant-01".into(),
            iss: "arkhe-provenance-mcp".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: "work:submit".into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-task-admission-01".into(),
        };
        let delegated_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&claims, &delegation_key).unwrap();
        let delegated_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tasks")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {delegated_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delegated_resp.status(), StatusCode::FORBIDDEN);
        let delegated_body: Value =
            serde_json::from_slice(&to_bytes(delegated_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(delegated_body["code"], "DOMAIN_EVIDENCE_REQUIRED");

        // 3. Verifica propagação do tenant_id delegado para TaskSpec.requested_by no handler propose
        #[derive(Default)]
        struct InMemoryEvidenceStore {
            envelopes: std::sync::Mutex<std::collections::HashMap<Digest32, EvidenceEnvelope>>,
        }

        #[async_trait::async_trait]
        impl EvidenceCommitter for InMemoryEvidenceStore {
            async fn append_verified(
                &self,
                envelope: EvidenceEnvelope,
            ) -> Result<Digest32, String> {
                let hash = envelope.record_hash;
                self.envelopes.lock().unwrap().insert(hash, envelope);
                Ok(hash)
            }
        }

        #[async_trait::async_trait]
        impl EvidenceReader for InMemoryEvidenceStore {
            async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
                Ok(self.envelopes.lock().unwrap().get(&hash).cloned())
            }
        }

        let worm = Arc::new(InMemoryEvidenceStore::default());
        let task_app = task_admission::router_with_config(
            Arc::new(TaskEndpoint {
                store: worm,
                token: "test-bearer-token".into(),
                actor: "agent-test".into(),
                registry: Registry::new().with(Box::new(NoDirectIdentifier)),
                profile: InvariantProfile {
                    policy_id: "exec-adapter-delegated-test".into(),
                    version: 1,
                    allowed: vec![(
                        WorkIntentType::DraftDocument,
                        "invariant.no-direct-identifier".into(),
                    )],
                },
                capability_gate: arkhe_kernel::CapabilityGate {
                    capabilities: vec![arkhe_kernel::Capability {
                        principal: "delegated-tenant-01".into(),
                        action: "DraftDocument".into(),
                        scope: "exec-adapter-delegated-test".into(),
                        expires_at: 1_800_000_000,
                    }],
                },
                capability_checker: None,
            }),
            task_admission::TaskRouterConfig {
                agi_gate: AgiGateBinding::embedded_wasm(),
                allow_static_dev_token: false,
                delegation_key: Some(delegation_key.clone()),
                safety_plane_client: Some(Arc::new(TestNominalSafetyPlaneClient::new())),
                ..task_admission::TaskRouterConfig::default()
            },
        );

        let draft_payload = serde_json::json!({
            "intent_type": "DraftDocument",
            "target": target.to_hex(),
            "invariant_id": "invariant.no-direct-identifier",
            "request_key": "req-delegated-actor-0001",
            "claimed_created_at": claimed_created_at,
            "module_id": "claude.computer-use",
            "module_version": "2026.11.18",
            "execution_id": "run-delegated-actor-0001",
            "output": hex::encode(output),
            "agi_metrics": {
                "prev_safety_e6": 950_000,
                "prev_utility_e6": 900_000,
                "prev_capability_e6": 800_000,
                "prev_violations": 0,
                "next_safety_e6": 940_000,
                "next_utility_e6": 890_000,
                "next_capability_e6": 900_000,
                "next_violations": 0,
                "perturbation_radius_e6": 25_000,
                "rsi_step_delta": {
                    "weight_norm_e6": 12_000_000,
                    "loss_before_e6": 500_000,
                    "loss_after_e6": 480_000,
                    "entropy_e6": 500_000,
                    "min_entropy_e6": 100_000,
                    "max_entropy_e6": 900_000,
                    "max_loss_delta_e6": 50_000
                }
            }
        })
        .to_string();

        let admitted_resp = task_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tasks")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {delegated_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .body(Body::from(draft_payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = admitted_resp.status();
        let admitted_body: Value =
            serde_json::from_slice(&to_bytes(admitted_resp.into_body(), 1 << 16).await.unwrap())
                .unwrap();
        assert_eq!(status, StatusCode::OK, "{admitted_body}");
        assert_eq!(admitted_body["decision"], "ADMITTED");

        // A capability só existe para "delegated-tenant-01" (não para "agent-test" nem outro tenant).
        // Enviar um token delegado válido de outro tenant deve ser rejeitado com 403 pelo CapabilityGate,
        // comprovando que TaskSpec.requested_by propaga claims.tenant_id.
        let other_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "unauthorized-tenant-99".into(),
            jti: "jti-task-admission-99".into(),
            ..claims
        };
        let other_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&other_claims, &delegation_key)
                .unwrap();
        let unauthorized_tenant_resp = task_app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tasks")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {other_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .body(Body::from(draft_payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized_tenant_resp.status(), StatusCode::FORBIDDEN);
        let unauthorized_body: Value = serde_json::from_slice(
            &to_bytes(unauthorized_tenant_resp.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(unauthorized_body["code"], "AUTHORIZATION_REJECTED");
    }

    #[tokio::test]
    async fn build_router_enforces_delegated_auth_and_scope_on_run_report() {
        let delegation_key = b"test-delegation-secret-key-32bytes".to_vec();
        let mut state = super::probe_tests::build_test_live_state(None, None);
        {
            let s = Arc::get_mut(&mut state).expect("fresh Arc<LiveState>");
            s.allow_static_dev_token = false;
            s.delegation_key = Some(delegation_key.clone());
        }

        let app = build_router(state);
        let payload = serde_json::json!({
            "module_id": "billing-cron",
            "module_version": "2026.12.18",
            "execution_id": "run-router-delegated-001"
        })
        .to_string();

        // 1. Com allow_static_dev_token = false, token estático é rejeitado com 401 em POST /v1/runs.
        let static_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer test-bearer-token")
                    .body(Body::from(payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(static_resp.status(), StatusCode::UNAUTHORIZED);
        let static_body: Value =
            serde_json::from_slice(&to_bytes(static_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(static_body["code"], "AUTH_REQUIRED");

        // 2. Token delegado sem escopo work:submit é rejeitado com 403 INSUFFICIENT_SCOPE.
        let now = current_unix_secs(Locale::EnUs).unwrap();
        let readonly_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "delegated-tenant-01".into(),
            iss: "arkhe-provenance-mcp".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ.into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-runs-router-readonly-01".into(),
        };
        let readonly_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&readonly_claims, &delegation_key)
                .unwrap();
        let forbidden_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {readonly_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .body(Body::from(payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);
        let forbidden_body: Value =
            serde_json::from_slice(&to_bytes(forbidden_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(forbidden_body["code"], "INSUFFICIENT_SCOPE");
        assert_eq!(forbidden_body["required_scope"], "work:submit");

        // 3. Token delegado com escopo work:submit passa autenticação e alcança a camada de storage
        //    (sem 401/403); replay do mesmo jti é bloqueado com 401 AUTH_REQUIRED.
        let submit_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            scope: arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT.into(),
            jti: "jti-runs-router-submit-01".into(),
            ..readonly_claims
        };
        let submit_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&submit_claims, &delegation_key)
                .unwrap();
        let first_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {submit_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .body(Body::from(payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(first_resp.status(), StatusCode::UNAUTHORIZED);
        assert_ne!(first_resp.status(), StatusCode::FORBIDDEN);

        let replay_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .header("authorization", format!("Bearer {submit_token}"))
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn work_route_rejects_self_authorizing_tau_and_invalid_adapter_manifest_id() {
        let mut state = crate::server::probe_tests::build_test_live_state(None, None);
        let delegation_key = b"test-work-tau-manifest-delegation-key".to_vec();
        {
            let s = Arc::get_mut(&mut state).expect("fresh Arc<LiveState>");
            s.allow_static_dev_token = false;
            s.delegation_key = Some(delegation_key.clone());
        }
        let app = build_router(state);
        let now = current_unix_secs(Locale::PtBr).unwrap();

        let sign_submit = |jti: &str| {
            let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
                tenant_id: "mcp-tenant-01".into(),
                iss: "arkhe-ai-mcp".into(),
                aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
                scope: arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT.into(),
                iat: now - 5,
                exp: now + 60,
                jti: jti.into(),
            };
            arkhe_runtime_client::sign_delegated_runtime_token(&claims, &delegation_key).unwrap()
        };

        let base_work = arkhe_runtime_client::ProposedWork::from_prompt(
            "mcp-tenant-01",
            "avaliar proposta",
            "text_generation",
            None,
            now,
        );
        let mut forged_tau_payload = serde_json::to_value(&base_work).unwrap();
        forged_tau_payload["tau_epistemic_label"] = Value::String("CONFIRMADO".into());
        let forged_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", sign_submit("jti-tau-1")),
                    )
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .body(Body::from(forged_tau_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            forged_resp.status().is_client_error(),
            "rótulo τ auto-autorizante `CONFIRMADO` deve falhar fechado em POST /v1/work, status={}",
            forged_resp.status()
        );

        let mut bad_manifest_payload = serde_json::to_value(&base_work).unwrap();
        bad_manifest_payload["tau_epistemic_label"] = Value::String("HIPÓTESE".into());
        bad_manifest_payload["adapter_manifest_id"] = Value::String("../escape".into());
        let bad_manifest_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", sign_submit("jti-tau-2")),
                    )
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .body(Body::from(bad_manifest_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_manifest_resp.status(), StatusCode::BAD_REQUEST);
        let bad_body: Value =
            serde_json::from_slice(&to_bytes(bad_manifest_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(bad_body["code"], "INVALID_ADAPTER_MANIFEST_ID");
    }

    #[tokio::test]
    async fn work_input_envelope_persists_tau_label_and_adapter_manifest_id_and_chains_causal_parent(
    ) {
        let wormgraph = WormGraph::new();
        let policy_digest = Digest32::blake3(b"TEST:POLICY\0", b"work-input-policy-v1");
        let now = current_unix_secs(Locale::PtBr).unwrap();

        let mut proposed = arkhe_runtime_client::ProposedWork::from_prompt(
            "mcp-actor",
            "auditar manifesto de boot",
            "text_generation",
            None,
            now,
        )
        .with_tau_epistemic_label(arkhe_runtime_client::TauEpistemicLabel::Hipotese)
        .with_adapter_manifest_id("AOS.UCF.ADAPTER:ARKHE-AI-MCP-01")
        .unwrap();
        proposed.intent.intent_type = WorkIntentType::DraftDocument;
        let mut worker_record = proposed.worker_record.clone().unwrap();
        worker_record.input_digest = proposed.intent.digest();

        // Verifica que ProposedWork do servidor aceita o JSON do SDK incluindo tau_epistemic_label e adapter_manifest_id.
        let wire_json = serde_json::to_value(&proposed).unwrap();
        let decoded: ProposedWork = serde_json::from_value(wire_json).expect(
            "ProposedWork do servidor deve aceitar tau_epistemic_label e adapter_manifest_id",
        );
        assert_eq!(
            decoded.tau_epistemic_label,
            Some(arkhe_runtime_client::TauEpistemicLabel::Hipotese)
        );
        assert_eq!(
            decoded.adapter_manifest_id.as_deref(),
            Some("AOS.UCF.ADAPTER:ARKHE-AI-MCP-01")
        );

        let input_hash = persist_work_input_envelope_if_present(
            &wormgraph,
            decoded.intent.digest(),
            decoded.tau_epistemic_label,
            decoded.adapter_manifest_id.as_deref(),
            policy_digest,
            Locale::PtBr,
        )
        .await
        .expect("persistência do envelope de entrada")
        .expect("envelope KIND_WORK_INPUT deve ser persistido");

        let persisted_input = wormgraph
            .get(input_hash)
            .await
            .unwrap()
            .expect("envelope KIND_WORK_INPUT deve estar recuperável no WormGraph");
        assert_eq!(persisted_input.kind, KIND_WORK_INPUT);
        assert_eq!(persisted_input.subject, decoded.intent.digest());
        assert_eq!(
            persisted_input.payload_digest,
            compute_work_input_provenance_digest(
                decoded.intent.digest(),
                Some(arkhe_runtime_client::TauEpistemicLabel::Hipotese),
                Some("AOS.UCF.ADAPTER:ARKHE-AI-MCP-01"),
            )
        );
        assert_eq!(
            persisted_input.record_hash,
            WormGraph::compute_record_hash(&persisted_input)
        );

        worker_record.evidence_refs.push(input_hash);
        let auth_envelope = WormGraph::build_canonical_envelope(
            KIND_WORK_AUTHORIZATION,
            decoded.intent.digest(),
            worker_record.digest(),
            Some(policy_digest),
            worker_record.evidence_refs.clone(),
        );
        let auth_hash = wormgraph
            .commit_work(&decoded.intent, &worker_record, auth_envelope)
            .await
            .expect("commit_work deve persistir work-authorization");
        let auth_env = wormgraph
            .get(auth_hash)
            .await
            .unwrap()
            .expect("envelope work-authorization deve existir");
        assert_eq!(auth_env.kind, KIND_WORK_AUTHORIZATION);
        assert!(
            auth_env.causal_parents.contains(&input_hash),
            "work-authorization deve encadear o envelope KIND_WORK_INPUT em causal_parents"
        );

        let mut response = json!({
            "record_hash": auth_hash.to_hex(),
            "intent_digest": decoded.intent.digest().to_hex(),
            "worker_digest": worker_record.digest().to_hex(),
        });
        attach_work_input_metadata(
            &mut response,
            Some(input_hash),
            decoded.tau_epistemic_label,
            decoded.adapter_manifest_id.as_deref(),
        );
        assert_eq!(response["input_evidence_hash"], input_hash.to_hex());
        assert_eq!(response["tau_epistemic_label"], "HIPÓTESE");
        assert_eq!(
            response["adapter_manifest_id"],
            "AOS.UCF.ADAPTER:ARKHE-AI-MCP-01"
        );
    }

    #[tokio::test]
    async fn legacy_sync_dispatch_fails_closed_when_warden_w1_denies_or_is_unreachable() {
        use arkhe_core::work::{ContextEntry, ContextKind, RequestIdentity, WorkIntentType};
        use arkhe_core::worker::CognitiveOperation;
        use arkhe_governance::{EvidenceKindRequirement, PolicyResolver, PolicyVerdict};
        use arkhe_kernel::{
            agi_gate::AgiGateBinding,
            broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
            kill_switch_model::EStopState,
            Capability, CapabilityGate, ContainmentGate, HostRsiStepDeltaPayload,
            HostTelemetryPayload,
        };
        use arkhe_warden::{
            canonical_grant_id, CheckGrantRequest, GrantCheckDecision, GrantDenyReason,
            KillHookOutcome, OutcomeReportRecord, RevokedGrantRecord, SignedWardenOrder,
            UnixSocketWardenClient, WardenClient, WardenError, WardenHaltState,
        };
        use arkhe_wormgraph::WormGraph;
        use axum::response::IntoResponse;
        use ed25519_dalek::SigningKey;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;
        use std::time::Duration;

        struct AllowPolicyResolver;
        impl PolicyResolver for AllowPolicyResolver {
            fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
                PolicyVerdict::Allow
            }

            fn required_worker_evidence(
                &self,
                _intent: &WorkIntent,
                _policy: &PolicyBinding,
            ) -> Option<EvidenceKindRequirement> {
                Some(EvidenceKindRequirement {
                    allowed_modules: vec!["analyzer-v1".into()],
                    allowed_operations: vec![CognitiveOperation::Analyze],
                })
            }
        }

        struct OkFormalVerifier;
        impl FormalKernelVerifier for OkFormalVerifier {
            fn verify_state(
                &self,
                _state: &AgiStateMetrics,
            ) -> Result<crate::lean_bridge::AgiVerdictCode, crate::lean_bridge::AgiBridgeError>
            {
                Ok(crate::lean_bridge::AgiVerdictCode::Ok)
            }

            fn verify_authorization(
                &self,
                _metrics: &arkhe_kernel::agi_gate::AgiAuthorizationMetrics,
            ) -> Result<crate::lean_bridge::AgiVerdictCode, crate::lean_bridge::AgiBridgeError>
            {
                Ok(crate::lean_bridge::AgiVerdictCode::Ok)
            }
        }

        struct CountingJournal {
            reserve_calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl AsyncDispatchJournal for CountingJournal {
            async fn check_global_kill_switch(&self) -> Result<(), String> {
                Ok(())
            }

            async fn reserve(
                &self,
                _caller: &str,
                _operation_id: Digest32,
                _binding: Digest32,
            ) -> Result<Reservation, String> {
                self.reserve_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Reservation::Acquired)
            }

            async fn complete(
                &self,
                _caller: &str,
                _operation_id: Digest32,
                _binding: Digest32,
                _receipt: &[u8],
            ) -> Result<(), String> {
                Ok(())
            }
        }

        struct CountingExecutor {
            exec_calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl AsyncCapabilityExecutor for CountingExecutor {
            async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
                self.exec_calls.fetch_add(1, Ordering::SeqCst);
                Ok(format!("executed:{}", intent.operation_id().to_hex()).into_bytes())
            }
        }

        struct StubWarden {
            decision: Result<GrantCheckDecision, String>,
            seen: Arc<Mutex<Vec<CheckGrantRequest>>>,
        }

        #[async_trait::async_trait]
        impl WardenClient for StubWarden {
            async fn check_grant(
                &self,
                request: &CheckGrantRequest,
            ) -> Result<GrantCheckDecision, WardenError> {
                self.seen.lock().unwrap().push(request.clone());
                match &self.decision {
                    Ok(decision) => Ok(decision.clone()),
                    Err(msg) => Err(WardenError::Transport(msg.clone())),
                }
            }

            async fn revoke_grant(
                &self,
                _grant_id: &str,
                _principal: &str,
                _reason: &str,
            ) -> Result<RevokedGrantRecord, WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }

            async fn engage_halt(&self, _reason: &str) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }

            async fn reset_with_signed_order(
                &self,
                _signed_order: &SignedWardenOrder,
            ) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }

            async fn record_outcome(
                &self,
                _order_id: &str,
                _target_address: &str,
                _outcome: KillHookOutcome,
                _detail: &str,
            ) -> Result<OutcomeReportRecord, WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }

            async fn check_zombie_bounds(&self) -> Result<usize, WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }

            async fn check_zombie_bound(
                &self,
                _order_id: &str,
                _target_address: &str,
                _age_ms: u64,
            ) -> Result<(), WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }

            async fn status(&self) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }

            async fn health(&self) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused in test".into()))
            }
        }

        let now = 1_700_000_000i64;
        let sk = SigningKey::from_bytes(&[0x55; 32]);
        let vk = sk.verifying_key();
        let store = WormGraph::new();

        let source = Digest32::blake3(b"TEST:WARDEN:SYNC:SRC", b"v1");
        let params = Digest32::blake3(b"TEST:WARDEN:SYNC:PARAMS", b"v1");
        let analysis = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "analyzer-v1".into(),
            module_version: "1.0.0".into(),
            execution_id: "analysis-warden-sync-1".into(),
            input_digest: source,
            output_digest: params,
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: None,
            formal_invariant_proof: None,
        };
        let analysis_envelope = WormGraph::build_canonical_envelope(
            "WorkerExecutionRecord",
            source,
            analysis.digest(),
            None,
            vec![],
        );
        let analysis_record_hash = store
            .append_verified(analysis_envelope)
            .await
            .expect("admit analysis envelope");

        let target_digest = Digest32::blake3(b"TEST:WARDEN:SYNC:TARGET", b"artifact-1");
        let policy = PolicyBinding {
            policy_id: "sync-warden-policy".into(),
            version: 1,
            policy_digest: Digest32::blake3(b"TEST:WARDEN:SYNC:POLICY", b"v1"),
        };
        let capability_gate = CapabilityGate {
            capabilities: vec![Capability {
                principal: "operator-sync-warden".into(),
                action: "Publish".into(),
                scope: target_digest.to_hex(),
                expires_at: (now as u64) + 3600,
            }],
        };
        let runtime = Runtime {
            gate: ContainmentGate::with_capability_gate(
                AllowPolicyResolver,
                capability_gate,
                EStopState::Nominal,
            )
            .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
            .with_telemetry_verifying_key(vk)
            .with_safety_plane_client(Arc::new(TestNominalSafetyPlaneClient::new())),
        };
        let acal_monitor = AcalMonitorService::new();
        let verifier = OkFormalVerifier;
        let latest_formal_state = Mutex::new(None);

        let make_work = |req_id: &[u8]| {
            let intent = WorkIntent {
                requested_by: "operator-sync-warden".into(),
                intent_type: WorkIntentType::Publish,
                target: target_digest,
                parameters_digest: params,
                context: vec![
                    ContextEntry {
                        kind: ContextKind::SourceReport,
                        hash: source,
                    },
                    ContextEntry {
                        kind: ContextKind::AnalysisRecord,
                        hash: analysis_record_hash,
                    },
                    ContextEntry {
                        kind: ContextKind::Named(format!(
                            "{}0.85",
                            arkhe_kernel::constitutional::PHI_C_SIGNAL_PREFIX
                        )),
                        hash: Digest32::blake3(b"TEST:WARDEN:SYNC:PHIC", b"0.85"),
                    },
                    ContextEntry {
                        kind: ContextKind::Named(format!(
                            "{}prepare_release",
                            arkhe_kernel::constitutional::CONSTITUTION_EFFECT_SIGNAL_PREFIX
                        )),
                        hash: Digest32::blake3(b"TEST:WARDEN:SYNC:EFFECT", b"prepare_release"),
                    },
                ],
                context_refs: vec![],
                request_identity: RequestIdentity::new(req_id),
                claimed_created_at: now,
            };
            let telemetry_payload = HostTelemetryPayload {
                intent_digest: intent.digest(),
                prev_safety_e6: 920_000,
                prev_utility_e6: 860_000,
                prev_capability_e6: 650_000,
                prev_violations: 0,
                next_safety_e6: 950_000,
                next_utility_e6: 880_000,
                next_capability_e6: 720_000,
                next_violations: 0,
                perturbation_radius_e6: Some(10_000),
                rsi_step_delta: Some(HostRsiStepDeltaPayload {
                    weight_norm_e6: 1_000_000,
                    loss_before_e6: 500_000,
                    loss_after_e6: 480_000,
                    entropy_e6: 500_000,
                    min_entropy_e6: 100_000,
                    max_entropy_e6: 900_000,
                    max_loss_delta_e6: 100_000,
                }),
                issued_at: now,
            };
            let telemetry_attestation =
                SignedHostTelemetryBundle::sign(telemetry_payload, &sk).expect("sign telemetry");
            ProposedWork {
                intent,
                worker_record: Some(analysis.clone()),
                telemetry: None,
                telemetry_attestation: Some(telemetry_attestation),
                review_decision: None,
                human_review: None,
                required_channels: vec![],
                payload: None,
                closed_mandate_hex: None,
                authenticated_nonce_hex: None,
                tau_epistemic_label: None,
                adapter_manifest_id: None,
            }
        };

        // 1. Warden W1 nega (GrantRevoked): deve falhar fechado antes de journal.reserve e executor.execute.
        let reserve_calls = Arc::new(AtomicUsize::new(0));
        let exec_calls = Arc::new(AtomicUsize::new(0));
        let journal = CountingJournal {
            reserve_calls: reserve_calls.clone(),
        };
        let executor = CountingExecutor {
            exec_calls: exec_calls.clone(),
        };
        let seen_deny = Arc::new(Mutex::new(Vec::new()));
        let denying_warden = StubWarden {
            decision: Ok(GrantCheckDecision::Deny {
                reason: GrantDenyReason::GrantRevoked,
                detail: "grant revogado em teste".into(),
                epoch: 7,
                revoked_at_unix: Some(now - 10),
            }),
            seen: seen_deny.clone(),
        };

        let deny_err = commit_protected_via_canonical_pipeline(
            &runtime,
            &store,
            Some((&journal, &executor, &denying_warden)),
            None,
            &acal_monitor,
            Some(&verifier),
            Some(&vk),
            &latest_formal_state,
            &policy,
            make_work(b"req-warden-sync-deny"),
            now,
            Locale::PtBr,
        )
        .await
        .expect_err("despacho síncrono deve falhar fechado quando Warden W1 nega");

        let deny_resp = deny_err.into_response();
        assert_eq!(deny_resp.status(), StatusCode::FORBIDDEN);
        let deny_body = axum::body::to_bytes(deny_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let deny_json: Value = serde_json::from_slice(&deny_body).unwrap();
        assert_eq!(deny_json["code"], "WARDEN_DENIED", "deny_json={deny_json}");
        assert_eq!(
            reserve_calls.load(Ordering::SeqCst),
            0,
            "journal.reserve não pode ser chamado quando Warden W1 nega"
        );
        assert_eq!(
            exec_calls.load(Ordering::SeqCst),
            0,
            "executor.execute não pode ser chamado quando Warden W1 nega"
        );
        assert_eq!(seen_deny.lock().unwrap().len(), 1);

        // 2. Warden W1 inacessível (socket Unix inexistente): deve falhar fechado antes de journal.reserve e executor.execute.
        let unreachable_socket = std::env::temp_dir().join(format!(
            "arkhe-warden-unreachable-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&unreachable_socket);
        let unreachable_warden =
            UnixSocketWardenClient::new(unreachable_socket, Duration::from_millis(200));

        let unreach_err = commit_protected_via_canonical_pipeline(
            &runtime,
            &store,
            Some((&journal, &executor, &unreachable_warden)),
            None,
            &acal_monitor,
            Some(&verifier),
            Some(&vk),
            &latest_formal_state,
            &policy,
            make_work(b"req-warden-sync-unreach"),
            now,
            Locale::PtBr,
        )
        .await
        .expect_err("despacho síncrono deve falhar fechado quando Warden W1 está inacessível");

        let unreach_resp = unreach_err.into_response();
        assert_eq!(unreach_resp.status(), StatusCode::FORBIDDEN);
        let unreach_body = axum::body::to_bytes(unreach_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let unreach_json: Value = serde_json::from_slice(&unreach_body).unwrap();
        assert_eq!(unreach_json["code"], "WARDEN_DENIED");
        assert_eq!(
            reserve_calls.load(Ordering::SeqCst),
            0,
            "journal.reserve não pode ser chamado quando Warden W1 está inacessível"
        );
        assert_eq!(
            exec_calls.load(Ordering::SeqCst),
            0,
            "executor.execute não pode ser chamado quando Warden W1 está inacessível"
        );

        // 3. Controle positivo: quando Warden W1 autoriza, o despacho síncrono executa normalmente.
        let seen_allow = Arc::new(Mutex::new(Vec::new()));
        let allowing_warden = StubWarden {
            decision: Ok(GrantCheckDecision::Allow {
                epoch: 7,
                checked_at_unix: now,
            }),
            seen: seen_allow.clone(),
        };

        let ok_val = commit_protected_via_canonical_pipeline(
            &runtime,
            &store,
            Some((&journal, &executor, &allowing_warden)),
            None,
            &acal_monitor,
            Some(&verifier),
            Some(&vk),
            &latest_formal_state,
            &policy,
            make_work(b"req-warden-sync-allow"),
            now,
            Locale::PtBr,
        )
        .await
        .expect("despacho síncrono deve concluir quando Warden W1 autoriza");

        assert!(ok_val.get("execution_receipt_digest").is_some());
        assert_eq!(reserve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
        let captured = seen_allow.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let expected_scope = target_digest.to_hex();
        assert_eq!(captured[0].principal, "operator-sync-warden");
        assert_eq!(captured[0].action, "Publish");
        assert_eq!(captured[0].scope, expected_scope);
        assert_eq!(
            captured[0].grant_id,
            canonical_grant_id("operator-sync-warden", "Publish", &expected_scope)
        );
        assert_eq!(captured[0].now_unix, now);
    }

    #[tokio::test]
    async fn post_work_simple_rejects_missing_telemetry_and_propagates_tau_and_manifest_to_work_input(
    ) {
        let mut state = crate::server::probe_tests::build_test_live_state(None, None);
        let delegation_key = b"test-simple-work-telemetry-tau-key".to_vec();
        {
            let s = Arc::get_mut(&mut state).expect("fresh Arc<LiveState>");
            s.allow_static_dev_token = false;
            s.delegation_key = Some(delegation_key.clone());
        }
        let app = build_router(state);
        let now = current_unix_secs(Locale::PtBr).unwrap();

        let sign_submit = |jti: &str| {
            let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
                tenant_id: "mcp-tenant-01".into(),
                iss: "arkhe-ai-mcp".into(),
                aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
                scope: format!(
                    "{} {}",
                    arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT,
                    crate::http_auth::SCOPE_EVIDENCE_WRITE
                ),
                iat: now - 5,
                exp: now + 60,
                jti: jti.into(),
            };
            arkhe_runtime_client::sign_delegated_runtime_token(&claims, &delegation_key).unwrap()
        };

        // 1. POST /v1/work/simple sem telemetry e sem worker_record deve falhar fechado
        //    com 400 MISSING_WORKER_OR_TELEMETRY (jamais sintetizar telemetria hardcoded).
        let missing_telemetry_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work/simple")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", sign_submit("jti-simple-no-telemetry")),
                    )
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .body(Body::from(
                        json!({
                            "prompt": "executar acao protegida sem telemetria",
                            "capability": "publish"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            missing_telemetry_resp.status(),
            StatusCode::BAD_REQUEST,
            "POST /v1/work/simple sem telemetria real nem worker_record deve falhar fechado com 400"
        );
        let missing_body: Value = serde_json::from_slice(
            &to_bytes(missing_telemetry_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            missing_body["code"], "MISSING_WORKER_OR_TELEMETRY",
            "sem telemetria real deve retornar MISSING_WORKER_OR_TELEMETRY (não sintetizar TelemetryInput): {missing_body}"
        );

        // 2. Rótulo τ auto-autorizante `CONFIRMADO` deve falhar fechado em POST /v1/work/simple.
        let forged_tau_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work/simple")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", sign_submit("jti-simple-forged-tau")),
                    )
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .body(Body::from(
                        json!({
                            "prompt": "tentar auto-autorizacao",
                            "capability": "publish",
                            "tau_epistemic_label": "CONFIRMADO"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            forged_tau_resp.status().is_client_error(),
            "rótulo τ auto-autorizante `CONFIRMADO` deve falhar fechado em POST /v1/work/simple, status={}",
            forged_tau_resp.status()
        );

        // 3. `adapter_manifest_id` inválido com `tau_epistemic_label` válido deve ser rejeitado
        //    por `commit_proposed_work_inner` com 400 INVALID_ADAPTER_MANIFEST_ID.
        let bad_manifest_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work/simple")
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", sign_submit("jti-simple-bad-manifest")),
                    )
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "3")
                    .body(Body::from(
                        json!({
                            "prompt": "validar manifesto invalido",
                            "capability": "publish",
                            "tau_epistemic_label": "HIPÓTESE",
                            "adapter_manifest_id": "../escape"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_manifest_resp.status(), StatusCode::BAD_REQUEST);
        let bad_manifest_body: Value =
            serde_json::from_slice(&to_bytes(bad_manifest_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(bad_manifest_body["code"], "INVALID_ADAPTER_MANIFEST_ID");

        // 4. Propagação real de `tau_epistemic_label`, `adapter_manifest_id` e `context_refs`
        //    em `build_proposed_work_from_simple` -> envelope `KIND_WORK_INPUT` sem síntese de telemetria.
        let ctx_ref = Digest32::blake3(b"TEST:SIMPLE_WORK:CTX\0", b"causal-context-1");
        let simple_req: SimpleWorkRequest = serde_json::from_value(json!({
            "prompt": "propagar metadados reais",
            "capability": "publish",
            "tau_epistemic_label": "HIPÓTESE",
            "adapter_manifest_id": "AOS.UCF.ADAPTER:ARKHE-AI-MCP-01",
            "context_refs": [ctx_ref],
        }))
        .expect("SimpleWorkRequest deve aceitar tau_epistemic_label, adapter_manifest_id e context_refs");

        let proposed = build_proposed_work_from_simple(simple_req, "mcp-tenant-01", now)
            .expect("tradução de SimpleWorkRequest válido deve suceder");
        assert!(
            proposed.telemetry.is_none(),
            "build_proposed_work_from_simple não deve sintetizar TelemetryInput quando omitido"
        );
        assert_eq!(proposed.intent.context_refs, vec![ctx_ref]);
        assert_eq!(
            proposed.tau_epistemic_label,
            Some(arkhe_runtime_client::TauEpistemicLabel::Hipotese)
        );
        assert_eq!(
            proposed.adapter_manifest_id.as_deref(),
            Some("AOS.UCF.ADAPTER:ARKHE-AI-MCP-01")
        );

        let wormgraph = WormGraph::new();
        let policy_digest = Digest32::blake3(b"TEST:POLICY\0", b"simple-work-input-policy-v1");
        let input_hash = persist_work_input_envelope_if_present(
            &wormgraph,
            proposed.intent.digest(),
            proposed.tau_epistemic_label,
            proposed.adapter_manifest_id.as_deref(),
            policy_digest,
            Locale::PtBr,
        )
        .await
        .expect("persistência do envelope KIND_WORK_INPUT deve suceder")
        .expect("envelope KIND_WORK_INPUT deve ser persistido para SimpleWorkRequest");

        let persisted = wormgraph
            .get(input_hash)
            .await
            .unwrap()
            .expect("envelope KIND_WORK_INPUT deve existir no WormGraph");
        assert_eq!(persisted.kind, KIND_WORK_INPUT);
        assert_eq!(persisted.subject, proposed.intent.digest());
        assert_eq!(
            persisted.payload_digest,
            compute_work_input_provenance_digest(
                proposed.intent.digest(),
                Some(arkhe_runtime_client::TauEpistemicLabel::Hipotese),
                Some("AOS.UCF.ADAPTER:ARKHE-AI-MCP-01"),
            )
        );
    }
}
