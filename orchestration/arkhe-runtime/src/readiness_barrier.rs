//! Contrato de boot e barreira fail-closed de prontidão (`/readyz`) para
//! reconciliação pós-crash no `arkhe-runtime`.
//!
//! Exige explicitamente zero entradas pendentes no estado
//! `DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED` (incluindo slots persistidos
//! `UNCERTAIN` e `RECONCILIATION_REQUIRED`) antes que `/readyz` possa retornar
//! `200 OK`. Qualquer entrada pendente, falha na consulta ou timeout mantém o
//! daemon em `503 Service Unavailable` (fail-closed) com diagnóstico claro em
//! `pt-BR`, sem vazar credenciais ou detalhes internos de banco de dados.

use arkhe_health::{ComponentStatus, HealthRegistry, DEFAULT_CHECK_TIMEOUT};
use async_trait::async_trait;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Código canônico do estado de despacho incerto que exige reconciliação pós-crash.
pub const DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED: &str =
    "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED";

/// Nome canônico do componente da barreira no relatório de `/readyz`.
pub const POST_CRASH_RECONCILIATION_COMPONENT: &str = "post_crash_reconciliation_barrier";

/// Retorna `true` se o estado persistido representa uma entrada pendente que
/// exige reconciliação antes de liberar prontidão pós-crash.
pub fn is_pending_reconciliation_state(state: &str) -> bool {
    matches!(
        state.trim(),
        "UNCERTAIN" | "RECONCILIATION_REQUIRED" | DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED
    )
}

/// Fonte assíncrona consultada pela barreira de boot/prontidão para contabilizar
/// entradas pendentes em `DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED`.
#[async_trait]
pub trait PostCrashReconciliationSource: Send + Sync {
    /// Retorna a quantidade atual de entradas pendentes que exigem reconciliação
    /// pós-crash antes que o runtime possa aceitar novo tráfego.
    async fn pending_reconciliation_count(&self) -> Result<usize, String>;
}

/// Fonte explícita para modos sem pipeline de despacho acoplado (zero pendências).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoPendingReconciliationSource;

#[async_trait]
impl PostCrashReconciliationSource for NoPendingReconciliationSource {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        Ok(0)
    }
}

/// Resultado da avaliação da barreira de reconciliação pós-crash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationBarrierStatus {
    /// Zero entradas pendentes em `DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED`.
    Ready,
    /// Há uma ou mais entradas pendentes exigindo reconciliação pós-crash.
    BlockedPendingReconciliation { pending_count: usize },
    /// A consulta à barreira falhou ou excedeu o timeout (fail-closed).
    Unavailable,
}

impl ReconciliationBarrierStatus {
    /// Retorna `true` somente quando a barreira confirma zero entradas pendentes.
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Converte o resultado da barreira para [`ComponentStatus`].
    pub fn component_status(&self) -> ComponentStatus {
        ComponentStatus::from_ready(self.is_ready())
    }
}

/// Sub-relatório estruturado da barreira de reconciliação pós-crash em `/readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationBarrierReport {
    pub status: ComponentStatus,
    pub pending_reconciliation_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_code: Option<String>,
}

/// Relatório JSON retornado por `GET /readyz` no `arkhe-runtime`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessReport {
    pub service: String,
    pub status: ComponentStatus,
    pub ready: bool,
    pub components: BTreeMap<String, ComponentStatus>,
    pub reconciliation_barrier: ReconciliationBarrierReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Barreira de boot/prontidão que exige zero entradas pendentes em
/// `DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED` com timeout estrito (fail-closed).
#[derive(Clone)]
pub struct PostCrashReconciliationBarrier {
    source: Arc<dyn PostCrashReconciliationSource>,
    timeout: Duration,
}

impl PostCrashReconciliationBarrier {
    /// Cria uma barreira com o timeout padrão (`DEFAULT_CHECK_TIMEOUT`).
    pub fn new(source: Arc<dyn PostCrashReconciliationSource>) -> Self {
        Self {
            source,
            timeout: DEFAULT_CHECK_TIMEOUT,
        }
    }

    /// Cria uma barreira explicitamente sem pipeline de despacho acoplado.
    pub fn no_dispatch_pipeline() -> Self {
        Self::new(Arc::new(NoPendingReconciliationSource))
    }

    /// Configura o timeout máximo da sonda da barreira.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Avalia a barreira de forma estritamente fail-closed:
    /// - `Ok(0)` -> [`ReconciliationBarrierStatus::Ready`]
    /// - `Ok(n)` (`n > 0`) -> [`ReconciliationBarrierStatus::BlockedPendingReconciliation`]
    /// - `Err(_)` ou timeout -> [`ReconciliationBarrierStatus::Unavailable`]
    pub async fn evaluate(&self) -> ReconciliationBarrierStatus {
        match tokio::time::timeout(self.timeout, self.source.pending_reconciliation_count()).await {
            Ok(Ok(0)) => ReconciliationBarrierStatus::Ready,
            Ok(Ok(pending_count)) => {
                ReconciliationBarrierStatus::BlockedPendingReconciliation { pending_count }
            }
            Ok(Err(_)) | Err(_) => ReconciliationBarrierStatus::Unavailable,
        }
    }
}

/// Portão completo de prontidão do `arkhe-runtime` combinando o [`HealthRegistry`]
/// de dependências (ex.: `evidence_store`) com a [`PostCrashReconciliationBarrier`].
#[derive(Clone)]
pub struct RuntimeReadinessGate {
    health_registry: Arc<HealthRegistry>,
    reconciliation_barrier: Arc<PostCrashReconciliationBarrier>,
}

impl RuntimeReadinessGate {
    /// Cria o portão unificado de vivacidade (`/healthz`) e prontidão (`/readyz`).
    pub fn new(
        health_registry: Arc<HealthRegistry>,
        reconciliation_barrier: Arc<PostCrashReconciliationBarrier>,
    ) -> Self {
        Self {
            health_registry,
            reconciliation_barrier,
        }
    }

    /// Retorna o registro de vivacidade/dependências subjacente.
    pub fn health_registry(&self) -> &Arc<HealthRegistry> {
        &self.health_registry
    }

    /// Avalia simultaneamente as sondas de dependência e a barreira pós-crash.
    ///
    /// Só retorna `200 OK` quando todas as dependências estão `Ready` **e** há
    /// exatamente zero entradas pendentes em `DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED`.
    pub async fn evaluate(&self) -> (StatusCode, ReadinessReport) {
        let (health_report, barrier_status) = tokio::join!(
            self.health_registry.readiness(),
            self.reconciliation_barrier.evaluate(),
        );

        let mut components = health_report.components;
        components.insert(
            POST_CRASH_RECONCILIATION_COMPONENT.to_string(),
            barrier_status.component_status(),
        );

        let (barrier_report, barrier_diagnostic) = match barrier_status {
            ReconciliationBarrierStatus::Ready => (
                ReconciliationBarrierReport {
                    status: ComponentStatus::Ready,
                    pending_reconciliation_count: 0,
                    state_code: None,
                },
                None,
            ),
            ReconciliationBarrierStatus::BlockedPendingReconciliation { pending_count } => {
                let msg = if pending_count == 1 {
                    format!(
                        "Prontidão bloqueada (fail-closed): há 1 entrada pendente em {DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED} aguardando reconciliação pós-crash."
                    )
                } else {
                    format!(
                        "Prontidão bloqueada (fail-closed): há {pending_count} entradas pendentes em {DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED} aguardando reconciliação pós-crash."
                    )
                };
                (
                    ReconciliationBarrierReport {
                        status: ComponentStatus::Unavailable,
                        pending_reconciliation_count: pending_count,
                        state_code: Some(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED.to_string()),
                    },
                    Some(msg),
                )
            }
            ReconciliationBarrierStatus::Unavailable => (
                ReconciliationBarrierReport {
                    status: ComponentStatus::Unavailable,
                    pending_reconciliation_count: 0,
                    state_code: Some(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED.to_string()),
                },
                Some(format!(
                    "Prontidão bloqueada (fail-closed): barreira de reconciliação pós-crash indisponível ao verificar pendências em {DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED}."
                )),
            ),
        };

        let ready = health_report.ready && barrier_status.is_ready();
        let diagnostic = barrier_diagnostic.or_else(|| {
            if !health_report.ready {
                Some(
                    "Prontidão bloqueada (fail-closed): uma ou mais dependências críticas do runtime estão indisponíveis."
                        .to_string(),
                )
            } else {
                None
            }
        });

        let report = ReadinessReport {
            service: health_report.service,
            status: ComponentStatus::from_ready(ready),
            ready,
            components,
            reconciliation_barrier: barrier_report,
            diagnostic,
        };

        let status_code = if ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (status_code, report)
    }
}

/// Monta as rotas não autenticadas `GET /healthz` e `GET /readyz` protegidas
/// pelo [`RuntimeReadinessGate`].
pub fn health_and_readyz_router(gate: Arc<RuntimeReadinessGate>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .with_state(gate)
}

async fn healthz_handler(State(gate): State<Arc<RuntimeReadinessGate>>) -> Response {
    (StatusCode::OK, Json(gate.health_registry().liveness())).into_response()
}

async fn readyz_handler(State(gate): State<Arc<RuntimeReadinessGate>>) -> Response {
    let (status, report) = gate.evaluate().await;
    (status, Json(report)).into_response()
}
