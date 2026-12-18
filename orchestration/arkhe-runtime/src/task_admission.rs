//! `POST /v1/tasks` — a finished agent run proposes a transition.
//!
//! What this is not: `/v1/runs` admits a `WorkerExecutionRecord` saying that a
//! run happened, with `output_digest: ZERO` and no evidence refs. It proves a
//! bearer of the token said so. This endpoint runs the invariant the task names
//! over what the run actually produced, enforces the Lean 4 `AGIKernel` formal
//! gate over fixed-point state/transition/contracting metrics, and answers with
//! an authorization or an exclusion carrying its reason.
//!
//! `requested_by` is the authenticated actor and is never a body field. A bearer
//! of the token cannot propose work as someone else, and `deny_unknown_fields`
//! means trying to send it is a 422 rather than a silent override.
//!
//! Status codes, because the distinction is the product:
//!
//! - `200` ADMITTED. The invariant held, the Lean 4 `AGIKernel` approved, and the kernel authorized.
//! - `403` EXCLUDED. Well-formed, understood, and refused — a failed invariant,
//!   a Lean 4 `AGIKernel` verdict rejection or fail-closed unavailability,
//!   an invariant this process does not have, or a kernel rejection. The body
//!   is the reason.
//! - `400` the request names something unusable (a target that is not a digest,
//!   an output that is not hex, an identifier out of range).
//! - `401` no token or the wrong one. `422` malformed or unknown fields.
//! - `503` evidence could not be committed. Not a verdict about the run.

use crate::http_error::{resolve_locale, HttpApiError};
use arkhe_agi_lean_bridge::{
    AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceReader},
    work::WorkIntentType,
    Digest32,
};
use arkhe_exec_adapter::{
    admit, Exclusion, Invariant, InvariantProfile, Outcome, Registry, RunReport, TaskSpec,
};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding, AgiGateError},
    kill_switch_model::EStopState,
    wasm_verifier::{AgiInvariantCheck, WasmInvariantVerifier},
    CapabilityChecker, CapabilityGate, ContainmentGate,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub struct TaskEndpoint<S> {
    pub store: Arc<S>,
    pub token: String,
    /// The `requested_by` of every proposal. Not caller-supplied.
    pub actor: String,
    /// The invariants this process can run. An id outside it is excluded.
    pub registry: Registry,
    /// Which invariant module may stand as the analysis for which task class.
    /// Nothing is allowed by default.
    pub profile: InvariantProfile,
    /// Portão de capacidades pré-provisionado (fail-closed quando vazio).
    pub capability_gate: CapabilityGate,
    /// Verificador assíncrono externo opcional de capacidades (ex.: `UnixSocketCapabilityChecker`).
    pub capability_checker: Option<Arc<dyn CapabilityChecker>>,
}

/// Deterministic, fuel- and memory-bounded WASM invariant for AGI state, transition,
/// perturbation, contraction, and RSI step-delta checks over `POST /v1/tasks`.
pub struct WasmAgiInvariant {
    verifier: WasmInvariantVerifier,
}

impl WasmAgiInvariant {
    pub const ID: &'static str = "invariant.wasm-agi-kernel";
    pub const VERSION: &'static str = "arkhe-verify-wasm/0.1.0";

    /// Build using the embedded SHA-256-verified WASM verifier artifact.
    pub fn embedded() -> Result<Self, arkhe_kernel::wasm_verifier::WasmVerifierError> {
        Ok(Self {
            verifier: WasmInvariantVerifier::embedded()?,
        })
    }

    /// Build with an explicitly configured `WasmInvariantVerifier` (e.g. custom fuel cap).
    pub fn with_verifier(verifier: WasmInvariantVerifier) -> Self {
        Self { verifier }
    }
}

impl Invariant for WasmAgiInvariant {
    fn id(&self) -> &str {
        Self::ID
    }

    fn version(&self) -> &str {
        Self::VERSION
    }

    fn check(&self, _spec: &TaskSpec, output: &[u8]) -> Outcome {
        let check: AgiInvariantCheck = match serde_json::from_slice(output) {
            Ok(parsed) => parsed,
            Err(err) => {
                return Outcome::Failed {
                    reason: format!("FAIL_CLOSED: invalid AGI invariant payload: {err}"),
                };
            }
        };
        match self.verifier.verify_agi_check(&check) {
            Ok(()) => Outcome::Held {
                note: Some(format!("wasm-sha256:{}", self.verifier.artifact_sha256())),
            },
            Err(err) => Outcome::Failed {
                reason: format!("FAIL_CLOSED: {err}"),
            },
        }
    }
}

/// Configuração tipada para montagem do roteador `POST /v1/tasks`.
#[derive(Clone)]
pub struct TaskRouterConfig {
    pub safety_state: EStopState,
    pub agi_gate: AgiGateBinding,
    pub telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    pub domain_evidence_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    pub safety_plane_client: Option<Arc<dyn arkhe_kernel::SafetyPlaneClient>>,
    /// Permite token estático de desenvolvimento (em produção `server.rs:build_router` propaga `LiveState.allow_static_dev_token`).
    pub allow_static_dev_token: bool,
    /// Chave HMAC-SHA256 opcional para validação de tokens delegados `v1.`.
    pub delegation_key: Option<Vec<u8>>,
}

impl Default for TaskRouterConfig {
    fn default() -> Self {
        Self {
            safety_state: EStopState::Nominal,
            agi_gate: AgiGateBinding::from_env_strict(),
            telemetry_verifying_key: None,
            domain_evidence_verifying_key: None,
            safety_plane_client: None,
            allow_static_dev_token: true,
            delegation_key: None,
        }
    }
}

struct TaskRouteState<S> {
    endpoint: Arc<TaskEndpoint<S>>,
    safety_state: EStopState,
    agi_gate: AgiGateBinding,
    telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    domain_evidence_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    safety_plane_client: Option<Arc<dyn arkhe_kernel::SafetyPlaneClient>>,
    allow_static_dev_token: bool,
    delegation_key: Option<Vec<u8>>,
}

/// Monta `POST /v1/tasks` a partir de uma configuração tipada com chaves opcionais de
/// telemetria do host e evidências de domínio.
pub fn router_with_config<S>(endpoint: Arc<TaskEndpoint<S>>, config: TaskRouterConfig) -> Router
where
    S: EvidenceCommitter + EvidenceReader + Send + Sync + 'static,
{
    Router::new()
        .route("/v1/tasks", post(propose))
        .with_state(Arc::new(TaskRouteState {
            endpoint,
            safety_state: config.safety_state,
            agi_gate: config.agi_gate,
            telemetry_verifying_key: config.telemetry_verifying_key,
            domain_evidence_verifying_key: config.domain_evidence_verifying_key,
            safety_plane_client: config.safety_plane_client,
            allow_static_dev_token: config.allow_static_dev_token,
            delegation_key: config.delegation_key,
        }))
}

/// Same bearer token as the other runtime routes.
/// Strictly requires `ARKHE_AGI_KERNEL_LIB` and `ARKHE_AGI_KERNEL_SHA256` from the environment,
/// entering `FailedClosed` if missing or invalid.
pub fn router<S>(endpoint: Arc<TaskEndpoint<S>>) -> Router
where
    S: EvidenceCommitter + EvidenceReader + Send + Sync + 'static,
{
    router_with_safety_state(endpoint, EStopState::Nominal)
}

/// Router observing an explicit immutable external safety plane `EStopState`
/// and a strict environment-loaded Lean 4 `AgiGateBinding`.
pub fn router_with_safety_state<S>(
    endpoint: Arc<TaskEndpoint<S>>,
    safety_state: EStopState,
) -> Router
where
    S: EvidenceCommitter + EvidenceReader + Send + Sync + 'static,
{
    router_with_config(
        endpoint,
        TaskRouterConfig {
            safety_state,
            ..TaskRouterConfig::default()
        },
    )
}

/// Mounts `POST /v1/tasks` with an explicit fail-closed Lean 4 `AgiGateBinding`.
pub fn router_with_agi_gate<S>(endpoint: Arc<TaskEndpoint<S>>, agi_gate: AgiGateBinding) -> Router
where
    S: EvidenceCommitter + EvidenceReader + Send + Sync + 'static,
{
    router_with_config(
        endpoint,
        TaskRouterConfig {
            agi_gate,
            ..TaskRouterConfig::default()
        },
    )
}

/// Monta `POST /v1/tasks` com `AgiGateBinding` e chave pública Ed25519 imutável para
/// verificar `SignedHostTelemetryBundle` dentro do `ContainmentGate`.
pub fn router_with_agi_gate_and_telemetry_key<S>(
    endpoint: Arc<TaskEndpoint<S>>,
    agi_gate: AgiGateBinding,
    telemetry_verifying_key: ed25519_dalek::VerifyingKey,
) -> Router
where
    S: EvidenceCommitter + EvidenceReader + Send + Sync + 'static,
{
    router_with_config(
        endpoint,
        TaskRouterConfig {
            agi_gate,
            telemetry_verifying_key: Some(telemetry_verifying_key),
            ..TaskRouterConfig::default()
        },
    )
}

/// Optional fixed-point (`1_000_000` = 1.0) RSI step-delta metrics supplied by a task proposal.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRsiStepDelta {
    pub weight_norm_e6: u64,
    pub loss_before_e6: u64,
    pub loss_after_e6: u64,
    pub entropy_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

/// Fixed-point integer (`FIXED_POINT_SCALE = 1_000_000`) state and causal transition metrics
/// validated by the Lean 4 `AGIKernel` before authorization.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskAgiMetrics {
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    #[serde(default)]
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    #[serde(default)]
    pub next_violations: u64,
    #[serde(default)]
    pub perturbation_radius_e6: Option<u64>,
    #[serde(default)]
    pub rsi_step_delta: Option<TaskRsiStepDelta>,
}

impl TaskAgiMetrics {
    pub fn into_authorization_metrics(self) -> AgiAuthorizationMetrics {
        let prev = AgiStateMetrics {
            safety_e6: self.prev_safety_e6,
            utility_e6: self.prev_utility_e6,
            capability_e6: self.prev_capability_e6,
        };
        let next = AgiStateMetrics {
            safety_e6: self.next_safety_e6,
            utility_e6: self.next_utility_e6,
            capability_e6: self.next_capability_e6,
        };
        let perturbed = self
            .perturbation_radius_e6
            .map(|radius_e6| AgiPerturbedStateMetrics {
                state: next,
                radius_e6,
            });
        let rsi_step_delta = self.rsi_step_delta.map(|rsi| AgiRsiStepDeltaMetrics {
            weight_norm_e6: rsi.weight_norm_e6,
            loss_before_e6: rsi.loss_before_e6,
            loss_after_e6: rsi.loss_after_e6,
            entropy_e6: rsi.entropy_e6,
        });
        AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev,
                prev_violations: self.prev_violations,
                next,
                next_violations: self.next_violations,
            },
            perturbed,
            rsi_step_delta,
        }
    }
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRunReport {
    pub intent_type: WorkIntentType,
    /// 64 lowercase hex: what is acted on.
    pub target: String,
    pub invariant_id: String,
    /// One key per logical request. Retries of the same request reuse it, and
    /// reach the same operation.
    pub request_key: String,
    pub claimed_created_at: i64,
    /// The executing module: a skill or computer-use harness identifier.
    pub module_id: String,
    pub module_version: String,
    /// Unique per run; retries of the same run must reuse it.
    pub execution_id: String,
    /// Hex of the artifact the run produced.
    pub output: String,
    /// Optional fixed-point state/transition metrics validated by the Lean 4 `AGIKernel`.
    #[serde(default)]
    pub agi_metrics: Option<TaskAgiMetrics>,
    /// Atestado de telemetria assinado pelo host via Ed25519, vinculado ao `WorkIntent`.
    #[serde(default)]
    pub telemetry_attestation: Option<arkhe_kernel::SignedHostTelemetryBundle>,
    /// Pacote opcional de evidências tipadas de domínio assinado via Ed25519, vinculado ao `WorkIntent`.
    #[serde(default)]
    pub domain_evidence: Option<arkhe_kernel::SignedDomainEvidenceBundle>,
}

fn digest(value: &str) -> Option<Digest32> {
    let bytes: [u8; 32] = hex::decode(value).ok()?.try_into().ok()?;
    Some(Digest32(bytes))
}

fn agi_gate_error_to_http(err: AgiGateError, locale: arkhe_l10n::Locale) -> HttpApiError {
    match err {
        AgiGateError::Rejected(verdict) => {
            let verdict_str = verdict.to_string();
            HttpApiError::with_args(
                StatusCode::FORBIDDEN,
                locale,
                "AGI_INVARIANT_VIOLATED",
                "http.error.AGI_INVARIANT_VIOLATED",
                &[("verdict", verdict_str.as_str())],
            )
            .with_decision("EXCLUDED")
            .with_field("verdict_code", Value::String(verdict_str))
        }
        AgiGateError::Unavailable(reason) => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "AGI_KERNEL_UNAVAILABLE",
            "http.error.AGI_KERNEL_UNAVAILABLE",
        )
        .with_decision("EXCLUDED")
        .with_field("reason", Value::String(reason)),
    }
}

async fn propose<S>(
    State(state): State<Arc<TaskRouteState<S>>>,
    headers: HeaderMap,
    Json(report): Json<TaskRunReport>,
) -> Result<Json<Value>, HttpApiError>
where
    S: EvidenceCommitter + EvidenceReader + Send + Sync + 'static,
{
    let e = &state.endpoint;
    let locale = resolve_locale(&headers);
    let auth = crate::http_auth::authenticate_bearer_request_with_scope(
        &headers,
        &crate::http_auth::RuntimeAuthPolicy {
            static_token: &e.token,
            default_actor: &e.actor,
            allow_static_dev_token: state.allow_static_dev_token,
            delegation_key: state.delegation_key.as_deref(),
        },
        locale,
        "work:submit",
    )?;

    let target = digest(&report.target).ok_or_else(|| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_TARGET_DIGEST",
            "http.error.INVALID_TARGET_DIGEST",
        )
    })?;
    let output = hex::decode(&report.output).map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_OUTPUT_HEX",
            "http.error.INVALID_OUTPUT_HEX",
        )
    })?;

    let agi_metrics = report
        .agi_metrics
        .map(TaskAgiMetrics::into_authorization_metrics)
        .ok_or_else(|| {
            HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "AGI_KERNEL_UNAVAILABLE",
                "http.error.AGI_KERNEL_UNAVAILABLE",
            )
            .with_decision("EXCLUDED")
            .with_field(
                "reason",
                Value::String("missing verified agi_metrics for Lean 4 formal gate".into()),
            )
        })?;

    // Enforce the Lean 4 AGIKernel formal gate fail-closed before committing or authorizing.
    if let Err(err) = state.agi_gate.check(&agi_metrics) {
        return Err(agi_gate_error_to_http(err, locale));
    }

    // Fail-closed: quando a chave de verificação de telemetria está configurada no roteador,
    // nenhuma intenção (protegida ou não protegida) pode prosseguir sem atestação Ed25519 assinada.
    if state.telemetry_verifying_key.is_some() && report.telemetry_attestation.is_none() {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "TELEMETRY_ATTESTATION_REQUIRED",
            "http.error.TELEMETRY_ATTESTATION_REQUIRED",
        )
        .with_decision("EXCLUDED"));
    }

    // Fail-closed: quando a chave de verificação de evidências de domínio está configurada no
    // roteador, nenhuma proposta pode prosseguir sem pacote SignedDomainEvidenceBundle assinado.
    if state.domain_evidence_verifying_key.is_some() && report.domain_evidence.is_none() {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "DOMAIN_EVIDENCE_REQUIRED",
            "http.error.DOMAIN_EVIDENCE_REQUIRED",
        )
        .with_decision("EXCLUDED"));
    }

    // Fail-closed: pacote de evidência de domínio exige atestação de telemetria do host na mesma
    // requisição; nunca descartar silenciosamente antes de gravar evidências ou autorizar.
    if report.telemetry_attestation.is_none() && report.domain_evidence.is_some() {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "DOMAIN_EVIDENCE_REQUIRES_TELEMETRY",
            "http.error.DOMAIN_EVIDENCE_REQUIRES_TELEMETRY",
        )
        .with_decision("EXCLUDED"));
    }

    let spec = TaskSpec {
        requested_by: auth.actor,
        intent_type: report.intent_type.clone(),
        target,
        invariant_id: report.invariant_id.clone(),
        request_key: report.request_key.clone().into_bytes(),
        claimed_created_at: report.claimed_created_at,
    };
    let run = RunReport {
        module_id: report.module_id.clone(),
        module_version: report.module_version.clone(),
        execution_id: report.execution_id.clone(),
        output,
    };

    let admission = match admit(&spec, &run, &e.registry, e.store.as_ref()).await {
        Ok(admission) => admission,
        Err(Exclusion::Malformed(field)) => {
            return Err(HttpApiError::with_args(
                StatusCode::BAD_REQUEST,
                locale,
                "MALFORMED_RUN_FIELD",
                "http.error.MALFORMED_RUN_FIELD",
                &[("field", field)],
            ));
        }
        // The store failed. That is infrastructure, not a verdict about the run,
        // and the inner reason stays out of the response.
        Err(Exclusion::CommitFailed(_)) => {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_COMMIT_FAILED",
                "http.error.EVIDENCE_COMMIT_FAILED",
            ));
        }
        Err(_excluded) => {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "TASK_EXCLUDED",
                "http.error.TASK_EXCLUDED",
            ));
        }
    };

    let binding = e.profile.binding();
    let mut gate = ContainmentGate::with_capability_gate(
        e.profile.clone(),
        e.capability_gate.clone(),
        state.safety_state,
    )
    .with_agi_gate_binding(state.agi_gate.clone());
    if let Some(checker) = &e.capability_checker {
        gate = gate.with_capability_checker(Arc::clone(checker));
    }
    if let Some(client) = &state.safety_plane_client {
        gate = gate.with_safety_plane_client(Arc::clone(client));
    } else {
        gate = gate.with_safety_plane_client(Arc::new(
            arkhe_kernel::UnixSocketSafetyPlaneClient::from_env(),
        ));
    }
    if let Some(vk) = state.telemetry_verifying_key {
        gate = gate.with_telemetry_verifying_key(vk);
    }
    if let Some(domain_vk) = state.domain_evidence_verifying_key {
        gate = gate.with_domain_evidence_verifying_key(domain_vk);
    }
    let receipt_result = match (
        state.telemetry_verifying_key.is_some(),
        report.telemetry_attestation.as_ref(),
        report.domain_evidence.as_ref(),
    ) {
        (_, Some(attestation), Some(domain_evidence)) => {
            gate.authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &admission.intent,
                &admission.analysis,
                &binding,
                e.store.as_ref(),
                attestation,
                domain_evidence,
            )
            .await
        }
        (_, Some(attestation), None) => {
            gate.authorize_admitted_with_host_telemetry_and_receipt(
                &admission.intent,
                &admission.analysis,
                &binding,
                e.store.as_ref(),
                attestation,
            )
            .await
        }
        (true, None, _) => {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "TELEMETRY_ATTESTATION_REQUIRED",
                "http.error.TELEMETRY_ATTESTATION_REQUIRED",
            )
            .with_decision("EXCLUDED"));
        }
        (false, None, Some(_)) => {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "DOMAIN_EVIDENCE_REQUIRES_TELEMETRY",
                "http.error.DOMAIN_EVIDENCE_REQUIRES_TELEMETRY",
            )
            .with_decision("EXCLUDED"));
        }
        (false, None, None) => {
            gate.authorize_admitted_with_receipt(
                &admission.intent,
                &admission.analysis,
                &binding,
                e.store.as_ref(),
                &agi_metrics,
            )
            .await
        }
    };
    match receipt_result {
        Ok(receipt) => Ok(Json(json!({
            "decision": "ADMITTED",
            "authorization_ref": receipt.authorization_ref.to_hex(),
            "constitutional_receipt": receipt,
            "analysis": admission.analysis_hash().to_hex(),
            "source": admission.source.to_hex(),
            "output": admission.output.to_hex(),
            "invariant_id": admission.analysis.module_id,
            "invariant_version": admission.analysis.module_version,
            "operation_id": admission.intent.operation_id().to_hex(),
        }))),
        Err(_) => Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "AUTHORIZATION_REJECTED",
            "http.error.AUTHORIZATION_REJECTED",
        )),
    }
}
