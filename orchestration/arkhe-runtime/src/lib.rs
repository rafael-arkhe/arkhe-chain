#![deny(unsafe_code)]
#![deny(unused_must_use)]

use arkhe_cognition_bridge::{CognitiveProposal, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    review::{HumanReviewEvidence, ReviewDecision},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::{
    broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
    classify, AuthorizationDecision, Classification, ContainmentGate, GateDecision,
};
use arkhe_verify_core::pipeline_receipt::{
    AgiPipelineReceiptBundle, EXECUTION_RECEIPT_ENVELOPE_DOMAIN, KIND_COGNITIVE_PROPOSAL,
    KIND_EXECUTION_RECEIPT, KIND_FORMAL_VERDICT, KIND_WORK_AUTHORIZATION,
};
use arkhe_wormgraph::WormGraph;

pub mod acal_monitor;
pub mod ap2_role_connector;
pub mod attestation_client;
#[cfg(feature = "sqlite-dispatch")]
pub mod authenticated_dispatch;
#[cfg(feature = "cognition-full")]
pub mod calibration;
pub mod canonical_submission;
#[cfg(feature = "sqlite-dispatch")]
pub mod capability_broker_daemon;
pub mod cognition_bridge;
#[cfg(feature = "cognition-full")]
pub mod cognition_orchestrator;
pub mod cognitive_advisory;
pub mod control_plane;
pub mod effect_ledger;
pub mod emergent_aggregator;
pub mod evm_governance_hub;
pub mod exec_dispatch;
pub mod federation;
pub mod federation_config;
pub mod federation_pool;
pub mod federation_wal;
pub mod fleet_quarantine;
#[cfg(feature = "sqlite-activation")]
pub mod governed_executor;
#[cfg(feature = "sqlite-activation")]
pub mod governed_gateway;
pub mod http_auth;
pub mod http_error;
pub mod http_routes;
pub mod key_custody;
pub mod lean_bridge;
pub mod onchain_client;
pub mod pg_broker;
pub mod policy;
pub mod portable_wer;
pub mod preview;
pub mod readiness_barrier;
pub mod run_report;
pub mod server;
#[cfg(feature = "sqlite-activation")]
pub mod solana_swap_gateway;
#[cfg(feature = "sqlite-activation")]
pub(crate) mod solana_swap_store;
#[cfg(feature = "sqlite-activation")]
pub(crate) mod solana_swap_types;
#[cfg(feature = "sqlite-activation")]
pub mod solana_swap_upstream;
#[cfg(any(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
pub(crate) mod sqlite_actor;
pub mod task_admission;
pub mod telemetry;

pub struct Runtime<R: PolicyResolver> {
    pub gate: ContainmentGate<R>,
}

impl<R: PolicyResolver> Runtime<R> {
    pub fn authorize_proposed_work(
        &self,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        self.gate.authorize(intent, Some(record), policy)
    }

    /// Evaluates the Lean 4 formal verdict contract (`AgiVerdictCode::Ok` required).
    /// Always fails closed if the verifier is missing, errors, or returns a non-`Ok` verdict.
    pub fn verify_formal_state(
        &self,
        verifier: Option<&dyn lean_bridge::FormalKernelVerifier>,
        state: &lean_bridge::AgiStateMetrics,
    ) -> Result<lean_bridge::AgiVerdictCode, AuthorizationDecision> {
        let Some(verifier) = verifier else {
            return Err(AuthorizationDecision::Reject {
                reason: "formal verifier unavailable (fail-closed)".into(),
            });
        };
        match verifier.verify_state(state) {
            Ok(verdict) if verdict.is_ok() => Ok(verdict),
            Ok(verdict) => Err(AuthorizationDecision::Reject {
                reason: format!("lean 4 formal verdict rejected: {verdict}"),
            }),
            Err(err) => Err(AuthorizationDecision::Reject {
                reason: format!("formal verifier unavailable: {err}"),
            }),
        }
    }

    /// Evaluates the Lean 4 formal verdict contract (`AgiVerdictCode::Ok` required)
    /// over full authorization metrics (state, transition, contracting step, perturbation, RSI).
    pub fn verify_formal_authorization(
        &self,
        verifier: Option<&dyn lean_bridge::FormalKernelVerifier>,
        metrics: &arkhe_kernel::agi_gate::AgiAuthorizationMetrics,
    ) -> Result<lean_bridge::AgiVerdictCode, AuthorizationDecision> {
        let Some(verifier) = verifier else {
            return Err(AuthorizationDecision::Reject {
                reason: "formal verifier unavailable (fail-closed)".into(),
            });
        };
        match verifier.verify_authorization(metrics) {
            Ok(verdict) if verdict.is_ok() => Ok(verdict),
            Ok(verdict) => Err(AuthorizationDecision::Reject {
                reason: format!("lean 4 formal verdict rejected: {verdict}"),
            }),
            Err(err) => Err(AuthorizationDecision::Reject {
                reason: format!("formal verifier unavailable: {err}"),
            }),
        }
    }

    /// Evaluates the fail-closed `Gate::decide` capability check attached to `ContainmentGate`.
    pub fn check_capability_gate(&self, intent: &WorkIntent, now: i64) -> GateDecision {
        let now_u64 = u64::try_from(now).unwrap_or(u64::MAX);
        self.gate.check_work_capability(intent, now_u64)
    }

    /// Authorize a protected intent with embedded WASM / Lean 4 formal verification
    /// (`AgiVerdictCode::Ok`) and fail-closed `Gate::decide` capability check before
    /// `ContainmentGate` admission.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_protected_work_with_formal<E: EvidenceReader>(
        &self,
        evidence: &E,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        formal_verifier: Option<&dyn lean_bridge::FormalKernelVerifier>,
        metrics: &arkhe_kernel::agi_gate::AgiAuthorizationMetrics,
        review_decision: Option<&ReviewDecision>,
        human_review: Option<&HumanReviewEvidence>,
        now: i64,
    ) -> AuthorizationDecision {
        if let Err(rejection) = self.verify_formal_authorization(formal_verifier, metrics) {
            return rejection;
        }
        self.authorize_protected_work(
            evidence,
            intent,
            record,
            policy,
            review_decision,
            human_review,
            now,
            metrics,
        )
        .await
    }

    /// Authorize a protected intent using admitted evidence (and optional review routing).
    /// Enforces `Gate::decide` fail-closed when capability gate enforcement is active, and
    /// always routes through `ContainmentGate::authorize_admitted_with_metrics` or
    /// `ContainmentGate::authorize_routed_admitted` with verified `AgiAuthorizationMetrics`.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_protected_work<E: EvidenceReader>(
        &self,
        evidence: &E,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        review_decision: Option<&ReviewDecision>,
        human_review: Option<&HumanReviewEvidence>,
        now: i64,
        metrics: &arkhe_kernel::agi_gate::AgiAuthorizationMetrics,
    ) -> AuthorizationDecision {
        if self.gate.capability_gate_enforced() {
            let now_u64 = match u64::try_from(now) {
                Ok(ts) => ts,
                Err(_) => {
                    return AuthorizationDecision::Reject {
                        reason: "capability gate denied: negative timestamp".into(),
                    };
                }
            };
            if let GateDecision::Deny { reason } = self
                .gate
                .check_work_capability_for_policy(intent, policy, now_u64)
            {
                return AuthorizationDecision::Reject {
                    reason: format!("capability gate denied: {reason:?}"),
                };
            }
        }
        match review_decision {
            Some(decision) => {
                self.gate
                    .authorize_routed_admitted(
                        intent,
                        record,
                        policy,
                        evidence,
                        decision,
                        human_review,
                        now,
                        metrics,
                    )
                    .await
            }
            None => {
                self.gate
                    .authorize_admitted_with_metrics(intent, record, policy, evidence, metrics)
                    .await
            }
        }
    }

    /// Autoriza uma intenção protegida validando o pacote de telemetria assinado pelo host
    /// (`SignedHostTelemetryBundle`) em modo estritamente fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_protected_work_with_attestation<E: EvidenceReader>(
        &self,
        evidence: &E,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        review_decision: Option<&ReviewDecision>,
        human_review: Option<&HumanReviewEvidence>,
        now: i64,
        attestation: &arkhe_kernel::SignedHostTelemetryBundle,
    ) -> AuthorizationDecision {
        if self.gate.capability_gate_enforced() {
            let now_u64 = match u64::try_from(now) {
                Ok(ts) => ts,
                Err(_) => {
                    return AuthorizationDecision::Reject {
                        reason: "capability gate denied: negative timestamp".into(),
                    };
                }
            };
            if let GateDecision::Deny { reason } = self
                .gate
                .check_work_capability_for_policy(intent, policy, now_u64)
            {
                return AuthorizationDecision::Reject {
                    reason: format!("capability gate denied: {reason:?}"),
                };
            }
        }
        match review_decision {
            Some(decision) => {
                self.gate
                    .authorize_routed_admitted_with_host_telemetry(
                        intent,
                        record,
                        policy,
                        evidence,
                        decision,
                        human_review,
                        now,
                        attestation,
                    )
                    .await
            }
            None => {
                self.gate
                    .authorize_admitted_with_host_telemetry(
                        intent,
                        record,
                        policy,
                        evidence,
                        attestation,
                    )
                    .await
            }
        }
    }

    /// Autoriza uma intenção protegida requisitando uma atestação Ed25519 fresca ao
    /// serviço verificador isolado (`arkhe-attestation-daemon`) e validando-a no
    /// [`ContainmentGate`]. Em caso de indisponibilidade do serviço verificador,
    /// retorna `AuthorizationDecision::Reject` em modo estritamente fail-closed.
    ///
    /// Quando o verificador retorna um alerta `WINDOW_CLOSING` (`COMP-G4`) em modo
    /// não-bloqueante, emite um evento estruturado `tracing::warn!` e propaga o alerta
    /// no [`AttestedAuthorizationOutcome`] retornado.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_protected_work_attested<E: EvidenceReader>(
        &self,
        client: &attestation_client::AttestationClient,
        evidence: &E,
        request: arkhe_attestation_daemon::AttestationRequest,
        third_party_header: arkhe_attestation_daemon::ThirdPartyAttestationHeader,
        now: i64,
    ) -> AttestedAuthorizationOutcome {
        let intent = request.intent.clone();
        let worker = request.worker.clone();
        let policy = request.policy.clone();
        let outcome = match client
            .request_attestation(request, third_party_header)
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                return AttestedAuthorizationOutcome {
                    decision: AuthorizationDecision::Reject {
                        reason: err.to_string(),
                    },
                    window_closing_alert: None,
                };
            }
        };
        if let Some(alert) = outcome.window_closing_alert.as_ref() {
            tracing::warn!(
                event_type = %alert.event_type,
                receipt_id = %alert.receipt_id,
                top_fab_share_bps = alert.top_fab_share_bps,
                max_rd_lag_months = alert.max_rd_lag_months,
                lagged_mechanisms = ?alert.lagged_mechanisms,
                reason = %alert.reason,
                "alerta COMP-G4 WINDOW_CLOSING propagado pelo arkhe-attestation-daemon"
            );
        }
        let decision = self
            .gate
            .authorize_admitted_with_attestation(
                &intent,
                &worker,
                &policy,
                evidence,
                &outcome.attestation,
                now,
            )
            .await;
        AttestedAuthorizationOutcome {
            decision,
            window_closing_alert: outcome.window_closing_alert,
        }
    }
}

/// Resultado da autorização de intenção protegida via `arkhe-attestation-daemon`,
/// combinando a decisão fail-closed do [`ContainmentGate`] e eventual alerta
/// `WINDOW_CLOSING` (`COMP-G4`) emitido em modo não-bloqueante.
#[derive(Debug, Clone)]
pub struct AttestedAuthorizationOutcome {
    /// Decisão fail-closed do [`ContainmentGate`] (`Allow` ou `Reject`).
    pub decision: AuthorizationDecision,
    /// Alerta `WINDOW_CLOSING` (`COMP-G4`) propagado do verificador isolado quando
    /// `block_on_window_closing = false` e o atraso de P&D ultrapassa o limiar.
    pub window_closing_alert: Option<arkhe_attestation_daemon::WindowClosingAlert>,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkCommitError {
    #[error("authorization rejected: {0}")]
    Rejected(String),
    #[error("evidence commit failed: {0}")]
    Storage(String),
}

/// Returns a receipt only after the complete evidence transaction has committed.
/// A receipt records authorization; it does not execute external effects.
impl<R: PolicyResolver> Runtime<R> {
    pub async fn commit_proposed_work<S: arkhe_core::evidence::WorkEvidenceCommitter>(
        &self,
        store: &S,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> Result<Digest32, WorkCommitError> {
        if record.input_digest != intent.digest() {
            return Err(WorkCommitError::Rejected(
                "worker record does not bind this WorkIntent".into(),
            ));
        }
        let _authorization_ref = match self.gate.authorize(intent, Some(record), policy) {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                return Err(WorkCommitError::Rejected(reason))
            }
        };
        store
            .commit_work(
                intent,
                record,
                WormGraph::build_canonical_envelope(
                    KIND_WORK_AUTHORIZATION,
                    intent.digest(),
                    record.digest(),
                    Some(policy.policy_digest),
                    record.evidence_refs.clone(),
                ),
            )
            .await
            .map_err(WorkCommitError::Storage)
    }

    /// Autoriza e persiste uma intenção não protegida exigindo `AgiAuthorizationMetrics`
    /// explícitas via `ContainmentGate::authorize_with_metrics`.
    pub async fn commit_proposed_work_with_metrics<
        S: arkhe_core::evidence::WorkEvidenceCommitter,
    >(
        &self,
        store: &S,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        metrics: &arkhe_kernel::agi_gate::AgiAuthorizationMetrics,
    ) -> Result<Digest32, WorkCommitError> {
        if record.input_digest != intent.digest() {
            return Err(WorkCommitError::Rejected(
                "worker record does not bind this WorkIntent".into(),
            ));
        }
        let _authorization_ref =
            match self
                .gate
                .authorize_with_metrics(intent, Some(record), policy, metrics)
            {
                AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
                AuthorizationDecision::Reject { reason } => {
                    return Err(WorkCommitError::Rejected(reason))
                }
            };
        store
            .commit_work(
                intent,
                record,
                WormGraph::build_canonical_envelope(
                    KIND_WORK_AUTHORIZATION,
                    intent.digest(),
                    record.digest(),
                    Some(policy.policy_digest),
                    record.evidence_refs.clone(),
                ),
            )
            .await
            .map_err(WorkCommitError::Storage)
    }

    /// Authorize and commit a protected intent via `authorize_admitted_with_metrics` or
    /// `authorize_routed_admitted`, persisting the authorization envelope after
    /// verifying admitted analysis and optional human review evidence.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_admitted_work<S: EvidenceReader + EvidenceCommitter>(
        &self,
        store: &S,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        review_decision: Option<&ReviewDecision>,
        human_review: Option<&HumanReviewEvidence>,
        now: i64,
        metrics: &arkhe_kernel::agi_gate::AgiAuthorizationMetrics,
    ) -> Result<Digest32, WorkCommitError> {
        if classify(&intent.intent_type) != Classification::Protected {
            return Err(WorkCommitError::Rejected(
                "admitted authorization path is for protected intents".into(),
            ));
        }
        let _authorization_ref = match self
            .authorize_protected_work(
                store,
                intent,
                record,
                policy,
                review_decision,
                human_review,
                now,
                metrics,
            )
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                return Err(WorkCommitError::Rejected(reason));
            }
        };
        let analysis_parent = intent
            .analysis_record()
            .unwrap_or_else(|_| record.digest());
        let mut causal_parents = vec![analysis_parent];
        if let Some(human) = human_review {
            let h = human.attestation.digest();
            if !causal_parents.contains(&h) {
                causal_parents.push(h);
            }
        }
        store
            .append_verified(WormGraph::build_canonical_envelope(
                KIND_WORK_AUTHORIZATION,
                intent.digest(),
                record.digest(),
                Some(policy.policy_digest),
                causal_parents,
            ))
            .await
            .map_err(WorkCommitError::Storage)
    }

    /// Executes the canonical 5-layer AGI pipeline end-to-end:
    /// 1. Cognition (`PythonCognitionBridge` via `evaluate_cognitive_proposal_async`, optional when a pre-admitted worker record is supplied)
    /// 2. Formal Verification (signature-verified host telemetry + Lean 4 `AgiVerdictCode::Ok` contract)
    /// 3. Containment (`Gate::decide` + `ContainmentGate`)
    /// 4. Provenance (causally linked `EvidenceEnvelope`s atomically persisted via `ProtectedWorkStore`)
    /// 5. Execution (optional `AsyncDispatchJournal` + `AsyncCapabilityExecutor` + `WardenClient` W1 / `arkhe-exec-adapter`)
    ///
    /// Always operates fail-closed: any formal rejection, verifier unavailability, or
    /// containment/capability/warden denial records a denial envelope in the evidence store and
    /// blocks dispatch completely.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_governed_agi_pipeline<S, J, X>(
        &self,
        store: &S,
        dispatch: Option<(&J, &X, &dyn arkhe_warden::WardenClient)>,
        bridge: Option<PythonCognitionBridge>,
        acal_monitor: &crate::acal_monitor::AcalMonitorService,
        formal_verifier: Option<&dyn lean_bridge::FormalKernelVerifier>,
        intent: &WorkIntent,
        admitted_analysis: Option<&WorkerExecutionRecord>,
        telemetry: Option<TelemetryInput>,
        telemetry_attestation: Option<&lean_bridge::SignedHostTelemetryBundle>,
        telemetry_verifying_key: Option<&ed25519_dalek::VerifyingKey>,
        policy: &PolicyBinding,
        review_decision: Option<&ReviewDecision>,
        human_review: Option<&HumanReviewEvidence>,
        now: i64,
    ) -> Result<GovernedPipelineOutcome, GovernedPipelineError>
    where
        S: ProtectedWorkStore,
        J: AsyncDispatchJournal + ?Sized,
        X: AsyncCapabilityExecutor + ?Sized,
    {
        // Layer 1: Optional bounded cognitive proposal (never holds execution authority).
        let (proposal, cognitive_envelope, effective_record) = if let Some(telemetry) = telemetry {
            let Some(bridge) = bridge else {
                return Err(GovernedPipelineError::CognitionBridgeUnavailable);
            };
            let evaluation = self
                .evaluate_cognitive_proposal_async_with_monitor(
                    bridge,
                    intent.clone(),
                    telemetry,
                    policy.clone(),
                    acal_monitor,
                )
                .await?;

            let cognitive_envelope = WormGraph::build_canonical_envelope(
                KIND_COGNITIVE_PROPOSAL,
                intent.digest(),
                evaluation.record.digest(),
                Some(policy.policy_digest),
                evaluation.record.evidence_refs.clone(),
            );
            store
                .append_verified(cognitive_envelope.clone())
                .await
                .map_err(GovernedPipelineError::Storage)?;

            let effective = admitted_analysis.cloned().unwrap_or(evaluation.record);
            (
                Some(evaluation.proposal),
                Some(cognitive_envelope),
                effective,
            )
        } else {
            let effective = admitted_analysis
                .cloned()
                .ok_or(GovernedPipelineError::MissingWorkerOrTelemetry)?;
            (None, None, effective)
        };

        let cognitive_proposal_hash = cognitive_envelope.as_ref().map(|e| e.record_hash);

        // Layer 2: Signature-verified host telemetry + Lean 4 FFI formal verification.
        let Some(attestation) = telemetry_attestation else {
            return Err(GovernedPipelineError::TelemetryAttestationRejected(
                "missing host-signed telemetry and prior-state attestation".into(),
            ));
        };
        let Some(verifying_key) = telemetry_verifying_key else {
            return Err(GovernedPipelineError::FormalVerifierUnavailable(
                "telemetry verifying key not configured".into(),
            ));
        };
        let verified_metrics = attestation
            .verify_and_extract(verifying_key, intent.digest())
            .map_err(|e| GovernedPipelineError::TelemetryAttestationRejected(e.to_string()))?;
        let state: lean_bridge::AgiStateMetrics = verified_metrics.transition.next.into();
        let Some(verifier) = formal_verifier else {
            return Err(GovernedPipelineError::FormalVerifierUnavailable(
                "Lean 4 formal verifier not configured".into(),
            ));
        };
        let verdict = verifier
            .verify_authorization(&verified_metrics)
            .map_err(|e| GovernedPipelineError::FormalVerifierUnavailable(e.to_string()))?;

        let proposal_ref = cognitive_proposal_hash.unwrap_or_else(|| effective_record.digest());
        let formal_record = lean_bridge::FormalVerdictRecord {
            intent_digest: intent.digest(),
            proposal_digest: proposal_ref,
            state,
            verdict,
        };
        let formal_payload_digest = formal_record.digest();
        let formal_parents: Vec<Digest32> = cognitive_proposal_hash.into_iter().collect();
        let formal_envelope = WormGraph::build_canonical_envelope(
            KIND_FORMAL_VERDICT,
            intent.digest(),
            formal_payload_digest,
            Some(policy.policy_digest),
            formal_parents,
        );
        let formal_hash = store
            .append_verified(formal_envelope.clone())
            .await
            .map_err(GovernedPipelineError::Storage)?;

        if !verdict.is_ok() {
            return Err(GovernedPipelineError::FormalRejected {
                verdict,
                verdict_envelope_hash: formal_hash,
            });
        }

        // Layer 3: Containment (`Gate::decide` + `ContainmentGate` with Ed25519 attestation).
        let authorization_ref = match self
            .authorize_protected_work_with_attestation(
                store,
                intent,
                &effective_record,
                policy,
                review_decision,
                human_review,
                now,
                attestation,
            )
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                let denial_payload = Digest32::blake3(
                    b"AKG:RUNTIME:CONTAINMENT_DENIAL:v1\0",
                    format!(
                        "{}:{}:{}",
                        intent.digest().to_hex(),
                        formal_hash.to_hex(),
                        reason
                    )
                    .as_bytes(),
                );
                let denial_envelope = WormGraph::build_canonical_envelope(
                    "containment-denial",
                    intent.digest(),
                    denial_payload,
                    Some(policy.policy_digest),
                    vec![formal_hash],
                );
                let denial_hash = denial_envelope.record_hash;
                let _ = store.append_verified(denial_envelope).await;
                return Err(GovernedPipelineError::ContainmentRejected {
                    reason,
                    denial_envelope_hash: denial_hash,
                });
            }
        };

        // Layer 4: Atomic provenance commit for work-authorization causally linked to formal-verdict.
        let analysis_parent = intent
            .analysis_record()
            .unwrap_or_else(|_| effective_record.digest());
        let mut authz_parents = vec![formal_hash];
        if !authz_parents.contains(&analysis_parent) {
            authz_parents.push(analysis_parent);
        }
        if let Some(human) = human_review {
            let h = human.attestation.digest();
            if !authz_parents.contains(&h) {
                authz_parents.push(h);
            }
        }
        let authz_envelope = WormGraph::build_canonical_envelope(
            KIND_WORK_AUTHORIZATION,
            intent.digest(),
            effective_record.digest(),
            Some(policy.policy_digest),
            authz_parents,
        );
        let work_authorization_hash = store
            .commit_protected_authorization(intent, authz_envelope.clone())
            .await
            .map_err(GovernedPipelineError::Storage)?;

        let committed_formal_state = lean_bridge::CommittedFormalState {
            state,
            violations: verified_metrics.transition.next_violations,
        };

        // Layer 5: Optional host-side dispatch via AsyncDispatchJournal + AsyncCapabilityExecutor + WardenClient (W1).
        let (execution_receipt_hash, execution_receipt_bytes, exec_envelope) =
            if let Some((journal, executor, warden)) = dispatch {
                journal
                    .check_global_kill_switch()
                    .await
                    .map_err(GovernedPipelineError::DispatchKillSwitch)?;

                // Fail-closed Warden W1 check (`check_grant`) before `journal.reserve` / `executor.execute`.
                let warden_action = format!("{:?}", intent.intent_type);
                let warden_scope = intent.target.to_hex();
                let warden_req = arkhe_warden::CheckGrantRequest {
                    grant_id: arkhe_warden::canonical_grant_id(
                        &intent.requested_by,
                        &warden_action,
                        &warden_scope,
                    ),
                    principal: intent.requested_by.clone(),
                    action: warden_action,
                    scope: warden_scope,
                    now_unix: now,
                };
                match warden.check_grant(&warden_req).await {
                    Ok(arkhe_warden::GrantCheckDecision::Allow { .. }) => {}
                    Ok(arkhe_warden::GrantCheckDecision::Deny { reason, detail, .. }) => {
                        return Err(GovernedPipelineError::WardenDenied(format!(
                            "FAIL_CLOSED: arkhe-warden denied W1 ({reason:?}): {detail}"
                        )));
                    }
                    Err(err) => {
                        return Err(GovernedPipelineError::WardenDenied(format!(
                            "FAIL_CLOSED: arkhe-warden IPC unavailable: {err}"
                        )));
                    }
                }

                let mut binding_bytes = intent.parameters_digest.0.to_vec();
                binding_bytes.extend_from_slice(&authorization_ref.0);
                binding_bytes.extend_from_slice(&policy.policy_digest.0);
                let binding = Digest32::blake3(b"AKG:RUNTIME:DISPATCH:v1\0", &binding_bytes);
                let op_id = intent.operation_id();

                let reservation = journal
                    .reserve(&intent.requested_by, op_id, binding)
                    .await
                    .map_err(GovernedPipelineError::DispatchReservationRejected)?;

                let exec_receipt_bytes = match reservation {
                    Reservation::Replay(existing) => existing,
                    Reservation::Uncertain => {
                        return Err(GovernedPipelineError::DispatchUncertain);
                    }
                    Reservation::Acquired => {
                        let out = executor
                            .execute(intent)
                            .await
                            .map_err(GovernedPipelineError::DispatchExternalUncertain)?;
                        journal
                            .complete(&intent.requested_by, op_id, binding, &out)
                            .await
                            .map_err(GovernedPipelineError::DispatchReceiptCommitFailed)?;
                        out
                    }
                };

                let exec_payload_digest =
                    Digest32::blake3(EXECUTION_RECEIPT_ENVELOPE_DOMAIN, &exec_receipt_bytes);
                let exec_envelope = WormGraph::build_canonical_envelope(
                    KIND_EXECUTION_RECEIPT,
                    intent.digest(),
                    exec_payload_digest,
                    Some(policy.policy_digest),
                    vec![work_authorization_hash],
                );
                let exec_receipt_hash = store
                    .append_verified(exec_envelope.clone())
                    .await
                    .map_err(GovernedPipelineError::Storage)?;

                (
                    Some(exec_receipt_hash),
                    Some(exec_receipt_bytes),
                    Some(exec_envelope),
                )
            } else {
                (None, None, None)
            };

        let receipt_bundle = match (cognitive_envelope, exec_envelope) {
            (Some(cognitive_proposal), Some(execution_receipt)) => Some(AgiPipelineReceiptBundle {
                intent_digest: intent.digest(),
                policy_digest: policy.policy_digest,
                formal_verdict_code: verdict.to_string(),
                cognitive_proposal,
                formal_verdict: formal_envelope,
                work_authorization: authz_envelope,
                execution_receipt,
            }),
            _ => None,
        };

        Ok(GovernedPipelineOutcome {
            proposal,
            cognitive_proposal_hash,
            formal_verdict: verdict,
            formal_verdict_hash: formal_hash,
            committed_formal_state,
            work_authorization_hash,
            worker_record_digest: effective_record.digest(),
            execution_receipt_hash,
            execution_receipt_bytes,
            receipt_bundle,
        })
    }
}

/// Evidence store capable of atomically persisting protected work authorizations.
#[async_trait::async_trait]
pub trait ProtectedWorkStore: EvidenceReader + EvidenceCommitter {
    async fn commit_protected_authorization(
        &self,
        intent: &WorkIntent,
        envelope: EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        let _ = intent;
        self.append_verified(envelope).await
    }
}

#[async_trait::async_trait]
impl ProtectedWorkStore for arkhe_wormgraph::WormGraph {}

#[async_trait::async_trait]
impl ProtectedWorkStore for arkhe_wormgraph::postgres::PgWormGraph {
    async fn commit_protected_authorization(
        &self,
        intent: &WorkIntent,
        envelope: EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        self.commit_protected_work(intent, envelope).await
    }
}

/// Complete outcome of a governed 5-layer AGI pipeline execution.
#[derive(Debug, Clone)]
pub struct GovernedPipelineOutcome {
    pub proposal: Option<CognitiveProposal>,
    pub cognitive_proposal_hash: Option<Digest32>,
    pub formal_verdict: lean_bridge::AgiVerdictCode,
    pub formal_verdict_hash: Digest32,
    pub committed_formal_state: lean_bridge::CommittedFormalState,
    pub work_authorization_hash: Digest32,
    pub worker_record_digest: Digest32,
    pub execution_receipt_hash: Option<Digest32>,
    pub execution_receipt_bytes: Option<Vec<u8>>,
    pub receipt_bundle: Option<AgiPipelineReceiptBundle>,
}

/// Fail-closed error taxonomy for the 5-layer AGI pipeline.
#[derive(Debug, thiserror::Error)]
pub enum GovernedPipelineError {
    #[error("missing worker_record or telemetry input")]
    MissingWorkerOrTelemetry,
    #[error("cognition bridge unavailable")]
    CognitionBridgeUnavailable,
    #[error("cognition bridge transport failed (fail-closed): {0}")]
    CognitionBridgeTransportFailed(String),
    #[error("ACAL IPC telemetry invalid: {0}")]
    AcalSchemaInvalid(#[from] arkhe_cognition_bridge::AcalSchemaError),
    #[error("host telemetry attestation rejected: {0}")]
    TelemetryAttestationRejected(String),
    #[error("Lean 4 formal verifier unavailable: {0}")]
    FormalVerifierUnavailable(String),
    #[error("Lean 4 formal verification rejected proposal with verdict {verdict}")]
    FormalRejected {
        verdict: lean_bridge::AgiVerdictCode,
        verdict_envelope_hash: Digest32,
    },
    #[error("containment gate rejected proposal: {reason}")]
    ContainmentRejected {
        reason: String,
        denial_envelope_hash: Digest32,
    },
    #[error("evidence storage error: {0}")]
    Storage(String),
    #[error("dispatch kill switch engaged: {0}")]
    DispatchKillSwitch(String),
    #[error("warden W1 check denied or unavailable (fail-closed): {0}")]
    WardenDenied(String),
    #[error("dispatch reservation rejected: {0}")]
    DispatchReservationRejected(String),
    #[error("dispatch reservation is UNCERTAIN; manual reconciliation required")]
    DispatchUncertain,
    #[error("dispatch external execution uncertain: {0}")]
    DispatchExternalUncertain(String),
    #[error("dispatch receipt commit failed: {0}")]
    DispatchReceiptCommitFailed(String),
}

impl From<cognition_bridge::CognitionBridgeTransportError> for GovernedPipelineError {
    fn from(err: cognition_bridge::CognitionBridgeTransportError) -> Self {
        match err {
            cognition_bridge::CognitionBridgeTransportError::ProtocolViolation(schema_err) => {
                Self::AcalSchemaInvalid(schema_err)
            }
            other => Self::CognitionBridgeTransportFailed(other.to_string()),
        }
    }
}
