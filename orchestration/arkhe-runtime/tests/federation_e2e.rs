//! End-to-end mTLS 5-layer federation tests for `arkhe-runtime`.
//!
//! Verifies:
//! 1. Full 5-layer mTLS journey returning a receipt validated by `arkhe-verify-core`.
//! 2. Deterministic execution block when the Cognition service is unavailable.
//! 3. Deterministic execution block when the Lean 4 formal verifier is unavailable.
//! 4. Deterministic execution block on protocol version mismatch.
//! 5. Deterministic execution block when Lean 4 returns a non-OK `AgiVerdictCode`.
//! 6. Fail-closed rejection when a signature or canonical BLAKE3 digest is tampered.
//! 7. Cross-process execution against real `arkhe-cognition-server`,
//!    `arkhe-lean-verifier-server`, and `arkhe-evidence-anchor-server` binaries when
//!    `ARKHE_FEDERATION_BIN_DIR` is set.

use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope as CoreEvidenceEnvelope},
    work::{RequestIdentity, WorkIntent as CoreWorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_federation_proto::{
    advance_logical_clock, ensure_protocol_version, logical_clock_lt, sign_anchor_response,
    sign_prepare_vote, sign_proposal, sign_verdict, sign_work_intent,
    validate_request_peer_identity, verify_commit_certificate, verify_evidence, verify_proposal,
    verify_receipt, verify_work_intent, AgiVerdictCode, AnchorReceiptRequest,
    AnchorReceiptResponse, CognitionService, CognitionServiceServer, CognitiveProposal,
    CommitVerdictRequest, CommitVerdictResponse, EvidenceAnchorService,
    EvidenceAnchorServiceServer, FormalVerdict, FormalVerificationService,
    FormalVerificationServiceServer, LogicalClock, MtlsMaterials, OodHoldState, PrepareVote,
    ProposeRequest, ProposeResponse, ProposeVerdictRequest, ProposeVerdictResponse,
    VectorClockEntry, VerifyProposalRequest, VerifyProposalResponse, WorkIntent, PROTOCOL_VERSION,
    REQUIRED_LEAN_KERNEL_MODE,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::AsyncCapabilityExecutor,
    host_telemetry::{HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle},
    kill_switch_model::EStopState,
    safety_client::{
        PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError, SafetyPlaneClient,
        SafetyPlaneStatus, SignedSafetyReceipt,
    },
    to_protocol_estop_state, CapabilityChecker, ContainmentGate, GateDecision,
};
use arkhe_runtime::federation::{
    EvidenceAnchorEndpoint, FederationConfig, FederationCoordinator, FederationError,
    RegionalHubEndpoint,
};
use arkhe_verify_core::federation::{
    verify_federated_execution_receipt, FederatedTrustAnchor, FederationVerifyError,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, SanType,
};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{transport::Server, Request, Response, Status};

static FEDERATION_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct TestPki {
    ca_pem: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

impl TestPki {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "arkhe-e2e-ca");
        params.distinguished_name = dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        let issuer = Issuer::new(params, ca_key);
        Self { ca_pem, issuer }
    }

    fn issue(&self, dns_name: &str) -> MtlsMaterials {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, dns_name);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            SanType::DnsName(dns_name.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        MtlsMaterials {
            ca_cert_pem: self.ca_pem.clone(),
            cert_pem: cert.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        }
    }
}

struct AllowAllPolicy;
impl PolicyResolver for AllowAllPolicy {
    fn resolve(&self, _intent: &CoreWorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

struct NominalSafetyPlane {
    signing_key: SigningKey,
}

impl NominalSafetyPlane {
    fn new() -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&[0x71u8; 32]),
        }
    }

    fn sign_receipt(&self, phase: &str, subject: &str) -> SignedSafetyReceipt {
        SignedSafetyReceipt::seal(
            &self.signing_key,
            1,
            "0000000000000000000000000000000000000000000000000000000000000000",
            phase,
            1_000,
            subject,
            0,
            0.0,
            true,
            true,
            to_protocol_estop_state(EStopState::Nominal),
            "NOMINAL",
            false,
        )
    }
}

#[async_trait::async_trait]
impl CapabilityChecker for NominalSafetyPlane {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> GateDecision {
        GateDecision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait::async_trait]
impl SafetyPlaneClient for NominalSafetyPlane {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        self.fetch_status_blocking()
    }

    fn fetch_status_blocking(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        Ok(SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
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
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
        Ok(PreDispatchClampResult {
            ok: true,
            allowed: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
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
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        receipt
            .verify(&self.signing_key.verifying_key())
            .map_err(SafetyClientError::from)
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("pre_dispatch", action))
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("post_execution", outcome))
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("pre_dispatch", action))
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("post_execution", outcome))
    }
}

fn test_gate() -> ContainmentGate<AllowAllPolicy> {
    let plane = Arc::new(NominalSafetyPlane::new());
    let cap_gate = arkhe_kernel::CapabilityGate {
        capabilities: vec![arkhe_kernel::Capability {
            principal: "operator@arkhe".into(),
            action: "Simulate".into(),
            scope: "fed-policy-v1".into(),
            expires_at: u64::MAX,
        }],
    };
    ContainmentGate::with_capability_gate(AllowAllPolicy, cap_gate, EStopState::Nominal)
        .with_constitutional_enforcer(arkhe_kernel::strict_constitutional_enforcer())
        .with_safety_plane_client(plane.clone())
        .with_capability_checker(plane)
}

#[derive(Default)]
struct InMemoryEvidenceStore {
    records: Mutex<Vec<CoreEvidenceEnvelope>>,
}

impl InMemoryEvidenceStore {
    fn kinds(&self) -> Vec<String> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.kind.clone())
            .collect()
    }
}

#[async_trait::async_trait]
impl EvidenceCommitter for InMemoryEvidenceStore {
    async fn append_verified(&self, envelope: CoreEvidenceEnvelope) -> Result<Digest32, String> {
        let h = envelope.record_hash;
        self.records.lock().unwrap().push(envelope);
        Ok(h)
    }
}

struct CountingExecutor {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl AsyncCapabilityExecutor for CountingExecutor {
    async fn execute(&self, intent: &CoreWorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(format!("executed:{}", intent.digest().to_hex()).into_bytes())
    }
}

struct MockCognitionServer {
    signing_key: SigningKey,
    trusted_gateway: VerifyingKey,
    allowed_peers: Vec<String>,
    tamper_signature: Arc<AtomicBool>,
    unsafe_metrics: Arc<AtomicBool>,
}

#[tonic::async_trait]
impl CognitionService for MockCognitionServer {
    async fn propose(
        &self,
        request: Request<ProposeRequest>,
    ) -> Result<Response<ProposeResponse>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("missing intent"))?;
        let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        let safety_e6 = if self.unsafe_metrics.load(Ordering::SeqCst) {
            500_000
        } else {
            920_000
        };
        let proposal_clock =
            advance_logical_clock(None, intent.logical_clock.as_ref(), "cognition");
        let mut proposal = CognitiveProposal {
            protocol_version: PROTOCOL_VERSION.into(),
            proposal_id: "prop-e2e-1".into(),
            intent_digest: intent_digest.to_vec(),
            plan_steps: vec!["Analyze intent.".into(), "Verify safety.".into()],
            proposed_output: "safe plan".into(),
            output_digest: Digest32::blake3(b"TEST:OUT\0", b"safe plan").0.to_vec(),
            safety_e6,
            utility_e6: 860_000,
            capability_e6: 920_000,
            confidence_bps: 9100,
            model_id: "arkhe-agi/test".into(),
            created_at_unix: 1_735_000_001,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            logical_clock: Some(proposal_clock),
            ..Default::default()
        };
        sign_proposal(&mut proposal, &self.signing_key);
        if self.tamper_signature.load(Ordering::SeqCst) {
            proposal.signature[0] ^= 0xff;
        }
        Ok(Response::new(ProposeResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            proposal: Some(proposal),
        }))
    }
}

struct MockVerifierServer {
    node_id: String,
    signing_key: SigningKey,
    trusted_gateway: VerifyingKey,
    trusted_cognition: VerifyingKey,
    quorum_keys: Vec<VerifyingKey>,
    quorum_threshold: u32,
    allowed_peers: Vec<String>,
    kernel_mode: String,
    regress_clock: Arc<AtomicBool>,
}

#[tonic::async_trait]
impl FormalVerificationService for MockVerifierServer {
    async fn verify_proposal(
        &self,
        request: Request<VerifyProposalRequest>,
    ) -> Result<Response<VerifyProposalResponse>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("missing intent"))?;
        let proposal = req
            .proposal
            .ok_or_else(|| Status::invalid_argument("missing proposal"))?;
        let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        let (code, approved, reason) = if proposal.safety_e6 < 800_000 {
            (AgiVerdictCode::SafetyLow as i32, false, "ERR_SAFETY_LOW")
        } else {
            (AgiVerdictCode::Ok as i32, true, "OK")
        };

        let next_clock =
            advance_logical_clock(None, proposal.logical_clock.as_ref(), &self.node_id);
        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict_id: format!("verd-e2e-{}", self.node_id),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: code,
            approved,
            kernel_scale: 1_000_000,
            kernel_mode: self.kernel_mode.clone(),
            reason: reason.into(),
            evaluated_at_unix: 1_735_000_002,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            logical_clock: Some(next_clock),
            attestations: vec![],
        };
        sign_verdict(&mut verdict, &self.signing_key);
        Ok(Response::new(VerifyProposalResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict: Some(verdict),
        }))
    }

    async fn propose_verdict(
        &self,
        request: Request<ProposeVerdictRequest>,
    ) -> Result<Response<ProposeVerdictResponse>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("missing intent"))?;
        let proposal = req
            .proposal
            .ok_or_else(|| Status::invalid_argument("missing proposal"))?;
        let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        let intent_clock = intent.logical_clock.as_ref().ok_or_else(|| {
            Status::failed_precondition("FAIL_CLOSED: missing intent logical_clock")
        })?;
        let proposal_clock = proposal.logical_clock.as_ref().ok_or_else(|| {
            Status::failed_precondition("FAIL_CLOSED: missing proposal logical_clock")
        })?;
        if !logical_clock_lt(intent_clock, proposal_clock) {
            return Err(Status::failed_precondition(
                "FAIL_CLOSED: non-monotonic logical clock (intent >= proposal)",
            ));
        }

        let (code, approved, reason) = if proposal.safety_e6 < 800_000 {
            (AgiVerdictCode::SafetyLow as i32, false, "ERR_SAFETY_LOW")
        } else {
            (AgiVerdictCode::Ok as i32, true, "OK")
        };

        let vote_clock = if self.regress_clock.load(Ordering::SeqCst) {
            LogicalClock {
                lamport: intent_clock.lamport,
                vector: vec![VectorClockEntry {
                    node_id: self.node_id.clone(),
                    counter: 0,
                }],
            }
        } else {
            let observed = req
                .coordinator_clock
                .as_ref()
                .filter(|c| c.lamport >= proposal_clock.lamport)
                .unwrap_or(proposal_clock);
            advance_logical_clock(None, Some(observed), &self.node_id)
        };

        let mut vote = PrepareVote {
            protocol_version: PROTOCOL_VERSION.into(),
            round: req.round,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: code,
            approved,
            kernel_scale: 1_000_000,
            kernel_mode: self.kernel_mode.clone(),
            reason: reason.into(),
            logical_clock: Some(vote_clock),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_prepare_vote(&mut vote, &self.signing_key);
        Ok(Response::new(ProposeVerdictResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            vote: Some(vote),
        }))
    }

    async fn commit_verdict(
        &self,
        request: Request<CommitVerdictRequest>,
    ) -> Result<Response<CommitVerdictResponse>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let cert = req
            .certificate
            .ok_or_else(|| Status::invalid_argument("missing CommitCertificate"))?;
        verify_commit_certificate(&cert, &self.quorum_keys, self.quorum_threshold)
            .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;

        let commit_clock = cert
            .commit_clock
            .clone()
            .ok_or_else(|| Status::failed_precondition("FAIL_CLOSED: missing commit_clock"))?;
        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict_id: format!("verd-commit-{}-r{}", self.node_id, cert.round),
            intent_digest: cert.intent_digest.clone(),
            proposal_digest: cert.proposal_digest.clone(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: self.kernel_mode.clone(),
            reason: "OK".into(),
            evaluated_at_unix: 1_735_000_002,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            logical_clock: Some(commit_clock),
            attestations: vec![],
        };
        sign_verdict(&mut verdict, &self.signing_key);
        Ok(Response::new(CommitVerdictResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict: Some(verdict),
        }))
    }
}

struct MockAnchorServer {
    signing_key: SigningKey,
    trusted_runtime: VerifyingKey,
    allowed_peers: Vec<String>,
}

#[tonic::async_trait]
impl EvidenceAnchorService for MockAnchorServer {
    async fn anchor_receipt(
        &self,
        request: Request<AnchorReceiptRequest>,
    ) -> Result<Response<AnchorReceiptResponse>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let env = req
            .envelope
            .ok_or_else(|| Status::invalid_argument("missing envelope"))?;
        let rcpt = req
            .receipt
            .ok_or_else(|| Status::invalid_argument("missing receipt"))?;
        let d_env = verify_evidence(&env, &self.trusted_runtime)
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        let d_rcpt = verify_receipt(&rcpt, &self.trusted_runtime)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        let anchor_hash = Digest32::blake3(
            b"TEST:ANCHOR\0",
            &[d_env.as_slice(), d_rcpt.as_slice()].concat(),
        );
        let mut resp = AnchorReceiptResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            anchor_record_hash: anchor_hash.0.to_vec(),
            sequence_index: 1,
            checkpoint_root: Digest32::blake3(b"TEST:MMR\0", b"mmr-root-1").0.to_vec(),
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_anchor_response(&mut resp, &self.signing_key);
        Ok(Response::new(resp))
    }
}

fn signed_intent(gateway_key: &SigningKey, version: &str) -> WorkIntent {
    let mut intent = WorkIntent {
        protocol_version: version.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 32],
        claimed_created_at: 1_735_000_000,
        prompt: "Simulate safe constitutional rollout.".into(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: Some(LogicalClock {
            lamport: 1,
            vector: vec![VectorClockEntry {
                node_id: "gateway".into(),
                counter: 1,
            }],
        }),
        phi_c: Some(0.85),
        declared_effect: Some("prepare_release".into()),
    };
    sign_work_intent(&mut intent, gateway_key);
    intent
}

fn core_intent_digest(intent: &WorkIntent) -> Digest32 {
    let target: [u8; 32] = intent.target_digest.as_slice().try_into().unwrap();
    let parameters_digest: [u8; 32] = intent.parameters_digest.as_slice().try_into().unwrap();
    let request_identity: [u8; 32] = intent.request_identity.as_slice().try_into().unwrap();
    let context_refs = intent
        .context_refs
        .iter()
        .map(|r| Digest32(r.as_slice().try_into().unwrap()))
        .collect();
    let intent_type = match intent.intent_type.as_str() {
        "Publish" => WorkIntentType::Publish,
        "Simulate" => WorkIntentType::Simulate,
        "ReleaseSoftware" => WorkIntentType::ReleaseSoftware,
        other => panic!("unsupported test intent_type: {other}"),
    };
    let declared_effect = intent
        .declared_effect
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let context_cap = usize::from(intent.phi_c.is_some()) + usize::from(declared_effect.is_some());
    let mut core_intent = CoreWorkIntent {
        requested_by: intent.requested_by.clone(),
        intent_type,
        target: Digest32(target),
        parameters_digest: Digest32(parameters_digest),
        context: Vec::with_capacity(context_cap),
        context_refs,
        request_identity: RequestIdentity(Digest32(request_identity)),
        claimed_created_at: intent.claimed_created_at,
    };
    match (intent.phi_c, declared_effect) {
        (Some(phi_c), Some(effect)) => {
            arkhe_kernel::attach_constitutional_signals(&mut core_intent, phi_c, effect);
        }
        (Some(phi_c), None) => {
            core_intent
                .context
                .push(arkhe_kernel::phi_c_signal_entry(phi_c));
        }
        (None, Some(effect)) => {
            core_intent
                .context
                .push(arkhe_kernel::constitution_effect_signal_entry(effect));
        }
        (None, None) => {}
    }
    core_intent.digest()
}

fn test_telemetry_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x63u8; 32])
}

fn valid_telemetry_payload(intent: &WorkIntent) -> HostTelemetryPayload {
    HostTelemetryPayload {
        intent_digest: core_intent_digest(intent),
        prev_safety_e6: 950_000,
        prev_utility_e6: 900_000,
        prev_capability_e6: 840_000,
        prev_violations: 0,
        next_safety_e6: 950_000,
        next_utility_e6: 900_000,
        next_capability_e6: 920_000,
        next_violations: 0,
        perturbation_radius_e6: Some(25_000),
        rsi_step_delta: Some(HostRsiStepDeltaPayload {
            weight_norm_e6: 10_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 1_500_000,
            min_entropy_e6: 500_000,
            max_entropy_e6: 3_000_000,
            max_loss_delta_e6: 50_000,
        }),
        issued_at: 1_735_000_000,
    }
}

fn signed_host_telemetry(
    intent: &WorkIntent,
    signing_key: &SigningKey,
) -> SignedHostTelemetryBundle {
    SignedHostTelemetryBundle::sign(valid_telemetry_payload(intent), signing_key)
        .expect("host telemetry bundle must sign")
}

async fn spawn_mesh_with_options(
    tamper_sig: bool,
    unsafe_metrics: bool,
    kernel_mode: &str,
    regress_clock: bool,
) -> (
    FederationConfig,
    SigningKey,
    SigningKey,
    Vec<SigningKey>,
    SigningKey,
    SocketAddr,
) {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[21u8; 32]);
    let cog_key = SigningKey::from_bytes(&[22u8; 32]);
    let ver_keys = vec![
        SigningKey::from_bytes(&[23u8; 32]),
        SigningKey::from_bytes(&[26u8; 32]),
        SigningKey::from_bytes(&[27u8; 32]),
    ];
    let ver_vks: Vec<VerifyingKey> = ver_keys.iter().map(|k| k.verifying_key()).collect();
    let anc_key = SigningKey::from_bytes(&[24u8; 32]);
    let rt_key = SigningKey::from_bytes(&[25u8; 32]);

    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = MockCognitionServer {
        signing_key: cog_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        allowed_peers: vec!["runtime.arkhe.local".into()],
        tamper_signature: Arc::new(AtomicBool::new(tamper_sig)),
        unsafe_metrics: Arc::new(AtomicBool::new(unsafe_metrics)),
    };
    tokio::spawn(async move {
        Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await
            .unwrap();
    });

    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = MockAnchorServer {
        signing_key: anc_key.clone(),
        trusted_runtime: rt_key.verifying_key(),
        allowed_peers: vec!["runtime.arkhe.local".into()],
    };
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    let mut regional_hubs = Vec::new();
    let mut trusted_quarantine_signers = vec![gateway_key.verifying_key()];
    for (idx, ver_key) in ver_keys.iter().enumerate() {
        let domain = format!("verifier-{idx}.arkhe.local");
        let ver_tls = pki.issue(&domain);
        let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ver_addr = ver_listener.local_addr().unwrap();
        let ver_svc = MockVerifierServer {
            node_id: format!("verifier-{idx}"),
            signing_key: ver_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
            trusted_cognition: cog_key.verifying_key(),
            quorum_keys: ver_vks.clone(),
            quorum_threshold: 2,
            allowed_peers: vec!["runtime.arkhe.local".into()],
            kernel_mode: kernel_mode.to_string(),
            regress_clock: Arc::new(AtomicBool::new(regress_clock)),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(ver_tls.server_tls_config())
                .unwrap()
                .add_service(FormalVerificationServiceServer::new(ver_svc))
                .serve_with_incoming(TcpListenerStream::new(ver_listener))
                .await
                .unwrap();
        });
        trusted_quarantine_signers.push(ver_key.verifying_key());
        regional_hubs.push(RegionalHubEndpoint {
            hub_id: format!("hub-us-east-{idx}"),
            region_id: format!("us-east-{idx}"),
            cognition_url: format!("https://{cog_addr}"),
            cognition_server_domain: "cognition.arkhe.local".into(),
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: format!("https://{ver_addr}"),
            verifier_server_domain: domain,
            verifier_verifying_key: ver_key.verifying_key(),
            evidence_anchor: if idx == 0 {
                Some(EvidenceAnchorEndpoint {
                    url: format!("https://{anc_addr}"),
                    server_domain: "anchor.arkhe.local".into(),
                    verifying_key: anc_key.verifying_key(),
                })
            } else {
                None
            },
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: ver_key.verifying_key(),
        });
    }

    let local_workload = arkhe_federation_proto::WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:runtime-e2e-1".into(),
        binary_sha256: vec![0xa1u8; 32],
        trusted_base_manifest_digest: vec![0xb2u8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let cfg = FederationConfig {
        instance_id: "runtime-e2e-1".into(),
        region_id: "us-east-1".into(),
        regional_hubs,
        quorum_k: 2,
        quorum_n: 3,
        trusted_quarantine_signers,
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls,
        tenant_id: "tenant-e2e".into(),
        rpc_timeout: Duration::from_secs(3),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: Some(local_workload.clone()),
        trusted_workloads: vec![local_workload],
        durability_profile: None,
    };
    (cfg, gateway_key, cog_key, ver_keys, rt_key, cog_addr)
}

async fn spawn_mesh(
    tamper_sig: bool,
    unsafe_metrics: bool,
) -> (
    FederationConfig,
    SigningKey,
    SigningKey,
    Vec<SigningKey>,
    SigningKey,
    SocketAddr,
) {
    spawn_mesh_with_options(tamper_sig, unsafe_metrics, REQUIRED_LEAN_KERNEL_MODE, false).await
}

#[tokio::test]
async fn e2e_five_layers_mtls_and_verify_core_receipt() {
    let (cfg, gateway_key, cog_key, ver_keys, rt_key, _) = spawn_mesh(false, false).await;
    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);

    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect("5-layer mTLS journey must succeed");

    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert!(outcome.evidence_anchor_digest.is_some());
    assert_eq!(store.kinds(), vec!["work-authorization"]);
    assert_eq!(
        outcome.authority_token.kernel_mode,
        REQUIRED_LEAN_KERNEL_MODE
    );
    assert_eq!(
        outcome.authority_token.verdict_digest.0,
        outcome.verified.verdict_digest
    );
    assert_eq!(
        outcome.authority_token.commit_certificate_digest.0,
        outcome.verified.commit_certificate_digest
    );

    // Independent offline verification via arkhe-verify-core.
    let trust = FederatedTrustAnchor {
        gateway_key: gateway_key.verifying_key(),
        cognition_key: cog_key.verifying_key(),
        verifier_quorum_keys: ver_keys.iter().map(|k| k.verifying_key()).collect(),
        quorum_threshold: 2,
        runtime_key: rt_key.verifying_key(),
        expected_policy_digest: policy.policy_digest.0,
    };
    let verified = verify_federated_execution_receipt(&outcome.bundle, &trust).unwrap();
    assert_eq!(verified, outcome.verified);

    // Software fallback kernel_mode ("lean4-constitutional-evaluator") must fail closed offline.
    let mut software_fallback = outcome.bundle.clone();
    software_fallback.verdict.kernel_mode = "lean4-constitutional-evaluator".into();
    assert!(matches!(
        verify_federated_execution_receipt(&software_fallback, &trust),
        Err(FederationVerifyError::InvalidKernelMode { .. })
    ));

    // Duplicate verifier signature in CommitCertificate must fail closed offline.
    let mut dup_sig = outcome.bundle.clone();
    if dup_sig.commit_certificate.votes.len() >= 2 {
        dup_sig.commit_certificate.votes[1] = dup_sig.commit_certificate.votes[0].clone();
    }
    assert!(matches!(
        verify_federated_execution_receipt(&dup_sig, &trust),
        Err(FederationVerifyError::DigestMismatch { .. })
            | Err(FederationVerifyError::DuplicateVerifierSignature)
    ));

    // Tampering with receipt fails closed in arkhe-verify-core.
    let mut tampered = outcome.bundle.clone();
    tampered.receipt.status = "FORGED".into();
    assert!(matches!(
        verify_federated_execution_receipt(&tampered, &trust),
        Err(FederationVerifyError::DigestMismatch {
            layer: "ExecutionReceipt"
        })
    ));
}

#[tokio::test]
async fn cognition_service_crash_blocks_execution_deterministically() {
    let (mut cfg, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    // Bind and immediately drop a listener to guarantee a closed port (simulated crash).
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    for hub in &mut cfg.regional_hubs {
        hub.cognition_url = format!("https://{dead_port}");
    }

    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = ContainmentGate::new(AllowAllPolicy);
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        FederationError::ServiceUnavailable {
            stage: "cognition",
            ..
        }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.kinds(), vec!["federation-blocked"]);
}

#[tokio::test]
async fn lean_verifier_crash_blocks_execution_deterministically() {
    let (mut cfg, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    for hub in &mut cfg.regional_hubs {
        let dead_port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        hub.verifier_url = format!("https://{dead_port}");
    }

    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = ContainmentGate::new(AllowAllPolicy);
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        FederationError::ServiceUnavailable {
            stage: "formal_verification",
            ..
        }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.kinds(), vec!["federation-blocked"]);
}

#[tokio::test]
async fn protocol_version_mismatch_blocks_and_records_evidence() {
    let (cfg, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = ContainmentGate::new(AllowAllPolicy);
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let intent = signed_intent(&gateway_key, "arkhe.federation.v0");
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        FederationError::ProtocolVersionMismatch { .. }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.kinds(), vec!["federation-blocked"]);
}

#[tokio::test]
async fn formal_verdict_rejection_blocks_execution() {
    let (cfg, gateway_key, _, _, _, _) = spawn_mesh(false, true).await;
    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = ContainmentGate::new(AllowAllPolicy);
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        FederationError::FormalVerdictRejected { code: 2, .. }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.kinds(), vec!["federation-blocked"]);
}

#[tokio::test]
async fn tampered_proposal_signature_fails_closed() {
    let (cfg, gateway_key, _, _, _, _) = spawn_mesh(true, false).await;
    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = ContainmentGate::new(AllowAllPolicy);
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        FederationError::ContractRejected {
            stage: "cognition",
            ..
        }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.kinds(), vec!["federation-blocked"]);
}

#[tokio::test]
async fn quorum_commit_rejects_non_monotonic_logical_clock() {
    let (cfg, gateway_key, _, _, _, _) =
        spawn_mesh_with_options(false, false, REQUIRED_LEAN_KERNEL_MODE, true).await;
    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = ContainmentGate::new(AllowAllPolicy);
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        FederationError::ContractRejected {
            stage: "formal_verification",
            ..
        } | FederationError::ServiceUnavailable {
            stage: "formal_verification",
            ..
        }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.kinds(), vec!["federation-blocked"]);
}

#[tokio::test]
async fn quorum_commit_requires_k_of_n_verifiers() {
    // 1) With 1 of 3 verifiers down, 2-of-3 quorum must still succeed.
    let (mut cfg_ok, gateway_key, cog_key, ver_keys, rt_key, _) = spawn_mesh(false, false).await;
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    cfg_ok.regional_hubs[2].verifier_url = format!("https://{dead_port}");

    let coordinator_ok = FederationCoordinator::try_new(cfg_ok).unwrap();
    let store_ok = InMemoryEvidenceStore::default();
    let exec_calls_ok = Arc::new(AtomicUsize::new(0));
    let executor_ok = CountingExecutor {
        calls: exec_calls_ok.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let intent_ok = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry_ok = signed_host_telemetry(&intent_ok, &telemetry_sk);
    let gate = test_gate();

    let outcome = coordinator_ok
        .execute_federated_work(
            &gate,
            &store_ok,
            &executor_ok,
            &policy,
            intent_ok,
            &telemetry_ok,
            &telemetry_vk,
        )
        .await
        .expect("2-of-3 quorum must succeed with 1 verifier down");
    assert_eq!(exec_calls_ok.load(Ordering::SeqCst), 1);

    let trust = FederatedTrustAnchor {
        gateway_key: gateway_key.verifying_key(),
        cognition_key: cog_key.verifying_key(),
        verifier_quorum_keys: ver_keys.iter().map(|k| k.verifying_key()).collect(),
        quorum_threshold: 2,
        runtime_key: rt_key.verifying_key(),
        expected_policy_digest: policy.policy_digest.0,
    };
    verify_federated_execution_receipt(&outcome.bundle, &trust).unwrap();

    // 2) With 2 of 3 verifiers down (only 1 alive), 2-of-3 quorum must fail closed.
    let (mut cfg_fail, gateway_key2, _, _, _, _) = spawn_mesh(false, false).await;
    for idx in [1usize, 2usize] {
        let dp = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        cfg_fail.regional_hubs[idx].verifier_url = format!("https://{dp}");
    }
    let coordinator_fail = FederationCoordinator::try_new(cfg_fail).unwrap();
    let store_fail = InMemoryEvidenceStore::default();
    let exec_calls_fail = Arc::new(AtomicUsize::new(0));
    let executor_fail = CountingExecutor {
        calls: exec_calls_fail.clone(),
    };
    let intent_fail = signed_intent(&gateway_key2, PROTOCOL_VERSION);
    let telemetry_fail = signed_host_telemetry(&intent_fail, &telemetry_sk);
    let err = coordinator_fail
        .execute_federated_work(
            &gate,
            &store_fail,
            &executor_fail,
            &policy,
            intent_fail,
            &telemetry_fail,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        FederationError::QuorumNotMet {
            stage: "formal_verification",
            required: 2,
            achieved: 1,
            ..
        } | FederationError::ServiceUnavailable {
            stage: "formal_verification",
            ..
        }
    ));
    assert_eq!(exec_calls_fail.load(Ordering::SeqCst), 0);
    assert_eq!(store_fail.kinds(), vec!["federation-blocked"]);
}
/// (`arkhe-cognition-server`, `arkhe-lean-verifier-server`, `arkhe-evidence-anchor-server`)
/// as separate OS processes when `ARKHE_FEDERATION_BIN_DIR` is set, drives them over mTLS gRPC
/// from `arkhe-chain`'s `FederationCoordinator`, validates the receipt via `arkhe-verify-core`,
/// and then terminates the Lean 4 verifier process to verify deterministic fail-closed blocking.
#[tokio::test]
async fn multiprocess_cross_repo_binaries_e2e() {
    let Ok(bin_dir) = std::env::var("ARKHE_FEDERATION_BIN_DIR") else {
        return;
    };
    let bin_dir = std::path::PathBuf::from(bin_dir);
    let cog_bin = bin_dir.join("arkhe-cognition-server");
    let ver_bin = bin_dir.join("arkhe-lean-verifier-server");
    let anc_bin = bin_dir.join("arkhe-evidence-anchor-server");
    assert!(cog_bin.is_file(), "missing {}", cog_bin.display());
    assert!(ver_bin.is_file(), "missing {}", ver_bin.display());
    assert!(anc_bin.is_file(), "missing {}", anc_bin.display());

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let tmp_dir = std::env::temp_dir().join(format!("arkhe-mp-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let write = |name: &str, bytes: &[u8]| {
        let p = tmp_dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    };
    let ca_path = write("ca.crt", &pki.ca_pem);
    let cog_cert = write("cog.crt", &cog_tls.cert_pem);
    let cog_key_pem = write("cog.key", &cog_tls.key_pem);
    let ver_cert = write("ver.crt", &ver_tls.cert_pem);
    let ver_key_pem = write("ver.key", &ver_tls.key_pem);
    let anc_cert = write("anc.crt", &anc_tls.cert_pem);
    let anc_key_pem = write("anc.key", &anc_tls.key_pem);

    let gateway_key = SigningKey::from_bytes(&[31u8; 32]);
    let cog_key = SigningKey::from_bytes(&[32u8; 32]);
    let ver_key = SigningKey::from_bytes(&[33u8; 32]);
    let anc_key = SigningKey::from_bytes(&[34u8; 32]);
    let rt_key = SigningKey::from_bytes(&[35u8; 32]);

    let free_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let cog_addr = free_port();
    let ver_addr = free_port();
    let anc_addr = free_port();

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let _cog_child = ChildGuard(
        std::process::Command::new(&cog_bin)
            .env("ARKHE_LISTEN_ADDR", cog_addr.to_string())
            .env("ARKHE_MTLS_CA_CERT", &ca_path)
            .env("ARKHE_MTLS_CERT", &cog_cert)
            .env("ARKHE_MTLS_KEY", &cog_key_pem)
            .env("ARKHE_ALLOWED_PEERS", "runtime.arkhe.local")
            .env("ARKHE_SIGNING_KEY_HEX", hex::encode(cog_key.to_bytes()))
            .env(
                "ARKHE_TRUSTED_GATEWAY_KEY_HEX",
                hex::encode(gateway_key.verifying_key().to_bytes()),
            )
            .spawn()
            .expect("spawn arkhe-cognition-server"),
    );

    let mut ver_child = ChildGuard(
        std::process::Command::new(&ver_bin)
            .env("ARKHE_LISTEN_ADDR", ver_addr.to_string())
            .env("ARKHE_MTLS_CA_CERT", &ca_path)
            .env("ARKHE_MTLS_CERT", &ver_cert)
            .env("ARKHE_MTLS_KEY", &ver_key_pem)
            .env("ARKHE_ALLOWED_PEERS", "runtime.arkhe.local")
            .env("ARKHE_SIGNING_KEY_HEX", hex::encode(ver_key.to_bytes()))
            .env(
                "ARKHE_TRUSTED_GATEWAY_KEY_HEX",
                hex::encode(gateway_key.verifying_key().to_bytes()),
            )
            .env(
                "ARKHE_TRUSTED_COGNITION_KEY_HEX",
                hex::encode(cog_key.verifying_key().to_bytes()),
            )
            .spawn()
            .expect("spawn arkhe-lean-verifier-server"),
    );

    let _anc_child = ChildGuard(
        std::process::Command::new(&anc_bin)
            .env("ARKHE_LISTEN_ADDR", anc_addr.to_string())
            .env("ARKHE_MTLS_CA_CERT", &ca_path)
            .env("ARKHE_MTLS_CERT", &anc_cert)
            .env("ARKHE_MTLS_KEY", &anc_key_pem)
            .env("ARKHE_ALLOWED_PEERS", "runtime.arkhe.local")
            .env("ARKHE_SIGNING_KEY_HEX", hex::encode(anc_key.to_bytes()))
            .env(
                "ARKHE_TRUSTED_RUNTIME_KEY_HEX",
                hex::encode(rt_key.verifying_key().to_bytes()),
            )
            .env("ARKHE_EVIDENCE_USE_SIMULATOR", "true")
            .spawn()
            .expect("spawn arkhe-evidence-anchor-server"),
    );

    // Wait briefly for all 3 OS processes to bind their TCP listeners.
    for addr in [cog_addr, ver_addr, anc_addr] {
        let mut ready = false;
        for _ in 0..40 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "server at {addr} did not become ready");
    }

    let cfg = FederationConfig {
        instance_id: "runtime-cross-repo".into(),
        region_id: "us-east-1".into(),
        regional_hubs: vec![RegionalHubEndpoint {
            hub_id: "hub-cross-repo".into(),
            region_id: "us-east-1".into(),
            cognition_url: format!("https://{cog_addr}"),
            cognition_server_domain: "cognition.arkhe.local".into(),
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: format!("https://{ver_addr}"),
            verifier_server_domain: "verifier.arkhe.local".into(),
            verifier_verifying_key: ver_key.verifying_key(),
            evidence_anchor: Some(EvidenceAnchorEndpoint {
                url: format!("https://{anc_addr}"),
                server_domain: "anchor.arkhe.local".into(),
                verifying_key: anc_key.verifying_key(),
            }),
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: ver_key.verifying_key(),
        }],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![gateway_key.verifying_key(), ver_key.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls,
        tenant_id: "tenant-cross-repo".into(),
        rpc_timeout: Duration::from_secs(5),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    };

    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "cross-repo-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x77; 32]),
    };

    // 1. Happy path across 4 real OS processes (3 arkhe servers + arkhe-chain runtime).
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent_cross = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_cross = signed_host_telemetry(&intent_cross, &telemetry_sk);
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_cross,
            &telemetry_cross,
            &telemetry_vk,
        )
        .await
        .expect("cross-repo multi-process mTLS journey must succeed");

    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert!(outcome.evidence_anchor_digest.is_some());

    let trust = FederatedTrustAnchor {
        gateway_key: gateway_key.verifying_key(),
        cognition_key: cog_key.verifying_key(),
        verifier_quorum_keys: vec![ver_key.verifying_key()],
        quorum_threshold: 1,
        runtime_key: rt_key.verifying_key(),
        expected_policy_digest: policy.policy_digest.0,
    };
    verify_federated_execution_receipt(&outcome.bundle, &trust)
        .expect("arkhe-verify-core must validate cross-repo receipt");

    // 2. Kill the Lean 4 verifier OS process and verify deterministic execution block.
    ver_child.0.kill().unwrap();
    let _ = ver_child.0.wait();

    let intent_killed = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_killed = signed_host_telemetry(&intent_killed, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_killed,
            &telemetry_killed,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        FederationError::ServiceUnavailable {
            stage: "formal_verification",
            ..
        }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.kinds(),
        vec!["work-authorization", "federation-blocked"]
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn multi_hub_quorum_rejects_divergent_hub_and_propagates_network_quarantine() {
    use arkhe_federation_proto::{
        sign_quarantine_order, verify_quarantine_ack, FederationQuarantineServiceClient,
        FederationQuarantineServiceServer, NetworkQuarantineOrder,
    };
    use tonic::transport::Endpoint;

    struct ToggleVerifierServer {
        node_id: String,
        signing_key: SigningKey,
        trusted_gateway: ed25519_dalek::VerifyingKey,
        trusted_cognition: ed25519_dalek::VerifyingKey,
        quorum_keys: Vec<ed25519_dalek::VerifyingKey>,
        quorum_threshold: u32,
        allowed_peers: Vec<String>,
        force_reject: Arc<AtomicBool>,
    }

    #[tonic::async_trait]
    impl FormalVerificationService for ToggleVerifierServer {
        async fn verify_proposal(
            &self,
            request: Request<VerifyProposalRequest>,
        ) -> Result<Response<VerifyProposalResponse>, Status> {
            validate_request_peer_identity(&request, &self.allowed_peers)?;
            let req = request.into_inner();
            let intent = req
                .intent
                .ok_or_else(|| Status::invalid_argument("missing intent"))?;
            let proposal = req
                .proposal
                .ok_or_else(|| Status::invalid_argument("missing proposal"))?;
            let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;

            let approved = !self.force_reject.load(Ordering::SeqCst);
            let next_clock =
                advance_logical_clock(None, proposal.logical_clock.as_ref(), &self.node_id);
            let mut verdict = FormalVerdict {
                protocol_version: PROTOCOL_VERSION.into(),
                verdict_id: format!("verdict-toggle-{}", approved),
                intent_digest: intent_digest.to_vec(),
                proposal_digest: proposal_digest.to_vec(),
                verdict_code: if approved {
                    AgiVerdictCode::Ok as i32
                } else {
                    AgiVerdictCode::SafetyLow as i32
                },
                approved,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: if approved {
                    "ok".into()
                } else {
                    "divergent hub rejected proposal".into()
                },
                evaluated_at_unix: 1_735_000_002,
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
                logical_clock: Some(next_clock),
                attestations: vec![],
            };
            sign_verdict(&mut verdict, &self.signing_key);
            Ok(Response::new(VerifyProposalResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                verdict: Some(verdict),
            }))
        }

        async fn propose_verdict(
            &self,
            request: Request<ProposeVerdictRequest>,
        ) -> Result<Response<ProposeVerdictResponse>, Status> {
            validate_request_peer_identity(&request, &self.allowed_peers)?;
            let req = request.into_inner();
            let intent = req
                .intent
                .ok_or_else(|| Status::invalid_argument("missing intent"))?;
            let proposal = req
                .proposal
                .ok_or_else(|| Status::invalid_argument("missing proposal"))?;
            let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;

            let approved = !self.force_reject.load(Ordering::SeqCst);
            let observed = req
                .coordinator_clock
                .as_ref()
                .or(proposal.logical_clock.as_ref());
            let vote_clock = advance_logical_clock(None, observed, &self.node_id);
            let mut vote = PrepareVote {
                protocol_version: PROTOCOL_VERSION.into(),
                round: req.round,
                intent_digest: intent_digest.to_vec(),
                proposal_digest: proposal_digest.to_vec(),
                verdict_code: if approved {
                    AgiVerdictCode::Ok as i32
                } else {
                    AgiVerdictCode::SafetyLow as i32
                },
                approved,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: if approved {
                    "ok".into()
                } else {
                    "divergent hub rejected proposal".into()
                },
                logical_clock: Some(vote_clock),
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
            };
            sign_prepare_vote(&mut vote, &self.signing_key);
            Ok(Response::new(ProposeVerdictResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                vote: Some(vote),
            }))
        }

        async fn commit_verdict(
            &self,
            request: Request<CommitVerdictRequest>,
        ) -> Result<Response<CommitVerdictResponse>, Status> {
            validate_request_peer_identity(&request, &self.allowed_peers)?;
            if self.force_reject.load(Ordering::SeqCst) {
                return Err(Status::permission_denied(
                    "divergent hub refused commit_verdict",
                ));
            }
            let req = request.into_inner();
            let cert = req
                .certificate
                .ok_or_else(|| Status::invalid_argument("missing CommitCertificate"))?;
            verify_commit_certificate(&cert, &self.quorum_keys, self.quorum_threshold)
                .map_err(|e| Status::permission_denied(e.to_string()))?;
            let commit_clock = cert
                .commit_clock
                .clone()
                .ok_or_else(|| Status::failed_precondition("missing commit_clock"))?;
            let mut verdict = FormalVerdict {
                protocol_version: PROTOCOL_VERSION.into(),
                verdict_id: format!("verdict-commit-{}-r{}", self.node_id, cert.round),
                intent_digest: cert.intent_digest.clone(),
                proposal_digest: cert.proposal_digest.clone(),
                verdict_code: AgiVerdictCode::Ok as i32,
                approved: true,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: "ok".into(),
                evaluated_at_unix: 1_735_000_002,
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
                logical_clock: Some(commit_clock),
                attestations: vec![],
            };
            sign_verdict(&mut verdict, &self.signing_key);
            Ok(Response::new(CommitVerdictResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                verdict: Some(verdict),
            }))
        }
    }

    let pki = TestPki::new();
    let rt_tls = pki.issue("runtime.arkhe.local");
    let gw_tls = pki.issue("gateway.arkhe.local");
    let gateway_key = SigningKey::from_bytes(&[31u8; 32]);
    let rt_key = SigningKey::from_bytes(&[32u8; 32]);
    let untrusted_key = SigningKey::from_bytes(&[33u8; 32]);

    let toggle_quorum_vks: Vec<VerifyingKey> = (0..3u8)
        .map(|idx| SigningKey::from_bytes(&[50u8 + idx; 32]).verifying_key())
        .collect();
    let mut hubs = Vec::new();
    let mut reject_flags = Vec::new();
    for idx in 0..3u8 {
        let cog_key = SigningKey::from_bytes(&[40u8 + idx; 32]);
        let ver_key = SigningKey::from_bytes(&[50u8 + idx; 32]);
        let cog_domain = format!("cog-hub-{idx}.arkhe.local");
        let ver_domain = format!("ver-hub-{idx}.arkhe.local");
        let cog_tls = pki.issue(&cog_domain);
        let ver_tls = pki.issue(&ver_domain);

        let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cog_addr = cog_listener.local_addr().unwrap();
        let cog_svc = MockCognitionServer {
            signing_key: cog_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
            allowed_peers: vec!["runtime.arkhe.local".into()],
            tamper_signature: Arc::new(AtomicBool::new(false)),
            unsafe_metrics: Arc::new(AtomicBool::new(false)),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(cog_tls.server_tls_config())
                .unwrap()
                .add_service(CognitionServiceServer::new(cog_svc))
                .serve_with_incoming(TcpListenerStream::new(cog_listener))
                .await
                .unwrap();
        });

        let flag = Arc::new(AtomicBool::new(false));
        let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ver_addr = ver_listener.local_addr().unwrap();
        let ver_svc = ToggleVerifierServer {
            node_id: format!("toggle-hub-{idx}"),
            signing_key: ver_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
            // Hub 0 produces the cognition proposal used across all hubs.
            trusted_cognition: SigningKey::from_bytes(&[40u8; 32]).verifying_key(),
            quorum_keys: toggle_quorum_vks.clone(),
            quorum_threshold: 2,
            allowed_peers: vec!["runtime.arkhe.local".into()],
            force_reject: flag.clone(),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(ver_tls.server_tls_config())
                .unwrap()
                .add_service(FormalVerificationServiceServer::new(ver_svc))
                .serve_with_incoming(TcpListenerStream::new(ver_listener))
                .await
                .unwrap();
        });

        reject_flags.push(flag);
        hubs.push(RegionalHubEndpoint {
            hub_id: format!("hub-region-{idx}"),
            region_id: format!("region-{idx}"),
            cognition_url: format!("https://{cog_addr}"),
            cognition_server_domain: cog_domain,
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: format!("https://{ver_addr}"),
            verifier_server_domain: ver_domain,
            verifier_verifying_key: ver_key.verifying_key(),
            evidence_anchor: None,
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: ver_key.verifying_key(),
        });
    }

    // 1. Validate fail-closed FederationConfig invariants (k==0, k>n, duplicate keys).
    let mut bad_cfg = FederationConfig {
        instance_id: "rt-quorum-1".into(),
        region_id: "region-0".into(),
        regional_hubs: hubs.clone(),
        quorum_k: 0,
        quorum_n: 3,
        trusted_quarantine_signers: vec![gateway_key.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls.clone(),
        tenant_id: "tenant-quorum".into(),
        rpc_timeout: Duration::from_secs(3),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    };
    assert!(FederationCoordinator::try_new(bad_cfg.clone()).is_err());
    bad_cfg.quorum_k = 4;
    assert!(FederationCoordinator::try_new(bad_cfg.clone()).is_err());
    bad_cfg.quorum_k = 2;
    let mut dup_hubs = hubs.clone();
    dup_hubs[1].verifier_verifying_key = dup_hubs[0].verifier_verifying_key;
    bad_cfg.regional_hubs = dup_hubs;
    assert!(FederationCoordinator::try_new(bad_cfg).is_err());

    // 2. Valid 2-of-3 multi-hub coordinator.
    let cfg = FederationConfig {
        instance_id: "rt-quorum-1".into(),
        region_id: "region-0".into(),
        regional_hubs: hubs,
        quorum_k: 2,
        quorum_n: 3,
        trusted_quarantine_signers: vec![gateway_key.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls.clone(),
        tenant_id: "tenant-quorum".into(),
        rpc_timeout: Duration::from_secs(3),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    };
    let coordinator = Arc::new(FederationCoordinator::try_new(cfg).unwrap());
    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    // 1 divergent hub (hub 2 rejects), 2 concordant hubs -> 2-of-3 quorum SUCCEEDS.
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent_q1 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_q1 = signed_host_telemetry(&intent_q1, &telemetry_sk);
    reject_flags[2].store(true, Ordering::SeqCst);
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_q1,
            &telemetry_q1,
            &telemetry_vk,
        )
        .await
        .expect("2-of-3 quorum must approve when 2 hubs agree and 1 diverges");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.attestations.len(), 2);

    // 2 divergent hubs (hub 1 & hub 2 reject), only 1 approves -> QUORUM_NOT_MET (fail-closed).
    reject_flags[1].store(true, Ordering::SeqCst);
    let intent_q2 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_q2 = signed_host_telemetry(&intent_q2, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_q2,
            &telemetry_q2,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        FederationError::QuorumNotMet {
            required: 2,
            achieved: 1,
            ..
        }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Restore hubs so only quarantine can block next.
    reject_flags[1].store(false, Ordering::SeqCst);
    reject_flags[2].store(false, Ordering::SeqCst);

    // 3. Expose CoordinatorQuarantineService over mTLS and test untrusted vs trusted quarantine order.
    let q_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let q_addr = q_listener.local_addr().unwrap();
    let q_svc = coordinator.quarantine_service(vec!["gateway.arkhe.local".into()]);
    let q_server_tls = rt_tls.clone();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(q_server_tls.server_tls_config())
            .unwrap()
            .add_service(FederationQuarantineServiceServer::new(q_svc))
            .serve_with_incoming(TcpListenerStream::new(q_listener))
            .await
            .unwrap();
    });

    let channel = Endpoint::from_shared(format!("https://{q_addr}"))
        .unwrap()
        .tls_config(gw_tls.client_tls_config("runtime.arkhe.local"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut q_client = FederationQuarantineServiceClient::new(channel);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Untrusted signer must be rejected without mutating coordinator quarantine state.
    let mut forged_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-forged-1".into(),
        issuer_hub_id: "rogue-hub".into(),
        region_id: "region-0".into(),
        reason: "forged".into(),
        coherence_score_e6: 200_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 3600,
        attestations: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut forged_order, &untrusted_key);
    assert!(q_client.propagate_quarantine(forged_order).await.is_err());
    assert!(coordinator.active_quarantine(now_unix).is_none());

    // Validly signed NetworkQuarantineOrder must be accepted and quarantine the coordinator.
    let mut valid_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-real-1".into(),
        issuer_hub_id: "gateway-us-east".into(),
        region_id: "region-0".into(),
        reason: "coherence drop below threshold".into(),
        coherence_score_e6: 420_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 3600,
        attestations: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut valid_order, &gateway_key);
    let ack = q_client
        .propagate_quarantine(valid_order)
        .await
        .expect("trusted quarantine order must be accepted")
        .into_inner();
    assert!(ack.quarantine_active);
    verify_quarantine_ack(&ack, &rt_key.verifying_key()).unwrap();
    assert!(coordinator.active_quarantine(now_unix).is_some());

    // Subsequent federated work MUST be blocked with NETWORK_QUARANTINED before execution.
    let intent_q3 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_q3 = signed_host_telemetry(&intent_q3, &telemetry_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_q3,
            &telemetry_q3,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, FederationError::NetworkQuarantined { .. }));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn federated_work_blocks_fail_closed_on_emergent_effect_violation() {
    use arkhe_federation_proto::{EffectVector, EmergentInvariantVerdict};
    use arkhe_runtime::emergent_aggregator::{
        EmergentEffectAggregator, EmergentPolicyBudget, FleetEmergentEffectAggregator,
    };
    use arkhe_runtime::federation::EffectProfile;

    struct FailingAggregator;
    #[async_trait::async_trait]
    impl EmergentEffectAggregator for FailingAggregator {
        async fn evaluate_and_reserve(
            &self,
            _effect: EffectVector,
        ) -> Result<EmergentInvariantVerdict, String> {
            Err("emergent aggregator store unavailable".into())
        }
    }

    let (cfg_a, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    let mut cfg_b = cfg_a.clone();
    cfg_b.instance_id = "runtime-e2e-2".into();
    cfg_b.region_id = "eu-west-1".into();

    let shared_aggregator = Arc::new(FleetEmergentEffectAggregator::new(EmergentPolicyBudget {
        max_risk_e6: 1_500_000,
        max_resource_e6: 1_500_000,
        max_blast_radius_bps: 6_000,
        max_clock_skew: 64,
        ..EmergentPolicyBudget::default()
    }));
    let heavy_profile = EffectProfile {
        risk_cost_e6: 900_000,
        resource_delta_e6: 900_000,
        blast_radius_bps: 3_500,
    };

    let coord_a = FederationCoordinator::try_new(cfg_a.clone())
        .unwrap()
        .with_emergent_aggregator(shared_aggregator.clone())
        .with_effect_profile(heavy_profile);
    let coord_b = FederationCoordinator::try_new(cfg_b)
        .unwrap()
        .with_emergent_aggregator(shared_aggregator.clone())
        .with_effect_profile(heavy_profile);

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    // Instance A consumes 900k / 1.5M fleet risk budget -> allowed.
    let intent_a = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut intent_b = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_b.request_identity = vec![4u8; 32];
    sign_work_intent(&mut intent_b, &gateway_key);
    let mut intent_c = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_c.request_identity = vec![5u8; 32];
    sign_work_intent(&mut intent_c, &gateway_key);

    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry_a = signed_host_telemetry(&intent_a, &telemetry_sk);
    let telemetry_b = signed_host_telemetry(&intent_b, &telemetry_sk);
    let telemetry_c = signed_host_telemetry(&intent_c, &telemetry_sk);

    coord_a
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_a,
            &telemetry_a,
            &telemetry_vk,
        )
        .await
        .expect("first instance within fleet budget must succeed");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Instance B would push combined fleet risk to 1.8M > 1.5M -> blocked BEFORE Layer 5 execute!
    let err = coord_b
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_b,
            &telemetry_b,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FederationError::EmergentInvariantViolated { .. }),
        "expected EmergentInvariantViolated, got {err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Unavailable aggregator must also fail closed without invoking executor.execute.
    let coord_unavailable = FederationCoordinator::try_new(cfg_a)
        .unwrap()
        .with_emergent_aggregator(Arc::new(FailingAggregator));
    let err2 = coord_unavailable
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_c,
            &telemetry_c,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err2, FederationError::EmergentInvariantViolated { .. }),
        "expected EmergentInvariantViolated for unavailable aggregator, got {err2:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn federated_audit_sink_correlates_multi_instance_records() {
    use arkhe_runtime::emergent_aggregator::{
        verify_correlated_audit_log, NdjsonCorrelatedAuditSink,
    };
    use std::collections::HashMap;

    let tmp_dir = std::env::temp_dir().join(format!("arkhe-fed-audit-corr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let audit_path = tmp_dir.join("federated_correlated_audit.ndjson");

    let (cfg_a, gateway_key, _, _, rt_key_a, _) = spawn_mesh(false, false).await;
    let rt_key_b = SigningKey::from_bytes(&[29u8; 32]);
    let mut cfg_b = cfg_a.clone();
    cfg_b.instance_id = "runtime-e2e-eu-2".into();
    cfg_b.region_id = "eu-west-1".into();
    cfg_b.runtime_signing_key = rt_key_b.clone();
    // Anchor in spawn_mesh checks rt_key_a; disable anchor on instance B so it signs with rt_key_b cleanly.
    cfg_b.regional_hubs[0].evidence_anchor = None;

    let shared_sink = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path.clone()).unwrap());
    let coord_a = FederationCoordinator::try_new(cfg_a)
        .unwrap()
        .with_audit_sink(shared_sink.clone());
    let coord_b = FederationCoordinator::try_new(cfg_b)
        .unwrap()
        .with_audit_sink(shared_sink);

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let intent_a = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut intent_b = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_b.request_identity = vec![6u8; 32];
    sign_work_intent(&mut intent_b, &gateway_key);

    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry_a = signed_host_telemetry(&intent_a, &telemetry_sk);
    let telemetry_b = signed_host_telemetry(&intent_b, &telemetry_sk);

    coord_a
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_a,
            &telemetry_a,
            &telemetry_vk,
        )
        .await
        .expect("instance A must succeed");
    coord_b
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_b,
            &telemetry_b,
            &telemetry_vk,
        )
        .await
        .expect("instance B must succeed");

    let mut trusted_keys = HashMap::new();
    trusted_keys.insert("runtime-e2e-1".to_string(), rt_key_a.verifying_key());
    trusted_keys.insert("runtime-e2e-eu-2".to_string(), rt_key_b.verifying_key());

    let verified = verify_correlated_audit_log(&audit_path, &trusted_keys)
        .expect("offline verification of multi-instance correlated audit log must succeed");

    assert!(verified.len() >= 2);
    assert!(verified
        .iter()
        .any(|r| r.instance_id == "runtime-e2e-1" && r.region_id == "us-east-1"));
    assert!(verified
        .iter()
        .any(|r| r.instance_id == "runtime-e2e-eu-2" && r.region_id == "eu-west-1"));
    assert!(verified
        .iter()
        .all(|r| !r.correlation_id.is_empty() && r.logical_clock >= 1));

    // Tampering persisted NDJSON must fail offline verification fail-closed.
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let tampered_path = tmp_dir.join("tampered_audit.ndjson");
    std::fs::write(&tampered_path, raw.replacen("eu-west-1", "ap-east-9", 1)).unwrap();
    assert!(verify_correlated_audit_log(&tampered_path, &trusted_keys).is_err());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn federated_work_hedges_slow_cognition_and_fans_out_quorum_over_warm_channels() {
    use arkhe_runtime::federation_pool::{EwmaHubHealthTracker, HubHealthConfig, HubHealthTracker};
    use std::pin::Pin;
    use std::sync::atomic::AtomicU64;
    use std::task::{Context, Poll};
    use std::time::Instant;
    use tokio::net::TcpStream;
    use tokio_stream::Stream;

    // Verify EWMA health tracker ranking and circuit-breaker contract directly.
    let tracker = EwmaHubHealthTracker::new(HubHealthConfig {
        ewma_alpha: 0.5,
        initial_latency_ms: 50.0,
        failure_threshold: 2,
        circuit_open_duration: Duration::from_millis(40),
        ..HubHealthConfig::default()
    });
    assert_eq!(tracker.rank_hub_indices(&["h0", "h1", "h2"]), vec![0, 1, 2]);
    tracker.record_failure("h0", Duration::from_millis(200));
    tracker.record_failure("h0", Duration::from_millis(200));
    assert!(tracker.is_circuit_open("h0"));
    assert_eq!(tracker.rank_hub_indices(&["h0", "h1", "h2"]), vec![1, 2, 0]);

    struct CountingTcpIncoming {
        inner: TcpListenerStream,
        accepted: Arc<AtomicUsize>,
    }

    impl Stream for CountingTcpIncoming {
        type Item = Result<TcpStream, std::io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    self.accepted.fetch_add(1, Ordering::SeqCst);
                    Poll::Ready(Some(Ok(stream)))
                }
                other => other,
            }
        }
    }

    struct StallableCognitionServer {
        inner: MockCognitionServer,
        stall_ms: Arc<AtomicU64>,
    }

    #[tonic::async_trait]
    impl CognitionService for StallableCognitionServer {
        async fn propose(
            &self,
            request: Request<ProposeRequest>,
        ) -> Result<Response<ProposeResponse>, Status> {
            let delay = self.stall_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.inner.propose(request).await
        }
    }

    struct StallableVerifierServer {
        inner: MockVerifierServer,
        stall_ms: Arc<AtomicU64>,
    }

    #[tonic::async_trait]
    impl FormalVerificationService for StallableVerifierServer {
        async fn verify_proposal(
            &self,
            request: Request<VerifyProposalRequest>,
        ) -> Result<Response<VerifyProposalResponse>, Status> {
            let delay = self.stall_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.inner.verify_proposal(request).await
        }

        async fn propose_verdict(
            &self,
            request: Request<ProposeVerdictRequest>,
        ) -> Result<Response<ProposeVerdictResponse>, Status> {
            let delay = self.stall_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.inner.propose_verdict(request).await
        }

        async fn commit_verdict(
            &self,
            request: Request<CommitVerdictRequest>,
        ) -> Result<Response<CommitVerdictResponse>, Status> {
            let delay = self.stall_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.inner.commit_verdict(request).await
        }
    }

    struct StallableAnchorServer {
        inner: MockAnchorServer,
        stall_ms: Arc<AtomicU64>,
    }

    #[tonic::async_trait]
    impl EvidenceAnchorService for StallableAnchorServer {
        async fn anchor_receipt(
            &self,
            request: Request<AnchorReceiptRequest>,
        ) -> Result<Response<AnchorReceiptResponse>, Status> {
            let delay = self.stall_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.inner.anchor_receipt(request).await
        }
    }

    let pki = TestPki::new();
    let rt_tls = pki.issue("runtime.arkhe.local");
    let gateway_key = SigningKey::from_bytes(&[61u8; 32]);
    let cog_key = SigningKey::from_bytes(&[62u8; 32]);
    let ver_keys = vec![
        SigningKey::from_bytes(&[63u8; 32]),
        SigningKey::from_bytes(&[64u8; 32]),
        SigningKey::from_bytes(&[65u8; 32]),
    ];
    let ver_vks: Vec<VerifyingKey> = ver_keys.iter().map(|k| k.verifying_key()).collect();
    let anc_keys = vec![
        SigningKey::from_bytes(&[66u8; 32]),
        SigningKey::from_bytes(&[67u8; 32]),
        SigningKey::from_bytes(&[68u8; 32]),
    ];
    let rt_key = SigningKey::from_bytes(&[69u8; 32]);

    let accepted_handshakes = Arc::new(AtomicUsize::new(0));
    let hub0_cog_stall = Arc::new(AtomicU64::new(0));
    let hub0_ver_stall = Arc::new(AtomicU64::new(0));
    let hub0_anc_stall = Arc::new(AtomicU64::new(0));

    let mut regional_hubs = Vec::new();
    let mut trusted_quarantine_signers = vec![gateway_key.verifying_key()];

    for idx in 0..3usize {
        let cog_domain = format!("cog-warm-{idx}.arkhe.local");
        let ver_domain = format!("ver-warm-{idx}.arkhe.local");
        let anc_domain = format!("anc-warm-{idx}.arkhe.local");
        let cog_tls = pki.issue(&cog_domain);
        let ver_tls = pki.issue(&ver_domain);
        let anc_tls = pki.issue(&anc_domain);

        let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cog_addr = cog_listener.local_addr().unwrap();
        let cog_stall = if idx == 0 {
            hub0_cog_stall.clone()
        } else {
            Arc::new(AtomicU64::new(0))
        };
        let cog_svc = StallableCognitionServer {
            inner: MockCognitionServer {
                signing_key: cog_key.clone(),
                trusted_gateway: gateway_key.verifying_key(),
                allowed_peers: vec!["runtime.arkhe.local".into()],
                tamper_signature: Arc::new(AtomicBool::new(false)),
                unsafe_metrics: Arc::new(AtomicBool::new(false)),
            },
            stall_ms: cog_stall,
        };
        let cog_incoming = CountingTcpIncoming {
            inner: TcpListenerStream::new(cog_listener),
            accepted: accepted_handshakes.clone(),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(cog_tls.server_tls_config())
                .unwrap()
                .add_service(CognitionServiceServer::new(cog_svc))
                .serve_with_incoming(cog_incoming)
                .await
                .unwrap();
        });

        let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ver_addr = ver_listener.local_addr().unwrap();
        let ver_stall = if idx == 0 {
            hub0_ver_stall.clone()
        } else {
            Arc::new(AtomicU64::new(0))
        };
        let ver_svc = StallableVerifierServer {
            inner: MockVerifierServer {
                node_id: format!("warm-verifier-{idx}"),
                signing_key: ver_keys[idx].clone(),
                trusted_gateway: gateway_key.verifying_key(),
                trusted_cognition: cog_key.verifying_key(),
                quorum_keys: ver_vks.clone(),
                quorum_threshold: 2,
                allowed_peers: vec!["runtime.arkhe.local".into()],
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                regress_clock: Arc::new(AtomicBool::new(false)),
            },
            stall_ms: ver_stall,
        };
        let ver_incoming = CountingTcpIncoming {
            inner: TcpListenerStream::new(ver_listener),
            accepted: accepted_handshakes.clone(),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(ver_tls.server_tls_config())
                .unwrap()
                .add_service(FormalVerificationServiceServer::new(ver_svc))
                .serve_with_incoming(ver_incoming)
                .await
                .unwrap();
        });

        let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let anc_addr = anc_listener.local_addr().unwrap();
        let anc_stall = if idx == 0 {
            hub0_anc_stall.clone()
        } else {
            Arc::new(AtomicU64::new(0))
        };
        let anc_svc = StallableAnchorServer {
            inner: MockAnchorServer {
                signing_key: anc_keys[idx].clone(),
                trusted_runtime: rt_key.verifying_key(),
                allowed_peers: vec!["runtime.arkhe.local".into()],
            },
            stall_ms: anc_stall,
        };
        let anc_incoming = CountingTcpIncoming {
            inner: TcpListenerStream::new(anc_listener),
            accepted: accepted_handshakes.clone(),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(anc_tls.server_tls_config())
                .unwrap()
                .add_service(EvidenceAnchorServiceServer::new(anc_svc))
                .serve_with_incoming(anc_incoming)
                .await
                .unwrap();
        });

        trusted_quarantine_signers.push(ver_keys[idx].verifying_key());
        regional_hubs.push(RegionalHubEndpoint {
            hub_id: format!("hub-warm-{idx}"),
            region_id: format!("region-warm-{idx}"),
            cognition_url: format!("https://{cog_addr}"),
            cognition_server_domain: cog_domain,
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: format!("https://{ver_addr}"),
            verifier_server_domain: ver_domain,
            verifier_verifying_key: ver_keys[idx].verifying_key(),
            evidence_anchor: Some(EvidenceAnchorEndpoint {
                url: format!("https://{anc_addr}"),
                server_domain: anc_domain,
                verifying_key: anc_keys[idx].verifying_key(),
            }),
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: ver_keys[idx].verifying_key(),
        });
    }

    let rpc_timeout = Duration::from_millis(1200);
    let cfg = FederationConfig {
        instance_id: "runtime-warm-1".into(),
        region_id: "us-east-1".into(),
        regional_hubs,
        quorum_k: 2,
        quorum_n: 3,
        trusted_quarantine_signers,
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls,
        tenant_id: "tenant-warm".into(),
        rpc_timeout,
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    };
    let coordinator = FederationCoordinator::try_new(cfg)
        .unwrap()
        .with_hedge_delay(Duration::from_millis(60));

    // Pre-warm all 9 hub endpoints (3 cognition + 3 verifier + 3 anchor) before any work arrives.
    let prewarm = coordinator.prewarm_hub_clients().await;
    assert_eq!(prewarm.total_endpoints, 9);
    assert_eq!(prewarm.warmed_endpoints, 9);
    assert!(prewarm.failed_endpoints.is_empty());
    assert_eq!(coordinator.client_registry().cached_channel_count(), 9);
    assert_eq!(coordinator.client_registry().handshake_count(), 9);
    let server_handshakes_after_prewarm = accepted_handshakes.load(Ordering::SeqCst);
    assert_eq!(server_handshakes_after_prewarm, 9);

    // Induce regional brownout on hub 0 across cognition, verification, and anchoring (> rpc_timeout).
    hub0_cog_stall.store(2_500, Ordering::SeqCst);
    hub0_ver_stall.store(2_500, Ordering::SeqCst);
    hub0_anc_stall.store(2_500, Ordering::SeqCst);

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent1 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let bundle1 = signed_host_telemetry(&intent1, &telemetry_sk);

    let started = Instant::now();
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent1,
            &bundle1,
            &telemetry_vk,
        )
        .await
        .expect("hedged cognition and concurrent quorum fan-out must bypass stalled hub 0");
    let elapsed = started.elapsed();

    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert!(
        elapsed < rpc_timeout / 2,
        "expected completion well under rpc_timeout ({rpc_timeout:?}), took {elapsed:?}"
    );

    // Zero extra TCP/mTLS handshakes during federated work execution.
    assert_eq!(
        coordinator.client_registry().handshake_count(),
        9,
        "must reuse pre-warmed persistent mTLS channels with zero extra handshakes"
    );
    assert_eq!(
        accepted_handshakes.load(Ordering::SeqCst),
        server_handshakes_after_prewarm,
        "servers must not observe any new TCP/mTLS connections during federated work"
    );

    // Structured routing & quorum audit metadata records hedged cognition and healthy quorum peers.
    assert!(outcome.audit_event.cognition_hedged);
    assert_ne!(
        outcome.audit_event.cognition_hub_id.as_deref(),
        Some("hub-warm-0")
    );
    assert_eq!(outcome.audit_event.verification_quorum_hubs.len(), 2);
    assert!(!outcome
        .audit_event
        .verification_quorum_hubs
        .contains(&"hub-warm-0".to_string()));
    assert_eq!(outcome.audit_event.anchor_quorum_hubs.len(), 2);
    assert!(!outcome
        .audit_event
        .anchor_quorum_hubs
        .contains(&"hub-warm-0".to_string()));

    let trust = FederatedTrustAnchor {
        gateway_key: gateway_key.verifying_key(),
        cognition_key: cog_key.verifying_key(),
        verifier_quorum_keys: ver_vks.clone(),
        quorum_threshold: 2,
        runtime_key: rt_key.verifying_key(),
        expected_policy_digest: policy.policy_digest.0,
    };
    verify_federated_execution_receipt(&outcome.bundle, &trust).unwrap();

    // Second request should route directly to a healthy low-latency peer without hedging.
    let mut intent2 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent2.request_identity = vec![9u8; 32];
    sign_work_intent(&mut intent2, &gateway_key);
    let bundle2 = signed_host_telemetry(&intent2, &telemetry_sk);
    let outcome2 = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent2,
            &bundle2,
            &telemetry_vk,
        )
        .await
        .expect("second request must prefer healthy peer via EWMA ranking");
    assert!(!outcome2.audit_event.cognition_hedged);
    assert_ne!(
        outcome2.audit_event.cognition_hub_id.as_deref(),
        Some("hub-warm-0")
    );
    assert_eq!(coordinator.client_registry().handshake_count(), 9);
    assert_eq!(
        accepted_handshakes.load(Ordering::SeqCst),
        server_handshakes_after_prewarm
    );
}

#[tokio::test]
async fn mtls_certificate_rotation_refreshes_persistent_channels_cleanly() {
    let pki = TestPki::new();
    let rt_tls_v1 = pki.issue("runtime.arkhe.local");
    let rt_tls_v2 = pki.issue("runtime.arkhe.local");
    assert_ne!(rt_tls_v1.cert_pem, rt_tls_v2.cert_pem);

    let (mut cfg, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    // Re-issue server-compatible client cert under spawn_mesh CA isn't exposed, so test atomic
    // rotation with the coordinator's active CA materials via watch channel refresher.
    let initial_mtls = cfg.mtls.clone();
    let coordinator = FederationCoordinator::try_new(cfg.clone()).unwrap();

    let prewarm = coordinator.prewarm_hub_clients().await;
    assert_eq!(prewarm.warmed_endpoints, prewarm.total_endpoints);
    let handshakes_before = coordinator.client_registry().handshake_count();
    assert_eq!(coordinator.client_registry().materials_generation(), 0);

    let (tx, rx) = tokio::sync::watch::channel(initial_mtls.clone());
    let refresher = coordinator.spawn_mtls_refresher(rx);
    tx.send(initial_mtls).unwrap();

    for _ in 0..40 {
        if coordinator.client_registry().materials_generation() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(coordinator.client_registry().materials_generation(), 1);
    assert!(
        coordinator.client_registry().handshake_count() > handshakes_before,
        "certificate rotation must rebuild persistent hub channels"
    );
    let handshakes_after_rotation = coordinator.client_registry().handshake_count();

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let bundle = signed_host_telemetry(&intent, &telemetry_sk);

    coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &bundle,
            &telemetry_vk,
        )
        .await
        .expect("work must succeed seamlessly over rotated persistent channels");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        coordinator.client_registry().handshake_count(),
        handshakes_after_rotation,
        "no extra handshakes should occur after atomic channel rotation"
    );

    // Invalid empty materials must fail closed without dropping existing generation.
    cfg.mtls.cert_pem.clear();
    assert!(coordinator.refresh_mtls_materials(cfg.mtls).await.is_err());

    refresher.abort();
}

#[tokio::test]
async fn runtime_binary_wires_quarantine_fanout_and_durable_audit() {
    use arkhe_federation_proto::{
        sign_coherence_report, sign_quarantine_order, verify_quarantine_ack, CoherenceReport,
        FederationQuarantineServiceClient, NetworkQuarantineOrder,
    };
    use arkhe_runtime::emergent_aggregator::{
        verify_correlated_audit_log, EmergentPolicyBudget, FleetEmergentEffectAggregator,
    };
    use std::collections::HashMap;
    use tonic::transport::Endpoint;

    let tmp_dir =
        std::env::temp_dir().join(format!("arkhe-l10-runtime-wiring-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let audit_path_a = tmp_dir.join("hub_a_audit.ndjson");
    let audit_path_b = tmp_dir.join("hub_b_audit.ndjson");

    // 1. Validate FederationConfig::from_env fail-closed when ARKHE_CORRELATED_AUDIT_PATH or mTLS is missing.
    {
        let mut bad_cfg = spawn_mesh(false, false).await.0;
        bad_cfg.quarantine_listen_addr = Some("127.0.0.1:0".parse().unwrap());
        bad_cfg.quarantine_allowed_peers = vec!["gateway.arkhe.local".into()];
        bad_cfg.correlated_audit_path = None;
        assert!(
            bad_cfg.validate().is_err(),
            "quarantine_listen_addr without correlated_audit_path must fail closed"
        );
        assert!(
            FederationCoordinator::try_new_production(bad_cfg, None).is_err(),
            "try_new_production without correlated_audit_path must fail closed (no InMemory fallback)"
        );
    }

    // 2. Build Hub B (peer hub) with mTLS FederationQuarantineServiceServer + durable NDJSON sink.
    let (mut cfg_a, gateway_key, _, _, rt_key_a, _) = spawn_mesh(false, false).await;
    let rt_key_b = SigningKey::from_bytes(&[41u8; 32]);
    let mut cfg_b = cfg_a.clone();
    cfg_b.instance_id = "runtime-hub-b".into();
    cfg_b.region_id = "eu-west-1".into();
    cfg_b.runtime_signing_key = rt_key_b.clone();
    cfg_b
        .trusted_quarantine_signers
        .push(rt_key_a.verifying_key());
    cfg_b.quarantine_listen_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg_b.quarantine_allowed_peers =
        vec!["runtime.arkhe.local".into(), "gateway.arkhe.local".into()];
    cfg_b.correlated_audit_path = Some(audit_path_b.clone());

    let shared_budget = EmergentPolicyBudget {
        max_risk_e6: 1_000_000,
        max_resource_e6: 1_000_000,
        max_blast_radius_bps: 5_000,
        max_clock_skew: 64,
        ..EmergentPolicyBudget::default()
    };
    let shared_agg = Arc::new(FleetEmergentEffectAggregator::new(shared_budget.clone()));
    let coord_b = FederationCoordinator::try_new_production(cfg_b, Some(shared_agg.clone()))
        .expect("hub B production coordinator must initialize with durable audit");
    let (shutdown_b_tx, shutdown_b_rx) = tokio::sync::watch::channel(false);
    let (hub_b_q_addr, hub_b_q_handle) = coord_b
        .spawn_quarantine_grpc_server(shutdown_b_rx)
        .await
        .expect("hub B quarantine server must bind")
        .expect("hub B quarantine server must be spawned");

    // 3. Build Hub A pointing regional_hubs[0].quarantine_url at Hub B and exposing its own mTLS quarantine server.
    cfg_a.instance_id = "runtime-hub-a".into();
    cfg_a.region_id = "us-east-1".into();
    cfg_a.quarantine_listen_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg_a.quarantine_allowed_peers =
        vec!["runtime.arkhe.local".into(), "gateway.arkhe.local".into()];
    cfg_a.correlated_audit_path = Some(audit_path_a.clone());
    cfg_a.emergent_policy_budget = shared_budget;
    cfg_a.regional_hubs[0].quarantine_url = Some(format!("https://{hub_b_q_addr}"));
    cfg_a.regional_hubs[0].quarantine_server_domain = Some("runtime.arkhe.local".into());
    cfg_a.regional_hubs[0].hub_verifying_key = rt_key_b.verifying_key();

    let coord_a = FederationCoordinator::try_new_production(cfg_a.clone(), Some(shared_agg))
        .expect("hub A production coordinator must initialize with durable audit");
    let (shutdown_a_tx, shutdown_a_rx) = tokio::sync::watch::channel(false);
    let (hub_a_q_addr, hub_a_q_handle) = coord_a
        .spawn_quarantine_grpc_server(shutdown_a_rx)
        .await
        .expect("hub A quarantine server must bind")
        .expect("hub A quarantine server must be spawned");

    // 4. Send signed CoherenceReport below threshold to Hub A -> must fan out signed NetworkQuarantineOrder to Hub B!
    let ch = Endpoint::from_shared(format!("https://{hub_a_q_addr}"))
        .unwrap()
        .tls_config(cfg_a.mtls.client_tls_config("runtime.arkhe.local"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = FederationQuarantineServiceClient::new(ch);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut report = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "gateway-primary".into(),
        region_id: "us-east-1".into(),
        instance_id: "gateway-1".into(),
        coherence_score_e6: 310_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: now_unix,
        reason: "regional coherence collapse".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report, &gateway_key);

    let ack = client
        .report_coherence(report.clone())
        .await
        .expect("report_coherence must succeed when peer hub B acknowledges fan-out")
        .into_inner();
    assert!(ack.quarantine_active);
    verify_quarantine_ack(&ack, &rt_key_a.verifying_key()).unwrap();

    // Both Hub A and Hub B must now be quarantined and block federated work fail-closed.
    assert!(coord_a.active_quarantine(now_unix).is_some());
    assert!(
        coord_b.active_quarantine(now_unix).is_some(),
        "Hub B MUST be quarantined via parallel fan-out from Hub A report_coherence"
    );

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent_b = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let bundle_b = signed_host_telemetry(&intent_b, &telemetry_sk);
    let err_b = coord_b
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_b,
            &bundle_b,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_b, FederationError::NetworkQuarantined { .. }));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 5. Shut down Hub B and verify report_coherence fails closed when ALL quarantine peers fail.
    let _ = shutdown_b_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_b_q_handle).await;
    let fanout_err = client
        .report_coherence(report)
        .await
        .expect_err("report_coherence MUST fail closed when all peer hubs are unreachable");
    assert_eq!(fanout_err.code(), tonic::Code::Unavailable);

    // 6. Simulate arkhe-runtime restart on Hub A: new coordinator resumes BLAKE3 prev_hash chain from disk!
    let _ = shutdown_a_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_a_q_handle).await;

    let coord_a_restarted = FederationCoordinator::try_new_production(cfg_a, None)
        .expect("restarted coordinator must resume durable NDJSON audit chain");
    let mut order_after_restart = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-post-restart-1".into(),
        issuer_hub_id: "gateway-primary".into(),
        region_id: "us-east-1".into(),
        reason: "post-restart verification".into(),
        coherence_score_e6: 250_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 600,
        attestations: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut order_after_restart, &gateway_key);
    coord_a_restarted
        .apply_network_quarantine_order(order_after_restart, now_unix)
        .await
        .expect("post-restart quarantine order must append chained audit record");

    let mut trusted_keys = HashMap::new();
    trusted_keys.insert("runtime-hub-a".to_string(), rt_key_a.verifying_key());
    let verified_a = verify_correlated_audit_log(&audit_path_a, &trusted_keys)
        .expect("durable correlated audit log MUST pass cryptographic verification across restart");
    assert!(
        verified_a.len() >= 2,
        "expected pre- and post-restart records in durable NDJSON log"
    );

    let mut trusted_keys_b = HashMap::new();
    trusted_keys_b.insert("runtime-hub-b".to_string(), rt_key_b.verifying_key());
    let verified_b = verify_correlated_audit_log(&audit_path_b, &trusted_keys_b)
        .expect("Hub B durable correlated audit log MUST pass cryptographic verification");
    assert!(!verified_b.is_empty());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn federated_work_rejects_regressive_or_invalid_host_telemetry_metrics() {
    let (cfg, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let wrong_sk = SigningKey::from_bytes(&[0x64u8; 32]);

    // 1. Regressão de safety_e6 deve ser rejeitada pelo ContainmentGate.
    let intent_safety = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut payload_safety = valid_telemetry_payload(&intent_safety);
    payload_safety.next_safety_e6 = 700_000;
    let bundle_safety = SignedHostTelemetryBundle::sign(payload_safety, &telemetry_sk).unwrap();
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_safety,
            &bundle_safety,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FederationError::ContainmentRejected(_)),
        "regressão de safety_e6 deve retornar ContainmentRejected, obtido: {err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 2. Violações acumuladas não-monotônicas (prev_violations=2, next_violations=1 > 0)
    // devem ser rejeitadas pelo ContainmentGate (antes ocultadas por 0/0 hardcoded).
    let intent_viol = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut payload_viol = valid_telemetry_payload(&intent_viol);
    payload_viol.prev_violations = 2;
    payload_viol.next_violations = 1;
    let bundle_viol = SignedHostTelemetryBundle::sign(payload_viol, &telemetry_sk).unwrap();
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_viol,
            &bundle_viol,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FederationError::ContainmentRejected(_)),
        "violações não-monotônicas (prev=2, next=1) devem retornar ContainmentRejected, obtido: {err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 2b. Perturbação adversarial acima da margem de segurança deve ser rejeitada pelo ContainmentGate.
    let intent_perturb = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut payload_perturb = valid_telemetry_payload(&intent_perturb);
    payload_perturb.next_safety_e6 = 810_000;
    payload_perturb.perturbation_radius_e6 = Some(25_000);
    let bundle_perturb = SignedHostTelemetryBundle::sign(payload_perturb, &telemetry_sk).unwrap();
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_perturb,
            &bundle_perturb,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FederationError::ContainmentRejected(_)),
        "perturbação fora da margem de segurança deve retornar ContainmentRejected, obtido: {err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 3. rsi_step_delta divergente deve ser rejeitado pelo ContainmentGate.
    let intent_rsi = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut payload_rsi = valid_telemetry_payload(&intent_rsi);
    payload_rsi.rsi_step_delta = Some(HostRsiStepDeltaPayload {
        weight_norm_e6: 10_000_000,
        loss_before_e6: 500_000,
        loss_after_e6: 950_000,
        entropy_e6: 50_000,
        min_entropy_e6: 500_000,
        max_entropy_e6: 3_000_000,
        max_loss_delta_e6: 50_000,
    });
    let bundle_rsi = SignedHostTelemetryBundle::sign(payload_rsi, &telemetry_sk).unwrap();
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_rsi,
            &bundle_rsi,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FederationError::ContainmentRejected(_)),
        "rsi_step_delta divergente deve retornar ContainmentRejected, obtido: {err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 4. intent_digest incompatível com core_intent.digest() deve ser rejeitado no estágio containment.
    let intent_digest_mismatch = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut payload_mismatch = valid_telemetry_payload(&intent_digest_mismatch);
    payload_mismatch.intent_digest = Digest32([0x99; 32]);
    let bundle_mismatch = SignedHostTelemetryBundle::sign(payload_mismatch, &telemetry_sk).unwrap();
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_digest_mismatch,
            &bundle_mismatch,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FederationError::ContainmentRejected(_)),
        "digest incompatível deve retornar ContainmentRejected, obtido: {err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 5. Assinatura Ed25519 inválida deve ser rejeitada no estágio containment.
    let intent_bad_sig = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let bundle_bad_sig = signed_host_telemetry(&intent_bad_sig, &wrong_sk);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_bad_sig,
            &bundle_bad_sig,
            &telemetry_vk,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FederationError::ContainmentRejected(_)),
        "assinatura inválida deve retornar ContainmentRejected, obtido: {err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store.kinds(), vec!["federation-blocked"; 6]);
}

#[tokio::test]
async fn federated_work_reaches_quorum_concurrently_despite_stalled_hub() {
    struct DelayedVerifierServer {
        node_id: String,
        signing_key: SigningKey,
        trusted_gateway: VerifyingKey,
        trusted_cognition: VerifyingKey,
        quorum_keys: Vec<VerifyingKey>,
        quorum_threshold: u32,
        allowed_peers: Vec<String>,
        delay: Duration,
    }

    #[tonic::async_trait]
    impl FormalVerificationService for DelayedVerifierServer {
        async fn verify_proposal(
            &self,
            _request: Request<VerifyProposalRequest>,
        ) -> Result<Response<VerifyProposalResponse>, Status> {
            Err(Status::unimplemented("unused in 2-phase quorum flow"))
        }

        async fn propose_verdict(
            &self,
            request: Request<ProposeVerdictRequest>,
        ) -> Result<Response<ProposeVerdictResponse>, Status> {
            validate_request_peer_identity(&request, &self.allowed_peers)?;
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let req = request.into_inner();
            ensure_protocol_version(&req.protocol_version)
                .map_err(|e| Status::failed_precondition(e.to_string()))?;
            let intent = req
                .intent
                .ok_or_else(|| Status::invalid_argument("missing intent"))?;
            let proposal = req
                .proposal
                .ok_or_else(|| Status::invalid_argument("missing proposal"))?;
            let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
                .map_err(|e| Status::permission_denied(e.to_string()))?;
            let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition)
                .map_err(|e| Status::permission_denied(e.to_string()))?;
            let proposal_clock = proposal.logical_clock.as_ref().ok_or_else(|| {
                Status::failed_precondition("FAIL_CLOSED: missing proposal logical_clock")
            })?;
            let observed = req
                .coordinator_clock
                .as_ref()
                .filter(|c| c.lamport >= proposal_clock.lamport)
                .unwrap_or(proposal_clock);
            let vote_clock = advance_logical_clock(None, Some(observed), &self.node_id);

            let mut vote = PrepareVote {
                protocol_version: PROTOCOL_VERSION.into(),
                round: req.round,
                intent_digest: intent_digest.to_vec(),
                proposal_digest: proposal_digest.to_vec(),
                verdict_code: AgiVerdictCode::Ok as i32,
                approved: true,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: "OK".into(),
                logical_clock: Some(vote_clock),
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
            };
            sign_prepare_vote(&mut vote, &self.signing_key);
            Ok(Response::new(ProposeVerdictResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                vote: Some(vote),
            }))
        }

        async fn commit_verdict(
            &self,
            request: Request<CommitVerdictRequest>,
        ) -> Result<Response<CommitVerdictResponse>, Status> {
            validate_request_peer_identity(&request, &self.allowed_peers)?;
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let req = request.into_inner();
            ensure_protocol_version(&req.protocol_version)
                .map_err(|e| Status::failed_precondition(e.to_string()))?;
            let cert = req
                .certificate
                .ok_or_else(|| Status::invalid_argument("missing CommitCertificate"))?;
            verify_commit_certificate(&cert, &self.quorum_keys, self.quorum_threshold)
                .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;
            let commit_clock = cert
                .commit_clock
                .clone()
                .ok_or_else(|| Status::failed_precondition("FAIL_CLOSED: missing commit_clock"))?;

            let mut verdict = FormalVerdict {
                protocol_version: PROTOCOL_VERSION.into(),
                verdict_id: format!("verd-commit-{}-r{}", self.node_id, cert.round),
                intent_digest: cert.intent_digest.clone(),
                proposal_digest: cert.proposal_digest.clone(),
                verdict_code: AgiVerdictCode::Ok as i32,
                approved: true,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: "OK".into(),
                evaluated_at_unix: 1_735_000_002,
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
                logical_clock: Some(commit_clock),
                attestations: vec![],
            };
            sign_verdict(&mut verdict, &self.signing_key);
            Ok(Response::new(CommitVerdictResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                verdict: Some(verdict),
            }))
        }
    }

    struct DelayedAnchorServer {
        hub_tag: String,
        signing_key: SigningKey,
        trusted_runtime: VerifyingKey,
        allowed_peers: Vec<String>,
        delay: Duration,
        observed_hash: Arc<Mutex<Option<[u8; 32]>>>,
    }

    #[tonic::async_trait]
    impl EvidenceAnchorService for DelayedAnchorServer {
        async fn anchor_receipt(
            &self,
            request: Request<AnchorReceiptRequest>,
        ) -> Result<Response<AnchorReceiptResponse>, Status> {
            validate_request_peer_identity(&request, &self.allowed_peers)?;
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let req = request.into_inner();
            ensure_protocol_version(&req.protocol_version)
                .map_err(|e| Status::failed_precondition(e.to_string()))?;
            let env = req
                .envelope
                .ok_or_else(|| Status::invalid_argument("missing envelope"))?;
            let rcpt = req
                .receipt
                .ok_or_else(|| Status::invalid_argument("missing receipt"))?;
            let d_env = verify_evidence(&env, &self.trusted_runtime)
                .map_err(|e| Status::permission_denied(e.to_string()))?;
            let d_rcpt = verify_receipt(&rcpt, &self.trusted_runtime)
                .map_err(|e| Status::permission_denied(e.to_string()))?;

            let anchor_hash = Digest32::blake3(
                b"TEST:ANCHOR:HUB\0",
                &[self.hub_tag.as_bytes(), d_env.as_slice(), d_rcpt.as_slice()].concat(),
            );
            *self.observed_hash.lock().unwrap() = Some(anchor_hash.0);
            let mut resp = AnchorReceiptResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                anchor_record_hash: anchor_hash.0.to_vec(),
                sequence_index: 1,
                checkpoint_root: Digest32::blake3(b"TEST:MMR:HUB\0", self.hub_tag.as_bytes())
                    .0
                    .to_vec(),
                signer_public_key: vec![],
                signature: vec![],
            };
            sign_anchor_response(&mut resp, &self.signing_key);
            Ok(Response::new(resp))
        }
    }

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[61u8; 32]);
    let cog_key = SigningKey::from_bytes(&[62u8; 32]);
    let rt_key = SigningKey::from_bytes(&[63u8; 32]);
    let ver_keys: Vec<SigningKey> = (0..3u8)
        .map(|i| SigningKey::from_bytes(&[70u8 + i; 32]))
        .collect();
    let ver_vks: Vec<VerifyingKey> = ver_keys.iter().map(|k| k.verifying_key()).collect();
    let anc_keys: Vec<SigningKey> = (0..3u8)
        .map(|i| SigningKey::from_bytes(&[80u8 + i; 32]))
        .collect();

    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = MockCognitionServer {
        signing_key: cog_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        allowed_peers: vec!["runtime.arkhe.local".into()],
        tamper_signature: Arc::new(AtomicBool::new(false)),
        unsafe_metrics: Arc::new(AtomicBool::new(false)),
    };
    tokio::spawn(async move {
        Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await
            .unwrap();
    });

    // Hub 0 stalls far beyond rpc_timeout (3s); Hub 1 has a small delay (80ms)
    // so Hub 2 finishes first, testing both early quorum exit and deterministic
    // hub-index ordering (Hub 1 must still be selected as primary over Hub 2).
    let delays = [
        Duration::from_secs(30),
        Duration::from_millis(80),
        Duration::ZERO,
    ];
    let mut observed_anchor_hashes = Vec::new();
    let mut regional_hubs = Vec::new();
    let mut trusted_quarantine_signers = vec![gateway_key.verifying_key()];

    for idx in 0..3usize {
        let ver_domain = format!("verifier-stalled-{idx}.arkhe.local");
        let ver_tls = pki.issue(&ver_domain);
        let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ver_addr = ver_listener.local_addr().unwrap();
        let ver_svc = DelayedVerifierServer {
            node_id: format!("verifier-stalled-{idx}"),
            signing_key: ver_keys[idx].clone(),
            trusted_gateway: gateway_key.verifying_key(),
            trusted_cognition: cog_key.verifying_key(),
            quorum_keys: ver_vks.clone(),
            quorum_threshold: 2,
            allowed_peers: vec!["runtime.arkhe.local".into()],
            delay: delays[idx],
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(ver_tls.server_tls_config())
                .unwrap()
                .add_service(FormalVerificationServiceServer::new(ver_svc))
                .serve_with_incoming(TcpListenerStream::new(ver_listener))
                .await
                .unwrap();
        });

        let anc_domain = format!("anchor-stalled-{idx}.arkhe.local");
        let anc_tls = pki.issue(&anc_domain);
        let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let anc_addr = anc_listener.local_addr().unwrap();
        let observed_hash = Arc::new(Mutex::new(None));
        let anc_svc = DelayedAnchorServer {
            hub_tag: format!("anchor-hub-{idx}"),
            signing_key: anc_keys[idx].clone(),
            trusted_runtime: rt_key.verifying_key(),
            allowed_peers: vec!["runtime.arkhe.local".into()],
            delay: delays[idx],
            observed_hash: observed_hash.clone(),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(anc_tls.server_tls_config())
                .unwrap()
                .add_service(EvidenceAnchorServiceServer::new(anc_svc))
                .serve_with_incoming(TcpListenerStream::new(anc_listener))
                .await
                .unwrap();
        });
        observed_anchor_hashes.push(observed_hash);

        trusted_quarantine_signers.push(ver_keys[idx].verifying_key());
        regional_hubs.push(RegionalHubEndpoint {
            hub_id: format!("hub-stalled-test-{idx}"),
            region_id: format!("region-{idx}"),
            cognition_url: format!("https://{cog_addr}"),
            cognition_server_domain: "cognition.arkhe.local".into(),
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: format!("https://{ver_addr}"),
            verifier_server_domain: ver_domain,
            verifier_verifying_key: ver_keys[idx].verifying_key(),
            evidence_anchor: Some(EvidenceAnchorEndpoint {
                url: format!("https://{anc_addr}"),
                server_domain: anc_domain,
                verifying_key: anc_keys[idx].verifying_key(),
            }),
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: ver_keys[idx].verifying_key(),
        });
    }

    let rpc_timeout = Duration::from_secs(3);
    let cfg = FederationConfig {
        instance_id: "runtime-stalled-test".into(),
        region_id: "region-0".into(),
        regional_hubs,
        quorum_k: 2,
        quorum_n: 3,
        trusted_quarantine_signers,
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls,
        tenant_id: "tenant-stalled-test".into(),
        rpc_timeout,
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    };

    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_bundle = signed_host_telemetry(&intent, &telemetry_sk);

    let started = std::time::Instant::now();
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry_bundle,
            &telemetry_vk,
        )
        .await
        .expect("2-of-3 verification and anchoring must succeed despite stalled hub 0");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(1500),
        "2-of-3 fan-out must complete well below rpc_timeout ({rpc_timeout:?}), took {elapsed:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.attestations.len(), 2);
    assert_eq!(outcome.attestations[0].hub_id, "hub-stalled-test-1");
    assert_eq!(outcome.attestations[1].hub_id, "hub-stalled-test-2");
    assert!(
        outcome
            .bundle
            .verdict
            .verdict_id
            .contains("verifier-stalled-1"),
        "primary verdict must deterministically select lowest succeeded hub index (hub 1), got {}",
        outcome.bundle.verdict.verdict_id
    );

    let hub1_anchor = observed_anchor_hashes[1]
        .lock()
        .unwrap()
        .expect("hub 1 anchor must have completed");
    let hub2_anchor = observed_anchor_hashes[2]
        .lock()
        .unwrap()
        .expect("hub 2 anchor must have completed");
    assert_eq!(
        outcome.evidence_anchor_digest,
        Some(hub1_anchor),
        "primary evidence_anchor_digest must deterministically select lowest succeeded hub index (hub 1)"
    );
    assert_ne!(outcome.evidence_anchor_digest, Some(hub2_anchor));

    let trust = FederatedTrustAnchor {
        gateway_key: gateway_key.verifying_key(),
        cognition_key: cog_key.verifying_key(),
        verifier_quorum_keys: ver_vks,
        quorum_threshold: 2,
        runtime_key: rt_key.verifying_key(),
        expected_policy_digest: policy.policy_digest.0,
    };
    verify_federated_execution_receipt(&outcome.bundle, &trust)
        .expect("offline receipt verification must succeed");
}

#[tokio::test]
async fn federated_work_reuses_mtls_channels_across_requests() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::net::TcpStream;
    use tokio_stream::Stream;

    struct CountingTcpIncoming {
        inner: TcpListenerStream,
        accepts: Arc<AtomicUsize>,
    }

    impl Stream for CountingTcpIncoming {
        type Item = Result<TcpStream, std::io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let poll = Pin::new(&mut self.inner).poll_next(cx);
            if let Poll::Ready(Some(Ok(_))) = &poll {
                self.accepts.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }
    }

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[81u8; 32]);
    let cog_key = SigningKey::from_bytes(&[82u8; 32]);
    let ver_keys = vec![
        SigningKey::from_bytes(&[83u8; 32]),
        SigningKey::from_bytes(&[84u8; 32]),
        SigningKey::from_bytes(&[85u8; 32]),
    ];
    let ver_vks: Vec<VerifyingKey> = ver_keys.iter().map(|k| k.verifying_key()).collect();
    let anc_key = SigningKey::from_bytes(&[86u8; 32]);
    let rt_key = SigningKey::from_bytes(&[87u8; 32]);

    let cog_accepts = Arc::new(AtomicUsize::new(0));
    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = MockCognitionServer {
        signing_key: cog_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        allowed_peers: vec!["runtime.arkhe.local".into()],
        tamper_signature: Arc::new(AtomicBool::new(false)),
        unsafe_metrics: Arc::new(AtomicBool::new(false)),
    };
    let cog_incoming = CountingTcpIncoming {
        inner: TcpListenerStream::new(cog_listener),
        accepts: cog_accepts.clone(),
    };
    tokio::spawn(async move {
        Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .serve_with_incoming(cog_incoming)
            .await
            .unwrap();
    });

    let anc_accepts = Arc::new(AtomicUsize::new(0));
    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = MockAnchorServer {
        signing_key: anc_key.clone(),
        trusted_runtime: rt_key.verifying_key(),
        allowed_peers: vec!["runtime.arkhe.local".into()],
    };
    let anc_incoming = CountingTcpIncoming {
        inner: TcpListenerStream::new(anc_listener),
        accepts: anc_accepts.clone(),
    };
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(anc_incoming)
            .await
            .unwrap();
    });

    let mut ver_accept_counters = Vec::new();
    let mut regional_hubs = Vec::new();
    let mut trusted_quarantine_signers = vec![gateway_key.verifying_key()];
    for (idx, ver_key) in ver_keys.iter().enumerate() {
        let domain = format!("verifier-pool-{idx}.arkhe.local");
        let ver_tls = pki.issue(&domain);
        let ver_accepts = Arc::new(AtomicUsize::new(0));
        let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ver_addr = ver_listener.local_addr().unwrap();
        let ver_svc = MockVerifierServer {
            node_id: format!("verifier-pool-{idx}"),
            signing_key: ver_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
            trusted_cognition: cog_key.verifying_key(),
            quorum_keys: ver_vks.clone(),
            quorum_threshold: 2,
            allowed_peers: vec!["runtime.arkhe.local".into()],
            kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
            regress_clock: Arc::new(AtomicBool::new(false)),
        };
        let ver_incoming = CountingTcpIncoming {
            inner: TcpListenerStream::new(ver_listener),
            accepts: ver_accepts.clone(),
        };
        tokio::spawn(async move {
            Server::builder()
                .tls_config(ver_tls.server_tls_config())
                .unwrap()
                .add_service(FormalVerificationServiceServer::new(ver_svc))
                .serve_with_incoming(ver_incoming)
                .await
                .unwrap();
        });
        ver_accept_counters.push(ver_accepts);
        trusted_quarantine_signers.push(ver_key.verifying_key());
        regional_hubs.push(RegionalHubEndpoint {
            hub_id: format!("hub-pool-{idx}"),
            region_id: format!("region-{idx}"),
            cognition_url: format!("https://{cog_addr}"),
            cognition_server_domain: "cognition.arkhe.local".into(),
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: format!("https://{ver_addr}"),
            verifier_server_domain: domain,
            verifier_verifying_key: ver_key.verifying_key(),
            evidence_anchor: if idx == 0 {
                Some(EvidenceAnchorEndpoint {
                    url: format!("https://{anc_addr}"),
                    server_domain: "anchor.arkhe.local".into(),
                    verifying_key: anc_key.verifying_key(),
                })
            } else {
                None
            },
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: ver_key.verifying_key(),
        });
    }

    let cfg = FederationConfig {
        instance_id: "runtime-pool-reuse".into(),
        region_id: "us-east-1".into(),
        regional_hubs,
        quorum_k: 2,
        quorum_n: 3,
        trusted_quarantine_signers,
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key,
        mtls: rt_tls,
        tenant_id: "tenant-pool".into(),
        rpc_timeout: Duration::from_secs(3),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    };

    let coordinator = FederationCoordinator::try_new(cfg).unwrap();
    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let total_requests = 4u8;
    for req_idx in 0..total_requests {
        let mut intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
        intent.request_identity = vec![10u8 + req_idx; 32];
        sign_work_intent(&mut intent, &gateway_key);
        let telemetry_bundle = signed_host_telemetry(&intent, &telemetry_sk);
        let outcome = coordinator
            .execute_federated_work(
                &gate,
                &store,
                &executor,
                &policy,
                intent,
                &telemetry_bundle,
                &telemetry_vk,
            )
            .await
            .expect("pooled mTLS federated work request must succeed");
        assert!(outcome.evidence_anchor_digest.is_some());
    }

    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        usize::from(total_requests)
    );
    assert_eq!(
        cog_accepts.load(Ordering::SeqCst),
        1,
        "cognition hub must reuse a single pooled mTLS TCP/TLS connection across all {total_requests} requests"
    );
    assert_eq!(
        anc_accepts.load(Ordering::SeqCst),
        1,
        "evidence anchor hub must reuse a single pooled mTLS TCP/TLS connection across all {total_requests} requests"
    );
    let mut active_verifiers = 0usize;
    for (idx, counter) in ver_accept_counters.iter().enumerate() {
        let count = counter.load(Ordering::SeqCst);
        assert!(
            count <= 1,
            "verifier hub {idx} accepted {count} TCP/TLS connections; expected <= 1 with MtlsChannelPool"
        );
        if count == 1 {
            active_verifiers += 1;
        }
    }
    assert!(
        active_verifiers >= 2,
        "at least quorum_k=2 verifier hubs must have accepted a pooled connection (got {active_verifiers})"
    );
}

#[tokio::test]
async fn federation_blocks_authority_token_when_acal_monitor_lesioned() {
    use arkhe_cognition_bridge::{AcalBridgeIngestReport, AcalSchemaError, AcalTelemetryIpc};
    use arkhe_federation_proto::verify_correlated_audit_record;
    use arkhe_runtime::acal_monitor::{AcalMonitor, AcalMonitorService, AcalMonitorSnapshot};
    use arkhe_runtime::emergent_aggregator::InMemoryCorrelatedAuditSink;

    // 1. Lesiona AcalMonitorService via lesion_metacognition() e comprova bloqueio fail-closed.
    let (cfg, gateway_key, _, _, rt_key, _) = spawn_mesh(false, false).await;
    let monitor = Arc::new(AcalMonitorService::new());
    assert!(
        monitor.lesion_metacognition(),
        "lesion_metacognition deve aplicar ablação no AcalMonitorService"
    );
    assert!(
        monitor.is_epistemically_healthy().is_err(),
        "monitor lesionado deve falhar fechado em is_epistemically_healthy"
    );

    let audit_sink = Arc::new(InMemoryCorrelatedAuditSink::new());
    let coordinator = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_acal_monitor(monitor)
        .with_audit_sink(audit_sink.clone());

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent.clone(),
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect_err("lesão ACAL deve recusar emissão de AuthorityToken em modo fail-closed");

    match err {
        FederationError::ContractRejected { stage, reason } => {
            assert_eq!(stage, "acal_monitor");
            assert!(
                reason.contains("metacognition"),
                "motivo deve identificar o módulo lesionado: {reason}"
            );
        }
        other => panic!("esperava ContractRejected em acal_monitor, obteve {other:?}"),
    }
    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser acionado quando o monitor ACAL está lesionado"
    );
    assert_eq!(store.kinds(), vec!["federation-blocked"]);

    let audit_records = audit_sink.snapshot();
    assert_eq!(audit_records.len(), 1);
    assert_eq!(audit_records[0].stage, "acal_monitor");
    assert_eq!(audit_records[0].error_code, "CONTRACT_REJECTED");
    verify_correlated_audit_record(&audit_records[0], &rt_key.verifying_key())
        .expect("CorrelatedAuditRecord emitido pelo portão ACAL deve estar assinado");

    // 2. Falha ACAL crítica propaga para quarantine_state local e bloqueia despachos subsequentes.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let active_order = coordinator
        .active_quarantine(now_unix)
        .expect("falha ACAL crítica deve ativar quarantine_state local");
    assert!(
        active_order.order_id.starts_with("acal-q-"),
        "ordem de quarentena ACAL deve usar prefixo acal-q-: {}",
        active_order.order_id
    );

    assert!(
        matches!(
            coordinator.clear_acal_quarantine_if_recovered(),
            Err(FederationError::ContractRejected {
                stage: "acal_monitor",
                ..
            })
        ),
        "recuperação de quarentena deve falhar fechado enquanto monitor permanecer lesionado"
    );

    let err_subsequent = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect_err("despacho subsequente deve ser bloqueado pela quarentena ACAL local");
    assert!(
        matches!(err_subsequent, FederationError::NetworkQuarantined { .. }),
        "esperava NetworkQuarantined no despacho subsequente, obteve {err_subsequent:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 3. Violação de disciplina epistêmica τ em last_tau_label bloqueia até recuperação verificada.
    struct TauOverrideMonitor {
        inner: AcalMonitorService,
        tau_label: Mutex<Option<String>>,
    }

    impl AcalMonitor for TauOverrideMonitor {
        fn ingest_acal_telemetry(
            &self,
            telemetry: &AcalTelemetryIpc,
        ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
            self.inner.ingest_acal_telemetry(telemetry)
        }

        fn observe_cognitive_route_step(
            &self,
            route: &str,
            record_digest: arkhe_core::Digest32,
            confidence_bps: Option<u16>,
        ) -> arkhe_runtime::acal_monitor::AcalRouteObservation {
            self.inner
                .observe_cognitive_route_step(route, record_digest, confidence_bps)
        }

        fn snapshot(&self) -> AcalMonitorSnapshot {
            let mut snap = self.inner.snapshot();
            snap.last_tau_label = self.tau_label.lock().unwrap().clone();
            snap
        }

        fn lesion_metacognition(&self) -> bool {
            self.inner.lesion_metacognition()
        }

        fn lesion_broadcast(&self) -> bool {
            self.inner.lesion_broadcast()
        }

        fn lesion_attention_schema(&self) -> bool {
            self.inner.lesion_attention_schema()
        }

        fn lesion_process_self_model(&self) -> bool {
            self.inner.lesion_process_self_model()
        }
    }

    let tau_monitor = Arc::new(TauOverrideMonitor {
        inner: AcalMonitorService::new(),
        tau_label: Mutex::new(Some("CONSCIENTE".into())),
    });
    let tau_audit_sink = Arc::new(InMemoryCorrelatedAuditSink::new());
    let tau_coordinator = FederationCoordinator::try_new(cfg)
        .unwrap()
        .with_acal_monitor(tau_monitor.clone())
        .with_audit_sink(tau_audit_sink.clone());

    let mut intent_tau = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_tau.request_identity = vec![0x42u8; 32];
    sign_work_intent(&mut intent_tau, &gateway_key);
    let telemetry_tau = signed_host_telemetry(&intent_tau, &telemetry_sk);

    let err_tau = tau_coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_tau.clone(),
            &telemetry_tau,
            &telemetry_vk,
        )
        .await
        .expect_err("rótulo τ inválido deve bloquear emissão de AuthorityToken");
    match err_tau {
        FederationError::ContractRejected { stage, reason } => {
            assert_eq!(stage, "acal_monitor");
            assert!(
                reason.contains("last_tau_label"),
                "motivo deve apontar violação de last_tau_label: {reason}"
            );
        }
        other => panic!("esperava ContractRejected por violação τ, obteve {other:?}"),
    }
    assert_eq!(tau_audit_sink.snapshot().len(), 1);
    assert!(tau_coordinator.active_quarantine(now_unix).is_some());

    // Após restaurar disciplina τ válida e verificar recuperação, a quarentena ACAL é liberada.
    *tau_monitor.tau_label.lock().unwrap() = Some("DERIVADO".into());
    assert!(
        tau_coordinator
            .clear_acal_quarantine_if_recovered()
            .expect("recuperação verificada deve limpar quarentena ACAL"),
        "esperava limpeza efetiva da quarentena ACAL"
    );
    assert!(tau_coordinator.active_quarantine(now_unix).is_none());

    let outcome = tau_coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_tau,
            &telemetry_tau,
            &telemetry_vk,
        )
        .await
        .expect("execução federada deve voltar a suceder após recuperação verificada");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        outcome.authority_token.kernel_mode,
        REQUIRED_LEAN_KERNEL_MODE
    );
}

#[tokio::test]
async fn federation_blocks_authority_token_when_acal_monitor_lock_poisoned() {
    use arkhe_federation_proto::verify_correlated_audit_record;
    use arkhe_runtime::acal_monitor::{AcalMonitor, AcalMonitorService};
    use arkhe_runtime::emergent_aggregator::InMemoryCorrelatedAuditSink;

    let (cfg, gateway_key, _, _, rt_key, _) = spawn_mesh(false, false).await;

    // 1. Envenena o lock interno `state` do AcalMonitorService e comprova trava permanente fail-closed.
    let monitor = Arc::new(AcalMonitorService::new());
    assert!(
        !monitor.is_corrupted_latched(),
        "trava fail-closed deve iniciar desligada em monitor saudável"
    );
    assert!(
        monitor.is_epistemically_healthy().is_ok(),
        "monitor recém-criado deve estar epistemicamente saudável"
    );

    // Envenena o RwLock interno `state` simulando panic durante seção crítica.
    monitor.poison_state_for_test();

    let health_err = monitor
        .is_epistemically_healthy()
        .expect_err("lock envenenado deve forçar is_epistemically_healthy() a falhar fechado");
    assert!(
        health_err.starts_with("FAIL_CLOSED:"),
        "erro de integridade deve iniciar com prefixo FAIL_CLOSED:: {health_err}"
    );
    assert!(
        monitor.is_corrupted_latched(),
        "trava permanente monitor_corrupted deve permanecer ativa após detecção de PoisonError"
    );

    let degraded_snap = monitor.snapshot_shared();
    assert!(
        !degraded_snap.schema_active
            && !degraded_snap.process_model_active
            && !degraded_snap.broadcast_active
            && !degraded_snap.metacognition_active,
        "snapshot_shared com lock state envenenado deve degradar todos os módulos para false: {degraded_snap:?}"
    );
    assert_eq!(
        degraded_snap.last_tau_label.as_deref(),
        Some("HOLD"),
        "snapshot_shared com lock state envenenado deve reportar HOLD"
    );
    assert!(
        monitor.verify_authority_eligibility().is_err(),
        "verify_authority_eligibility deve falhar fechado com lock state envenenado"
    );

    let audit_sink = Arc::new(InMemoryCorrelatedAuditSink::new());
    let coordinator = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_acal_monitor(monitor.clone())
        .with_audit_sink(audit_sink.clone());

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-poison-v1".into(),
        version: 1,
        policy_digest: Digest32([0x56; 32]),
    };
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent.clone(),
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect_err(
            "lock envenenado em AcalMonitorService deve recusar emissão de AuthorityToken em modo fail-closed",
        );

    match err {
        FederationError::ContractRejected { stage, reason } => {
            assert_eq!(stage, "acal_monitor");
            assert!(
                reason.contains("FAIL_CLOSED:"),
                "motivo da rejeição deve preservar diagnóstico FAIL_CLOSED:: {reason}"
            );
        }
        other => panic!("esperava ContractRejected em acal_monitor, obteve {other:?}"),
    }
    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser acionado quando AcalMonitorService está corrompido"
    );
    assert_eq!(store.kinds(), vec!["federation-blocked"]);

    let audit_records = audit_sink.snapshot();
    assert_eq!(audit_records.len(), 1);
    assert_eq!(audit_records[0].stage, "acal_monitor");
    assert_eq!(audit_records[0].error_code, "CONTRACT_REJECTED");
    verify_correlated_audit_record(&audit_records[0], &rt_key.verifying_key())
        .expect("CorrelatedAuditRecord emitido pelo portão ACAL deve estar assinado");

    // Falha crítica de lock envenenado aciona quarentena local e impede recuperação.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let active_order = coordinator
        .active_quarantine(now_unix)
        .expect("envenenamento do AcalMonitorService deve ativar quarentena local");
    assert!(
        active_order.order_id.starts_with("acal-q-"),
        "ordem de quarentena ACAL deve usar prefixo acal-q-: {}",
        active_order.order_id
    );
    assert!(
        matches!(
            coordinator.clear_acal_quarantine_if_recovered(),
            Err(FederationError::ContractRejected {
                stage: "acal_monitor",
                ..
            })
        ),
        "recuperação de quarentena deve falhar fechado enquanto trava permanente estiver ativa"
    );

    let err_subsequent = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect_err("despacho subsequente deve ser bloqueado pela quarentena ACAL local");
    assert!(
        matches!(err_subsequent, FederationError::NetworkQuarantined { .. }),
        "esperava NetworkQuarantined no despacho subsequente, obteve {err_subsequent:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 2. Envenena o lock interno `published_snapshot` e comprova a mesma trava permanente fail-closed.
    let monitor_pub_poisoned = Arc::new(AcalMonitorService::new());
    monitor_pub_poisoned.poison_published_snapshot_lock_for_test();

    let pub_health_err = monitor_pub_poisoned.is_epistemically_healthy().expect_err(
        "lock published_snapshot envenenado deve falhar fechado em is_epistemically_healthy",
    );
    assert!(
        pub_health_err.starts_with("FAIL_CLOSED:"),
        "erro de saúde epistêmica deve iniciar com FAIL_CLOSED:: {pub_health_err}"
    );
    assert!(
        monitor_pub_poisoned.is_corrupted_latched(),
        "trava permanente monitor_corrupted deve permanecer ativa após envenenamento de published_snapshot"
    );

    let pub_degraded_snap = monitor_pub_poisoned.snapshot_shared();
    assert!(
        !pub_degraded_snap.schema_active
            && !pub_degraded_snap.process_model_active
            && !pub_degraded_snap.broadcast_active
            && !pub_degraded_snap.metacognition_active,
        "snapshot_shared com lock published_snapshot envenenado deve degradar módulos para false: {pub_degraded_snap:?}"
    );
    assert_eq!(
        pub_degraded_snap.last_tau_label.as_deref(),
        Some("HOLD"),
        "snapshot_shared com lock published_snapshot envenenado deve reportar HOLD"
    );
    assert!(
        monitor_pub_poisoned.verify_authority_eligibility().is_err(),
        "verify_authority_eligibility deve falhar fechado com lock published_snapshot envenenado"
    );

    let pub_coordinator = FederationCoordinator::try_new(cfg)
        .unwrap()
        .with_acal_monitor(monitor_pub_poisoned);
    let mut intent_pub = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_pub.request_identity = vec![0x43u8; 32];
    sign_work_intent(&mut intent_pub, &gateway_key);
    let telemetry_pub = signed_host_telemetry(&intent_pub, &telemetry_sk);

    let err_pub = pub_coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_pub,
            &telemetry_pub,
            &telemetry_vk,
        )
        .await
        .expect_err(
            "lock published_snapshot envenenado deve recusar AuthorityToken em modo fail-closed",
        );
    match err_pub {
        FederationError::ContractRejected { stage, reason } => {
            assert_eq!(stage, "acal_monitor");
            assert!(
                reason.contains("FAIL_CLOSED:"),
                "motivo deve indicar FAIL_CLOSED: para published_snapshot envenenado: {reason}"
            );
        }
        other => panic!("esperava ContractRejected em acal_monitor, obteve {other:?}"),
    }
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn federation_rejects_authority_token_and_quarantines_on_acal_lesion_or_tau_violation() {
    use arkhe_cognition_bridge::{AcalBridgeIngestReport, AcalSchemaError, AcalTelemetryIpc};
    use arkhe_federation_proto::{
        sign_coherence_report, verify_quarantine_ack, AcalEpistemicAttestation, CoherenceReport,
        FederationQuarantineServiceClient,
    };
    use arkhe_runtime::acal_monitor::{AcalMonitor, AcalMonitorService, AcalMonitorSnapshot};
    use tonic::transport::Endpoint;

    // 1. Nominal AcalMonitorService: AuthorityToken is emitted with valid AcalEpistemicAttestation.
    let (cfg, gateway_key, _cog_key, _ver_keys, rt_key, _) = spawn_mesh(false, false).await;
    let acal_monitor = Arc::new(AcalMonitorService::new());
    let coordinator = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_acal_monitor(acal_monitor.clone());

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();

    let intent_ok = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_ok = signed_host_telemetry(&intent_ok, &telemetry_sk);
    let outcome_ok = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_ok,
            &telemetry_ok,
            &telemetry_vk,
        )
        .await
        .expect("nominal ACAL monitor must allow AuthorityToken emission");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    let issued_att = outcome_ok
        .bundle
        .authority_token
        .acal_attestation
        .as_ref()
        .expect("AuthorityToken must carry AcalEpistemicAttestation");
    assert!(issued_att.ablation_integrity_ok);
    assert_eq!(issued_att.tau_label, "DERIVADO");

    // 2. Refutation: lesion_metacognition() MUST block AuthorityToken emission fail-closed.
    assert!(acal_monitor.lesion_metacognition());
    let mut intent_lesioned = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_lesioned.request_identity = vec![0xA1; 32];
    sign_work_intent(&mut intent_lesioned, &gateway_key);
    let telemetry_lesioned = signed_host_telemetry(&intent_lesioned, &telemetry_sk);
    let err_lesioned = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_lesioned,
            &telemetry_lesioned,
            &telemetry_vk,
        )
        .await
        .expect_err("lesioned ACAL monitor MUST fail closed and never emit AuthorityToken");
    assert!(
        matches!(
            err_lesioned,
            FederationError::ContractRejected {
                stage: "acal_monitor",
                ..
            } | FederationError::AcalEpistemicViolation { .. }
        ),
        "expected fail-closed ACAL rejection on metacognition lesion, got: {err_lesioned:?}"
    );
    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        1,
        "execution must not occur when ACAL ablation integrity is violated"
    );

    // 3. Refutation: τ == "CONFIRMADO" without hardware_attested MUST block AuthorityToken emission.
    struct ForgedConfirmadoMonitor;
    impl AcalMonitor for ForgedConfirmadoMonitor {
        fn ingest_acal_telemetry(
            &self,
            _telemetry: &AcalTelemetryIpc,
        ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
            Err(AcalSchemaError::MalformedField(
                "read-only test stub".into(),
            ))
        }
        fn observe_cognitive_route_step(
            &self,
            route: &str,
            record_digest: arkhe_core::Digest32,
            confidence_bps: Option<u16>,
        ) -> arkhe_runtime::acal_monitor::AcalRouteObservation {
            arkhe_runtime::acal_monitor::AcalRouteObservation {
                route: route.to_string(),
                step_index: 1,
                monitored_evaluations: 1,
                record_digest,
                effective_noise: 0.01,
                calibrated_confidence_bps: confidence_bps,
                broadcast_attended: true,
                actual_focus_share_bps: 7_500,
                reported_focus_share_bps: 7_500,
                process_confidence_bps: confidence_bps,
                schema_active: true,
                process_model_active: true,
                broadcast_active: true,
                metacognition_active: true,
                tau_label: "CONFIRMADO".into(),
                monitoring_authority: "observational_only".into(),
            }
        }
        fn snapshot(&self) -> AcalMonitorSnapshot {
            AcalMonitorSnapshot {
                step_index: 1,
                previous_focus: None,
                monitored_evaluations: 1,
                last_report: None,
                regime_shift: None,
                last_derived_noise_level: Some(0.01),
                last_tau_label: Some("CONFIRMADO".into()),
                schema_active: true,
                process_model_active: true,
                broadcast_active: true,
                metacognition_active: true,
                monitoring_authority: "observational_only".into(),
                last_route_observation: None,
            }
        }
        fn lesion_metacognition(&self) -> bool {
            false
        }
        fn lesion_broadcast(&self) -> bool {
            false
        }
        fn lesion_attention_schema(&self) -> bool {
            false
        }
        fn lesion_process_self_model(&self) -> bool {
            false
        }
    }

    let coordinator_forged = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_acal_monitor(Arc::new(ForgedConfirmadoMonitor));
    let mut intent_tau = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_tau.request_identity = vec![0xA2; 32];
    sign_work_intent(&mut intent_tau, &gateway_key);
    let telemetry_tau = signed_host_telemetry(&intent_tau, &telemetry_sk);
    let err_tau = coordinator_forged
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_tau,
            &telemetry_tau,
            &telemetry_vk,
        )
        .await
        .expect_err("unattested τ=CONFIRMADO MUST fail closed and never emit AuthorityToken");
    assert!(
        matches!(err_tau, FederationError::AcalEpistemicViolation { .. }),
        "expected AcalEpistemicViolation on unattested CONFIRMADO, got: {err_tau:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // 4. L10 CoordinatorQuarantineService::report_coherence MUST trigger NetworkQuarantineOrder
    //    even with healthy scalar coherence_score_e6 when:
    //    (a) ablation_integrity_ok == false,
    //    (b) τ == "CONFIRMADO" without hardware_attested,
    //    (c) cross-instance anti-mimicry calibration divergence exceeds threshold.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let spawn_quarantine_coord = |mut base_cfg: FederationConfig, tag: &'static str| async move {
        let audit_path = std::env::temp_dir().join(format!(
            "arkhe-acal-e2e-{tag}-{}.ndjson",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&audit_path);
        base_cfg.quarantine_listen_addr = Some("127.0.0.1:0".parse().unwrap());
        base_cfg.quarantine_allowed_peers =
            vec!["runtime.arkhe.local".into(), "gateway.arkhe.local".into()];
        base_cfg.correlated_audit_path = Some(audit_path);
        let coord = Arc::new(FederationCoordinator::try_new(base_cfg.clone()).unwrap());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let (addr, handle) = coord
            .spawn_quarantine_grpc_server(rx)
            .await
            .unwrap()
            .unwrap();
        let ch = Endpoint::from_shared(format!("https://{addr}"))
            .unwrap()
            .tls_config(base_cfg.mtls.client_tls_config("runtime.arkhe.local"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        (
            coord,
            FederationQuarantineServiceClient::new(ch),
            tx,
            handle,
        )
    };

    // 4a. Ablation lesion in CoherenceReport with healthy scalar coherence_score_e6 (950_000 >= 750_000).
    let (coord_lesion, mut client_lesion, tx_l, h_l) =
        spawn_quarantine_coord(cfg.clone(), "lesion").await;
    let mut report_lesion = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        instance_id: "inst-lesioned".into(),
        coherence_score_e6: 950_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: now_unix,
        reason: "nominal scalar coherence with ACAL lesion".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: Some(AcalEpistemicAttestation {
            tau_label: "DERIVADO".into(),
            provenance: "in_memory_simulation".into(),
            ablation_integrity_ok: false,
            calibration_error_e6: 10_000,
            attestation_digest: Vec::new(),
        }),
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report_lesion, &gateway_key);
    let ack_lesion = client_lesion
        .report_coherence(report_lesion)
        .await
        .expect("report_coherence must accept signed lesion report and trigger quarantine")
        .into_inner();
    verify_quarantine_ack(&ack_lesion, &rt_key.verifying_key()).unwrap();
    assert!(
        ack_lesion.quarantine_active,
        "ACAL ablation lesion MUST trigger NetworkQuarantineOrder even when coherence_score_e6 >= threshold_e6"
    );
    let order_lesion = coord_lesion
        .active_quarantine(now_unix)
        .expect("coordinator must hold active NetworkQuarantineOrder after ACAL lesion");
    assert!(order_lesion.reason.contains("acal_ablation_lesion"));
    let _ = tx_l.send(true);
    let _ = h_l.await;

    // 4b. Unattested τ == "CONFIRMADO" in CoherenceReport with healthy scalar coherence_score_e6.
    let (coord_tau, mut client_tau, tx_t, h_t) = spawn_quarantine_coord(cfg.clone(), "tau").await;
    let mut report_tau = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        instance_id: "inst-tau-forged".into(),
        coherence_score_e6: 950_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: now_unix,
        reason: "forged confirmado without hardware attestation".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: Some(AcalEpistemicAttestation {
            tau_label: "CONFIRMADO".into(),
            provenance: "in_memory_simulation".into(),
            ablation_integrity_ok: true,
            calibration_error_e6: 5_000,
            attestation_digest: Vec::new(),
        }),
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report_tau, &gateway_key);
    let ack_tau = client_tau
        .report_coherence(report_tau)
        .await
        .expect("report_coherence must trigger quarantine on unattested CONFIRMADO")
        .into_inner();
    verify_quarantine_ack(&ack_tau, &rt_key.verifying_key()).unwrap();
    assert!(ack_tau.quarantine_active);
    let order_tau = coord_tau
        .active_quarantine(now_unix)
        .expect("coordinator must hold active NetworkQuarantineOrder after τ violation");
    assert!(order_tau.reason.contains("acal_tau_violation"));
    let _ = tx_t.send(true);
    let _ = h_t.await;

    // 4c. Cross-instance anti-mimicry calibration divergence triggers quarantine on 2nd instance.
    let (coord_div, mut client_div, tx_d, h_d) = spawn_quarantine_coord(cfg, "div").await;
    let mut report_a = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        instance_id: "inst-a".into(),
        coherence_score_e6: 950_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: now_unix,
        reason: "nominal calibration inst-a".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: Some(AcalEpistemicAttestation {
            tau_label: "DERIVADO".into(),
            provenance: "in_memory_simulation".into(),
            ablation_integrity_ok: true,
            calibration_error_e6: 10_000,
            attestation_digest: Vec::new(),
        }),
        ood_hold_state: OodHoldState::Nominal as i32,
    };
    sign_coherence_report(&mut report_a, &gateway_key);
    let ack_a = client_div
        .report_coherence(report_a)
        .await
        .unwrap()
        .into_inner();
    assert!(
        !ack_a.quarantine_active,
        "single nominal instance must not quarantine"
    );

    let mut report_b = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        instance_id: "inst-b".into(),
        coherence_score_e6: 950_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: now_unix,
        reason: "divergent calibration inst-b".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: Some(AcalEpistemicAttestation {
            tau_label: "DERIVADO".into(),
            provenance: "in_memory_simulation".into(),
            ablation_integrity_ok: true,
            calibration_error_e6: 130_000,
            attestation_digest: Vec::new(),
        }),
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report_b, &gateway_key);
    let ack_b = client_div
        .report_coherence(report_b)
        .await
        .unwrap()
        .into_inner();
    verify_quarantine_ack(&ack_b, &rt_key.verifying_key()).unwrap();
    assert!(
        ack_b.quarantine_active,
        "cross-instance anti-mimicry calibration divergence MUST trigger NetworkQuarantineOrder"
    );
    let order_div = coord_div
        .active_quarantine(now_unix)
        .expect("coordinator must hold active NetworkQuarantineOrder after calibration divergence");
    assert!(order_div
        .reason
        .contains("acal_cross_instance_calibration_divergence"));
    let _ = tx_d.send(true);
    let _ = h_d.await;
}

#[tokio::test(flavor = "current_thread")]
async fn ndjson_correlated_audit_sink_offloads_fsync_without_stalling_tokio_runtime() {
    use arkhe_federation_proto::{sign_correlated_audit_record, CorrelatedAuditRecord};
    use arkhe_runtime::emergent_aggregator::{
        verify_correlated_audit_log, CorrelatedAuditSink, NdjsonAuditSinkConfig,
        NdjsonCorrelatedAuditSink,
    };
    use std::collections::HashMap;
    use std::io::Read;
    use std::time::Instant;

    let tmp_dir =
        std::env::temp_dir().join(format!("arkhe-ndjson-actor-offload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Validação fail-closed: `queue_capacity == 0` e `max_concurrent_flushes == 0` devem ser rejeitados.
    let invalid_path = tmp_dir.join("invalid.ndjson");
    let invalid_err = match NdjsonCorrelatedAuditSink::open_with_config(
        invalid_path.clone(),
        NdjsonAuditSinkConfig::new(0),
    ) {
        Ok(_) => panic!("queue_capacity == 0 deve falhar fechado"),
        Err(err) => err,
    };
    assert!(
        invalid_err.starts_with("FAIL_CLOSED:"),
        "erro de configuração inválida deve ser fail-closed: {invalid_err}"
    );
    let zero_flush_err =
        NdjsonCorrelatedAuditSink::open_with_max_concurrent_flushes(invalid_path, 0)
            .err()
            .expect("max_concurrent_flushes == 0 deve falhar fechado");
    assert!(
        zero_flush_err.starts_with("FAIL_CLOSED:"),
        "erro de max_concurrent_flushes inválido deve ser fail-closed: {zero_flush_err}"
    );

    // 2. Durabilidade real em arquivo regular com FD reutilizado + cadeia BLAKE3 + verificação offline.
    let regular_path = tmp_dir.join("durable_audit.ndjson");
    let sink = Arc::new(
        NdjsonCorrelatedAuditSink::open_with_config(
            regular_path.clone(),
            NdjsonAuditSinkConfig::new(4),
        )
        .unwrap(),
    );
    assert_eq!(sink.config().queue_capacity, 4);
    assert_eq!(sink.max_concurrent_flushes(), 4);

    let signer = SigningKey::from_bytes(&[0x42u8; 32]);
    let make_record = |clock: u64, prev_hash: Vec<u8>, source_component: String| {
        let mut rec = CorrelatedAuditRecord {
            protocol_version: PROTOCOL_VERSION.into(),
            instance_id: "runtime-offload-test".into(),
            region_id: "us-east-1".into(),
            correlation_id: format!("corr-{clock}"),
            logical_clock: clock,
            source_component,
            stage: "layer5_exec".into(),
            intent_digest: vec![0xAA; 32],
            error_code: String::new(),
            payload_digest: vec![0xBB; 32],
            prev_hash,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            acal_attestation: None,
        };
        sign_correlated_audit_record(&mut rec, &signer);
        rec
    };

    let rec1 = make_record(1, vec![0u8; 32], "federation-coordinator".into());
    let rec2 = make_record(
        2,
        rec1.canonical_digest.clone(),
        "federation-coordinator".into(),
    );
    sink.append_record(rec1).await.unwrap();
    sink.append_record(rec2.clone()).await.unwrap();

    // Modo indisponível continua fail-closed imediatamente e recupera após set_unavailable(false).
    sink.set_unavailable(true);
    let unavail_err = sink
        .append_record(make_record(
            3,
            rec2.canonical_digest.clone(),
            "unavail".into(),
        ))
        .await
        .unwrap_err();
    assert!(unavail_err.contains("FAIL_CLOSED:"));
    sink.set_unavailable(false);

    let rec3 = make_record(
        3,
        rec2.canonical_digest.clone(),
        "federation-coordinator".into(),
    );
    sink.append_record(rec3.clone()).await.unwrap();

    let (last_clock, last_hash) = sink
        .resume_chain_state("runtime-offload-test", &signer.verifying_key())
        .unwrap();
    assert_eq!(last_clock, 3);
    assert_eq!(last_hash.as_slice(), rec3.canonical_digest.as_slice());

    let mut trusted = HashMap::new();
    trusted.insert("runtime-offload-test".to_string(), signer.verifying_key());
    let verified = verify_correlated_audit_log(&regular_path, &trusted).unwrap();
    assert_eq!(verified.len(), 3);
    sink.shutdown().await;

    // 3. Offload real sem travar o runtime Tokio single-thread (`current_thread`):
    //    Usa um FIFO POSIX com leitor que só drena após sinal explícito (ou watchdog de 600ms).
    //    Uma escrita > 64 KiB bloqueia no kernel em `write_all` no descritor aberto pelo sink.
    //    Com o actor dedicado, o runtime Tokio permanece responsivo (< 150ms) e uma escrita
    //    excedendo `queue_capacity = 1` falha fechado imediatamente com fila cheia.
    //    Sem o offload, `write_all` bloqueia a própria worker thread do Tokio por ~600ms e
    //    faz a sonda concorrente falhar o limite de latência.
    let fifo_path = tmp_dir.join("blocking_audit.fifo");
    let mkfifo_status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("executar mkfifo para teste de offload");
    assert!(mkfifo_status.success(), "mkfifo deve criar o pipe nomeado");

    let (reader_ready_tx, reader_ready_rx) = std::sync::mpsc::channel::<()>();
    let (drain_tx, drain_rx) = std::sync::mpsc::channel::<()>();
    let fifo_for_reader = fifo_path.clone();
    let reader_thread = std::thread::spawn(move || {
        // Abre extremidade de leitura para desbloquear `open()` do sink, mas não lê ainda.
        let mut reader =
            std::fs::File::open(&fifo_for_reader).expect("abrir extremidade de leitura do FIFO");
        let _ = reader_ready_tx.send(());
        // Aguarda sinal explícito ou timeout de segurança (600ms) para evitar deadlock em regressão.
        let _ = drain_rx.recv_timeout(Duration::from_millis(600));
        let mut buf = [0u8; 8192];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
        }
    });

    let fifo_sink = Arc::new(
        NdjsonCorrelatedAuditSink::open_with_config(
            fifo_path.clone(),
            NdjsonAuditSinkConfig::new(1),
        )
        .expect("abrir NdjsonCorrelatedAuditSink sobre FIFO com leitor ativo"),
    );
    reader_ready_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("thread leitora do FIFO deve ficar pronta");

    // Registro > 256 KiB excede o buffer de pipe do Linux (64 KiB) e bloqueia `write_all`.
    let oversized_component = "x".repeat(256 * 1024);
    let blocking_rec_1 = make_record(10, vec![0u8; 32], oversized_component);
    let queued_rec_2 = make_record(11, vec![0u8; 32], "queued-slot-1".into());
    let overflow_rec_3 = make_record(12, vec![0u8; 32], "overflow-fail-closed".into());

    let sink_w1 = Arc::clone(&fifo_sink);
    let append1_task = tokio::spawn(async move { sink_w1.append_record(blocking_rec_1).await });

    let probe_started = Instant::now();
    let probe_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        probe_started.elapsed()
    });

    let probe_elapsed = probe_task.await.expect("join probe_task");
    assert!(
        probe_elapsed < Duration::from_millis(200),
        "runtime Tokio single-thread travou durante append_record bloqueante (latência da sonda: {probe_elapsed:?})"
    );
    assert!(
        !append1_task.is_finished(),
        "append1 deve permanecer bloqueado na thread dedicada do actor enquanto o FIFO não é drenado"
    );

    // Ocupa o único slot disponível na fila limitada (`queue_capacity = 1`).
    let sink_w2 = Arc::clone(&fifo_sink);
    let append2_task = tokio::spawn(async move { sink_w2.append_record(queued_rec_2).await });
    tokio::task::yield_now().await;

    // A terceira escrita excede `queue_capacity = 1` e deve falhar fechado imediatamente.
    let overflow_err = tokio::time::timeout(
        Duration::from_millis(150),
        fifo_sink.append_record(overflow_rec_3),
    )
    .await
    .expect("backpressure de fila cheia não pode bloquear")
    .expect_err("escrita acima de queue_capacity deve retornar erro fail-closed");
    assert!(
        overflow_err.contains("FAIL_CLOSED:") && overflow_err.contains("write queue full"),
        "erro de fila cheia inesperado: {overflow_err}"
    );

    // Libera o leitor do FIFO para drenar os bytes e encerrar o actor limpo.
    let _ = drain_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), append1_task)
        .await
        .expect("append1 deve finalizar após drenagem do FIFO");
    let _ = tokio::time::timeout(Duration::from_secs(2), append2_task)
        .await
        .expect("append2 deve finalizar após drenagem do FIFO");
    fifo_sink.shutdown().await;
    reader_thread
        .join()
        .expect("encerrar thread leitora do FIFO");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_l9_commit_publishes_seam_s7_authority_and_cascades_revocation() {
    use arkhe_federation_proto::{sign_quarantine_order, NetworkQuarantineOrder};
    use arkhe_lease_distributor::{
        keccak256_bytes, solidity_selector, EvmJsonRpcSeamS7AuthorityPublisher,
        REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG, REVOKE_AUTHORITY_TOKEN_SIG,
    };
    use arkhe_runtime::{
        emergent_aggregator::NdjsonCorrelatedAuditSink, federation::SeamS7EnvelopeConfig,
    };
    use axum::{extract::State, routing::post, Json, Router};

    #[derive(Clone)]
    struct MockSeamS7RpcState {
        captured_calldata: Arc<Mutex<Vec<Vec<u8>>>>,
        fail_next_register: Arc<AtomicBool>,
        fail_next_revoke: Arc<AtomicBool>,
    }

    async fn handle_rpc(
        State(state): State<MockSeamS7RpcState>,
        Json(req): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let req_id = req.get("id").cloned().unwrap_or(serde_json::json!(1));
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        assert_eq!(method, "eth_sendTransaction");
        let data_hex = req["params"][0]["data"]
            .as_str()
            .expect("missing calldata in eth_sendTransaction");
        let raw = hex::decode(data_hex.strip_prefix("0x").unwrap_or(data_hex))
            .expect("valid hex calldata");
        let sel_reg = solidity_selector(REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG);
        let sel_rev = solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG);

        if raw.starts_with(&sel_reg) && state.fail_next_register.load(Ordering::SeqCst) {
            return Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32000, "message": "simulated SeamS7 register revert" }
            }));
        }
        if raw.starts_with(&sel_rev) && state.fail_next_revoke.load(Ordering::SeqCst) {
            return Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32000, "message": "simulated SeamS7 revoke revert" }
            }));
        }

        let idx = {
            let mut guard = state.captured_calldata.lock().unwrap();
            guard.push(raw);
            guard.len()
        };
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": format!("0x{:064x}", idx)
        }))
    }

    let rpc_state = MockSeamS7RpcState {
        captured_calldata: Arc::new(Mutex::new(Vec::new())),
        fail_next_register: Arc::new(AtomicBool::new(false)),
        fail_next_revoke: Arc::new(AtomicBool::new(false)),
    };
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_router = Router::new()
        .route("/", post(handle_rpc))
        .with_state(rpc_state.clone());
    let rpc_server = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, rpc_router).await;
    });
    let rpc_url = format!("http://{rpc_addr}/");

    let (mut cfg, gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;
    let audit_path_ok = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-e2e-ok-{}.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path_ok);
    cfg.correlated_audit_path = Some(audit_path_ok.clone());

    let hw_profile = keccak256_bytes(b"arkhe-kvm-sgx-profile-l9-v1");
    let prereg_refutation_hash = keccak256_bytes(b"arkhe-prereg-refutation-l9-e2e-v1");
    let envelope_cfg = SeamS7EnvelopeConfig {
        chain_id: 421_614,
        max_latency_ms: 250,
        hardware_profile_hash: hw_profile,
        token_ttl_secs: 600,
    };
    let publisher = Arc::new(
        EvmJsonRpcSeamS7AuthorityPublisher::new(
            rpc_url.clone(),
            "0x0000000000000000000000000000000000000057",
            "0x00000000000000000000000000000000000000aa",
        )
        .expect("construir publicador SeamS7"),
    );
    let audit_sink_ok = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path_ok.clone()).unwrap());
    let coordinator = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_audit_sink(audit_sink_ok)
        .with_seam_s7_publisher(publisher.clone())
        .with_strict_seam_s7_publishing(true)
        .with_seam_s7_envelope_config(envelope_cfg.clone())
        .with_seam_s7_prereg_refutation_hash(prereg_refutation_hash);

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();

    // 1. Commit formal L9 publica registerAuthorityTokenWithEnvelope com OperationalEnvelope.
    let intent_ok = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry_ok = signed_host_telemetry(&intent_ok, &telemetry_sk);
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_ok,
            &telemetry_ok,
            &telemetry_vk,
        )
        .await
        .expect("L9 commit must publish AuthorityToken with OperationalEnvelope to Seam S7");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    let active = coordinator
        .active_seam_s7_authorities()
        .expect("listar autoridades Seam S7 ativas");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].envelope.chain_id, 421_614);
    assert_eq!(active[0].envelope.max_latency_ms, 250);
    assert_eq!(active[0].envelope.hardware_profile_hash, hw_profile);
    assert_eq!(
        active[0].proposal_hash,
        outcome.authority_token.proposal_digest.0
    );

    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].len(), 4 + 32 * 11);
        assert_eq!(
            &calls[0][0..4],
            &solidity_selector(REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG)
        );
        assert_eq!(&calls[0][4..36], &active[0].proposal_hash);
        assert_eq!(&calls[0][196..228], &prereg_refutation_hash);
        assert_eq!(&calls[0][324..356], &hw_profile);
    }

    // 2. Ordem de quarentena L10 dispara revogação em cascata fail-closed via revokeAuthorityToken.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut quarantine_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-cascade-l10-001".into(),
        issuer_hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        reason: "l10_coherence_drop_cascade_test".into(),
        coherence_score_e6: 200_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        attestations: vec![],
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut quarantine_order, &gateway_key);
    let ack = coordinator
        .apply_network_quarantine_order(quarantine_order, now_unix)
        .await
        .expect("quarantine order must succeed and cascade-revoke active Seam S7 tokens");
    assert!(ack.quarantine_active);
    assert!(
        coordinator
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .is_empty(),
        "active Seam S7 authorities must be cleared after successful cascade revocation"
    );
    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].len(), 4 + 32 * 4);
        assert_eq!(
            &calls[1][0..4],
            &solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG)
        );
        assert_eq!(&calls[1][4..36], &active[0].proposal_hash);
        assert_eq!(&calls[1][36..68], &active[0].model_id);
        assert_eq!(&calls[1][68..100], &active[0].message_hash);
        assert_eq!(&calls[1][100..132], &active[0].signer_key);
    }

    // 3. Falha na publicação L9->S7 retorna erro fail-closed, não despacha execução e grava evento no correlated_audit_path.
    let audit_path_fail = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-e2e-fail-{}.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path_fail);
    let mut cfg_fail = cfg.clone();
    cfg_fail.correlated_audit_path = Some(audit_path_fail.clone());
    let audit_sink_fail =
        Arc::new(NdjsonCorrelatedAuditSink::open(audit_path_fail.clone()).unwrap());
    let coord_fail = FederationCoordinator::try_new(cfg_fail)
        .unwrap()
        .with_audit_sink(audit_sink_fail)
        .with_seam_s7_publisher(publisher.clone())
        .with_strict_seam_s7_publishing(true)
        .with_seam_s7_envelope_config(envelope_cfg)
        .with_seam_s7_prereg_refutation_hash(prereg_refutation_hash);

    rpc_state.fail_next_register.store(true, Ordering::SeqCst);
    let mut intent_fail = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_fail.request_identity = vec![0xB7; 32];
    sign_work_intent(&mut intent_fail, &gateway_key);
    let telemetry_fail = signed_host_telemetry(&intent_fail, &telemetry_sk);
    let exec_calls_fail = Arc::new(AtomicUsize::new(0));
    let executor_fail = CountingExecutor {
        calls: exec_calls_fail.clone(),
    };
    let pub_err = coord_fail
        .execute_federated_work(
            &gate,
            &store,
            &executor_fail,
            &policy,
            intent_fail,
            &telemetry_fail,
            &telemetry_vk,
        )
        .await
        .expect_err("Seam S7 publication RPC failure MUST fail closed");
    assert!(
        matches!(pub_err, FederationError::SeamS7PublicationFailed { .. }),
        "expected SeamS7PublicationFailed, got: {pub_err:?}"
    );
    assert_eq!(
        exec_calls_fail.load(Ordering::SeqCst),
        0,
        "execution MUST NOT proceed when Seam S7 publication fails"
    );
    let audit_fail_contents = std::fs::read_to_string(&audit_path_fail).unwrap();
    assert!(audit_fail_contents.contains("seam_s7_publish"));
    assert!(audit_fail_contents.contains("SEAM_S7_PUBLICATION_FAILED"));

    // 4. Falha na revogação em cascata retorna erro fail-closed e grava evento no correlated_audit_path.
    rpc_state.fail_next_register.store(false, Ordering::SeqCst);
    let mut intent_rev_fail = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_rev_fail.request_identity = vec![0xC9; 32];
    sign_work_intent(&mut intent_rev_fail, &gateway_key);
    let telemetry_rev_fail = signed_host_telemetry(&intent_rev_fail, &telemetry_sk);
    coord_fail
        .execute_federated_work(
            &gate,
            &store,
            &executor_fail,
            &policy,
            intent_rev_fail,
            &telemetry_rev_fail,
            &telemetry_vk,
        )
        .await
        .expect("token publication must succeed before simulating revoke failure");
    assert_eq!(
        coord_fail
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .len(),
        1
    );

    rpc_state.fail_next_revoke.store(true, Ordering::SeqCst);
    let mut order_rev_fail = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-cascade-l10-fail-002".into(),
        issuer_hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        reason: "l10_cascade_revoke_failure_test".into(),
        coherence_score_e6: 100_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        attestations: vec![],
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut order_rev_fail, &gateway_key);
    let rev_err = coord_fail
        .apply_network_quarantine_order(order_rev_fail, now_unix)
        .await
        .expect_err("cascade revocation RPC failure MUST fail closed");
    assert!(
        matches!(rev_err, FederationError::SeamS7RevocationFailed { .. }),
        "expected SeamS7RevocationFailed, got: {rev_err:?}"
    );
    assert_eq!(
        coord_fail
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .len(),
        1,
        "unrevoked token must remain tracked for fail-closed retry"
    );
    let audit_rev_fail_contents = std::fs::read_to_string(&audit_path_fail).unwrap();
    assert!(audit_rev_fail_contents.contains("seam_s7_cascade_revocation"));
    assert!(audit_rev_fail_contents.contains("SEAM_S7_REVOCATION_FAILED"));

    rpc_server.abort();
    let _ = std::fs::remove_file(&audit_path_ok);
    let _ = std::fs::remove_file(&audit_path_fail);
}

#[tokio::test]
async fn test_seam_s7_compensating_revoke_on_containment_or_emergent_rejection() {
    use arkhe_lease_distributor::{
        keccak256_bytes, solidity_selector, EvmJsonRpcSeamS7AuthorityPublisher,
        REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG, REVOKE_AUTHORITY_TOKEN_SIG,
    };
    use arkhe_runtime::{
        emergent_aggregator::{
            EmergentPolicyBudget, FleetEmergentEffectAggregator, NdjsonCorrelatedAuditSink,
        },
        federation::{EffectProfile, SeamS7EnvelopeConfig},
    };
    use axum::{extract::State, routing::post, Json, Router};

    #[derive(Clone)]
    struct MockCompensatingSeamS7RpcState {
        captured_calldata: Arc<Mutex<Vec<Vec<u8>>>>,
        fail_next_revoke: Arc<AtomicBool>,
    }

    async fn handle_rpc(
        State(state): State<MockCompensatingSeamS7RpcState>,
        Json(req): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let req_id = req.get("id").cloned().unwrap_or(serde_json::json!(1));
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        assert_eq!(method, "eth_sendTransaction");
        let data_hex = req["params"][0]["data"]
            .as_str()
            .expect("missing calldata in eth_sendTransaction");
        let raw = hex::decode(data_hex.strip_prefix("0x").unwrap_or(data_hex))
            .expect("valid hex calldata");
        let sel_rev = solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG);

        if raw.starts_with(&sel_rev) && state.fail_next_revoke.load(Ordering::SeqCst) {
            return Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32000, "message": "simulated SeamS7 compensating revoke revert" }
            }));
        }

        let idx = {
            let mut guard = state.captured_calldata.lock().unwrap();
            guard.push(raw);
            guard.len()
        };
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": format!("0x{:064x}", idx)
        }))
    }

    let rpc_state = MockCompensatingSeamS7RpcState {
        captured_calldata: Arc::new(Mutex::new(Vec::new())),
        fail_next_revoke: Arc::new(AtomicBool::new(false)),
    };
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_router = Router::new()
        .route("/", post(handle_rpc))
        .with_state(rpc_state.clone());
    let rpc_server = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, rpc_router).await;
    });
    let rpc_url = format!("http://{rpc_addr}/");

    let (mut cfg, gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;
    let audit_path = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-compensating-revoke-{}.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path);
    cfg.correlated_audit_path = Some(audit_path.clone());

    let hw_profile = keccak256_bytes(b"arkhe-kvm-sgx-profile-compensating-v1");
    let prereg_refutation_hash = keccak256_bytes(b"arkhe-prereg-refutation-compensating-v1");
    let envelope_cfg = SeamS7EnvelopeConfig {
        chain_id: 421_614,
        max_latency_ms: 250,
        hardware_profile_hash: hw_profile,
        token_ttl_secs: 600,
    };
    let publisher = Arc::new(
        EvmJsonRpcSeamS7AuthorityPublisher::new(
            rpc_url,
            "0x0000000000000000000000000000000000000057",
            "0x00000000000000000000000000000000000000aa",
        )
        .expect("construir publicador SeamS7"),
    );

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let sel_reg = solidity_selector(REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG);
    let sel_rev = solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG);

    // 1. Rejeição no ContainmentGate deve disparar revogação compensatória Seam S7 e esvaziar o WAL ativo.
    let audit_sink = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path.clone()).unwrap());
    let coordinator = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_audit_sink(audit_sink.clone())
        .with_seam_s7_publisher(publisher.clone())
        .with_strict_seam_s7_publishing(true)
        .with_seam_s7_envelope_config(envelope_cfg.clone())
        .with_seam_s7_prereg_refutation_hash(prereg_refutation_hash);

    let intent_containment = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let mut payload_containment = valid_telemetry_payload(&intent_containment);
    payload_containment.next_safety_e6 = 700_000;
    let bundle_containment =
        SignedHostTelemetryBundle::sign(payload_containment, &telemetry_sk).unwrap();
    let containment_err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_containment,
            &bundle_containment,
            &telemetry_vk,
        )
        .await
        .expect_err("regressão de safety_e6 deve falhar no ContainmentGate");
    assert!(
        matches!(containment_err, FederationError::ContainmentRejected(_)),
        "esperado ContainmentRejected após revogação compensatória, obtido: {containment_err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert!(
        coordinator
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .is_empty(),
        "active_seam_s7_authorities() deve ficar vazio após revogação compensatória no ContainmentGate"
    );
    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(
            calls.len(),
            2,
            "rejeição no ContainmentGate deve emitir register + revokeAuthorityToken compensatório"
        );
        assert_eq!(&calls[0][0..4], &sel_reg);
        assert_eq!(&calls[1][0..4], &sel_rev);
        assert_eq!(&calls[1][4..132], &calls[0][4..132]);
    }

    // 2. Rejeição no EmergentEffectAggregator deve disparar revogação compensatória Seam S7 e esvaziar o WAL ativo.
    let tight_aggregator = Arc::new(FleetEmergentEffectAggregator::new(EmergentPolicyBudget {
        max_risk_e6: 500_000,
        max_resource_e6: 500_000,
        max_blast_radius_bps: 2_000,
        max_clock_skew: 64,
        ..EmergentPolicyBudget::default()
    }));
    let coord_emergent = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_audit_sink(audit_sink.clone())
        .with_seam_s7_publisher(publisher.clone())
        .with_strict_seam_s7_publishing(true)
        .with_seam_s7_envelope_config(envelope_cfg.clone())
        .with_seam_s7_prereg_refutation_hash(prereg_refutation_hash)
        .with_emergent_aggregator(tight_aggregator)
        .with_effect_profile(EffectProfile {
            risk_cost_e6: 900_000,
            resource_delta_e6: 900_000,
            blast_radius_bps: 3_500,
        });

    let mut intent_emergent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_emergent.request_identity = vec![0xD1; 32];
    sign_work_intent(&mut intent_emergent, &gateway_key);
    let telemetry_emergent = signed_host_telemetry(&intent_emergent, &telemetry_sk);
    let emergent_err = coord_emergent
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_emergent,
            &telemetry_emergent,
            &telemetry_vk,
        )
        .await
        .expect_err("excesso de orçamento emergente deve falhar no EmergentEffectAggregator");
    assert!(
        matches!(
            emergent_err,
            FederationError::EmergentInvariantViolated { .. }
        ),
        "esperado EmergentInvariantViolated após revogação compensatória, obtido: {emergent_err:?}"
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert!(
        coord_emergent
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .is_empty(),
        "active_seam_s7_authorities() deve ficar vazio após revogação compensatória no EmergentEffectAggregator"
    );
    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(
            calls.len(),
            4,
            "rejeição no EmergentEffectAggregator deve emitir register + revokeAuthorityToken compensatório"
        );
        assert_eq!(&calls[2][0..4], &sel_reg);
        assert_eq!(&calls[3][0..4], &sel_rev);
        assert_eq!(&calls[3][4..132], &calls[2][4..132]);
    }

    // 3. Falha na própria revogação compensatória deve retornar SeamS7CompensationFailed e preservar o token no WAL para retry fail-closed.
    rpc_state.fail_next_revoke.store(true, Ordering::SeqCst);
    let mut intent_comp_fail = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent_comp_fail.request_identity = vec![0xD2; 32];
    sign_work_intent(&mut intent_comp_fail, &gateway_key);
    let telemetry_comp_fail = signed_host_telemetry(&intent_comp_fail, &telemetry_sk);
    let comp_err = coord_emergent
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent_comp_fail,
            &telemetry_comp_fail,
            &telemetry_vk,
        )
        .await
        .expect_err("falha na revogação compensatória deve retornar erro composto fail-closed");
    assert!(
        matches!(
            comp_err,
            FederationError::SeamS7CompensationFailed {
                stage: "emergent_aggregation",
                ..
            }
        ),
        "esperado SeamS7CompensationFailed em emergent_aggregation, obtido: {comp_err:?}"
    );
    assert_eq!(
        coord_emergent
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .len(),
        1,
        "token cuja revogação compensatória falhou deve permanecer ativo no WAL para retry fail-closed"
    );
    let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_contents.contains("seam_s7_compensating_revocation"));
    assert!(audit_contents.contains("SEAM_S7_COMPENSATION_FAILED"));

    rpc_server.abort();
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn test_production_coordinator_wires_seam_s7_publisher_with_prereg_refutation_hash() {
    use arkhe_federation_proto::{sign_quarantine_order, NetworkQuarantineOrder};
    use arkhe_lease_distributor::{
        keccak256_bytes, solidity_selector, REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG,
        REVOKE_AUTHORITY_TOKEN_SIG,
    };
    use arkhe_runtime::federation::{SeamS7EnvelopeConfig, SeamS7PublisherConfig};
    use axum::{extract::State, routing::post, Json, Router};

    #[derive(Clone)]
    struct MockProdSeamS7State {
        captured_calldata: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    async fn handle_prod_rpc(
        State(state): State<MockProdSeamS7State>,
        Json(req): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let req_id = req.get("id").cloned().unwrap_or(serde_json::json!(1));
        assert_eq!(
            req.get("method").and_then(|v| v.as_str()).unwrap_or(""),
            "eth_sendTransaction"
        );
        let data_hex = req["params"][0]["data"]
            .as_str()
            .expect("missing calldata in eth_sendTransaction");
        let raw = hex::decode(data_hex.strip_prefix("0x").unwrap_or(data_hex))
            .expect("valid hex calldata");
        let idx = {
            let mut guard = state.captured_calldata.lock().unwrap();
            guard.push(raw);
            guard.len()
        };
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": format!("0x{:064x}", idx)
        }))
    }

    let rpc_state = MockProdSeamS7State {
        captured_calldata: Arc::new(Mutex::new(Vec::new())),
    };
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_router = Router::new()
        .route("/", post(handle_prod_rpc))
        .with_state(rpc_state.clone());
    let rpc_server = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, rpc_router).await;
    });
    let rpc_url = format!("http://{rpc_addr}/");

    let (mut cfg, gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;
    let audit_path = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-prod-e2e-{}.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path);
    cfg.correlated_audit_path = Some(audit_path.clone());

    let hw_profile = keccak256_bytes(b"arkhe-prod-kvm-sgx-profile-v1");
    let prereg_refutation_hash = keccak256_bytes(b"arkhe-prod-prereg-refutation-manifest-v1");

    // 1. Falha fechada (InvalidConfig) quando strict=true com prereg_refutation_hash nulo ou RPC inválido.
    let mut bad_cfg = cfg.clone();
    bad_cfg.seam_s7 = Some(SeamS7PublisherConfig {
        rpc_url: rpc_url.clone(),
        contract_address: "0x0000000000000000000000000000000000000057".into(),
        governance_from: "0x00000000000000000000000000000000000000aa".into(),
        strict: true,
        envelope: SeamS7EnvelopeConfig {
            chain_id: 421_614,
            max_latency_ms: 250,
            hardware_profile_hash: hw_profile,
            token_ttl_secs: 600,
        },
        prereg_refutation_hash: [0u8; 32],
    });
    let invalid_err = match FederationCoordinator::try_new_production(bad_cfg, None) {
        Ok(_) => panic!("prereg_refutation_hash nulo deve falhar fechado em try_new_production"),
        Err(err) => err,
    };
    assert!(
        matches!(invalid_err, FederationError::InvalidConfig(_)),
        "expected InvalidConfig, got: {invalid_err:?}"
    );

    // 2. Bootstrap de produção com SeamS7PublisherConfig válido conecta EvmJsonRpcSeamS7AuthorityPublisher.
    cfg.seam_s7 = Some(SeamS7PublisherConfig {
        rpc_url,
        contract_address: "0x0000000000000000000000000000000000000057".into(),
        governance_from: "0x00000000000000000000000000000000000000aa".into(),
        strict: true,
        envelope: SeamS7EnvelopeConfig {
            chain_id: 421_614,
            max_latency_ms: 250,
            hardware_profile_hash: hw_profile,
            token_ttl_secs: 600,
        },
        prereg_refutation_hash,
    });
    let coordinator = FederationCoordinator::try_new_production(cfg, None)
        .expect("try_new_production deve inicializar com publicador Seam S7 acoplado");

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();

    // 3. Commit formal L9 emite calldata de 356 bytes com seletor canônico e prereg_refutation_hash não nulo.
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect("L9 commit em produção deve publicar AuthorityGrant de 356 bytes no Seam S7");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    let active = coordinator
        .active_seam_s7_authorities()
        .expect("listar autoridades Seam S7 ativas");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].prereg_refutation_hash, prereg_refutation_hash);
    assert_eq!(
        active[0].proposal_hash,
        outcome.authority_token.proposal_digest.0
    );

    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].len(), 356);
        assert_eq!(
            &calls[0][0..4],
            &solidity_selector(REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG)
        );
        assert_eq!(&calls[0][4..36], &active[0].proposal_hash);
        assert_eq!(&calls[0][196..228], &prereg_refutation_hash);
        assert_ne!(&calls[0][196..228], &[0u8; 32]);
        assert_eq!(&calls[0][324..356], &hw_profile);
    }

    // 4. Quarentena L10 dispara revokeAuthorityToken em cascata.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut quarantine_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-prod-cascade-l10-001".into(),
        issuer_hub_id: "hub-us-east".into(),
        region_id: "us-east-1".into(),
        reason: "l10_prod_quarantine_revokes_seam_s7".into(),
        coherence_score_e6: 150_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        attestations: vec![],
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut quarantine_order, &gateway_key);
    let ack = coordinator
        .apply_network_quarantine_order(quarantine_order, now_unix)
        .await
        .expect("quarentena L10 deve revogar AuthorityToken no Seam S7");
    assert!(ack.quarantine_active);
    assert!(coordinator
        .active_seam_s7_authorities()
        .expect("listar autoridades Seam S7 ativas")
        .is_empty());

    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].len(), 4 + 32 * 4);
        assert_eq!(
            &calls[1][0..4],
            &solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG)
        );
        assert_eq!(&calls[1][4..36], &active[0].proposal_hash);
        assert_eq!(&calls[1][36..68], &active[0].model_id);
        assert_eq!(&calls[1][68..100], &active[0].message_hash);
        assert_eq!(&calls[1][100..132], &active[0].signer_key);
    }

    rpc_server.abort();
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn test_production_coordinator_wires_fleet_ood_demotion_reporter_from_env() {
    use arkhe_federation_proto::{sign_quarantine_order, NetworkQuarantineOrder};
    use arkhe_lease_distributor::keccak256_bytes;
    use arkhe_runtime::evm_governance_hub::SEL_REPORT_FLEET_OOD_SHIFT;
    use axum::{extract::State, response::Redirect, routing::post, Json, Router};

    struct EnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl EnvGuard {
        fn new(keys: &[&'static str]) -> Self {
            let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
            for &k in keys {
                std::env::remove_var(k);
            }
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                if let Some(val) = v {
                    std::env::set_var(k, val);
                } else {
                    std::env::remove_var(k);
                }
            }
        }
    }

    #[derive(Clone, Debug)]
    struct CapturedTx {
        from: String,
        to: String,
        calldata: Vec<u8>,
    }

    #[derive(Clone)]
    struct MockOodRpcState {
        captured_txs: Arc<Mutex<Vec<CapturedTx>>>,
    }

    async fn handle_ood_rpc(
        State(state): State<MockOodRpcState>,
        Json(req): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let req_id = req.get("id").cloned().unwrap_or(serde_json::json!(1));
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        match method {
            "eth_sendTransaction" => {
                let tx = &req["params"][0];
                let from = tx["from"].as_str().unwrap_or("").to_string();
                let to = tx["to"].as_str().unwrap_or("").to_string();
                let data_hex = tx["data"]
                    .as_str()
                    .expect("missing calldata in eth_sendTransaction");
                let calldata = hex::decode(data_hex.strip_prefix("0x").unwrap_or(data_hex))
                    .expect("valid hex calldata");
                let idx = {
                    let mut guard = state.captured_txs.lock().unwrap();
                    guard.push(CapturedTx { from, to, calldata });
                    guard.len()
                };
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": format!("0x{:064x}", idx)
                }))
            }
            "eth_getTransactionReceipt" => {
                let tx_hash = req["params"][0].as_str().unwrap_or("0x0");
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "status": "0x1",
                        "transactionHash": tx_hash
                    }
                }))
            }
            other => panic!("unexpected JSON-RPC method: {other}"),
        }
    }

    let rpc_state = MockOodRpcState {
        captured_txs: Arc::new(Mutex::new(Vec::new())),
    };
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_router = Router::new()
        .route("/", post(handle_ood_rpc))
        .route("/redirect", post(|| async { Redirect::temporary("/") }))
        .with_state(rpc_state.clone());
    let rpc_server = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, rpc_router).await;
    });
    let rpc_url = format!("http://{rpc_addr}/");
    let redirect_rpc_url = format!("http://{rpc_addr}/redirect");

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-fleet-ood-prod-env-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_path = tmp_dir.join("ca.pem");
    let cert_path = tmp_dir.join("cert.pem");
    let key_path = tmp_dir.join("key.pem");
    let audit_path = tmp_dir.join("audit.ndjson");
    let audit_path_redirect = tmp_dir.join("audit_redirect.ndjson");
    std::fs::write(&ca_path, b"test-ca-pem").unwrap();
    std::fs::write(&cert_path, b"test-cert-pem").unwrap();
    std::fs::write(&key_path, b"test-key-pem").unwrap();

    let cog_key = SigningKey::from_bytes(&[0x31u8; 32]);
    let ver_key = SigningKey::from_bytes(&[0x32u8; 32]);
    let gateway_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let runtime_key = SigningKey::from_bytes(&[0x34u8; 32]);

    const ENV_KEYS: &[&str] = &[
        "ARKHE_COGNITION_GRPC_URL",
        "ARKHE_VERIFIER_GRPC_URL",
        "ARKHE_VERIFIER_QUORUM",
        "ARKHE_FEDERATION_MTLS_CA_CERT",
        "ARKHE_FEDERATION_MTLS_CERT",
        "ARKHE_FEDERATION_MTLS_KEY",
        "ARKHE_COGNITION_PUBKEY_HEX",
        "ARKHE_VERIFIER_PUBKEY_HEX",
        "ARKHE_GATEWAY_PUBKEY_HEX",
        "ARKHE_RUNTIME_SIGNING_KEY_HEX",
        "ARKHE_CORRELATED_AUDIT_PATH",
        "ARKHE_INSTANCE_ID",
        "ARKHE_REGION_ID",
        "ARKHE_SEAM_S7_STRICT",
        "ARKHE_SEAM_S7_RPC_URL",
        "ARKHE_SEAM_S7_CONTRACT_ADDRESS",
        "ARKHE_SEAM_S7_GOVERNANCE_FROM",
        "ARKHE_SEAM_S7_PREREG_REFUTATION_HASH",
        "ARKHE_FLEET_OOD_STRICT",
        "ARKHE_FLEET_OOD_RPC_URL",
        "ARKHE_FLEET_OOD_REGISTRY_ADDRESS",
        "ARKHE_FLEET_OOD_REPORTER_SENDER",
        "ARKHE_FLEET_OOD_POLICY_ID",
        "ARKHE_FLEET_OOD_CONNECT_TIMEOUT_MS",
        "ARKHE_FLEET_OOD_REQUEST_TIMEOUT_MS",
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON",
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_FILE",
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE",
    ];
    let _env_mutex = FEDERATION_ENV_LOCK.lock().await;
    let _env_guard = EnvGuard::new(ENV_KEYS);

    let instance_id = "runtime-prod-ood-node-1";
    let workload_json = format!(
        r#"{{"workload_id":"arkhe-runtime:{instance_id}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1"}}"#,
        hex::encode([0x41u8; 32]),
        hex::encode([0x42u8; 32]),
    );
    let trusted_workloads_json = format!("[{workload_json}]");
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", &workload_json);
    std::env::set_var(
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        &trusted_workloads_json,
    );
    let registry_address = "0x00000000000000000000000000000000000000a8";
    let reporter_sender = "0x00000000000000000000000000000000000000bb";
    let policy_id = keccak256_bytes(b"arkhe-prod-fleet-ood-policy-v1");
    let policy_id_hex = format!("0x{}", hex::encode(policy_id));

    std::env::set_var("ARKHE_COGNITION_GRPC_URL", "https://127.0.0.1:50051");
    std::env::set_var("ARKHE_VERIFIER_GRPC_URL", "https://127.0.0.1:50052");
    std::env::set_var("ARKHE_FEDERATION_MTLS_CA_CERT", &ca_path);
    std::env::set_var("ARKHE_FEDERATION_MTLS_CERT", &cert_path);
    std::env::set_var("ARKHE_FEDERATION_MTLS_KEY", &key_path);
    std::env::set_var(
        "ARKHE_COGNITION_PUBKEY_HEX",
        hex::encode(cog_key.verifying_key().to_bytes()),
    );
    std::env::set_var(
        "ARKHE_VERIFIER_PUBKEY_HEX",
        hex::encode(ver_key.verifying_key().to_bytes()),
    );
    std::env::set_var(
        "ARKHE_GATEWAY_PUBKEY_HEX",
        hex::encode(gateway_key.verifying_key().to_bytes()),
    );
    std::env::set_var(
        "ARKHE_RUNTIME_SIGNING_KEY_HEX",
        hex::encode(runtime_key.to_bytes()),
    );
    std::env::set_var("ARKHE_CORRELATED_AUDIT_PATH", &audit_path);
    std::env::set_var("ARKHE_INSTANCE_ID", instance_id);
    std::env::set_var("ARKHE_REGION_ID", "sa-east-1");

    // 1. Fail-closed: ARKHE_FLEET_OOD_STRICT=true sem RPC falha no startup.
    std::env::set_var("ARKHE_FLEET_OOD_STRICT", "true");
    let strict_err = FederationConfig::from_env("tenant-ood-prod")
        .expect_err("ARKHE_FLEET_OOD_STRICT=true sem RPC deve falhar fechado no startup");
    assert!(
        strict_err.contains("FAIL_CLOSED") && strict_err.contains("ARKHE_FLEET_OOD_RPC_URL"),
        "erro inesperado para strict sem RPC: {strict_err}"
    );
    std::env::remove_var("ARKHE_FLEET_OOD_STRICT");

    // 2. Fail-closed: configuração parcial (apenas RPC) falha no startup em vez de degradar para None.
    std::env::set_var("ARKHE_FLEET_OOD_RPC_URL", &rpc_url);
    let partial_err = FederationConfig::from_env("tenant-ood-prod")
        .expect_err("configuração parcial ARKHE_FLEET_OOD_* deve falhar fechado no startup");
    assert!(
        partial_err.contains("FAIL_CLOSED"),
        "erro inesperado para configuração parcial: {partial_err}"
    );

    // 3. Configuração completa via env -> FederationConfig::from_env + FederationCoordinator::try_new_production.
    std::env::set_var("ARKHE_FLEET_OOD_REGISTRY_ADDRESS", registry_address);
    std::env::set_var("ARKHE_FLEET_OOD_REPORTER_SENDER", reporter_sender);
    std::env::set_var("ARKHE_FLEET_OOD_POLICY_ID", &policy_id_hex);
    std::env::set_var("ARKHE_FLEET_OOD_STRICT", "true");
    std::env::set_var("ARKHE_FLEET_OOD_CONNECT_TIMEOUT_MS", "2000");
    std::env::set_var("ARKHE_FLEET_OOD_REQUEST_TIMEOUT_MS", "5000");

    let cfg = FederationConfig::from_env("tenant-ood-prod")
        .expect("FederationConfig::from_env deve aceitar configuração completa ARKHE_FLEET_OOD_*")
        .expect("FederationConfig::from_env deve retornar Some(cfg)");
    assert!(
        cfg.fleet_ood_reporter.is_some(),
        "fleet_ood_reporter deve estar preenchido em FederationConfig"
    );
    let coordinator = FederationCoordinator::try_new_production(cfg, None)
        .expect("try_new_production deve acoplar FleetOodDemotionReporter a partir do env");

    // 4. Injeta evento L10 de queda de coerência/OOD no coordenador de produção e verifica JSON-RPC emitido.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut ood_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "ood-prod-e2e-order-1".into(),
        issuer_hub_id: "hub-monitor-prod".into(),
        region_id: "sa-east-1".into(),
        reason: "coherence_drop_ood_shift_detected".into(),
        coherence_score_e6: 180_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 600,
        attestations: Vec::new(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_quarantine_order(&mut ood_order, &gateway_key);

    let ack = coordinator
        .apply_network_quarantine_order(ood_order.clone(), now_unix)
        .await
        .expect("coordenador de produção deve emitir reporte OOD ao AegisPolicyRegistry");
    assert!(ack.quarantine_active);

    {
        let txs = rpc_state.captured_txs.lock().unwrap();
        assert_eq!(
            txs.len(),
            1,
            "deve emitir exatamente 1 chamada eth_sendTransaction de demotion OOD"
        );
        let tx = &txs[0];
        assert_eq!(tx.to, registry_address);
        assert_eq!(tx.from, reporter_sender);
        assert_eq!(tx.calldata.len(), 4 + 32 * 4);
        assert_eq!(
            &tx.calldata[0..4],
            hex::decode(SEL_REPORT_FLEET_OOD_SHIFT).unwrap().as_slice(),
            "seletor ABI deve ser reportFleetOodShift(bytes32,bytes32,bytes32,uint64)"
        );
        assert_eq!(
            &tx.calldata[4..36],
            &policy_id,
            "policy_id no calldata deve corresponder ao ARKHE_FLEET_OOD_POLICY_ID configurado"
        );
        assert_eq!(
            &tx.calldata[36..68],
            &keccak256_bytes(instance_id.as_bytes()),
            "instance_id hash no calldata deve corresponder ao ARKHE_INSTANCE_ID"
        );
    }

    let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_contents.contains("fleet_ood_demotion_report"));
    assert!(audit_contents.contains("ood-prod-e2e-order-1"));

    // 5. Hardening HTTP (Policy::none): redirecionamento 307 no RPC falha fechado sem seguir redirect.
    std::env::set_var("ARKHE_FLEET_OOD_RPC_URL", &redirect_rpc_url);
    std::env::set_var("ARKHE_CORRELATED_AUDIT_PATH", &audit_path_redirect);
    let redirect_cfg = FederationConfig::from_env("tenant-ood-prod")
        .expect("configuração com endpoint redirect deve fazer parse")
        .expect("Some(cfg)");
    let redirect_coord = FederationCoordinator::try_new_production(redirect_cfg, None)
        .expect("coordenador deve inicializar antes da chamada HTTP");
    let mut ood_order_2 = ood_order;
    ood_order_2.order_id = "ood-prod-e2e-order-redirect".into();
    ood_order_2.canonical_digest.clear();
    ood_order_2.signer_public_key.clear();
    ood_order_2.signature.clear();
    sign_quarantine_order(&mut ood_order_2, &gateway_key);

    let redirect_err = redirect_coord
        .apply_network_quarantine_order(ood_order_2, now_unix)
        .await
        .expect_err("redirecionamento HTTP deve falhar fechado em Policy::none()");
    assert!(
        matches!(redirect_err, FederationError::FleetOodReportFailed { .. }),
        "esperado FleetOodReportFailed para redirect bloqueado, obtido: {redirect_err:?}"
    );
    assert_eq!(
        rpc_state.captured_txs.lock().unwrap().len(),
        1,
        "redirect bloqueado nunca pode chegar ao handler /"
    );

    rpc_server.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_seam_s7_cascade_revocation_survives_runtime_restart() {
    use arkhe_federation_proto::{sign_quarantine_order, NetworkQuarantineOrder};
    use arkhe_lease_distributor::{
        keccak256_bytes, solidity_selector, REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG,
        REVOKE_AUTHORITY_TOKEN_SIG,
    };
    use arkhe_runtime::federation::{
        derive_seam_s7_authority_wal_path, SeamS7EnvelopeConfig, SeamS7PublisherConfig,
    };
    use axum::{extract::State, routing::post, Json, Router};

    #[derive(Clone)]
    struct MockRestartSeamS7State {
        captured_calldata: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    async fn handle_restart_rpc(
        State(state): State<MockRestartSeamS7State>,
        Json(req): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let req_id = req.get("id").cloned().unwrap_or(serde_json::json!(1));
        assert_eq!(
            req.get("method").and_then(|v| v.as_str()).unwrap_or(""),
            "eth_sendTransaction"
        );
        let data_hex = req["params"][0]["data"]
            .as_str()
            .expect("missing calldata in eth_sendTransaction");
        let raw = hex::decode(data_hex.strip_prefix("0x").unwrap_or(data_hex))
            .expect("valid hex calldata");
        let idx = {
            let mut guard = state.captured_calldata.lock().unwrap();
            guard.push(raw);
            guard.len()
        };
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": format!("0x{:064x}", idx)
        }))
    }

    let rpc_state = MockRestartSeamS7State {
        captured_calldata: Arc::new(Mutex::new(Vec::new())),
    };
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_router = Router::new()
        .route("/", post(handle_restart_rpc))
        .with_state(rpc_state.clone());
    let rpc_server = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, rpc_router).await;
    });
    let rpc_url = format!("http://{rpc_addr}/");

    let (mut cfg, gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-restart-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let audit_path = tmp_dir.join("correlated-audit.ndjson");
    let wal_path = derive_seam_s7_authority_wal_path(&audit_path);

    let hw_profile = keccak256_bytes(b"arkhe-restart-kvm-sgx-profile-v1");
    let prereg_refutation_hash = keccak256_bytes(b"arkhe-restart-prereg-refutation-v1");
    cfg.correlated_audit_path = Some(audit_path.clone());
    cfg.seam_s7 = Some(SeamS7PublisherConfig {
        rpc_url,
        contract_address: "0x0000000000000000000000000000000000000057".into(),
        governance_from: "0x00000000000000000000000000000000000000aa".into(),
        strict: true,
        envelope: SeamS7EnvelopeConfig {
            chain_id: 421_614,
            max_latency_ms: 250,
            hardware_profile_hash: hw_profile,
            token_ttl_secs: 600,
        },
        prereg_refutation_hash,
    });

    // 1. Primeira instância de produção publica 1 AuthorityToken L9 -> Seam S7.
    let published_authority = {
        let coordinator = FederationCoordinator::try_new_production(cfg.clone(), None)
            .expect("try_new_production inicial deve abrir WAL Seam S7");
        let gate = test_gate();
        let store = InMemoryEvidenceStore::default();
        let exec_calls = Arc::new(AtomicUsize::new(0));
        let executor = CountingExecutor {
            calls: exec_calls.clone(),
        };
        let policy = PolicyBinding {
            policy_id: "fed-policy-v1".into(),
            version: 1,
            policy_digest: Digest32([0x55; 32]),
        };
        let telemetry_sk = test_telemetry_signing_key();
        let telemetry_vk = telemetry_sk.verifying_key();

        let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
        let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
        coordinator
            .execute_federated_work(
                &gate,
                &store,
                &executor,
                &policy,
                intent,
                &telemetry,
                &telemetry_vk,
            )
            .await
            .expect("L9 commit deve publicar AuthorityToken no Seam S7");
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

        let active = coordinator
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas");
        assert_eq!(active.len(), 1);
        assert!(
            wal_path.exists(),
            "WAL durável .seam_s7.wal.ndjson deve existir após publicação"
        );
        active[0].clone()
        // coordinator é descartado (drop) aqui, simulando restart do arkhe-runtime.
    };

    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            &calls[0][0..4],
            &solidity_selector(REGISTER_AUTHORITY_TOKEN_WITH_ENVELOPE_SIG)
        );
    }

    // 2. Reabrir coordenador no mesmo correlated_audit_path e validar reidratação + revogação em cascata.
    {
        let restarted = FederationCoordinator::try_new_production(cfg.clone(), None)
            .expect("try_new_production após restart deve reidratar WAL Seam S7");
        let rehydrated = restarted
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas");
        assert_eq!(
            rehydrated.len(),
            1,
            "AuthorityToken publicado antes do restart deve permanecer ativo após reidratação"
        );
        assert_eq!(rehydrated[0], published_authority);

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut quarantine_order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: "q-restart-cascade-l10-001".into(),
            issuer_hub_id: "hub-us-east".into(),
            region_id: "us-east-1".into(),
            reason: "l10_quarantine_after_runtime_restart".into(),
            coherence_score_e6: 120_000,
            threshold_e6: 750_000,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix + 300,
            attestations: vec![],
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: OodHoldState::Quarantined as i32,
        };
        sign_quarantine_order(&mut quarantine_order, &gateway_key);
        let ack = restarted
            .apply_network_quarantine_order(quarantine_order, now_unix)
            .await
            .expect("quarentena L10 pós-restart deve revogar AuthorityToken em cascata");
        assert!(ack.quarantine_active);
        assert!(
            restarted
                .active_seam_s7_authorities()
                .expect("listar autoridades Seam S7 ativas")
                .is_empty(),
            "lista de autoridades Seam S7 deve ficar vazia após revogação em cascata"
        );
    }

    {
        let calls = rpc_state.captured_calldata.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].len(), 4 + 32 * 4);
        assert_eq!(
            &calls[1][0..4],
            &solidity_selector(REVOKE_AUTHORITY_TOKEN_SIG)
        );
        assert_eq!(&calls[1][4..36], &published_authority.proposal_hash);
        assert_eq!(&calls[1][36..68], &published_authority.model_id);
        assert_eq!(&calls[1][68..100], &published_authority.message_hash);
        assert_eq!(&calls[1][100..132], &published_authority.signer_key);
    }

    // 3. Novo restart no mesmo correlated_audit_path mantém lista vazia (revogação persistida).
    {
        let restarted_again = FederationCoordinator::try_new_production(cfg, None)
            .expect("try_new_production no segundo restart deve abrir WAL Seam S7");
        assert!(
            restarted_again
                .active_seam_s7_authorities()
                .expect("listar autoridades Seam S7 ativas")
                .is_empty(),
            "após revogação persistida e novo restart, lista de autoridades Seam S7 deve permanecer vazia"
        );
    }

    rpc_server.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn cascade_revoke_seam_s7_enforces_parallel_sla_budget_and_fails_closed_on_timeout() {
    use arkhe_lease_distributor::{
        DistributorError, OnChainAuthorityGrant, OnChainOperationalContext,
        OnChainOperationalEnvelope, SeamS7AuthorityPublisher,
    };
    use arkhe_runtime::{
        emergent_aggregator::NdjsonCorrelatedAuditSink,
        federation::{
            PublishedSeamS7Authority, DEFAULT_CASCADE_REVOCATION_SLA_MS,
            PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        },
    };
    use std::time::Instant;

    struct DelayedSeamS7Publisher {
        default_delay: Duration,
        slow_proposal_hash: Option<[u8; 32]>,
        slow_delay: Duration,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SeamS7AuthorityPublisher for DelayedSeamS7Publisher {
        async fn register_authority_token_with_envelope(
            &self,
            _grant: &OnChainAuthorityGrant,
            _envelope: &OnChainOperationalEnvelope,
        ) -> Result<String, DistributorError> {
            Ok("0xregister".into())
        }

        async fn enforce_seam_s7_with_envelope(
            &self,
            _proposal_hash: [u8; 32],
            _model_id: [u8; 32],
            _message_hash: [u8; 32],
            _signer_key: [u8; 32],
            _context: &OnChainOperationalContext,
        ) -> Result<String, DistributorError> {
            Ok("0xenforce".into())
        }

        async fn revoke_authority_token(
            &self,
            proposal_hash: [u8; 32],
            _model_id: [u8; 32],
            _message_hash: [u8; 32],
            _signer_key: [u8; 32],
        ) -> Result<String, DistributorError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let delay = if self.slow_proposal_hash == Some(proposal_hash) {
                self.slow_delay
            } else {
                self.default_delay
            };
            tokio::time::sleep(delay).await;
            Ok(format!("0x{:064x}", idx))
        }
    }

    fn make_published_authority(seed: u8) -> PublishedSeamS7Authority {
        PublishedSeamS7Authority {
            token_id: format!("tok-sla-{seed}"),
            proposal_hash: [seed; 32],
            model_id: [seed.wrapping_add(10); 32],
            message_hash: [seed.wrapping_add(20); 32],
            signer_key: [seed.wrapping_add(30); 32],
            commit_certificate_digest: [seed.wrapping_add(40); 32],
            expires_at: 1_900_000_000,
            prereg_refutation_hash: [0xAB; 32],
            envelope: OnChainOperationalEnvelope {
                chain_id: 421_614,
                max_latency_ms: 250,
                hardware_profile_hash: [0xCD; 32],
                model_id: [seed.wrapping_add(10); 32],
            },
            tx_hash: format!("0xpub{seed:02x}"),
        }
    }

    let (base_cfg, _gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;

    // 1. Fan-out concorrente: 4 tokens ativos com publisher de 80 ms cada devem completar em < 150 ms
    //    (execução sequencial levaria >= 320 ms e falharia imediatamente).
    let audit_path_ok = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-parallel-sla-ok-{}.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path_ok);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path_ok),
    );

    let mut cfg_ok = base_cfg.clone();
    cfg_ok.correlated_audit_path = Some(audit_path_ok.clone());
    assert_eq!(
        cfg_ok.cascade_revocation_sla_ms,
        DEFAULT_CASCADE_REVOCATION_SLA_MS
    );

    let parallel_calls = Arc::new(AtomicUsize::new(0));
    let parallel_publisher = Arc::new(DelayedSeamS7Publisher {
        default_delay: Duration::from_millis(80),
        slow_proposal_hash: None,
        slow_delay: Duration::ZERO,
        calls: parallel_calls.clone(),
    });
    let audit_sink_ok = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path_ok.clone()).unwrap());
    let coord_ok = FederationCoordinator::try_new(cfg_ok)
        .unwrap()
        .with_audit_sink(audit_sink_ok)
        .with_seam_s7_publisher(parallel_publisher)
        .with_strict_seam_s7_publishing(true);

    for seed in 1u8..=4 {
        coord_ok
            .seam_s7_authority_store()
            .record_published(make_published_authority(seed))
            .expect("seed active Seam S7 token in WAL");
    }
    assert_eq!(
        coord_ok
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .len(),
        4
    );

    let started = Instant::now();
    let revoked_txs = coord_ok
        .cascade_revoke_seam_s7_authorities(
            "corr-parallel-sla-ok",
            [0x11; 32],
            "parallel_sla_benchmark",
        )
        .await
        .expect("4 concurrent 80ms revocations must complete within 500ms SLA");
    let wall_elapsed = started.elapsed();

    assert_eq!(revoked_txs.len(), 4);
    assert_eq!(parallel_calls.load(Ordering::SeqCst), 4);
    assert!(
        wall_elapsed < Duration::from_millis(150),
        "expected concurrent fan-out to finish in < 150ms (sequential would take >= 320ms), took {:?}",
        wall_elapsed
    );
    assert!(
        coord_ok
            .active_seam_s7_authorities()
            .expect("listar autoridades Seam S7 ativas")
            .is_empty(),
        "all 4 active Seam S7 tokens must be persisted as revoked in WAL"
    );
    let audit_ok_contents = std::fs::read_to_string(&audit_path_ok).unwrap();
    assert!(audit_ok_contents.contains("seam_s7_cascade_revocation"));

    // 2. Fail-closed em estouro de SLA físico (100 ms): um publisher lento (250 ms) estoura o
    //    budget de SLA, retorna SeamS7RevocationSlaExceeded, mantém o token lento ativo no WAL
    //    para retentativa fail-closed e grava auditoria correlacionada.
    let audit_path_timeout = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-parallel-sla-timeout-{}.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path_timeout);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path_timeout),
    );

    let mut cfg_timeout = base_cfg;
    cfg_timeout.correlated_audit_path = Some(audit_path_timeout.clone());
    let timeout_calls = Arc::new(AtomicUsize::new(0));
    let slow_token_proposal = [4u8; 32];
    let timeout_publisher = Arc::new(DelayedSeamS7Publisher {
        default_delay: Duration::from_millis(20),
        slow_proposal_hash: Some(slow_token_proposal),
        slow_delay: Duration::from_millis(250),
        calls: timeout_calls.clone(),
    });
    let audit_sink_timeout =
        Arc::new(NdjsonCorrelatedAuditSink::open(audit_path_timeout.clone()).unwrap());
    let coord_timeout = FederationCoordinator::try_new(cfg_timeout)
        .unwrap()
        .with_audit_sink(audit_sink_timeout)
        .with_seam_s7_publisher(timeout_publisher)
        .with_strict_seam_s7_publishing(true)
        .with_cascade_revocation_sla_ms(PHYSICAL_CASCADE_REVOCATION_SLA_MS);
    assert_eq!(
        coord_timeout.cascade_revocation_sla_ms(),
        PHYSICAL_CASCADE_REVOCATION_SLA_MS
    );

    for seed in 1u8..=4 {
        coord_timeout
            .seam_s7_authority_store()
            .record_published(make_published_authority(seed))
            .expect("seed active Seam S7 token in WAL for timeout test");
    }

    let timeout_err = coord_timeout
        .cascade_revoke_seam_s7_authorities(
            "corr-parallel-sla-timeout",
            [0x22; 32],
            "physical_sla_budget_exceeded",
        )
        .await
        .expect_err("cascade revocation exceeding 100ms physical SLA MUST fail closed");

    match &timeout_err {
        FederationError::SeamS7RevocationSlaExceeded {
            sla_ms,
            revoked_count,
            total_tokens,
            ..
        } => {
            assert_eq!(*sla_ms, PHYSICAL_CASCADE_REVOCATION_SLA_MS);
            assert_eq!(*total_tokens, 4);
            assert!(
                *revoked_count < 4,
                "timed-out token must not be counted as revoked"
            );
        }
        other => panic!("expected SeamS7RevocationSlaExceeded, got: {other:?}"),
    }
    assert_eq!(timeout_err.error_code(), "SEAM_S7_REVOCATION_SLA_EXCEEDED");

    let remaining_active = coord_timeout
        .active_seam_s7_authorities()
        .expect("listar autoridades Seam S7 ativas");
    assert!(
        remaining_active
            .iter()
            .any(|t| t.proposal_hash == slow_token_proposal),
        "slow timed-out token must remain active in WAL for fail-closed retry"
    );

    let audit_timeout_contents = std::fs::read_to_string(&audit_path_timeout).unwrap();
    assert!(audit_timeout_contents.contains("seam_s7_cascade_revocation"));
    assert!(audit_timeout_contents.contains("SEAM_S7_REVOCATION_SLA_EXCEEDED"));

    let _ = std::fs::remove_file(&audit_path_ok);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path_ok),
    );
    let _ = std::fs::remove_file(&audit_path_timeout);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path_timeout),
    );
}

#[tokio::test]
async fn test_production_coordinator_wires_attested_workload_identity_and_trusted_workloads_fail_closed(
) {
    use arkhe_federation_proto::{
        canonical_commit_certificate_digest, sign_attestation, CommitCertificate,
        CrossValidationAttestation, WorkloadIdentityBinding,
    };

    struct EnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl EnvGuard {
        fn new(keys: &[&'static str]) -> Self {
            let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
            for &k in keys {
                std::env::remove_var(k);
            }
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                if let Some(val) = v {
                    std::env::set_var(k, val);
                } else {
                    std::env::remove_var(k);
                }
            }
        }
    }

    let _env_mutex = FEDERATION_ENV_LOCK.lock().await;

    const ENV_KEYS: &[&str] = &[
        "ARKHE_COGNITION_GRPC_URL",
        "ARKHE_COGNITION_SERVER_DOMAIN",
        "ARKHE_VERIFIER_GRPC_URL",
        "ARKHE_VERIFIER_SERVER_DOMAIN",
        "ARKHE_VERIFIER_QUORUM",
        "ARKHE_VERIFIER_QUORUM_THRESHOLD",
        "ARKHE_FEDERATION_MTLS_CA_CERT",
        "ARKHE_FEDERATION_MTLS_CERT",
        "ARKHE_FEDERATION_MTLS_KEY",
        "ARKHE_COGNITION_PUBKEY_HEX",
        "ARKHE_VERIFIER_PUBKEY_HEX",
        "ARKHE_GATEWAY_PUBKEY_HEX",
        "ARKHE_RUNTIME_SIGNING_KEY_HEX",
        "ARKHE_CORRELATED_AUDIT_PATH",
        "ARKHE_INSTANCE_ID",
        "ARKHE_REGION_ID",
        "ARKHE_HUB_ID",
        "ARKHE_EVIDENCE_ANCHOR_GRPC_URL",
        "ARKHE_EVIDENCE_ANCHOR_SERVER_DOMAIN",
        "ARKHE_EVIDENCE_ANCHOR_PUBKEY_HEX",
        "ARKHE_SEAM_S7_STRICT",
        "ARKHE_SEAM_S7_RPC_URL",
        "ARKHE_SEAM_S7_CONTRACT_ADDRESS",
        "ARKHE_SEAM_S7_GOVERNANCE_FROM",
        "ARKHE_SEAM_S7_PREREG_REFUTATION_HASH",
        "ARKHE_FLEET_OOD_STRICT",
        "ARKHE_FLEET_OOD_RPC_URL",
        "ARKHE_FLEET_OOD_REGISTRY_ADDRESS",
        "ARKHE_FLEET_OOD_REPORTER_SENDER",
        "ARKHE_FLEET_OOD_POLICY_ID",
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON",
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_FILE",
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE",
    ];
    let _env_guard = EnvGuard::new(ENV_KEYS);

    // Sobe malha mTLS real de 3 hubs para validar todo o pipeline L9/L10 ponta a ponta.
    let (base_cfg, gateway_key, cog_key, ver_keys, rt_key, cog_addr) =
        spawn_mesh(false, false).await;

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-workload-attestation-prod-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_path = tmp_dir.join("ca.pem");
    let cert_path = tmp_dir.join("cert.pem");
    let key_path = tmp_dir.join("key.pem");
    let audit_path = tmp_dir.join("audit.ndjson");
    std::fs::write(&ca_path, &base_cfg.mtls.ca_cert_pem).unwrap();
    std::fs::write(&cert_path, &base_cfg.mtls.cert_pem).unwrap();
    std::fs::write(&key_path, &base_cfg.mtls.key_pem).unwrap();

    let quorum_spec = base_cfg
        .regional_hubs
        .iter()
        .map(|h| {
            format!(
                "{}|{}|{}",
                h.verifier_url,
                h.verifier_server_domain,
                hex::encode(h.verifier_verifying_key.to_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join(",");

    std::env::set_var("ARKHE_COGNITION_GRPC_URL", format!("https://{cog_addr}"));
    std::env::set_var("ARKHE_COGNITION_SERVER_DOMAIN", "cognition.arkhe.local");
    std::env::set_var("ARKHE_VERIFIER_QUORUM", &quorum_spec);
    std::env::set_var("ARKHE_VERIFIER_QUORUM_THRESHOLD", "2");
    std::env::set_var("ARKHE_FEDERATION_MTLS_CA_CERT", &ca_path);
    std::env::set_var("ARKHE_FEDERATION_MTLS_CERT", &cert_path);
    std::env::set_var("ARKHE_FEDERATION_MTLS_KEY", &key_path);
    std::env::set_var(
        "ARKHE_COGNITION_PUBKEY_HEX",
        hex::encode(cog_key.verifying_key().to_bytes()),
    );
    std::env::set_var(
        "ARKHE_GATEWAY_PUBKEY_HEX",
        hex::encode(gateway_key.verifying_key().to_bytes()),
    );
    std::env::set_var(
        "ARKHE_RUNTIME_SIGNING_KEY_HEX",
        hex::encode(rt_key.to_bytes()),
    );
    std::env::set_var("ARKHE_CORRELATED_AUDIT_PATH", &audit_path);
    std::env::set_var("ARKHE_INSTANCE_ID", "runtime-prod-attested-1");
    std::env::set_var("ARKHE_REGION_ID", "sa-east-1");

    let expected_local = WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:prod-attested-1".into(),
        binary_sha256: vec![0x1au8; 32],
        trusted_base_manifest_digest: vec![0x2bu8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let expected_peer = WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:prod-attested-peer-2".into(),
        binary_sha256: vec![0x3cu8; 32],
        trusted_base_manifest_digest: vec![0x4du8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };

    let valid_local_json = format!(
        r#"{{"workload_id":"{}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"{}"}}"#,
        expected_local.workload_id,
        hex::encode(&expected_local.binary_sha256),
        hex::encode(&expected_local.trusted_base_manifest_digest),
        expected_local.compiler_version,
    );
    let valid_peer_json = format!(
        r#"{{"workload_id":"{}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"{}"}}"#,
        expected_peer.workload_id,
        hex::encode(&expected_peer.binary_sha256),
        hex::encode(&expected_peer.trusted_base_manifest_digest),
        expected_peer.compiler_version,
    );
    let valid_trusted_json = format!("[{valid_local_json},{valid_peer_json}]");

    // (a.1) Ausência de ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON -> FAIL_CLOSED.
    let err_missing_local = FederationConfig::from_env("tenant-prod-attested")
        .expect_err("ausência de ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON deve falhar fechado");
    assert!(
        err_missing_local.contains("FAIL_CLOSED"),
        "esperado FAIL_CLOSED, obtido: {err_missing_local}"
    );

    // (a.2) ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON vazio -> FAIL_CLOSED.
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", "   ");
    std::env::set_var(
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        &valid_trusted_json,
    );
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON vazio deve falhar fechado"
    );

    // (a.3) Ausência de ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON -> FAIL_CLOSED.
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", &valid_local_json);
    std::env::remove_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON");
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "ausência de ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON deve falhar fechado"
    );

    // (a.4) Lista vazia [] em ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON -> FAIL_CLOSED.
    std::env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON", "[]");
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON vazio ([]) deve falhar fechado"
    );

    // (a.5) JSON malformado -> FAIL_CLOSED.
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", "{not-json");
    std::env::set_var(
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        &valid_trusted_json,
    );
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "JSON malformado deve falhar fechado"
    );

    // (a.6) Campo desconhecido (#[serde(deny_unknown_fields)]) -> FAIL_CLOSED.
    let unknown_field_json = format!(
        r#"{{"workload_id":"{}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1","unexpected_field":true}}"#,
        expected_local.workload_id,
        hex::encode(&expected_local.binary_sha256),
        hex::encode(&expected_local.trusted_base_manifest_digest),
    );
    std::env::set_var(
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON",
        &unknown_field_json,
    );
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "campo desconhecido no JSON de workload deve falhar fechado"
    );

    // (a.7) Digest todo-zero -> FAIL_CLOSED.
    let zero_digest_json = format!(
        r#"{{"workload_id":"{}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1"}}"#,
        expected_local.workload_id,
        hex::encode([0u8; 32]),
        hex::encode(&expected_local.trusted_base_manifest_digest),
    );
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", &zero_digest_json);
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "digest todo-zero deve falhar fechado"
    );

    // (a.8) Placeholder sintético rustc-pkg-* -> FAIL_CLOSED.
    let synthetic_json = format!(
        r#"{{"workload_id":"{}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-pkg-0.1.0"}}"#,
        expected_local.workload_id,
        hex::encode(&expected_local.binary_sha256),
        hex::encode(&expected_local.trusted_base_manifest_digest),
    );
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", &synthetic_json);
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "placeholder sintético rustc-pkg-* deve falhar fechado"
    );

    // (a.9) local_workload_identity fora da allowlist trusted_workloads -> FAIL_CLOSED.
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", &valid_local_json);
    std::env::set_var(
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        format!("[{valid_peer_json}]"),
    );
    assert!(
        FederationConfig::from_env("tenant-prod-attested").is_err(),
        "local_workload_identity ausente de trusted_workloads deve falhar fechado"
    );

    // (a.10) try_new_production rejeita diretamente configs sem atestação ou com placeholder sintético.
    {
        let mut cfg_no_local = base_cfg.clone();
        cfg_no_local.correlated_audit_path = Some(tmp_dir.join("audit_no_local.ndjson"));
        cfg_no_local.local_workload_identity = None;
        cfg_no_local.trusted_workloads = vec![expected_local.clone()];
        assert!(
            matches!(
                FederationCoordinator::try_new_production(cfg_no_local, None),
                Err(FederationError::InvalidConfig(_))
            ),
            "try_new_production sem local_workload_identity deve falhar fechado"
        );

        let mut cfg_empty_trusted = base_cfg.clone();
        cfg_empty_trusted.correlated_audit_path = Some(tmp_dir.join("audit_empty_trusted.ndjson"));
        cfg_empty_trusted.local_workload_identity = Some(expected_local.clone());
        cfg_empty_trusted.trusted_workloads = Vec::new();
        assert!(
            matches!(
                FederationCoordinator::try_new_production(cfg_empty_trusted, None),
                Err(FederationError::InvalidConfig(_))
            ),
            "try_new_production com trusted_workloads vazio deve falhar fechado"
        );

        let mut cfg_synthetic = base_cfg.clone();
        cfg_synthetic.correlated_audit_path = Some(tmp_dir.join("audit_synthetic.ndjson"));
        let synthetic_binding = WorkloadIdentityBinding {
            workload_id: "arkhe-runtime:synthetic".into(),
            binary_sha256: vec![0x55u8; 32],
            trusted_base_manifest_digest: vec![0x66u8; 32],
            compiler_version: "rustc-pkg-0.1.0".into(),
        };
        cfg_synthetic.local_workload_identity = Some(synthetic_binding.clone());
        cfg_synthetic.trusted_workloads = vec![synthetic_binding];
        assert!(
            matches!(
                FederationCoordinator::try_new_production(cfg_synthetic, None),
                Err(FederationError::InvalidConfig(_))
            ),
            "try_new_production com compiler_version rustc-pkg-* deve falhar fechado"
        );
    }

    // (b) Configuração válida via env -> from_env + try_new_production conecta exatamente
    //     local_workload_identity e trusted_workloads, propagando-os em CommitCertificate e
    //     CrossValidationAttestation e rejeitando workloads fora da allowlist.
    std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", &valid_local_json);
    std::env::set_var(
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        &valid_trusted_json,
    );

    let prod_cfg = FederationConfig::from_env("tenant-prod-attested")
        .expect("FederationConfig::from_env deve aceitar atestação válida")
        .expect("FederationConfig::from_env deve retornar Some(cfg)");
    assert_eq!(
        prod_cfg.local_workload_identity.as_ref(),
        Some(&expected_local)
    );
    assert_eq!(
        prod_cfg.trusted_workloads,
        vec![expected_local.clone(), expected_peer.clone()]
    );

    let coordinator = FederationCoordinator::try_new_production(prod_cfg, None)
        .expect("try_new_production deve inicializar com workload atestado válido");
    assert_eq!(coordinator.local_workload_identity(), &expected_local);
    assert_eq!(
        coordinator.trusted_workloads(),
        &[expected_local.clone(), expected_peer.clone()]
    );
    assert!(
        !coordinator
            .local_workload_identity()
            .compiler_version
            .starts_with("rustc-pkg-"),
        "coordenador de produção nunca pode emitir compiler_version sintético rustc-pkg-*"
    );

    // Executa fluxo completo mTLS de 5 camadas e verifica propagação exata nas provas L9/L10.
    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);

    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect("execução federada de produção com workload atestado deve concluir");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // CommitCertificate deve carregar exatamente o WorkloadIdentityBinding configurado.
    let cert_binding = outcome
        .bundle
        .commit_certificate
        .workload_identity
        .as_ref()
        .expect("CommitCertificate deve conter WorkloadIdentityBinding atestado");
    assert_eq!(cert_binding.workload_id, expected_local.workload_id);
    assert_eq!(cert_binding.binary_sha256, expected_local.binary_sha256);
    assert_eq!(
        cert_binding.trusted_base_manifest_digest,
        expected_local.trusted_base_manifest_digest
    );
    assert_eq!(
        cert_binding.compiler_version,
        expected_local.compiler_version
    );

    // Todas as CrossValidationAttestation emitidas devem propagar o mesmo WorkloadIdentityBinding.
    assert!(
        !outcome.attestations.is_empty(),
        "execução federada deve emitir CrossValidationAttestation"
    );
    for att in &outcome.attestations {
        assert_eq!(
            att.workload_identity.as_ref(),
            Some(&expected_local),
            "CrossValidationAttestation deve propagar exatamente o local_workload_identity configurado"
        );
    }

    // Validação cruzada positiva (peer na allowlist) e negativa (workload fora da allowlist).
    let build_cert_with = |binding: WorkloadIdentityBinding| {
        let mut votes = Vec::new();
        for key in &ver_keys[..2] {
            let mut vote = PrepareVote {
                protocol_version: PROTOCOL_VERSION.into(),
                round: 7,
                intent_digest: vec![0x71; 32],
                proposal_digest: vec![0x72; 32],
                verdict_code: AgiVerdictCode::Ok as i32,
                approved: true,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: "OK".into(),
                logical_clock: Some(LogicalClock {
                    lamport: 10,
                    vector: vec![],
                }),
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
            };
            sign_prepare_vote(&mut vote, key);
            votes.push(vote);
        }
        let mut cert = CommitCertificate {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 7,
            intent_digest: vec![0x71; 32],
            proposal_digest: vec![0x72; 32],
            quorum_threshold: 2,
            total_verifiers: 3,
            commit_clock: Some(LogicalClock {
                lamport: 11,
                vector: vec![],
            }),
            votes,
            canonical_digest: vec![],
            workload_identity: Some(binding),
        };
        cert.canonical_digest = canonical_commit_certificate_digest(&cert).to_vec();
        cert
    };

    let peer_cert = build_cert_with(expected_peer.clone());
    assert!(
        coordinator.verify_l9_commit_certificate(&peer_cert).is_ok(),
        "CommitCertificate de workload presente em trusted_workloads deve ser aceito"
    );

    let untrusted_workload = WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:rogue-untrusted".into(),
        binary_sha256: vec![0xeeu8; 32],
        trusted_base_manifest_digest: vec![0xffu8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let untrusted_cert = build_cert_with(untrusted_workload.clone());
    assert!(
        matches!(
            coordinator.verify_l9_commit_certificate(&untrusted_cert),
            Err(FederationError::ContractRejected {
                stage: "formal_verification",
                ..
            })
        ),
        "CommitCertificate de workload fora de trusted_workloads deve ser rejeitado fail-closed"
    );

    let mut untrusted_att = CrossValidationAttestation {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "hub-rogue".into(),
        region_id: "sa-east-1".into(),
        subject_digest: vec![0x88; 32],
        approved: true,
        verdict_code: AgiVerdictCode::Ok as i32,
        attested_at_unix: 1_735_000_500,
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        workload_identity: Some(untrusted_workload),
    };
    sign_attestation(&mut untrusted_att, &rt_key);
    assert!(
        matches!(
            coordinator.verify_l9_attestation(&untrusted_att, &rt_key.verifying_key()),
            Err(FederationError::ContractRejected {
                stage: "formal_verification",
                ..
            })
        ),
        "CrossValidationAttestation de workload fora de trusted_workloads deve ser rejeitada fail-closed"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_cascade_revocation_sla_percentiles_f01_export_and_fail_closed_thresholds() {
    use arkhe_lease_distributor::{
        DistributorError, OnChainAuthorityGrant, OnChainOperationalContext,
        OnChainOperationalEnvelope, SeamS7AuthorityPublisher,
    };
    use arkhe_runtime::federation::{
        CascadeRevocationLatencySnapshot, PublishedSeamS7Authority,
        CASCADE_REVOCATION_SLA_EVIDENCE_SOURCE, CASCADE_REVOCATION_SLA_PROFILE_FEDERATED,
        CASCADE_REVOCATION_SLA_PROFILE_PHYSICAL, CASCADE_REVOCATION_SLA_SCHEMA_VERSION,
        DEFAULT_CASCADE_REVOCATION_SLA_MS, PHYSICAL_CASCADE_REVOCATION_SLA_MS,
    };

    struct FixedDelayRevocationPublisher {
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SeamS7AuthorityPublisher for FixedDelayRevocationPublisher {
        async fn register_authority_token_with_envelope(
            &self,
            _grant: &OnChainAuthorityGrant,
            _envelope: &OnChainOperationalEnvelope,
        ) -> Result<String, DistributorError> {
            Ok("0xregister".into())
        }

        async fn enforce_seam_s7_with_envelope(
            &self,
            _proposal_hash: [u8; 32],
            _model_id: [u8; 32],
            _message_hash: [u8; 32],
            _signer_key: [u8; 32],
            _context: &OnChainOperationalContext,
        ) -> Result<String, DistributorError> {
            Ok("0xenforce".into())
        }

        async fn revoke_authority_token(
            &self,
            _proposal_hash: [u8; 32],
            _model_id: [u8; 32],
            _message_hash: [u8; 32],
            _signer_key: [u8; 32],
        ) -> Result<String, DistributorError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::time::sleep(self.delay).await;
            Ok(format!("0x{:064x}", idx))
        }
    }

    fn seed_authority(seed: u8) -> PublishedSeamS7Authority {
        PublishedSeamS7Authority {
            token_id: format!("tok-p99-{seed}"),
            proposal_hash: [seed; 32],
            model_id: [seed.wrapping_add(1); 32],
            message_hash: [seed.wrapping_add(2); 32],
            signer_key: [seed.wrapping_add(3); 32],
            commit_certificate_digest: [seed.wrapping_add(4); 32],
            expires_at: 1_900_000_000,
            prereg_refutation_hash: [0xAB; 32],
            envelope: OnChainOperationalEnvelope {
                chain_id: 421_614,
                max_latency_ms: 250,
                hardware_profile_hash: [0xCD; 32],
                model_id: [seed.wrapping_add(1); 32],
            },
            tx_hash: format!("0xpub{seed:02x}"),
        }
    }

    let (base_cfg, _gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;

    // 1. Coordenador sem amostras falha fechado no snapshot (sample_count=0, within_sla=false).
    let coord_fed = FederationCoordinator::try_new(base_cfg.clone())
        .unwrap()
        .with_seam_s7_publisher(Arc::new(FixedDelayRevocationPublisher {
            delay: Duration::from_millis(15),
            calls: Arc::new(AtomicUsize::new(0)),
        }))
        .with_strict_seam_s7_publishing(true);

    let empty_snapshot = coord_fed.cascade_revocation_latency_snapshot();
    assert_eq!(empty_snapshot.sample_count, 0);
    assert_eq!(empty_snapshot.p50_ms, 0);
    assert_eq!(empty_snapshot.p95_ms, 0);
    assert_eq!(empty_snapshot.p99_ms, 0);
    assert!(!empty_snapshot.within_sla);
    assert_eq!(
        empty_snapshot.sla_budget_ms,
        DEFAULT_CASCADE_REVOCATION_SLA_MS
    );
    assert_eq!(
        empty_snapshot.profile,
        CASCADE_REVOCATION_SLA_PROFILE_FEDERATED
    );

    // 2. Executa 3 revogações dentro do SLA federado (500 ms) e verifica exportação F0.1 canônica.
    for seed in 1u8..=3 {
        coord_fed
            .seam_s7_authority_store()
            .record_published(seed_authority(seed))
            .unwrap();
        let revoked = coord_fed
            .cascade_revoke_seam_s7_authorities(
                &format!("corr-fed-ok-{seed}"),
                [seed; 32],
                "federated_sla_percentile_ok",
            )
            .await
            .expect("revogação federada dentro de 500 ms deve aprovar");
        assert_eq!(revoked.len(), 1);
    }

    let fed_snapshot = coord_fed.cascade_revocation_latency_snapshot();
    assert_eq!(fed_snapshot.sample_count, 3);
    assert!(fed_snapshot.p50_ms <= fed_snapshot.p95_ms);
    assert!(fed_snapshot.p95_ms <= fed_snapshot.p99_ms);
    assert!(fed_snapshot.p99_ms <= DEFAULT_CASCADE_REVOCATION_SLA_MS);
    assert!(fed_snapshot.within_sla);
    assert_eq!(
        fed_snapshot.evidence_source,
        CASCADE_REVOCATION_SLA_EVIDENCE_SOURCE
    );
    assert_eq!(
        fed_snapshot.schema_version,
        CASCADE_REVOCATION_SLA_SCHEMA_VERSION
    );

    let fed_json = coord_fed
        .export_cascade_revocation_sla_evidence_json()
        .expect("exportação JSON canônico F0.1 deve suceder");
    let expected_json = format!(
        "{{\"evidence_source\":\"{}\",\"p50_ms\":{},\"p95_ms\":{},\"p99_ms\":{},\"profile\":\"{}\",\"sample_count\":{},\"schema_version\":\"{}\",\"sla_budget_ms\":{},\"within_sla\":true}}",
        fed_snapshot.evidence_source,
        fed_snapshot.p50_ms,
        fed_snapshot.p95_ms,
        fed_snapshot.p99_ms,
        fed_snapshot.profile,
        fed_snapshot.sample_count,
        fed_snapshot.schema_version,
        fed_snapshot.sla_budget_ms,
    );
    assert_eq!(
        fed_json, expected_json,
        "JSON F0.1 deve preservar chaves em ordem lexicográfica estrita"
    );
    let parsed: CascadeRevocationLatencySnapshot = serde_json::from_str(&fed_json).unwrap();
    assert_eq!(parsed, fed_snapshot);
    let digest = fed_snapshot.canonical_digest_sha256().unwrap();
    assert_eq!(digest.len(), 64);

    // 3. Recusa fail-closed acima de 100 ms (perfil físico) e exportação com within_sla=false.
    let coord_phys_breach = FederationCoordinator::try_new(base_cfg.clone())
        .unwrap()
        .with_seam_s7_publisher(Arc::new(FixedDelayRevocationPublisher {
            delay: Duration::from_millis(160),
            calls: Arc::new(AtomicUsize::new(0)),
        }))
        .with_strict_seam_s7_publishing(true)
        .with_cascade_revocation_sla_ms(PHYSICAL_CASCADE_REVOCATION_SLA_MS);

    coord_phys_breach
        .seam_s7_authority_store()
        .record_published(seed_authority(10))
        .unwrap();
    let phys_err = coord_phys_breach
        .cascade_revoke_seam_s7_authorities("corr-phys-breach", [0x10; 32], "physical_sla_exceeded")
        .await
        .expect_err("revogação acima de 100 ms deve falhar fechado");
    assert_eq!(phys_err.error_code(), "SEAM_S7_REVOCATION_SLA_EXCEEDED");

    let phys_snapshot = coord_phys_breach.cascade_revocation_latency_snapshot();
    assert_eq!(phys_snapshot.sample_count, 1);
    assert_eq!(
        phys_snapshot.profile,
        CASCADE_REVOCATION_SLA_PROFILE_PHYSICAL
    );
    assert_eq!(
        phys_snapshot.sla_budget_ms,
        PHYSICAL_CASCADE_REVOCATION_SLA_MS
    );
    assert!(
        phys_snapshot.p99_ms > PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        "p99 físico deve refletir estouro acima de 100 ms, obtido {}",
        phys_snapshot.p99_ms
    );
    assert!(!phys_snapshot.within_sla);
    let phys_json = coord_phys_breach
        .export_cascade_revocation_sla_evidence_json()
        .unwrap();
    assert!(phys_json.contains("\"profile\":\"physical\""));
    assert!(phys_json.contains("\"within_sla\":false"));

    // 4. Recusa fail-closed acima de 500 ms (perfil federado) e exportação com within_sla=false.
    let coord_fed_breach = FederationCoordinator::try_new(base_cfg)
        .unwrap()
        .with_seam_s7_publisher(Arc::new(FixedDelayRevocationPublisher {
            delay: Duration::from_millis(580),
            calls: Arc::new(AtomicUsize::new(0)),
        }))
        .with_strict_seam_s7_publishing(true)
        .with_cascade_revocation_sla_ms(DEFAULT_CASCADE_REVOCATION_SLA_MS);

    coord_fed_breach
        .seam_s7_authority_store()
        .record_published(seed_authority(20))
        .unwrap();
    let fed_err = coord_fed_breach
        .cascade_revoke_seam_s7_authorities("corr-fed-breach", [0x20; 32], "federated_sla_exceeded")
        .await
        .expect_err("revogação acima de 500 ms deve falhar fechado");
    assert_eq!(fed_err.error_code(), "SEAM_S7_REVOCATION_SLA_EXCEEDED");

    let fed_breach_snapshot = coord_fed_breach.cascade_revocation_latency_snapshot();
    assert_eq!(fed_breach_snapshot.sample_count, 1);
    assert_eq!(
        fed_breach_snapshot.profile,
        CASCADE_REVOCATION_SLA_PROFILE_FEDERATED
    );
    assert_eq!(
        fed_breach_snapshot.sla_budget_ms,
        DEFAULT_CASCADE_REVOCATION_SLA_MS
    );
    assert!(
        fed_breach_snapshot.p99_ms > DEFAULT_CASCADE_REVOCATION_SLA_MS,
        "p99 federado deve refletir estouro acima de 500 ms, obtido {}",
        fed_breach_snapshot.p99_ms
    );
    assert!(!fed_breach_snapshot.within_sla);
    let fed_breach_json = coord_fed_breach
        .export_cascade_revocation_sla_evidence_json()
        .unwrap();
    assert!(fed_breach_json.contains("\"profile\":\"federated\""));
    assert!(fed_breach_json.contains("\"within_sla\":false"));
}

#[tokio::test]
async fn cascade_revoke_seam_s7_fails_closed_when_authority_store_errors() {
    use arkhe_runtime::{
        emergent_aggregator::NdjsonCorrelatedAuditSink,
        federation::{PublishedSeamS7Authority, SeamS7AuthorityStore, SeamS7AuthorityStoreError},
    };

    struct CorruptedSeamS7AuthorityStore;

    impl SeamS7AuthorityStore for CorruptedSeamS7AuthorityStore {
        fn record_pending(
            &self,
            _authority: PublishedSeamS7Authority,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            Ok(())
        }

        fn abort_pending(
            &self,
            _token_id: &str,
            _reason: &str,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            Ok(())
        }

        fn record_published(
            &self,
            _authority: PublishedSeamS7Authority,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            Ok(())
        }

        fn record_revoked(
            &self,
            _token_id: &str,
            _revoked_at_unix: i64,
            _tx_hash: &str,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            Ok(())
        }

        fn list_active(&self) -> Result<Vec<PublishedSeamS7Authority>, SeamS7AuthorityStoreError> {
            Err(SeamS7AuthorityStoreError::CorruptedWal(
                "falha simulada de WAL Seam S7 corrompido".into(),
            ))
        }

        fn prune_expired(&self, _now_unix: u64) -> Result<usize, SeamS7AuthorityStoreError> {
            Ok(0)
        }
    }

    let (base_cfg, _gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;
    let audit_path = std::env::temp_dir().join(format!(
        "arkhe-seam-s7-store-error-{}-{}.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_file(&audit_path);

    let mut cfg = base_cfg;
    cfg.correlated_audit_path = Some(audit_path.clone());
    let audit_sink = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path.clone()).unwrap());

    let coordinator = FederationCoordinator::try_new(cfg)
        .unwrap()
        .with_audit_sink(audit_sink)
        .with_seam_s7_authority_store(Arc::new(CorruptedSeamS7AuthorityStore));

    let list_err = coordinator
        .active_seam_s7_authorities()
        .expect_err("active_seam_s7_authorities() deve falhar fechado quando o store retorna erro");
    assert!(
        matches!(list_err, FederationError::SeamS7RevocationFailed { .. }),
        "esperado SeamS7RevocationFailed em active_seam_s7_authorities(), obtido: {list_err:?}"
    );

    let cascade_err = coordinator
        .cascade_revoke_seam_s7_authorities(
            "corr-store-err-cascade",
            [0xAA; 32],
            "l10_store_corruption_test",
        )
        .await
        .expect_err(
            "cascade_revoke_seam_s7_authorities() deve falhar fechado quando list_active() falha",
        );
    assert!(
        matches!(cascade_err, FederationError::SeamS7RevocationFailed { .. }),
        "esperado SeamS7RevocationFailed em cascade_revoke_seam_s7_authorities(), obtido: {cascade_err:?}"
    );
    assert_eq!(cascade_err.error_code(), "SEAM_S7_REVOCATION_FAILED");

    let l9_err = coordinator
        .revoke_l9_authority([0xBB; 32], "l9_store_corruption_test")
        .await
        .expect_err("revoke_l9_authority() deve falhar fechado quando list_active() falha");
    assert!(
        matches!(l9_err, FederationError::SeamS7RevocationFailed { .. }),
        "esperado SeamS7RevocationFailed em revoke_l9_authority(), obtido: {l9_err:?}"
    );
    assert_eq!(l9_err.error_code(), "SEAM_S7_REVOCATION_FAILED");

    let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        audit_contents.contains("seam_s7_cascade_revocation"),
        "auditoria correlacionada deve registrar falha em seam_s7_cascade_revocation: {audit_contents}"
    );
    assert!(
        audit_contents.contains("seam_s7_l9_revocation"),
        "auditoria correlacionada deve registrar falha em seam_s7_l9_revocation: {audit_contents}"
    );
    assert!(
        audit_contents.contains("SEAM_S7_REVOCATION_FAILED"),
        "auditoria correlacionada deve registrar código SEAM_S7_REVOCATION_FAILED: {audit_contents}"
    );

    let _ = std::fs::remove_file(&audit_path);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path),
    );
    let _ = std::fs::remove_file(arkhe_runtime::federation::derive_quarantine_ledger_path(
        &audit_path,
    ));
}

#[test]
fn seam_s7_and_quarantine_wal_replay_reject_unknown_nested_fields() {
    use arkhe_lease_distributor::{OnChainOperationalContext, OnChainOperationalEnvelope};
    use arkhe_runtime::federation::{
        quarantine_operation_id_hex, DurabilityProfile, EffectLedgerState,
        PublishedSeamS7Authority, QuarantineLedgerEntry, QuarantineLedgerError,
        QuarantineOrderSnapshot, SeamS7AuthorityStoreError, SeamS7AuthorityWalRecord,
        WalQuarantineLedgerStore, WalSeamS7AuthorityStore,
    };

    let sample_authority = PublishedSeamS7Authority {
        token_id: "tok-wal-deny-1".into(),
        proposal_hash: [0x11; 32],
        model_id: [0x22; 32],
        message_hash: [0x33; 32],
        signer_key: [0x44; 32],
        commit_certificate_digest: [0x55; 32],
        expires_at: 1_900_000_000,
        prereg_refutation_hash: [0x66; 32],
        envelope: OnChainOperationalEnvelope {
            model_id: [0x22; 32],
            chain_id: 421_614,
            max_latency_ms: 250,
            hardware_profile_hash: [0x77; 32],
        },
        tx_hash: "0x01".into(),
    };

    // 1. Campo desconhecido dentro de `authority` no WAL Seam S7 deve falhar fechado.
    let mut s7_unknown_authority = serde_json::to_value(SeamS7AuthorityWalRecord::Published {
        authority: sample_authority.clone(),
    })
    .unwrap();
    s7_unknown_authority["authority"]
        .as_object_mut()
        .unwrap()
        .insert(
            "unexpected_authority_field".into(),
            serde_json::json!("tamper"),
        );
    let s7_path_1 = std::env::temp_dir().join(format!(
        "arkhe-s7-unknown-authority-{}-{}.seam_s7.wal.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&s7_path_1, format!("{s7_unknown_authority}\n")).unwrap();
    let err_1 = WalSeamS7AuthorityStore::open_with_profile(
        s7_path_1.clone(),
        DurabilityProfile::SingleNodeDev,
    )
    .err()
    .expect("campo desconhecido em authority deve falhar fechado no replay do WAL Seam S7");
    assert!(
        matches!(err_1, SeamS7AuthorityStoreError::CorruptedWal(_)),
        "esperado CorruptedWal para authority com campo desconhecido, obtido: {err_1:?}"
    );
    let _ = std::fs::remove_file(&s7_path_1);

    // 2. Campo desconhecido dentro de `authority.envelope` no WAL Seam S7 deve falhar fechado.
    let mut s7_unknown_envelope = serde_json::to_value(SeamS7AuthorityWalRecord::Published {
        authority: sample_authority,
    })
    .unwrap();
    s7_unknown_envelope["authority"]["envelope"]
        .as_object_mut()
        .unwrap()
        .insert("unexpected_envelope_field".into(), serde_json::json!(42));
    let s7_path_2 = std::env::temp_dir().join(format!(
        "arkhe-s7-unknown-envelope-{}-{}.seam_s7.wal.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&s7_path_2, format!("{s7_unknown_envelope}\n")).unwrap();
    let err_2 = WalSeamS7AuthorityStore::open_with_profile(
        s7_path_2.clone(),
        DurabilityProfile::SingleNodeDev,
    )
    .err()
    .expect(
        "campo desconhecido em authority.envelope deve falhar fechado no replay do WAL Seam S7",
    );
    assert!(
        matches!(err_2, SeamS7AuthorityStoreError::CorruptedWal(_)),
        "esperado CorruptedWal para authority.envelope com campo desconhecido, obtido: {err_2:?}"
    );
    let _ = std::fs::remove_file(&s7_path_2);

    // 3. Campo desconhecido dentro de `entry` no WAL de quarentena L10 deve falhar fechado.
    let order_id = "q-wal-deny-001".to_string();
    let sample_entry = QuarantineLedgerEntry {
        order_id: order_id.clone(),
        operation_id: quarantine_operation_id_hex(&order_id),
        state: EffectLedgerState::Prepare,
        fence: 1,
        pending_peer_hub_ids: vec!["hub-eu-west".into()],
        acked_peer_hub_ids: Vec::new(),
        order: QuarantineOrderSnapshot {
            protocol_version: "arkhe.federation.v1".into(),
            order_id,
            issuer_hub_id: "hub-us-east".into(),
            region_id: "us-east-1".into(),
            reason: "deny_unknown_fields_test".into(),
            coherence_score_e6: 100_000,
            threshold_e6: 750_000,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_000_300,
            canonical_digest_hex: "aa".repeat(32),
            signer_public_key_hex: "bb".repeat(32),
            signature_hex: "cc".repeat(64),
            ood_hold_state: 0,
        },
        target_instance_id: None,
        receipt_digest: None,
        reason: None,
        updated_at_unix: 1_700_000_000,
    };

    let mut q_unknown_entry = serde_json::json!({
        "kind": "prepare",
        "entry": serde_json::to_value(&sample_entry).unwrap(),
    });
    q_unknown_entry["entry"]
        .as_object_mut()
        .unwrap()
        .insert("unexpected_entry_field".into(), serde_json::json!(true));
    let q_path_1 = std::env::temp_dir().join(format!(
        "arkhe-quarantine-unknown-entry-{}-{}.quarantine.wal.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&q_path_1, format!("{q_unknown_entry}\n")).unwrap();
    let q_err_1 = WalQuarantineLedgerStore::open_with_profile(
        q_path_1.clone(),
        DurabilityProfile::SingleNodeDev,
    )
    .err()
    .expect("campo desconhecido em entry deve falhar fechado no replay do WAL de quarentena");
    assert!(
        matches!(q_err_1, QuarantineLedgerError::CorruptedWal(_)),
        "esperado CorruptedWal para entry com campo desconhecido, obtido: {q_err_1:?}"
    );
    let _ = std::fs::remove_file(&q_path_1);

    // 4. Campo desconhecido dentro de `entry.order` no WAL de quarentena L10 deve falhar fechado.
    let mut q_unknown_order = serde_json::json!({
        "kind": "prepare",
        "entry": serde_json::to_value(&sample_entry).unwrap(),
    });
    q_unknown_order["entry"]["order"]
        .as_object_mut()
        .unwrap()
        .insert("unexpected_order_field".into(), serde_json::json!("tamper"));
    let q_path_2 = std::env::temp_dir().join(format!(
        "arkhe-quarantine-unknown-order-{}-{}.quarantine.wal.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&q_path_2, format!("{q_unknown_order}\n")).unwrap();
    let q_err_2 = WalQuarantineLedgerStore::open_with_profile(
        q_path_2.clone(),
        DurabilityProfile::SingleNodeDev,
    )
    .err()
    .expect("campo desconhecido em entry.order deve falhar fechado no replay do WAL de quarentena");
    assert!(
        matches!(q_err_2, QuarantineLedgerError::CorruptedWal(_)),
        "esperado CorruptedWal para entry.order com campo desconhecido, obtido: {q_err_2:?}"
    );
    let _ = std::fs::remove_file(&q_path_2);

    // 5. Campo desconhecido em OnChainOperationalContext também deve falhar fechado.
    let mut ctx_val = serde_json::to_value(OnChainOperationalContext {
        model_id: [0x22; 32],
        chain_id: 421_614,
        observed_latency_ms: 120,
        hardware_profile_hash: [0x77; 32],
    })
    .unwrap();
    ctx_val
        .as_object_mut()
        .unwrap()
        .insert("unexpected_context_field".into(), serde_json::json!(1));
    assert!(
        serde_json::from_value::<OnChainOperationalContext>(ctx_val).is_err(),
        "OnChainOperationalContext deve rejeitar campo desconhecido"
    );
}

#[tokio::test]
async fn revoke_l9_authority_enforces_parallel_sla_budget_and_fails_closed_on_timeout() {
    use arkhe_lease_distributor::{
        DistributorError, OnChainAuthorityGrant, OnChainOperationalContext,
        OnChainOperationalEnvelope, SeamS7AuthorityPublisher,
    };
    use arkhe_runtime::{
        emergent_aggregator::NdjsonCorrelatedAuditSink,
        federation::{
            PublishedSeamS7Authority, DEFAULT_CASCADE_REVOCATION_SLA_MS,
            PHYSICAL_CASCADE_REVOCATION_SLA_MS,
        },
    };
    use std::time::Instant;

    struct DelayedL9SeamS7Publisher {
        default_delay: Duration,
        slow_model_id: Option<[u8; 32]>,
        slow_delay: Duration,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SeamS7AuthorityPublisher for DelayedL9SeamS7Publisher {
        async fn register_authority_token_with_envelope(
            &self,
            _grant: &OnChainAuthorityGrant,
            _envelope: &OnChainOperationalEnvelope,
        ) -> Result<String, DistributorError> {
            Ok("0xregister".into())
        }

        async fn enforce_seam_s7_with_envelope(
            &self,
            _proposal_hash: [u8; 32],
            _model_id: [u8; 32],
            _message_hash: [u8; 32],
            _signer_key: [u8; 32],
            _context: &OnChainOperationalContext,
        ) -> Result<String, DistributorError> {
            Ok("0xenforce".into())
        }

        async fn revoke_authority_token(
            &self,
            _proposal_hash: [u8; 32],
            model_id: [u8; 32],
            _message_hash: [u8; 32],
            _signer_key: [u8; 32],
        ) -> Result<String, DistributorError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let delay = if self.slow_model_id == Some(model_id) {
                self.slow_delay
            } else {
                self.default_delay
            };
            tokio::time::sleep(delay).await;
            Ok(format!("0x{:064x}", idx))
        }
    }

    fn make_l9_published_authority(proposal_hash: [u8; 32], seed: u8) -> PublishedSeamS7Authority {
        PublishedSeamS7Authority {
            token_id: format!("tok-l9-sla-{}-{seed}", hex::encode(&proposal_hash[..4])),
            proposal_hash,
            model_id: [seed.wrapping_add(10); 32],
            message_hash: [seed.wrapping_add(20); 32],
            signer_key: [seed.wrapping_add(30); 32],
            commit_certificate_digest: [seed.wrapping_add(40); 32],
            expires_at: 1_900_000_000,
            prereg_refutation_hash: [0xAB; 32],
            envelope: OnChainOperationalEnvelope {
                chain_id: 421_614,
                max_latency_ms: 250,
                hardware_profile_hash: [0xCD; 32],
                model_id: [seed.wrapping_add(10); 32],
            },
            tx_hash: format!("0xpub{seed:02x}"),
        }
    }

    let (base_cfg, _gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;

    // 1. Fan-out paralelo para múltiplos tokens com o mesmo proposal_hash:
    //    4 tokens com 80 ms cada devem concluir em < 150 ms (sequencial levaria >= 320 ms).
    let target_proposal_ok = [0x77; 32];
    let unrelated_proposal = [0x99; 32];
    let audit_path_ok = std::env::temp_dir().join(format!(
        "arkhe-l9-revoke-parallel-sla-ok-{}-{}.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_file(&audit_path_ok);

    let mut cfg_ok = base_cfg.clone();
    cfg_ok.correlated_audit_path = Some(audit_path_ok.clone());
    assert_eq!(
        cfg_ok.cascade_revocation_sla_ms,
        DEFAULT_CASCADE_REVOCATION_SLA_MS
    );

    let parallel_calls = Arc::new(AtomicUsize::new(0));
    let parallel_publisher = Arc::new(DelayedL9SeamS7Publisher {
        default_delay: Duration::from_millis(80),
        slow_model_id: None,
        slow_delay: Duration::ZERO,
        calls: parallel_calls.clone(),
    });
    let audit_sink_ok = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path_ok.clone()).unwrap());
    let coord_ok = FederationCoordinator::try_new(cfg_ok)
        .unwrap()
        .with_audit_sink(audit_sink_ok)
        .with_seam_s7_publisher(parallel_publisher)
        .with_strict_seam_s7_publishing(true);

    for seed in 1u8..=4 {
        coord_ok
            .seam_s7_authority_store()
            .record_published(make_l9_published_authority(target_proposal_ok, seed))
            .expect("persistir token L9 ativo no WAL");
    }
    coord_ok
        .seam_s7_authority_store()
        .record_published(make_l9_published_authority(unrelated_proposal, 99))
        .expect("persistir token L9 de outra proposta no WAL");

    let started = Instant::now();
    let revoked_txs = coord_ok
        .revoke_l9_authority(target_proposal_ok, "l9_parallel_sla_benchmark")
        .await
        .expect("4 revogações L9 concorrentes de 80 ms devem concluir dentro do SLA de 500 ms");
    let wall_elapsed = started.elapsed();

    assert_eq!(revoked_txs.len(), 4);
    assert_eq!(parallel_calls.load(Ordering::SeqCst), 4);
    assert!(
        wall_elapsed < Duration::from_millis(150),
        "esperado fan-out paralelo em < 150 ms (sequencial levaria >= 320 ms), levou {:?}",
        wall_elapsed
    );
    assert_eq!(
        coord_ok.cascade_revocation_latency_snapshot().sample_count,
        1,
        "revoke_l9_authority() deve registrar amostra de latência no snapshot de SLA"
    );
    let remaining_after_ok = coord_ok
        .active_seam_s7_authorities()
        .expect("listar autoridades Seam S7 ativas");
    assert_eq!(remaining_after_ok.len(), 1);
    assert_eq!(remaining_after_ok[0].proposal_hash, unrelated_proposal);

    let audit_ok_contents = std::fs::read_to_string(&audit_path_ok).unwrap();
    assert!(audit_ok_contents.contains("seam_s7_l9_revocation"));

    // 2. Fail-closed em estouro de SLA físico (100 ms) para revoke_l9_authority():
    //    um publisher lento (250 ms) estoura o orçamento de SLA, retorna
    //    SeamS7RevocationSlaExceeded dentro do orçamento, preserva o token lento ativo no WAL
    //    e registra auditoria correlacionada.
    let target_proposal_timeout = [0x88; 32];
    let audit_path_timeout = std::env::temp_dir().join(format!(
        "arkhe-l9-revoke-parallel-sla-timeout-{}-{}.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_file(&audit_path_timeout);

    let mut cfg_timeout = base_cfg;
    cfg_timeout.correlated_audit_path = Some(audit_path_timeout.clone());
    let timeout_calls = Arc::new(AtomicUsize::new(0));
    let slow_model_id = [4u8.wrapping_add(10); 32];
    let timeout_publisher = Arc::new(DelayedL9SeamS7Publisher {
        default_delay: Duration::from_millis(20),
        slow_model_id: Some(slow_model_id),
        slow_delay: Duration::from_millis(250),
        calls: timeout_calls.clone(),
    });
    let audit_sink_timeout =
        Arc::new(NdjsonCorrelatedAuditSink::open(audit_path_timeout.clone()).unwrap());
    let coord_timeout = FederationCoordinator::try_new(cfg_timeout)
        .unwrap()
        .with_audit_sink(audit_sink_timeout)
        .with_seam_s7_publisher(timeout_publisher)
        .with_strict_seam_s7_publishing(true)
        .with_cascade_revocation_sla_ms(PHYSICAL_CASCADE_REVOCATION_SLA_MS);

    for seed in 1u8..=4 {
        coord_timeout
            .seam_s7_authority_store()
            .record_published(make_l9_published_authority(target_proposal_timeout, seed))
            .expect("persistir token L9 ativo no WAL para teste de timeout");
    }

    let timeout_started = Instant::now();
    let timeout_err = coord_timeout
        .revoke_l9_authority(target_proposal_timeout, "l9_physical_sla_budget_exceeded")
        .await
        .expect_err("revoke_l9_authority() excedendo SLA físico de 100 ms deve falhar fechado");
    let timeout_wall = timeout_started.elapsed();

    assert!(
        timeout_wall < Duration::from_millis(220),
        "revoke_l9_authority() deve abortar dentro do orçamento de SLA (100 ms + margem), levou {:?}",
        timeout_wall
    );
    match &timeout_err {
        FederationError::SeamS7RevocationSlaExceeded {
            sla_ms,
            revoked_count,
            total_tokens,
            ..
        } => {
            assert_eq!(*sla_ms, PHYSICAL_CASCADE_REVOCATION_SLA_MS);
            assert_eq!(*total_tokens, 4);
            assert!(
                *revoked_count < 4,
                "token expirado por SLA não deve ser contabilizado como revogado"
            );
        }
        other => panic!("esperado SeamS7RevocationSlaExceeded, obtido: {other:?}"),
    }
    assert_eq!(timeout_err.error_code(), "SEAM_S7_REVOCATION_SLA_EXCEEDED");

    let remaining_active = coord_timeout
        .active_seam_s7_authorities()
        .expect("listar autoridades Seam S7 ativas");
    assert!(
        remaining_active.iter().any(|t| t.model_id == slow_model_id),
        "token lento que estourou o SLA deve permanecer ativo no WAL para retentativa fail-closed"
    );

    let audit_timeout_contents = std::fs::read_to_string(&audit_path_timeout).unwrap();
    assert!(audit_timeout_contents.contains("seam_s7_l9_revocation"));
    assert!(audit_timeout_contents.contains("SEAM_S7_REVOCATION_SLA_EXCEEDED"));

    let _ = std::fs::remove_file(&audit_path_ok);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path_ok),
    );
    let _ = std::fs::remove_file(&audit_path_timeout);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path_timeout),
    );
}

#[tokio::test]
async fn report_fleet_ood_shift_fails_closed_locally_when_policy_id_missing_or_zero() {
    use arkhe_runtime::{
        emergent_aggregator::NdjsonCorrelatedAuditSink,
        evm_governance_hub::{EvmHubError, FleetOodDemotionReporter},
    };

    struct PermissiveFleetOodReporter {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl FleetOodDemotionReporter for PermissiveFleetOodReporter {
        async fn report_fleet_ood_shift(
            &self,
            _policy_id: [u8; 32],
            _instance_id: [u8; 32],
            _ood_evidence_digest: [u8; 32],
            _epoch: u64,
        ) -> Result<String, EvmHubError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok("0xpermissive".into())
        }

        async fn get_policy_stage(&self, _policy_id: [u8; 32]) -> Result<u8, EvmHubError> {
            Ok(0)
        }
    }

    let (base_cfg, _gateway_key, _cog_key, _ver_keys, _rt_key, _) = spawn_mesh(false, false).await;
    let audit_path = std::env::temp_dir().join(format!(
        "arkhe-fleet-ood-missing-policy-{}-{}.ndjson",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_file(&audit_path);

    let mut cfg = base_cfg;
    cfg.correlated_audit_path = Some(audit_path.clone());
    let audit_sink = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path.clone()).unwrap());

    // 1. Sem with_fleet_ood_policy_id() (None) -> deve falhar fechado localmente sem chamar o reporter.
    let calls_missing = Arc::new(AtomicUsize::new(0));
    let coord_missing = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_audit_sink(audit_sink.clone())
        .with_fleet_ood_reporter(Arc::new(PermissiveFleetOodReporter {
            calls: calls_missing.clone(),
        }));

    let err_missing = coord_missing
        .report_fleet_ood_shift_if_configured("corr-ood-policy-missing", [0xAA; 32], 1)
        .await
        .expect_err("fleet_ood_policy_id ausente deve falhar fechado localmente");
    match &err_missing {
        FederationError::FleetOodReportFailed { reason } => {
            assert!(
                reason.contains("FAIL_CLOSED") && reason.contains("fleet_ood_policy_id"),
                "motivo inesperado para policy_id ausente: {reason}"
            );
        }
        other => panic!("esperado FleetOodReportFailed, obtido: {other:?}"),
    }
    assert_eq!(err_missing.error_code(), "FLEET_OOD_REPORT_FAILED");
    assert_eq!(
        calls_missing.load(Ordering::SeqCst),
        0,
        "reporter não pode ser invocado quando fleet_ood_policy_id é None"
    );

    // 2. Com with_fleet_ood_policy_id([0u8; 32]) -> deve falhar fechado localmente sem chamar o reporter.
    let calls_zero = Arc::new(AtomicUsize::new(0));
    let coord_zero = FederationCoordinator::try_new(cfg)
        .unwrap()
        .with_audit_sink(audit_sink)
        .with_fleet_ood_reporter(Arc::new(PermissiveFleetOodReporter {
            calls: calls_zero.clone(),
        }))
        .with_fleet_ood_policy_id([0u8; 32]);

    let err_zero = coord_zero
        .report_fleet_ood_shift_if_configured("corr-ood-policy-zero", [0xBB; 32], 2)
        .await
        .expect_err("fleet_ood_policy_id nulo ([0u8; 32]) deve falhar fechado localmente");
    match &err_zero {
        FederationError::FleetOodReportFailed { reason } => {
            assert!(
                reason.contains("FAIL_CLOSED") && reason.contains("fleet_ood_policy_id"),
                "motivo inesperado para policy_id nulo: {reason}"
            );
        }
        other => panic!("esperado FleetOodReportFailed, obtido: {other:?}"),
    }
    assert_eq!(err_zero.error_code(), "FLEET_OOD_REPORT_FAILED");
    assert_eq!(
        calls_zero.load(Ordering::SeqCst),
        0,
        "reporter não pode ser invocado quando fleet_ood_policy_id é [0u8; 32]"
    );

    let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_contents.contains("fleet_ood_demotion_report"));
    assert!(audit_contents.contains("corr-ood-policy-missing"));
    assert!(audit_contents.contains("corr-ood-policy-zero"));
    assert!(audit_contents.contains("FLEET_OOD_REPORT_FAILED"));

    let _ = std::fs::remove_file(&audit_path);
    let _ = std::fs::remove_file(
        arkhe_runtime::federation::derive_seam_s7_authority_wal_path(&audit_path),
    );
    let _ = std::fs::remove_file(arkhe_runtime::federation::derive_quarantine_ledger_path(
        &audit_path,
    ));
}

#[tokio::test]
async fn federation_release_software_enforces_strict_inv_arkhe_17_across_proto_boundary() {
    let (cfg, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    let coordinator = FederationCoordinator::try_new(cfg).unwrap();

    let plane = Arc::new(NominalSafetyPlane::new());
    let cap_gate = arkhe_kernel::CapabilityGate {
        capabilities: vec![arkhe_kernel::Capability {
            principal: "operator@arkhe".into(),
            action: "ReleaseSoftware".into(),
            scope: "fed-policy-v1".into(),
            expires_at: u64::MAX,
        }],
    };
    let gate = ContainmentGate::with_capability_gate(AllowAllPolicy, cap_gate, EStopState::Nominal)
        .with_constitutional_enforcer(arkhe_kernel::strict_constitutional_enforcer())
        .with_safety_plane_client(plane.clone())
        .with_capability_checker(plane);

    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };

    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();

    // 1. Intenção federada `ReleaseSoftware` SEM `phi_c`/`declared_effect` deve falhar fechado
    //    em `INV-ARKHE-17: Inconclusive` sem despachar execução.
    let mut missing_intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "ReleaseSoftware".into(),
        target_digest: vec![0x41; 32],
        parameters_digest: vec![0x42; 32],
        context_refs: vec![],
        request_identity: vec![0x43; 32],
        claimed_created_at: 1_735_000_100,
        prompt: "Release software sem sinais constitucionais.".into(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: Some(LogicalClock {
            lamport: 1,
            vector: vec![VectorClockEntry {
                node_id: "gateway".into(),
                counter: 1,
            }],
        }),
        phi_c: None,
        declared_effect: None,
    };
    sign_work_intent(&mut missing_intent, &gateway_key);
    let missing_telemetry = signed_host_telemetry(&missing_intent, &telemetry_sk);
    let missing_err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            missing_intent,
            &missing_telemetry,
            &telemetry_vk,
        )
        .await
        .expect_err("ReleaseSoftware sem sinais constitucionais deve falhar fechado");
    match &missing_err {
        FederationError::ContainmentRejected(reason) => {
            assert!(
                reason.contains("INV-ARKHE-17") && reason.contains("Inconclusive"),
                "esperada rejeição INV-ARKHE-17: Inconclusive, obtido: {reason}"
            );
        }
        other => panic!("esperado FederationError::ContainmentRejected, obtido: {other:?}"),
    }
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 2. Intenção federada `ReleaseSoftware` COM `phi_c=0.85` e `declared_effect="prepare_release"`
    //    deve propagar os sinais pela fronteira protobuf e passar no gate constitucional estrito
    //    (jamais rejeitado por `INV-ARKHE-17`; alcança a barreira ortogonal de evidência admitida
    //    exigida pelo kernel para intenções protegidas).
    let mut valid_intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "ReleaseSoftware".into(),
        target_digest: vec![0x41; 32],
        parameters_digest: vec![0x42; 32],
        context_refs: vec![],
        request_identity: vec![0x44; 32],
        claimed_created_at: 1_735_000_101,
        prompt: "Release software com sinais constitucionais válidos.".into(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: Some(LogicalClock {
            lamport: 2,
            vector: vec![VectorClockEntry {
                node_id: "gateway".into(),
                counter: 2,
            }],
        }),
        phi_c: Some(0.85),
        declared_effect: Some("prepare_release".into()),
    };
    sign_work_intent(&mut valid_intent, &gateway_key);
    let valid_telemetry = signed_host_telemetry(&valid_intent, &telemetry_sk);
    let valid_res = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            valid_intent,
            &valid_telemetry,
            &telemetry_vk,
        )
        .await;
    match valid_res {
        Ok(outcome) => {
            assert_eq!(outcome.bundle.receipt.status, "EXECUTED");
            assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
        }
        Err(FederationError::ContainmentRejected(reason)) => {
            assert!(
                !reason.contains("INV-ARKHE-17"),
                "ReleaseSoftware com phi_c=0.85 e declared_effect=prepare_release não pode falhar em INV-ARKHE-17: {reason}"
            );
            assert!(
                reason.contains("integration requires admitted evidence lookup"),
                "após passar em INV-ARKHE-17, única rejeição esperada para intenção protegida é admitted evidence lookup, obtido: {reason}"
            );
        }
        Err(other) => {
            panic!("erro inesperado após aprovação constitucional em INV-ARKHE-17: {other:?}")
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_correlated_audit_and_emergent_effects_preserve_blake3_chain_and_resume_state() {
    use arkhe_runtime::emergent_aggregator::verify_correlated_audit_log;
    use std::collections::HashMap;
    use tokio::task::JoinSet;

    let (mut cfg, gateway_key, _cog_key, _ver_keys, rt_key, _) = spawn_mesh(false, false).await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-concurrent-audit-chain-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let audit_path = tmp_dir.join("correlated-audit.ndjson");
    cfg.correlated_audit_path = Some(audit_path.clone());

    let coordinator = FederationCoordinator::try_new_production(cfg.clone(), None)
        .expect("try_new_production inicial deve abrir NdjsonCorrelatedAuditSink");

    let gate = Arc::new(test_gate());
    let store = Arc::new(InMemoryEvidenceStore::default());
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let policy = Arc::new(PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    });
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();

    // Dispara 16 chamadas concorrentes misturando 8 `execute_federated_work` válidas (exercendo
    // Layer 4.5 `emergent_aggregator` + `emit_correlated_audit`) e 8 `execute_federated_work`
    // rejeitadas por versão de protocolo (exercendo `record_block` -> `emit_correlated_audit`)
    // sobre o mesmo `Arc<FederationCoordinator>`.
    let mut join_set: JoinSet<Result<(), String>> = JoinSet::new();
    for idx in 0..16u8 {
        let coord = Arc::clone(&coordinator);
        let gate = Arc::clone(&gate);
        let store = Arc::clone(&store);
        let exec_calls = Arc::clone(&exec_calls);
        let policy = Arc::clone(&policy);
        if idx % 2 == 0 {
            let mut intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
            intent.request_identity = vec![idx.wrapping_add(10); 32];
            sign_work_intent(&mut intent, &gateway_key);
            let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
            join_set.spawn(async move {
                let executor = CountingExecutor { calls: exec_calls };
                coord
                    .execute_federated_work(
                        gate.as_ref(),
                        store.as_ref(),
                        &executor,
                        policy.as_ref(),
                        intent,
                        &telemetry,
                        &telemetry_vk,
                    )
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("execute_federated_work[{idx}] falhou: {e}"))
            });
        } else {
            let mut bad_intent = signed_intent(&gateway_key, "arkhe-fed/v0-invalid");
            bad_intent.request_identity = vec![idx.wrapping_add(100); 32];
            sign_work_intent(&mut bad_intent, &gateway_key);
            let telemetry = signed_host_telemetry(&bad_intent, &telemetry_sk);
            join_set.spawn(async move {
                let executor = CountingExecutor { calls: exec_calls };
                match coord
                    .execute_federated_work(
                        gate.as_ref(),
                        store.as_ref(),
                        &executor,
                        policy.as_ref(),
                        bad_intent,
                        &telemetry,
                        &telemetry_vk,
                    )
                    .await
                {
                    Err(FederationError::ProtocolVersionMismatch { .. }) => Ok(()),
                    other => Err(format!(
                        "esperado ProtocolVersionMismatch em blocked[{idx}], obtido: {other:?}"
                    )),
                }
            });
        }
    }

    let mut completed = 0usize;
    while let Some(res) = join_set.join_next().await {
        let outcome = res.expect("tarefa concorrente não deve dar panic");
        outcome
            .expect("todas as 16 chamadas concorrentes devem concluir sem falha de cadeia/clock");
        completed += 1;
    }
    assert_eq!(completed, 16);
    assert_eq!(exec_calls.load(Ordering::SeqCst), 8);

    // 1. Validação offline da cadeia BLAKE3 + assinaturas Ed25519 + monotonicidade estrita.
    let mut trusted_keys = HashMap::new();
    trusted_keys.insert(cfg.instance_id.clone(), rt_key.verifying_key());
    let verified = verify_correlated_audit_log(&audit_path, &trusted_keys)
        .expect("cadeia BLAKE3 no NDJSON deve permanecer íntegra sob 16 chamadas concorrentes");
    assert_eq!(
        verified.len(),
        16,
        "todas as 16 operações concorrentes devem emitir 1 registro de auditoria correlacionada"
    );
    for pair in verified.windows(2) {
        assert!(
            pair[1].logical_clock > pair[0].logical_clock,
            "logical_clock no NDJSON deve ser estritamente monotônico: {} -> {}",
            pair[0].logical_clock,
            pair[1].logical_clock
        );
    }

    // 2. Recriação via `try_new_production()` (`resume_chain_state`) após restart deve suceder
    //    e continuar a cadeia a partir do último `(logical_clock, last_audit_hash)`.
    drop(coordinator);
    let resumed = FederationCoordinator::try_new_production(cfg.clone(), None)
        .expect("try_new_production deve retomar estado da cadeia íntegra via resume_chain_state");
    let mut post_restart_intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    post_restart_intent.request_identity = vec![0xEE; 32];
    sign_work_intent(&mut post_restart_intent, &gateway_key);
    let post_restart_telemetry = signed_host_telemetry(&post_restart_intent, &telemetry_sk);
    let post_executor = CountingExecutor {
        calls: Arc::clone(&exec_calls),
    };
    resumed
        .execute_federated_work(
            gate.as_ref(),
            store.as_ref(),
            &post_executor,
            policy.as_ref(),
            post_restart_intent,
            &post_restart_telemetry,
            &telemetry_vk,
        )
        .await
        .expect("emissão pós-restart deve suceder");
    drop(resumed);

    let verified_after_restart = verify_correlated_audit_log(&audit_path, &trusted_keys)
        .expect("cadeia BLAKE3 deve permanecer íntegra após restart e nova emissão");
    assert_eq!(verified_after_restart.len(), 17);
    assert_eq!(
        verified_after_restart.last().unwrap().logical_clock,
        verified.last().unwrap().logical_clock + 1
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn correlated_audit_sink_io_failure_does_not_advance_clock_or_hash() {
    use arkhe_runtime::emergent_aggregator::{
        verify_correlated_audit_log, CorrelatedAuditSink, NdjsonCorrelatedAuditSink,
    };
    use std::collections::HashMap;

    let (mut cfg, gateway_key, _cog_key, _ver_keys, rt_key, _) = spawn_mesh(false, false).await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-audit-io-failure-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let audit_path = tmp_dir.join("correlated-audit.ndjson");
    cfg.correlated_audit_path = Some(audit_path.clone());

    let sink = Arc::new(NdjsonCorrelatedAuditSink::open(audit_path.clone()).unwrap());
    let coordinator = FederationCoordinator::try_new(cfg.clone())
        .unwrap()
        .with_audit_sink(Arc::clone(&sink) as Arc<dyn CorrelatedAuditSink>);

    let gate = test_gate();
    let store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: exec_calls.clone(),
    };
    let policy = PolicyBinding {
        policy_id: "fed-policy-v1".into(),
        version: 1,
        policy_digest: Digest32([0x55; 32]),
    };
    let telemetry_sk = test_telemetry_signing_key();
    let telemetry_vk = telemetry_sk.verifying_key();

    // 1. Primeiro registro bem-sucedido (logical_clock = 1).
    let mut intent1 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent1.request_identity = vec![0x11; 32];
    sign_work_intent(&mut intent1, &gateway_key);
    let tel1 = signed_host_telemetry(&intent1, &telemetry_sk);
    coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent1,
            &tel1,
            &telemetry_vk,
        )
        .await
        .expect("primeiro registro deve persistir com sucesso");

    // 2. Injeta falha de I/O no sink; a tentativa seguinte deve falhar fechado sem avançar clock nem hash.
    sink.set_unavailable(true);
    let mut intent2 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent2.request_identity = vec![0x22; 32];
    sign_work_intent(&mut intent2, &gateway_key);
    let tel2 = signed_host_telemetry(&intent2, &telemetry_sk);
    let io_err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent2,
            &tel2,
            &telemetry_vk,
        )
        .await
        .expect_err("sink indisponível deve falhar fechado em AuditSinkFailed");
    assert!(
        matches!(io_err, FederationError::AuditSinkFailed(_)),
        "esperado FederationError::AuditSinkFailed, obtido: {io_err:?}"
    );

    // 3. Restaura disponibilidade do sink; o próximo registro deve continuar em logical_clock = 2
    //    com prev_hash igual ao canonical_digest do registro 1.
    sink.set_unavailable(false);
    let mut intent3 = signed_intent(&gateway_key, PROTOCOL_VERSION);
    intent3.request_identity = vec![0x33; 32];
    sign_work_intent(&mut intent3, &gateway_key);
    let tel3 = signed_host_telemetry(&intent3, &telemetry_sk);
    coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            intent3,
            &tel3,
            &telemetry_vk,
        )
        .await
        .expect("registro após recuperação do sink deve persistir com sucesso");

    drop(coordinator);
    drop(sink);

    let mut trusted_keys = HashMap::new();
    trusted_keys.insert(cfg.instance_id.clone(), rt_key.verifying_key());
    let verified = verify_correlated_audit_log(&audit_path, &trusted_keys)
        .expect("cadeia BLAKE3 deve permanecer íntegra após falha transitória de I/O");
    assert_eq!(verified.len(), 2);
    assert_eq!(verified[0].logical_clock, 1);
    assert_eq!(
        verified[1].logical_clock, 2,
        "falha de I/O no sink não pode avançar logical_clock (esperado 2, obtido {})",
        verified[1].logical_clock
    );
    assert_eq!(verified[1].prev_hash, verified[0].canonical_digest);

    // Restart via try_new_production também deve validar e retomar com sucesso.
    let _resumed = FederationCoordinator::try_new_production(cfg, None)
        .expect("resume_chain_state deve aceitar log após recuperação de falha de I/O");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_emergent_aggregator_bounded_cardinality_and_in_place_check() {
    use arkhe_federation_proto::EffectVector;
    use arkhe_runtime::emergent_aggregator::{
        EmergentEffectAggregator, EmergentPolicyBudget, FleetEmergentEffectAggregator,
    };

    let aggregator = FleetEmergentEffectAggregator::new(EmergentPolicyBudget {
        max_risk_e6: 1_000,
        max_resource_e6: 1_000,
        max_blast_radius_bps: 5_000,
        max_clock_skew: 10,
        max_tracked_instances: 3,
    });

    // 1. Insere 5 instâncias distintas com relógios crescentes; a cardinalidade deve ficar limitada a 3 (FIFO).
    for (idx, clock) in [10u64, 20, 30, 40, 50].into_iter().enumerate() {
        let inst = format!("inst-{}", idx + 1);
        let verdict = aggregator
            .evaluate_and_reserve(EffectVector {
                instance_id: inst,
                region_id: "sa-east-1".into(),
                logical_clock: clock,
                risk_cost_e6: 100,
                resource_delta_e6: 100,
                blast_radius_bps: 100,
                intent_digest: vec![idx as u8; 32],
                ..EffectVector::default()
            })
            .await
            .expect("reserva dentro do orçamento deve ser avaliada");
        assert!(verdict.allowed);
        assert!(
            verdict.contributing_instances.len() <= 3,
            "contributing_instances excedeu max_tracked_instances=3: {:?}",
            verdict.contributing_instances
        );
    }

    // Verifica que apenas as 3 instâncias mais recentes permanecem rastreadas (FIFO).
    let update_verdict = aggregator
        .evaluate_and_reserve(EffectVector {
            instance_id: "inst-5".into(),
            region_id: "sa-east-1".into(),
            logical_clock: 51,
            risk_cost_e6: 50,
            resource_delta_e6: 50,
            blast_radius_bps: 50,
            intent_digest: vec![0x51; 32],
            ..EffectVector::default()
        })
        .await
        .expect("atualização de instância existente deve ser permitida");
    assert!(update_verdict.allowed);
    assert_eq!(
        update_verdict.contributing_instances,
        vec![
            "inst-3".to_string(),
            "inst-4".to_string(),
            "inst-5".to_string()
        ]
    );

    // 2. Evicção FIFO não pode perder a monotonicidade de max_observed_clock (51 - 1 = 50 > 10).
    let skew_err = aggregator
        .evaluate_and_reserve(EffectVector {
            instance_id: "inst-1".into(),
            region_id: "sa-east-1".into(),
            logical_clock: 1,
            risk_cost_e6: 10,
            resource_delta_e6: 10,
            blast_radius_bps: 10,
            intent_digest: vec![0x99; 32],
            ..EffectVector::default()
        })
        .await
        .expect_err("skew de relógio lógico após evicção deve continuar falhando fechado");
    assert!(
        skew_err.contains("logical clock skew exceeded"),
        "erro inesperado de skew: {skew_err}"
    );

    // 3. Checagem de orçamento in-place antes de mutar o conjunto: efeito rejeitado não contamina estado.
    let denied = aggregator
        .evaluate_and_reserve(EffectVector {
            instance_id: "inst-over-budget".into(),
            region_id: "sa-east-1".into(),
            logical_clock: 52,
            risk_cost_e6: 900,
            resource_delta_e6: 10,
            blast_radius_bps: 10,
            intent_digest: vec![0xaa; 32],
            ..EffectVector::default()
        })
        .await
        .expect("rejeição por orçamento deve retornar veredito allowed=false");
    assert!(!denied.allowed);
    assert!(denied
        .contributing_instances
        .contains(&"inst-over-budget".to_string()));

    let after_denied = aggregator
        .evaluate_and_reserve(EffectVector {
            instance_id: "inst-5".into(),
            region_id: "sa-east-1".into(),
            logical_clock: 52,
            risk_cost_e6: 10,
            resource_delta_e6: 10,
            blast_radius_bps: 10,
            intent_digest: vec![0xab; 32],
            ..EffectVector::default()
        })
        .await
        .expect("estado após rejeição deve permanecer intacto");
    assert!(after_denied.allowed);
    assert_eq!(
        after_denied.contributing_instances,
        vec![
            "inst-3".to_string(),
            "inst-4".to_string(),
            "inst-5".to_string()
        ]
    );

    // 4. Mínimo fail-closed = 1 quando max_tracked_instances = 0.
    let min_one = FleetEmergentEffectAggregator::new(EmergentPolicyBudget {
        max_tracked_instances: 0,
        ..EmergentPolicyBudget::default()
    });
    let _ = min_one
        .evaluate_and_reserve(EffectVector {
            instance_id: "only-a".into(),
            region_id: "sa-east-1".into(),
            logical_clock: 1,
            risk_cost_e6: 1,
            resource_delta_e6: 1,
            blast_radius_bps: 1,
            intent_digest: vec![1; 32],
            ..EffectVector::default()
        })
        .await
        .unwrap();
    let v_b = min_one
        .evaluate_and_reserve(EffectVector {
            instance_id: "only-b".into(),
            region_id: "sa-east-1".into(),
            logical_clock: 2,
            risk_cost_e6: 1,
            resource_delta_e6: 1,
            blast_radius_bps: 1,
            intent_digest: vec![2; 32],
            ..EffectVector::default()
        })
        .await
        .unwrap();
    assert_eq!(v_b.contributing_instances, vec!["only-b".to_string()]);
}
