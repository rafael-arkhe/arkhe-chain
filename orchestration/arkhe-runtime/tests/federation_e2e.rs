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
    work::WorkIntent as CoreWorkIntent,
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
    FormalVerificationServiceServer, LogicalClock, MtlsMaterials, PrepareVote, ProposeRequest,
    ProposeResponse, ProposeVerdictRequest, ProposeVerdictResponse, VectorClockEntry,
    VerifyProposalRequest, VerifyProposalResponse, WorkIntent, PROTOCOL_VERSION,
    REQUIRED_LEAN_KERNEL_MODE,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::AsyncCapabilityExecutor,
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
    };
    sign_work_intent(&mut intent, gateway_key);
    intent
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

    let outcome = coordinator
        .execute_federated_work(&gate, &store, &executor, &policy, intent)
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

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, "arkhe.federation.v0"),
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

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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
    let gate = test_gate();

    let outcome = coordinator_ok
        .execute_federated_work(&gate, &store_ok, &executor_ok, &policy, intent_ok)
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
    let err = coordinator_fail
        .execute_federated_work(
            &gate,
            &store_fail,
            &executor_fail,
            &policy,
            signed_intent(&gateway_key2, PROTOCOL_VERSION),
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
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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
    reject_flags[2].store(true, Ordering::SeqCst);
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
        )
        .await
        .expect("2-of-3 quorum must approve when 2 hubs agree and 1 diverges");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.attestations.len(), 2);

    // 2 divergent hubs (hub 1 & hub 2 reject), only 1 approves -> QUORUM_NOT_MET (fail-closed).
    reject_flags[1].store(true, Ordering::SeqCst);
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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
    let err = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    coord_a
        .execute_federated_work(&gate, &store, &executor, &policy, intent_a)
        .await
        .expect("first instance within fleet budget must succeed");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Instance B would push combined fleet risk to 1.8M > 1.5M -> blocked BEFORE Layer 5 execute!
    let err = coord_b
        .execute_federated_work(&gate, &store, &executor, &policy, intent_b)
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
        .execute_federated_work(&gate, &store, &executor, &policy, intent_c)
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

    coord_a
        .execute_federated_work(&gate, &store, &executor, &policy, intent_a)
        .await
        .expect("instance A must succeed");
    coord_b
        .execute_federated_work(&gate, &store, &executor, &policy, intent_b)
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

    let started = Instant::now();
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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
    let outcome2 = coordinator
        .execute_federated_work(&gate, &store, &executor, &policy, intent2)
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

    coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    let started = std::time::Instant::now();
    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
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

    let total_requests = 4u8;
    for req_idx in 0..total_requests {
        let mut intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
        intent.request_identity = vec![10u8 + req_idx; 32];
        sign_work_intent(&mut intent, &gateway_key);
        let outcome = coordinator
            .execute_federated_work(&gate, &store, &executor, &policy, intent)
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
