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
    ensure_protocol_version, sign_anchor_response, sign_proposal, sign_verdict, sign_work_intent,
    validate_request_peer_identity, verify_evidence, verify_proposal, verify_receipt,
    verify_work_intent, AgiVerdictCode, AnchorReceiptRequest, AnchorReceiptResponse,
    CognitionService, CognitionServiceServer, CognitiveProposal, EvidenceAnchorService,
    EvidenceAnchorServiceServer, FormalVerdict, FormalVerificationService,
    FormalVerificationServiceServer, MtlsMaterials, ProposeRequest, ProposeResponse,
    VerifyProposalRequest, VerifyProposalResponse, WorkIntent, PROTOCOL_VERSION,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{broker::AsyncCapabilityExecutor, ContainmentGate};
use arkhe_runtime::federation::{
    EvidenceAnchorEndpoint, FederationConfig, FederationCoordinator, FederationError,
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
        let mut proposal = CognitiveProposal {
            protocol_version: PROTOCOL_VERSION.into(),
            proposal_id: "prop-e2e-1".into(),
            intent_digest: intent_digest.to_vec(),
            plan_steps: vec!["Analyze intent.".into(), "Verify safety.".into()],
            proposed_output: "safe plan".into(),
            output_digest: Digest32::blake3(b"TEST:OUT\0", b"safe plan").0.to_vec(),
            safety_e6,
            utility_e6: 860_000,
            capability_e6: 550_000,
            confidence_bps: 9100,
            model_id: "arkhe-agi/test".into(),
            created_at_unix: 1_735_000_001,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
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
    signing_key: SigningKey,
    trusted_gateway: VerifyingKey,
    trusted_cognition: VerifyingKey,
    allowed_peers: Vec<String>,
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

        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict_id: "verd-e2e-1".into(),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: code,
            approved,
            kernel_scale: 1_000_000,
            kernel_mode: "lean4-constitutional-evaluator".into(),
            reason: reason.into(),
            evaluated_at_unix: 1_735_000_002,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_verdict(&mut verdict, &self.signing_key);
        Ok(Response::new(VerifyProposalResponse {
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
    };
    sign_work_intent(&mut intent, gateway_key);
    intent
}

async fn spawn_mesh(
    tamper_sig: bool,
    unsafe_metrics: bool,
) -> (
    FederationConfig,
    SigningKey,
    SigningKey,
    SigningKey,
    SigningKey,
    SocketAddr,
) {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[21u8; 32]);
    let cog_key = SigningKey::from_bytes(&[22u8; 32]);
    let ver_key = SigningKey::from_bytes(&[23u8; 32]);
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

    let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr = ver_listener.local_addr().unwrap();
    let ver_svc = MockVerifierServer {
        signing_key: ver_key.clone(),
        trusted_gateway: gateway_key.verifying_key(),
        trusted_cognition: cog_key.verifying_key(),
        allowed_peers: vec!["runtime.arkhe.local".into()],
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

    let cfg = FederationConfig {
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
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls,
        tenant_id: "tenant-e2e".into(),
        rpc_timeout: Duration::from_secs(3),
    };
    (cfg, gateway_key, cog_key, ver_key, rt_key, cog_addr)
}

#[tokio::test]
async fn e2e_five_layers_mtls_and_verify_core_receipt() {
    let (cfg, gateway_key, cog_key, ver_key, rt_key, _) = spawn_mesh(false, false).await;
    let coordinator = FederationCoordinator::new(cfg);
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

    let outcome = coordinator
        .execute_federated_work(
            &gate,
            &store,
            &executor,
            &policy,
            signed_intent(&gateway_key, PROTOCOL_VERSION),
        )
        .await
        .expect("5-layer mTLS journey must succeed");

    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert!(outcome.evidence_anchor_digest.is_some());
    assert_eq!(store.kinds(), vec!["work-authorization"]);

    // Independent offline verification via arkhe-verify-core.
    let trust = FederatedTrustAnchor {
        gateway_key: gateway_key.verifying_key(),
        cognition_key: cog_key.verifying_key(),
        verifier_key: ver_key.verifying_key(),
        runtime_key: rt_key.verifying_key(),
        expected_policy_digest: policy.policy_digest.0,
    };
    let verified = verify_federated_execution_receipt(&outcome.bundle, &trust).unwrap();
    assert_eq!(verified, outcome.verified);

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
async fn federation_coordinator_enqueues_fenced_job_in_async_daemon_mode() {
    use arkhe_kernel::{
        kill_switch_model::EStopState,
        safety_client::{
            PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError,
            SafetyPlaneClient, SafetyPlaneStatus, SignedSafetyReceipt,
        },
        CapabilityChecker,
    };
    use arkhe_runtime::control_plane::{
        BrokerDispatchEnqueue, DispatchStatusView, EnqueuedDispatch, FencedDispatchJob,
    };

    struct TestNominalSafetyPlane {
        signing_key: SigningKey,
    }

    impl TestNominalSafetyPlane {
        fn new() -> Self {
            Self {
                signing_key: SigningKey::from_bytes(&[0x71; 32]),
            }
        }

        fn seal(&self, phase: &str, subject: &str) -> SignedSafetyReceipt {
            SignedSafetyReceipt::seal(
                &self.signing_key,
                1,
                "0".repeat(64).as_str(),
                phase,
                1_000,
                subject,
                1,
                0.0,
                true,
                true,
                arkhe_kernel::to_protocol_estop_state(EStopState::Nominal),
                "NOMINAL",
                false,
            )
        }
    }

    #[async_trait::async_trait]
    impl CapabilityChecker for TestNominalSafetyPlane {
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
    impl SafetyPlaneClient for TestNominalSafetyPlane {
        async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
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
            Ok(PreDispatchClampResult {
                ok: true,
                code: "OK".into(),
                safety_state: EStopState::Nominal,
                watchdog_level: "HEALTHY".into(),
                watchdog_stage: Some("NOMINAL".into()),
                hardware_estop_active: false,
                applied_torque_nm: cmd.torque_nm,
                released_to_wbc: true,
                pre_token_clamp_applied: false,
                receipt: Some(self.seal("pre_dispatch", &cmd.joint_id)),
            })
        }

        fn verify_signed_receipt(
            &self,
            _receipt: &SignedSafetyReceipt,
        ) -> Result<(), SafetyClientError> {
            Ok(())
        }

        async fn pre_dispatch(
            &self,
            intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<SignedSafetyReceipt, SafetyClientError> {
            Ok(self.seal("pre_dispatch", &format!("{action}:{intent_digest}")))
        }

        async fn record_post_execution(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            _outcome: &str,
        ) -> Result<SignedSafetyReceipt, SafetyClientError> {
            Ok(self.seal(
                "post_execution",
                &format!("{intent_digest}:{authorization_ref}"),
            ))
        }

        fn pre_dispatch_blocking(
            &self,
            intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<SignedSafetyReceipt, SafetyClientError> {
            Ok(self.seal("pre_dispatch", &format!("{action}:{intent_digest}")))
        }

        fn record_post_execution_blocking(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            _outcome: &str,
        ) -> Result<SignedSafetyReceipt, SafetyClientError> {
            Ok(self.seal(
                "post_execution",
                &format!("{intent_digest}:{authorization_ref}"),
            ))
        }
    }

    #[derive(Default)]
    struct SpyBrokerQueue {
        jobs: Mutex<Vec<FencedDispatchJob>>,
    }

    #[async_trait::async_trait]
    impl BrokerDispatchEnqueue for SpyBrokerQueue {
        async fn enqueue(&self, job: &FencedDispatchJob) -> Result<EnqueuedDispatch, String> {
            self.jobs.lock().unwrap().push(job.clone());
            Ok(EnqueuedDispatch {
                operation_id: job.operation_id.to_hex(),
                state: "ENQUEUED".into(),
                fence: 1,
                authorization_ref: job.authorization_ref.to_hex(),
                admission_digest: job.admission_digest.to_hex(),
            })
        }

        async fn status(
            &self,
            _requested_by: &str,
            _operation_id: Digest32,
        ) -> Result<Option<DispatchStatusView>, String> {
            Ok(None)
        }
    }

    let (cfg, gateway_key, _, _, _, _) = spawn_mesh(false, false).await;
    let coordinator = FederationCoordinator::new(cfg);
    let intent = signed_intent(&gateway_key, PROTOCOL_VERSION);
    let target_hex = hex::encode(&intent.target_digest);
    let capability_gate = arkhe_kernel::CapabilityGate {
        capabilities: vec![arkhe_gate::Capability {
            principal: intent.requested_by.clone(),
            action: intent.intent_type.clone(),
            scope: target_hex,
            expires_at: u64::MAX / 2,
        }],
    };
    let gate = ContainmentGate::with_capability_gate(
        AllowAllPolicy,
        capability_gate,
        EStopState::Nominal,
    )
    .with_safety_plane_client(Arc::new(TestNominalSafetyPlane::new()));
    let store = InMemoryEvidenceStore::default();
    let queue = SpyBrokerQueue::default();
    let policy = PolicyBinding {
        policy_id: "fed-policy-async-v1".into(),
        version: 1,
        policy_digest: Digest32([0x66; 32]),
    };

    let outcome = coordinator
        .enqueue_federated_work(&gate, &store, &queue, "tenant-e2e", &policy, intent)
        .await
        .expect("5-layer mTLS async enqueue must succeed");

    assert_eq!(outcome.state, "ENQUEUED");
    assert_eq!(outcome.fence, 1);
    assert_eq!(store.kinds(), vec!["work-authorization"]);

    let jobs = queue.jobs.lock().unwrap();
    assert_eq!(jobs.len(), 1, "must enqueue exactly one FencedDispatchJob");
    assert_eq!(jobs[0].tenant_id, "tenant-e2e");
    assert_eq!(jobs[0].operation_id.to_hex(), outcome.operation_id);
    assert_eq!(jobs[0].policy_digest, policy.policy_digest);
    assert_eq!(jobs[0].admission_digest.to_hex(), outcome.admission_digest);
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
    cfg.cognition_url = format!("https://{dead_port}");

    let coordinator = FederationCoordinator::new(cfg);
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
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    cfg.verifier_url = format!("https://{dead_port}");

    let coordinator = FederationCoordinator::new(cfg);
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
    let coordinator = FederationCoordinator::new(cfg);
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
    let coordinator = FederationCoordinator::new(cfg);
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
    let coordinator = FederationCoordinator::new(cfg);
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

/// Spawns the real compiled server binaries from `rafael-arkhe/arkhe`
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
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key.clone(),
        mtls: rt_tls,
        tenant_id: "tenant-cross-repo".into(),
        rpc_timeout: Duration::from_secs(5),
    };

    let coordinator = FederationCoordinator::new(cfg);
    let gate = ContainmentGate::new(AllowAllPolicy);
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
        verifier_key: ver_key.verifying_key(),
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
