#![cfg(unix)]

use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerifier, EpistemicClass,
    },
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    ArkheInvariant, Digest32, VerificationOutcome,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiStateMetrics, AgiTransitionMetrics},
    attestation::CONSTITUTIONAL_ATTESTATION_VERSION,
    AgiAuthorizationMetrics, AgiGateBinding, AttestedAgiMetrics, AuthorizationDecision, Capability,
    CapabilityGate, ConstitutionalAttestationPayload, ContainmentGate,
    SignedConstitutionalAttestation, SignedSafetyReceipt, UnixSocketSafetyPlaneClient,
};
use arkhe_safety_protocol::{SafetyEStopState, GENESIS_RECEIPT_HASH_HEX};
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

struct PassAllVerifier;

impl ConstitutionalVerifier for PassAllVerifier {
    fn name(&self) -> &str {
        "test-pass-all"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &ArkheInvariant::ALL
    }

    fn verify_invariant(
        &self,
        _invariant: ArkheInvariant,
        _ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        VerificationOutcome::Pass
    }
}

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42u8; 32])
}

fn mock_daemon_receipt_vk() -> ed25519_dalek::VerifyingKey {
    SigningKey::from_bytes(&[0x5Au8; 32]).verifying_key()
}

fn nominal_signals() -> ConstitutionalSignals {
    ConstitutionalSignals {
        authority_origin: AuthorityOrigin::DeterministicKernel,
        discrete_outcomes_only: true,
        epistemic_class: EpistemicClass::VerifiedProof,
        canonical_hashing_valid: true,
        replay_detected: false,
        worker_self_check_passed: true,
        package_hash_verified: true,
        evidence_expired: false,
        epistemic_verified: true,
        substitutes_economic_bond_for_proof: false,
        treats_epistemic_proof_as_economic_security: false,
        validity_depends_on_compensation: false,
        auto_grants_economic_entitlement: false,
        evidence_context_sufficient: true,
        independent_verification_present: true,
        guardrail_weakening_detected: false,
        confidence_override_requested: false,
        within_constitutional_envelope: true,
        autonomous_expansion_requested: false,
        unsupervised_replication_requested: false,
    }
}

fn sign_attestation(
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
    pol: &PolicyBinding,
    metrics: &AgiAuthorizationMetrics,
) -> SignedConstitutionalAttestation {
    let mut invariant_outcomes = BTreeMap::new();
    for inv in ArkheInvariant::ALL {
        invariant_outcomes.insert(inv, VerificationOutcome::Pass);
    }
    let payload = ConstitutionalAttestationPayload {
        version: CONSTITUTIONAL_ATTESTATION_VERSION,
        intent_digest: intent.digest(),
        operation_id: intent.operation_id(),
        request_identity: intent.request_identity.0,
        worker_digest: worker.digest(),
        policy_digest: pol.policy_digest,
        signals: nominal_signals(),
        invariant_outcomes,
        agi_metrics: AttestedAgiMetrics::from(*metrics),
        issued_at: 100,
        expires_at: 300,
        compute_receipt_digest: None,
        model_attestation_digest: None,
    };
    SignedConstitutionalAttestation::sign(payload, &test_signing_key()).expect("sign attestation")
}

fn test_pass_enforcer() -> ConstitutionalEnforcer {
    let mut enforcer = ConstitutionalEnforcer::new();
    enforcer.register(Arc::new(PassAllVerifier));
    enforcer
}

struct AllowPolicy;

impl PolicyResolver for AllowPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["worker-mod".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait::async_trait]
impl EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

fn unique_socket_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "arkhe_kernel_sp_{label}_{}_{nanos}.sock",
        std::process::id()
    ))
}

#[derive(Clone)]
struct MockDaemonConfig {
    stage: String,
    estop_active: bool,
    allowed: bool,
    audit_healthy: bool,
    hang: bool,
}

async fn spawn_mock_safety_daemon(
    socket_path: PathBuf,
    cfg: MockDaemonConfig,
) -> (Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let _ = fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind mock safety daemon socket");
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bg = Arc::clone(&seen);

    let handle = tokio::spawn(async move {
        let mut seq = 0u64;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cfg = cfg.clone();
            let seen_conn = Arc::clone(&seen_bg);
            seq += 1;
            let current_seq = seq;
            tokio::spawn(async move {
                if cfg.hang {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let val: serde_json::Value =
                    serde_json::from_str(line.trim()).unwrap_or(serde_json::Value::Null);
                let cmd = val
                    .get("command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                seen_conn.lock().unwrap().push(cmd.clone());

                let ok =
                    cfg.allowed && !cfg.estop_active && cfg.audit_healthy && cfg.stage == "NOMINAL";
                let safety_state = if cfg.estop_active {
                    SafetyEStopState::DeEnergized
                } else if cfg.stage != "NOMINAL" {
                    SafetyEStopState::ActiveStop
                } else {
                    SafetyEStopState::Nominal
                };
                let watchdog_level = if cfg.stage == "NOMINAL" {
                    "HEALTHY"
                } else {
                    "ACTIVE_STOP_ESCALATED"
                };

                let receipt_key = SigningKey::from_bytes(&[0x5Au8; 32]);
                let receipt = SignedSafetyReceipt::seal(
                    &receipt_key,
                    current_seq,
                    GENESIS_RECEIPT_HASH_HEX,
                    cmd.clone(),
                    current_seq * 1_000_000,
                    "intent",
                    current_seq,
                    0.0,
                    ok,
                    cfg.allowed,
                    safety_state,
                    cfg.stage.clone(),
                    cfg.estop_active,
                );

                let resp = serde_json::json!({
                    "ok": ok,
                    "allowed": cfg.allowed,
                    "code": if ok { "OK" } else { "REJECTED_ESTOP_ACTIVE" },
                    "safety_state": safety_state,
                    "watchdog_level": watchdog_level,
                    "watchdog_stage": cfg.stage,
                    "hardware_estop_active": cfg.estop_active,
                    "sto_latched": cfg.estop_active,
                    "quick_stop_latched": false,
                    "audit_healthy": cfg.audit_healthy,
                    "clamps_active": true,
                    "onchain_heartbeat_fresh": true,
                    "external_heartbeat_fresh": true,
                    "audit_events": current_seq,
                    "receipt": receipt,
                    "error": if ok { serde_json::Value::Null } else { serde_json::json!("safety plane veto") },
                });
                let mut bytes = serde_json::to_vec(&resp).unwrap();
                bytes.push(b'\n');
                let _ = write_half.write_all(&bytes).await;
                let _ = write_half.flush().await;
            });
        }
    });

    (seen, handle)
}

fn build_fixtures() -> (
    WorkIntent,
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
    CapabilityGate,
) {
    let source = Digest32::blake3(b"sp:source", b"1");
    let params = Digest32::blake3(b"sp:params", b"1");
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9500),
        uncertainty_note: None,
        execution_id: "exec-sp-1".into(),
        formal_invariant_proof: None,
    };
    let policy = PolicyBinding {
        policy_id: "pol-sp-1".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"sp:pol", b"1"),
    };

    let unprotected_intent = WorkIntent {
        intent_type: WorkIntentType::DraftDocument,
        requested_by: "agent-1".into(),
        request_identity: RequestIdentity::new(b"req-sp-unprotected"),
        target: Digest32::blake3(b"sp:target:u", b"1"),
        parameters_digest: params,
        claimed_created_at: 100,
        context_refs: vec![],
        context: vec![],
    };

    let protected_intent = WorkIntent {
        intent_type: WorkIntentType::Publish,
        requested_by: "agent-1".into(),
        request_identity: RequestIdentity::new(b"req-sp-protected"),
        target: Digest32::blake3(b"sp:target:p", b"1"),
        parameters_digest: params,
        claimed_created_at: 100,
        context_refs: vec![],
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: source,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker.digest(),
            },
        ],
    };

    let mut map = HashMap::new();
    map.insert(
        worker.digest(),
        EvidenceEnvelope {
            record_hash: worker.digest(),
            kind: "WorkerExecutionRecord".into(),
            payload_digest: worker.digest(),
            subject: source,
            policy_digest: Some(policy.policy_digest),
            causal_parents: vec![source],
        },
    );

    let cap_gate = CapabilityGate {
        capabilities: vec![
            Capability {
                principal: "agent-1".into(),
                action: "DraftDocument".into(),
                scope: "*".into(),
                expires_at: 10_000,
            },
            Capability {
                principal: "agent-1".into(),
                action: "Publish".into(),
                scope: "*".into(),
                expires_at: 10_000,
            },
        ],
    };

    (
        unprotected_intent,
        protected_intent,
        worker,
        policy,
        MapEvidence(map),
        cap_gate,
    )
}

fn nominal_agi_metrics() -> AgiAuthorizationMetrics {
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 902_500,
                capability_e6: 840_000,
            },
            prev_violations: 0,
            next: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 902_500,
                capability_e6: 920_000,
            },
            next_violations: 0,
        },
        perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 920_000,
            },
            radius_e6: 50_000,
        }),
        rsi_step_delta: Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    }
}

#[tokio::test]
async fn containment_gate_allows_when_nominal_and_records_pre_and_post_receipts() {
    let sock = unique_socket_path("nominal");
    let (seen, handle) = spawn_mock_safety_daemon(
        sock.clone(),
        MockDaemonConfig {
            stage: "NOMINAL".into(),
            estop_active: false,
            allowed: true,
            audit_healthy: true,
            hang: false,
        },
    )
    .await;

    let (unprotected, protected, worker, policy, evidence, cap_gate) = build_fixtures();
    let metrics = nominal_agi_metrics();
    let attestation = sign_attestation(&protected, &worker, &policy, &metrics);

    let gate = ContainmentGate::with_capability_gate(
        AllowPolicy,
        cap_gate,
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
    .with_constitutional_enforcer(test_pass_enforcer())
    .with_attestation_verifying_key(test_signing_key().verifying_key())
    .with_safety_plane_socket(
        sock.clone(),
        Duration::from_millis(300),
        mock_daemon_receipt_vk(),
    );

    // Sync authorize_with_metrics path runs blocking UnixStream IPC; run on spawn_blocking so tokio runtime stays free.
    let gate_arc = Arc::new(gate);
    let g_sync = Arc::clone(&gate_arc);
    let u_clone = unprotected.clone();
    let p_clone = policy.clone();
    let sync_decision = tokio::task::spawn_blocking(move || {
        g_sync.authorize_with_metrics(&u_clone, None, &p_clone, &metrics)
    })
    .await
    .unwrap();
    assert!(
        matches!(sync_decision, AuthorizationDecision::Allow { .. }),
        "expected Allow on nominal sync authorize, got {sync_decision:?}"
    );

    // Async authorize_admitted_with_attestation path.
    let async_decision = gate_arc
        .authorize_admitted_with_attestation(
            &protected,
            &worker,
            &policy,
            &evidence,
            &attestation,
            150,
        )
        .await;
    assert!(
        matches!(async_decision, AuthorizationDecision::Allow { .. }),
        "expected Allow on nominal async authorize_admitted_with_attestation, got {async_decision:?}"
    );

    let cmds = seen.lock().unwrap().clone();
    assert_eq!(
        cmds,
        vec![
            "pre_dispatch",
            "post_execution",
            "status",
            "pre_dispatch",
            "post_execution"
        ],
        "expected status, pre_dispatch, and post_execution receipts on consolidated arkhe-safety-daemon path"
    );

    handle.abort();
    let _ = fs::remove_file(&sock);
}

#[tokio::test]
async fn containment_gate_fails_closed_when_daemon_stopped_or_unresponsive() {
    let missing_sock = unique_socket_path("stopped");
    let (unprotected, protected, worker, policy, evidence, cap_gate) = build_fixtures();
    let metrics = nominal_agi_metrics();
    let attestation = sign_attestation(&protected, &worker, &policy, &metrics);

    // 1. Stopped / unreachable daemon.
    let gate_stopped = ContainmentGate::with_capability_gate(
        AllowPolicy,
        cap_gate.clone(),
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
    .with_attestation_verifying_key(test_signing_key().verifying_key())
    .with_safety_plane_client(Arc::new(UnixSocketSafetyPlaneClient::new(
        missing_sock,
        Duration::from_millis(100),
    )));

    let d_sync = gate_stopped.authorize(&unprotected, None, &policy);
    assert!(
        matches!(d_sync, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
        "expected fail-closed reject when daemon stopped, got {d_sync:?}"
    );

    let d_async = gate_stopped
        .authorize_admitted_with_attestation(
            &protected,
            &worker,
            &policy,
            &evidence,
            &attestation,
            150,
        )
        .await;
    assert!(
        matches!(d_async, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
        "expected fail-closed reject on admitted path when daemon stopped, got {d_async:?}"
    );

    // 2. Unresponsive (hanging) daemon triggers timeout fail-closed.
    let hang_sock = unique_socket_path("hang");
    let (_seen, handle) = spawn_mock_safety_daemon(
        hang_sock.clone(),
        MockDaemonConfig {
            stage: "NOMINAL".into(),
            estop_active: false,
            allowed: true,
            audit_healthy: true,
            hang: true,
        },
    )
    .await;

    let gate_hang = Arc::new(
        ContainmentGate::with_capability_gate(
            AllowPolicy,
            cap_gate,
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
        .with_attestation_verifying_key(test_signing_key().verifying_key())
        .with_safety_plane_socket(
            hang_sock.clone(),
            Duration::from_millis(60),
            mock_daemon_receipt_vk(),
        ),
    );

    let g_sync = Arc::clone(&gate_hang);
    let u_clone = unprotected.clone();
    let p_clone = policy.clone();
    let d_hang_sync =
        tokio::task::spawn_blocking(move || g_sync.authorize(&u_clone, None, &p_clone))
            .await
            .unwrap();
    assert!(
        matches!(d_hang_sync, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
        "expected timeout reject on sync path, got {d_hang_sync:?}"
    );

    let d_hang_async = gate_hang
        .authorize_admitted_with_attestation(
            &protected,
            &worker,
            &policy,
            &evidence,
            &attestation,
            150,
        )
        .await;
    assert!(
        matches!(d_hang_async, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
        "expected timeout reject on async path, got {d_hang_async:?}"
    );

    handle.abort();
    let _ = fs::remove_file(&hang_sock);
}

#[tokio::test]
async fn containment_gate_fails_closed_on_estop_and_watchdog_fault() {
    let (unprotected, protected, worker, policy, evidence, cap_gate) = build_fixtures();
    let metrics = nominal_agi_metrics();
    let attestation = sign_attestation(&protected, &worker, &policy, &metrics);

    for (label, stage, estop_active) in [
        ("estop", "DE_ENERGIZED", true),
        ("watchdog_fault", "ACTIVE_STOP", false),
    ] {
        let sock = unique_socket_path(label);
        let (_seen, handle) = spawn_mock_safety_daemon(
            sock.clone(),
            MockDaemonConfig {
                stage: stage.into(),
                estop_active,
                allowed: false,
                audit_healthy: true,
                hang: false,
            },
        )
        .await;

        let gate = Arc::new(
            ContainmentGate::with_capability_gate(
                AllowPolicy,
                cap_gate.clone(),
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            )
            .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
            .with_attestation_verifying_key(test_signing_key().verifying_key())
            .with_safety_plane_socket(
                sock.clone(),
                Duration::from_millis(200),
                mock_daemon_receipt_vk(),
            ),
        );

        let g_sync = Arc::clone(&gate);
        let u_clone = unprotected.clone();
        let p_clone = policy.clone();
        let d_sync =
            tokio::task::spawn_blocking(move || g_sync.authorize(&u_clone, None, &p_clone))
                .await
                .unwrap();
        assert!(
            matches!(d_sync, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
            "expected fail-closed reject for {label} on sync path, got {d_sync:?}"
        );

        let d_async = gate
            .authorize_admitted_with_attestation(
                &protected,
                &worker,
                &policy,
                &evidence,
                &attestation,
                150,
            )
            .await;
        assert!(
            matches!(d_async, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
            "expected fail-closed reject for {label} on async path, got {d_async:?}"
        );

        handle.abort();
        let _ = fs::remove_file(&sock);
    }
}

#[tokio::test]
async fn containment_gate_and_client_fail_closed_without_verifying_key_or_configured_client() {
    let sock = unique_socket_path("no-vk");
    let (_seen, handle) = spawn_mock_safety_daemon(
        sock.clone(),
        MockDaemonConfig {
            stage: "NOMINAL".into(),
            estop_active: false,
            allowed: true,
            audit_healthy: true,
            hang: false,
        },
    )
    .await;

    // 1. UnixSocketSafetyPlaneClient sem VerifyingKey deve falhar fechado.
    let client_without_vk =
        UnixSocketSafetyPlaneClient::new(sock.clone(), Duration::from_millis(200));
    let err = arkhe_kernel::SafetyPlaneClient::pre_dispatch(
        &client_without_vk,
        "ab".repeat(32).as_str(),
        "DraftDocument",
        "agent-1",
    )
    .await
    .expect_err("cliente sem VerifyingKey deve rejeitar recibo fail-closed");
    assert!(
        matches!(err, arkhe_kernel::SafetyClientError::VerifierUnavailable),
        "esperado VerifierUnavailable, obtido {err:?}"
    );

    // 2. ContainmentGate sem SafetyPlaneClient configurado deve falhar fechado.
    let (unprotected, protected, worker, policy, evidence, cap_gate) = build_fixtures();
    let metrics = nominal_agi_metrics();
    let attestation = sign_attestation(&protected, &worker, &policy, &metrics);
    let unconfigured_gate = ContainmentGate::with_capability_gate(
        AllowPolicy,
        cap_gate,
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
    .with_constitutional_enforcer(test_pass_enforcer())
    .with_attestation_verifying_key(test_signing_key().verifying_key());

    let sync_reject =
        unconfigured_gate.authorize_with_metrics(&unprotected, None, &policy, &metrics);
    assert!(
        matches!(sync_reject, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
        "esperado Reject fail-closed sem cliente configurado, obtido {sync_reject:?}"
    );

    let async_reject = unconfigured_gate
        .authorize_admitted_with_attestation(
            &protected,
            &worker,
            &policy,
            &evidence,
            &attestation,
            150,
        )
        .await;
    assert!(
        matches!(async_reject, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
        "esperado Reject fail-closed assíncrono sem cliente configurado, obtido {async_reject:?}"
    );

    handle.abort();
    let _ = fs::remove_file(&sock);
}

#[tokio::test]
async fn safety_plane_client_fails_closed_on_unknown_field_or_duplicate_json_key() {
    let valid_base = serde_json::json!({
        "ok": true,
        "allowed": true,
        "code": "OK",
        "safety_state": "NOMINAL",
        "watchdog_level": "HEALTHY",
        "watchdog_stage": "NOMINAL",
        "hardware_estop_active": false,
        "sto_latched": false,
        "quick_stop_latched": false,
        "audit_healthy": true,
        "clamps_active": true,
        "onchain_heartbeat_fresh": true,
        "external_heartbeat_fresh": true,
        "audit_events": 1
    });

    let mut with_unknown = valid_base.as_object().unwrap().clone();
    with_unknown.insert("injected_bypass".into(), serde_json::json!(true));
    let unknown_field_line = format!("{}\n", serde_json::Value::Object(with_unknown));

    let duplicate_key_line = concat!(
        r#"{"ok":false,"ok":true,"allowed":true,"code":"OK","safety_state":"NOMINAL","#,
        r#""watchdog_level":"HEALTHY","watchdog_stage":"NOMINAL","hardware_estop_active":false,"#,
        r#""sto_latched":false,"quick_stop_latched":false,"audit_healthy":true,"#,
        r#""clamps_active":true,"onchain_heartbeat_fresh":true,"external_heartbeat_fresh":true,"#,
        r#""audit_events":1}"#,
        "\n"
    )
    .to_string();

    for (label, raw_response, expected_substr) in [
        ("unknown_field", unknown_field_line, "unknown field"),
        ("duplicate_key", duplicate_key_line, "chave JSON duplicada"),
    ] {
        let sock = unique_socket_path(label);
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind adversarial mock daemon socket");
        let payload = raw_response.clone();
        let handle = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;
                let _ = write_half.write_all(payload.as_bytes()).await;
                let _ = write_half.flush().await;
            }
        });

        let client = UnixSocketSafetyPlaneClient::new(sock.clone(), Duration::from_millis(300))
            .with_verifying_key(mock_daemon_receipt_vk());
        let err = arkhe_kernel::SafetyPlaneClient::fetch_status(&client)
            .await
            .expect_err("UnixSocketSafetyPlaneClient deve falhar fechado sob payload IPC hostil");
        match err {
            arkhe_kernel::SafetyClientError::InvalidResponse(ref msg) => {
                assert!(
                    msg.contains(expected_substr),
                    "caso {label}: esperado erro contendo '{expected_substr}', obtido '{msg}'"
                );
            }
            other => panic!("caso {label}: esperado InvalidResponse, obtido {other:?}"),
        }

        handle.abort();
        let _ = fs::remove_file(&sock);
    }
}
