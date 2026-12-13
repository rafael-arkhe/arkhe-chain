//! Testes de integração entre `arkhe-runtime`, `arkhe-kernel` e `arkhe-safety-daemon`
//! validando delegação de `arkhe-gate` via socket Unix (`SO_PEERCRED`) em modo fail-closed.

use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    kill_switch_model::REJECTED_AUTHORITY_VIOLATION, AuthorizationDecision, ContainmentGate,
    UnixSocketCapabilityChecker,
};
use arkhe_runtime::Runtime;
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    ipc::{serve_unix_socket, CapabilitySpec, SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct AllowProtectedPolicy;

impl PolicyResolver for AllowProtectedPolicy {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["arkhe-cognition".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

struct InMemoryEvidence {
    records: HashMap<Digest32, EvidenceEnvelope>,
}

#[async_trait::async_trait]
impl EvidenceReader for InMemoryEvidence {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.records.get(&record_hash).cloned())
    }
}

fn current_uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next() {
                    return eff.parse::<u32>().expect("parse effective uid");
                }
            }
        }
        panic!("effective UID not found");
    }
    #[cfg(not(target_os = "linux"))]
    {
        1000
    }
}

fn fixture(
    principal: &str,
    intent_type: WorkIntentType,
    policy_id: &str,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    InMemoryEvidence,
) {
    let source = Digest32::blake3(b"TEST:SOURCE\0", b"source-report");
    let params = Digest32::blake3(b"TEST:PARAMS\0", b"params");
    let worker = WorkerExecutionRecord {
        module_id: "arkhe-cognition".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        operation: Some(CognitiveOperation::Analyze),
        classification: None,
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: "exec-safety-ipc-1".into(),
    };
    let worker_hash = worker.digest();
    let intent = WorkIntent {
        requested_by: principal.into(),
        intent_type,
        target: Digest32::blake3(b"TEST:TARGET\0", b"target"),
        parameters_digest: params,
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: source,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker_hash,
            },
        ],
        context_refs: vec![source, worker_hash],
        request_identity: RequestIdentity::new(b"req-safety-ipc-1"),
        claimed_created_at: 1_700_000_000,
    };
    let policy = PolicyBinding {
        policy_id: policy_id.into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:POLICY\0", policy_id.as_bytes()),
    };
    let mut records = HashMap::new();
    records.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: worker_hash,
            policy_digest: Some(policy.policy_digest),
            causal_parents: vec![source],
        },
    );
    (intent, worker, policy, InMemoryEvidence { records })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix epoch")
        .as_secs()
}

#[tokio::test]
async fn runtime_authorizes_protected_intent_when_safety_daemon_grants_capability() {
    let uid = current_uid();
    let clock = Arc::new(SystemMonotonicClock::new());
    let engine = Arc::new(SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![],
            limits: HashMap::new(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![CapabilitySpec {
                principal: "svc-runtime".into(),
                action: "Publish".into(),
                scope: "prod-policy".into(),
                expires_at: now_unix_secs() + 3_600,
            }],
        },
        clock,
    ));

    let sock = PathBuf::from(format!(
        "/tmp/arkhe-runtime-ipc-allow-{}.sock",
        std::process::id()
    ));
    let server = serve_unix_socket(&sock, engine)
        .await
        .expect("serve_unix_socket");

    let sk = ed25519_dalek::SigningKey::from_bytes(&[55u8; 32]);
    let checker = Arc::new(UnixSocketCapabilityChecker::new(
        sock.clone(),
        Duration::from_millis(500),
    ));
    let runtime = Runtime {
        gate: ContainmentGate::new(AllowProtectedPolicy)
            .with_capability_checker(checker)
            .with_telemetry_verifying_key(sk.verifying_key()),
    };

    let (intent, worker, policy, evidence) =
        fixture("svc-runtime", WorkIntentType::Publish, "prod-policy");

    let attestation = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(10_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            }),
            issued_at: intent.claimed_created_at,
        },
        &sk,
    )
    .unwrap();
    let decision = runtime
        .authorize_protected_work_with_attestation(
            &evidence,
            &intent,
            &worker,
            &policy,
            None,
            None,
            0,
            &attestation,
        )
        .await;
    assert!(
        matches!(decision, AuthorizationDecision::Allow { .. }),
        "expected Allow when safety daemon grants valid capability, got {decision:?}"
    );

    // Ação sem capacidade concedida -> rejeitada pelo daemon.
    let (denied_intent, denied_worker, denied_policy, denied_evidence) = fixture(
        "svc-runtime",
        WorkIntentType::ReleaseSoftware,
        "prod-policy",
    );
    let denied_attestation = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: denied_intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            issued_at: denied_intent.claimed_created_at,
        },
        &sk,
    )
    .unwrap();
    let denied = runtime
        .authorize_protected_work_with_attestation(
            &denied_evidence,
            &denied_intent,
            &denied_worker,
            &denied_policy,
            None,
            None,
            0,
            &denied_attestation,
        )
        .await;
    assert!(
        matches!(denied, AuthorizationDecision::Reject { .. }),
        "expected Reject when daemon denies capability, got {denied:?}"
    );

    // disable_safety sempre retorna REJECTED_AUTHORITY_VIOLATION.
    assert_eq!(
        runtime.gate.disable_safety("attempt"),
        Err(REJECTED_AUTHORITY_VIOLATION)
    );

    server.abort();
    let _ = std::fs::remove_file(&sock);
}

#[tokio::test]
async fn runtime_fails_closed_when_safety_daemon_is_unavailable_or_unconfigured() {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[56u8; 32]);
    let (intent, worker, policy, evidence) =
        fixture("svc-runtime", WorkIntentType::Publish, "prod-policy");

    // 1. Socket ausente / daemon offline -> Reject fail-closed.
    let missing_sock = PathBuf::from(format!(
        "/tmp/arkhe-runtime-ipc-missing-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&missing_sock);
    let offline_runtime = Runtime {
        gate: ContainmentGate::new(AllowProtectedPolicy)
            .with_capability_checker(Arc::new(UnixSocketCapabilityChecker::new(
                missing_sock,
                Duration::from_millis(200),
            )))
            .with_telemetry_verifying_key(sk.verifying_key()),
    };
    let attestation = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(10_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            }),
            issued_at: intent.claimed_created_at,
        },
        &sk,
    )
    .unwrap();
    let offline_decision = offline_runtime
        .authorize_protected_work_with_attestation(
            &evidence,
            &intent,
            &worker,
            &policy,
            None,
            None,
            0,
            &attestation,
        )
        .await;
    assert!(
        matches!(offline_decision, AuthorizationDecision::Reject { .. }),
        "expected fail-closed Reject when daemon is offline, got {offline_decision:?}"
    );

    // 2. Cliente sem socket configurado -> Reject fail-closed.
    let unconfigured_runtime = Runtime {
        gate: ContainmentGate::new(AllowProtectedPolicy)
            .with_capability_checker(Arc::new(UnixSocketCapabilityChecker::unconfigured()))
            .with_telemetry_verifying_key(sk.verifying_key()),
    };
    let unconfigured_decision = unconfigured_runtime
        .authorize_protected_work_with_attestation(
            &evidence,
            &intent,
            &worker,
            &policy,
            None,
            None,
            0,
            &attestation,
        )
        .await;
    assert!(
        matches!(unconfigured_decision, AuthorizationDecision::Reject { .. }),
        "expected fail-closed Reject when socket is unconfigured, got {unconfigured_decision:?}"
    );
}
