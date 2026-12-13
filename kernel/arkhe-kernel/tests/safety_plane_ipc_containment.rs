#![cfg(unix)]

use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    AgiAuthorizationMetrics, AgiGateBinding, AuthorizationDecision, Capability, CapabilityGate,
    ContainmentGate, SafetyPlaneIpcClient,
};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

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

                let ok = if cmd == "post_execution" {
                    cfg.audit_healthy
                } else {
                    cfg.allowed && !cfg.estop_active && cfg.audit_healthy && cfg.stage == "NOMINAL"
                };

                let resp = serde_json::json!({
                    "ok": ok,
                    "allowed": cfg.allowed,
                    "stage": cfg.stage,
                    "estop_active": cfg.estop_active,
                    "audit_healthy": cfg.audit_healthy,
                    "reason": if ok { serde_json::Value::Null } else { serde_json::json!("safety plane veto") },
                    "receipt": {
                        "seq": current_seq,
                        "entry_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                        "signature": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "public_key": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                        "stage": cfg.stage,
                        "estop_active": cfg.estop_active,
                    }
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
    let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker);

    let gate = ContainmentGate::with_capability_gate(
        AllowPolicy,
        cap_gate,
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
    .with_safety_plane_socket(sock.clone(), Duration::from_millis(300));

    // Sync authorize path runs blocking UnixStream IPC; run on spawn_blocking so tokio runtime stays free.
    let gate_arc = Arc::new(gate);
    let g_sync = Arc::clone(&gate_arc);
    let u_clone = unprotected.clone();
    let p_clone = policy.clone();
    let sync_decision =
        tokio::task::spawn_blocking(move || g_sync.authorize(&u_clone, None, &p_clone))
            .await
            .unwrap();
    assert!(
        matches!(sync_decision, AuthorizationDecision::Allow { .. }),
        "expected Allow on nominal sync authorize, got {sync_decision:?}"
    );

    // Async authorize_admitted_with_metrics path.
    let async_decision = gate_arc
        .authorize_admitted_with_metrics(&protected, &worker, &policy, &evidence, &metrics)
        .await;
    assert!(
        matches!(async_decision, AuthorizationDecision::Allow { .. }),
        "expected Allow on nominal async authorize_admitted_with_metrics, got {async_decision:?}"
    );

    let cmds = seen.lock().unwrap().clone();
    assert_eq!(
        cmds,
        vec![
            "pre_dispatch",
            "post_execution",
            "pre_dispatch",
            "post_execution"
        ],
        "expected pre_dispatch and post_execution receipts on both paths"
    );

    handle.abort();
    let _ = fs::remove_file(&sock);
}

#[tokio::test]
async fn containment_gate_fails_closed_when_daemon_stopped_or_unresponsive() {
    let missing_sock = unique_socket_path("stopped");
    let (unprotected, protected, worker, policy, evidence, cap_gate) = build_fixtures();
    let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker);

    // 1. Stopped / unreachable daemon.
    let gate_stopped = ContainmentGate::with_capability_gate(
        AllowPolicy,
        cap_gate.clone(),
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
    .with_safety_plane_client(Arc::new(SafetyPlaneIpcClient::new(
        missing_sock,
        Duration::from_millis(100),
    )));

    let d_sync = gate_stopped.authorize(&unprotected, None, &policy);
    assert!(
        matches!(d_sync, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
        "expected fail-closed reject when daemon stopped, got {d_sync:?}"
    );

    let d_async = gate_stopped
        .authorize_admitted_with_metrics(&protected, &worker, &policy, &evidence, &metrics)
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
        .with_safety_plane_socket(hang_sock.clone(), Duration::from_millis(60)),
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
        .authorize_admitted_with_metrics(&protected, &worker, &policy, &evidence, &metrics)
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
    let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker);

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
            .with_safety_plane_socket(sock.clone(), Duration::from_millis(200)),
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
            .authorize_admitted_with_metrics(&protected, &worker, &policy, &evidence, &metrics)
            .await;
        assert!(
            matches!(d_async, AuthorizationDecision::Reject { ref reason } if reason.contains("safety plane")),
            "expected fail-closed reject for {label} on async path, got {d_async:?}"
        );

        handle.abort();
        let _ = fs::remove_file(&sock);
    }
}
