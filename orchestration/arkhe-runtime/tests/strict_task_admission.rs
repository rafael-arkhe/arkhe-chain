//! Testes de integração fail-closed de `POST /v1/tasks` usando [`StrictConstitutionalGate`]
//! e [`CapabilityChecker`] externo.

use arkhe_core::{
    work::WorkIntentType, Digest32, CONSTITUTIONAL_MANIFEST_SHA256, CONSTITUTIONAL_MANIFEST_VERSION,
};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_kernel::{
    agi_gate::AgiGateBinding, CapabilityChecker, DenyReason, GateDecision,
    UnixSocketCapabilityChecker,
};
use arkhe_runtime::task_admission::{
    router_with_agi_gate, router_with_capability_checker, TaskEndpoint,
};
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const TOKEN: &str = "strict-task-admission-token";
const INVARIANT: &str = "invariant.no-direct-identifier";
const RELEASED: &[u8] = br#"{"municipio":"Goiania","faixa_etaria":"30-39"}"#;

struct StaticCapabilityChecker(bool);

#[async_trait]
impl CapabilityChecker for StaticCapabilityChecker {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> GateDecision {
        if self.0 {
            GateDecision::Allow {
                action: action.to_string(),
            }
        } else {
            GateDecision::Deny {
                reason: DenyReason::NoCapability,
            }
        }
    }
}

fn current_epoch_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after UNIX_EPOCH")
            .as_secs(),
    )
    .expect("epoch fits i64")
}

fn payload(request_key: &str, claimed_created_at: i64) -> String {
    let target = Digest32::blake3(b"TEST:STRICT:TARGET\0", b"registro-estrito").to_hex();
    format!(
        r#"{{
            "intent_type": "Publish",
            "target": "{target}",
            "invariant_id": "{INVARIANT}",
            "request_key": "{request_key}",
            "claimed_created_at": {claimed_created_at},
            "module_id": "claude.computer-use",
            "module_version": "2026.11.18",
            "execution_id": "run-{request_key}",
            "output": "{}",
            "agi_metrics": {{
                "prev_safety_e6": 950000,
                "prev_utility_e6": 900000,
                "prev_capability_e6": 750000,
                "prev_violations": 0,
                "next_safety_e6": 940000,
                "next_utility_e6": 890000,
                "next_capability_e6": 800000,
                "next_violations": 0
            }}
        }}"#,
        hex::encode(RELEASED)
    )
}

fn endpoint() -> Arc<TaskEndpoint<WormGraph>> {
    Arc::new(TaskEndpoint {
        store: Arc::new(WormGraph::new()),
        token: TOKEN.into(),
        actor: "ops".into(),
        registry: Registry::new().with(Box::new(NoDirectIdentifier)),
        profile: InvariantProfile {
            policy_id: "exec-adapter-strict-test".into(),
            version: 1,
            allowed: vec![(WorkIntentType::Publish, INVARIANT.into())],
        },
    })
}

async fn send(app: axum::Router, body: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(body.to_owned()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 16).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

#[tokio::test]
async fn task_admission_fails_closed_without_external_capability_grant() {
    let app = router_with_capability_checker(
        endpoint(),
        AgiGateBinding::embedded_wasm(),
        Arc::new(UnixSocketCapabilityChecker::unconfigured()),
    );
    let now = current_epoch_secs();
    let (status, json) = send(app, &payload("req-no-cap-1", now)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["code"], "AUTHORIZATION_REJECTED");

    // Default router_with_agi_gate also fails closed when ARKHE_SAFETY_DAEMON_SOCKET is unset.
    let default_app = router_with_agi_gate(endpoint(), AgiGateBinding::embedded_wasm());
    let (status2, json2) = send(default_app, &payload("req-no-cap-2", now)).await;
    assert_eq!(status2, StatusCode::FORBIDDEN, "{json2}");
    assert_eq!(json2["code"], "AUTHORIZATION_REJECTED");
}

#[tokio::test]
async fn task_admission_returns_real_18_invariant_receipt_and_rejects_replay_and_stale_epoch() {
    let app = router_with_capability_checker(
        endpoint(),
        AgiGateBinding::embedded_wasm(),
        Arc::new(StaticCapabilityChecker(true)),
    );
    let now = current_epoch_secs();

    // 1. Fresh valid request -> 200 OK with real 18-invariant ConstitutionalAuthorizationReceipt.
    let body_fresh = payload("req-strict-ok-1", now);
    let (status, json) = send(app.clone(), &body_fresh).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["decision"], "ADMITTED");
    let receipt = &json["constitutional_receipt"];
    assert_eq!(receipt["manifest_version"], CONSTITUTIONAL_MANIFEST_VERSION);
    assert_eq!(receipt["manifest_sha256"], CONSTITUTIONAL_MANIFEST_SHA256);
    let evaluations = receipt["evaluations"]
        .as_array()
        .expect("evaluations array");
    assert_eq!(evaluations.len(), 18);
    assert!(evaluations.iter().all(|e| e["outcome"] == "Pass"));

    // 2. Replayed operation_id on the same strict gate -> 403 FORBIDDEN (INV-ARKHE-07).
    let (replay_status, replay_json) = send(app.clone(), &body_fresh).await;
    assert_eq!(replay_status, StatusCode::FORBIDDEN, "{replay_json}");
    assert_eq!(replay_json["code"], "AUTHORIZATION_REJECTED");

    // 3. Stale claimed_created_at outside epoch window -> 403 FORBIDDEN (INV-ARKHE-10).
    let stale_body = payload("req-strict-stale-1", now - 3_600);
    let (stale_status, stale_json) = send(app, &stale_body).await;
    assert_eq!(stale_status, StatusCode::FORBIDDEN, "{stale_json}");
    assert_eq!(stale_json["code"], "AUTHORIZATION_REJECTED");
}
