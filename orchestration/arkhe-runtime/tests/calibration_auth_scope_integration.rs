#![cfg(feature = "cognition-full")]

use arkhe_agent::PlanningTask;
use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::ContainmentGate;
use arkhe_runtime::{
    calibration::{self, CalibrationEndpoint, CalibrationProjectionService},
    cognition_orchestrator::{
        self, CausalSimulationRequest, CognitiveEndpoint, ConstrainedPlanRequest,
        DeterministicCognitiveOrchestrator, RagDocumentInput, RagGroundRequest,
    },
    http_auth::{SCOPE_CALIBRATION_READ, SCOPE_COGNITION_EXECUTE},
};
use arkhe_runtime_client::{
    sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_TOKEN_AUDIENCE,
};
use arkhe_world_model::{CausalEdge, CausalGraph, CausalScenario, Intervention};
use arkhe_wormgraph::postgres::PgWormGraph;
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

struct AllowAllResolver;

impl PolicyResolver for AllowAllResolver {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

fn sign_token(key: &[u8], tenant_id: &str, scope: &str, jti: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = DelegatedRuntimeTokenClaims {
        tenant_id: tenant_id.into(),
        iss: "arkhe-control-plane".into(),
        aud: RUNTIME_TOKEN_AUDIENCE.into(),
        scope: scope.into(),
        iat: now - 5,
        exp: now + 60,
        jti: jti.into(),
    };
    sign_delegated_runtime_token(&claims, key).expect("assinatura HMAC delegada deve suceder")
}

fn post_json(uri: &str, bearer: &str, fencing_epoch: u64, body: Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(
            arkhe_runtime::http_auth::HEADER_FENCING_EPOCH,
            fencing_epoch.to_string(),
        )
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn sample_intent(requested_by: &str) -> WorkIntent {
    WorkIntent {
        requested_by: requested_by.into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::ZERO,
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32::ZERO),
        claimed_created_at: 0,
    }
}

#[tokio::test]
async fn readonly_token_rejected_on_calibration_and_cognition_mutations() {
    let delegation_key = b"integration-scope-binding-key-32b!".to_vec();

    // 1. Roteador de calibração usando pool preguiçoso (a rejeição por escopo ocorre antes do DB).
    let lazy_pg = Arc::new(
        PgWormGraph::connect_lazy_unverified("postgres://127.0.0.1:1/unused", "tenant-alpha")
            .expect("pool preguiçoso para teste de roteamento"),
    );
    let cal_service = Arc::new(
        CalibrationProjectionService::new(lazy_pg, 20)
            .expect("serviço de calibração deve inicializar"),
    );
    let cal_app = calibration::router(Arc::new(CalibrationEndpoint {
        service: cal_service,
        token: "unused-static-token".into(),
        delegation_key: Some(delegation_key.clone()),
        allow_static_dev_token: false,
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
    }));

    // 1a. Token somente leitura (`calibration:read`) é rejeitado com 403 INSUFFICIENT_SCOPE
    //     em todas as rotas de mutação de calibração.
    for (idx, (uri, payload)) in [
        (
            "/v1/calibration/predictions",
            json!({
                "cohort_id": "cohort-sec",
                "request_key": "req-1",
                "predicted_bps": 7500,
                "predicted_at": 100,
                "source": "native"
            }),
        ),
        (
            "/v1/calibration/outcomes",
            json!({
                "prediction_ref": Digest32::ZERO.to_hex(),
                "observed": true,
                "resolved_at": 200,
                "source": "native"
            }),
        ),
        (
            "/v1/calibration/pairs",
            json!({
                "cohort_id": "cohort-sec",
                "request_key": "req-2",
                "predicted_bps": 7500,
                "observed": true,
                "predicted_at": 100,
                "resolved_at": 200,
                "source": "native"
            }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let readonly_token = sign_token(
            &delegation_key,
            "tenant-alpha",
            SCOPE_CALIBRATION_READ,
            &format!("jti-readonly-cal-{idx}"),
        );
        let resp = cal_app
            .clone()
            .oneshot(post_json(uri, &readonly_token, (idx + 1) as u64, payload))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "token somente leitura deve ser rejeitado em {uri}"
        );
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(body["code"], "INSUFFICIENT_SCOPE");
    }

    // 2. Roteador cognitivo com autenticação delegada estrita.
    let store = Arc::new(arkhe_wormgraph::WormGraph::default());
    let orchestrator = Arc::new(DeterministicCognitiveOrchestrator::new(
        ContainmentGate::new(AllowAllResolver),
        store,
    ));
    let cog_app = cognition_orchestrator::router(Arc::new(
        CognitiveEndpoint::new(orchestrator, "unused-static-token")
            .with_delegated_auth(Some(delegation_key.clone()), false),
    ));

    let scenario = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["a".into(), "b".into()],
            edges: vec![CausalEdge {
                from: "a".into(),
                to: "b".into(),
                weight_bps: 5_000,
            }],
        },
        initial_values_bps: BTreeMap::from([("a".into(), 0)]),
        interventions: vec![Intervention {
            variable: "a".into(),
            value_bps: 10_000,
        }],
        target_variable: "b".into(),
        intervention_metrics: None,
    };

    // 2a. Token somente leitura (`calibration:read`) é rejeitado com 403 INSUFFICIENT_SCOPE em `/v1/cognition/*`.
    let cog_readonly_token = sign_token(
        &delegation_key,
        "tenant-alpha",
        SCOPE_CALIBRATION_READ,
        "jti-readonly-cog-1",
    );
    let cog_readonly_resp = cog_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/simulate",
            &cog_readonly_token,
            1,
            serde_json::to_value(CausalSimulationRequest {
                scenario: scenario.clone(),
                cohort_id: None,
                predicted_bps: None,
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(cog_readonly_resp.status(), StatusCode::FORBIDDEN);
    let cog_readonly_body: Value = serde_json::from_slice(
        &to_bytes(cog_readonly_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cog_readonly_body["code"], "INSUFFICIENT_SCOPE");

    // 2b. Token com `cognition:execute` para `tenant-alpha` é rejeitado com 403 ACTOR_MISMATCH
    //     quando tenta operar sobre `RagGroundRequest.tenant = "tenant-beta"`.
    let cog_exec_token_1 = sign_token(
        &delegation_key,
        "tenant-alpha",
        SCOPE_COGNITION_EXECUTE,
        "jti-cog-exec-1",
    );
    let rag_mismatch_resp = cog_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/rag/ground",
            &cog_exec_token_1,
            2,
            serde_json::to_value(RagGroundRequest {
                tenant: "tenant-beta".into(),
                subject: "auditor".into(),
                query: "gate".into(),
                answer: "gate".into(),
                documents: vec![RagDocumentInput {
                    id: "doc-1".into(),
                    tenant: "tenant-beta".into(),
                    text: "gate".into(),
                }],
                top_k: Some(1),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rag_mismatch_resp.status(), StatusCode::FORBIDDEN);
    let rag_mismatch_body: Value = serde_json::from_slice(
        &to_bytes(rag_mismatch_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rag_mismatch_body["code"], "ACTOR_MISMATCH");

    // 2c. Token com `cognition:execute` para `tenant-alpha` é rejeitado com 403 ACTOR_MISMATCH
    //     quando `WorkIntent.requested_by` diverge de `auth.actor` em `/v1/cognition/plan`.
    let cog_exec_token_2 = sign_token(
        &delegation_key,
        "tenant-alpha",
        SCOPE_COGNITION_EXECUTE,
        "jti-cog-exec-2",
    );
    let plan_mismatch_resp = cog_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/plan",
            &cog_exec_token_2,
            3,
            serde_json::to_value(ConstrainedPlanRequest {
                intent: sample_intent("tenant-beta"),
                task: Some(PlanningTask {
                    task_id: "dag-1".into(),
                    nodes: vec!["collect".into()],
                    dependencies: vec![],
                    protected_nodes: BTreeSet::new(),
                }),
                candidate_plan_json: None,
                candidate_evidence_ref: None,
                initial_facts: vec![],
                evidence_refs: vec![],
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(plan_mismatch_resp.status(), StatusCode::FORBIDDEN);
    let plan_mismatch_body: Value = serde_json::from_slice(
        &to_bytes(plan_mismatch_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(plan_mismatch_body["code"], "ACTOR_MISMATCH");

    // 2d. Token com `cognition:execute` e `tenant`/`requested_by` correspondentes a `auth.actor` sucede (200 OK).
    let cog_exec_token_3 = sign_token(
        &delegation_key,
        "tenant-alpha",
        SCOPE_COGNITION_EXECUTE,
        "jti-cog-exec-3",
    );
    let rag_ok_resp = cog_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/rag/ground",
            &cog_exec_token_3,
            4,
            serde_json::to_value(RagGroundRequest {
                tenant: "tenant-alpha".into(),
                subject: "auditor".into(),
                query: "containment gate".into(),
                answer: "ContainmentGate exige evidências".into(),
                documents: vec![RagDocumentInput {
                    id: "doc-alpha-1".into(),
                    tenant: "tenant-alpha".into(),
                    text: "Containment gate exige evidências admitidas".into(),
                }],
                top_k: Some(1),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rag_ok_resp.status(), StatusCode::OK);

    let cog_exec_token_4 = sign_token(
        &delegation_key,
        "tenant-alpha",
        SCOPE_COGNITION_EXECUTE,
        "jti-cog-exec-4",
    );
    let plan_ok_resp = cog_app
        .oneshot(post_json(
            "/v1/cognition/plan",
            &cog_exec_token_4,
            5,
            serde_json::to_value(ConstrainedPlanRequest {
                intent: sample_intent("tenant-alpha"),
                task: Some(PlanningTask {
                    task_id: "dag-alpha".into(),
                    nodes: vec!["collect".into()],
                    dependencies: vec![],
                    protected_nodes: BTreeSet::new(),
                }),
                candidate_plan_json: None,
                candidate_evidence_ref: None,
                initial_facts: vec![],
                evidence_refs: vec![],
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(plan_ok_resp.status(), StatusCode::OK);
}
