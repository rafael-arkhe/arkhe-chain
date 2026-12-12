#![cfg(feature = "postgres-integration")]

use arkhe_core::{CanonicalEncode, Digest32};
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_kernel::{active_policy::ACTIVE_POLICY_SCHEMA, ContainmentGate};
use arkhe_metacognition::self_model::{HistoryStatus, OUTCOME_KIND, PREDICTION_KIND};
use arkhe_runtime::{
    calibration::{
        admit_loaded_cohort, cohort_digest, HostCalibrationAdapter, StoredPredictionPayload,
        OBJECT_TYPE_OUTCOME, OBJECT_TYPE_PREDICTION,
    },
    policy::RuntimePolicyResolver,
    server::{build_router, LiveState},
    Runtime,
};
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn test_database_url() -> String {
    std::env::var("ARKHE_TEST_DATABASE_URL")
        .expect("ARKHE_TEST_DATABASE_URL with non-admin runtime role is required")
}

fn signed_policy_resolver(now: i64) -> (RuntimePolicyResolver, arkhe_governance::PolicyBinding) {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let mut trust = TrustStore::new();
    trust.insert_signing("test-key-1", &signing_key).unwrap();
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "calibration-e2e-policy".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["Simulate"],
                "review_required_intents": [],
                "allowed_worker_modules": ["arkhe-metacognition"],
                "allowed_worker_operations": [],
                "human_review_modules": [],
                "automatic_review_approved": false
            }),
        },
        1,
        1,
        "arkhe-governance",
        "test-key-1",
        now - 60,
        now + 3600,
        &signing_key,
    );
    RuntimePolicyResolver::from_signed_bundle(bundle, trust, 1, None, now).unwrap()
}

#[tokio::test]
async fn postgres_cohort_calibration_restart_tamper_and_insufficient_history() {
    let url = test_database_url();
    let tenant = format!("tenant-cal-{}", uuid::Uuid::new_v4());
    let other_tenant = format!("tenant-cal-other-{}", uuid::Uuid::new_v4());
    let cohort_id = "arkhe-metacognition/v0.1.0/billing-cohort/policy-v1";

    // Phase 1: Ingest 4 resolved predictions in bin 8 (8000..=8999): 3 successes, 1 failure.
    let mut pred_hashes = Vec::new();
    let mut outcome_hashes = Vec::new();
    {
        let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
        let adapter = HostCalibrationAdapter::new(store);
        for (idx, (bps, observed)) in [(8100u16, true), (8300, true), (8500, false), (8900, true)]
            .into_iter()
            .enumerate()
        {
            let pred = adapter
                .ingest_prediction(cohort_id, &format!("pred-{idx}"), bps, 100 + idx as i64)
                .await
                .unwrap();
            let out = adapter
                .ingest_outcome(pred.record_hash, observed, 200 + idx as i64)
                .await
                .unwrap();
            pred_hashes.push(pred.record_hash);
            outcome_hashes.push(out.record_hash);
        }
    }

    // Phase 2: Simulate process restart by opening a brand new PgWormGraph connection.
    let reconnected = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let adapter = HostCalibrationAdapter::new(reconnected.clone());

    let input_digest = Digest32::blake3(b"test:cal", b"candidate-input");
    let output_digest = Digest32::blake3(b"test:cal", b"candidate-output");
    let missing_ref = Digest32::blake3(b"test:cal", b"not-in-snapshot");

    // Sufficient history (minimum_samples = 4): bin 8 has 3/4 = 7500 bps.
    let (assessment, report, worker) = adapter
        .assess_cohort(
            cohort_id,
            input_digest,
            output_digest,
            vec![pred_hashes[0], missing_ref],
            8400,
            4,
        )
        .await
        .unwrap();
    assert_eq!(report.status(), HistoryStatus::DescriptiveMetricsAvailable);
    assert_eq!(report.count(), 4);
    assert_eq!(assessment.confidence_bps, Some(7500));
    assert_eq!(assessment.evidence_coverage_bps, Some(5000));
    assert_eq!(worker.confidence_bps, Some(7500));
    assert!(assessment
        .uncertainty
        .contains(&report.object_digest().to_hex()));
    for hash in pred_hashes.iter().chain(outcome_hashes.iter()) {
        assert!(worker.evidence_refs.contains(hash));
    }

    // Insufficient history (minimum_samples = 10 > 4): fail-closed to None.
    let (low_assessment, low_report, low_worker) = adapter
        .assess_cohort(
            cohort_id,
            input_digest,
            output_digest,
            vec![pred_hashes[0]],
            8400,
            10,
        )
        .await
        .unwrap();
    assert_eq!(low_report.status(), HistoryStatus::InsufficientHistory);
    assert_eq!(low_assessment.confidence_bps, None);
    assert_eq!(low_worker.confidence_bps, None);
    assert_eq!(low_assessment.evidence_coverage_bps, Some(10_000));
    assert!(low_assessment
        .uncertainty
        .contains(&low_report.object_digest().to_hex()));

    // Tenant isolation: another tenant cannot read this cohort's envelopes.
    let other_store = Arc::new(PgWormGraph::connect(&url, &other_tenant).await.unwrap());
    let other_adapter = HostCalibrationAdapter::new(other_store);
    let (iso_assessment, iso_report, _) = other_adapter
        .assess_cohort(cohort_id, input_digest, output_digest, vec![], 8400, 1)
        .await
        .unwrap();
    assert_eq!(iso_report.status(), HistoryStatus::InsufficientHistory);
    assert_eq!(iso_report.count(), 0);
    assert_eq!(iso_assessment.confidence_bps, None);
    assert_eq!(iso_assessment.evidence_coverage_bps, None);

    // Tampered payload rejection at HostAdmission::admit boundary.
    let cohort = cohort_digest(cohort_id).unwrap();
    let envelopes = reconnected
        .load_cohort_envelopes(cohort, PREDICTION_KIND, OUTCOME_KIND, 100)
        .await
        .unwrap();
    let mut pred_objects = reconnected
        .load_canonical_objects(OBJECT_TYPE_PREDICTION, &pred_hashes)
        .await
        .unwrap();
    let outcome_objects = reconnected
        .load_canonical_objects(OBJECT_TYPE_OUTCOME, &outcome_hashes)
        .await
        .unwrap();

    // Tamper with predicted_bps in the loaded payload object before HostAdmission::admit.
    let mut tampered: StoredPredictionPayload =
        serde_json::from_slice(&pred_objects[&pred_hashes[0]]).unwrap();
    tampered.predicted_bps = 9999;
    pred_objects.insert(pred_hashes[0], serde_json::to_vec(&tampered).unwrap());

    let err = admit_loaded_cohort(
        cohort_id,
        cohort,
        &envelopes,
        &pred_objects,
        &outcome_objects,
    )
    .unwrap_err();
    assert_eq!(err, "payload digest does not match presented bytes");
}

#[tokio::test]
async fn postgres_http_calibration_routes_enforce_auth_and_containment_gate() {
    let url = test_database_url();
    let tenant = format!("tenant-cal-http-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (resolver, policy) = signed_policy_resolver(now);
    let token = "test-calibration-token-0123456789";
    let state = Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::new(resolver),
        },
        store,
        policy,
        token: token.into(),
        actor: "intra-operator".into(),
        retention: RetentionPolicy::default(),
        dispatch: None,
    });
    let app = build_router(state);
    let cohort_id = "http-cohort/v1";

    // Unauthenticated request is rejected with 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/calibration/predictions")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "cohort_id": cohort_id,
                        "prediction_id": "p-0",
                        "predicted_bps": 7200,
                        "predicted_at": 100
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Authenticated prediction + outcome ingestion via HTTP routes.
    let mut last_pred_hex = String::new();
    for (idx, (bps, observed)) in [(7200u16, true), (7500, true)].into_iter().enumerate() {
        let pred_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/calibration/predictions")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(
                        json!({
                            "cohort_id": cohort_id,
                            "prediction_id": format!("http-p-{idx}"),
                            "predicted_bps": bps,
                            "predicted_at": 100 + idx as i64
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pred_res.status(), StatusCode::OK);
        let pred_body: Value =
            serde_json::from_slice(&to_bytes(pred_res.into_body(), 16_384).await.unwrap()).unwrap();
        let pred_hex = pred_body["record_hash"].as_str().unwrap().to_string();
        last_pred_hex = pred_hex.clone();

        let out_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/calibration/outcomes")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(
                        json!({
                            "prediction_ref": pred_hex,
                            "observed": observed,
                            "resolved_at": 200 + idx as i64
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(out_res.status(), StatusCode::OK);
    }

    // Authenticated calibrated assessment routed through ContainmentGate.
    let input_hex = Digest32::blake3(b"http:cal", b"in").to_hex();
    let output_hex = Digest32::blake3(b"http:cal", b"out").to_hex();
    let assess_res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/calibration/assess")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(
                    json!({
                        "cohort_id": cohort_id,
                        "input_digest": input_hex,
                        "output_digest": output_hex,
                        "evidence_refs": [last_pred_hex],
                        "predicted_bps": 7400,
                        "minimum_samples": 2
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(assess_res.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&to_bytes(assess_res.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(body["assessment"]["confidence_bps"], json!(10_000));
    assert_eq!(body["assessment"]["evidence_coverage_bps"], json!(10_000));
    assert_eq!(
        body["report"]["status"],
        json!("DescriptiveMetricsAvailable")
    );
    assert!(body["authorization_ref"].as_str().unwrap().len() == 64);
}
