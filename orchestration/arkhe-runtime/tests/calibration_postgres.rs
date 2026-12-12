#![cfg(feature = "postgres-integration")]

use arkhe_cognition_sdk::{CanonicalEncode, Digest32, EvidenceReader};
use arkhe_metacognition::{
    assess_with_snapshot,
    self_model::{CalibrationReport, HistoryStatus},
    CalibrationSnapshotContext,
};
use arkhe_runtime::calibration::{
    self, cohort_digest_for_id, CalibrationEndpoint, CalibrationError,
    CalibrationProjectionService, OutcomeSubmission, PredictionSubmission, ResolvedPairSubmission,
};
use arkhe_wormgraph::postgres::PgWormGraph;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn test_db_url() -> String {
    std::env::var("ARKHE_TEST_DATABASE_URL").expect("real non-admin PostgreSQL URL is required")
}

#[tokio::test]
async fn calibration_e2e_ingestion_replay_restart_rls_tamper_and_http_assess() {
    let url = test_db_url();

    // If an admin URL is provided, verify PgWormGraph rejects privileged roles.
    if let Ok(admin_url) = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL") {
        let err = PgWormGraph::connect(&admin_url, "privileged-check")
            .await
            .err()
            .expect("privileged role must be rejected");
        assert!(err.contains("administrative or RLS-bypass"));
    }

    let tenant = format!("cal-tenant-{}", uuid::Uuid::new_v4());
    let other_tenant = format!("cal-other-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let other_store = Arc::new(PgWormGraph::connect(&url, &other_tenant).await.unwrap());

    let cohort_id = format!("model-v1/task-family-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    // Minimum 4 samples so we can test InsufficientHistory -> DescriptiveMetricsAvailable.
    let service = Arc::new(CalibrationProjectionService::new(store.clone(), 4).unwrap());

    // 1. Native two-step prediction -> outcome ingestion (sample #1: 7200 bps, observed=true).
    let pred1 = service
        .ingest_prediction(&PredictionSubmission {
            cohort_id: cohort_id.clone(),
            request_key: "native-req-1".into(),
            predicted_bps: 7200,
            predicted_at: 100,
            policy_id: Some("policy-v1".into()),
            source: "native".into(),
        })
        .await
        .unwrap();
    // Idempotent prediction replay returns identical receipt.
    let pred1_replay = service
        .ingest_prediction(&PredictionSubmission {
            cohort_id: cohort_id.clone(),
            request_key: "native-req-1".into(),
            predicted_bps: 7200,
            predicted_at: 100,
            policy_id: Some("policy-v1".into()),
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(pred1.prediction_ref, pred1_replay.prediction_ref);

    let pair1 = service
        .ingest_outcome(&OutcomeSubmission {
            prediction_ref: pred1.prediction_ref.to_hex(),
            observed: true,
            resolved_at: 200,
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(pair1.snapshot.summary.sample_count, 1);
    assert_eq!(
        pair1.snapshot.summary.status,
        HistoryStatus::InsufficientHistory
    );

    // Conflicting outcome for the same prediction must fail closed.
    let conflict = service
        .ingest_outcome(&OutcomeSubmission {
            prediction_ref: pred1.prediction_ref.to_hex(),
            observed: false,
            resolved_at: 250,
            source: "native".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict, CalibrationError::Conflict(_)));

    // 2. Intra outbox replay (concurrent identical submissions for sample #2: 7400 bps, observed=true).
    let intra_pair_2 = ResolvedPairSubmission {
        cohort_id: cohort_id.clone(),
        request_key: "intra-outbox-2".into(),
        predicted_bps: 7400,
        observed: true,
        predicted_at: 110,
        resolved_at: 210,
        policy_id: Some("policy-v1".into()),
        source: "intra".into(),
    };
    let mut handles = Vec::new();
    for _ in 0..6 {
        let svc = service.clone();
        let req = intra_pair_2.clone();
        handles.push(tokio::spawn(
            async move { svc.ingest_pair(&req).await.unwrap() },
        ));
    }
    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.unwrap());
    }
    for res in &results[1..] {
        assert_eq!(res.prediction_ref, results[0].prediction_ref);
        assert_eq!(res.outcome_ref, results[0].outcome_ref);
        assert_eq!(
            res.snapshot.summary.report_digest,
            results[0].snapshot.summary.report_digest
        );
        assert_eq!(
            res.snapshot.summary.history_digest,
            results[0].snapshot.summary.history_digest
        );
    }

    // 3. Ingest samples #3 (7600, false) and #4 (7800, true) via authenticated HTTP routes.
    let token = "test-calibration-token";
    let app = calibration::router(Arc::new(CalibrationEndpoint {
        service: service.clone(),
        token: token.into(),
    }));

    // Unauthenticated request must return 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/calibration/pairs")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "cohort_id": cohort_id,
                        "request_key": "unauth-3",
                        "predicted_bps": 7600,
                        "observed": false,
                        "predicted_at": 120,
                        "resolved_at": 220,
                        "policy_id": "policy-v1",
                        "source": "intra"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    for (key, bps, obs, pat, rat) in [
        ("intra-outbox-3", 7600u16, false, 120i64, 220i64),
        ("native-req-4", 7800u16, true, 130i64, 230i64),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/calibration/pairs")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "cohort_id": cohort_id,
                            "request_key": key,
                            "predicted_bps": bps,
                            "observed": obs,
                            "predicted_at": pat,
                            "resolved_at": rat,
                            "policy_id": "policy-v1",
                            "source": "intra"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 4. Verify GET /v1/calibration/cohorts/{cohort}/snapshot returns DescriptiveMetricsAvailable.
    let snap_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/calibration/cohorts/{}/snapshot",
                    cohort_digest.to_hex()
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snap_resp.status(), StatusCode::OK);
    let snap_body: Value =
        serde_json::from_slice(&to_bytes(snap_resp.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(snap_body["sample_count"], 4);
    assert_eq!(snap_body["status"], "DescriptiveMetricsAvailable");
    let pre_restart_report_digest = snap_body["report_digest"].as_str().unwrap().to_string();
    let pre_restart_history_digest = snap_body["history_digest"].as_str().unwrap().to_string();

    // 5. Verify tenant RLS isolation: other_tenant sees no pairs and no snapshots.
    assert!(other_store
        .load_calibration_pairs(cohort_digest)
        .await
        .unwrap()
        .is_empty());
    assert!(other_store
        .load_latest_calibration_snapshot(cohort_digest)
        .await
        .unwrap()
        .is_none());

    // 6. Verify hot-path POST /v1/calibration/assess (O(1) snapshot verification).
    // 3 of 4 resolved pairs in bin 7000..=7999 succeeded -> 7500 bps.
    // Pass 1 existing WormGraph ref (pred1.prediction_ref) and 1 missing ref -> 5000 bps coverage.
    let missing_ref = Digest32::blake3(b"test:missing", b"none");
    let assess_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/calibration/assess")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "cohort_id": cohort_id,
                        "input_digest": Digest32::blake3(b"test:in", b"1").to_hex(),
                        "output_digest": Digest32::blake3(b"test:out", b"1").to_hex(),
                        "predicted_bps": 7500,
                        "evidence_refs": [pred1.prediction_ref.to_hex(), missing_ref.to_hex()]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(assess_resp.status(), StatusCode::OK);
    let assess_body: Value =
        serde_json::from_slice(&to_bytes(assess_resp.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(assess_body["confidence_bps"], 7500);
    assert_eq!(assess_body["evidence_coverage_bps"], 5000);
    assert_eq!(assess_body["snapshot_digest"], pre_restart_report_digest);
    assert_eq!(assess_body["history_digest"], pre_restart_history_digest);
    assert_eq!(assess_body["sample_count"], 4);
    assert!(assess_body["uncertainty"]
        .as_str()
        .unwrap()
        .contains(&pre_restart_history_digest));
    assert!(assess_body["uncertainty"]
        .as_str()
        .unwrap()
        .contains("samples=4"));

    // 7. Simulate process restart: drop service & store, reconnect fresh instances, rebuild projection.
    drop(app);
    drop(service);
    drop(store);

    let restarted_store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let restarted_service = CalibrationProjectionService::new(restarted_store.clone(), 4).unwrap();
    let rebuilt = restarted_service
        .reconcile_cohort(cohort_digest)
        .await
        .unwrap();
    assert_eq!(
        rebuilt.summary.report_digest.to_hex(),
        pre_restart_report_digest
    );
    assert_eq!(
        rebuilt.summary.history_digest.to_hex(),
        pre_restart_history_digest
    );
    assert_eq!(rebuilt.summary.sample_count, 4);

    // Full historical trail of snapshots is preserved in append order.
    let history = restarted_store
        .list_calibration_snapshots(cohort_digest)
        .await
        .unwrap();
    assert_eq!(history.len(), 4);
    assert_eq!(history[0].sample_count, 1);
    assert_eq!(history[3].sample_count, 4);

    // 8. Tampered report rejection in assess_with_snapshot.
    let (_, report, report_env) = restarted_service
        .latest_snapshot(cohort_digest)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.object_digest(), report_env.record_hash);
    let mut tampered_json = serde_json::to_value(&report).unwrap();
    tampered_json["bins"][7]["observed_success_bps"] = json!(9999);
    let tampered_report: CalibrationReport = serde_json::from_value(tampered_json).unwrap();
    let reader = EvidenceReader::from_snapshot(vec![report_env]).unwrap();
    let (tampered_assess, _) = assess_with_snapshot(
        cohort_digest,
        Digest32::blake3(b"test:out", b"tampered"),
        vec![],
        Some(CalibrationSnapshotContext {
            report: Some(&tampered_report),
            predicted_bps: 7500,
            evidence: &reader,
        }),
    );
    assert_eq!(tampered_assess.confidence_bps, None);
    assert!(tampered_assess.uncertainty.contains("verification failed"));

    // 9. Verify append-only triggers reject UPDATE and DELETE on calibration tables
    //    even if an admin role attempts direct SQL mutation.
    if let Ok(admin_url) = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL") {
        let admin_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&admin_url)
            .await
            .unwrap();
        let mut tx = admin_pool.begin().await.unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
            .await
            .unwrap();
        let upd_pairs = sqlx::query(
            "UPDATE public.calibration_pairs SET observed = NOT observed WHERE tenant_id = $1",
        )
        .bind(&tenant)
        .execute(&mut *tx)
        .await;
        assert!(
            upd_pairs.is_err(),
            "calibration_pairs UPDATE must be rejected by append-only trigger"
        );
        tx.rollback().await.unwrap();

        let mut tx = admin_pool.begin().await.unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
            .await
            .unwrap();
        let del_snaps =
            sqlx::query("DELETE FROM public.calibration_snapshots WHERE tenant_id = $1")
                .bind(&tenant)
                .execute(&mut *tx)
                .await;
        assert!(
            del_snaps.is_err(),
            "calibration_snapshots DELETE must be rejected by append-only trigger"
        );
        tx.rollback().await.unwrap();
        admin_pool.close().await;
    }
}
