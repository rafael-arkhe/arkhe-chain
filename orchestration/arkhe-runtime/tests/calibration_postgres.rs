#![cfg(feature = "postgres-integration")]

use arkhe_cognition_sdk::{CanonicalEncode, Digest32, EvidenceEnvelope, EvidenceReader};
use arkhe_metacognition::{
    assess_with_snapshot,
    self_model::{
        calibrate_history, outcome_payload_digest, prediction_payload_digest, CalibrationReport,
        HistoryStatus, ResolvedPrediction, OUTCOME_KIND, PREDICTION_KIND,
    },
    CalibrationSnapshotContext,
};
use arkhe_runtime::calibration::{
    self, cohort_digest_for_id, CalibrationEndpoint, CalibrationError,
    CalibrationProjectionService, CalibrationReconcilerConfig, OutcomeSubmission,
    PredictionSubmission, ResolvedPairSubmission,
};
use arkhe_wormgraph::postgres::{calibration::CalibrationPairRow, PgWormGraph};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use serde_json::{json, Value};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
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
    assert!(pair1.reconciliation_pending);
    assert!(pair1.latest_snapshot.is_none());

    // Await background convergence for sample #1.
    service.wait_for_idle(Duration::from_secs(5)).await.unwrap();
    let (snap1, _, _) = service
        .latest_snapshot(cohort_digest)
        .await
        .unwrap()
        .expect("snapshot #1 must be materialized by background worker");
    assert_eq!(snap1.sample_count, 1);
    assert_eq!(snap1.status, HistoryStatus::InsufficientHistory);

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
        assert!(res.reconciliation_pending);
    }
    service.wait_for_idle(Duration::from_secs(5)).await.unwrap();
    let (snap2, _, _) = service
        .latest_snapshot(cohort_digest)
        .await
        .unwrap()
        .expect("snapshot #2 must be materialized");
    assert_eq!(snap2.sample_count, 2);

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
        let pair_body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(pair_body["reconciliation_pending"], true);
        assert_eq!(pair_body["cohort_digest"], cohort_digest.to_hex());
        assert!(pair_body["prediction_ref"].as_str().is_some());
        assert!(pair_body["outcome_ref"].as_str().is_some());
    }

    // Await background convergence for samples #3 and #4.
    service.wait_for_idle(Duration::from_secs(5)).await.unwrap();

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

    // 7. Simulate process restart: gracefully shut down service, reconnect fresh instances, rebuild projection.
    service.shutdown().await.unwrap();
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

    // Full historical trail of materialized snapshots is preserved in append order.
    let history = restarted_store
        .list_calibration_snapshots(cohort_digest)
        .await
        .unwrap();
    assert!(history.len() >= 3 && history.len() <= 4);
    assert_eq!(history[0].sample_count, 1);
    assert_eq!(history.last().unwrap().sample_count, 4);
    for pair in history.windows(2) {
        assert!(pair[1].snapshot_sequence > pair[0].snapshot_sequence);
        assert!(pair[1].sample_count > pair[0].sample_count);
    }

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

    restarted_service.shutdown().await.unwrap();
}

#[tokio::test]
async fn calibration_burst_coalesces_reconciliations_and_matches_v1_digest() {
    let url = test_db_url();
    let tenant = format!("cal-burst-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let cohort_id = format!("burst-model/v1-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    let mut config = CalibrationReconcilerConfig::new(20);
    config.debounce_window = Duration::from_millis(150);
    let service =
        Arc::new(CalibrationProjectionService::with_config(store.clone(), config).unwrap());

    let token = "burst-test-token";
    let app = calibration::router(Arc::new(CalibrationEndpoint {
        service: service.clone(),
        token: token.into(),
    }));

    // Submit 20 resolved pairs in a tight concurrent burst.
    let mut handles = Vec::with_capacity(20);
    for i in 0..20u32 {
        let app_c = app.clone();
        let cid = cohort_id.clone();
        handles.push(tokio::spawn(async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/calibration/pairs")
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "cohort_id": cid,
                                "request_key": format!("burst-req-{i}"),
                                "predicted_bps": 5000 + (i % 5) * 1000,
                                "observed": i % 3 != 0,
                                "predicted_at": 1000 + i64::from(i) * 10,
                                "resolved_at": 2000 + i64::from(i) * 10,
                                "policy_id": "policy-burst-v1",
                                "source": "intra"
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body: Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
            assert_eq!(body["reconciliation_pending"], true);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Await natural background convergence without forcing a manual flush.
    service
        .wait_for_idle(Duration::from_secs(10))
        .await
        .unwrap();

    let stats = service.stats();
    assert!(
        stats.reconcile_executions >= 1 && stats.reconcile_executions < 20,
        "expected coalesced reconciliations (< 20) for 20-pair burst, got {}",
        stats.reconcile_executions
    );

    let history = store
        .list_calibration_snapshots(cohort_digest)
        .await
        .unwrap();
    assert!(
        !history.is_empty() && history.len() < 20,
        "expected fewer than 20 snapshots materialized for 20-pair burst, got {}",
        history.len()
    );

    // Verify bit-for-bit parity with direct v1 calibrate_history over all 20 pairs.
    let (summary, report, _) = service
        .latest_snapshot(cohort_digest)
        .await
        .unwrap()
        .expect("materialized snapshot must exist after convergence");
    assert_eq!(summary.sample_count, 20);
    assert_eq!(summary.status, HistoryStatus::DescriptiveMetricsAvailable);

    let rows = store.load_calibration_pairs(cohort_digest).await.unwrap();
    assert_eq!(rows.len(), 20);
    let mut samples = Vec::with_capacity(20);
    let mut envelopes = Vec::with_capacity(40);
    for (pair, pred_env, out_env) in rows {
        samples.push(ResolvedPrediction {
            prediction_ref: pair.prediction_ref,
            outcome_ref: pair.outcome_ref,
            predicted_bps: pair.predicted_bps,
            observed: pair.observed,
            predicted_at: pair.predicted_at,
            resolved_at: pair.resolved_at,
        });
        envelopes.push(pred_env);
        envelopes.push(out_env);
    }
    let reader = EvidenceReader::from_snapshot(envelopes).unwrap();
    let (direct_report, _) = calibrate_history(cohort_digest, 20, &samples, &reader).unwrap();

    assert_eq!(report, direct_report);
    assert_eq!(summary.report_digest, direct_report.object_digest());
    assert_eq!(summary.history_digest, direct_report.history_digest());

    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn calibration_graceful_shutdown_drains_queued_cohorts() {
    let url = test_db_url();
    let tenant = format!("cal-shutdown-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let cohort_id = format!("shutdown-cohort-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    // Very long debounce window so the timer will NOT fire before shutdown().
    let mut config = CalibrationReconcilerConfig::new(5);
    config.debounce_window = Duration::from_secs(60);
    let service = CalibrationProjectionService::with_config(store.clone(), config).unwrap();

    for i in 0..5u32 {
        let receipt = service
            .ingest_pair(&ResolvedPairSubmission {
                cohort_id: cohort_id.clone(),
                request_key: format!("shutdown-req-{i}"),
                predicted_bps: 6500,
                observed: i % 2 == 0,
                predicted_at: 100 + i64::from(i),
                resolved_at: 200 + i64::from(i),
                policy_id: None,
                source: "native".into(),
            })
            .await
            .unwrap();
        assert!(receipt.reconciliation_pending);
    }

    // Snapshot has not been materialized yet because debounce is 60s.
    assert!(store
        .load_latest_calibration_snapshot(cohort_digest)
        .await
        .unwrap()
        .is_none());

    // Graceful shutdown must drain queued cohorts immediately before returning.
    service.shutdown().await.unwrap();

    let (snapshot_row, _, _) = store
        .load_latest_calibration_snapshot(cohort_digest)
        .await
        .unwrap()
        .expect("shutdown must materialize queued cohort snapshot");
    assert_eq!(snapshot_row.sample_count, 5);
    assert_eq!(snapshot_row.status, "DescriptiveMetricsAvailable");
}

#[tokio::test]
async fn calibration_restart_recovers_stale_cohorts_with_tenant_isolation() {
    let url = test_db_url();
    let tenant_a = format!("cal-rec-a-{}", uuid::Uuid::new_v4());
    let tenant_b = format!("cal-rec-b-{}", uuid::Uuid::new_v4());
    let store_a = Arc::new(PgWormGraph::connect(&url, &tenant_a).await.unwrap());
    let store_b = Arc::new(PgWormGraph::connect(&url, &tenant_b).await.unwrap());

    let cohort_id = format!("recover-shared-name-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    // Simulate pairs persisted right before an unclean crash (no snapshot materialized yet)
    // in both tenants independently.
    for (store, key) in [(&store_a, "crash-a-1"), (&store_b, "crash-b-1")] {
        let pred_payload_digest = prediction_payload_digest(cohort_digest, 7000, 100).unwrap();
        let pred_ref = Digest32::blake3(b"test:recover:pred", key.as_bytes());
        let out_payload_digest = outcome_payload_digest(pred_ref, true, 200).unwrap();
        let out_ref = Digest32::blake3(b"test:recover:out", key.as_bytes());

        let pred_env = EvidenceEnvelope {
            record_hash: pred_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort_digest,
            payload_digest: pred_payload_digest,
            policy_digest: None,
            causal_parents: vec![],
        };
        let out_env = EvidenceEnvelope {
            record_hash: out_ref,
            kind: OUTCOME_KIND.into(),
            subject: pred_ref,
            payload_digest: out_payload_digest,
            policy_digest: None,
            causal_parents: vec![pred_ref],
        };
        let pair = CalibrationPairRow {
            cohort_digest,
            prediction_ref: pred_ref,
            outcome_ref: out_ref,
            predicted_bps: 7000,
            observed: true,
            predicted_at: 100,
            resolved_at: 200,
            policy_digest: None,
            source: "native".into(),
        };
        store
            .commit_calibration_pair(&pred_env, b"{}", &out_env, b"{}", &pair)
            .await
            .unwrap();
    }

    // Startup recovery for tenant_a must recover ONLY tenant_a's cohort.
    let service_a = CalibrationProjectionService::new(store_a.clone(), 1).unwrap();
    let recovered_a = service_a.recover_pending_cohorts().await.unwrap();
    assert_eq!(recovered_a, 1);
    assert_eq!(
        store_a
            .load_latest_calibration_snapshot_summary(cohort_digest)
            .await
            .unwrap()
            .unwrap()
            .sample_count,
        1
    );
    assert!(
        store_b
            .load_latest_calibration_snapshot_summary(cohort_digest)
            .await
            .unwrap()
            .is_none(),
        "tenant_a recovery must never touch tenant_b"
    );

    // Startup recovery for tenant_b recovers tenant_b's cohort.
    let service_b = CalibrationProjectionService::new(store_b.clone(), 1).unwrap();
    let recovered_b = service_b.recover_pending_cohorts().await.unwrap();
    assert_eq!(recovered_b, 1);
    assert_eq!(
        store_b
            .load_latest_calibration_snapshot_summary(cohort_digest)
            .await
            .unwrap()
            .unwrap()
            .sample_count,
        1
    );

    service_a.shutdown().await.unwrap();
    service_b.shutdown().await.unwrap();
}

/// Latency scaling benchmark: confirms `POST /v1/calibration/pairs` stays O(1)
/// as cohort size grows from 100 to 10,000 resolved pairs.
///
/// Run with:
/// `cargo test --locked -p arkhe-runtime --features postgres-integration --test calibration_postgres calibration_pairs_http_latency_constant_from_100_to_10000_pairs -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn calibration_pairs_http_latency_constant_from_100_to_10000_pairs() {
    let url = test_db_url();
    let tenant = format!("cal-bench-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let cohort_id = format!("bench-cohort-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    // Use a long debounce window so background O(N) scans do not compete with
    // the HTTP write latency measurement itself.
    let mut config = CalibrationReconcilerConfig::new(20);
    config.debounce_window = Duration::from_secs(300);
    let service =
        Arc::new(CalibrationProjectionService::with_config(store.clone(), config).unwrap());
    let token = "bench-token";
    let app = calibration::router(Arc::new(CalibrationEndpoint {
        service: service.clone(),
        token: token.into(),
    }));

    async fn seed_pairs(store: &PgWormGraph, cohort_digest: Digest32, start: u32, end: u32) {
        let mut futs = Vec::with_capacity(8);
        for i in start..end {
            let key = format!("seed-pair-{i}");
            let pred_payload_digest = prediction_payload_digest(
                cohort_digest,
                6000 + (i % 4) as u16 * 1000,
                100 + i64::from(i),
            )
            .unwrap();
            let pred_ref = Digest32::blake3(b"bench:pred", key.as_bytes());
            let out_payload_digest =
                outcome_payload_digest(pred_ref, i % 2 == 0, 200 + i64::from(i)).unwrap();
            let out_ref = Digest32::blake3(b"bench:out", key.as_bytes());
            let pred_env = EvidenceEnvelope {
                record_hash: pred_ref,
                kind: PREDICTION_KIND.into(),
                subject: cohort_digest,
                payload_digest: pred_payload_digest,
                policy_digest: None,
                causal_parents: vec![],
            };
            let out_env = EvidenceEnvelope {
                record_hash: out_ref,
                kind: OUTCOME_KIND.into(),
                subject: pred_ref,
                payload_digest: out_payload_digest,
                policy_digest: None,
                causal_parents: vec![pred_ref],
            };
            let pair = CalibrationPairRow {
                cohort_digest,
                prediction_ref: pred_ref,
                outcome_ref: out_ref,
                predicted_bps: 6000 + (i % 4) as u16 * 1000,
                observed: i % 2 == 0,
                predicted_at: 100 + i64::from(i),
                resolved_at: 200 + i64::from(i),
                policy_digest: None,
                source: "intra".into(),
            };
            futs.push(async move {
                store
                    .commit_calibration_pair(&pred_env, b"{}", &out_env, b"{}", &pair)
                    .await
                    .unwrap();
            });
            if futs.len() == 8 {
                futures_join_all(std::mem::take(&mut futs)).await;
            }
        }
        if !futs.is_empty() {
            futures_join_all(futs).await;
        }
    }

    async fn futures_join_all<F: std::future::Future<Output = ()>>(futs: Vec<F>) {
        for f in futs {
            f.await;
        }
    }

    async fn measure_http_writes(
        app: &axum::Router,
        token: &str,
        cohort_id: &str,
        prefix: &str,
        count: u32,
    ) -> Vec<Duration> {
        let mut latencies = Vec::with_capacity(count as usize);
        for i in 0..count {
            let body = serde_json::to_vec(&json!({
                "cohort_id": cohort_id,
                "request_key": format!("{prefix}-{i}"),
                "predicted_bps": 7200,
                "observed": i % 2 == 0,
                "predicted_at": 100_000 + i64::from(i),
                "resolved_at": 200_000 + i64::from(i),
                "source": "intra"
            }))
            .unwrap();
            let started = Instant::now();
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/calibration/pairs")
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(resp.status(), StatusCode::OK);
            latencies.push(elapsed);
        }
        latencies.sort();
        latencies
    }

    // 1. Seed cohort to 100 pairs and measure 20 HTTP writes.
    seed_pairs(&store, cohort_digest, 0, 100).await;
    let lat_100 = measure_http_writes(&app, token, &cohort_id, "bench-100", 20).await;
    let p50_100 = lat_100[lat_100.len() / 2];
    let p95_100 = lat_100[(lat_100.len() * 95) / 100];

    // 2. Seed cohort up to 10,000 pairs and measure 20 HTTP writes.
    seed_pairs(&store, cohort_digest, 100, 10_000).await;
    let lat_10k = measure_http_writes(&app, token, &cohort_id, "bench-10k", 20).await;
    let p50_10k = lat_10k[lat_10k.len() / 2];
    let p95_10k = lat_10k[(lat_10k.len() * 95) / 100];

    println!(
        "POST /v1/calibration/pairs latency @ N=100:    p50={:?}, p95={:?}",
        p50_100, p95_100
    );
    println!(
        "POST /v1/calibration/pairs latency @ N=10,000: p50={:?}, p95={:?}",
        p50_10k, p95_10k
    );

    // At 100x cohort size, O(1) write latency must remain constant (well within 3x + 25ms jitter).
    let upper_bound = p50_100.saturating_mul(3) + Duration::from_millis(25);
    assert!(
        p50_10k <= upper_bound,
        "expected O(1) write latency at N=10,000 (p50={p50_10k:?}) <= {upper_bound:?} (N=100 p50={p50_100:?})"
    );

    // Verify zero synchronous reconciliations occurred during the HTTP writes.
    assert_eq!(service.stats().reconcile_executions, 0);

    // Graceful shutdown reconciles all 10,040 pairs into one canonical snapshot.
    service.shutdown().await.unwrap();
    let (final_snap, _, _) = store
        .load_latest_calibration_snapshot(cohort_digest)
        .await
        .unwrap()
        .expect("shutdown must materialize 10,040-pair snapshot");
    assert_eq!(final_snap.sample_count, 10_040);
}
