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

#[tokio::test]
async fn ingest_pair_and_ingest_outcome_never_invoke_full_cohort_scan_with_checkpoint() {
    use arkhe_metacognition::self_model::{calibrate_history, ResolvedPrediction};

    let url = test_db_url();
    let tenant = format!("cal-reg-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let service = CalibrationProjectionService::new(store.clone(), 10).unwrap();
    let cohort_id = format!("model-reg-v1/task-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    // Seed 50 resolved pairs so a persisted CohortAccumulator checkpoint exists.
    for i in 0..50u32 {
        let predicted_bps = ((i % 10) * 1000 + 250) as u16;
        let observed = i % 3 != 0;
        service
            .ingest_pair(&ResolvedPairSubmission {
                cohort_id: cohort_id.clone(),
                request_key: format!("seed-{i}"),
                predicted_bps,
                observed,
                predicted_at: 1_000 + i64::from(i),
                resolved_at: 2_000 + i64::from(i),
                policy_id: Some("policy-reg".into()),
                source: "intra".into(),
            })
            .await
            .unwrap();
    }

    // 1. Assert ingest_pair performs zero full-cohort scans and loads only 1 delta row.
    store.reset_calibration_scan_stats();
    let pair_51 = service
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: cohort_id.clone(),
            request_key: "delta-pair-51".into(),
            predicted_bps: 7500,
            observed: true,
            predicted_at: 3_000,
            resolved_at: 4_000,
            policy_id: Some("policy-reg".into()),
            source: "intra".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        store.calibration_full_scans(),
        0,
        "ingest_pair must never invoke unbounded load_calibration_pairs when checkpoint exists"
    );
    assert_eq!(
        store.calibration_delta_rows_loaded(),
        1,
        "ingest_pair must load only the 1 newly inserted delta pair"
    );
    assert_eq!(pair_51.snapshot.summary.sample_count, 51);
    assert_eq!(
        pair_51.snapshot.worker_record.evidence_refs.len(),
        3,
        "incremental WorkerExecutionRecord must bind only [prev_snapshot_digest, prediction_ref, outcome_ref]"
    );

    // 2. Assert ingest_outcome performs zero full-cohort scans and loads only 1 delta row.
    let pred_52 = service
        .ingest_prediction(&PredictionSubmission {
            cohort_id: cohort_id.clone(),
            request_key: "delta-outcome-52".into(),
            predicted_bps: 8200,
            predicted_at: 3_100,
            policy_id: Some("policy-reg".into()),
            source: "native".into(),
        })
        .await
        .unwrap();
    store.reset_calibration_scan_stats();
    let pair_52 = service
        .ingest_outcome(&OutcomeSubmission {
            prediction_ref: pred_52.prediction_ref.to_hex(),
            observed: false,
            resolved_at: 4_100,
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        store.calibration_full_scans(),
        0,
        "ingest_outcome must never invoke unbounded load_calibration_pairs when checkpoint exists"
    );
    assert_eq!(
        store.calibration_delta_rows_loaded(),
        1,
        "ingest_outcome must load only the 1 newly inserted delta pair"
    );
    assert_eq!(pair_52.snapshot.summary.sample_count, 52);
    assert_eq!(
        pair_52.snapshot.worker_record.evidence_refs.len(),
        3,
        "incremental WorkerExecutionRecord must bind only [prev_snapshot_digest, prediction_ref, outcome_ref]"
    );
    assert_eq!(
        pair_52.snapshot.worker_record.evidence_refs[0],
        pair_51.snapshot.summary.report_digest
    );

    // 3. Verify incremental report metrics match offline full-history calibrate_history exactly.
    let all_rows = store.load_calibration_pairs(cohort_digest).await.unwrap();
    assert_eq!(all_rows.len(), 52);
    let mut samples = Vec::with_capacity(all_rows.len());
    let mut envelopes = Vec::with_capacity(all_rows.len() * 2);
    for (pair, pred_env, out_env) in all_rows {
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
    let (batch_report, _) = calibrate_history(cohort_digest, 10, &samples, &reader).unwrap();
    let inc_report = &pair_52.snapshot.report;
    assert_eq!(inc_report.status(), batch_report.status());
    assert_eq!(inc_report.count(), batch_report.count());
    assert_eq!(inc_report.brier_score_ppm(), batch_report.brier_score_ppm());
    assert_eq!(
        inc_report.expected_calibration_error_bps(),
        batch_report.expected_calibration_error_bps()
    );
    assert_eq!(
        inc_report.mean_prediction_bps(),
        batch_report.mean_prediction_bps()
    );
    assert_eq!(
        inc_report.observed_success_bps(),
        batch_report.observed_success_bps()
    );
    assert_eq!(inc_report.bins(), batch_report.bins());
    assert_ne!(
        inc_report.history_digest(),
        batch_report.history_digest(),
        "v2 chained history_digest must be domain-separated from legacy v1 digest"
    );
}

#[tokio::test]
async fn full_rebuild_from_sequence_one_matches_incremental_digests() {
    let url = test_db_url();
    let tenant_inc = format!("cal-inc-{}", uuid::Uuid::new_v4());
    let tenant_reb = format!("cal-reb-{}", uuid::Uuid::new_v4());
    let store_inc = Arc::new(PgWormGraph::connect(&url, &tenant_inc).await.unwrap());
    let store_reb = Arc::new(PgWormGraph::connect(&url, &tenant_reb).await.unwrap());
    let svc_inc = CalibrationProjectionService::new(store_inc.clone(), 5).unwrap();
    let svc_reb = CalibrationProjectionService::new(store_reb.clone(), 5).unwrap();

    let cohort_id = format!("model-rebuild-v1/task-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    // 1. Ingest 10 pairs incrementally into tenant_inc.
    let mut last_inc = None;
    for i in 0..10u32 {
        let receipt = svc_inc
            .ingest_pair(&ResolvedPairSubmission {
                cohort_id: cohort_id.clone(),
                request_key: format!("reb-{i}"),
                predicted_bps: ((i * 950) % 10_000) as u16,
                observed: i % 2 == 0,
                predicted_at: 500 + i64::from(i),
                resolved_at: 1500 + i64::from(i),
                policy_id: Some("policy-reb".into()),
                source: "intra".into(),
            })
            .await
            .unwrap();
        last_inc = Some(receipt);
    }
    let inc_snap = last_inc.unwrap().snapshot;

    // 2. Copy the exact 10 pairs in sequence order into tenant_reb without any snapshots,
    //    then run reconcile_cohort once to rebuild from sequence 1.
    let sequenced = store_inc
        .load_calibration_pairs_after(cohort_digest, 0)
        .await
        .unwrap();
    assert_eq!(sequenced.len(), 10);
    for row in &sequenced {
        let pred_bytes = store_inc
            .canonical_object("CalibrationPrediction", row.pair.prediction_ref)
            .await
            .unwrap()
            .unwrap();
        let out_bytes = store_inc
            .canonical_object("CalibrationOutcome", row.pair.outcome_ref)
            .await
            .unwrap()
            .unwrap();
        store_reb
            .commit_calibration_pair(
                &row.prediction_envelope,
                &pred_bytes,
                &row.outcome_envelope,
                &out_bytes,
                &row.pair,
            )
            .await
            .unwrap();
    }

    let rebuilt = svc_reb.reconcile_cohort(cohort_digest).await.unwrap();
    assert_eq!(rebuilt.summary.sample_count, inc_snap.summary.sample_count);
    assert_eq!(
        rebuilt.summary.history_digest,
        inc_snap.summary.history_digest
    );
    assert_eq!(
        rebuilt.summary.report_digest,
        inc_snap.summary.report_digest
    );
    assert_eq!(rebuilt.report, inc_snap.report);
}

#[tokio::test]
#[ignore = "scalability benchmark at 100, 1000, and 10000 pairs; run with --ignored --nocapture"]
async fn benchmark_ingest_pair_scales_o1_at_100_1000_10000() {
    use arkhe_metacognition::self_model::{calibrate_history, ResolvedPrediction};
    use std::time::Instant;

    let url = test_db_url();
    let tenant = format!("cal-bench-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let service = CalibrationProjectionService::new(store.clone(), 20).unwrap();
    let cohort_id = format!("model-bench-v1/task-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

    const MEASURE_WINDOW: usize = 25;
    let tiers = [100usize, 1_000usize, 10_000usize];
    let mut ingested = 0usize;
    let mut p95_by_tier = Vec::new();

    for &target in &tiers {
        // Seed up to (target - MEASURE_WINDOW) using fast pair-only writes + single reconcile checkpoint.
        let seed_until = target - MEASURE_WINDOW;
        while ingested < seed_until {
            let i = ingested as u32;
            let req = ResolvedPairSubmission {
                cohort_id: cohort_id.clone(),
                request_key: format!("bench-{i}"),
                predicted_bps: ((i % 10) * 1000 + 500) as u16,
                observed: i % 2 == 0,
                predicted_at: 10_000 + i64::from(i),
                resolved_at: 20_000 + i64::from(i),
                policy_id: Some("policy-bench".into()),
                source: "intra".into(),
            };
            // Commit pair directly without reconciling every seed step, then checkpoint once before measurement.
            let cohort_dig = cohort_digest;
            let policy_dig = Some(Digest32::blake3(
                b"AKG:CALIBRATION:POLICY:v1\0",
                b"policy-bench",
            ));
            let pred_payload_digest = arkhe_metacognition::self_model::prediction_payload_digest(
                cohort_dig,
                req.predicted_bps,
                req.predicted_at,
            )
            .unwrap();
            let pred_payload_bytes = arkhe_core::canonical::encode_value(&json!({
                "type": arkhe_metacognition::self_model::PREDICTION_KIND,
                "input_digest": cohort_dig,
                "predicted_bps": req.predicted_bps,
                "predicted_at": req.predicted_at,
            }));
            let pred_record_bytes = arkhe_core::canonical::encode_value(&json!({
                "kind": arkhe_metacognition::self_model::PREDICTION_KIND,
                "cohort": cohort_dig,
                "request_key": req.request_key,
                "payload_digest": pred_payload_digest,
                "policy_digest": policy_dig,
            }));
            let prediction_ref =
                Digest32::blake3(b"AKG:CALIBRATION:RECORD:v1\0", &pred_record_bytes);
            let pred_env = arkhe_cognition_sdk::EvidenceEnvelope {
                record_hash: prediction_ref,
                kind: arkhe_metacognition::self_model::PREDICTION_KIND.into(),
                subject: cohort_dig,
                payload_digest: pred_payload_digest,
                policy_digest: policy_dig,
                causal_parents: vec![],
            };
            let out_payload_digest = arkhe_metacognition::self_model::outcome_payload_digest(
                prediction_ref,
                req.observed,
                req.resolved_at,
            )
            .unwrap();
            let out_payload_bytes = arkhe_core::canonical::encode_value(&json!({
                "type": arkhe_metacognition::self_model::OUTCOME_KIND,
                "input_digest": prediction_ref,
                "observed": u8::from(req.observed),
                "resolved_at": req.resolved_at,
            }));
            let out_record_bytes = arkhe_core::canonical::encode_value(&json!({
                "kind": arkhe_metacognition::self_model::OUTCOME_KIND,
                "prediction_ref": prediction_ref,
                "payload_digest": out_payload_digest,
                "policy_digest": policy_dig,
            }));
            let outcome_ref = Digest32::blake3(b"AKG:CALIBRATION:RECORD:v1\0", &out_record_bytes);
            let out_env = arkhe_cognition_sdk::EvidenceEnvelope {
                record_hash: outcome_ref,
                kind: arkhe_metacognition::self_model::OUTCOME_KIND.into(),
                subject: prediction_ref,
                payload_digest: out_payload_digest,
                policy_digest: policy_dig,
                causal_parents: vec![prediction_ref],
            };
            let pair_row = arkhe_wormgraph::postgres::calibration::CalibrationPairRow {
                cohort_digest: cohort_dig,
                prediction_ref,
                outcome_ref,
                predicted_bps: req.predicted_bps,
                observed: req.observed,
                predicted_at: req.predicted_at,
                resolved_at: req.resolved_at,
                policy_digest: policy_dig,
                source: "intra".into(),
            };
            store
                .commit_calibration_pair(
                    &pred_env,
                    &pred_payload_bytes,
                    &out_env,
                    &out_payload_bytes,
                    &pair_row,
                )
                .await
                .unwrap();
            ingested += 1;
        }
        // Advance checkpoint up to seed_until so measured writes start from a warm checkpoint.
        let seeded = service.reconcile_cohort(cohort_digest).await.unwrap();
        assert_eq!(seeded.summary.sample_count as usize, seed_until);

        // Measure MEASURE_WINDOW sequential ingest_pair writes at this cohort size.
        store.reset_calibration_scan_stats();
        let mut latencies_us = Vec::with_capacity(MEASURE_WINDOW);
        for _ in 0..MEASURE_WINDOW {
            let i = ingested as u32;
            let start = Instant::now();
            let receipt = service
                .ingest_pair(&ResolvedPairSubmission {
                    cohort_id: cohort_id.clone(),
                    request_key: format!("bench-{i}"),
                    predicted_bps: ((i % 10) * 1000 + 500) as u16,
                    observed: i % 2 == 0,
                    predicted_at: 10_000 + i64::from(i),
                    resolved_at: 20_000 + i64::from(i),
                    policy_id: Some("policy-bench".into()),
                    source: "intra".into(),
                })
                .await
                .unwrap();
            latencies_us.push(start.elapsed().as_micros());
            ingested += 1;
            assert_eq!(receipt.snapshot.summary.sample_count as usize, ingested);
            assert_eq!(receipt.snapshot.worker_record.evidence_refs.len(), 3);
        }

        let full_scans = store.calibration_full_scans();
        let delta_rows = store.calibration_delta_rows_loaded();
        assert_eq!(full_scans, 0);
        assert_eq!(delta_rows, MEASURE_WINDOW as u64);

        latencies_us.sort_unstable();
        let p50_ms = latencies_us[MEASURE_WINDOW / 2] as f64 / 1000.0;
        let p95_ms = latencies_us[(MEASURE_WINDOW * 95) / 100] as f64 / 1000.0;
        p95_by_tier.push((target, p50_ms, p95_ms));

        // Measure O(N) baseline (full scan + calibrate_history) for comparison.
        let base_start = Instant::now();
        let all_rows = store.load_calibration_pairs(cohort_digest).await.unwrap();
        let mut samples = Vec::with_capacity(all_rows.len());
        let mut envelopes = Vec::with_capacity(all_rows.len() * 2);
        for (pair, pred_env, out_env) in all_rows {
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
        let (baseline_report, _) = calibrate_history(cohort_digest, 20, &samples, &reader).unwrap();
        let baseline_ms = base_start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(baseline_report.count() as usize, target);

        println!(
            "[BENCHMARK] N={target:>6} | incremental rows_scanned/write=1 | p50={p50_ms:>6.2}ms p95={p95_ms:>6.2}ms | O(N) baseline={baseline_ms:>8.2}ms"
        );
    }

    let p95_100 = p95_by_tier[0].2;
    let p95_10k = p95_by_tier[2].2;
    assert!(
        p95_10k <= p95_100 * 5.0 + 20.0,
        "p95 latency must stay flat from N=100 ({p95_100:.2}ms) to N=10000 ({p95_10k:.2}ms)"
    );
}
