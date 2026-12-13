#![cfg(feature = "postgres-integration")]

use arkhe_cognition_sdk::{Digest32, EvidenceEnvelope};
use arkhe_core::canonical::encode_value;
use arkhe_metacognition::self_model::{
    outcome_payload_digest, prediction_payload_digest, OUTCOME_KIND, PREDICTION_KIND,
};
use arkhe_runtime::calibration::{
    cohort_digest_for_id, CalibrationCacheConfig, CalibrationProjectionService,
    CohortProjectionCache, OutcomeSubmission, PredictionSubmission, ResolvedPairSubmission,
};
use arkhe_wormgraph::postgres::{calibration::CalibrationPairRow, PgWormGraph};
use serde_json::json;
use std::{sync::Arc, time::Instant};

const RECORD_DOMAIN: &[u8] = b"AKG:CALIBRATION:RECORD:v1\0";

fn test_db_url() -> String {
    std::env::var("ARKHE_TEST_DATABASE_URL").expect("real non-admin PostgreSQL URL is required")
}

async fn seed_pairs_via_wormgraph(
    store: &Arc<PgWormGraph>,
    cohort_id: &str,
    cohort_digest: Digest32,
    count: usize,
) {
    let concurrency = 5usize;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut handles = Vec::with_capacity(count);

    for i in 0..count {
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let store = Arc::clone(store);
        let cohort_id = cohort_id.to_owned();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let predicted_bps = ((i % 10) as u16) * 1000 + 500;
            let observed = i % 3 != 0;
            let predicted_at = 1_000 + (i as i64) * 10;
            let resolved_at = predicted_at + 5;
            let request_key = format!("seed-pair-{i}");

            let pred_payload_digest =
                prediction_payload_digest(cohort_digest, predicted_bps, predicted_at).unwrap();
            let pred_payload_bytes = encode_value(&json!({
                "type": PREDICTION_KIND,
                "input_digest": cohort_digest,
                "predicted_bps": predicted_bps,
                "predicted_at": predicted_at,
            }));
            let pred_record_bytes = encode_value(&json!({
                "kind": PREDICTION_KIND,
                "cohort": cohort_digest,
                "request_key": request_key,
                "payload_digest": pred_payload_digest,
                "policy_digest": Option::<Digest32>::None,
            }));
            let prediction_ref = Digest32::blake3(RECORD_DOMAIN, &pred_record_bytes);
            let pred_envelope = EvidenceEnvelope {
                record_hash: prediction_ref,
                kind: PREDICTION_KIND.into(),
                subject: cohort_digest,
                payload_digest: pred_payload_digest,
                policy_digest: None,
                causal_parents: vec![],
            };

            let out_payload_digest =
                outcome_payload_digest(prediction_ref, observed, resolved_at).unwrap();
            let out_payload_bytes = encode_value(&json!({
                "type": OUTCOME_KIND,
                "input_digest": prediction_ref,
                "observed": u8::from(observed),
                "resolved_at": resolved_at,
            }));
            let out_record_bytes = encode_value(&json!({
                "kind": OUTCOME_KIND,
                "prediction_ref": prediction_ref,
                "payload_digest": out_payload_digest,
                "policy_digest": Option::<Digest32>::None,
            }));
            let outcome_ref = Digest32::blake3(RECORD_DOMAIN, &out_record_bytes);
            let out_envelope = EvidenceEnvelope {
                record_hash: outcome_ref,
                kind: OUTCOME_KIND.into(),
                subject: prediction_ref,
                payload_digest: out_payload_digest,
                policy_digest: None,
                causal_parents: vec![prediction_ref],
            };

            let meta_bytes = serde_json::to_vec(&json!({
                "cohort_id": cohort_id,
                "cohort_digest": cohort_digest.to_hex(),
                "request_key": request_key,
                "predicted_bps": predicted_bps,
                "predicted_at": predicted_at,
                "policy_id": Option::<String>::None,
                "policy_digest": Option::<String>::None,
                "source": "native",
                "record_bytes_hex": hex::encode(&pred_record_bytes),
                "payload_bytes_hex": hex::encode(&pred_payload_bytes),
            }))
            .unwrap();

            let pair = CalibrationPairRow {
                cohort_digest,
                prediction_ref,
                outcome_ref,
                predicted_bps,
                observed,
                predicted_at,
                resolved_at,
                policy_digest: None,
                source: "native".into(),
            };

            store
                .commit_calibration_pair(
                    &pred_envelope,
                    &meta_bytes,
                    &out_envelope,
                    &out_payload_bytes,
                    &pair,
                )
                .await
                .unwrap();
        }));
    }

    for h in handles {
        h.await.unwrap();
    }
}

#[tokio::test]
async fn calibration_cache_warm_delta_reads_lru_eviction_and_tenant_isolation() {
    let url = test_db_url();
    let tenant_a = format!("cal-cache-a-{}", uuid::Uuid::new_v4());
    let tenant_b = format!("cal-cache-b-{}", uuid::Uuid::new_v4());
    let store_a = Arc::new(PgWormGraph::connect(&url, &tenant_a).await.unwrap());
    let store_b = Arc::new(PgWormGraph::connect(&url, &tenant_b).await.unwrap());

    // 1. Cold-start hydration followed by O(1) warm delta reads for ingest_pair & ingest_outcome.
    let service = CalibrationProjectionService::new(store_a.clone(), 4).unwrap();
    let cohort_1 = format!("cache-cohort-1-{}", uuid::Uuid::new_v4());
    let cohort_1_digest = cohort_digest_for_id(&cohort_1).unwrap();

    let first = service
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: cohort_1.clone(),
            request_key: "warm-1".into(),
            predicted_bps: 7000,
            observed: true,
            predicted_at: 100,
            resolved_at: 200,
            policy_id: Some("policy-v1".into()),
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(first.snapshot.summary.sample_count, 1);
    let stats = service.cache_stats();
    assert_eq!(stats.full_loads, 1);
    assert_eq!(stats.delta_loads, 0);
    assert_eq!(stats.full_rows_read, 1);

    // Warm ingest_pair must perform a 1-row delta read.
    let second = service
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: cohort_1.clone(),
            request_key: "warm-2".into(),
            predicted_bps: 7200,
            observed: false,
            predicted_at: 110,
            resolved_at: 210,
            policy_id: Some("policy-v1".into()),
            source: "intra".into(),
        })
        .await
        .unwrap();
    assert_eq!(second.snapshot.summary.sample_count, 2);
    let stats = service.cache_stats();
    assert_eq!(stats.full_loads, 1);
    assert_eq!(stats.delta_loads, 1);
    assert_eq!(stats.delta_rows_read, 1);

    // Warm ingest_outcome must also perform a 1-row delta read.
    let pred3 = service
        .ingest_prediction(&PredictionSubmission {
            cohort_id: cohort_1.clone(),
            request_key: "warm-3".into(),
            predicted_bps: 7400,
            predicted_at: 120,
            policy_id: Some("policy-v1".into()),
            source: "native".into(),
        })
        .await
        .unwrap();
    let third = service
        .ingest_outcome(&OutcomeSubmission {
            prediction_ref: pred3.prediction_ref.to_hex(),
            observed: true,
            resolved_at: 220,
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(third.snapshot.summary.sample_count, 3);
    let stats = service.cache_stats();
    assert_eq!(stats.full_loads, 1);
    assert_eq!(stats.delta_loads, 2);
    assert_eq!(stats.delta_rows_read, 2);

    // Direct PgWormGraph::load_calibration_pairs_since cursor check.
    let all_seq = store_a
        .load_calibration_pairs_with_sequence(cohort_1_digest)
        .await
        .unwrap();
    assert_eq!(all_seq.len(), 3);
    assert!(all_seq[0].pair_sequence < all_seq[1].pair_sequence);
    assert!(all_seq[1].pair_sequence < all_seq[2].pair_sequence);
    let since_first = store_a
        .load_calibration_pairs_since(cohort_1_digest, all_seq[0].pair_sequence)
        .await
        .unwrap();
    assert_eq!(since_first.len(), 2);
    assert_eq!(since_first[0].pair_sequence, all_seq[1].pair_sequence);
    assert_eq!(since_first[1].pair_sequence, all_seq[2].pair_sequence);
    let since_last = store_a
        .load_calibration_pairs_since(cohort_1_digest, all_seq[2].pair_sequence)
        .await
        .unwrap();
    assert!(since_last.is_empty());

    // 2. LRU eviction by max_cohorts cap.
    let lru_service = CalibrationProjectionService::with_cache_config(
        store_a.clone(),
        2,
        CalibrationCacheConfig {
            max_cohorts: 2,
            max_memory_bytes: 64 * 1024 * 1024,
        },
    )
    .unwrap();
    let c_a = format!("lru-a-{}", uuid::Uuid::new_v4());
    let c_b = format!("lru-b-{}", uuid::Uuid::new_v4());
    let c_c = format!("lru-c-{}", uuid::Uuid::new_v4());

    for (cid, key) in [(&c_a, "k1"), (&c_b, "k1")] {
        lru_service
            .ingest_pair(&ResolvedPairSubmission {
                cohort_id: cid.clone(),
                request_key: key.into(),
                predicted_bps: 7000,
                observed: true,
                predicted_at: 100,
                resolved_at: 200,
                policy_id: None,
                source: "native".into(),
            })
            .await
            .unwrap();
    }
    // Touch c_a so c_b becomes LRU.
    lru_service
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: c_a.clone(),
            request_key: "k2".into(),
            predicted_bps: 7100,
            observed: true,
            predicted_at: 110,
            resolved_at: 210,
            policy_id: None,
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(lru_service.cache_stats().full_loads, 2);
    assert_eq!(lru_service.cache_stats().delta_loads, 1);

    // Insert c_c -> evicts c_b.
    lru_service
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: c_c.clone(),
            request_key: "k1".into(),
            predicted_bps: 7200,
            observed: false,
            predicted_at: 100,
            resolved_at: 200,
            policy_id: None,
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(lru_service.cache_stats().cached_cohorts, 2);
    assert_eq!(lru_service.cache_stats().evictions, 1);

    // Writing to evicted c_b triggers a full hydration (full_loads increments).
    let full_before = lru_service.cache_stats().full_loads;
    let rebuilt_b = lru_service
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: c_b.clone(),
            request_key: "k2".into(),
            predicted_bps: 7300,
            observed: true,
            predicted_at: 110,
            resolved_at: 210,
            policy_id: None,
            source: "native".into(),
        })
        .await
        .unwrap();
    assert_eq!(rebuilt_b.snapshot.summary.sample_count, 2);
    assert_eq!(lru_service.cache_stats().full_loads, full_before + 1);

    // 3. Strict tenant key separation on a shared CohortProjectionCache.
    let shared_cache =
        Arc::new(CohortProjectionCache::new(CalibrationCacheConfig::default()).unwrap());
    let svc_a = CalibrationProjectionService::with_shared_cache(
        store_a.clone(),
        2,
        Arc::clone(&shared_cache),
    )
    .unwrap();
    let svc_b = CalibrationProjectionService::with_shared_cache(
        store_b.clone(),
        2,
        Arc::clone(&shared_cache),
    )
    .unwrap();
    let shared_cohort_id = format!("shared-tenant-cohort-{}", uuid::Uuid::new_v4());

    let res_a1 = svc_a
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: shared_cohort_id.clone(),
            request_key: "ta-1".into(),
            predicted_bps: 9000,
            observed: true,
            predicted_at: 100,
            resolved_at: 200,
            policy_id: None,
            source: "native".into(),
        })
        .await
        .unwrap();
    let res_a2 = svc_a
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: shared_cohort_id.clone(),
            request_key: "ta-2".into(),
            predicted_bps: 9100,
            observed: true,
            predicted_at: 110,
            resolved_at: 210,
            policy_id: None,
            source: "native".into(),
        })
        .await
        .unwrap();
    let res_b1 = svc_b
        .ingest_pair(&ResolvedPairSubmission {
            cohort_id: shared_cohort_id.clone(),
            request_key: "tb-1".into(),
            predicted_bps: 1000,
            observed: false,
            predicted_at: 100,
            resolved_at: 200,
            policy_id: None,
            source: "native".into(),
        })
        .await
        .unwrap();

    assert_eq!(res_a1.snapshot.summary.sample_count, 1);
    assert_eq!(res_a2.snapshot.summary.sample_count, 2);
    assert_eq!(res_b1.snapshot.summary.sample_count, 1);
    assert_ne!(
        res_a2.snapshot.summary.history_digest,
        res_b1.snapshot.summary.history_digest
    );
    assert_eq!(shared_cache.stats().cached_cohorts, 2);
}

#[tokio::test]
async fn calibration_cache_benchmark_1000_and_10000_pairs() {
    let url = test_db_url();

    for target_pairs in [1_000usize, 10_000usize] {
        let tenant = format!("cal-bench-{target_pairs}-{}", uuid::Uuid::new_v4());
        let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
        let cohort_id = format!("bench-cohort-{target_pairs}-{}", uuid::Uuid::new_v4());
        let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();

        let seed_count = target_pairs - 1;
        seed_pairs_via_wormgraph(&store, &cohort_id, cohort_digest, seed_count).await;

        let service = CalibrationProjectionService::new(store.clone(), 20).unwrap();

        // Cold hydration once.
        let cold_start = Instant::now();
        let hydrated = service.reconcile_cohort(cohort_digest).await.unwrap();
        let cold_elapsed = cold_start.elapsed();
        assert_eq!(hydrated.summary.sample_count, seed_count as u32);
        let stats_after_cold = service.cache_stats();
        assert_eq!(stats_after_cold.full_loads, 1);
        assert_eq!(stats_after_cold.full_rows_read, seed_count as u64);
        assert_eq!(stats_after_cold.delta_loads, 0);

        // Warm ingest_pair writes at N = 1,000 and N = 10,000 must read exactly 1 row each.
        let mut last_receipt = None;
        for extra in 0..3usize {
            let before = service.cache_stats();
            let warm_start = Instant::now();
            let receipt = service
                .ingest_pair(&ResolvedPairSubmission {
                    cohort_id: cohort_id.clone(),
                    request_key: format!("warm-bench-{target_pairs}-{extra}"),
                    predicted_bps: 7500,
                    observed: true,
                    predicted_at: 1_000_000 + (extra as i64) * 10,
                    resolved_at: 1_000_005 + (extra as i64) * 10,
                    policy_id: None,
                    source: "native".into(),
                })
                .await
                .unwrap();
            let warm_elapsed = warm_start.elapsed();
            let after = service.cache_stats();

            assert_eq!(
                after.full_loads, before.full_loads,
                "warm ingest_pair at N={target_pairs} must not trigger full load"
            );
            assert_eq!(after.delta_loads, before.delta_loads + 1);
            assert_eq!(
                after.delta_rows_read - before.delta_rows_read,
                1,
                "warm ingest_pair at N={target_pairs} must read exactly 1 row from PostgreSQL"
            );
            println!(
                "[bench N={}] warm ingest_pair #{}: pg_rows_read=1, elapsed={:?} (cold hydration {:?})",
                target_pairs + extra,
                extra + 1,
                warm_elapsed,
                cold_elapsed
            );
            last_receipt = Some(receipt);
        }

        // Verify byte-identical report_digest and history_digest against a fresh cold service.
        let warm_final = last_receipt.unwrap();
        let cold_service = CalibrationProjectionService::new(store.clone(), 20).unwrap();
        let cold_final = cold_service.reconcile_cohort(cohort_digest).await.unwrap();
        assert_eq!(
            warm_final.snapshot.summary.report_digest,
            cold_final.summary.report_digest
        );
        assert_eq!(
            warm_final.snapshot.summary.history_digest,
            cold_final.summary.history_digest
        );
        assert_eq!(
            warm_final.snapshot.summary.sample_count,
            (target_pairs + 2) as u32
        );
    }
}
