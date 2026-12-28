mod support;
use arkhe_ask::{
    events::{EventPublisher, KafkaBus, PgProofJournal, ProofJournal, VerifiedEvent},
    pipeline::{CitationProof, GeneratedAnswer, LlmProvider, StoredChunk},
    providers::{EchoProvider, InMemoryStore},
    router_with_journal,
};
use arkhe_core::{evidence::EvidenceReader, Digest32};
use arkhe_rag::ncm_harness::ClaimData;
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use support::{cleanup, fixture};
use tower::ServiceExt;

struct Spy {
    calls: AtomicUsize,
    fail: bool,
}
#[async_trait]
impl ProofJournal for Spy {
    async fn record(&self, _proof: &CitationProof) -> Result<String, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err("unavailable".into())
        } else {
            Ok("spy-receipt-id".into())
        }
    }
}
struct Hallucinating;
#[async_trait]
impl LlmProvider for Hallucinating {
    async fn answer(&self, _: &str, _: &[StoredChunk]) -> Result<GeneratedAnswer, String> {
        Ok(GeneratedAnswer {
            answer: "Sydney".into(),
            claims: vec![ClaimData {
                text: "Sydney is in Victoria.".into(),
                evidence_id: "e1".into(),
            }],
        })
    }
}
fn corpus() -> Box<InMemoryStore> {
    Box::new(InMemoryStore {
        chunks: vec![StoredChunk {
            tenant_id: "tenant-a".into(),
            id: "e1".into(),
            text: "Melbourne is in Victoria.".into(),
        }],
    })
}
fn request() -> Request<Body> {
    Request::post("/v1/ask")
        .header("content-type", "application/json")
        .header("x-tenant-id", "tenant-a")
        .body(Body::from(r#"{"query":"evidence"}"#))
        .unwrap()
}
#[tokio::test]
async fn only_verified_responses_are_journaled_and_storage_failure_withholds_answer() {
    let spy = Arc::new(Spy {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let refused = router_with_journal(corpus(), Box::new(Hallucinating), None, spy.clone())
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(spy.calls.load(Ordering::SeqCst), 0);
    let accepted = router_with_journal(corpus(), Box::new(EchoProvider), None, spy.clone())
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(spy.calls.load(Ordering::SeqCst), 1);
    let failing = Arc::new(Spy {
        calls: AtomicUsize::new(0),
        fail: true,
    });
    let response = router_with_journal(corpus(), Box::new(EchoProvider), None, failing)
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["status"], 503);
    assert_eq!(body["code"], "proof_journal_unavailable");
    assert_eq!(body["error"], "proof_journal_unavailable");
    assert!(body["type"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(body["title"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(body["detail"].as_str().is_some_and(|v| !v.is_empty()));
}

fn event() -> VerifiedEvent {
    VerifiedEvent::new(CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["e1".into()],
        record_digest: Digest32::blake3(b"test", b"verified"),
    })
}
struct Offline;
#[async_trait]
impl EventPublisher for Offline {
    async fn publish(&self, _: &VerifiedEvent) -> Result<(), String> {
        Err("offline".into())
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn outbox_survives_publication_failure_and_detects_event_id_conflicts() {
    let (journal, admin, schema) = fixture().await;
    let event = event();
    journal.enqueue(&event).await.unwrap();
    journal.enqueue(&event).await.unwrap();
    assert!(journal.relay_once(&Offline).await.is_err());
    let pending = journal.pending_outbox_count().await.unwrap() as i64;
    let mut conflicting = event.clone();
    conflicting.proof.tenant_id = "tenant-b".into();
    let collision = journal.enqueue(&conflicting).await;
    cleanup(&journal, admin, schema).await;
    assert_eq!(pending, 1);
    assert!(collision.is_err());
}

#[tokio::test]
#[ignore = "requires Postgres and a provisioned single-partition Kafka topic in KAFKA_TEST_TOPIC"]
async fn kafka_replays_lost_ack_once_and_rehydrates_wormgraph() {
    let (journal, admin, schema) = fixture().await;
    let journal = Arc::new(journal);
    let topic = std::env::var("KAFKA_TEST_TOPIC").expect("dedicated empty test topic");
    let bus = KafkaBus::connect(
        std::env::var("KAFKA_BROKERS")
            .expect("KAFKA_BROKERS")
            .split(',')
            .map(str::to_string)
            .collect(),
        topic.clone(),
    )
    .await
    .unwrap();
    let initial = bus
        .partition
        .get_offset(rskafka::client::partition::OffsetAt::Latest)
        .await
        .unwrap();
    assert_eq!(initial, 0, "test topic must be fresh");
    // HTTP must enqueue an accepted proof and never enqueue a rejected answer.
    let response = router_with_journal(corpus(), Box::new(EchoProvider), None, journal.clone())
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let refused = router_with_journal(corpus(), Box::new(Hallucinating), None, journal.clone())
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let mut tx = journal.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', 'tenant-a', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let (payload,): (serde_json::Value,) =
        sqlx::query_as("SELECT payload FROM ask_verified_outbox")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    let event: VerifiedEvent = serde_json::from_value(payload).unwrap();
    struct LostAck<'a>(&'a KafkaBus);
    #[async_trait]
    impl EventPublisher for LostAck<'_> {
        async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
            self.0.publish(event).await?;
            Err("simulated crash after broker ACK before database commit".into())
        }
    }
    assert!(journal.relay_once(&LostAck(&bus)).await.is_err());
    // SQLx rolls a dropped transaction back asynchronously. SKIP LOCKED may
    // transiently find no row, just as it can with another active relay.
    let mut published = false;
    for _ in 0..100 {
        if journal.relay_once(&bus).await.unwrap() {
            published = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(published, "pending event was not retried after rollback");
    assert!(!journal.relay_once(&bus).await.unwrap());
    let mut consumed = 0;
    for _ in 0..20 {
        consumed += journal.consume_once(&bus).await.unwrap();
        if consumed >= 2 {
            break;
        }
    }
    assert_eq!(consumed, 2);
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM ask_proof_anchors")
        .fetch_one(journal.pool())
        .await
        .unwrap();
    let envelope = event.envelope().unwrap();
    assert_eq!(
        journal.graph.get(envelope.record_hash).await.unwrap(),
        Some(envelope.clone())
    );
    let restored = PgProofJournal::connect(journal.pool().clone())
        .await
        .unwrap();
    assert_eq!(
        restored.graph.get(envelope.record_hash).await.unwrap(),
        Some(envelope)
    );
    assert_eq!(restored.consume_once(&bus).await.unwrap(), 0);
    // A forged/unadmitted broker record must be quarantined atomically with the cursor advance
    // so valid records behind it continue anchoring cleanly.
    let forged = VerifiedEvent::new(event.proof.clone());
    bus.publish(&forged).await.unwrap();
    let valid_after_forged = VerifiedEvent::new(CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["e1".into()],
        record_digest: Digest32::blake3(b"test", b"valid-after-forged"),
    });
    restored.enqueue(&valid_after_forged).await.unwrap();
    assert!(restored.relay_once(&bus).await.unwrap());
    // Also publish a Kafka tombstone and an invalid JSON payload to verify poison-pill handling.
    bus.partition
        .produce(
            vec![
                rskafka::record::Record {
                    key: Some(b"tombstone-key".to_vec()),
                    value: None,
                    headers: std::collections::BTreeMap::new(),
                    timestamp: rskafka::chrono::Utc::now(),
                },
                rskafka::record::Record {
                    key: Some(b"bad-json-key".to_vec()),
                    value: Some(b"{not-valid-json".to_vec()),
                    headers: std::collections::BTreeMap::new(),
                    timestamp: rskafka::chrono::Utc::now(),
                },
            ],
            rskafka::client::partition::Compression::NoCompression,
        )
        .await
        .unwrap();

    let mut post_forged_consumed = 0;
    for _ in 0..20 {
        post_forged_consumed += restored.consume_once(&bus).await.unwrap();
        if post_forged_consumed >= 4 {
            break;
        }
    }
    assert_eq!(post_forged_consumed, 4);

    let (offset,): (i64,) =
        sqlx::query_as("SELECT next_offset FROM ask_kafka_cursors WHERE topic=$1 AND partition=0")
            .bind(&topic)
            .fetch_one(journal.pool())
            .await
            .unwrap();
    let (anchors_after,): (i64,) = sqlx::query_as("SELECT count(*) FROM ask_proof_anchors")
        .fetch_one(journal.pool())
        .await
        .unwrap();
    let quarantined: Vec<(i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT kafka_offset, error_reason FROM {schema}.ask_kafka_quarantine \
         WHERE topic=$1 ORDER BY kafka_offset ASC"
    )))
    .bind(&topic)
    .fetch_all(&admin)
    .await
    .unwrap();
    let valid_after_env = valid_after_forged.envelope().unwrap();
    let valid_after_in_graph = restored
        .graph
        .get(valid_after_env.record_hash)
        .await
        .unwrap();
    cleanup(&journal, admin, schema).await;
    assert_eq!(count, 1);
    assert_eq!(anchors_after, 2);
    assert_eq!(offset, 6);
    assert_eq!(
        quarantined,
        vec![
            (2, "unadmitted_event".to_string()),
            (4, "tombstone".to_string()),
            (5, "invalid_json".to_string()),
        ]
    );
    assert_eq!(valid_after_in_graph, Some(valid_after_env));
    eprintln!(
        "HTTP verified=1 refused=1; Kafka records=6; durable anchors=2; quarantined=3; cursor=6"
    );
}

#[tokio::test]
#[ignore = "requires Postgres and a fresh KAFKA_TRACE_TEST_TOPIC"]
async fn durable_trace_context_survives_journal_restart_and_kafka() {
    use opentelemetry::{global, trace::TracerProvider};
    use opentelemetry_sdk::{
        propagation::TraceContextPropagator,
        trace::{InMemorySpanExporter, SdkTracerProvider},
    };
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::registry().with(
            tracing_opentelemetry::layer().with_tracer(provider.tracer("durable-trace-test")),
        ));
    // Mirror the binary's process-wide subscriber. The other integration
    // tests run concurrently and also create these same tracing callsites.
    tracing::dispatcher::set_global_default(dispatch.clone()).unwrap();
    let (journal, admin, schema) = fixture().await;
    let journal = Arc::new(journal);
    let mut req = request();
    req.headers_mut().insert(
        "traceparent",
        "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01"
            .parse()
            .unwrap(),
    );
    let response = router_with_journal(corpus(), Box::new(EchoProvider), None, journal.clone())
        .oneshot(req)
        .with_subscriber(dispatch.clone())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();
    let mut tx = journal.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', 'tenant-a', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let (context,): (serde_json::Value,) =
        sqlx::query_as("SELECT trace_context FROM ask_verified_outbox")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert!(
        context["traceparent"]
            .as_str()
            .is_some_and(|v| v.contains("abcdef0123456789abcdef0123456789")),
        "missing durable context: {context}; spans={:?}",
        exporter.get_finished_spans().unwrap()
    );
    let pool = journal.pool().clone();
    drop(journal);
    let restored = PgProofJournal::connect(pool).await.unwrap();
    let bus = KafkaBus::connect(
        std::env::var("KAFKA_BROKERS")
            .unwrap()
            .split(',')
            .map(str::to_string)
            .collect(),
        std::env::var("KAFKA_TRACE_TEST_TOPIC").expect("fresh trace topic"),
    )
    .await
    .unwrap();
    assert_eq!(
        bus.partition
            .get_offset(rskafka::client::partition::OffsetAt::Latest)
            .await
            .unwrap(),
        0
    );
    assert!(restored
        .relay_once(&bus)
        .with_subscriber(dispatch.clone())
        .await
        .unwrap());
    let (records, _) = bus
        .partition
        .fetch_records(0, 1..1_048_576, 100)
        .await
        .unwrap();
    assert_eq!(records.len(), 1);
    assert!(
        String::from_utf8(records[0].record.headers["traceparent"].clone())
            .unwrap()
            .contains("abcdef0123456789abcdef0123456789")
    );
    assert_eq!(
        restored
            .consume_once(&bus)
            .with_subscriber(dispatch)
            .await
            .unwrap(),
        1
    );
    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    let tree: Vec<_> = spans
        .iter()
        .filter(|s| s.span_context.trace_id().to_string() == "abcdef0123456789abcdef0123456789")
        .collect();
    let find = |name: &str| tree.iter().find(|s| s.name == name).unwrap();
    let root = find("POST /v1/ask");
    let enqueue = find("arkhe.ask.proof.enqueue");
    for name in [
        "arkhe.ask.rag.retrieve",
        "arkhe.ask.rag.generate",
        "arkhe.ask.rag.verify",
        "arkhe.ask.proof.enqueue",
    ] {
        assert_eq!(
            find(name).parent_span_id,
            root.span_context.span_id(),
            "incorrect sibling {name}"
        );
    }
    let publish = find("arkhe.ask.proof.publish");
    let consume = find("arkhe.ask.proof.consume");
    let anchor = find("arkhe.ask.proof.anchor");
    assert_eq!(publish.parent_span_id, enqueue.span_context.span_id());
    assert_eq!(consume.parent_span_id, publish.span_context.span_id());
    assert_eq!(anchor.parent_span_id, consume.span_context.span_id());
    let tree_json:Vec<_>=tree.iter().map(|s|serde_json::json!({
        "name":s.name,"span_id":s.span_context.span_id().to_string(),"parent_span_id":s.parent_span_id.to_string()
    })).collect();
    cleanup(&restored, admin, schema).await;
    provider.shutdown().unwrap();
    eprintln!(
        "Durable W3C trace tree after journal restart: {}",
        serde_json::to_string(&tree_json).unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_seals_with_kms_and_rfc3161_cms_fails_closed_and_rejects_unsigned_replay() {
    use arkhe_ask::events::{AnchorHead, AskCustodyConfig};
    use arkhe_runtime::portable_wer::{HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider};
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der,
        build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{CheckpointTrust, TimestampAuthorityTrust, TimestampProof};
    use axum::{body::Bytes, routing::post, Json, Router};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;

    let issued_at: u64 = 1_750_000_000;
    let gen_time: u64 = 1_750_000_003;
    let kms_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x72u8; 32];
    let tsa_leaf_seed = [0x73u8; 32];
    let (tsa_root_der, tsa_leaf_der) = build_p256_tsa_chain_from_seeds(
        &tsa_root_seed,
        &tsa_leaf_seed,
        issued_at - 3600,
        issued_at + 86_400,
    )
    .unwrap();

    // Local mock HTTP KMS + RFC 3161 CMS TSA server.
    let kms_key_clone = kms_key.clone();
    let tsa_leaf_clone = tsa_leaf_der.clone();
    let seen_tsa_bodies: Arc<std::sync::Mutex<Vec<Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_tsa_bodies_clone = Arc::clone(&seen_tsa_bodies);

    let app = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(req): Json<serde_json::Value>| {
                let sk = kms_key_clone.clone();
                async move {
                    let payload = hex::decode(req["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    Json(serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) }))
                }
            }),
        )
        .route(
            "/tsa",
            post(move |body: Bytes| {
                let leaf_der = tsa_leaf_clone.clone();
                let seen = Arc::clone(&seen_tsa_bodies_clone);
                async move {
                    seen.lock().unwrap().push(body.to_vec());
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 imprint in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        99,
                        gen_time,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    (StatusCode::OK, build_rfc3161_cms_resp_der(&token_der))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"citation-required-v1");
    let kms_backend =
        Arc::new(HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap());
    let signer = Arc::new(KmsHsmSigner::new("ask-kms-key-1", kms_pk, kms_backend).unwrap());
    let tsa = Arc::new(
        Rfc3161TsaProvider::new("arkhe-ask-tsa@1", format!("http://{addr}/tsa"), None).unwrap(),
    );
    let trust = CheckpointTrust {
        log_id: Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
        public_key: kms_pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 1_000_000,
        earliest_issued_at: issued_at - 60,
        latest_issued_at: issued_at + 60,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
            max_skew_secs: 30,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let cfg = AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust: trust.clone(),
        require_production_custody: true,
    };

    let ev = event();
    let (envelope, custody_proof) = cfg
        .seal_event(&ev, &AnchorHead::empty(), issued_at)
        .unwrap();
    assert_eq!(envelope.policy_digest, Some(policy_digest));
    assert!(matches!(
        custody_proof.checkpoint.timestamp_proof,
        Some(TimestampProof::Rfc3161CmsToken { .. })
    ));

    // Confirm only compact DER TimeStampReq (imprint only, no tenant/event/query text) was sent to TSA.
    {
        let bodies = seen_tsa_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(
            bodies[0].len() < 128,
            "TSA request should only carry DER TimeStampReq"
        );
        assert!(!bodies[0].windows(8).any(|w| w == b"tenant-a"));
    }

    // Stop server: replay verification must succeed completely offline.
    server.abort();
    cfg.verify_replayed_anchor(
        &envelope,
        Some(&policy_digest.to_hex()),
        Some(&custody_proof),
    )
    .unwrap();

    // Replay rejects null policy_digest.
    let mut null_policy_env = envelope.clone();
    null_policy_env.policy_digest = None;
    assert!(cfg
        .verify_replayed_anchor(&null_policy_env, None, Some(&custody_proof))
        .is_err());

    // Replay rejects unsigned row (missing custody_proof).
    assert!(cfg
        .verify_replayed_anchor(&envelope, Some(&policy_digest.to_hex()), None)
        .is_err());

    // Replay rejects Ed25519-only RFC 3161 token in production mode.
    let mut non_cms = custody_proof.clone();
    non_cms.checkpoint.timestamp_proof = Some(TimestampProof::Rfc3161Token {
        tsa_id: "ed25519-only".into(),
        token_der_hex: "00".into(),
        gen_time,
        message_imprint_hex: hex::encode(non_cms.checkpoint.timestamp_imprint()),
        tsa_signature_hex: "00".repeat(64),
    });
    assert!(cfg
        .verify_replayed_anchor(&envelope, Some(&policy_digest.to_hex()), Some(&non_cms))
        .is_err());

    // Fail closed when KMS / TSA are unreachable.
    assert!(cfg
        .seal_event(&ev, &AnchorHead::empty(), issued_at)
        .is_err());
}

#[test]
fn custody_seal_event_enforces_bounded_timeout_on_hung_kms() {
    use arkhe_ask::events::{AnchorHead, AskCustodyConfig};
    use arkhe_runtime::portable_wer::{TimestampProvider, WerSigner};
    use arkhe_wormgraph::anchor::{CheckpointTrust, SignedCheckpoint, TimestampProof};
    use std::time::{Duration, Instant};

    struct HungSigner;
    #[async_trait]
    impl WerSigner for HungSigner {
        async fn sign(&self, _payload: &[u8]) -> Result<[u8; 64], String> {
            std::thread::sleep(Duration::from_secs(30));
            Ok([0u8; 64])
        }
        fn public_key(&self) -> [u8; 32] {
            [0x11; 32]
        }
        fn key_id(&self) -> Option<&str> {
            Some("hung-kms-key")
        }
    }

    struct UnusedTsa;
    #[async_trait]
    impl TimestampProvider for UnusedTsa {
        async fn timestamp_checkpoint(
            &self,
            _cp: &SignedCheckpoint,
        ) -> Result<TimestampProof, String> {
            Err("should not reach TSA when KMS times out".into())
        }
    }

    let cfg = AskCustodyConfig {
        policy_digest: Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"timeout-test"),
        signer: Arc::new(HungSigner),
        tsa_provider: Arc::new(UnusedTsa),
        trust: CheckpointTrust {
            log_id: [0x22; 32],
            public_key: [0x11; 32],
            tenant_id: "arkhe-ask".into(),
            stream_id: "citation-proofs".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1,
            latest_issued_at: u64::MAX / 2,
            rotated_keys: vec![],
            witness_quorum: None,
            timestamp_trust: None,
            timestamp_authority: None,
        },
        require_production_custody: true,
    };

    let started = Instant::now();
    let err = cfg
        .seal_event_with_timeout(
            &event(),
            &AnchorHead::empty(),
            1_750_000_000,
            Duration::from_millis(120),
        )
        .unwrap_err();
    assert!(
        err.contains("timed out"),
        "expected bounded timeout error, got: {err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "hung KMS signer was not bounded by timeout: {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn in_memory_custody_journal_yields_to_concurrent_tasks_during_slow_kms_and_tsa() {
    use arkhe_ask::events::{AskCustodyConfig, InMemoryCustodyJournal, ProofJournal};
    use arkhe_runtime::portable_wer::{TimestampProvider, WerSigner};
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{
        CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust, TimestampProof,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::sync::Notify;

    struct HandshakeKmsSigner {
        key: SigningKey,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl WerSigner for HandshakeKmsSigner {
        async fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(self.key.sign(payload).to_bytes())
        }

        fn public_key(&self) -> [u8; 32] {
            self.key.verifying_key().to_bytes()
        }

        fn key_id(&self) -> Option<&str> {
            Some("handshake-kms-key")
        }
    }

    struct HandshakeTsaProvider {
        tsa_der: Vec<u8>,
        tsa_seed: [u8; 32],
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl TimestampProvider for HandshakeTsaProvider {
        async fn timestamp_checkpoint(
            &self,
            checkpoint: &SignedCheckpoint,
        ) -> Result<TimestampProof, String> {
            self.entered.notify_one();
            self.release.notified().await;
            let imprint = checkpoint.timestamp_imprint();
            let token_der = build_rfc3161_cms_token_from_seed(
                &imprint,
                1,
                checkpoint.issued_at,
                &self.tsa_seed,
                std::slice::from_ref(&self.tsa_der),
            )?;
            Ok(TimestampProof::Rfc3161CmsToken {
                tsa_id: "handshake-tsa@1".into(),
                token_der_hex: hex::encode(token_der),
                gen_time: checkpoint.issued_at,
                message_imprint_hex: hex::encode(imprint),
            })
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kms_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x62u8; 32];
    let tsa_leaf_seed = [0x63u8; 32];
    let (tsa_root_der, tsa_leaf_der) = build_p256_tsa_chain_from_seeds(
        &tsa_root_seed,
        &tsa_leaf_seed,
        now.saturating_sub(3_600),
        now.saturating_add(86_400),
    )
    .unwrap();

    let kms_entered = Arc::new(Notify::new());
    let kms_release = Arc::new(Notify::new());
    let tsa_entered = Arc::new(Notify::new());
    let tsa_release = Arc::new(Notify::new());

    let custody = Arc::new(AskCustodyConfig {
        policy_digest: Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"current-thread-async-test"),
        signer: Arc::new(HandshakeKmsSigner {
            key: kms_key,
            entered: Arc::clone(&kms_entered),
            release: Arc::clone(&kms_release),
        }),
        tsa_provider: Arc::new(HandshakeTsaProvider {
            tsa_der: tsa_leaf_der,
            tsa_seed: tsa_leaf_seed,
            entered: Arc::clone(&tsa_entered),
            release: Arc::clone(&tsa_release),
        }),
        trust: CheckpointTrust {
            log_id: Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
            public_key: kms_pk,
            tenant_id: "arkhe-ask".into(),
            stream_id: "citation-proofs".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 1_000_000,
            earliest_issued_at: 1,
            latest_issued_at: u64::MAX / 2,
            rotated_keys: vec![],
            witness_quorum: None,
            timestamp_trust: None,
            timestamp_authority: Some(TimestampAuthorityTrust {
                trusted_authorities: BTreeMap::new(),
                pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
                max_skew_secs: 60,
                required: true,
                require_rfc3161_cms: true,
            }),
        },
        require_production_custody: true,
    });

    let journal = Arc::new(InMemoryCustodyJournal::new(Arc::clone(&custody)));
    let concurrent_progress = Arc::new(AtomicUsize::new(0));
    let progress_clone = Arc::clone(&concurrent_progress);

    // On a current_thread runtime, this sibling task can only advance and release
    // the KMS and TSA handshakes if InMemoryCustodyJournal::seal_and_append yields
    // asynchronously instead of blocking the worker thread with recv_timeout/block_on.
    let sibling = tokio::spawn(async move {
        kms_entered.notified().await;
        progress_clone.fetch_add(1, Ordering::SeqCst);
        tokio::task::yield_now().await;
        kms_release.notify_one();

        tsa_entered.notified().await;
        progress_clone.fetch_add(1, Ordering::SeqCst);
        tokio::task::yield_now().await;
        tsa_release.notify_one();
    });

    let proof = event().proof;
    let seal_res = tokio::time::timeout(Duration::from_secs(5), async {
        let sealed = journal.record_with_custody(&proof).await;
        sibling.await.expect("sibling task must finish");
        sealed
    })
    .await
    .expect("seal_and_append must not block the current_thread Tokio worker");

    let custody_proof = seal_res
        .expect("async custody seal should succeed")
        .expect("custody proof should be present");
    assert_eq!(concurrent_progress.load(Ordering::SeqCst), 2);
    custody_proof
        .checkpoint
        .verify(&custody_proof.checkpoint.binding(), &custody.trust)
        .expect("sealed checkpoint must verify offline");
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn isolated_http_pool_serves_readyz_and_ask_while_worker_pool_is_wedged() {
    use arkhe_ask::{events::PgPoolConfig, router_with_readiness, ReadinessState};
    use std::time::Duration;

    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let admin_url = std::env::var("ARKHE_ASK_ADMIN_DATABASE_URL").unwrap_or_else(|_| url.clone());
    let admin = sqlx::PgPool::connect(&admin_url).await.unwrap();
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&admin)
        .await
        .unwrap();
    let schema = format!("ask_pool_iso_test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE {schema}.chunks(id TEXT PRIMARY KEY,text TEXT NOT NULL,embedding vector(1536) NOT NULL)"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let search_path = format!("SET search_path TO {schema}, public");
    let setup_path = search_path.clone();
    let setup_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _| {
            let path = setup_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(path)).execute(conn).await?;
                Ok(())
            })
        })
        .connect(&admin_url)
        .await
        .unwrap();
    for ddl in [
        include_str!("../migrations/20261201000002_tenant_chunks.sql"),
        include_str!("../migrations/20261201000003_verified_outbox.sql"),
        include_str!("../migrations/20261201000004_outbox_trace_context.sql"),
        include_str!("../migrations/20261201000005_proof_anchor_custody.sql"),
        include_str!("../migrations/20261201000006_custody_batches_and_receipts.sql"),
        include_str!("../migrations/20261201000007_rls_and_roles.sql"),
    ] {
        sqlx::raw_sql(ddl).execute(&setup_pool).await.unwrap();
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA {schema} TO arkhe_ask_app, arkhe_ask_relay, arkhe_ask_custody_worker, arkhe_ask_quarantine_worker"
    )))
    .execute(&setup_pool)
    .await
    .unwrap();
    sqlx::query(
        "GRANT SELECT, INSERT, UPDATE ON ask_custody_batches, ask_custody_receipts TO arkhe_ask_app",
    )
    .execute(&setup_pool)
    .await
    .unwrap();
    setup_pool.close().await;

    let pool_cfg = PgPoolConfig {
        http_max_connections: 2,
        http_acquire_timeout: Duration::from_secs(2),
        worker_max_connections: 1,
        worker_acquire_timeout: Duration::from_millis(150),
        statement_cache_capacity: 0,
    };
    let http_path = search_path.clone();
    let http_pool = pool_cfg
        .http_pool_options()
        .after_connect(move |conn, _| {
            let path = http_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(path))
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("SET ROLE arkhe_ask_app")
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    let worker_path = search_path.clone();
    let worker_pool = pool_cfg
        .worker_pool_options()
        .after_connect(move |conn, _| {
            let path = worker_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(path))
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("SET ROLE arkhe_ask_app")
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();

    let http_journal = PgProofJournal::connect(http_pool).await.unwrap();
    let worker_journal = Arc::new(http_journal.with_pool(worker_pool.clone()));
    let http_journal = Arc::new(http_journal);
    let readiness = ReadinessState::new(Some(http_journal.pool().clone()), None);
    let app = router_with_readiness(
        corpus(),
        Box::new(EchoProvider),
        None,
        Some(http_journal.clone()),
        readiness,
    );

    // Wedge the entire 1-connection worker pool with an open transaction.
    let mut wedged_tx = worker_journal.pool().begin().await.unwrap();
    sqlx::query("SELECT 1")
        .execute(&mut *wedged_tx)
        .await
        .unwrap();

    // Confirm the worker pool is genuinely exhausted and fails fast via acquire_timeout.
    let worker_starved = worker_journal.pending_outbox_count().await;
    assert!(
        worker_starved.is_err(),
        "expected worker pool acquire_timeout while wedged"
    );

    // Despite the wedged worker pool, /readyz and /v1/ask succeed using the isolated HTTP pool.
    let readyz_resp = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(readyz_resp.status(), StatusCode::OK);

    let ask_resp = app.oneshot(request()).await.unwrap();
    assert_eq!(ask_resp.status(), StatusCode::OK);

    drop(wedged_tx);
    worker_pool.close().await;
    cleanup(&http_journal, admin, schema).await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn outbox_lease_expires_and_reclaims_after_simulated_worker_crash() {
    use std::time::Duration;
    use tokio::sync::Notify;

    let (journal, admin, schema) = fixture().await;
    let journal = Arc::new(journal);
    let ev = event();
    journal.enqueue(&ev).await.unwrap();

    struct StallingPublisher {
        entered: Arc<Notify>,
    }
    #[async_trait]
    impl EventPublisher for StallingPublisher {
        async fn publish(&self, _event: &VerifiedEvent) -> Result<(), String> {
            self.entered.notify_one();
            std::future::pending::<()>().await;
            Ok(())
        }
    }

    struct RecordingPublisher {
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    }
    #[async_trait]
    impl EventPublisher for RecordingPublisher {
        async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
            self.seen.lock().unwrap().push(event.event_id.clone());
            Ok(())
        }
    }

    let entered = Arc::new(Notify::new());
    let stalling = StallingPublisher {
        entered: Arc::clone(&entered),
    };
    let j_clone = Arc::clone(&journal);
    let stalled_task = tokio::spawn(async move {
        let _ = j_clone
            .relay_once_with_lease(&stalling, Duration::from_millis(150))
            .await;
    });

    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("worker should enter stalled Kafka publish");

    // Verify no Postgres transaction is held open ("idle in transaction") while Kafka publish is stalled.
    let (idle_in_tx,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM pg_stat_activity \
         WHERE datname = current_database() AND state = 'idle in transaction'",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(
        idle_in_tx, 0,
        "relay_once must not hold an open Postgres transaction during Kafka publish"
    );

    // Simulate a hard worker crash mid-publish (aborting task so lease is never released).
    stalled_task.abort();
    let _ = stalled_task.await;

    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorder = RecordingPublisher {
        seen: Arc::clone(&seen),
    };

    // While the lease is still valid, another worker must not double-claim the row.
    assert!(
        !journal
            .relay_once_with_lease(&recorder, Duration::from_secs(5))
            .await
            .unwrap(),
        "actively leased outbox row should not be claimed before lease expiry"
    );

    // Wait for lease expiry and confirm another worker reclaims and publishes the row.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        journal
            .relay_once_with_lease(&recorder, Duration::from_secs(5))
            .await
            .unwrap(),
        "expired outbox lease must become eligible for another relay attempt"
    );
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        std::slice::from_ref(&ev.event_id)
    );
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 0);

    cleanup(&journal, admin, schema).await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn stalled_kafka_publish_does_not_starve_readyz_or_ask_with_isolated_pools() {
    use arkhe_ask::{events::DbPoolConfig, router_with_readiness, ReadinessState};
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};
    use tokio::sync::Notify;

    let (base_journal, admin, schema) = fixture().await;
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let path = format!("SET search_path TO {schema}, public");

    let http_cfg = DbPoolConfig {
        max_connections: 2,
        acquire_timeout: Duration::from_millis(500),
        statement_cache_capacity: 0,
    };
    let http_path = path.clone();
    let http_pool = http_cfg
        .options()
        .after_connect(move |conn, _| {
            let p = http_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(p)).execute(conn).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();

    let worker_cfg = DbPoolConfig {
        max_connections: 1,
        acquire_timeout: Duration::from_millis(500),
        statement_cache_capacity: 0,
    };
    let worker_path = path.clone();
    let worker_pool = worker_cfg
        .options()
        .after_connect(move |conn, _| {
            let p = worker_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(p)).execute(conn).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();

    let http_journal = Arc::new(base_journal.with_pool(http_pool.clone()));
    let worker_journal = Arc::new(http_journal.with_pool(worker_pool.clone()));
    let relay_ready = Arc::new(AtomicBool::new(true));
    let app = router_with_readiness(
        corpus(),
        Box::new(EchoProvider),
        None,
        Some(http_journal.clone()),
        ReadinessState::new(Some(http_pool.clone()), Some(Arc::clone(&relay_ready))),
    );

    // Enqueue a row and stall the worker's Kafka publish.
    http_journal.enqueue(&event()).await.unwrap();
    struct SlowPublisher {
        entered: Arc<Notify>,
    }
    #[async_trait]
    impl EventPublisher for SlowPublisher {
        async fn publish(&self, _event: &VerifiedEvent) -> Result<(), String> {
            self.entered.notify_one();
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        }
    }
    let entered = Arc::new(Notify::new());
    let wj = Arc::clone(&worker_journal);
    let entered_clone = Arc::clone(&entered);
    let relay_task = tokio::spawn(async move {
        let _ = wj
            .relay_once(&SlowPublisher {
                entered: entered_clone,
            })
            .await;
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("worker should enter slow Kafka publish");

    // Both /readyz and /v1/ask must succeed promptly within the HTTP pool acquire timeout.
    let started = Instant::now();
    let readyz_resp = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(readyz_resp.status(), StatusCode::OK);

    let ask_resp = app.oneshot(request()).await.unwrap();
    assert_eq!(ask_resp.status(), StatusCode::OK);
    assert!(
        started.elapsed() < http_cfg.acquire_timeout,
        "/readyz and /v1/ask took {:?}, exceeding HTTP acquire_timeout {:?}",
        started.elapsed(),
        http_cfg.acquire_timeout
    );

    relay_task.abort();
    let _ = relay_task.await;
    http_pool.close().await;
    worker_pool.close().await;
    cleanup(&base_journal, admin, schema).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Postgres"]
async fn record_and_seal_holds_no_db_transaction_during_kms_tsa_io() {
    use arkhe_ask::events::AskCustodyConfig;
    use arkhe_runtime::portable_wer::{HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider};
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der,
        build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{CheckpointTrust, TimestampAuthorityTrust};
    use axum::{body::Bytes, routing::post, Json, Router};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::sync::Notify;

    let (base_journal, admin, schema) = fixture().await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kms_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x62u8; 32];
    let tsa_leaf_seed = [0x63u8; 32];
    let (tsa_root_der, tsa_leaf_der) =
        build_p256_tsa_chain_from_seeds(&tsa_root_seed, &tsa_leaf_seed, now - 3600, now + 86_400)
            .unwrap();

    let tsa_entered = Arc::new(Notify::new());
    let tsa_release = Arc::new(Notify::new());
    let tsa_entered_srv = Arc::clone(&tsa_entered);
    let tsa_release_srv = Arc::clone(&tsa_release);

    let app = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(req): Json<serde_json::Value>| {
                let sk = kms_key.clone();
                async move {
                    let payload = hex::decode(req["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    Json(serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) }))
                }
            }),
        )
        .route(
            "/tsa",
            post(move |body: Bytes| {
                let leaf_der = tsa_leaf_der.clone();
                let entered = Arc::clone(&tsa_entered_srv);
                let release = Arc::clone(&tsa_release_srv);
                async move {
                    entered.notify_one();
                    release.notified().await;
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 imprint in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        42,
                        now,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    (StatusCode::OK, build_rfc3161_cms_resp_der(&token_der))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"citation-required-v1");
    let kms_backend =
        Arc::new(HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap());
    let signer = Arc::new(KmsHsmSigner::new("ask-kms-key-1", kms_pk, kms_backend).unwrap());
    let tsa = Arc::new(
        Rfc3161TsaProvider::new("arkhe-ask-tsa@1", format!("http://{addr}/tsa"), None).unwrap(),
    );
    let trust = CheckpointTrust {
        log_id: Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
        public_key: kms_pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 1_000_000,
        earliest_issued_at: now - 3600,
        latest_issued_at: now + 3600,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
            max_skew_secs: 300,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let custody = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust,
        require_production_custody: true,
    });

    let journal = Arc::new(
        PgProofJournal::connect_with_custody(base_journal.pool().clone(), Some(custody))
            .await
            .unwrap(),
    );
    let proof = CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["e1".into()],
        record_digest: Digest32::blake3(b"test", b"no-tx-during-tsa"),
    };

    let j_clone = Arc::clone(&journal);
    let seal_task = tokio::spawn(async move { j_clone.record_and_seal(&proof).await });

    tokio::time::timeout(Duration::from_secs(5), tsa_entered.notified())
        .await
        .expect("record_and_seal should reach TSA HTTP call");

    // Assert zero Postgres connections are idle in transaction while TSA HTTP I/O is blocked.
    let (idle_in_tx,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM pg_stat_activity \
         WHERE datname = current_database() AND state = 'idle in transaction'",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(
        idle_in_tx, 0,
        "record_and_seal must not hold an open Postgres transaction during KMS/TSA/Rekor I/O"
    );

    tsa_release.notify_one();
    let sealed = seal_task
        .await
        .unwrap()
        .expect("record_and_seal should succeed");
    assert!(sealed.is_some());

    let (anchor_count,): (i64,) = sqlx::query_as("SELECT count(*) FROM ask_proof_anchors")
        .fetch_one(journal.pool())
        .await
        .unwrap();
    assert_eq!(anchor_count, 1);

    server.abort();
    cleanup(&base_journal, admin, schema).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Postgres"]
async fn cached_frontier_advances_mmr_and_recovers_on_external_insert() {
    use arkhe_ask::events::AskCustodyConfig;
    use arkhe_core::evidence::EvidenceEnvelope;
    use arkhe_runtime::portable_wer::{HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider};
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der,
        build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::{
        anchor::{CheckpointTrust, TimestampAuthorityTrust},
        regenerate::rebuild,
    };
    use axum::{body::Bytes, routing::post, Json, Router};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    let (base_journal, admin, schema) = fixture().await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kms_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x72u8; 32];
    let tsa_leaf_seed = [0x73u8; 32];
    let (tsa_root_der, tsa_leaf_der) =
        build_p256_tsa_chain_from_seeds(&tsa_root_seed, &tsa_leaf_seed, now - 3600, now + 86_400)
            .unwrap();

    let kms_sign_calls = Arc::new(AtomicUsize::new(0));
    let kms_sign_calls_srv = Arc::clone(&kms_sign_calls);

    let app = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(req): Json<serde_json::Value>| {
                let sk = kms_key.clone();
                let counter = Arc::clone(&kms_sign_calls_srv);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let payload = hex::decode(req["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    Json(serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) }))
                }
            }),
        )
        .route(
            "/tsa",
            post(move |body: Bytes| {
                let leaf_der = tsa_leaf_der.clone();
                async move {
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 imprint in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        99,
                        now,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    (StatusCode::OK, build_rfc3161_cms_resp_der(&token_der))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"frontier-cache-v1");
    let kms_backend =
        Arc::new(HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap());
    let signer = Arc::new(KmsHsmSigner::new("ask-kms-frontier-1", kms_pk, kms_backend).unwrap());
    let tsa = Arc::new(
        Rfc3161TsaProvider::new("arkhe-ask-tsa@1", format!("http://{addr}/tsa"), None).unwrap(),
    );
    let trust = CheckpointTrust {
        log_id: Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
        public_key: kms_pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 1_000_000,
        earliest_issued_at: now - 3600,
        latest_issued_at: now + 3600,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
            max_skew_secs: 300,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let custody = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust,
        require_production_custody: true,
    });

    // Two independent journal instances simulating separate replicas with independent caches.
    let journal_a = PgProofJournal::connect_with_custody(
        base_journal.pool().clone(),
        Some(Arc::clone(&custody)),
    )
    .await
    .unwrap();
    let journal_b = PgProofJournal::connect_with_custody(
        base_journal.pool().clone(),
        Some(Arc::clone(&custody)),
    )
    .await
    .unwrap();

    let mk_proof = |tag: &[u8]| CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["e1".into()],
        record_digest: Digest32::blake3(b"frontier-test", tag),
    };

    // Steady-state writes on journal_a advance MMR in a single KMS sign call per event.
    let p1 = journal_a
        .record_and_seal(&mk_proof(b"ev-1"))
        .await
        .unwrap()
        .expect("p1 custody proof");
    assert_eq!(p1.checkpoint.leaf_count, 1);
    assert_eq!(kms_sign_calls.load(Ordering::SeqCst), 1);

    let p2 = journal_a
        .record_and_seal(&mk_proof(b"ev-2"))
        .await
        .unwrap()
        .expect("p2 custody proof");
    assert_eq!(p2.checkpoint.leaf_count, 2);
    assert_eq!(kms_sign_calls.load(Ordering::SeqCst), 2);

    // Second replica (journal_b) still holds stale empty frontier; it must detect the head
    // divergence under pg_advisory_xact_lock, refresh from p2's checkpoint, and retry cleanly.
    let p3 = journal_b
        .record_and_seal(&mk_proof(b"ev-3"))
        .await
        .unwrap()
        .expect("p3 custody proof");
    assert_eq!(p3.checkpoint.leaf_count, 3);
    assert_eq!(
        kms_sign_calls.load(Ordering::SeqCst),
        4,
        "journal_b must retry once after detecting head divergence"
    );

    // First replica (journal_a) now has a stale frontier (leaf_count=2); it must detect the
    // external insert from journal_b, refresh from p3's checkpoint, and retry cleanly.
    let p4 = journal_a
        .record_and_seal(&mk_proof(b"ev-4"))
        .await
        .unwrap()
        .expect("p4 custody proof");
    assert_eq!(p4.checkpoint.leaf_count, 4);
    assert_eq!(
        kms_sign_calls.load(Ordering::SeqCst),
        6,
        "journal_a must retry once after external insert by journal_b"
    );

    // Startup replay on a fresh journal_c must hydrate AnchorFrontier so the next seal hits
    // the cache on the first attempt with zero retries.
    let journal_c = PgProofJournal::connect_with_custody(
        base_journal.pool().clone(),
        Some(Arc::clone(&custody)),
    )
    .await
    .unwrap();
    let p5 = journal_c
        .record_and_seal(&mk_proof(b"ev-5"))
        .await
        .unwrap()
        .expect("p5 custody proof");
    assert_eq!(p5.checkpoint.leaf_count, 5);
    assert_eq!(
        kms_sign_calls.load(Ordering::SeqCst),
        7,
        "rehydrated journal_c must commit on first attempt without retry"
    );

    // Verify the final incremental MMR checkpoint matches a full rebuild over all 5 rows bit-for-bit.
    let env_rows: Vec<(serde_json::Value,)> =
        sqlx::query_as("SELECT envelope FROM ask_proof_anchors ORDER BY leaf_count ASC")
            .fetch_all(base_journal.pool())
            .await
            .unwrap();
    assert_eq!(env_rows.len(), 5);
    let hashes: Vec<Digest32> = env_rows
        .into_iter()
        .map(|(v,)| {
            serde_json::from_value::<EvidenceEnvelope>(v)
                .unwrap()
                .record_hash
        })
        .collect();
    let expected = rebuild(&hashes).unwrap();
    let expected_peaks: Vec<[u8; 32]> = expected.peaks.iter().map(|p| p.0).collect();
    assert_eq!(p5.checkpoint.leaf_count, expected.leaf_count);
    assert_eq!(p5.checkpoint.mmr_size, expected.mmr_size);
    assert_eq!(p5.checkpoint.root, expected.root.0);
    assert_eq!(p5.checkpoint.peaks, expected_peaks);

    server.abort();
    cleanup(&base_journal, admin, schema).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Postgres"]
async fn custody_incremental_anchor_matches_full_rebuild_and_avoids_full_scan() {
    use arkhe_ask::events::AskCustodyConfig;
    use arkhe_core::evidence::EvidenceEnvelope;
    use arkhe_runtime::portable_wer::{HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider};
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der,
        build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::{
        anchor::{CheckpointTrust, TimestampAuthorityTrust},
        regenerate::rebuild,
    };
    use axum::{body::Bytes, routing::post, Json, Router};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    let (base_journal, admin, schema) = fixture().await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kms_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x72u8; 32];
    let tsa_leaf_seed = [0x73u8; 32];
    let (tsa_root_der, tsa_leaf_der) =
        build_p256_tsa_chain_from_seeds(&tsa_root_seed, &tsa_leaf_seed, now - 3600, now + 86_400)
            .unwrap();
    let serial = Arc::new(AtomicUsize::new(1));
    let serial_srv = Arc::clone(&serial);

    let app = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(req): Json<serde_json::Value>| {
                let sk = kms_key.clone();
                async move {
                    let payload = hex::decode(req["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    Json(serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) }))
                }
            }),
        )
        .route(
            "/tsa",
            post(move |body: Bytes| {
                let leaf_der = tsa_leaf_der.clone();
                let serial = Arc::clone(&serial_srv);
                async move {
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 imprint in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let s = serial.fetch_add(1, Ordering::SeqCst) as u64;
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        s,
                        now,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    (StatusCode::OK, build_rfc3161_cms_resp_der(&token_der))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"incremental-mmr-v1");
    let kms_backend =
        Arc::new(HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap());
    let signer = Arc::new(KmsHsmSigner::new("ask-kms-key-inc", kms_pk, kms_backend).unwrap());
    let tsa = Arc::new(
        Rfc3161TsaProvider::new("arkhe-ask-tsa@1", format!("http://{addr}/tsa"), None).unwrap(),
    );
    let trust = CheckpointTrust {
        log_id: Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
        public_key: kms_pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 1_000_000,
        earliest_issued_at: now - 3600,
        latest_issued_at: now + 3600,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
            max_skew_secs: 300,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let custody = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust,
        require_production_custody: true,
    });

    let journal = PgProofJournal::connect_with_custody(
        base_journal.pool().clone(),
        Some(Arc::clone(&custody)),
    )
    .await
    .unwrap();

    // Anchor 7 events (exercising binary peak counts 1, 1, 2, 1, 2, 2, 3 and multiple merges)
    // and assert bit-for-bit parity with arkhe_wormgraph::regenerate::rebuild at every step.
    let mut all_hashes = Vec::new();
    for idx in 1u64..=7 {
        let proof = CitationProof {
            tenant_id: "tenant-a".into(),
            evidence_ids: vec![format!("ev-{idx}")],
            record_digest: Digest32::blake3(b"incremental-test", &idx.to_le_bytes()),
        };
        let sealed = journal
            .record_and_seal(&proof)
            .await
            .expect("record_and_seal should succeed")
            .expect("custody proof expected");

        let (env_val,): (serde_json::Value,) =
            sqlx::query_as("SELECT envelope FROM ask_proof_anchors WHERE leaf_count = $1")
                .bind(idx as i64)
                .fetch_one(journal.pool())
                .await
                .unwrap();
        let env: EvidenceEnvelope = serde_json::from_value(env_val).unwrap();
        all_hashes.push(env.record_hash);

        let rebuilt = rebuild(&all_hashes).unwrap();
        assert_eq!(sealed.checkpoint.leaf_count, rebuilt.leaf_count);
        assert_eq!(sealed.checkpoint.mmr_size, rebuilt.mmr_size);
        assert_eq!(sealed.checkpoint.root, rebuilt.root.0);
        let expected_peaks: Vec<[u8; 32]> = rebuilt.peaks.iter().map(|p| p.0).collect();
        assert_eq!(sealed.checkpoint.peaks, expected_peaks);

        let mut conn = journal.pool().acquire().await.unwrap();
        let head = PgProofJournal::load_latest_anchor_head(&mut conn)
            .await
            .unwrap();
        assert_eq!(head.leaf_count, idx);
        assert_eq!(head.root, rebuilt.root);
        assert_eq!(head.peaks, rebuilt.peaks);
    }

    // Verify PostgreSQL resolves the latest anchor head via the leaf_count DESC index
    // reading at most 1 row.
    let mut plan_tx = journal.pool().begin().await.unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *plan_tx)
        .await
        .unwrap();
    let (plan_json,): (serde_json::Value,) = sqlx::query_as(
        "EXPLAIN (ANALYZE, FORMAT JSON) \
         SELECT event_id, leaf_count, custody_proof \
         FROM ask_proof_anchors \
         WHERE leaf_count IS NOT NULL \
         ORDER BY leaf_count DESC \
         LIMIT 1",
    )
    .fetch_one(&mut *plan_tx)
    .await
    .unwrap();
    plan_tx.commit().await.unwrap();
    let plan_str = plan_json.to_string();
    assert!(
        plan_str.contains("ask_proof_anchors_leaf_count_desc_idx"),
        "expected index scan using ask_proof_anchors_leaf_count_desc_idx, got: {plan_str}"
    );
    assert_eq!(
        plan_json[0]["Plan"]["Actual Rows"].as_i64(),
        Some(1),
        "head lookup must read at most 1 row"
    );

    // Proof that load_latest_anchor_head and record_and_seal never scan or deserialize
    // historical rows: corrupt row 1's envelope JSONB (preserving a backup) and anchor event 8.
    // Reverting to a full-table scan over `ask_proof_anchors.envelope` immediately fails here.
    let (orig_row1_env,): (serde_json::Value,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT envelope FROM {schema}.ask_proof_anchors WHERE leaf_count = 1"
    )))
    .fetch_one(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {schema}.ask_proof_anchors SET envelope = '{{\"corrupted\":true}}'::jsonb WHERE leaf_count = 1"
    )))
    .execute(&admin)
    .await
    .unwrap();

    let proof8 = CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["ev-8".into()],
        record_digest: Digest32::blake3(b"incremental-test", &8u64.to_le_bytes()),
    };
    let sealed8 = journal
        .record_and_seal(&proof8)
        .await
        .expect("incremental anchor must not scan or deserialize historical envelopes")
        .expect("custody proof expected");
    let (env8_val,): (serde_json::Value,) =
        sqlx::query_as("SELECT envelope FROM ask_proof_anchors WHERE leaf_count = 8")
            .fetch_one(journal.pool())
            .await
            .unwrap();
    let env8: EvidenceEnvelope = serde_json::from_value(env8_val).unwrap();
    all_hashes.push(env8.record_hash);
    let rebuilt8 = rebuild(&all_hashes).unwrap();
    assert_eq!(sealed8.checkpoint.leaf_count, 8);
    assert_eq!(sealed8.checkpoint.root, rebuilt8.root.0);
    assert_eq!(
        sealed8.checkpoint.peaks,
        rebuilt8.peaks.iter().map(|p| p.0).collect::<Vec<_>>()
    );

    // Restore row 1's envelope so replay verification can test fail-closed continuity.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {schema}.ask_proof_anchors SET envelope = $1 WHERE leaf_count = 1"
    )))
    .bind(&orig_row1_env)
    .execute(&admin)
    .await
    .unwrap();

    // Clean replay must succeed offline.
    let replayed = PgProofJournal::connect_with_custody(
        base_journal.pool().clone(),
        Some(Arc::clone(&custody)),
    )
    .await;
    assert!(replayed.is_ok(), "clean replay should succeed");

    // Fail-closed continuity: corrupt head peaks length so peaks.len() != leaf_count.count_ones().
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {schema}.ask_proof_anchors \
         SET custody_proof = jsonb_set(custody_proof, '{{checkpoint,peaks}}', '[]'::jsonb) \
         WHERE leaf_count = 8"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let mut conn = journal.pool().acquire().await.unwrap();
    let bad_head = PgProofJournal::load_latest_anchor_head(&mut conn).await;
    assert!(
        bad_head.is_err(),
        "load_latest_anchor_head must reject mismatched peak count"
    );
    drop(conn);

    // Fail-closed continuity: deleting an interior row introduces a leaf_count gap on replay.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM {schema}.ask_proof_anchors WHERE leaf_count IN (2, 8)"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let gap_replay =
        PgProofJournal::connect_with_custody(base_journal.pool().clone(), Some(custody)).await;
    assert!(
        gap_replay.is_err(),
        "connect_with_custody must reject leaf_count sequence gaps"
    );

    server.abort();
    cleanup(&base_journal, admin, schema).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Postgres"]
async fn concurrent_custody_anchors_retry_on_head_advance_without_rescan() {
    use arkhe_ask::events::AskCustodyConfig;
    use arkhe_core::evidence::EvidenceEnvelope;
    use arkhe_runtime::portable_wer::{HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider};
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der,
        build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::{
        anchor::{CheckpointTrust, TimestampAuthorityTrust},
        regenerate::rebuild,
    };
    use axum::{body::Bytes, routing::post, Json, Router};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::sync::Notify;

    let (base_journal, admin, schema) = fixture().await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kms_key = SigningKey::from_bytes(&[0x81u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x82u8; 32];
    let tsa_leaf_seed = [0x83u8; 32];
    let (tsa_root_der, tsa_leaf_der) =
        build_p256_tsa_chain_from_seeds(&tsa_root_seed, &tsa_leaf_seed, now - 3600, now + 86_400)
            .unwrap();

    let tsa_calls = Arc::new(AtomicUsize::new(0));
    let tsa_calls_srv = Arc::clone(&tsa_calls);
    let paused_entered = Arc::new(Notify::new());
    let paused_release = Arc::new(Notify::new());
    let paused_entered_srv = Arc::clone(&paused_entered);
    let paused_release_srv = Arc::clone(&paused_release);

    let app = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(req): Json<serde_json::Value>| {
                let sk = kms_key.clone();
                async move {
                    let payload = hex::decode(req["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    Json(serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) }))
                }
            }),
        )
        .route(
            "/tsa",
            post(move |body: Bytes| {
                let leaf_der = tsa_leaf_der.clone();
                let calls = Arc::clone(&tsa_calls_srv);
                let entered = Arc::clone(&paused_entered_srv);
                let release = Arc::clone(&paused_release_srv);
                async move {
                    // Pause the 2nd TSA call (Task A's initial seal) so Task B can commit first
                    // and advance AnchorHead concurrently.
                    let call_idx = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if call_idx == 2 {
                        entered.notify_one();
                        release.notified().await;
                    }
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 imprint in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        call_idx as u64,
                        now,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    (StatusCode::OK, build_rfc3161_cms_resp_der(&token_der))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"concurrent-head-retry-v1");
    let kms_backend =
        Arc::new(HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap());
    let signer = Arc::new(KmsHsmSigner::new("ask-kms-key-conc", kms_pk, kms_backend).unwrap());
    let tsa = Arc::new(
        Rfc3161TsaProvider::new("arkhe-ask-tsa@1", format!("http://{addr}/tsa"), None).unwrap(),
    );
    let trust = CheckpointTrust {
        log_id: Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
        public_key: kms_pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 1_000_000,
        earliest_issued_at: now - 3600,
        latest_issued_at: now + 3600,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
            max_skew_secs: 300,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let custody = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust,
        require_production_custody: true,
    });

    let journal = Arc::new(
        PgProofJournal::connect_with_custody(
            base_journal.pool().clone(),
            Some(Arc::clone(&custody)),
        )
        .await
        .unwrap(),
    );

    // Anchor baseline event 1 (TSA call #1).
    let proof_base = CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["ev-base".into()],
        record_digest: Digest32::blake3(b"concurrent-test", b"base"),
    };
    let base_sealed = journal.record_and_seal(&proof_base).await.unwrap().unwrap();
    assert_eq!(base_sealed.checkpoint.leaf_count, 1);

    // Start Task A: snapshots AnchorHead(leaf_count=1) and pauses on TSA call #2.
    let proof_a = CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["ev-a".into()],
        record_digest: Digest32::blake3(b"concurrent-test", b"task-a"),
    };
    let j_a = Arc::clone(&journal);
    let task_a = tokio::spawn(async move { j_a.record_and_seal(&proof_a).await });

    tokio::time::timeout(Duration::from_secs(5), paused_entered.notified())
        .await
        .expect("Task A should pause in TSA call #2");

    // While Task A is paused off-tx, Task B runs concurrently (TSA call #3) and commits leaf_count=2.
    let proof_b = CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["ev-b".into()],
        record_digest: Digest32::blake3(b"concurrent-test", b"task-b"),
    };
    let sealed_b = journal
        .record_and_seal(&proof_b)
        .await
        .expect("Task B should commit cleanly while Task A is paused")
        .expect("custody proof expected");
    assert_eq!(sealed_b.checkpoint.leaf_count, 2);

    // Release Task A: under pg_advisory_xact_lock it detects AnchorHead advanced from 1 -> 2,
    // drops tx, re-seals off-tx (TSA call #4), and commits leaf_count=3.
    paused_release.notify_one();
    let sealed_a = task_a
        .await
        .unwrap()
        .expect("Task A should retry and commit after AnchorHead advance")
        .expect("custody proof expected");
    assert_eq!(sealed_a.checkpoint.leaf_count, 3);
    assert_eq!(
        tsa_calls.load(Ordering::SeqCst),
        4,
        "expected exactly 4 TSA calls (baseline + Task A attempt 1 + Task B + Task A retry)"
    );

    // Verify all 3 committed checkpoints match full rebuild bit-for-bit in leaf_count order.
    let rows: Vec<(i64, serde_json::Value, serde_json::Value)> = sqlx::query_as(
        "SELECT leaf_count, envelope, custody_proof \
         FROM ask_proof_anchors \
         ORDER BY leaf_count ASC",
    )
    .fetch_all(journal.pool())
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    let mut hashes = Vec::new();
    for (idx, (lc, env_val, proof_val)) in rows.into_iter().enumerate() {
        assert_eq!(lc, (idx + 1) as i64);
        let env: EvidenceEnvelope = serde_json::from_value(env_val).unwrap();
        let proof: arkhe_ask::events::AskAnchorCustodyProof =
            serde_json::from_value(proof_val).unwrap();
        hashes.push(env.record_hash);
        let rebuilt = rebuild(&hashes).unwrap();
        assert_eq!(proof.checkpoint.leaf_count, rebuilt.leaf_count);
        assert_eq!(proof.checkpoint.mmr_size, rebuilt.mmr_size);
        assert_eq!(proof.checkpoint.root, rebuilt.root.0);
        assert_eq!(
            proof.checkpoint.peaks,
            rebuilt.peaks.iter().map(|p| p.0).collect::<Vec<_>>()
        );
    }

    // Verify offline replay passes cleanly.
    PgProofJournal::connect_with_custody(base_journal.pool().clone(), Some(custody))
        .await
        .expect("offline replay after concurrent retry must succeed");

    server.abort();
    cleanup(&base_journal, admin, schema).await;
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn outbox_saga_partial_indexes_cover_claim_and_compensation_queries() {
    let (journal, admin, schema) = fixture().await;

    let indexes: Vec<(String, String)> = sqlx::query_as(
        "SELECT indexname, indexdef \
         FROM pg_indexes \
         WHERE schemaname = $1 AND tablename = 'ask_verified_outbox' \
         ORDER BY indexname",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();

    let find_index = |name: &str| -> Option<&str> {
        indexes
            .iter()
            .find(|(idx_name, _)| idx_name == name)
            .map(|(_, def)| def.as_str())
    };

    let compensation_def = find_index("ask_verified_saga_compensation_idx").unwrap_or_else(|| {
        panic!("índice parcial ask_verified_saga_compensation_idx ausente: {indexes:?}")
    });
    assert!(
        compensation_def.contains("(created_at, event_id)")
            && compensation_def.contains("saga_state = 'compensation_required'"),
        "definição inesperada de ask_verified_saga_compensation_idx: {compensation_def}"
    );

    assert!(
        find_index("ask_verified_claimable_idx").is_none(),
        "índice parcial legado ask_verified_claimable_idx deve ter sido removido na fase contract: {indexes:?}"
    );

    let claimable_custody_def =
        find_index("ask_verified_claimable_custody_idx").unwrap_or_else(|| {
            panic!("índice parcial ask_verified_claimable_custody_idx ausente: {indexes:?}")
        });
    assert!(
        claimable_custody_def.contains("(created_at, event_id)")
            && claimable_custody_def.contains("published_at IS NULL")
            && claimable_custody_def.contains("saga_state = 'custody_committed'"),
        "definição inesperada de ask_verified_claimable_custody_idx: {claimable_custody_def}"
    );

    // Verifica via EXPLAIN (FORMAT JSON) com enable_seqscan = off que o planejador do PostgreSQL
    // consegue utilizar os índices parciais dedicados para as três consultas críticas de events.rs:
    // 1. claim_next_pending (events.rs:2248-2257)
    // 2. claim_next_compensation_required (events.rs:3673-3681)
    // 3. pending_saga_compensation_count (events.rs:3767)
    let mut tx = admin.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SET LOCAL search_path TO {schema}, public"
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();

    let (claim_plan,): (serde_json::Value,) = sqlx::query_as(
        "EXPLAIN (FORMAT JSON) \
         SELECT event_id \
         FROM ask_verified_outbox \
         WHERE published_at IS NULL \
           AND saga_state = 'custody_committed' \
           AND (claimed_until IS NULL OR claimed_until <= now()) \
         ORDER BY created_at, event_id \
         FOR UPDATE SKIP LOCKED \
         LIMIT 1",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let claim_plan_str = claim_plan.to_string();
    assert!(
        claim_plan_str.contains("ask_verified_claimable_custody_idx"),
        "claim_next_pending deve ser coberta por ask_verified_claimable_custody_idx; plano: {claim_plan_str}"
    );

    let (comp_claim_plan,): (serde_json::Value,) = sqlx::query_as(
        "EXPLAIN (FORMAT JSON) \
         SELECT event_id \
         FROM ask_verified_outbox \
         WHERE saga_state = 'compensation_required' \
           AND (claimed_until IS NULL OR claimed_until <= now()) \
         ORDER BY created_at, event_id \
         FOR UPDATE SKIP LOCKED \
         LIMIT 1",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let comp_claim_plan_str = comp_claim_plan.to_string();
    assert!(
        comp_claim_plan_str.contains("ask_verified_saga_compensation_idx"),
        "claim_next_compensation_required deve ser coberta por ask_verified_saga_compensation_idx; plano: {comp_claim_plan_str}"
    );

    let (comp_count_plan,): (serde_json::Value,) = sqlx::query_as(
        "EXPLAIN (FORMAT JSON) \
         SELECT COUNT(*) \
         FROM ask_verified_outbox \
         WHERE saga_state = 'compensation_required'",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let comp_count_plan_str = comp_count_plan.to_string();
    assert!(
        comp_count_plan_str.contains("ask_verified_saga_compensation_idx"),
        "pending_saga_compensation_count deve ser coberta por ask_verified_saga_compensation_idx; plano: {comp_count_plan_str}"
    );

    tx.rollback().await.unwrap();
    cleanup(&journal, admin, schema).await;
}

struct CountingAnchorSqlExecutor {
    insert_calls: usize,
    executed_sql: Vec<&'static str>,
    drop_rows: usize,
    reverse_returned_rows: bool,
    base_ts: i64,
}

impl CountingAnchorSqlExecutor {
    fn new(drop_rows: usize, reverse_returned_rows: bool, base_ts: i64) -> Self {
        Self {
            insert_calls: 0,
            executed_sql: Vec::new(),
            drop_rows,
            reverse_returned_rows,
            base_ts,
        }
    }

    fn build_returned_rows(
        &self,
        event_ids: &[String],
    ) -> Vec<arkhe_ask::events::AnchoredEventRow> {
        let keep = event_ids.len().saturating_sub(self.drop_rows);
        let mut rows: Vec<arkhe_ask::events::AnchoredEventRow> = event_ids
            .iter()
            .take(keep)
            .enumerate()
            .map(|(idx, id)| {
                (
                    id.clone(),
                    sqlx::types::chrono::DateTime::from_timestamp(self.base_ts + idx as i64 + 1, 0)
                        .unwrap(),
                )
            })
            .collect();
        if self.reverse_returned_rows {
            rows.reverse();
        }
        rows
    }
}

#[async_trait]
impl arkhe_ask::events::AnchorBatchSqlExecutor for CountingAnchorSqlExecutor {
    async fn execute_insert_plain_anchors_batch(
        &mut self,
        sql: &'static str,
        event_ids: &[String],
        payloads: &[serde_json::Value],
        envelopes: &[serde_json::Value],
    ) -> Result<Vec<arkhe_ask::events::AnchoredEventRow>, String> {
        assert_eq!(event_ids.len(), payloads.len());
        assert_eq!(event_ids.len(), envelopes.len());
        self.insert_calls += 1;
        self.executed_sql.push(sql);
        Ok(self.build_returned_rows(event_ids))
    }

    async fn execute_insert_custody_anchors_batch(
        &mut self,
        sql: &'static str,
        policy_digest: &str,
        event_ids: &[String],
        payloads: &[serde_json::Value],
        envelopes: &[serde_json::Value],
        custody_proofs: &[serde_json::Value],
        leaf_counts: &[i64],
        batch_checkpoint_ids: &[String],
    ) -> Result<Vec<arkhe_ask::events::AnchoredEventRow>, String> {
        assert!(!policy_digest.is_empty());
        assert_eq!(event_ids.len(), payloads.len());
        assert_eq!(event_ids.len(), envelopes.len());
        assert_eq!(event_ids.len(), custody_proofs.len());
        assert_eq!(event_ids.len(), leaf_counts.len());
        assert_eq!(event_ids.len(), batch_checkpoint_ids.len());
        self.insert_calls += 1;
        self.executed_sql.push(sql);
        Ok(self.build_returned_rows(event_ids))
    }
}

#[tokio::test]
async fn plain_anchor_batch_uses_single_unnest_insert_and_fails_closed_on_collision() {
    use arkhe_ask::events::{ConsumeRecordError, PoisonPillReason, INSERT_PLAIN_ANCHORS_BATCH_SQL};

    let base_ts = 1_700_000_000i64;
    let batch_len = 5usize;
    let mut events = Vec::with_capacity(batch_len);
    let mut payloads = Vec::with_capacity(batch_len);
    for idx in 0..batch_len {
        let proof = CitationProof {
            tenant_id: "tenant-batch".into(),
            evidence_ids: vec![format!("ev-plain-{idx}")],
            record_digest: Digest32::blake3(b"plain-batch-test", &(idx as u64).to_le_bytes()),
        };
        let event = VerifiedEvent::new(proof);
        payloads.push(serde_json::to_value(&event).unwrap());
        events.push(event);
    }

    // Caminho nominal: N eventos em uma única instrução SQL UNNEST (insert_calls == 1).
    let mut exec = CountingAnchorSqlExecutor::new(0, false, base_ts);
    let envelopes =
        PgProofJournal::insert_plain_anchors_batch_with_executor(&mut exec, &events, &payloads)
            .await
            .expect("lote simples sem colisão deve concluir com sucesso");

    assert_eq!(
        exec.insert_calls, 1,
        "inserção em modo simples deve usar exatamente 1 instrução UNNEST (falha se reverter para loop N+1)"
    );
    assert_eq!(exec.executed_sql, vec![INSERT_PLAIN_ANCHORS_BATCH_SQL]);
    assert!(INSERT_PLAIN_ANCHORS_BATCH_SQL.contains("UNNEST"));
    assert!(INSERT_PLAIN_ANCHORS_BATCH_SQL.contains("RETURNING event_id, anchored_at"));
    assert_eq!(envelopes.len(), batch_len);
    for (event, env) in events.iter().zip(envelopes.iter()) {
        assert_eq!(env, &event.envelope().unwrap());
    }

    // Caminho fail-closed: retorno com menos de N linhas indica colisão de âncora.
    let mut collision_exec = CountingAnchorSqlExecutor::new(1, false, base_ts);
    let err = PgProofJournal::insert_plain_anchors_batch_with_executor(
        &mut collision_exec,
        &events,
        &payloads,
    )
    .await
    .expect_err("retorno parcial (< N) deve falhar de forma fechada");

    assert_eq!(collision_exec.insert_calls, 1);
    assert!(
        matches!(
            err,
            ConsumeRecordError::Permanent {
                reason: PoisonPillReason::AnchorCollision,
                ..
            }
        ),
        "esperado PoisonPillReason::AnchorCollision, obtido: {err:?}"
    );
}

#[tokio::test]
async fn custody_anchor_batch_uses_single_unnest_insert_preserves_frontier_and_fails_closed_on_collision(
) {
    use arkhe_ask::events::{
        advance_batch_with_proofs, AskAnchorCustodyProof, ConsumeRecordError, EpochCustodyProof,
        MmrHead, PoisonPillReason, INSERT_CUSTODY_ANCHORS_BATCH_SQL,
    };
    use arkhe_wormgraph::anchor::SignedCheckpoint;

    let base_ts = 1_700_000_100i64;
    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"custody-batch-unnest-test");
    let policy_hex = policy_digest.to_hex();
    let batch_len = 4usize;

    let mut events = Vec::with_capacity(batch_len);
    let mut payloads = Vec::with_capacity(batch_len);
    let mut envelopes = Vec::with_capacity(batch_len);
    let mut leaf_hashes = Vec::with_capacity(batch_len);
    for idx in 0..batch_len {
        let proof = CitationProof {
            tenant_id: "tenant-custody-batch".into(),
            evidence_ids: vec![format!("ev-custody-{idx}")],
            record_digest: Digest32::blake3(b"custody-batch-test", &(idx as u64).to_le_bytes()),
        };
        let event = VerifiedEvent::new(proof);
        let env = event.envelope_with_policy(Some(policy_digest)).unwrap();
        leaf_hashes.push(env.record_hash);
        payloads.push(serde_json::to_value(&event).unwrap());
        envelopes.push(env);
        events.push(event);
    }

    let (advanced, inclusion_proofs) =
        advance_batch_with_proofs(&MmrHead::default(), &leaf_hashes).unwrap();
    let checkpoint = SignedCheckpoint {
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        leaf_count: advanced.leaf_count,
        mmr_size: advanced.mmr_size,
        root: advanced.root.0,
        peaks: advanced.peaks.iter().map(|p| p.0).collect(),
        profile_digest: [0u8; 32],
        covered_up_to: leaf_hashes.last().unwrap().0,
        log_id: [1u8; 32],
        issued_at: 1_700_000_100,
        signature_hex: "00".repeat(64),
        key_id: Some("test-key".into()),
        witness_signatures: Vec::new(),
        external_timestamp: None,
        timestamp_proof: None,
    };

    let build_sealed_batch = || {
        envelopes
            .iter()
            .zip(inclusion_proofs.iter())
            .enumerate()
            .map(|(idx, (env, inc))| {
                let custody_proof = AskAnchorCustodyProof {
                    policy_digest_hex: policy_hex.clone(),
                    envelope_hash_hex: env.record_hash.to_hex(),
                    checkpoint: checkpoint.clone(),
                    rekor_witness: None,
                    epoch_proof: Some(EpochCustodyProof {
                        batch_checkpoint_id: "ckpt-batch-1".into(),
                        leaf_index: idx as u64,
                        leaf_count: advanced.leaf_count,
                        mmr_inclusion_proof: inc.clone(),
                    }),
                };
                (env.clone(), custody_proof)
            })
            .collect::<Vec<_>>()
    };

    // Executor devolve linhas em ordem invertida para comprovar que `committed_frontier`
    // usa o `anchored_at` da última folha localizada por `event_id` (e não por posição).
    let mut exec = CountingAnchorSqlExecutor::new(0, true, base_ts);
    let (inserted, frontier) = PgProofJournal::insert_custody_anchors_batch_with_executor(
        &mut exec,
        &policy_hex,
        &events,
        &payloads,
        build_sealed_batch(),
    )
    .await
    .expect("lote com custódia sem colisão deve concluir com sucesso");

    assert_eq!(
        exec.insert_calls, 1,
        "inserção em modo custódia deve usar exatamente 1 instrução UNNEST (falha se reverter para loop N+1)"
    );
    assert_eq!(exec.executed_sql, vec![INSERT_CUSTODY_ANCHORS_BATCH_SQL]);
    assert!(INSERT_CUSTODY_ANCHORS_BATCH_SQL.contains("UNNEST"));
    assert!(INSERT_CUSTODY_ANCHORS_BATCH_SQL.contains("RETURNING event_id, anchored_at"));
    assert_eq!(inserted, envelopes);

    let frontier = frontier.expect("fronteira deve ser atualizada a partir da última folha");
    let expected_last_anchored_at =
        sqlx::types::chrono::DateTime::from_timestamp(base_ts + batch_len as i64, 0).unwrap();
    assert_eq!(frontier.leaf_count, batch_len as u64);
    assert_eq!(
        frontier.last_event_id.as_deref(),
        Some(events.last().unwrap().event_id.as_str())
    );
    assert_eq!(frontier.last_anchored_at, Some(expected_last_anchored_at));
    assert_eq!(frontier.peaks, advanced.peaks);

    // Caminho fail-closed: retorno com menos de N linhas dispara PoisonPillReason::AnchorCollision.
    let mut collision_exec = CountingAnchorSqlExecutor::new(1, false, base_ts);
    let err = PgProofJournal::insert_custody_anchors_batch_with_executor(
        &mut collision_exec,
        &policy_hex,
        &events,
        &payloads,
        build_sealed_batch(),
    )
    .await
    .expect_err("retorno parcial (< N) em modo custódia deve falhar de forma fechada");

    assert_eq!(collision_exec.insert_calls, 1);
    assert!(
        matches!(
            err,
            ConsumeRecordError::Permanent {
                reason: PoisonPillReason::AnchorCollision,
                ..
            }
        ),
        "esperado PoisonPillReason::AnchorCollision, obtido: {err:?}"
    );
}

struct CountingBatchPrepareSqlExecutor {
    tenant_tx_calls: usize,
    outbox_query_calls: usize,
    anchor_query_calls: usize,
    executed_sql: Vec<&'static str>,
    requested_event_ids_by_tenant: std::collections::BTreeMap<String, Vec<String>>,
    outbox_store: std::collections::HashMap<(String, String), (String, serde_json::Value)>,
    anchor_store: std::collections::HashMap<
        (String, String),
        (serde_json::Value, serde_json::Value, Option<String>),
    >,
}

impl CountingBatchPrepareSqlExecutor {
    fn new() -> Self {
        Self {
            tenant_tx_calls: 0,
            outbox_query_calls: 0,
            anchor_query_calls: 0,
            executed_sql: Vec::new(),
            requested_event_ids_by_tenant: std::collections::BTreeMap::new(),
            outbox_store: std::collections::HashMap::new(),
            anchor_store: std::collections::HashMap::new(),
        }
    }

    fn total_queries(&self) -> usize {
        self.outbox_query_calls + self.anchor_query_calls
    }

    fn admit_event(&mut self, event: &VerifiedEvent) {
        let payload = serde_json::to_value(event).unwrap();
        self.outbox_store.insert(
            (event.proof.tenant_id.clone(), event.event_id.clone()),
            (event.proof.tenant_id.clone(), payload),
        );
    }

    fn insert_anchor(
        &mut self,
        tenant_id: &str,
        event_id: &str,
        payload: serde_json::Value,
        envelope: serde_json::Value,
        policy_digest: Option<String>,
    ) {
        self.anchor_store.insert(
            (tenant_id.to_owned(), event_id.to_owned()),
            (payload, envelope, policy_digest),
        );
    }
}

#[async_trait]
impl arkhe_ask::events::BatchPrepareSqlExecutor for CountingBatchPrepareSqlExecutor {
    async fn fetch_tenant_prepare_batch(
        &mut self,
        tenant_id: &str,
        outbox_sql: &'static str,
        anchors_sql: Option<&'static str>,
        event_ids: &[String],
    ) -> Result<
        (
            Vec<arkhe_ask::events::OutboxBatchLookupRow>,
            Vec<arkhe_ask::events::ProofAnchorBatchLookupRow>,
        ),
        String,
    > {
        self.tenant_tx_calls += 1;
        self.outbox_query_calls += 1;
        self.executed_sql.push(outbox_sql);
        self.requested_event_ids_by_tenant
            .insert(tenant_id.to_owned(), event_ids.to_vec());

        let outbox_rows = event_ids
            .iter()
            .filter_map(|id| {
                self.outbox_store
                    .get(&(tenant_id.to_owned(), id.clone()))
                    .map(|(row_tenant, payload)| (id.clone(), row_tenant.clone(), payload.clone()))
            })
            .collect();

        let anchor_rows = if let Some(sql) = anchors_sql {
            self.anchor_query_calls += 1;
            self.executed_sql.push(sql);
            event_ids
                .iter()
                .filter_map(|id| {
                    self.anchor_store
                        .get(&(tenant_id.to_owned(), id.clone()))
                        .map(|(payload, envelope, policy)| {
                            (
                                id.clone(),
                                payload.clone(),
                                envelope.clone(),
                                policy.clone(),
                            )
                        })
                })
                .collect()
        } else {
            Vec::new()
        };

        Ok((outbox_rows, anchor_rows))
    }
}

#[tokio::test]
async fn prepare_batch_uses_batched_any_lookup_per_tenant() {
    use arkhe_ask::events::{
        BatchCandidate, ConsumeRecordError, PoisonPillReason, SELECT_OUTBOX_BATCH_SQL,
        SELECT_PROOF_ANCHORS_BATCH_SQL,
    };

    assert!(
        SELECT_OUTBOX_BATCH_SQL.contains("WHERE event_id = ANY($1"),
        "consulta de outbox deve usar filtro vetorizado ANY($1)"
    );
    assert!(
        SELECT_PROOF_ANCHORS_BATCH_SQL.contains("WHERE event_id = ANY($1"),
        "consulta de âncoras deve usar filtro vetorizado ANY($1)"
    );

    let make_event = |tenant: &str, idx: u64| {
        VerifiedEvent::new(CitationProof {
            tenant_id: tenant.into(),
            evidence_ids: vec![format!("ev-{tenant}-{idx}")],
            record_digest: Digest32::blake3(
                b"prepare-batch-any-lookup",
                format!("{tenant}:{idx}").as_bytes(),
            ),
        })
    };

    // 1) Lote vazio: 0 transações e 0 queries SQL.
    let mut empty_exec = CountingBatchPrepareSqlExecutor::new();
    let empty_res =
        PgProofJournal::prepare_batch_candidates_with_executor(&mut empty_exec, Vec::new(), None)
            .await
            .expect("lote vazio deve retornar sem erro");
    assert!(empty_res.is_empty());
    assert_eq!(empty_exec.tenant_tx_calls, 0);
    assert_eq!(empty_exec.total_queries(), 0);

    // 2) Modo simples: 7 registros (6 distintos + 1 duplicado) intercalados em 2 tenants únicos.
    // Deve abrir exatamente 1 transação por tenant (2 total) e executar 1 query ANY($1) por tenant (<= 2).
    let t1_e0 = make_event("tenant-alpha", 0);
    let t2_e0 = make_event("tenant-beta", 0);
    let t1_e1 = make_event("tenant-alpha", 1);
    let t2_e1 = make_event("tenant-beta", 1);
    let t1_e2 = make_event("tenant-alpha", 2);
    let t2_e2 = make_event("tenant-beta", 2);
    let interleaved_plain = vec![
        t1_e0.clone(),
        t2_e0.clone(),
        t1_e1.clone(),
        t1_e0.clone(), // duplicado no mesmo lote deve ser deduplicado no array ANY($1)
        t2_e1.clone(),
        t1_e2.clone(),
        t2_e2.clone(),
    ];

    let mut plain_exec = CountingBatchPrepareSqlExecutor::new();
    for ev in [&t1_e0, &t2_e0, &t1_e1, &t2_e1, &t1_e2, &t2_e2] {
        plain_exec.admit_event(ev);
    }
    let plain_results = PgProofJournal::prepare_batch_candidates_with_executor(
        &mut plain_exec,
        interleaved_plain.clone(),
        None,
    )
    .await
    .expect("pré-carregamento em modo simples deve concluir");

    assert_eq!(
        plain_exec.tenant_tx_calls, 2,
        "deve abrir exatamente 1 transação begin_tenant por tenant único"
    );
    assert_eq!(plain_exec.outbox_query_calls, 2);
    assert_eq!(plain_exec.anchor_query_calls, 0);
    assert!(
        plain_exec.total_queries() <= 2 * 2,
        "modo simples deve executar no máximo 1 query por tenant (<= 2), obtido {}",
        plain_exec.total_queries()
    );
    assert_eq!(
        plain_exec.executed_sql,
        vec![SELECT_OUTBOX_BATCH_SQL, SELECT_OUTBOX_BATCH_SQL]
    );
    assert_eq!(
        plain_exec.requested_event_ids_by_tenant["tenant-alpha"].len(),
        3,
        "event_ids duplicados do mesmo tenant devem ser deduplicados antes da query ANY($1)"
    );
    assert_eq!(
        plain_exec.requested_event_ids_by_tenant["tenant-beta"].len(),
        3
    );
    assert_eq!(plain_results.len(), interleaved_plain.len());
    for (expected_ev, candidate_res) in interleaved_plain.iter().zip(plain_results) {
        match candidate_res.expect("evento admitido deve resolver como New") {
            BatchCandidate::New { event, .. } => {
                assert_eq!(
                    event.event_id, expected_ev.event_id,
                    "ordem original dos registros Kafka deve ser preservada"
                );
                assert_eq!(event.proof.tenant_id, expected_ev.proof.tenant_id);
            }
            other => panic!("esperado BatchCandidate::New, obtido {other:?}"),
        }
    }

    // 3) Modo custódia: 6 eventos em 2 tenants cobrindo New, AlreadyAnchored,
    // UnadmittedEvent e AnchorCollision (payload divergente e policy_digest divergente).
    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"prepare-batch-custody-test");
    let policy_hex = policy_digest.to_hex();

    let ev_new_t1 = make_event("tenant-alpha", 10);
    let ev_already_t2 = make_event("tenant-beta", 10);
    let ev_unadmitted_t1 = make_event("tenant-alpha", 11);
    let ev_payload_collision_t2 = make_event("tenant-beta", 11);
    let ev_policy_collision_t1 = make_event("tenant-alpha", 12);
    let ev_new_t2 = make_event("tenant-beta", 12);

    let custody_batch = vec![
        ev_new_t1.clone(),
        ev_already_t2.clone(),
        ev_unadmitted_t1.clone(),
        ev_payload_collision_t2.clone(),
        ev_policy_collision_t1.clone(),
        ev_new_t2.clone(),
    ];

    let mut custody_exec = CountingBatchPrepareSqlExecutor::new();
    for ev in [
        &ev_new_t1,
        &ev_already_t2,
        &ev_payload_collision_t2,
        &ev_policy_collision_t1,
        &ev_new_t2,
    ] {
        custody_exec.admit_event(ev);
    }
    // Âncora já existente válida para ev_already_t2
    let already_env = ev_already_t2
        .envelope_with_policy(Some(policy_digest))
        .unwrap();
    custody_exec.insert_anchor(
        &ev_already_t2.proof.tenant_id,
        &ev_already_t2.event_id,
        serde_json::to_value(&ev_already_t2).unwrap(),
        serde_json::to_value(&already_env).unwrap(),
        Some(policy_hex.clone()),
    );
    // Colisão de payload para ev_payload_collision_t2
    custody_exec.insert_anchor(
        &ev_payload_collision_t2.proof.tenant_id,
        &ev_payload_collision_t2.event_id,
        serde_json::json!({"tampered": true}),
        serde_json::to_value(
            ev_payload_collision_t2
                .envelope_with_policy(Some(policy_digest))
                .unwrap(),
        )
        .unwrap(),
        Some(policy_hex.clone()),
    );
    // Colisão de policy_digest para ev_policy_collision_t1
    custody_exec.insert_anchor(
        &ev_policy_collision_t1.proof.tenant_id,
        &ev_policy_collision_t1.event_id,
        serde_json::to_value(&ev_policy_collision_t1).unwrap(),
        serde_json::to_value(
            ev_policy_collision_t1
                .envelope_with_policy(Some(policy_digest))
                .unwrap(),
        )
        .unwrap(),
        Some("ff".repeat(32)),
    );

    let custody_results = PgProofJournal::prepare_batch_candidates_with_executor(
        &mut custody_exec,
        custody_batch,
        Some(policy_digest),
    )
    .await
    .expect("pré-carregamento em modo custódia deve concluir");

    assert_eq!(
        custody_exec.tenant_tx_calls, 2,
        "modo custódia deve abrir exatamente 1 transação begin_tenant por tenant único"
    );
    assert_eq!(custody_exec.outbox_query_calls, 2);
    assert_eq!(custody_exec.anchor_query_calls, 2);
    assert_eq!(
        custody_exec.total_queries(),
        4,
        "modo custódia deve executar exatamente 2 queries por tenant (<= 2/tenant); regressão N+1 saltaria para >= 4*N"
    );
    assert_eq!(
        custody_exec.executed_sql,
        vec![
            SELECT_OUTBOX_BATCH_SQL,
            SELECT_PROOF_ANCHORS_BATCH_SQL,
            SELECT_OUTBOX_BATCH_SQL,
            SELECT_PROOF_ANCHORS_BATCH_SQL,
        ]
    );

    assert_eq!(custody_results.len(), 6);
    assert!(matches!(
        &custody_results[0],
        Ok(BatchCandidate::New { event, .. }) if event.event_id == ev_new_t1.event_id
    ));
    assert!(matches!(
        &custody_results[1],
        Ok(BatchCandidate::AlreadyAnchored { envelope }) if envelope == &already_env
    ));
    assert!(matches!(
        &custody_results[2],
        Err(ConsumeRecordError::Permanent {
            reason: PoisonPillReason::UnadmittedEvent,
            ..
        })
    ));
    assert!(matches!(
        &custody_results[3],
        Err(ConsumeRecordError::Permanent {
            reason: PoisonPillReason::AnchorCollision,
            ..
        })
    ));
    assert!(matches!(
        &custody_results[4],
        Err(ConsumeRecordError::Permanent {
            reason: PoisonPillReason::AnchorCollision,
            ..
        })
    ));
    assert!(matches!(
        &custody_results[5],
        Ok(BatchCandidate::New { event, .. }) if event.event_id == ev_new_t2.event_id
    ));
}

#[test]
fn custody_anchor_batch_sql_contract_and_column_vectorization() {
    use arkhe_ask::events::{
        advance_batch_with_proofs, AskAnchorCustodyProof, EpochCustodyProof, MmrHead,
    };
    use arkhe_ask::events_pg::{CustodyAnchorBatchColumns, INSERT_CUSTODY_ANCHORS_BATCH_SQL};
    use arkhe_wormgraph::anchor::SignedCheckpoint;

    assert!(INSERT_CUSTODY_ANCHORS_BATCH_SQL.contains("INSERT INTO ask_proof_anchors"));
    assert!(INSERT_CUSTODY_ANCHORS_BATCH_SQL.contains("FROM UNNEST("));
    assert!(INSERT_CUSTODY_ANCHORS_BATCH_SQL.contains("ON CONFLICT(event_id) DO UPDATE"));
    assert!(INSERT_CUSTODY_ANCHORS_BATCH_SQL.contains("RETURNING event_id, anchored_at"));

    let make_event = |idx: u64| {
        VerifiedEvent::new(CitationProof {
            tenant_id: "tenant-a".into(),
            evidence_ids: vec![format!("ev-{idx}")],
            record_digest: Digest32::blake3(b"batch-vector-test", &idx.to_le_bytes()),
        })
    };
    let ev1 = make_event(1);
    let ev2 = make_event(2);
    let p1 = serde_json::to_value(&ev1).unwrap();
    let p2 = serde_json::to_value(&ev2).unwrap();
    let env1 = ev1.envelope().unwrap();
    let env2 = ev2.envelope().unwrap();

    let (snapshot, proofs) =
        advance_batch_with_proofs(&MmrHead::default(), &[env1.record_hash, env2.record_hash])
            .expect("advance_batch_with_proofs must succeed");

    let checkpoint = SignedCheckpoint {
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        leaf_count: snapshot.leaf_count,
        mmr_size: snapshot.mmr_size,
        root: snapshot.root.0,
        peaks: snapshot.peaks.iter().map(|p| p.0).collect(),
        profile_digest: [0x11; 32],
        covered_up_to: env2.record_hash.0,
        log_id: [0x22; 32],
        issued_at: 1_700_000_000,
        signature_hex: "00".repeat(64),
        key_id: Some("kms-test".into()),
        witness_signatures: vec![],
        external_timestamp: None,
        timestamp_proof: None,
    };
    let policy_hex = Digest32::blake3(b"policy", b"batch-test").to_hex();
    let make_proof = |leaf_index: u64, env_hash: Digest32, inc_proof| AskAnchorCustodyProof {
        policy_digest_hex: policy_hex.clone(),
        envelope_hash_hex: env_hash.to_hex(),
        checkpoint: checkpoint.clone(),
        rekor_witness: None,
        epoch_proof: Some(EpochCustodyProof {
            batch_checkpoint_id: "batch-cp-1".into(),
            leaf_index,
            leaf_count: snapshot.leaf_count,
            mmr_inclusion_proof: inc_proof,
        }),
    };

    let mut proofs_iter = proofs.into_iter();
    let proof1 = make_proof(0, env1.record_hash, proofs_iter.next().unwrap());
    let proof2 = make_proof(1, env2.record_hash, proofs_iter.next().unwrap());

    let cols = CustodyAnchorBatchColumns::from_sealed_batch(
        &[ev1.clone(), ev2.clone()],
        &[p1.clone(), p2.clone()],
        vec![(env1, proof1), (env2, proof2)],
    )
    .expect("vectorization of valid batch must succeed");
    assert_eq!(cols.len(), 2);
    assert!(!cols.is_empty());
    assert_eq!(
        cols.event_ids,
        vec![ev1.event_id.clone(), ev2.event_id.clone()]
    );
    assert_eq!(cols.leaf_counts, vec![1, 2]);
    assert_eq!(cols.batch_checkpoint_ids, vec!["batch-cp-1", "batch-cp-1"]);
    let frontier = cols
        .frontier_candidate
        .expect("last leaf matching checkpoint.leaf_count must set frontier_candidate");
    assert_eq!(frontier.event_id, ev2.event_id);
    assert_eq!(frontier.checkpoint.leaf_count, 2);

    // Mismatched slice lengths must fail closed.
    let mismatch = CustodyAnchorBatchColumns::from_sealed_batch(&[ev1], &[p1, p2], vec![]);
    assert!(mismatch.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Postgres"]
async fn custody_anchor_batch_inserts_in_single_unnest_statement_and_fails_closed_on_anchor_collision(
) {
    use arkhe_ask::events::{AskCustodyConfig, ConsumeRecordError, PoisonPillReason};
    use arkhe_runtime::portable_wer::{HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider};
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der,
        build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{CheckpointTrust, TimestampAuthorityTrust};
    use axum::{body::Bytes, routing::post, Json, Router};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    let (base_journal, admin, schema) = fixture().await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kms_key = SigningKey::from_bytes(&[0x91u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x92u8; 32];
    let tsa_leaf_seed = [0x93u8; 32];
    let (tsa_root_der, tsa_leaf_der) =
        build_p256_tsa_chain_from_seeds(&tsa_root_seed, &tsa_leaf_seed, now - 3600, now + 86_400)
            .unwrap();
    let serial = Arc::new(AtomicUsize::new(1));
    let serial_srv = Arc::clone(&serial);

    let app = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(req): Json<serde_json::Value>| {
                let sk = kms_key.clone();
                async move {
                    let payload = hex::decode(req["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    Json(serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) }))
                }
            }),
        )
        .route(
            "/tsa",
            post(move |body: Bytes| {
                let leaf_der = tsa_leaf_der.clone();
                let serial = Arc::clone(&serial_srv);
                async move {
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 imprint in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let s = serial.fetch_add(1, Ordering::SeqCst) as u64;
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        s,
                        now,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    (StatusCode::OK, build_rfc3161_cms_resp_der(&token_der))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let policy_digest = Digest32::blake3(b"AKG:ASK:POLICY:v1\0", b"batch-unnest-v1");
    let kms_backend =
        Arc::new(HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap());
    let signer = Arc::new(KmsHsmSigner::new("ask-kms-key-batch", kms_pk, kms_backend).unwrap());
    let tsa = Arc::new(
        Rfc3161TsaProvider::new("arkhe-ask-tsa@1", format!("http://{addr}/tsa"), None).unwrap(),
    );
    let trust = CheckpointTrust {
        log_id: Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0,
        public_key: kms_pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 1_000_000,
        earliest_issued_at: now - 3600,
        latest_issued_at: now + 3600,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
            max_skew_secs: 300,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let custody = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust,
        require_production_custody: true,
    });

    let journal = PgProofJournal::connect_with_custody(
        base_journal.pool().clone(),
        Some(Arc::clone(&custody)),
    )
    .await
    .unwrap();

    // Instala contador de instruções INSERT por statement em ask_proof_anchors.
    // Se o caminho em lote voltar a usar um loop N+1, a contagem passa de 1 para 3 e falha imediatamente.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE {schema}.test_anchor_insert_stmts (cnt INT NOT NULL)"
    )))
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {schema}.test_anchor_insert_stmts (cnt) VALUES (0)"
    )))
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE OR REPLACE FUNCTION {schema}.count_anchor_insert_stmt() \
         RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ \
         BEGIN \
             UPDATE {schema}.test_anchor_insert_stmts SET cnt = cnt + 1; \
             RETURN NULL; \
         END; $$"
    )))
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER trg_count_anchor_insert_stmt \
         AFTER INSERT ON {schema}.ask_proof_anchors \
         FOR EACH STATEMENT EXECUTE FUNCTION {schema}.count_anchor_insert_stmt()"
    )))
    .execute(&admin)
    .await
    .unwrap();

    let topic = "ask-batch-custody-test";
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {schema}.ask_kafka_cursors(topic, partition, next_offset) VALUES($1, 0, 0)"
    )))
    .bind(topic)
    .execute(&admin)
    .await
    .unwrap();

    let make_event = |idx: u64| {
        VerifiedEvent::new(CitationProof {
            tenant_id: "tenant-a".into(),
            evidence_ids: vec![format!("ev-batch-{idx}")],
            record_digest: Digest32::blake3(b"batch-unnest-test", &idx.to_le_bytes()),
        })
    };

    let batch1 = vec![make_event(1), make_event(2), make_event(3)];
    for ev in &batch1 {
        journal.enqueue(ev).await.unwrap();
    }

    let committed = journal
        .commit_verified_batch_and_cursor(topic, 0, &batch1, 0, 3)
        .await
        .expect("single-statement custody batch insert must succeed")
        .expect("cursor CAS should commit");
    assert_eq!(committed.len(), 3);

    let (insert_stmts,): (i32,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT cnt FROM {schema}.test_anchor_insert_stmts"
    )))
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(
        insert_stmts, 1,
        "expected exactly 1 SQL INSERT statement via UNNEST for 3 custody anchors, got {insert_stmts}"
    );

    let anchored_rows: Vec<(String, i64, Option<String>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT event_id, leaf_count, batch_checkpoint_id \
             FROM {schema}.ask_proof_anchors \
             ORDER BY leaf_count ASC"
        )))
        .fetch_all(&admin)
        .await
        .unwrap();
    assert_eq!(anchored_rows.len(), 3);
    assert_eq!(anchored_rows[0].1, 1);
    assert_eq!(anchored_rows[1].1, 2);
    assert_eq!(anchored_rows[2].1, 3);
    assert!(anchored_rows[0].2.is_some());
    assert_eq!(anchored_rows[0].2, anchored_rows[1].2);
    assert_eq!(anchored_rows[1].2, anchored_rows[2].2);

    // Offline replay must succeed after single-statement batch commit.
    PgProofJournal::connect_with_custody(base_journal.pool().clone(), Some(Arc::clone(&custody)))
        .await
        .expect("offline replay after UNNEST custody batch commit must succeed");

    // Fail-closed AnchorCollision detection: pre-insert a colliding event_id with divergent payload.
    let batch2 = vec![make_event(4), make_event(5), make_event(6)];
    for ev in &batch2 {
        journal.enqueue(ev).await.unwrap();
    }
    let colliding_ev = &batch2[1];
    let colliding_env = serde_json::to_value(
        colliding_ev
            .envelope_with_policy(Some(policy_digest))
            .unwrap(),
    )
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {schema}.ask_proof_anchors(event_id, payload, envelope, policy_digest) \
         VALUES($1, $2, $3, $4)"
    )))
    .bind(&colliding_ev.event_id)
    .bind(serde_json::json!({"divergent": true}))
    .bind(colliding_env)
    .bind(policy_digest.to_hex())
    .execute(&admin)
    .await
    .unwrap();

    let collision_err = journal
        .commit_verified_batch_and_cursor(topic, 0, &batch2, 3, 6)
        .await
        .expect_err("colliding event_id in UNNEST batch must fail closed");
    assert!(
        matches!(
            collision_err,
            ConsumeRecordError::Permanent {
                reason: PoisonPillReason::AnchorCollision,
                ..
            }
        ),
        "expected PoisonPillReason::AnchorCollision, got: {collision_err:?}"
    );

    // Atomic rollback: neither ev4 nor ev6 was persisted, and cursor stayed at 3.
    let (leaked_count,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM {schema}.ask_proof_anchors WHERE event_id IN ($1, $2)"
    )))
    .bind(&batch2[0].event_id)
    .bind(&batch2[2].event_id)
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(
        leaked_count, 0,
        "non-colliding rows in failed batch must be rolled back atomically"
    );

    let (cursor_offset,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT next_offset FROM {schema}.ask_kafka_cursors WHERE topic = $1 AND partition = 0"
    )))
    .bind(topic)
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(
        cursor_offset, 3,
        "cursor must not advance on AnchorCollision"
    );

    server.abort();
    cleanup(&base_journal, admin, schema).await;
}

#[tokio::test]
async fn batch_prepare_concurrency_validates_bounds_and_enforces_offset_index_contract() {
    use arkhe_ask::events::{
        prepare_candidates_ordered, BatchPrepareConcurrency, DEFAULT_BATCH_PREPARE_CONCURRENCY,
        MAX_BATCH_PREPARE_CONCURRENCY,
    };

    let default_concurrency = BatchPrepareConcurrency::default().get();
    assert!(
        default_concurrency >= 2,
        "concorrência padrão de preparação deve ser >= 2"
    );
    assert_eq!(default_concurrency, DEFAULT_BATCH_PREPARE_CONCURRENCY);
    assert_eq!(BatchPrepareConcurrency::sequential().get(), 1);

    let zero_err = BatchPrepareConcurrency::new(0)
        .expect_err("BatchPrepareConcurrency(0) deve falhar fechado");
    assert!(zero_err.starts_with("FAIL_CLOSED:"));

    let overflow_err = BatchPrepareConcurrency::new(MAX_BATCH_PREPARE_CONCURRENCY + 1)
        .expect_err("BatchPrepareConcurrency acima do teto deve falhar fechado");
    assert!(overflow_err.starts_with("FAIL_CLOSED:"));

    let valid = BatchPrepareConcurrency::new(4).expect("concorrência válida deve ser aceita");
    assert_eq!(valid.get(), 4);

    // Contrato fail-closed: índices de offset fora de sequência devem ser rejeitados.
    let bad_indices = vec![(1usize, 10i64, "a"), (0usize, 11i64, "b")];
    let order_err = prepare_candidates_ordered(bad_indices, valid, |item| async move { item })
        .await
        .expect_err("índices de offset fora de sequência devem falhar fechado");
    assert!(order_err.starts_with("FAIL_CLOSED:"));
}

#[tokio::test]
async fn buffered_batch_prepare_preserves_deterministic_offset_order_under_variable_latency() {
    use arkhe_ask::events::{prepare_candidates_ordered, BatchPrepareConcurrency};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let concurrency = BatchPrepareConcurrency::new(4).expect("concorrência válida");
    // Latências invertidas/variáveis: offsets anteriores demoram mais do que offsets posteriores.
    let delays_ms: [u64; 12] = [45, 35, 5, 40, 2, 30, 8, 25, 3, 20, 1, 15];
    let base_offset = 100i64;
    let items: Vec<(usize, i64, (usize, u64))> = delays_ms
        .iter()
        .enumerate()
        .map(|(idx, &ms)| (idx, base_offset + idx as i64, (idx, ms)))
        .collect();

    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let prepared = prepare_candidates_ordered(items, concurrency, {
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        move |(idx, delay_ms)| {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            async move {
                let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                format!("prepared-offset-{idx}")
            }
        }
    })
    .await
    .expect("preparação em lote com buffered(K) deve concluir sem erros");

    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    let observed_peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        observed_peak >= 2,
        "preparação deve executar concorrentemente (pico observado = {observed_peak}; falha se reverter para loop sequencial)"
    );
    assert!(
        observed_peak <= concurrency.get(),
        "pico de concorrência ({observed_peak}) não pode exceder K ({})",
        concurrency.get()
    );

    assert_eq!(prepared.len(), delays_ms.len());
    for (expected_idx, item) in prepared.iter().enumerate() {
        assert_eq!(
            item.offset_index, expected_idx,
            "ordem determinística por offset_index violada na posição {expected_idx}"
        );
        assert_eq!(
            item.offset,
            base_offset + expected_idx as i64,
            "offset Kafka fora de ordem determinística na posição {expected_idx}"
        );
        assert_eq!(item.outcome, format!("prepared-offset-{expected_idx}"));
    }
}

struct CountingTopicCursorExecutor {
    ensure_calls: usize,
    fetch_calls: usize,
    executed_sql: Vec<&'static str>,
    store: std::collections::HashMap<(String, i32), i64>,
    drop_partition_on_fetch: Option<i32>,
    override_offset_on_fetch: Option<(i32, i64)>,
}

impl CountingTopicCursorExecutor {
    fn new(seed: &[(String, i32, i64)]) -> Self {
        let mut store = std::collections::HashMap::new();
        for (topic, partition, offset) in seed {
            store.insert((topic.clone(), *partition), *offset);
        }
        Self {
            ensure_calls: 0,
            fetch_calls: 0,
            executed_sql: Vec::new(),
            store,
            drop_partition_on_fetch: None,
            override_offset_on_fetch: None,
        }
    }
}

#[async_trait]
impl arkhe_ask::events::TopicCursorBatchSqlExecutor for CountingTopicCursorExecutor {
    async fn execute_ensure_topic_cursors_batch(
        &mut self,
        sql: &'static str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<(), String> {
        self.ensure_calls += 1;
        self.executed_sql.push(sql);
        for &partition in partitions {
            self.store
                .entry((topic.to_string(), partition))
                .or_insert(0);
        }
        Ok(())
    }

    async fn execute_fetch_topic_cursors_batch(
        &mut self,
        sql: &'static str,
        topic: &str,
        partitions: &[i32],
    ) -> Result<Vec<(i32, i64)>, String> {
        self.fetch_calls += 1;
        self.executed_sql.push(sql);
        let mut rows = Vec::new();
        for &partition in partitions {
            if self.drop_partition_on_fetch == Some(partition) {
                continue;
            }
            if let Some((target_part, forced_offset)) = self.override_offset_on_fetch {
                if target_part == partition {
                    rows.push((partition, forced_offset));
                    continue;
                }
            }
            if let Some(&offset) = self.store.get(&(topic.to_string(), partition)) {
                rows.push((partition, offset));
            }
        }
        Ok(rows)
    }
}

#[tokio::test]
async fn ensure_and_fetch_topic_cursors_uses_single_unnest_batch_and_fails_closed_on_missing_partition(
) {
    use arkhe_ask::events::{ENSURE_TOPIC_CURSORS_BATCH_SQL, FETCH_TOPIC_CURSORS_BATCH_SQL};

    assert!(ENSURE_TOPIC_CURSORS_BATCH_SQL.contains("INSERT INTO ask_kafka_cursors"));
    assert!(ENSURE_TOPIC_CURSORS_BATCH_SQL.contains("FROM UNNEST($2::int4[])"));
    assert!(ENSURE_TOPIC_CURSORS_BATCH_SQL.contains("ON CONFLICT (topic, partition) DO NOTHING"));
    assert!(FETCH_TOPIC_CURSORS_BATCH_SQL.contains("FROM ask_kafka_cursors"));
    assert!(FETCH_TOPIC_CURSORS_BATCH_SQL.contains("partition = ANY($2::int4[])"));

    // Lista vazia não deve emitir nenhuma consulta SQL.
    let mut empty_exec = CountingTopicCursorExecutor::new(&[]);
    let empty_cursors = PgProofJournal::ensure_and_fetch_topic_cursors_with_executor(
        &mut empty_exec,
        "topic-a",
        &[],
    )
    .await
    .expect("lista vazia de partições deve retornar mapa vazio");
    assert!(empty_cursors.is_empty());
    assert_eq!(empty_exec.ensure_calls, 0);
    assert_eq!(empty_exec.fetch_calls, 0);

    // Múltiplas partições devem executar exatamente 1 INSERT UNNEST + 1 SELECT ANY,
    // preservando offsets pré-existentes e inicializando partições novas em 0.
    let mut exec = CountingTopicCursorExecutor::new(&[("topic-a".into(), 1, 42)]);
    let cursors = PgProofJournal::ensure_and_fetch_topic_cursors_with_executor(
        &mut exec,
        "topic-a",
        &[0, 1, 2, 3],
    )
    .await
    .expect("inicialização e leitura em lote de cursores deve concluir");

    assert_eq!(
        exec.ensure_calls, 1,
        "inicialização de cursores deve usar exatamente 1 instrução INSERT ... UNNEST (falha se reverter para N transações)"
    );
    assert_eq!(
        exec.fetch_calls, 1,
        "leitura de cursores deve usar exatamente 1 instrução SELECT ... ANY"
    );
    assert_eq!(
        exec.executed_sql,
        vec![
            ENSURE_TOPIC_CURSORS_BATCH_SQL,
            FETCH_TOPIC_CURSORS_BATCH_SQL
        ]
    );
    assert_eq!(cursors.len(), 4);
    assert_eq!(cursors.get(&0), Some(&0));
    assert_eq!(cursors.get(&1), Some(&42));
    assert_eq!(cursors.get(&2), Some(&0));
    assert_eq!(cursors.get(&3), Some(&0));

    // Fail-closed: partição solicitada ausente no retorno deve retornar erro.
    let mut missing_exec = CountingTopicCursorExecutor::new(&[]);
    missing_exec.drop_partition_on_fetch = Some(2);
    let missing_err = PgProofJournal::ensure_and_fetch_topic_cursors_with_executor(
        &mut missing_exec,
        "topic-a",
        &[0, 1, 2],
    )
    .await
    .expect_err("partição ausente no retorno de cursores deve falhar fechado");
    assert!(missing_err.contains("cursor ausente"));

    // Fail-closed: offset negativo retornado deve falhar fechado.
    let mut negative_offset_exec = CountingTopicCursorExecutor::new(&[]);
    negative_offset_exec.override_offset_on_fetch = Some((1, -5));
    let neg_offset_err = PgProofJournal::ensure_and_fetch_topic_cursors_with_executor(
        &mut negative_offset_exec,
        "topic-a",
        &[0, 1],
    )
    .await
    .expect_err("offset negativo deve falhar fechado");
    assert!(neg_offset_err.contains("offset negativo"));

    // Fail-closed: partição negativa na entrada deve falhar antes de emitir SQL.
    let mut invalid_part_exec = CountingTopicCursorExecutor::new(&[]);
    let invalid_part_err = PgProofJournal::ensure_and_fetch_topic_cursors_with_executor(
        &mut invalid_part_exec,
        "topic-a",
        &[0, -1],
    )
    .await
    .expect_err("partição negativa deve falhar fechado");
    assert!(invalid_part_err.contains("partição Kafka inválida"));
    assert_eq!(invalid_part_exec.ensure_calls, 0);
    assert_eq!(invalid_part_exec.fetch_calls, 0);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn ensure_and_fetch_topic_cursors_uses_single_unnest_statement_in_postgres() {
    let (journal, admin, schema) = fixture().await;

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE {schema}.test_cursor_insert_stmts (cnt INT NOT NULL)"
    )))
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {schema}.test_cursor_insert_stmts VALUES (0)"
    )))
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION {schema}.count_cursor_insert_stmt() RETURNS TRIGGER AS $$ \
         BEGIN \
           UPDATE {schema}.test_cursor_insert_stmts SET cnt = cnt + 1; \
           RETURN NULL; \
         END; $$ LANGUAGE plpgsql"
    )))
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER trg_count_cursor_insert_stmt \
         AFTER INSERT ON {schema}.ask_kafka_cursors \
         FOR EACH STATEMENT EXECUTE FUNCTION {schema}.count_cursor_insert_stmt()"
    )))
    .execute(&admin)
    .await
    .unwrap();

    let topic = "ask-batch-cursor-init-test";
    // Pre-seed partition 1 with offset 7 to confirm ON CONFLICT DO NOTHING preserves it.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {schema}.ask_kafka_cursors(topic, partition, next_offset) VALUES($1, 1, 7)"
    )))
    .bind(topic)
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {schema}.test_cursor_insert_stmts SET cnt = 0"
    )))
    .execute(&admin)
    .await
    .unwrap();

    let cursors = journal
        .ensure_and_fetch_topic_cursors(topic, &[0, 1, 2])
        .await
        .expect("inicialização em lote via UNNEST deve concluir no Postgres");

    let (insert_stmts,): (i32,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT cnt FROM {schema}.test_cursor_insert_stmts"
    )))
    .fetch_one(&admin)
    .await
    .unwrap();

    cleanup(&journal, admin, schema).await;

    assert_eq!(
        insert_stmts, 1,
        "esperada exatamente 1 instrução SQL INSERT via UNNEST para 3 partições, obtido {insert_stmts}"
    );
    assert_eq!(cursors.len(), 3);
    assert_eq!(cursors.get(&0), Some(&0));
    assert_eq!(cursors.get(&1), Some(&7));
    assert_eq!(cursors.get(&2), Some(&0));
}

#[tokio::test]
async fn prefetch_partition_batches_runs_concurrently_preserves_partition_order_and_fails_closed_on_retention_gap(
) {
    use arkhe_ask::events::{
        prefetch_partition_batches, PartitionFetchClient, DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
    };
    use rskafka::record::{Record, RecordAndOffset};
    use std::collections::{BTreeMap, HashMap};
    use std::ops::Range;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct FakePartitionFetchClient {
        partition_id: i32,
        earliest: i64,
        high_watermark: i64,
        delay: Duration,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        fetch_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl PartitionFetchClient for FakePartitionFetchClient {
        async fn earliest_offset(&self) -> Result<i64, String> {
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(self.earliest)
        }

        async fn fetch_records(
            &self,
            offset: i64,
            _bytes: Range<i32>,
            _max_wait_ms: i32,
        ) -> Result<(Vec<RecordAndOffset>, i64), String> {
            self.fetch_calls.fetch_add(1, Ordering::SeqCst);
            let record = RecordAndOffset {
                record: Record {
                    key: Some(format!("p{}", self.partition_id).into_bytes()),
                    value: Some(format!("payload-p{}-o{offset}", self.partition_id).into_bytes()),
                    headers: BTreeMap::new(),
                    timestamp: rskafka::chrono::Utc::now(),
                },
                offset,
            };
            Ok((vec![record], self.high_watermark))
        }
    }

    // 4 partições com atraso >= 50 ms cada (invertido para que partições maiores terminem antes):
    // execução sequencial levaria >= 215 ms; paralela deve concluir em < 150 ms.
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let delays_ms: [(i32, u64); 4] = [(0, 58), (1, 55), (2, 52), (3, 50)];

    let mut partitions: BTreeMap<i32, Arc<FakePartitionFetchClient>> = BTreeMap::new();
    let mut cursors: HashMap<i32, i64> = HashMap::new();
    for (pid, delay_ms) in delays_ms {
        let cursor = i64::from(pid) * 10 + 5;
        cursors.insert(pid, cursor);
        partitions.insert(
            pid,
            Arc::new(FakePartitionFetchClient {
                partition_id: pid,
                earliest: cursor,
                high_watermark: cursor + 3,
                delay: Duration::from_millis(delay_ms),
                in_flight: Arc::clone(&in_flight),
                max_in_flight: Arc::clone(&max_in_flight),
                fetch_calls: Arc::clone(&fetch_calls),
            }),
        );
    }

    let started = Instant::now();
    let prefetched = prefetch_partition_batches(
        &partitions,
        &cursors,
        Duration::from_secs(2),
        DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
    )
    .await
    .expect("pré-fetch multi-partição paralelo deve concluir sem erros");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(150),
        "pré-fetch multi-partição deve executar concorrentemente (< 150 ms vs >= 200 ms sequencial); observado: {elapsed:?}"
    );
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    let observed_peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        observed_peak >= 2,
        "pré-fetch multi-partição deve manter concorrência real (pico observado = {observed_peak})"
    );
    assert!(
        observed_peak <= DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        "pico de concorrência ({observed_peak}) não pode exceder limite ({DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY})"
    );
    assert_eq!(fetch_calls.load(Ordering::SeqCst), 4);

    // Ordenação determinística por partition_id preservada independentemente da ordem de término.
    let observed_ids: Vec<i32> = prefetched.iter().map(|p| p.partition_id).collect();
    assert_eq!(observed_ids, vec![0, 1, 2, 3]);
    for item in &prefetched {
        let expected_offset = i64::from(item.partition_id) * 10 + 5;
        assert_eq!(item.current_offset, expected_offset);
        assert_eq!(item.earliest_offset, expected_offset);
        assert_eq!(item.high_watermark, expected_offset + 3);
        assert_eq!(item.records.len(), 1);
        assert_eq!(item.records[0].offset, expected_offset);
    }

    // Contrato fail-closed: retention gap (current_offset < earliest_offset) deve falhar fechado
    // sem invocar fetch_records na partição afetada.
    let gap_fetch_calls = Arc::new(AtomicUsize::new(0));
    let mut gap_partitions: BTreeMap<i32, Arc<FakePartitionFetchClient>> = BTreeMap::new();
    let mut gap_cursors: HashMap<i32, i64> = HashMap::new();
    gap_cursors.insert(0, 10);
    gap_cursors.insert(1, 4);
    gap_partitions.insert(
        0,
        Arc::new(FakePartitionFetchClient {
            partition_id: 0,
            earliest: 10,
            high_watermark: 12,
            delay: Duration::from_millis(10),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            fetch_calls: Arc::new(AtomicUsize::new(0)),
        }),
    );
    gap_partitions.insert(
        1,
        Arc::new(FakePartitionFetchClient {
            partition_id: 1,
            earliest: 12,
            high_watermark: 20,
            delay: Duration::from_millis(5),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            fetch_calls: Arc::clone(&gap_fetch_calls),
        }),
    );

    let err = prefetch_partition_batches(
        &gap_partitions,
        &gap_cursors,
        Duration::from_secs(2),
        DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
    )
    .await
    .expect_err("retention gap (current_offset < earliest) deve falhar fechado");
    assert!(
        err.contains("Kafka retention gap"),
        "erro esperado de retention gap, obtido: {err}"
    );
    assert_eq!(
        gap_fetch_calls.load(Ordering::SeqCst),
        0,
        "fetch_records não deve ser invocado em partição com retention gap"
    );
}
