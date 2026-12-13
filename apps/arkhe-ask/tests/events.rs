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
    async fn record(&self, proof: &CitationProof) -> Result<String, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err("unavailable".into())
        } else {
            Ok(VerifiedEvent::deterministic(proof.clone()).event_id)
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
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"error":"proof_journal_unavailable"})
    );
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
    // A broker writer cannot manufacture admitted proof events: unadmitted records
    // are routed to `<topic>.dlq` without anchoring and the cursor advances only after DLQ ACK.
    let forged = VerifiedEvent::new(event.proof.clone());
    bus.publish(&forged).await.unwrap();
    assert_eq!(restored.consume_once(&bus).await.unwrap(), 1);
    let (count_after_forged,): (i64,) = sqlx::query_as("SELECT count(*) FROM ask_proof_anchors")
        .fetch_one(journal.pool())
        .await
        .unwrap();
    let (offset,): (i64,) =
        sqlx::query_as("SELECT next_offset FROM ask_kafka_cursors WHERE topic=$1 AND partition=0")
            .bind(&topic)
            .fetch_one(journal.pool())
            .await
            .unwrap();
    cleanup(&journal, admin, schema).await;
    assert_eq!(count, 1);
    assert_eq!(count_after_forged, 1);
    assert_eq!(offset, 3);
    eprintln!("HTTP verified=1 refused=1; Kafka records=3; durable anchors=1; restart rehydrated; forged event routed to DLQ at offset=2");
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
    use arkhe_ask::events::AskCustodyConfig;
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
    let (envelope, custody_proof) = cfg.seal_event(&ev, &[], issued_at).unwrap();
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
    assert!(cfg.seal_event(&ev, &[], issued_at).is_err());
}
