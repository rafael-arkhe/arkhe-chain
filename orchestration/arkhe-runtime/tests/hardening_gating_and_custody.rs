//! Integration tests covering runtime gating, broker-routed dispatch, local signing
//! key custody (`0600`), strict AP2 startup fail-closed gating, and PostgreSQL-backed
//! AP2 challenge nonce persistence and atomic replay rejection.

use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    formal_proof::Ap2Flow,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{
    policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore},
    PolicyBinding,
};
use arkhe_kernel::{
    active_policy::{SignedPolicyStatements, ACTIVE_POLICY_SCHEMA},
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    broker::AsyncCapabilityExecutor,
    kill_switch_model::EStopState,
    AuthorizationDecision, ContainmentGate,
};
use arkhe_runtime::{
    ap2_role_connector::{
        build_ap2_role_router_from_env_strict, build_signed_sd_jwt, make_sd_disclosure,
        sign_eddsa_jws, Ap2AttestRequest, Ap2RoleVerifier, Ap2RoleVerifierConfig, PgAp2NonceStore,
    },
    control_plane::InMemoryBrokerDispatchEnqueue,
    exec_dispatch::{BrokerRoutedCapabilityExecutor, ExecAdapterCapabilityExecutor},
    key_custody::load_signing_key_file,
    policy::{parse_capability_gate_json, RuntimePolicyResolver},
};
use arkhe_verify_core::hash::sha256;
use arkhe_wormgraph::WormGraph;
use ed25519_dalek::SigningKey;
use std::{collections::BTreeMap, fs, sync::Arc};

fn signed_policy_resolver(
    ap2_verification_enabled: bool,
    now: i64,
) -> (RuntimePolicyResolver, PolicyBinding) {
    let signing_key = SigningKey::from_bytes(&[0x31; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("policy-root", signing_key.verifying_key().to_bytes())
        .expect("insert anchor");

    let statements = SignedPolicyStatements {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents: vec![WorkIntentType::DraftDocument],
        review_required_intents: vec![],
        allowed_worker_modules: vec!["analyzer-v1".into()],
        allowed_worker_operations: vec![CognitiveOperation::Analyze],
        human_review_modules: vec![],
        automatic_review_approved: true,
        ap2_verification_enabled,
    };
    let payload = PolicyPayload {
        policy_id: "pol-hardening".into(),
        statements: serde_json::to_value(&statements).expect("serialize statements"),
    };
    let bundle = sign_policy_bundle(
        payload,
        1,
        1,
        "arkhe-test-authority",
        "policy-root",
        now - 10,
        now + 3600,
        &signing_key,
    );

    RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 1, None, now)
        .expect("verify signed bundle")
}

fn sample_intent(principal: &str, intent_type: WorkIntentType, now: i64) -> WorkIntent {
    WorkIntent {
        requested_by: principal.into(),
        intent_type,
        target: Digest32::blake3(b"test-target", b"doc://hardening-test"),
        parameters_digest: Digest32([0x20; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-hardening-1"),
        claimed_created_at: now,
    }
}

fn sample_worker(input_digest: Digest32, output_digest: Digest32) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "analyzer-v1".into(),
        module_version: "1.0.0".into(),
        input_digest,
        output_digest,
        evidence_refs: vec![],
        confidence_bps: Some(9500),
        uncertainty_note: None,
        execution_id: "exec-hardening-1".into(),
    }
}

#[tokio::test]
async fn capability_gate_attached_to_containment_gate_enforces_principal_action_scope_and_ttl() {
    let now_u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time")
        .as_secs();
    let now = now_u64 as i64;
    let (resolver, binding) = signed_policy_resolver(false, now);
    let capability_gate = parse_capability_gate_json(
        &serde_json::json!([{
            "principal": "agent-1",
            "action": "DraftDocument",
            "scope": binding.policy_id,
            "expires_at": now_u64 + 600
        }])
        .to_string(),
        now_u64,
    )
    .expect("parse capability gate");

    let gate =
        ContainmentGate::with_capability_gate(resolver, capability_gate, EStopState::Nominal)
            .with_agi_gate_binding(AgiGateBinding::embedded_wasm());

    let store = WormGraph::new();
    let source_hash = Digest32([0x10; 32]);
    let worker = sample_worker(source_hash, Digest32([0x20; 32]));
    let metrics = AgiAuthorizationMetrics {
        transition: arkhe_kernel::agi_gate::AgiTransitionMetrics {
            prev: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 700_000,
            },
            prev_violations: 0,
            next: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 960_000,
                utility_e6: 910_000,
                capability_e6: 750_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    };
    let mut allowed_intent = sample_intent("agent-1", WorkIntentType::DraftDocument, now);
    allowed_intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source_hash,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];
    store
        .append_verified(EvidenceEnvelope {
            record_hash: worker.digest(),
            kind: "WorkerExecutionRecord".into(),
            subject: source_hash,
            payload_digest: worker.digest(),
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .expect("admit worker");

    // 1. Authorized principal + action + scope + unexpired TTL -> Allow.
    let decision = gate
        .authorize_admitted_with_metrics(&allowed_intent, &worker, &binding, &store, &metrics)
        .await;
    assert!(
        matches!(decision, AuthorizationDecision::Allow { .. }),
        "expected Allow, got {decision:?}"
    );

    // 2. Unauthorized principal -> Reject via capability gate.
    let mut rogue_intent = allowed_intent.clone();
    rogue_intent.requested_by = "rogue-agent".into();
    let decision = gate
        .authorize_admitted_with_metrics(&rogue_intent, &worker, &binding, &store, &metrics)
        .await;
    assert!(
        matches!(decision, AuthorizationDecision::Reject { .. }),
        "rogue principal must be rejected, got {decision:?}"
    );

    // 3. Unauthorized action (Publish not granted) -> Reject via capability gate.
    let mut publish_intent = allowed_intent.clone();
    publish_intent.intent_type = WorkIntentType::Publish;
    let decision = gate
        .authorize_admitted_with_metrics(&publish_intent, &worker, &binding, &store, &metrics)
        .await;
    assert!(
        matches!(decision, AuthorizationDecision::Reject { .. }),
        "ungranted action must be rejected, got {decision:?}"
    );
}

#[tokio::test]
async fn broker_routed_executor_enqueues_external_effects_and_restricts_local_executor() {
    let now = 1_750_000_000i64;
    let (_, binding) = signed_policy_resolver(false, now);
    let store = Arc::new(WormGraph::new());
    let local_exec =
        Arc::new(ExecAdapterCapabilityExecutor::local_evidence_only_with_store(store.clone()));
    let queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let routed = BrokerRoutedCapabilityExecutor::new(
        "tenant-alpha",
        binding.clone(),
        queue.clone(),
        local_exec.clone(),
    );

    let publish_intent = sample_intent("agent-1", WorkIntentType::Publish, now);

    // Direct local executor must refuse external effect intents fail-closed.
    let local_err = local_exec
        .execute(&publish_intent)
        .await
        .expect_err("local_evidence_only executor must reject external Publish");
    assert!(
        local_err.contains("restricted to local evidence admission"),
        "expected local-evidence-only rejection, got: {local_err}"
    );

    // Broker-routed executor enqueues external Publish to the broker queue.
    let receipt = routed
        .execute(&publish_intent)
        .await
        .expect("broker-routed external Publish must enqueue");
    let receipt_json: serde_json::Value =
        serde_json::from_slice(&receipt).expect("broker-enqueued JSON receipt");
    assert_eq!(
        receipt_json.get("dispatch_mode").and_then(|v| v.as_str()),
        Some("broker_enqueued")
    );
    let jobs = queue.list_jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].tenant_id, "tenant-alpha");
    assert_eq!(jobs[0].action, "Publish");
    assert_eq!(jobs[0].policy_digest, binding.policy_digest);
    assert_eq!(jobs[0].requested_by, "agent-1");

    // Local DraftDocument intent stays local (does NOT enqueue to broker queue).
    let draft_intent = sample_intent("agent-1", WorkIntentType::DraftDocument, now);
    let local_receipt = routed
        .execute(&draft_intent)
        .await
        .expect("local DraftDocument must execute locally");
    assert!(
        !String::from_utf8_lossy(&local_receipt).contains("broker_enqueued"),
        "local intent must not enqueue into broker queue"
    );
    assert_eq!(queue.list_jobs().len(), 1);
    assert!(!local_receipt.is_empty(), "local intent produced receipt");
}

#[test]
fn strict_ap2_startup_fails_closed_when_policy_enables_ap2_without_url() {
    let now = 1_750_000_000i64;
    let (ap2_enabled_resolver, _) = signed_policy_resolver(true, now);
    assert!(ap2_enabled_resolver.requires_ap2_verification());

    let (ap2_disabled_resolver, _) = signed_policy_resolver(false, now);
    assert!(!ap2_disabled_resolver.requires_ap2_verification());

    let prev = std::env::var("ARKHE_AP2_ROLE_URL").ok();
    std::env::remove_var("ARKHE_AP2_ROLE_URL");

    // Disabled policy + unset URL -> Ok(None).
    assert!(
        build_ap2_role_router_from_env_strict("0123456789abcdef0123456789abcdef", false)
            .expect("optional AP2")
            .is_none()
    );

    // Enabled policy + unset URL -> Err(FAIL_CLOSED).
    let err = build_ap2_role_router_from_env_strict("0123456789abcdef0123456789abcdef", true)
        .expect_err("required AP2 without URL must fail closed");
    assert!(err.contains("FAIL_CLOSED"), "got: {err}");

    // Enabled policy + valid URL -> Ok(Some(...)).
    std::env::set_var("ARKHE_AP2_ROLE_URL", "http://127.0.0.1:8790");
    let mounted = build_ap2_role_router_from_env_strict("0123456789abcdef0123456789abcdef", true)
        .expect("required AP2 with URL must succeed");
    assert!(mounted.is_some());

    match prev {
        Some(v) => std::env::set_var("ARKHE_AP2_ROLE_URL", v),
        None => std::env::remove_var("ARKHE_AP2_ROLE_URL"),
    }
}

#[test]
fn local_signing_key_file_rejects_missing_and_permissive_modes() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-key-custody-int-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&dir).expect("mkdir");
    let missing = dir.join("missing.key");
    assert!(load_signing_key_file(&missing, "test-key").is_err());

    let key_path = dir.join("broker.key");
    fs::write(&key_path, hex::encode([0x5a; 32])).expect("write key");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bad_mode in [0o640u32, 0o644, 0o660, 0o666] {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).expect("chmod");
            assert!(
                load_signing_key_file(&key_path, "test-key").is_err(),
                "mode {bad_mode:04o} must be rejected"
            );
        }
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    let key = load_signing_key_file(&key_path, "test-key").expect("0600 key must load");
    assert_eq!(key.to_bytes(), [0x5a; 32]);
    let _ = fs::remove_dir_all(&dir);
}

/// Real PostgreSQL persistence & restart-survival test for `PgAp2NonceStore`.
/// Automatically runs whenever `ARKHE_TEST_DATABASE_URL` or `DATABASE_URL` is set.
#[tokio::test]
async fn ap2_pg_nonce_store_survives_restart_rejects_replay_and_cleans_ttl() {
    let db_url = match std::env::var("ARKHE_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
    {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            eprintln!("skipping ap2_pg_nonce_store_survives_restart_rejects_replay_and_cleans_ttl (DATABASE_URL not set)");
            return;
        }
    };

    let migration_sql =
        include_str!("../../../storage/sql/migrations/20261213000025_ap2_challenge_nonces.sql");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&db_url)
        .await
        .expect("connect postgres");
    sqlx::raw_sql(migration_sql)
        .execute(&pool)
        .await
        .expect("apply 20261213000025_ap2_challenge_nonces.sql");

    let role_key = SigningKey::from_bytes(&[0x11; 32]);
    let issuer_key = SigningKey::from_bytes(&[0x22; 32]);
    let holder_key = SigningKey::from_bytes(&[0x33; 32]);
    let checkout_key = SigningKey::from_bytes(&[0x44; 32]);

    let mut trusted_issuer_keys = BTreeMap::new();
    trusted_issuer_keys.insert(
        "https://cp.example".into(),
        issuer_key.verifying_key().to_bytes(),
    );
    let mut trusted_checkout_keys = BTreeMap::new();
    trusted_checkout_keys.insert(
        "https://merchant.example".into(),
        checkout_key.verifying_key().to_bytes(),
    );

    let role_id = format!("ap2-pg-test-{}", uuid::Uuid::new_v4());
    let mk_config = || Ap2RoleVerifierConfig {
        role_id: role_id.clone(),
        role_signing_key: role_key.clone(),
        trusted_issuer_keys: trusted_issuer_keys.clone(),
        trusted_checkout_keys: trusted_checkout_keys.clone(),
    };

    let now = 1_750_000_000i64;

    // Instance 1 issues a challenge nonce and persists it in PostgreSQL.
    let store_a = PgAp2NonceStore::connect(&db_url)
        .await
        .expect("connect pg nonce store A");
    let verifier_a = Ap2RoleVerifier::with_pg_nonce_store(mk_config(), store_a)
        .expect("verifier A")
        .with_challenge_ttl(60)
        .expect("ttl");
    let challenge = verifier_a
        .issue_challenge("tenant-test", now)
        .await
        .expect("issue challenge on instance A");
    let expired_challenge = verifier_a
        .issue_challenge("tenant-test", now - 120)
        .await
        .expect("issue already-expired challenge");
    drop(verifier_a);

    // Build a valid SD-JWT + checkout_jwt bound to the challenge from Instance 1.
    let checkout_jwt = sign_eddsa_jws(
        None,
        &serde_json::json!({
            "iss": "https://merchant.example",
            "payee": "merchant:acme",
            "currency": "USD",
            "amount_minor": 1500,
            "network": "pix"
        }),
        &checkout_key,
    )
    .expect("sign checkout jwt");
    let checkout_sha_hex = hex::encode(sha256(checkout_jwt.as_bytes()));
    let disclosures = vec![
        make_sd_disclosure("s1", "network", serde_json::json!("pix")).unwrap(),
        make_sd_disclosure("s2", "payee", serde_json::json!("merchant:acme")).unwrap(),
        make_sd_disclosure("s3", "currency", serde_json::json!("USD")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", serde_json::json!(1500)).unwrap(),
        make_sd_disclosure(
            "s5",
            "instrument_digest",
            serde_json::json!(hex::encode([0x99; 32])),
        )
        .unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", serde_json::json!(checkout_sha_hex)).unwrap(),
    ];
    let closed_sd_jwt = build_signed_sd_jwt(
        &issuer_key,
        &holder_key,
        "https://cp.example",
        "cred-pg-1",
        now - 10,
        now + 600,
        &disclosures,
        &role_id,
        &challenge.nonce,
        now,
    )
    .expect("build sd-jwt");

    let req = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: "agent-1".into(),
        operation_id: Digest32([0xab; 32]),
        policy_digest: Digest32([0xcd; 32]),
        closed_sd_jwt,
        open_sd_jwt: None,
        checkout_jwt: checkout_jwt.clone(),
        now,
    };

    // Instance 2 (simulating a full process restart) consumes the persisted nonce atomically.
    let store_b = PgAp2NonceStore::connect(&db_url)
        .await
        .expect("connect pg nonce store B");
    let verifier_b =
        Ap2RoleVerifier::with_pg_nonce_store(mk_config(), store_b).expect("verifier B");
    let attested = verifier_b
        .attest("tenant-test", &req)
        .await
        .expect("first attest after restart must succeed");
    assert_eq!(attested.role.role_id, role_id);

    // Replay of the exact same attestation request must be rejected.
    let replay_err = verifier_b
        .attest("tenant-test", &req)
        .await
        .expect_err("replayed nonce must be rejected");
    assert!(
        replay_err.contains("unknown or already consumed"),
        "unexpected replay error: {replay_err}"
    );

    // Expired nonce must also be rejected (and cleaned up by TTL pruning).
    let expired_sd_jwt = build_signed_sd_jwt(
        &issuer_key,
        &holder_key,
        "https://cp.example",
        "cred-pg-2",
        now - 10,
        now + 600,
        &disclosures,
        &role_id,
        &expired_challenge.nonce,
        now,
    )
    .expect("build expired sd-jwt");
    let expired_req = Ap2AttestRequest {
        closed_sd_jwt: expired_sd_jwt,
        ..req
    };
    assert!(
        verifier_b.attest("tenant-test", &expired_req).await.is_err(),
        "expired nonce must be rejected"
    );
}
