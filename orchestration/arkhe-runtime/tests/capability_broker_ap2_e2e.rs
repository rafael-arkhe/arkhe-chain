#![cfg(feature = "sqlite-dispatch")]

use arkhe_core::{
    formal_proof::{
        Ap2Flow, PaymentCheckpoint, PaymentExecution, PaymentPolicy, PaymentProof, PaymentStep,
        ProofCarryingOutput,
    },
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{authenticated::AuthenticatedResolver, PolicyBinding};
use arkhe_kernel::{
    broker::CapabilityBroker, broker_sqlite::SqliteDispatchJournal, ContainmentGate,
};
use arkhe_runtime::{
    ap2_role_connector::{
        ap2_role_service_router, build_signed_sd_jwt, make_sd_disclosure, sign_eddsa_jws,
        Ap2AttestRequest, Ap2RoleVerifier, Ap2RoleVerifierConfig, HttpAp2RoleConnector,
    },
    capability_broker_daemon::{
        current_effective_uid, AdmittedPaymentEvidence, BrokerAdminRequest, BrokerDaemonState,
        BrokerDispatchRequest, HostPaymentChannel, HostPaymentChannelConfig, HostPaymentExecutor,
        HostPaymentPolicyResolver, HostPaymentReceipt,
    },
};
use arkhe_verify_core::{
    hash::sha256,
    mmr::{build_root_and_proof, profile::PROFILE_DIGEST_HEX},
    payment,
    policy::{
        Action, Context as AuthContext, Intent as AuthIntent, Policy as AuthPolicy,
        Request as AuthRequest, SignedIntent, WorkerRecord as AuthWorkerRecord,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

struct TestKeys {
    issuer: SigningKey,
    holder: SigningKey,
    merchant: SigningKey,
    role: SigningKey,
    log: SigningKey,
    broker_receipt: SigningKey,
}

impl TestKeys {
    fn deterministic() -> Self {
        Self {
            issuer: SigningKey::from_bytes(&[11; 32]),
            holder: SigningKey::from_bytes(&[12; 32]),
            merchant: SigningKey::from_bytes(&[13; 32]),
            role: SigningKey::from_bytes(&[14; 32]),
            log: SigningKey::from_bytes(&[15; 32]),
            broker_receipt: SigningKey::from_bytes(&[16; 32]),
        }
    }
}

fn policy_binding() -> PolicyBinding {
    PolicyBinding {
        policy_id: "ap2-prod-payment".into(),
        version: 1,
        policy_digest: Digest32([77; 32]),
    }
}

fn host_channels() -> HostPaymentChannelConfig {
    let mut channels = BTreeMap::new();
    channels.insert(
        "pix-sandbox".into(),
        HostPaymentChannel {
            channel_id: "ch-pix-01".into(),
            settlement_rail: "https://rail.internal/pix-sandbox".into(),
            credential_secret: "host-only-secret-token".into(),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 500_000,
        },
    );
    HostPaymentChannelConfig { channels }
}

async fn spawn_local_ap2_role_service(keys: &TestKeys) -> (String, tokio::task::JoinHandle<()>) {
    let mut trusted_issuer_keys = BTreeMap::new();
    trusted_issuer_keys.insert(
        "https://cp.arkhe.test".into(),
        keys.issuer.verifying_key().to_bytes(),
    );
    let mut trusted_checkout_keys = BTreeMap::new();
    trusted_checkout_keys.insert(
        "https://merchant.arkhe.test".into(),
        keys.merchant.verifying_key().to_bytes(),
    );
    let verifier = Arc::new(
        Ap2RoleVerifier::new(Ap2RoleVerifierConfig {
            role_id: "arkhe-ap2-role-1".into(),
            role_signing_key: keys.role.clone(),
            trusted_issuer_keys,
            trusted_checkout_keys,
        })
        .unwrap(),
    );
    let app = ap2_role_service_router(verifier);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[allow(clippy::too_many_arguments)]
async fn build_real_ap2_payment_bundle(
    connector: &HttpAp2RoleConnector,
    keys: &TestKeys,
    flow: Ap2Flow,
    jti: &str,
    kb_nonce: &str,
    request_id: &[u8],
    extra_disclosure: Option<(&str, serde_json::Value)>,
    now: i64,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PaymentPolicy,
    PaymentProof,
) {
    let instrument_digest = Digest32([0x42; 32]);
    let checkout_jwt = sign_eddsa_jws(
        Some("jwt"),
        &json!({
            "iss": "https://merchant.arkhe.test",
            "payee": "merchant-acquirer-01",
            "currency": "BRL",
            "amount_minor": 12500,
            "network": "pix-sandbox",
            "iat": now - 15
        }),
        &keys.merchant,
    )
    .unwrap();
    let checkout_sha256 = sha256(checkout_jwt.as_bytes());

    let mut disclosures = vec![
        make_sd_disclosure("s1", "network", json!("pix-sandbox")).unwrap(),
        make_sd_disclosure("s2", "payee", json!("merchant-acquirer-01")).unwrap(),
        make_sd_disclosure("s3", "currency", json!("BRL")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", json!(12500)).unwrap(),
        make_sd_disclosure(
            "s5",
            "instrument_digest",
            json!(hex::encode(instrument_digest.0)),
        )
        .unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", json!(hex::encode(checkout_sha256))).unwrap(),
    ];
    if let Some((claim_name, val)) = extra_disclosure {
        disclosures.push(make_sd_disclosure("s-extra", claim_name, val).unwrap());
    }

    let closed_sd_jwt = build_signed_sd_jwt(
        &keys.issuer,
        &keys.holder,
        "https://cp.arkhe.test",
        jti,
        now - 10,
        now + 300,
        &disclosures,
        "arkhe-ap2-role-1",
        kb_nonce,
        now - 2,
    )
    .unwrap();

    let open_sd_jwt = match flow {
        Ap2Flow::Direct => None,
        Ap2Flow::Autonomous => {
            let open_disclosures = vec![
                make_sd_disclosure("o1", "network", json!("pix-sandbox")).unwrap(),
                make_sd_disclosure("o2", "currency", json!("BRL")).unwrap(),
                make_sd_disclosure("o3", "max_amount_minor", json!(50000)).unwrap(),
            ];
            Some(
                build_signed_sd_jwt(
                    &keys.issuer,
                    &keys.holder,
                    "https://cp.arkhe.test",
                    "open-mandate-001",
                    now - 30,
                    now + 600,
                    &open_disclosures,
                    "arkhe-ap2-role-1",
                    "open-kb-nonce",
                    now - 25,
                )
                .unwrap(),
            )
        }
    };

    let expected_exec = PaymentExecution {
        network: "pix-sandbox".into(),
        payee: "merchant-acquirer-01".into(),
        currency: "BRL".into(),
        amount_minor: 12500,
        instrument_digest,
        checkout_sha256,
    };

    let mut intent = WorkIntent {
        intent_type: WorkIntentType::ApproveExpense,
        requested_by: "sandbox-agent-01".into(),
        request_identity: RequestIdentity::new(request_id),
        target: payment::closed_digest(&closed_sd_jwt),
        parameters_digest: expected_exec.digest(),
        context: vec![],
        context_refs: vec![],
        claimed_created_at: now * 1_000_000_000,
    };

    let attest_resp = connector
        .request_attestation(&Ap2AttestRequest {
            flow: flow.clone(),
            principal: intent.requested_by.clone(),
            operation_id: intent.operation_id(),
            policy_digest: policy_binding().policy_digest,
            closed_sd_jwt: closed_sd_jwt.clone(),
            open_sd_jwt: open_sd_jwt.clone(),
            checkout_jwt: checkout_jwt.clone(),
            now,
        })
        .await
        .expect("external AP2 role service should attest valid SD-JWT");

    let anchored_token = open_sd_jwt.as_ref().unwrap_or(&closed_sd_jwt);
    let (root, steps) = build_root_and_proof(&[anchored_token.as_bytes().to_vec()], 0).unwrap();
    let checkpoint = PaymentCheckpoint {
        profile_digest: PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: match flow {
            Ap2Flow::Direct => now - 5,
            Ap2Flow::Autonomous => now - 20,
        },
    };
    let checkpoint_signature = keys.log.sign(&checkpoint.digest().0).to_bytes().to_vec();

    let proof = PaymentProof {
        role: attest_resp.role.clone(),
        role_signature: attest_resp.role_signature,
        closed_sd_jwt,
        open_sd_jwt,
        checkout_jwt,
        checkpoint_signature,
        leaf_index: 0,
        steps: steps
            .into_iter()
            .map(|s| PaymentStep {
                kind: s.kind,
                direction: s.direction,
                hash: s.hash,
            })
            .collect(),
    };

    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "ap2-payment-worker".into(),
        module_version: "1.0.0".into(),
        input_digest: proof.role.digest(),
        output_digest: proof.role.execution.digest(),
        evidence_refs: vec![],
        confidence_bps: Some(10000),
        uncertainty_note: None,
        execution_id: format!("exec-{kb_nonce}"),
    };
    intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];

    let payment_policy = PaymentPolicy {
        version: 1,
        role_id: "arkhe-ap2-role-1".into(),
        role_public_key: keys.role.verifying_key().to_bytes(),
        log_public_key: keys.log.verifying_key().to_bytes(),
        retained_checkpoint: checkpoint,
        now: now + 2,
        max_role_age: 60,
        max_checkpoint_age: 60,
        pinned_jwks: None,
    };

    (intent, worker, payment_policy, proof)
}

#[cfg(unix)]
#[tokio::test]
async fn isolated_broker_daemon_ap2_e2e_kill_switch_replay_and_presentation_reuse_rejection() {
    use arkhe_runtime::capability_broker_daemon::unix_sockets::{
        bind_restricted_socket, send_admin_command, send_dispatch_request, serve_admin_listener,
        serve_dispatch_listener,
    };

    let keys = TestKeys::deterministic();
    let (role_url, role_task) = spawn_local_ap2_role_service(&keys).await;
    let connector = HttpAp2RoleConnector::new(&role_url).unwrap();
    let now = 1_760_000_000i64;

    let (intent, worker, payment_policy, proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Direct,
        "cred-mandate-9001",
        "kb-nonce-1",
        b"op-req-1",
        None,
        now,
    )
    .await;

    let tmp = std::env::temp_dir().join(format!("arkhe-broker-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("journal.sqlite");
    let admin_sock = tmp.join("admin.sock");
    let dispatch_sock = tmp.join("dispatch.sock");

    let executor = HostPaymentExecutor::new(host_channels(), keys.broker_receipt.clone()).unwrap();
    let executed_counter = executor.executed_counter();
    let resolver = HostPaymentPolicyResolver {
        payment_policy: payment_policy.clone(),
        allowed_modules: vec!["ap2-payment-worker".into()],
    };
    let my_uid = current_effective_uid().unwrap();
    let state = Arc::new(
        BrokerDaemonState::open_halted(&db_path, resolver, executor, vec![my_uid]).unwrap(),
    );

    let admin_listener = bind_restricted_socket(&admin_sock, 0o600).unwrap();
    let dispatch_listener = bind_restricted_socket(&dispatch_sock, 0o660).unwrap();
    let admin_task = tokio::spawn(serve_admin_listener(admin_listener, Arc::clone(&state)));
    let dispatch_task = tokio::spawn(serve_dispatch_listener(
        dispatch_listener,
        Arc::clone(&state),
    ));

    // 1. Daemon starts fail-closed (halted) and rejects dispatch before operator disengages.
    let status_resp = send_admin_command(&admin_sock, &BrokerAdminRequest::Status)
        .await
        .unwrap();
    assert!(status_resp.ok);
    assert!(status_resp.state.as_ref().unwrap().engaged);

    let dispatch_req = BrokerDispatchRequest {
        intent: intent.clone(),
        worker: worker.clone(),
        policy: policy_binding().into(),
        proof: ProofCarryingOutput::PaymentMandate(Box::new(proof.clone())),
        authenticated_policy_request: None,
    };
    let halted_resp = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(!halted_resp.ok);
    assert!(halted_resp
        .error
        .as_deref()
        .unwrap_or("")
        .contains("kill_switch_engaged"));
    assert_eq!(
        executed_counter.load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // 2. Authenticated OS peer (SO_PEERCRED) disengages the global kill switch.
    let disengage_resp = send_admin_command(
        &admin_sock,
        &BrokerAdminRequest::Disengage {
            reason: "operator-qualified-activation".into(),
        },
    )
    .await
    .unwrap();
    assert!(disengage_resp.ok);
    assert!(!disengage_resp.state.as_ref().unwrap().engaged);
    assert!(disengage_resp
        .operator
        .as_deref()
        .unwrap_or("")
        .starts_with(&format!("os-uid:{my_uid}")));

    // 3. Guarded AP2 payment executes through HostPaymentExecutor and returns verified receipt.
    let ok_resp = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(ok_resp.ok, "unexpected error: {:?}", ok_resp.error);
    let receipt: HostPaymentReceipt = ok_resp.receipt.unwrap();
    assert_eq!(receipt.network, "pix-sandbox");
    assert_eq!(receipt.payee, "merchant-acquirer-01");
    assert_eq!(receipt.currency, "BRL");
    assert_eq!(receipt.amount_minor, 12500);
    assert_eq!(receipt.channel_id, "ch-pix-01");
    assert_eq!(
        executed_counter.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // 4. Retrying the exact same request replays the exact receipt without repeating side effect.
    let replay_resp = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(replay_resp.ok);
    assert_eq!(replay_resp.receipt.unwrap(), receipt);
    assert_eq!(
        executed_counter.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // 5. A different SD-JWT presentation (different disclosure + KB-JWT nonce) of the SAME
    //    credential (`cred-mandate-9001`) maps to the same `closed_mandate_id` and is rejected!
    let (alt_intent, alt_worker, _alt_policy, alt_proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Direct,
        "cred-mandate-9001",
        "kb-nonce-alternate",
        b"op-req-alt-presentation",
        Some(("memo", json!("alternate-disclosure-claim"))),
        now,
    )
    .await;
    assert_eq!(
        alt_proof.role.closed_mandate_id, proof.role.closed_mandate_id,
        "same credential jti must derive identical closed_mandate_id across presentations"
    );
    assert_ne!(alt_proof.closed_sd_jwt, proof.closed_sd_jwt);
    let alt_resp = send_dispatch_request(
        &dispatch_sock,
        &BrokerDispatchRequest {
            intent: alt_intent,
            worker: alt_worker,
            policy: policy_binding().into(),
            proof: ProofCarryingOutput::PaymentMandate(Box::new(alt_proof)),
            authenticated_policy_request: None,
        },
    )
    .await
    .unwrap();
    assert!(
        !alt_resp.ok,
        "reused credential presentation must fail closed"
    );
    assert_eq!(
        executed_counter.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // 6. Operator re-engages kill switch during an incident -> subsequent dispatch fails closed.
    let engage_resp = send_admin_command(
        &admin_sock,
        &BrokerAdminRequest::Engage {
            reason: "incident-containment".into(),
        },
    )
    .await
    .unwrap();
    assert!(engage_resp.ok);
    assert!(engage_resp.state.as_ref().unwrap().engaged);

    let after_halt = send_dispatch_request(&dispatch_sock, &dispatch_req)
        .await
        .unwrap();
    assert!(!after_halt.ok);
    assert!(after_halt
        .error
        .as_deref()
        .unwrap_or("")
        .contains("kill_switch_engaged"));

    admin_task.abort();
    dispatch_task.abort();
    role_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn ap2_autonomous_flow_and_authenticated_profile_combined_mandate_nonce_consumption() {
    let keys = TestKeys::deterministic();
    let (role_url, role_task) = spawn_local_ap2_role_service(&keys).await;
    let connector = HttpAp2RoleConnector::new(&role_url).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Build an authenticated policy whose canonical digest is bound in PolicyBinding.
    let mut allowed = BTreeSet::new();
    allowed.insert(("ap2-payment-worker".into(), "1.0.0".into()));
    let auth_policy = AuthPolicy {
        policy_id: "ap2-prod-payment".into(),
        max_amount_cents: 500_000,
        allowed,
    };
    let auth_policy_digest = Digest32(auth_policy.digest());
    let auth_policy_binding = PolicyBinding {
        policy_id: "ap2-prod-payment".into(),
        version: 1,
        policy_digest: auth_policy_digest,
    };

    let (mut intent, mut worker, payment_policy, mut proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Autonomous,
        "cred-auto-7001",
        "kb-auto-1",
        b"op-auto-1",
        None,
        now,
    )
    .await;

    // Re-attest with the authenticated policy's exact digest.
    let attest_resp = connector
        .request_attestation(&Ap2AttestRequest {
            flow: Ap2Flow::Autonomous,
            principal: intent.requested_by.clone(),
            operation_id: intent.operation_id(),
            policy_digest: auth_policy_digest,
            closed_sd_jwt: proof.closed_sd_jwt.clone(),
            open_sd_jwt: proof.open_sd_jwt.clone(),
            checkout_jwt: proof.checkout_jwt.clone(),
            now,
        })
        .await
        .unwrap();
    proof.role = attest_resp.role;
    proof.role_signature = attest_resp.role_signature;
    worker.input_digest = proof.role.digest();
    worker.output_digest = proof.role.execution.digest();
    intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];

    let caller_signer = SigningKey::from_bytes(&[31; 32]);
    let worker_signer = SigningKey::from_bytes(&[32; 32]);
    let action = Action {
        operation_id: intent.operation_id().to_hex(),
        amount_cents: proof.role.execution.amount_minor,
        module_id: worker.module_id.clone(),
        module_version: worker.module_version.clone(),
        payload: intent.parameters_digest.0.to_vec(),
    };
    let auth_intent = AuthIntent {
        principal_id: intent.requested_by.clone(),
        audience: "arkhe-capability-broker".into(),
        policy_digest: auth_policy_digest.0,
        not_before: now - 60,
        expires_at: now + 600,
        action: action.clone(),
    };
    let intent_sig = caller_signer
        .sign(&auth_intent.signed_message())
        .to_bytes()
        .to_vec();
    let mut auth_worker = AuthWorkerRecord {
        worker_id: "ap2-worker-key-1".into(),
        action: action.clone(),
        intent_digest: auth_intent.digest(),
        signature: vec![],
    };
    auth_worker.signature = worker_signer
        .sign(&auth_worker.signed_message())
        .to_bytes()
        .to_vec();
    let record_hash = auth_worker.digest();
    let auth_req = AuthRequest {
        parameters_digest: auth_intent.digest(),
        record_hash,
        action,
        worker_record: auth_worker,
        signed_intent: SignedIntent {
            intent: auth_intent,
            signature: intent_sig,
        },
    };
    let auth_req_bytes = serde_json::to_vec(&auth_req).unwrap();

    let mut principal_keys = BTreeMap::new();
    principal_keys.insert(
        intent.requested_by.clone(),
        caller_signer.verifying_key().to_bytes(),
    );
    let mut worker_keys = BTreeMap::new();
    worker_keys.insert(
        "ap2-worker-key-1".into(),
        worker_signer.verifying_key().to_bytes(),
    );
    let auth_ctx = AuthContext {
        policy: auth_policy,
        principal_keys,
        worker_keys,
        audience: "arkhe-capability-broker".into(),
        now,
    };

    let base_resolver = HostPaymentPolicyResolver {
        payment_policy: payment_policy.clone(),
        allowed_modules: vec!["ap2-payment-worker".into()],
    };
    let auth_resolver = AuthenticatedResolver::new(base_resolver, auth_ctx);

    let db_path = std::env::temp_dir().join(format!(
        "arkhe-broker-auth-ap2-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let mut journal = SqliteDispatchJournal::open_halted(&db_path).unwrap();
    journal
        .disengage_global_kill_switch("os-uid:0", "test-activation", 1)
        .unwrap();
    let executor = HostPaymentExecutor::new(host_channels(), keys.broker_receipt.clone()).unwrap();
    let counter = executor.executed_counter();
    let mut broker = CapabilityBroker::new(ContainmentGate::new(auth_resolver), journal, executor);

    let evidence = AdmittedPaymentEvidence {
        worker: worker.clone(),
        proof: ProofCarryingOutput::PaymentMandate(Box::new(proof.clone())),
        policy_digest: auth_policy_digest,
        authenticated_policy_request: Some(auth_req_bytes.clone()),
    };

    // Combined AP2 closed_mandate_id + authenticated caller nonce executes atomically.
    let receipt_bytes = broker
        .execute_payment(&intent, &worker, &auth_policy_binding, &evidence)
        .await
        .expect("authenticated AP2 autonomous payment must succeed");
    let receipt: HostPaymentReceipt = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt.amount_minor, 12500);
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Exact retry replays cached receipt without repeating side effect.
    let replay_bytes = broker
        .execute_payment(&intent, &worker, &auth_policy_binding, &evidence)
        .await
        .expect("exact retry should replay");
    assert_eq!(replay_bytes, receipt_bytes);
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1);

    drop(broker);
    role_task.abort();
    let _ = std::fs::remove_file(&db_path);
}

#[tokio::test]
async fn ap2_role_connector_rejects_tampered_sd_jwt_disclosures_kb_jwt_and_checkout() {
    let keys = TestKeys::deterministic();
    let (role_url, role_task) = spawn_local_ap2_role_service(&keys).await;
    let connector = HttpAp2RoleConnector::new(&role_url).unwrap();
    let now = 1_760_000_200i64;

    let (intent, _worker, _policy, proof) = build_real_ap2_payment_bundle(
        &connector,
        &keys,
        Ap2Flow::Direct,
        "cred-neg-01",
        "kb-neg-1",
        b"op-neg-1",
        None,
        now,
    )
    .await;

    let base_req = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: intent.requested_by.clone(),
        operation_id: intent.operation_id(),
        policy_digest: policy_binding().policy_digest,
        closed_sd_jwt: proof.closed_sd_jwt.clone(),
        open_sd_jwt: None,
        checkout_jwt: proof.checkout_jwt.clone(),
        now,
    };

    // Case 1: Tampered SD-JWT signature/bytes.
    let mut bad_sig = base_req.clone();
    bad_sig.closed_sd_jwt.push('A');
    assert!(connector.request_attestation(&bad_sig).await.is_err());

    // Case 2: Tampered checkout_jwt (breaks checkout binding).
    let mut bad_checkout = base_req.clone();
    bad_checkout.checkout_jwt.push('A');
    assert!(connector.request_attestation(&bad_checkout).await.is_err());

    // Case 3: Expired evaluation timestamp.
    let mut expired = base_req.clone();
    expired.now = now + 10_000;
    assert!(connector.request_attestation(&expired).await.is_err());

    // Case 4: Missing KB-JWT (trailing '~' without kb+jwt).
    let mut no_kb = base_req.clone();
    let last_tilde = no_kb.closed_sd_jwt.rfind('~').unwrap();
    no_kb.closed_sd_jwt.truncate(last_tilde + 1);
    assert!(connector.request_attestation(&no_kb).await.is_err());

    role_task.abort();
}
