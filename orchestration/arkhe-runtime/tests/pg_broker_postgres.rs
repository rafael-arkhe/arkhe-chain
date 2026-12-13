//! Tests for host-isolated `HostPaymentExecutor` (HTTPS settlement rail) and
//! multi-node PostgreSQL `PgDispatchJournal` coordination with `FORCE RLS`,
//! atomic combined `closed_mandate_id` + nonce consumption, and singleton
//! global kill switch.
use arkhe_core::{
    formal_proof::PaymentExecution,
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_kernel::broker::{CapabilityExecutor, DispatchJournal, Reservation};
use arkhe_runtime::{
    capability_broker_daemon::{
        HostPaymentChannel, HostPaymentChannelConfig, HostPaymentExecutor, SettlementRailRequest,
        SettlementRailResponse,
    },
    pg_broker::{PgDispatchJournal, PgInitialKillSwitchMode},
};
use ed25519_dalek::SigningKey;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_payment_executor_isolates_provider_credentials() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let signer = SigningKey::from_bytes(&[42; 32]);

    // Missing URL, short credential, and non-HTTPS URL must fail closed.
    let mk_cfg = |url: &str, secret: &str| {
        let mut channels = BTreeMap::new();
        channels.insert(
            "ap2-settlement".into(),
            HostPaymentChannel {
                channel_id: "ch-ap2-1".into(),
                settlement_rail: url.into(),
                credential_secret: secret.into(),
                allowed_currencies: vec!["USD".into()],
                max_amount_minor: 100_000,
            },
        );
        HostPaymentChannelConfig { channels }
    };

    assert!(
        HostPaymentExecutor::new(mk_cfg("", "secret-api-key-0123456789"), signer.clone()).is_err()
    );
    assert!(HostPaymentExecutor::new(
        mk_cfg("https://rail.example.com/pay", "too-short"),
        signer.clone()
    )
    .is_err());
    assert!(HostPaymentExecutor::new(
        mk_cfg("http://evil.example.com/pay", "secret-api-key-0123456789"),
        signer.clone()
    )
    .is_err());

    // Start a local HTTPS mock rail with self-signed TLS cert.
    let secret = "super-secret-provider-credential-99999";
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_der(cert_der.as_ref()).unwrap())
        .build()
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rail_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = tls.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        assert!(headers.contains(&format!("Bearer {secret}")));
        let content_len: usize = headers
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = tls.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
        }
        let req: SettlementRailRequest =
            serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap();
        assert_eq!(req.network, "ap2-settlement");
        assert_eq!(req.payee, "merchant-1");
        assert_eq!(req.amount_minor, 4200);
        let body = serde_json::to_vec(&SettlementRailResponse {
            rail_receipt_id: "pg-rail-tx-1".into(),
            status: Some("settled".into()),
        })
        .unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(resp.as_bytes()).await.unwrap();
        tls.write_all(&body).await.unwrap();
        let _ = tls.shutdown().await;
    });

    let cfg = mk_cfg(&format!("https://{addr}/v1/settle"), secret);
    let mut exec = HostPaymentExecutor::new_with_client(cfg, signer, client, false).unwrap();
    let intent = WorkIntent {
        requested_by: "agent-1".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([1; 32]),
        parameters_digest: Digest32([2; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"op-1"),
        claimed_created_at: 0,
    };
    // Raw execute() without verified PaymentExecution must fail closed.
    assert!(exec.execute(&intent).is_err());

    let payment = PaymentExecution {
        network: "ap2-settlement".into(),
        payee: "merchant-1".into(),
        currency: "USD".into(),
        amount_minor: 4200,
        instrument_digest: Digest32([9; 32]),
        checkout_sha256: [8; 32],
    };
    let receipt = exec.execute_payment(&intent, &payment).unwrap();
    let receipt_str = String::from_utf8(receipt).unwrap();
    assert!(receipt_str.contains("\"receipt_id\":\"pg-rail-tx-1\""));
    assert!(
        !receipt_str.contains(secret),
        "raw provider credential must never appear in execution receipt"
    );

    rail_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn multi_node_pg_broker_atomic_mandate_nonce_and_kill_switch() {
    let admin_url = std::env::var("ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL")
        .expect("disposable PostgreSQL admin URL required");
    let setup = PgPool::connect(&admin_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let database = format!("broker_test_{suffix}");
    let login = format!("broker_login_{suffix}");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&setup)
        .await
        .unwrap();
    let (base_url, _) = admin_url
        .rsplit_once('/')
        .expect("test URL must contain a database path");
    let url = format!("{base_url}/{database}");
    setup.close().await;

    let admin_pool = PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("../../storage/sql/migrations")
        .run(&admin_pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {login} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
    )))
    .execute(&admin_pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT arkhe_append, arkhe_read, arkhe_broker TO {login}"
    )))
    .execute(&admin_pool)
    .await
    .unwrap();

    // Privileged admin role must be rejected fail-closed.
    assert!(
        PgDispatchJournal::connect(&url, "tenant-a", PgInitialKillSwitchMode::Halted)
            .await
            .is_err()
    );

    let runtime_url = url.replace("postgres@", &format!("{login}@"));
    assert_ne!(runtime_url, url);

    // Conservative startup starts halted until operator disengages.
    let mut node_a =
        PgDispatchJournal::connect(&runtime_url, "tenant-a", PgInitialKillSwitchMode::Halted)
            .await
            .unwrap();
    let mut node_b =
        PgDispatchJournal::connect(&runtime_url, "tenant-a", PgInitialKillSwitchMode::Halted)
            .await
            .unwrap();

    let op = Digest32([10; 32]);
    let binding = Digest32([11; 32]);
    let closed_mandate = Digest32([12; 32]);
    let nonce = Digest32([13; 32]);

    assert!(node_a
        .reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
        .is_err());

    // Disengage global kill switch on node A; node B observes it immediately.
    let ks = node_a
        .disengage_global_kill_switch("sec-ops", "maintenance complete", 1_000)
        .await
        .unwrap();
    assert!(!ks.engaged);
    assert_eq!(ks.epoch, 1);
    assert!(node_b.check_global_kill_switch_async().await.is_ok());

    // Two concurrent broker nodes race on the exact same payment operation.
    let barrier = Arc::new(Barrier::new(2));
    let url_1 = runtime_url.clone();
    let url_2 = runtime_url.clone();
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let t1 = tokio::spawn(async move {
        let mut j = PgDispatchJournal::connect(&url_1, "tenant-a", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b1.wait().await;
        let acquired = matches!(
            j.reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
                .unwrap(),
            Reservation::Acquired
        );
        if acquired {
            j.complete("agent-1", op, binding, b"pg-receipt-1").unwrap();
        }
        acquired
    });
    let t2 = tokio::spawn(async move {
        let mut j = PgDispatchJournal::connect(&url_2, "tenant-a", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b2.wait().await;
        let acquired = matches!(
            j.reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
                .unwrap(),
            Reservation::Acquired
        );
        if acquired {
            j.complete("agent-1", op, binding, b"pg-receipt-1").unwrap();
        }
        acquired
    });
    let wins = usize::from(t1.await.unwrap()) + usize::from(t2.await.unwrap());
    assert_eq!(wins, 1, "exactly one broker node may acquire the slot");

    // Replaying the same closed_mandate under a different operation fails.
    assert!(node_b
        .reserve_payment_authenticated(
            "agent-1",
            Digest32([20; 32]),
            binding,
            closed_mandate,
            Digest32([21; 32]),
        )
        .is_err());

    // Replaying the same authenticated nonce under a different mandate/op fails.
    assert!(node_b
        .reserve_payment_authenticated(
            "agent-1",
            Digest32([22; 32]),
            binding,
            Digest32([23; 32]),
            nonce,
        )
        .is_err());

    // Re-engaging kill switch on node B immediately blocks node A.
    let ks = node_b
        .engage_global_kill_switch("sec-ops", "incident-42", 2_000)
        .await
        .unwrap();
    assert!(ks.engaged);
    assert_eq!(ks.epoch, 2);
    assert!(node_a.check_global_kill_switch_async().await.is_err());

    let audit = node_a.kill_switch_audit_log().await.unwrap();
    assert_eq!(audit.len(), 3); // init halt + disengage + engage

    // RLS isolation: tenant-b cannot see tenant-a kill switch or dispatches.
    let mut tenant_b =
        PgDispatchJournal::connect(&runtime_url, "tenant-b", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
    assert!(matches!(
        tenant_b
            .reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
            .unwrap(),
        Reservation::Acquired
    ));

    // Verify arkhe_broker least-privilege grants on the fenced broker_dispatches family
    // and that deprecated unfenced broker_dispatch rejects broker writes.
    for table in [
        "broker_dispatches",
        "broker_authenticated_nonces",
        "broker_closed_mandates",
        "broker_global_kill_switch",
        "broker_kill_switch_audit",
    ] {
        let can_select: bool =
            sqlx::query_scalar("SELECT has_table_privilege('arkhe_broker', $1, 'SELECT')")
                .bind(table)
                .fetch_one(&admin_pool)
                .await
                .unwrap();
        let can_insert: bool =
            sqlx::query_scalar("SELECT has_table_privilege('arkhe_broker', $1, 'INSERT')")
                .bind(table)
                .fetch_one(&admin_pool)
                .await
                .unwrap();
        let can_delete: bool =
            sqlx::query_scalar("SELECT has_table_privilege('arkhe_broker', $1, 'DELETE')")
                .bind(table)
                .fetch_one(&admin_pool)
                .await
                .unwrap();
        assert!(can_select, "arkhe_broker must have SELECT on {table}");
        assert!(can_insert, "arkhe_broker must have INSERT on {table}");
        assert!(!can_delete, "arkhe_broker must NOT have DELETE on {table}");
    }
    let deprecated_insert: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('arkhe_broker', 'broker_dispatch', 'INSERT')",
    )
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    assert!(
        !deprecated_insert,
        "arkhe_broker must not have INSERT on deprecated broker_dispatch"
    );

    admin_pool.close().await;
}

async fn setup_isolated_pg_broker_db() -> (PgPool, String) {
    let admin_url = std::env::var("ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL")
        .expect("disposable PostgreSQL admin URL required");
    let setup = PgPool::connect(&admin_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let database = format!("broker_test_{suffix}");
    let login = format!("broker_login_{suffix}");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&setup)
        .await
        .unwrap();
    let (base_url, _) = admin_url
        .rsplit_once('/')
        .expect("test URL must contain a database path");
    let url = format!("{base_url}/{database}");
    setup.close().await;

    let admin_pool = PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("../../storage/sql/migrations")
        .run(&admin_pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {login} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
    )))
    .execute(&admin_pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT arkhe_append, arkhe_read, arkhe_broker TO {login}"
    )))
    .execute(&admin_pool)
    .await
    .unwrap();
    let runtime_url = url.replace("postgres@", &format!("{login}@"));
    assert_ne!(runtime_url, url);
    (admin_pool, runtime_url)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn concurrent_insert_race_rejects_mismatched_mandate_or_nonce() {
    use arkhe_kernel::broker::AsyncDispatchJournal;

    let (admin_pool, runtime_url) = setup_isolated_pg_broker_db().await;

    // Seed tenant kill switch open.
    let _seed =
        PgDispatchJournal::connect(&runtime_url, "tenant-race", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();

    // Case 1: Concurrent race on same (caller, operation) with different closed mandates.
    let op_mandate = Digest32([0x41; 32]);
    let binding = Digest32([0x42; 32]);
    let mandate_a = Digest32([0x43; 32]);
    let mandate_b = Digest32([0x44; 32]);
    let shared_nonce = Digest32([0x45; 32]);

    let barrier = Arc::new(Barrier::new(2));
    let u1 = runtime_url.clone();
    let u2 = runtime_url.clone();
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let t1 = tokio::spawn(async move {
        let j = PgDispatchJournal::connect(&u1, "tenant-race", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b1.wait().await;
        j.reserve_payment_authenticated("agent-race", op_mandate, binding, mandate_a, shared_nonce)
            .await
    });
    let t2 = tokio::spawn(async move {
        let j = PgDispatchJournal::connect(&u2, "tenant-race", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b2.wait().await;
        j.reserve_payment_authenticated("agent-race", op_mandate, binding, mandate_b, shared_nonce)
            .await
    });

    let r1 = t1.await.unwrap();
    let r2 = t2.await.unwrap();
    let (ok_count, err_msgs): (usize, Vec<String>) =
        [r1, r2]
            .into_iter()
            .fold((0, Vec::new()), |(oks, mut errs), res| match res {
                Ok(Reservation::Acquired) => (oks + 1, errs),
                Ok(other) => panic!(
                    "losing concurrent race with mismatched mandate must reject, got {:?}",
                    matches!(other, Reservation::Replay(_))
                ),
                Err(e) => {
                    errs.push(e);
                    (oks, errs)
                }
            });
    assert_eq!(ok_count, 1, "exactly one racer should acquire the slot");
    assert_eq!(err_msgs.len(), 1, "losing racer must fail closed");
    assert!(
        err_msgs[0].contains("closed-mandate consumption binding missing"),
        "expected closed-mandate mismatch error, got: {}",
        err_msgs[0]
    );

    // Case 2: Concurrent race on same (caller, operation) with same mandate but different nonces.
    let op_nonce = Digest32([0x51; 32]);
    let shared_mandate = Digest32([0x52; 32]);
    let nonce_a = Digest32([0x53; 32]);
    let nonce_b = Digest32([0x54; 32]);

    let barrier = Arc::new(Barrier::new(2));
    let u1 = runtime_url.clone();
    let u2 = runtime_url.clone();
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let t1 = tokio::spawn(async move {
        let j = PgDispatchJournal::connect(&u1, "tenant-race", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b1.wait().await;
        j.reserve_payment_authenticated("agent-race", op_nonce, binding, shared_mandate, nonce_a)
            .await
    });
    let t2 = tokio::spawn(async move {
        let j = PgDispatchJournal::connect(&u2, "tenant-race", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b2.wait().await;
        j.reserve_payment_authenticated("agent-race", op_nonce, binding, shared_mandate, nonce_b)
            .await
    });

    let r1 = t1.await.unwrap();
    let r2 = t2.await.unwrap();
    let (ok_count, err_msgs): (usize, Vec<String>) =
        [r1, r2]
            .into_iter()
            .fold((0, Vec::new()), |(oks, mut errs), res| match res {
                Ok(Reservation::Acquired) => (oks + 1, errs),
                Ok(_) => panic!("losing concurrent race with mismatched nonce must reject"),
                Err(e) => {
                    errs.push(e);
                    (oks, errs)
                }
            });
    assert_eq!(ok_count, 1, "exactly one racer should acquire the slot");
    assert_eq!(err_msgs.len(), 1, "losing racer must fail closed");
    assert!(
        err_msgs[0].contains("authenticated nonce binding missing"),
        "expected authenticated nonce mismatch error, got: {}",
        err_msgs[0]
    );

    admin_pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn crash_recovery_reconciles_or_escalates_uncertain_slots_with_monotonic_fence() {
    use arkhe_kernel::broker::AsyncDispatchJournal;

    let (admin_pool, runtime_url) = setup_isolated_pg_broker_db().await;

    let op_complete = Digest32([0x61; 32]);
    let op_escalate = Digest32([0x62; 32]);
    let binding = Digest32([0x63; 32]);

    // Simulate a broker instance that reserves two slots and crashes before completion.
    {
        let crashed_node =
            PgDispatchJournal::connect(&runtime_url, "tenant-crash", PgInitialKillSwitchMode::Open)
                .await
                .unwrap();
        assert!(matches!(
            crashed_node
                .reserve("agent-crash", op_complete, binding)
                .await
                .unwrap(),
            Reservation::Acquired
        ));
        assert!(matches!(
            crashed_node
                .reserve("agent-crash", op_escalate, binding)
                .await
                .unwrap(),
            Reservation::Acquired
        ));
        // Drop crashed_node -> in-memory `owners` map is lost.
    }

    // Restarted broker instance has empty in-memory `owners` map.
    let restarted =
        PgDispatchJournal::connect(&runtime_url, "tenant-crash", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();

    // Engage global kill switch to verify reconciliation/escalation still work while halted.
    restarted
        .engage_global_kill_switch("ops-lead", "crash recovery drill", 5_000)
        .await
        .unwrap();

    // Normal complete() fails because in-memory owner was lost on crash.
    assert!(restarted
        .complete("agent-crash", op_complete, binding, b"should-fail")
        .await
        .is_err());

    let uncertain = restarted.list_uncertain_dispatches_async().await.unwrap();
    assert_eq!(uncertain.len(), 2);
    assert!(uncertain
        .iter()
        .all(|s| s.fence == 1 && s.status == "UNCERTAIN"));

    // Stale fence (e.g., 99) must be rejected.
    assert!(restarted
        .complete_reconciled("agent-crash", op_complete, binding, 99, b"stale")
        .await
        .is_err());

    // Complete first slot via complete_reconciled with expected_fence = 1 -> advances to fence = 2.
    restarted
        .complete_reconciled(
            "agent-crash",
            op_complete,
            binding,
            1,
            b"reconciled-ok-receipt",
        )
        .await
        .unwrap();
    let slot_completed = restarted
        .get_dispatch_slot_async("agent-crash", op_complete)
        .await
        .unwrap()
        .expect("completed slot must exist");
    assert_eq!(slot_completed.status, "COMPLETED");
    assert_eq!(slot_completed.fence, 2);
    assert_eq!(
        slot_completed.receipt.as_deref(),
        Some(&b"reconciled-ok-receipt"[..])
    );

    // Escalate second slot to RECONCILIATION_REQUIRED with expected_fence = 1 -> advances to fence = 2.
    restarted
        .escalate_manual_reconciliation(
            "agent-crash",
            op_escalate,
            binding,
            1,
            "upstream status indeterminate after 3 probes",
        )
        .await
        .unwrap();
    let slot_escalated = restarted
        .get_dispatch_slot_async("agent-crash", op_escalate)
        .await
        .unwrap()
        .expect("escalated slot must exist");
    assert_eq!(slot_escalated.status, "RECONCILIATION_REQUIRED");
    assert_eq!(slot_escalated.fence, 2);
    assert_eq!(
        slot_escalated.reconciliation_reason.as_deref(),
        Some("upstream status indeterminate after 3 probes")
    );

    // Operator can finalize a RECONCILIATION_REQUIRED slot with fence = 2 -> advances to fence = 3.
    restarted
        .complete_reconciled(
            "agent-crash",
            op_escalate,
            binding,
            2,
            b"operator-finalized-receipt",
        )
        .await
        .unwrap();
    let slot_finalized = restarted
        .get_dispatch_slot_async("agent-crash", op_escalate)
        .await
        .unwrap()
        .expect("finalized slot must exist");
    assert_eq!(slot_finalized.status, "COMPLETED");
    assert_eq!(slot_finalized.fence, 3);
    assert_eq!(
        slot_finalized.receipt.as_deref(),
        Some(&b"operator-finalized-receipt"[..])
    );

    admin_pool.close().await;
}
