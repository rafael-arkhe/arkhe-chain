//! Live PostgreSQL FORCE ROW LEVEL SECURITY and least-privilege role isolation
//! integration test for `arkhe-custody`.
//!
//! Connects strictly as a `NOSUPERUSER NOBYPASSRLS` login role inheriting
//! `arkhe_custody_app`, verifies read-only readiness (`verify_ready`), proves
//! that queries without `SET LOCAL app.tenant_id` fail closed, and verifies
//! that tenant A cannot read or update tenant B's custody records at both the
//! PostgreSQL RLS boundary and the HTTP API boundary.

use arkhe_custody::bundle::{CustodySagaStatus, MultiRailCustodyBundle};
use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_router, CustodyAppState, CustodyService, KmsCheckpointSigner, TsaClient,
};
use arkhe_custody::store::{CustodyStore, PgCustodyStore};
use arkhe_custody::CustodyError;
use arkhe_verify_core::snapshot_checkpoint::{SignedSnapshotCheckpoint, SnapshotCheckpointTrust};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ed25519_dalek::SigningKey;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tower::ServiceExt;

struct NoopSigner;
#[async_trait]
impl KmsCheckpointSigner for NoopSigner {
    async fn sign_commitment(&self, _digest: &[u8; 32]) -> Result<(String, String), CustodyError> {
        Ok(("c2ln".into(), "kms-key-1".into()))
    }
}

struct NoopTsa;
#[async_trait]
impl TsaClient for NoopTsa {
    async fn timestamp_digest(&self, _digest: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
        Ok(vec![0x30, 0x00])
    }
}

struct NoopRevocation;
#[async_trait]
impl RevocationFetcher for NoopRevocation {
    async fn fetch_for_cms_token(
        &self,
        _cms_token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        Ok(RevocationCollateral::default())
    }
}

fn make_bundle(tenant_id: &str, receipt_id: &str, commitment_byte: u8) -> MultiRailCustodyBundle {
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let mmr_root = [commitment_byte; 32];
    let checkpoint = SignedSnapshotCheckpoint::sign(
        tenant_id,
        format!("snap-{tenant_id}"),
        mmr_root,
        1,
        1_760_000_000,
        "default",
        &sk,
    );
    MultiRailCustodyBundle {
        version: 1,
        receipt_id: receipt_id.to_string(),
        created_at_unix: 1_760_000_000,
        commitment_digest_hex: hex::encode([commitment_byte; 32]),
        query_digest_hex: hex::encode([0xaa; 32]),
        answer_digest_hex: hex::encode([0xbb; 32]),
        evidence_ids: vec!["ev-1".into()],
        snapshot_checkpoint: checkpoint.expect("sign checkpoint"),
        kms_signature_b64: "c2ln".into(),
        kms_key_id: "kms-key-1".into(),
        rfc3161_token_der_b64: "MAA=".into(),
        revocation_collateral: RevocationCollateral::default(),
        rekor_witness: None,
        bitcoin_anchor: None,
        saga_status: None,
        compensation_tombstone: None,
    }
}

fn build_restricted_url(admin_url: &str, user: &str, pass: &str) -> String {
    let rest = admin_url
        .strip_prefix("postgresql://")
        .or_else(|| admin_url.strip_prefix("postgres://"))
        .expect("DATABASE_URL must start with postgres:// or postgresql://");
    let host_and_path = match rest.split_once('@') {
        Some((_, rhs)) => rhs,
        None => rest,
    };
    format!("postgresql://{user}:{pass}@{host_and_path}")
}

async fn provision_restricted_url(verify_admin_rejected: bool) -> Option<String> {
    static PROVISIONED: tokio::sync::OnceCell<Option<String>> = tokio::sync::OnceCell::const_new();
    PROVISIONED
        .get_or_init(|| async move {
            let preprovisioned = std::env::var("ARKHE_CUSTODY_TEST_DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty());
            let admin_url = std::env::var("ARKHE_TEST_DATABASE_URL")
                .or_else(|_| std::env::var("DATABASE_URL"))
                .ok()
                .filter(|v| !v.trim().is_empty());

            match (preprovisioned, admin_url) {
                (Some(url), _) => Some(url),
                (None, Some(admin_url)) => {
                    let admin_pool = PgPoolOptions::new()
                        .max_connections(4)
                        .connect(&admin_url)
                        .await
                        .expect("connect postgres as admin");
                    sqlx::raw_sql(include_str!(
                        "../migrations/20261201000001_custody_records.sql"
                    ))
                    .execute(&admin_pool)
                    .await
                    .expect("apply 20261201000001_custody_records.sql");
                    sqlx::raw_sql(include_str!(
                        "../migrations/20261215000002_custody_records_rls.sql"
                    ))
                    .execute(&admin_pool)
                    .await
                    .expect("apply 20261215000002_custody_records_rls.sql");
                    sqlx::raw_sql(include_str!(
                        "../migrations/20261221000003_custody_unanchored_partial_index.sql"
                    ))
                    .execute(&admin_pool)
                    .await
                    .expect("apply 20261221000003_custody_unanchored_partial_index.sql");
                    if verify_admin_rejected {
                        let admin_store = PgCustodyStore::new(admin_pool.clone());
                        assert!(
                            admin_store.verify_ready().await.is_err(),
                            "PgCustodyStore::verify_ready() must reject SUPERUSER/BYPASSRLS connections"
                        );
                    }
                    sqlx::raw_sql(
                        r#"
                        DO $$
                        BEGIN
                          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_custody_test_login') THEN
                            CREATE ROLE arkhe_custody_test_login
                              LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE INHERIT
                              PASSWORD 'arkhe_custody_test_pw';
                          END IF;
                        EXCEPTION WHEN duplicate_object THEN
                          NULL;
                        END $$;
                        GRANT arkhe_custody_app TO arkhe_custody_test_login;
                        "#,
                    )
                    .execute(&admin_pool)
                    .await
                    .expect("provision restricted login role inheriting arkhe_custody_app");
                    Some(build_restricted_url(
                        &admin_url,
                        "arkhe_custody_test_login",
                        "arkhe_custody_test_pw",
                    ))
                }
                (None, None) => None,
            }
        })
        .await
        .clone()
}

#[tokio::test]
async fn custody_pg_store_enforces_force_rls_and_least_privilege_tenant_isolation() {
    let Some(restricted_url) = provision_restricted_url(true).await else {
        eprintln!("skipping custody_pg_store_enforces_force_rls_and_least_privilege_tenant_isolation (DATABASE_URL not set)");
        return;
    };

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&restricted_url)
        .await
        .expect("connect postgres as restricted custody role");

    // 1. Verify strictly NOSUPERUSER + NOBYPASSRLS.
    let (rolsuper, rolbypassrls): (bool, bool) =
        sqlx::query_as("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&pool)
            .await
            .expect("inspect current_user role flags");
    assert!(
        !rolsuper && !rolbypassrls,
        "custody runtime role must be NOSUPERUSER NOBYPASSRLS"
    );

    // 2. Verify read-only readiness probe succeeds without DDL privileges.
    let store = Arc::new(PgCustodyStore::new(pool.clone()));
    store
        .verify_ready()
        .await
        .expect("verify_ready must pass under restricted arkhe_custody_app role");

    // 3. Direct query without SET LOCAL app.tenant_id MUST fail under FORCE ROW LEVEL SECURITY.
    let unguarded: Result<(i64,), _> = sqlx::query_as("SELECT count(*) FROM custody_records")
        .fetch_one(&pool)
        .await;
    assert!(
        unguarded.is_err(),
        "querying custody_records without app.tenant_id must fail closed under FORCE RLS"
    );

    // 4. Insert distinct custody bundles for tenant A and tenant B.
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4());
    let tenant_b = format!("tenant-b-{}", uuid::Uuid::new_v4());
    let receipt_a = format!("rcpt-a-{}", uuid::Uuid::new_v4());
    let receipt_b = format!("rcpt-b-{}", uuid::Uuid::new_v4());
    let bundle_a = make_bundle(&tenant_a, &receipt_a, 0x11);
    let bundle_b = make_bundle(&tenant_b, &receipt_b, 0x22);

    store
        .insert_bundle(&bundle_a)
        .await
        .expect("insert tenant A bundle");
    store
        .insert_bundle(&bundle_b)
        .await
        .expect("insert tenant B bundle");

    // 5. Tenant A can read its own record, and CANNOT read tenant B's record.
    let own = store
        .get_bundle(&tenant_a, &receipt_a)
        .await
        .expect("read own bundle")
        .expect("own bundle must exist");
    assert_eq!(own.receipt_id, receipt_a);
    assert!(
        store
            .get_bundle(&tenant_a, &receipt_b)
            .await
            .expect("cross-tenant read query")
            .is_none(),
        "tenant A must NOT read tenant B custody record"
    );

    // 6. Prove PostgreSQL RLS blocks cross-tenant SELECT and UPDATE even without a tenant_id WHERE clause.
    let mut tx = pool.begin().await.expect("begin tenant A tx");
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant_a)
        .execute(&mut *tx)
        .await
        .expect("set tenant A");
    let leaked_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM custody_records WHERE receipt_id = $1")
            .bind(&receipt_b)
            .fetch_one(&mut *tx)
            .await
            .expect("rls select check");
    assert_eq!(
        leaked_count, 0,
        "FORCE RLS must hide tenant B's row from tenant A"
    );
    let update_res =
        sqlx::query("UPDATE custody_records SET updated_at_unix = 0 WHERE receipt_id = $1")
            .bind(&receipt_b)
            .execute(&mut *tx)
            .await
            .expect("rls update check");
    assert_eq!(
        update_res.rows_affected(),
        0,
        "FORCE RLS must block tenant A from updating tenant B's row"
    );
    tx.commit().await.expect("commit tenant A tx");

    // 7. Tenant A cannot update tenant B via CustodyStore::update_bundle, but CAN update its own.
    let mut spoofed = bundle_b.clone();
    spoofed.snapshot_checkpoint.tenant_id = tenant_a.clone();
    assert!(
        matches!(
            store.update_bundle(&spoofed).await,
            Err(CustodyError::NotFound(_))
        ),
        "tenant A must not update tenant B via CustodyStore::update_bundle"
    );

    let mut updated_a = bundle_a.clone();
    updated_a.kms_key_id = "kms-key-rotated".into();
    store
        .update_bundle(&updated_a)
        .await
        .expect("tenant A must update its own record");
    let fetched_a = store
        .get_bundle(&tenant_a, &receipt_a)
        .await
        .expect("fetch updated A")
        .expect("updated A must exist");
    assert_eq!(fetched_a.kms_key_id, "kms-key-rotated");

    // 8. Verify HTTP proof-lookup handler enforces x-tenant-id header and isolates tenants.
    let service = Arc::new(CustodyService::new(
        store,
        SnapshotCheckpointTrust::single_key("default", [0x11; 32]),
        Arc::new(NoopSigner),
        Arc::new(NoopTsa),
        vec![],
        Arc::new(NoopRevocation),
        None,
        None,
    ));
    let app = build_router(Arc::new(CustodyAppState {
        service,
        bearer_token: "test-custody-token".into(),
    }));

    // Missing x-tenant-id -> 400 Bad Request.
    let no_header = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/custody/proofs/{receipt_a}"))
                .header(header::AUTHORIZATION, "Bearer test-custody-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_header.status(), StatusCode::BAD_REQUEST);

    // Cross-tenant x-tenant-id -> 404 Not Found.
    let cross_http = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/custody/proofs/{receipt_b}"))
                .header(header::AUTHORIZATION, "Bearer test-custody-token")
                .header("x-tenant-id", &tenant_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_http.status(), StatusCode::NOT_FOUND);

    // Matching x-tenant-id -> 200 OK.
    let ok_http = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/custody/proofs/{receipt_a}"))
                .header(header::AUTHORIZATION, "Bearer test-custody-token")
                .header("x-tenant-id", &tenant_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_http.status(), StatusCode::OK);
}

fn make_unique_bundle(
    tenant_id: &str,
    receipt_id: &str,
    commitment_byte: u8,
) -> MultiRailCustodyBundle {
    let mut bundle = make_bundle(tenant_id, receipt_id, commitment_byte);
    bundle.commitment_digest_hex = hex::encode(blake3::hash(receipt_id.as_bytes()).as_bytes());
    bundle
}

#[tokio::test]
async fn custody_pg_store_list_unanchored_batches_tenants_excludes_quarantined_and_uses_partial_index(
) {
    let Some(restricted_url) = provision_restricted_url(false).await else {
        eprintln!("skipping custody_pg_store_list_unanchored_batches_tenants_excludes_quarantined_and_uses_partial_index (DATABASE_URL not set)");
        return;
    };

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&restricted_url)
        .await
        .expect("connect postgres as restricted custody role");

    let run_id = uuid::Uuid::new_v4();
    let tenant_1 = format!("tenant-batch-1-{run_id}");
    let tenant_2 = format!("tenant-batch-2-{run_id}");
    let tenant_unregistered = format!("tenant-unregistered-{run_id}");

    // Store isolado apenas para inserir o registro de um tenant não registrado no store principal.
    let other_store = PgCustodyStore::new(pool.clone());
    let mut unregistered_bundle =
        make_unique_bundle(&tenant_unregistered, &format!("rcpt-unreg-{run_id}"), 0x91);
    unregistered_bundle.created_at_unix = 1_760_000_001;
    unregistered_bundle.saga_status = Some(CustodySagaStatus::CustodyCommitted);
    other_store
        .insert_bundle(&unregistered_bundle)
        .await
        .expect("insert unregistered tenant bundle");

    let store = PgCustodyStore::new(pool.clone());

    // 1. Registro mais antigo no tenant_2 (deve aparecer primeiro na ordenação global).
    let rcpt_oldest = format!("rcpt-01-oldest-{run_id}");
    let mut b_oldest = make_unique_bundle(&tenant_2, &rcpt_oldest, 0x31);
    b_oldest.created_at_unix = 1_760_000_010;
    b_oldest.saga_status = Some(CustodySagaStatus::CustodyCommitted);
    store
        .insert_bundle(&b_oldest)
        .await
        .expect("insert oldest bundle");

    // 2. Dois registros com o mesmo created_at_unix em tenants distintos para validar desempate determinístico por receipt_id ASC.
    let rcpt_tie_a = format!("rcpt-02-a-{run_id}");
    let rcpt_tie_b = format!("rcpt-02-b-{run_id}");
    let mut b_tie_b = make_unique_bundle(&tenant_1, &rcpt_tie_b, 0x32);
    b_tie_b.created_at_unix = 1_760_000_020;
    b_tie_b.saga_status = Some(CustodySagaStatus::PartiallyAnchored);
    store
        .insert_bundle(&b_tie_b)
        .await
        .expect("insert tie B bundle");

    let mut b_tie_a = make_unique_bundle(&tenant_2, &rcpt_tie_a, 0x33);
    b_tie_a.created_at_unix = 1_760_000_020;
    b_tie_a.saga_status = None;
    store
        .insert_bundle(&b_tie_a)
        .await
        .expect("insert tie A bundle");

    // 3. Registros quarentenados (compensation_required e compensated) — devem ser excluídos.
    let rcpt_comp_req = format!("rcpt-03-comp-req-{run_id}");
    let mut b_comp_req = make_unique_bundle(&tenant_1, &rcpt_comp_req, 0x34);
    b_comp_req.created_at_unix = 1_760_000_005;
    b_comp_req.saga_status = Some(CustodySagaStatus::CustodyCommitted);
    store
        .insert_bundle(&b_comp_req)
        .await
        .expect("insert comp_req bundle");
    b_comp_req.saga_status = Some(CustodySagaStatus::CompensationRequired);
    store
        .update_bundle(&b_comp_req)
        .await
        .expect("transition bundle to compensation_required");

    let rcpt_compensated = format!("rcpt-04-compensated-{run_id}");
    let mut b_compensated = make_unique_bundle(&tenant_2, &rcpt_compensated, 0x35);
    b_compensated.created_at_unix = 1_760_000_006;
    b_compensated.saga_status = Some(CustodySagaStatus::Compensated);
    store
        .insert_bundle(&b_compensated)
        .await
        .expect("insert compensated bundle");

    // 4. Varredura consolidada em lote retorna apenas registros elegíveis dos tenants registrados, em ordem determinística.
    let listed = store
        .list_unanchored(true, true, 16)
        .await
        .expect("list_unanchored batch sweep");
    assert_eq!(
        listed,
        vec![
            (tenant_2.clone(), rcpt_oldest.clone()),
            (tenant_2.clone(), rcpt_tie_a.clone()),
            (tenant_1.clone(), rcpt_tie_b.clone()),
        ],
        "batch sweep must exclude quarantined and unregistered-tenant records and preserve deterministic (created_at_unix ASC, receipt_id ASC) order"
    );

    // 5. Respeita o limite solicitado.
    let limited = store
        .list_unanchored(true, true, 2)
        .await
        .expect("list_unanchored with limit=2");
    assert_eq!(
        limited,
        vec![
            (tenant_2.clone(), rcpt_oldest.clone()),
            (tenant_2.clone(), rcpt_tie_a.clone()),
        ]
    );

    // 6. Chamada direta com p_tenant_ids vazio falha fechado (invalid_parameter_value).
    let empty_err: Result<Vec<(String, String)>, _> = sqlx::query_as(
        "SELECT tenant_id, receipt_id FROM custody_batch_list_unanchored($1, true, true, 10)",
    )
    .bind(Vec::<String>::new())
    .fetch_all(&pool)
    .await;
    assert!(
        empty_err.is_err(),
        "custody_batch_list_unanchored must fail closed on empty p_tenant_ids"
    );

    // 7. Confirma via EXPLAIN (com enable_seqscan = off em tabela pequena) que o planejador seleciona o índice parcial.
    let mut tx = pool.begin().await.expect("begin explain tx");
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant_2)
        .execute(&mut *tx)
        .await
        .expect("set app.tenant_id for explain");
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .expect("disable seqscan for explain verification");
    let plan_lines: Vec<(String,)> = sqlx::query_as(
        r#"
        EXPLAIN (COSTS OFF)
        SELECT tenant_id, receipt_id
        FROM custody_records
        WHERE tenant_id = ANY($1)
          AND (rekor_log_index IS NULL OR bitcoin_txid IS NULL)
          AND ((true AND rekor_log_index IS NULL) OR (true AND bitcoin_txid IS NULL))
          AND COALESCE(saga_status, '') NOT IN ('compensation_required', 'compensated')
        ORDER BY created_at_unix ASC, receipt_id ASC
        LIMIT 16
        "#,
    )
    .bind(vec![tenant_1.clone(), tenant_2.clone()])
    .fetch_all(&mut *tx)
    .await
    .expect("run EXPLAIN on unanchored predicate");
    tx.commit().await.expect("commit explain tx");

    let plan_text = plan_lines
        .into_iter()
        .map(|(line,)| line)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        plan_text.contains("idx_custody_records_unanchored_pending"),
        "expected PostgreSQL planner to use partial index idx_custody_records_unanchored_pending, got plan:\n{plan_text}"
    );
}
