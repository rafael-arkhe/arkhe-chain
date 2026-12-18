use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader, WorkEvidenceCommitter},
    formal_proof::{LicenseOutput, LicenseProof, ProofCarryingOutput},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use arkhe_wormgraph::postgres::PgWormGraph;
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_tenant(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

fn make_intent(seed: u8, intent_type: WorkIntentType, context_refs: Vec<Digest32>) -> WorkIntent {
    WorkIntent {
        requested_by: "operator-1".into(),
        intent_type,
        target: Digest32([seed; 32]),
        parameters_digest: Digest32([seed.wrapping_add(1); 32]),
        context: vec![],
        context_refs,
        request_identity: RequestIdentity::new(&[seed; 16]),
        claimed_created_at: 1_700_000_000,
    }
}

fn make_worker(
    intent: &WorkIntent,
    seed: u8,
    evidence_refs: Vec<Digest32>,
) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: intent.digest(),
        output_digest: Digest32([seed; 32]),
        evidence_refs,
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: format!("exec-{seed}"),
        formal_invariant_proof: None,
    }
}

fn make_work_envelope(
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
    record_hash: Digest32,
) -> EvidenceEnvelope {
    EvidenceEnvelope {
        record_hash,
        kind: "work-authorization".into(),
        subject: intent.digest(),
        payload_digest: worker.digest(),
        policy_digest: Some(Digest32([0xAA; 32])),
        causal_parents: worker.evidence_refs.clone(),
    }
}

fn make_proof(
    worker: &WorkerExecutionRecord,
    intent: &WorkIntent,
    compatible: bool,
) -> ProofCarryingOutput {
    ProofCarryingOutput::License(Box::new(LicenseProof {
        checker: "arkhe/spdx23-obligations/v1".into(),
        policy_digest: Digest32([0xBB; 32]),
        spec_digest: Digest32([0xCC; 32]),
        intent_digest: intent.digest(),
        worker_digest: worker.digest(),
        input: None,
        output: LicenseOutput {
            compatible,
            sbom_digest: Digest32([0xDD; 32]),
            artifact_digest: Digest32([0xEE; 32]),
        },
        zk_receipt: None,
        tee_receipt: None,
    }))
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL and ARKHE_TEST_ADMIN_DATABASE_URL"]
async fn commit_functions_privileges_security_invoker_and_search_path() {
    let admin_url = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL")
        .expect("ARKHE_TEST_ADMIN_DATABASE_URL is required");
    let admin = PgPool::connect(&admin_url).await.unwrap();

    let functions = [
        "public.arkhe_wormgraph_require_parents(text, bytea[])",
        "public.arkhe_wormgraph_insert_work_object(text, text, bytea, bytea, text, text, text)",
        "public.arkhe_wormgraph_commit_envelope(text, bytea, jsonb, bytea[])",
        "public.arkhe_wormgraph_commit_work(text, bytea[], bytea, bytea, bytea, bytea, bytea, jsonb, bytea[])",
        "public.arkhe_wormgraph_commit_protected_work(text, bytea[], bytea, bytea, bytea, jsonb, bytea[])",
        "public.arkhe_wormgraph_commit_verified_worker(text, bytea, bytea, bytea, jsonb, bytea[])",
        "public.arkhe_wormgraph_commit_formal_proof(text, bytea, bytea, bytea, jsonb, bytea[])",
        "public.arkhe_wormgraph_commit_authenticated_policy_request(text, bytea, bytea)",
    ];

    for sig in functions {
        let public_exec: bool =
            sqlx::query_scalar("SELECT has_function_privilege('public', $1, 'EXECUTE')")
                .bind(sig)
                .fetch_one(&admin)
                .await
                .unwrap();
        assert!(!public_exec, "PUBLIC must not have EXECUTE on {sig}");

        let read_exec: bool =
            sqlx::query_scalar("SELECT has_function_privilege('arkhe_read', $1, 'EXECUTE')")
                .bind(sig)
                .fetch_one(&admin)
                .await
                .unwrap();
        assert!(!read_exec, "arkhe_read must not have EXECUTE on {sig}");

        let append_exec: bool =
            sqlx::query_scalar("SELECT has_function_privilege('arkhe_append', $1, 'EXECUTE')")
                .bind(sig)
                .fetch_one(&admin)
                .await
                .unwrap();
        assert!(append_exec, "arkhe_append must have EXECUTE on {sig}");

        let (prosecdef, proconfig): (bool, Option<Vec<String>>) =
            sqlx::query_as("SELECT prosecdef, proconfig FROM pg_proc WHERE oid = $1::regprocedure")
                .bind(sig)
                .fetch_one(&admin)
                .await
                .unwrap();
        assert!(!prosecdef, "{sig} must be SECURITY INVOKER");
        let cfg = proconfig.unwrap_or_default();
        assert!(
            cfg.iter().any(|c| c == "search_path=pg_catalog, public"),
            "{sig} must pin search_path=pg_catalog, public, got {cfg:?}"
        );
    }

    admin.close().await;
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL and ARKHE_TEST_ADMIN_DATABASE_URL"]
async fn commit_functions_parents_dedup_idempotency_conflicts_and_rls() {
    let runtime_url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL is required");
    let tenant_a = unique_tenant("cf-a");
    let tenant_b = unique_tenant("cf-b");
    let graph_a = PgWormGraph::connect(&runtime_url, &tenant_a).await.unwrap();
    let graph_b = PgWormGraph::connect(&runtime_url, &tenant_b).await.unwrap();

    // 1. Seed two parent records via append_verified.
    let parent1 = Digest32([0x11; 32]);
    let parent2 = Digest32([0x22; 32]);
    for p in [parent1, parent2] {
        let env = EvidenceEnvelope {
            record_hash: p,
            kind: "seed-parent".into(),
            subject: Digest32::ZERO,
            payload_digest: p,
            policy_digest: None,
            causal_parents: vec![],
        };
        assert_eq!(graph_a.append_verified(env.clone()).await.unwrap(), p);
        // Idempotent replay of append_verified.
        assert_eq!(graph_a.append_verified(env).await.unwrap(), p);
    }

    // Conflicting envelope for existing record_hash -> exact error string.
    let err = graph_a
        .append_verified(EvidenceEnvelope {
            record_hash: parent1,
            kind: "tampered-kind".into(),
            subject: Digest32::ZERO,
            payload_digest: parent1,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err, "same record_hash bound to different envelope");

    // 2. commit_work with duplicate parent digests in both context_refs and causal_parents.
    let intent = make_intent(1, WorkIntentType::Simulate, vec![parent1, parent1, parent2]);
    let worker = make_worker(&intent, 2, vec![parent2, parent1, parent2]);
    let work_hash = Digest32([0x33; 32]);
    let work_env = make_work_envelope(&intent, &worker, work_hash);

    assert_eq!(
        graph_a
            .commit_work(&intent, &worker, work_env.clone())
            .await
            .unwrap(),
        work_hash
    );
    // Idempotent replay of commit_work.
    assert_eq!(
        graph_a
            .commit_work(&intent, &worker, work_env.clone())
            .await
            .unwrap(),
        work_hash
    );
    assert_eq!(
        graph_a
            .canonical_object("WorkIntent", intent.digest())
            .await
            .unwrap(),
        Some(intent.canonical_bytes())
    );
    assert_eq!(
        graph_a
            .canonical_object("WorkerExecutionRecord", worker.digest())
            .await
            .unwrap(),
        Some(worker.canonical_bytes())
    );

    // 3. Missing parent in context_refs rolls back atomically.
    let missing_ctx_intent = make_intent(3, WorkIntentType::Simulate, vec![Digest32([0x99; 32])]);
    let missing_ctx_worker = make_worker(&missing_ctx_intent, 4, vec![parent1]);
    let missing_ctx_env = make_work_envelope(
        &missing_ctx_intent,
        &missing_ctx_worker,
        Digest32([0x34; 32]),
    );
    let err = graph_a
        .commit_work(&missing_ctx_intent, &missing_ctx_worker, missing_ctx_env)
        .await
        .unwrap_err();
    assert_eq!(err, "evidence parent is not readable in this tenant");
    assert!(graph_a
        .canonical_object("WorkIntent", missing_ctx_intent.digest())
        .await
        .unwrap()
        .is_none());

    // 4. Missing parent in causal_parents rolls back WorkIntent and WorkerExecutionRecord.
    let missing_par_intent = make_intent(5, WorkIntentType::Simulate, vec![parent1]);
    let missing_par_worker =
        make_worker(&missing_par_intent, 6, vec![parent1, Digest32([0x98; 32])]);
    let missing_par_env = make_work_envelope(
        &missing_par_intent,
        &missing_par_worker,
        Digest32([0x35; 32]),
    );
    let err = graph_a
        .commit_work(&missing_par_intent, &missing_par_worker, missing_par_env)
        .await
        .unwrap_err();
    assert_eq!(err, "evidence parent is not readable in this tenant");
    assert!(graph_a
        .canonical_object("WorkIntent", missing_par_intent.digest())
        .await
        .unwrap()
        .is_none());
    assert!(graph_a
        .canonical_object("WorkerExecutionRecord", missing_par_worker.digest())
        .await
        .unwrap()
        .is_none());

    // 5. Cross-tenant RLS isolation: tenant B cannot reference tenant A's parent.
    let err = graph_b
        .commit_work(&intent, &worker, work_env.clone())
        .await
        .unwrap_err();
    assert_eq!(err, "evidence parent is not readable in this tenant");

    // 6. commit_protected_work with duplicate parents, idempotent replay, and envelope conflict.
    let prot_intent = make_intent(7, WorkIntentType::Publish, vec![parent1, parent1]);
    let prot_hash = Digest32([0x44; 32]);
    let prot_env = EvidenceEnvelope {
        record_hash: prot_hash,
        kind: "work-authorization".into(),
        subject: prot_intent.digest(),
        payload_digest: Digest32([0x45; 32]),
        policy_digest: Some(Digest32([0xAA; 32])),
        causal_parents: vec![parent1, parent2, parent1],
    };
    assert_eq!(
        graph_a
            .commit_protected_work(&prot_intent, prot_env.clone())
            .await
            .unwrap(),
        prot_hash
    );
    assert_eq!(
        graph_a
            .commit_protected_work(&prot_intent, prot_env.clone())
            .await
            .unwrap(),
        prot_hash
    );
    let mut conflicting_prot_env = prot_env.clone();
    conflicting_prot_env.payload_digest = Digest32([0x46; 32]);
    let err = graph_a
        .commit_protected_work(&prot_intent, conflicting_prot_env)
        .await
        .unwrap_err();
    assert_eq!(err, "same record_hash bound to different envelope");

    // 7. commit_verified_worker + commit_authenticated_policy_request + commit_formal_proof.
    let input_parent = Digest32([0x55; 32]);
    graph_a
        .append_verified(EvidenceEnvelope {
            record_hash: input_parent,
            kind: "input-seed".into(),
            subject: Digest32::ZERO,
            payload_digest: input_parent,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap();

    let mut verified_worker = make_worker(&prot_intent, 8, vec![parent1, parent1]);
    verified_worker.input_digest = input_parent;
    let worker_hash = graph_a
        .commit_verified_worker(&verified_worker)
        .await
        .unwrap();
    assert_eq!(worker_hash, verified_worker.digest());
    // Idempotent replay.
    assert_eq!(
        graph_a
            .commit_verified_worker(&verified_worker)
            .await
            .unwrap(),
        worker_hash
    );

    // Authenticated policy request: insert, replay, and conflict.
    let req_bytes = br#"{"policy":"v1","allow":true}"#;
    graph_a
        .commit_authenticated_policy_request(worker_hash, req_bytes)
        .await
        .unwrap();
    graph_a
        .commit_authenticated_policy_request(worker_hash, req_bytes)
        .await
        .unwrap();
    assert_eq!(
        graph_a
            .authenticated_policy_request(worker_hash)
            .await
            .unwrap(),
        Some(req_bytes.to_vec())
    );
    let err = graph_a
        .commit_authenticated_policy_request(worker_hash, br#"{"policy":"v2","allow":false}"#)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        "authenticated policy request already bound to different bytes"
    );

    // Formal proof: insert, replay, and conflict.
    let proof_ok = make_proof(&verified_worker, &prot_intent, true);
    let proof_hash = graph_a
        .commit_formal_proof(&verified_worker, Digest32([0xBB; 32]), &proof_ok)
        .await
        .unwrap();
    assert_eq!(proof_hash, proof_ok.digest());
    assert_eq!(
        graph_a
            .commit_formal_proof(&verified_worker, Digest32([0xBB; 32]), &proof_ok)
            .await
            .unwrap(),
        proof_hash
    );
    let proof_conflict = make_proof(&verified_worker, &prot_intent, false);
    let err = graph_a
        .commit_formal_proof(&verified_worker, Digest32([0xBB; 32]), &proof_conflict)
        .await
        .unwrap_err();
    assert_eq!(err, "formal proof already bound to different bytes");

    // 8. Conflicting canonical_bytes on WorkIntent (pre-seed conflicting bytes directly for digest).
    let conflict_intent = make_intent(9, WorkIntentType::Simulate, vec![parent1]);
    let conflict_worker = make_worker(&conflict_intent, 10, vec![parent1]);
    let conflict_env = make_work_envelope(&conflict_intent, &conflict_worker, Digest32([0x66; 32]));
    let pool = PgPool::connect(&runtime_url).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant_a)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO work_objects(tenant_id,object_type,object_digest,canonical_bytes) \
         VALUES($1,'WorkIntent',$2,$3)",
    )
    .bind(&tenant_a)
    .bind(conflict_intent.digest().0.as_slice())
    .bind(b"corrupted-canonical-bytes".as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let err = graph_a
        .commit_work(&conflict_intent, &conflict_worker, conflict_env)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        "object digest already bound to different canonical bytes"
    );

    // 9. Direct PL/pgSQL call with mismatched tenant_id is rejected by RLS (42501).
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant_b)
        .await
        .unwrap();
    let rls_err = sqlx::query(
        "SELECT public.arkhe_wormgraph_commit_authenticated_policy_request($1, $2, $3)",
    )
    .bind(&tenant_a)
    .bind(Digest32([0x77; 32]).0.as_slice())
    .bind(b"{}".as_slice())
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert_eq!(
        rls_err.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
    tx.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_FENCE_ADMIN_URL, ARKHE_TEST_FENCE_AWS_URL, ARKHE_TEST_FENCE_AZURE_URL"]
async fn commit_functions_enforce_writer_fencing() {
    let admin = PgPool::connect(&std::env::var("ARKHE_TEST_FENCE_ADMIN_URL").unwrap())
        .await
        .unwrap();
    let aws_url = std::env::var("ARKHE_TEST_FENCE_AWS_URL").unwrap();
    let azure_url = std::env::var("ARKHE_TEST_FENCE_AZURE_URL").unwrap();
    let tenant = unique_tenant("cf-fence");

    sqlx::query("INSERT INTO wormgraph_writer_fence VALUES($1, 2, 'azure_writer')")
        .bind(&tenant)
        .execute(&admin)
        .await
        .unwrap();

    let stale_aws = PgWormGraph::connect_fenced(&aws_url, &tenant, "wormgraph", 1)
        .await
        .unwrap();
    let active_azure = PgWormGraph::connect_fenced(&azure_url, &tenant, "wormgraph", 2)
        .await
        .unwrap();

    let intent = make_intent(20, WorkIntentType::Simulate, vec![]);
    let worker = make_worker(&intent, 21, vec![]);
    let env = make_work_envelope(&intent, &worker, Digest32([0x88; 32]));

    let err = stale_aws
        .commit_work(&intent, &worker, env.clone())
        .await
        .unwrap_err();
    assert!(
        err.contains("stale or unauthorized WormGraph writer"),
        "expected fencing error, got: {err}"
    );

    let err = stale_aws
        .commit_authenticated_policy_request(worker.digest(), b"{}")
        .await
        .unwrap_err();
    assert!(
        err.contains("stale or unauthorized WormGraph writer"),
        "expected fencing error, got: {err}"
    );

    assert_eq!(
        active_azure
            .commit_work(&intent, &worker, env)
            .await
            .unwrap(),
        Digest32([0x88; 32])
    );

    admin.close().await;
}
