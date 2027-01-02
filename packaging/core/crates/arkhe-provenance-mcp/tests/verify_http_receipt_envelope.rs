//! Testes de integração HTTP (`POST /v1/verify`) para o pipeline canônico de
//! [`ReceiptEnvelope`] em `arkhe-provenance-mcp`.
//!
//! Valida fechamento em modo fail-closed contra:
//! 1. Envelopes autoassinados fora do catálogo `TenantRosters` / `Trust.keys`.
//! 2. Divergência de `payload_digest`, ausência de `AnchorCheckpoint` e raiz MMR forjada.
//! 3. Violação de `SuitePolicy` (downgrade para `Ed25519` em tenant estrito vs. legado autorizado).

use arkhe_core::evidence::EvidenceReader;
use arkhe_core::{Digest32, WorkloadAttestationKind, WorkloadIdentity};
use arkhe_flow::{
    admission_body, policy_bytes, secret_from_seed, sha256_hex, sign_body, trust_from_secrets,
    AnchorCheckpoint, Receipt, SolanaPdaCheckpoint, Trust, ANCHOR_CHECKPOINT_SCHEMA,
    SOLANA_CHECKPOINT_PDA_TRANSPORT, SOLANA_CHECKPOINT_PROFILE, SOLANA_MMR_PROFILE_DIGEST_HEX,
};
use arkhe_provenance_mcp::{
    canonical_receipt_payload_digest, router_with, verify_and_record_envelope, AppState,
    Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId, TenantRosters, VerifyRequest,
    ENVELOPE_WORKLOAD_SUBJECT_DOMAIN, RECEIPT_ENVELOPE_VERSION_V1, TENANT_ROSTERS_SCHEMA,
};
use arkhe_verify_core::mmr::Mmr;
use arkhe_wormgraph::WormGraph;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::net::TcpListener;

async fn post_verify(client: &reqwest::Client, base_url: &str, req: &VerifyRequest) -> Value {
    let resp = client
        .post(format!("{base_url}/v1/verify"))
        .json(req)
        .send()
        .await
        .expect("POST /v1/verify");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    resp.json::<Value>().await.expect("parse verdict json")
}

async fn spawn_http_server(state: AppState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local test port");
    let addr = listener.local_addr().expect("local addr");
    let app = router_with(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve axum router");
    });
    format!("http://{addr}")
}

struct TenantFixture {
    tenant: String,
    purpose: String,
    subject_sha256: String,
    policy_sha256: String,
    receipt: Receipt,
    trust: Trust,
    ed_seed: [u8; 32],
    mldsa_sk: arkhe_pqc_core::MlDsa65PrivateKey,
    workload_identity: WorkloadIdentity,
}

fn expected_bound_subject_digest(canonical_digest: [u8; 32], wi: &WorkloadIdentity) -> Digest32 {
    let mut bound = [0u8; 64];
    bound[..32].copy_from_slice(&canonical_digest);
    bound[32..].copy_from_slice(&wi.commitment_digest().0);
    Digest32::blake3(ENVELOPE_WORKLOAD_SUBJECT_DOMAIN, &bound)
}

fn build_tenant_fixture(tenant: &str, seed_tag: u8) -> TenantFixture {
    let ed_seed = [seed_tag; 32];
    let flow = secret_from_seed("flow", ed_seed).expect("flow secret");
    let storage = secret_from_seed("storage", [seed_tag.wrapping_add(1); 32]).expect("storage");
    let anchor = secret_from_seed("anchor", [seed_tag.wrapping_add(2); 32]).expect("anchor");
    let purpose = format!("{tenant}-purpose");
    let mut trust =
        trust_from_secrets(&purpose, &[flow.clone(), storage, anchor]).expect("trust roster");

    let (mldsa_pk, mldsa_sk) =
        arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[seed_tag.wrapping_add(0x40); 32]);
    trust.keys.insert(
        "flow:ml-dsa-65".to_string(),
        hex::encode(mldsa_pk.to_bytes()),
    );

    let subject_sha256 = sha256_hex(format!("subject-{tenant}").as_bytes());
    let policy_sha256 = sha256_hex(&policy_bytes());
    let receipt = sign_body(
        &flow,
        &admission_body(tenant, "emit", &subject_sha256, &policy_sha256).expect("admission body"),
    )
    .expect("sign admission receipt");

    let workload_identity = WorkloadIdentity::new(
        format!("spiffe://arkhe.local/ns/{tenant}/sa/verifier"),
        Digest32::blake3(b"TEST:MCP:BIN", tenant.as_bytes()),
        None,
        WorkloadAttestationKind::AfirMlDsa65,
        Digest32::blake3(b"TEST:MCP:QUOTE", tenant.as_bytes()),
    )
    .expect("valid workload identity");

    TenantFixture {
        tenant: tenant.to_string(),
        purpose,
        subject_sha256,
        policy_sha256,
        receipt,
        trust,
        ed_seed,
        mldsa_sk,
        workload_identity,
    }
}

fn sign_mldsa65_envelope(
    sk: &arkhe_pqc_core::MlDsa65PrivateKey,
    payload_digest: [u8; 32],
    mmr_proof: Option<MmrProofRef>,
) -> ReceiptEnvelope {
    let mut env = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof,
        Vec::new(),
    );
    let digest = env.canonical_digest();
    env.signature = sk
        .sign_deterministic(&digest, env.context.as_bytes())
        .expect("sign ml-dsa-65 envelope")
        .to_vec();
    env
}

fn sign_ed25519_envelope(
    seed: &[u8; 32],
    payload_digest: [u8; 32],
    mmr_proof: Option<MmrProofRef>,
) -> ReceiptEnvelope {
    let sk = SigningKey::from_bytes(seed);
    let mut env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof,
        signature: Vec::new(),
    };
    let digest = env.canonical_digest();
    env.signature = sk.sign(&digest).to_bytes().to_vec();
    env
}

fn base_request(fixture: &TenantFixture) -> VerifyRequest {
    VerifyRequest {
        receipt: fixture.receipt.clone(),
        trust: fixture.trust.clone(),
        expect_purpose: Some(fixture.purpose.clone()),
        tenant: Some(fixture.tenant.clone()),
        subject_sha256: Some(fixture.subject_sha256.clone()),
        policy_sha256: Some(fixture.policy_sha256.clone()),
        admission_id: None,
        commit_id: None,
        artifact_sha256: None,
        model_sha256: None,
        data_sha256: None,
        pipeline_sha256: None,
        plan_sha256: None,
        output_sha256: None,
        action_id: None,
        invariant: None,
        expect_invariant: None,
        expect_invariant_version: None,
        anchor_checkpoint: None,
        anchor_inclusion: None,
        receipt_envelope: None,
        receipt_envelope_mmr_proof: None,
        workload_identity: Some(fixture.workload_identity.clone()),
    }
}

#[tokio::test]
async fn verify_http_rejects_self_signed_receipt_envelope_not_in_trust_roster() {
    let fixture = build_tenant_fixture("tenant-strict", 0x11);
    let mut tenants = BTreeMap::new();
    tenants.insert(fixture.tenant.clone(), vec![fixture.trust.clone()]);
    let rosters = TenantRosters {
        schema: TENANT_ROSTERS_SCHEMA.to_string(),
        tenants,
        ed25519_legacy_tenants: BTreeSet::new(),
    };

    let wormgraph = Arc::new(WormGraph::new());
    let base_url = spawn_http_server(AppState {
        tenant_rosters: Some(rosters),
        wormgraph: Arc::clone(&wormgraph),
        ..AppState::default()
    })
    .await;
    let client = reqwest::Client::new();

    let payload_digest = canonical_receipt_payload_digest(&fixture.receipt);

    // 1. Atacante gera chave ML-DSA-65 própria e assina envelope válido para o mesmo recibo.
    let (attacker_pk, attacker_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0xEEu8; 32]);
    let forged_env = sign_mldsa65_envelope(&attacker_sk, payload_digest, None);

    // 1a. Com o Trust legítimo do tenant: chave do atacante não corresponde à chave fixada no roster.
    let mut req_wrong_sig = base_request(&fixture);
    req_wrong_sig.receipt_envelope = Some(forged_env.clone());
    let verdict = post_verify(&client, &base_url, &req_wrong_sig).await;
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["receipt_envelope"], "FAIL");
    assert_eq!(
        wormgraph.mmr_len().await,
        0,
        "envelope rejeitado não deve ser persistido no WormGraph"
    );

    // 1b. Atacante tenta injetar sua própria chave ML-DSA-65 em request.trust.keys ->
    //     TenantRosters::contains_trust rejeita antes da verificação da assinatura.
    let mut forged_trust = fixture.trust.clone();
    forged_trust.keys.insert(
        "flow:ml-dsa-65".to_string(),
        hex::encode(attacker_pk.to_bytes()),
    );
    let mut req_forged_trust = base_request(&fixture);
    req_forged_trust.trust = forged_trust;
    req_forged_trust.receipt_envelope = Some(forged_env);
    let verdict = post_verify(&client, &base_url, &req_forged_trust).await;
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["signer"], "FAIL");
    assert_eq!(verdict["components"]["receipt_envelope"], "FAIL");
    assert_eq!(wormgraph.mmr_len().await, 0);

    // 2. Contrato legado `pqc_envelope` é rejeitado em modo fail-closed (422).
    let legacy_resp = client
        .post(format!("{base_url}/v1/verify"))
        .json(&json!({
            "receipt": fixture.receipt,
            "trust": fixture.trust,
            "expect_purpose": fixture.purpose,
            "tenant": fixture.tenant,
            "pqc_envelope": { "public_key_hex": "00" }
        }))
        .send()
        .await
        .expect("POST /v1/verify legacy field");
    assert_eq!(
        legacy_resp.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );

    // 3. Controle positivo: envelope assinado com a chave fixada no roster passa e persiste no WormGraph.
    let valid_env = sign_mldsa65_envelope(&fixture.mldsa_sk, payload_digest, None);
    let mut req_ok = base_request(&fixture);
    req_ok.receipt_envelope = Some(valid_env.clone());
    let verdict = post_verify(&client, &base_url, &req_ok).await;
    assert_eq!(verdict["overall"], "PASS", "verdict: {verdict}");
    assert_eq!(verdict["components"]["receipt_envelope"], "PASS");
    assert_eq!(verdict["components"]["workload_identity"], "PASS");
    assert_eq!(verdict["persistence"], "WORMGRAPH_RECORDED");

    let expected_node = WormGraph::build_canonical_envelope(
        format!(
            "receipt-envelope/v{}/{}",
            valid_env.version, valid_env.suite
        ),
        expected_bound_subject_digest(valid_env.canonical_digest(), &fixture.workload_identity),
        Digest32(valid_env.payload_digest),
        None,
        Vec::new(),
    );
    assert!(
        wormgraph
            .get(expected_node.record_hash)
            .await
            .expect("wormgraph get")
            .is_some(),
        "envelope canônico verificado deve ser gravado no WormGraph via verify_and_record_envelope"
    );
}

#[tokio::test]
async fn verify_http_rejects_mismatched_receipt_payload_digest_and_mmr_root() {
    let fixture = build_tenant_fixture("tenant-mmr", 0x22);
    let mut tenants = BTreeMap::new();
    tenants.insert(fixture.tenant.clone(), vec![fixture.trust.clone()]);
    let rosters = TenantRosters {
        schema: TENANT_ROSTERS_SCHEMA.to_string(),
        tenants,
        ed25519_legacy_tenants: BTreeSet::new(),
    };

    let wormgraph = Arc::new(WormGraph::new());
    let base_url = spawn_http_server(AppState {
        tenant_rosters: Some(rosters),
        wormgraph: Arc::clone(&wormgraph),
        ..AppState::default()
    })
    .await;
    let client = reqwest::Client::new();

    let payload_digest = canonical_receipt_payload_digest(&fixture.receipt);

    // 1. Envelope assinado pela chave legítima, mas com payload_digest divergente do recibo -> FAIL.
    let mut tampered_digest = payload_digest;
    tampered_digest[0] ^= 0xFF;
    let wrong_digest_env = sign_mldsa65_envelope(&fixture.mldsa_sk, tampered_digest, None);
    let mut req_bad_digest = base_request(&fixture);
    req_bad_digest.receipt_envelope = Some(wrong_digest_env);
    let verdict = post_verify(&client, &base_url, &req_bad_digest).await;
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["receipt_envelope"], "FAIL");
    assert_eq!(wormgraph.mmr_len().await, 0);

    // Constrói MMR real contendo `payload_digest` como folha 1 de 2 folhas.
    let mut mmr = Mmr::new();
    mmr.append([0xAAu8; 32]);
    let leaf_index = mmr.append(payload_digest);
    let real_root = mmr.root();
    let real_proof = mmr
        .generate_proof(leaf_index as usize)
        .expect("inclusion proof");
    let mmr_ref = MmrProofRef {
        root: real_root,
        leaf_index: real_proof.leaf_index,
        total_leaves: real_proof.total_leaves,
    };
    let mmr_env = sign_mldsa65_envelope(&fixture.mldsa_sk, payload_digest, Some(mmr_ref));

    // 2. Envelope com mmr_proof mas sem anchor_checkpoint -> FAIL closed.
    let mut req_no_cp = base_request(&fixture);
    req_no_cp.receipt_envelope = Some(mmr_env.clone());
    req_no_cp.receipt_envelope_mmr_proof = Some(real_proof.clone());
    let verdict = post_verify(&client, &base_url, &req_no_cp).await;
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["receipt_envelope"], "FAIL");
    assert_eq!(wormgraph.mmr_len().await, 0);

    // 3. Envelope com raiz MMR divergente do anchor_checkpoint -> FAIL closed.
    let forged_root_hex = hex::encode([0x99u8; 32]);
    let wrong_cp = AnchorCheckpoint {
        schema: ANCHOR_CHECKPOINT_SCHEMA.to_string(),
        transport: SOLANA_CHECKPOINT_PDA_TRANSPORT.to_string(),
        origin: "solana:devnet".to_string(),
        tree_size: real_proof.total_leaves,
        root_sha256: forged_root_hex.clone(),
        log_public_key_hex: None,
        checkpoint_signature: None,
        solana_checkpoint: Some(SolanaPdaCheckpoint {
            profile: SOLANA_CHECKPOINT_PROFILE.to_string(),
            log_id: "tenant-mmr-log".to_string(),
            mmr_profile_digest: SOLANA_MMR_PROFILE_DIGEST_HEX.to_string(),
            root_hex: forged_root_hex,
            leaf_count: real_proof.total_leaves as u32,
            issued_at: "2026-12-18T00:00:00Z".to_string(),
        }),
    };
    let mut req_wrong_root = base_request(&fixture);
    req_wrong_root.anchor_checkpoint = Some(wrong_cp);
    req_wrong_root.receipt_envelope = Some(mmr_env.clone());
    req_wrong_root.receipt_envelope_mmr_proof = Some(real_proof.clone());
    let verdict = post_verify(&client, &base_url, &req_wrong_root).await;
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["receipt_envelope"], "FAIL");
    assert_eq!(wormgraph.mmr_len().await, 0);

    // 4. Controle positivo: checkpoint Solana com raiz correspondente + prova AKG-MMR-v2 válida -> PASS.
    let real_root_hex = hex::encode(real_root);
    let valid_cp = AnchorCheckpoint {
        schema: ANCHOR_CHECKPOINT_SCHEMA.to_string(),
        transport: SOLANA_CHECKPOINT_PDA_TRANSPORT.to_string(),
        origin: "solana:devnet".to_string(),
        tree_size: real_proof.total_leaves,
        root_sha256: real_root_hex.clone(),
        log_public_key_hex: None,
        checkpoint_signature: None,
        solana_checkpoint: Some(SolanaPdaCheckpoint {
            profile: SOLANA_CHECKPOINT_PROFILE.to_string(),
            log_id: "tenant-mmr-log".to_string(),
            mmr_profile_digest: SOLANA_MMR_PROFILE_DIGEST_HEX.to_string(),
            root_hex: real_root_hex,
            leaf_count: real_proof.total_leaves as u32,
            issued_at: "2026-12-18T00:00:00Z".to_string(),
        }),
    };
    let mut req_valid_mmr = base_request(&fixture);
    req_valid_mmr.anchor_checkpoint = Some(valid_cp);
    req_valid_mmr.receipt_envelope = Some(mmr_env.clone());
    req_valid_mmr.receipt_envelope_mmr_proof = Some(real_proof);
    let verdict = post_verify(&client, &base_url, &req_valid_mmr).await;
    assert_eq!(verdict["overall"], "PASS", "verdict: {verdict}");
    assert_eq!(verdict["components"]["receipt_envelope"], "PASS");
    assert_eq!(verdict["components"]["workload_identity"], "PASS");
    assert_eq!(verdict["persistence"], "WORMGRAPH_RECORDED");

    let expected_node = WormGraph::build_canonical_envelope(
        format!("receipt-envelope/v{}/{}", mmr_env.version, mmr_env.suite),
        expected_bound_subject_digest(mmr_env.canonical_digest(), &fixture.workload_identity),
        Digest32(mmr_env.payload_digest),
        Some(Digest32(real_root)),
        Vec::new(),
    );
    assert!(wormgraph
        .get(expected_node.record_hash)
        .await
        .expect("wormgraph get")
        .is_some());
}

#[tokio::test]
async fn verify_http_enforces_tenant_suite_policy_via_canonical_envelope() {
    let strict_fixture = build_tenant_fixture("tenant-strict", 0x33);
    let legacy_fixture = build_tenant_fixture("tenant-legacy", 0x44);

    let mut tenants = BTreeMap::new();
    tenants.insert(
        strict_fixture.tenant.clone(),
        vec![strict_fixture.trust.clone()],
    );
    tenants.insert(
        legacy_fixture.tenant.clone(),
        vec![legacy_fixture.trust.clone()],
    );
    let mut ed25519_legacy_tenants = BTreeSet::new();
    ed25519_legacy_tenants.insert(legacy_fixture.tenant.clone());

    let rosters = TenantRosters {
        schema: TENANT_ROSTERS_SCHEMA.to_string(),
        tenants,
        ed25519_legacy_tenants,
    };

    let wormgraph = Arc::new(WormGraph::new());
    let base_url = spawn_http_server(AppState {
        tenant_rosters: Some(rosters),
        wormgraph: Arc::clone(&wormgraph),
        ..AppState::default()
    })
    .await;
    let client = reqwest::Client::new();

    // 1. Tenant estrito sem receipt_envelope (somente Ed25519 legado) -> FAIL closed (pt-BR e en-US).
    let strict_without_env = base_request(&strict_fixture);
    let resp_pt = client
        .post(format!("{base_url}/v1/verify"))
        .header("Accept-Language", "pt-BR")
        .json(&strict_without_env)
        .send()
        .await
        .expect("POST /v1/verify strict without envelope pt-BR");
    assert_eq!(resp_pt.status(), reqwest::StatusCode::OK);
    let strict_missing_pt = resp_pt.json::<Value>().await.expect("parse verdict pt-BR");
    assert_eq!(strict_missing_pt["overall"], "FAIL");
    assert_eq!(strict_missing_pt["components"]["receipt_envelope"], "FAIL");
    assert!(
        strict_missing_pt["notes"]
            .as_array()
            .expect("notes array")
            .iter()
            .filter_map(Value::as_str)
            .any(|n| n.contains("exige envelope PQC ML-DSA-65")),
        "esperada nota pt-BR de SuitePolicy para tenant estrito sem envelope, obtido: {strict_missing_pt}"
    );
    assert_eq!(wormgraph.mmr_len().await, 0);

    let resp_en = client
        .post(format!("{base_url}/v1/verify"))
        .header("Accept-Language", "en-US")
        .json(&strict_without_env)
        .send()
        .await
        .expect("POST /v1/verify strict without envelope en-US");
    assert_eq!(resp_en.status(), reqwest::StatusCode::OK);
    let strict_missing_en = resp_en.json::<Value>().await.expect("parse verdict en-US");
    assert_eq!(strict_missing_en["overall"], "FAIL");
    assert_eq!(strict_missing_en["components"]["receipt_envelope"], "FAIL");
    assert!(
        strict_missing_en["notes"]
            .as_array()
            .expect("notes array")
            .iter()
            .filter_map(Value::as_str)
            .any(|n| n.contains("requires a verified ML-DSA-65 PQC envelope")),
        "expected en-US SuitePolicy note for strict tenant without envelope, got: {strict_missing_en}"
    );
    assert_eq!(wormgraph.mmr_len().await, 0);

    // 2. Tenant estrito tenta downgrade para SuiteId::Ed25519 (mesmo com assinatura válida pela chave do roster) -> FAIL.
    let strict_digest = canonical_receipt_payload_digest(&strict_fixture.receipt);
    let strict_ed_env = sign_ed25519_envelope(&strict_fixture.ed_seed, strict_digest, None);
    let mut strict_req = base_request(&strict_fixture);
    strict_req.receipt_envelope = Some(strict_ed_env);

    let strict_verdict = post_verify(&client, &base_url, &strict_req).await;
    assert_eq!(strict_verdict["overall"], "FAIL");
    assert_eq!(strict_verdict["components"]["receipt_envelope"], "FAIL");
    let notes = strict_verdict["notes"]
        .as_array()
        .expect("notes array on FAIL");
    assert!(
        notes
            .iter()
            .filter_map(Value::as_str)
            .any(|n| n.contains("disallowed by SuitePolicy")),
        "esperado erro explícito de SuitePolicy, obtido: {:?}",
        notes
    );
    assert_eq!(wormgraph.mmr_len().await, 0);

    // 3. Tenant legado autorizado em `ed25519_legacy_tenants` verifica SuiteId::Ed25519 e grava no WormGraph -> PASS.
    let legacy_digest = canonical_receipt_payload_digest(&legacy_fixture.receipt);
    let legacy_ed_env = sign_ed25519_envelope(&legacy_fixture.ed_seed, legacy_digest, None);
    let mut legacy_req = base_request(&legacy_fixture);
    legacy_req.receipt_envelope = Some(legacy_ed_env.clone());

    let legacy_verdict = post_verify(&client, &base_url, &legacy_req).await;
    assert_eq!(
        legacy_verdict["overall"], "PASS",
        "verdict: {legacy_verdict}"
    );
    assert_eq!(legacy_verdict["components"]["receipt_envelope"], "PASS");
    assert_eq!(legacy_verdict["persistence"], "WORMGRAPH_RECORDED");

    // 4. Tenant legado autorizado sem receipt_envelope (somente Ed25519 legado) -> PASS.
    let legacy_without_env = base_request(&legacy_fixture);
    let legacy_no_env_verdict = post_verify(&client, &base_url, &legacy_without_env).await;
    assert_eq!(
        legacy_no_env_verdict["overall"], "PASS",
        "verdict: {legacy_no_env_verdict}"
    );

    let expected_legacy_node = WormGraph::build_canonical_envelope(
        format!(
            "receipt-envelope/v{}/{}",
            legacy_ed_env.version, legacy_ed_env.suite
        ),
        expected_bound_subject_digest(
            legacy_ed_env.canonical_digest(),
            &legacy_fixture.workload_identity,
        ),
        Digest32(legacy_ed_env.payload_digest),
        None,
        Vec::new(),
    );
    assert!(wormgraph
        .get(expected_legacy_node.record_hash)
        .await
        .expect("wormgraph get")
        .is_some());
}

#[tokio::test]
async fn verify_http_strict_tenant_rejects_receipt_envelope_without_workload_identity() {
    let fixture = build_tenant_fixture("tenant-strict-wi", 0x55);
    let mut tenants = BTreeMap::new();
    tenants.insert(fixture.tenant.clone(), vec![fixture.trust.clone()]);
    let rosters = TenantRosters {
        schema: TENANT_ROSTERS_SCHEMA.to_string(),
        tenants,
        ed25519_legacy_tenants: BTreeSet::new(),
    };

    let wormgraph = Arc::new(WormGraph::new());
    let base_url = spawn_http_server(AppState {
        tenant_rosters: Some(rosters),
        wormgraph: Arc::clone(&wormgraph),
        ..AppState::default()
    })
    .await;
    let client = reqwest::Client::new();

    let payload_digest = canonical_receipt_payload_digest(&fixture.receipt);
    let valid_env = sign_mldsa65_envelope(&fixture.mldsa_sk, payload_digest, None);

    // 1. ReceiptEnvelope ML-DSA-65 válido sob TenantRosters, porém sem WorkloadIdentity -> FAIL closed.
    let mut req_missing_wi = base_request(&fixture);
    req_missing_wi.receipt_envelope = Some(valid_env.clone());
    req_missing_wi.workload_identity = None;
    let verdict_missing = post_verify(&client, &base_url, &req_missing_wi).await;
    assert_eq!(
        verdict_missing["overall"], "FAIL",
        "tenant sob TenantRosters sem workload_identity deve falhar fechado: {verdict_missing}"
    );
    assert_eq!(
        verdict_missing["components"]["workload_identity"], "FAIL",
        "esperado components.workload_identity = FAIL: {verdict_missing}"
    );
    assert_eq!(verdict_missing["persistence"], "NOT_PERFORMED");
    assert_eq!(
        wormgraph.mmr_len().await,
        0,
        "nenhum nó pode ser gravado no WormGraph quando workload_identity está ausente"
    );

    // 2. ReceiptEnvelope válido com WorkloadIdentity inválida (quote zero) -> FAIL closed.
    let mut req_invalid_wi = base_request(&fixture);
    req_invalid_wi.receipt_envelope = Some(valid_env.clone());
    req_invalid_wi.workload_identity = Some(WorkloadIdentity {
        workload_id: "spiffe://arkhe.local/ns/tenant-strict-wi/sa/verifier".to_string(),
        binary_digest: Digest32::blake3(b"TEST:MCP:BIN", b"bin"),
        model_digest: None,
        attestation_kind: WorkloadAttestationKind::Tee,
        attestation_quote_digest: Digest32::ZERO,
    });
    let verdict_invalid = post_verify(&client, &base_url, &req_invalid_wi).await;
    assert_eq!(verdict_invalid["overall"], "FAIL");
    assert_eq!(verdict_invalid["components"]["workload_identity"], "FAIL");
    assert_eq!(wormgraph.mmr_len().await, 0);

    // 3. Controle positivo: com WorkloadIdentity válida, passa e vincula no WormGraph via
    //    `ENVELOPE_WORKLOAD_SUBJECT_DOMAIN` (não o canonical_digest cru).
    let mut req_ok = base_request(&fixture);
    req_ok.receipt_envelope = Some(valid_env.clone());
    let verdict_ok = post_verify(&client, &base_url, &req_ok).await;
    assert_eq!(verdict_ok["overall"], "PASS", "verdict: {verdict_ok}");
    assert_eq!(verdict_ok["components"]["workload_identity"], "PASS");
    assert_eq!(verdict_ok["components"]["receipt_envelope"], "PASS");
    assert_eq!(verdict_ok["persistence"], "WORMGRAPH_RECORDED");
    assert_eq!(wormgraph.mmr_len().await, 1);

    let unbound_node = WormGraph::build_canonical_envelope(
        format!(
            "receipt-envelope/v{}/{}",
            valid_env.version, valid_env.suite
        ),
        Digest32(valid_env.canonical_digest()),
        Digest32(valid_env.payload_digest),
        None,
        Vec::new(),
    );
    assert!(
        wormgraph
            .get(unbound_node.record_hash)
            .await
            .expect("wormgraph get unbound")
            .is_none(),
        "nó sem vínculo de workload_identity não deve existir no WormGraph"
    );

    let bound_node = WormGraph::build_canonical_envelope(
        format!(
            "receipt-envelope/v{}/{}",
            valid_env.version, valid_env.suite
        ),
        expected_bound_subject_digest(valid_env.canonical_digest(), &fixture.workload_identity),
        Digest32(valid_env.payload_digest),
        None,
        Vec::new(),
    );
    assert!(
        wormgraph
            .get(bound_node.record_hash)
            .await
            .expect("wormgraph get bound")
            .is_some(),
        "nó vinculado a workload_identity deve ser persistido no WormGraph"
    );
}

#[tokio::test]
async fn verify_http_receipt_envelope_binds_distinct_workload_identities_and_rejects_invalid() {
    let fixture = build_tenant_fixture("tenant-wi-envelope", 0x57);
    let mut tenants = BTreeMap::new();
    tenants.insert(fixture.tenant.clone(), vec![fixture.trust.clone()]);
    let rosters = TenantRosters {
        schema: TENANT_ROSTERS_SCHEMA.to_string(),
        tenants,
        ed25519_legacy_tenants: BTreeSet::new(),
    };

    let wormgraph = Arc::new(WormGraph::new());
    let base_url = spawn_http_server(AppState {
        tenant_rosters: Some(rosters.clone()),
        wormgraph: Arc::clone(&wormgraph),
        ..AppState::default()
    })
    .await;
    let client = reqwest::Client::new();

    let payload_digest = canonical_receipt_payload_digest(&fixture.receipt);
    let envelope = sign_mldsa65_envelope(&fixture.mldsa_sk, payload_digest, None);

    // Chamada direta a verify_and_record_envelope rejeita WorkloadIdentity inválida em modo fail-closed.
    let invalid_wi = WorkloadIdentity {
        workload_id: String::new(),
        binary_digest: Digest32::blake3(b"TEST:BIN", b"worker-invalid"),
        model_digest: None,
        attestation_kind: WorkloadAttestationKind::Tee,
        attestation_quote_digest: Digest32::ZERO,
    };
    let pk_bytes = hex::decode(
        fixture
            .trust
            .keys
            .get("flow:ml-dsa-65")
            .expect("chave ml-dsa-65 no trust"),
    )
    .expect("hex válido");
    assert!(
        verify_and_record_envelope(
            &envelope,
            &pk_bytes,
            Some(&fixture.tenant),
            Some(&rosters),
            Some(&invalid_wi),
            &wormgraph,
        )
        .await
        .is_err(),
        "verify_and_record_envelope deve rejeitar WorkloadIdentity inválida em modo fail-closed"
    );
    assert_eq!(wormgraph.mmr_len().await, 0);

    // Mesmo ReceiptEnvelope ML-DSA-65 enviado com WorkloadIdentity A e WorkloadIdentity B
    // gera nós com record_hash distintos no WormGraph.
    let wi_a = WorkloadIdentity::new(
        "spiffe://arkhe.local/ns/prod/sa/inference-worker-a",
        Digest32::blake3(b"TEST:BIN", b"worker-a-v1"),
        Some(Digest32::blake3(b"TEST:MODEL", b"model-a-v1")),
        WorkloadAttestationKind::Tee,
        Digest32::blake3(b"TEST:QUOTE", b"quote-a-v1"),
    )
    .expect("WorkloadIdentity A válida");

    let wi_b = WorkloadIdentity::new(
        "spiffe://arkhe.local/ns/prod/sa/inference-worker-b",
        Digest32::blake3(b"TEST:BIN", b"worker-b-v1"),
        Some(Digest32::blake3(b"TEST:MODEL", b"model-b-v1")),
        WorkloadAttestationKind::Zkml,
        Digest32::blake3(b"TEST:QUOTE", b"quote-b-v1"),
    )
    .expect("WorkloadIdentity B válida");

    let mut req_a = base_request(&fixture);
    req_a.receipt_envelope = Some(envelope.clone());
    req_a.workload_identity = Some(wi_a.clone());
    let verdict_a = post_verify(&client, &base_url, &req_a).await;
    assert_eq!(verdict_a["overall"], "PASS", "verdict: {verdict_a}");
    assert_eq!(verdict_a["components"]["workload_identity"], "PASS");
    assert_eq!(verdict_a["components"]["receipt_envelope"], "PASS");
    assert_eq!(verdict_a["persistence"], "WORMGRAPH_RECORDED");

    let mut req_b = base_request(&fixture);
    req_b.receipt_envelope = Some(envelope.clone());
    req_b.workload_identity = Some(wi_b.clone());
    let verdict_b = post_verify(&client, &base_url, &req_b).await;
    assert_eq!(verdict_b["overall"], "PASS", "verdict: {verdict_b}");
    assert_eq!(verdict_b["components"]["workload_identity"], "PASS");
    assert_eq!(verdict_b["components"]["receipt_envelope"], "PASS");
    assert_eq!(verdict_b["persistence"], "WORMGRAPH_RECORDED");

    let canonical_digest = envelope.canonical_digest();
    let kind = format!("receipt-envelope/v{}/{}", envelope.version, envelope.suite);

    let node_a = WormGraph::build_canonical_envelope(
        kind.clone(),
        expected_bound_subject_digest(canonical_digest, &wi_a),
        Digest32(envelope.payload_digest),
        None,
        Vec::new(),
    );
    let node_b = WormGraph::build_canonical_envelope(
        kind,
        expected_bound_subject_digest(canonical_digest, &wi_b),
        Digest32(envelope.payload_digest),
        None,
        Vec::new(),
    );

    assert_ne!(
        node_a.record_hash, node_b.record_hash,
        "record_hash deve diferir deterministicamente para cada commitment_digest()"
    );
    assert!(
        wormgraph
            .get(node_a.record_hash)
            .await
            .expect("wormgraph get A")
            .is_some(),
        "nó vinculado a WorkloadIdentity A deve estar gravado no WormGraph"
    );
    assert!(
        wormgraph
            .get(node_b.record_hash)
            .await
            .expect("wormgraph get B")
            .is_some(),
        "nó vinculado a WorkloadIdentity B deve estar gravado no WormGraph"
    );
    assert_eq!(wormgraph.mmr_len().await, 2);
}

#[test]
fn consumer_packaging_core_matches_verify_core_akg_cbor_v1_and_akg_mmr_v2_byte_for_byte() {
    // 1. Paridade de perfis e constantes canônicas com arkhe-verify-core (AKG-MMR-v2).
    assert_eq!(
        arkhe_flow::MERKLE_PROFILE,
        arkhe_verify_core::mmr::AKG_MMR_V2_PROFILE_ID,
        "packaging/core deve emitir o perfil canônico AKG-MMR-v2 de arkhe-verify-core"
    );
    assert_eq!(
        arkhe_flow::SOLANA_MMR_PROFILE_DIGEST_HEX,
        arkhe_verify_core::mmr::AKG_MMR_V2_PROFILE_DIGEST_HEX,
        "digest de perfil MMR deve derivar diretamente de arkhe-verify-core"
    );

    // 2. Paridade byte-a-byte AKG-CBOR-v1 entre packaging/core, kernel/arkhe-core e arkhe-verify-core.
    let fixture = build_tenant_fixture("frente-2a-parity", 0x61);
    let receipt_val = serde_json::to_value(&fixture.receipt).expect("receipt -> json value");

    let flow_cbor = arkhe_flow::canonical_cbor_bytes(&receipt_val)
        .expect("arkhe_flow::canonical_cbor_bytes deve delegar para AKG-CBOR-v1");
    let verify_core_cbor = arkhe_verify_core::cbor::canonical::encode_json(&receipt_val)
        .expect("arkhe_verify_core::cbor::canonical::encode_json");
    let kernel_cbor = arkhe_core::canonical::encode_value(&receipt_val);

    assert_eq!(
        flow_cbor, verify_core_cbor,
        "bytes AKG-CBOR-v1 de arkhe-flow devem coincidir byte-a-byte com arkhe-verify-core"
    );
    assert_eq!(
        flow_cbor, kernel_cbor,
        "bytes AKG-CBOR-v1 de arkhe-flow devem coincidir byte-a-byte com kernel/arkhe-core"
    );
    assert_eq!(
        arkhe_flow::canonical_receipt_cbor_bytes(&fixture.receipt)
            .expect("canonical_receipt_cbor_bytes"),
        verify_core_cbor
    );

    let expected_receipt_digest =
        Digest32::blake3(b"AKG:PROVENANCE:RECEIPT:v1\0", &verify_core_cbor);
    assert_eq!(
        arkhe_flow::canonical_receipt_digest(&fixture.receipt)
            .expect("canonical_receipt_digest"),
        expected_receipt_digest
    );
    assert_eq!(
        canonical_receipt_payload_digest(&fixture.receipt),
        expected_receipt_digest.0,
        "arkhe-provenance-mcp deve derivar payload_digest sobre AKG-CBOR-v1 canônico"
    );

    // 3. Paridade byte-a-byte AKG-MMR-v2 entre packaging/core e arkhe-verify-core::mmr.
    let artifact_sha = arkhe_flow::sha256_hex(b"frente-2a-artifact");
    let model_sha = arkhe_flow::sha256_hex(b"frente-2a-model");
    let data_sha = arkhe_flow::sha256_hex(b"frente-2a-data");
    let pipeline_sha = arkhe_flow::sha256_hex(b"frente-2a-pipeline");
    let statements = vec![
        arkhe_flow::artifact_statement(
            &arkhe_flow::sha256_hex(b"leaf-0"),
            &model_sha,
            &data_sha,
            &pipeline_sha,
        ),
        arkhe_flow::artifact_statement(&artifact_sha, &model_sha, &data_sha, &pipeline_sha),
        arkhe_flow::artifact_statement(
            &arkhe_flow::sha256_hex(b"leaf-2"),
            &model_sha,
            &data_sha,
            &pipeline_sha,
        ),
    ];

    let (flow_mmr_root, flow_mmr_proof) =
        arkhe_flow::prove_mmr(&statements, 1).expect("prove_mmr via arkhe-verify-core");
    let raw_leaves: Vec<&[u8]> = statements.iter().map(String::as_bytes).collect();
    let canonical_mmr = Mmr::from_raw_leaves(&raw_leaves);
    let canonical_root = canonical_mmr.root();
    let canonical_proof = canonical_mmr
        .generate_proof(1)
        .expect("canonical AKG-MMR-v2 proof");

    assert_eq!(
        flow_mmr_root,
        hex::encode(canonical_root),
        "raiz AKG-MMR-v2 de arkhe-flow deve coincidir byte-a-byte com arkhe-verify-core"
    );
    assert_eq!(
        flow_mmr_proof, canonical_proof,
        "InclusionProof AKG-MMR-v2 de arkhe-flow deve coincidir com arkhe-verify-core"
    );
    arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
        statements[1].as_bytes(),
        &flow_mmr_proof,
        &canonical_root,
    )
    .expect("arkhe-verify-core deve validar prova AKG-MMR-v2 produzida por arkhe-flow");
    arkhe_flow::verify_mmr_proof(&statements[1], &canonical_proof, &flow_mmr_root)
        .expect("arkhe-flow deve validar prova AKG-MMR-v2 produzida por arkhe-verify-core");

    // Fluxo completo de recibo de artefato emitido por arkhe-flow e julgado por arkhe-provenance-mcp.
    let (wire_root, wire_proof) =
        arkhe_flow::prove_merkle(&statements, 1).expect("prove_merkle deve delegar para AKG-MMR-v2");
    assert_eq!(wire_root, hex::encode(canonical_root));
    arkhe_flow::verify_merkle_proof(&statements[1], 1, &wire_proof, &wire_root)
        .expect("verify_merkle_proof deve aceitar prova AKG-MMR-v2 válida");
    assert!(
        arkhe_flow::verify_merkle_proof(&statements[0], 1, &wire_proof, &wire_root).is_err(),
        "verify_merkle_proof deve falhar fechado quando a folha é adulterada"
    );

    let storage_secret = secret_from_seed("storage", [0x62; 32]).expect("storage secret");
    let body = arkhe_flow::artifact_body(
        &artifact_sha,
        &model_sha,
        &data_sha,
        &pipeline_sha,
        1,
        &wire_root,
        &wire_proof,
    )
    .expect("artifact_body AKG-MMR-v2");
    assert_eq!(
        body["merkle_profile"].as_str(),
        Some(arkhe_verify_core::mmr::AKG_MMR_V2_PROFILE_ID)
    );
    let artifact_receipt = sign_body(&storage_secret, &body).expect("sign artifact receipt");
    let verdict = arkhe_provenance_mcp::judge(&VerifyRequest {
        receipt: artifact_receipt,
        trust: fixture.trust.clone(),
        tenant: None,
        expect_purpose: Some(fixture.purpose.clone()),
        subject_sha256: None,
        policy_sha256: None,
        admission_id: None,
        commit_id: None,
        artifact_sha256: Some(artifact_sha),
        model_sha256: Some(model_sha),
        data_sha256: Some(data_sha),
        pipeline_sha256: Some(pipeline_sha),
        plan_sha256: None,
        output_sha256: None,
        action_id: None,
        invariant: None,
        expect_invariant: None,
        expect_invariant_version: None,
        anchor_checkpoint: None,
        anchor_inclusion: None,
        receipt_envelope: None,
        receipt_envelope_mmr_proof: None,
        workload_identity: None,
    });
    assert_eq!(verdict.overall, "PASS", "verdict: {verdict:?}");
    assert_eq!(verdict.components["merkle"], "PASS");

    // 4. Paridade com kernel/usf-contracts e arkhe-verify-core::aid::merkle (RFC 6962).
    assert_eq!(
        arkhe_flow::sha256_hex(b"frente-2a-sha256"),
        usf_contracts::sha256_bytes_hex(b"frente-2a-sha256")
    );
    assert_eq!(
        arkhe_flow::sha256_hex(b"frente-2a-sha256"),
        hex::encode(arkhe_verify_core::hash::sha256(b"frente-2a-sha256"))
    );
    let sample_json = json!({"z": 1, "a": [true, "ok"]});
    assert_eq!(
        arkhe_flow::canonical(&sample_json),
        usf_contracts::canonical_jcs_string(&sample_json).expect("USF-CANON-1 JCS")
    );
    let rfc_leaf = arkhe_flow::rfc6962_leaf_hash(b"frente-2a-rfc6962");
    assert_eq!(
        rfc_leaf,
        arkhe_verify_core::aid::merkle::leaf_hash(b"frente-2a-rfc6962")
    );
    assert_eq!(
        arkhe_flow::rfc6962_node_hash(&rfc_leaf, &rfc_leaf),
        arkhe_verify_core::aid::merkle::node_hash(&rfc_leaf, &rfc_leaf)
    );

    // 5. Compatibilidade somente-leitura com a fixture congelada `fixtures/gate0/artifact.json`.
    let gate0_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/gate0");
    let gate0_trust: Trust = arkhe_flow::read_json(&gate0_dir.join("trust.json")).unwrap();
    let gate0_artifact: Receipt = arkhe_flow::read_json(&gate0_dir.join("artifact.json")).unwrap();
    let gate0_verdict = arkhe_provenance_mcp::judge(&VerifyRequest {
        receipt: gate0_artifact,
        trust: gate0_trust,
        tenant: None,
        expect_purpose: Some(arkhe_flow::GATE0_PURPOSE.to_string()),
        subject_sha256: None,
        policy_sha256: None,
        admission_id: None,
        commit_id: None,
        artifact_sha256: Some(arkhe_flow::sha256_hex(
            &std::fs::read(gate0_dir.join("artifact.bin")).unwrap(),
        )),
        model_sha256: Some(arkhe_flow::sha256_hex(
            &std::fs::read(gate0_dir.join("model.json")).unwrap(),
        )),
        data_sha256: Some(arkhe_flow::sha256_hex(
            &std::fs::read(gate0_dir.join("data.json")).unwrap(),
        )),
        pipeline_sha256: Some(arkhe_flow::sha256_hex(
            &std::fs::read(gate0_dir.join("pipeline.json")).unwrap(),
        )),
        plan_sha256: None,
        output_sha256: None,
        action_id: None,
        invariant: None,
        expect_invariant: None,
        expect_invariant_version: None,
        anchor_checkpoint: None,
        anchor_inclusion: None,
        receipt_envelope: None,
        receipt_envelope_mmr_proof: None,
        workload_identity: None,
    });
    assert_eq!(gate0_verdict.components["merkle"], "PASS");
    assert_eq!(gate0_verdict.overall, "PASS");

    // 6. Guarda mecânica anti-redefinição: falha se a delegação for removida ou se primitivas
    //    locais de SHA-256 / Merkle voltarem a ser definidas em packaging/core/crates/arkhe-flow.
    let flow_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../arkhe-flow");
    let flow_cargo = std::fs::read_to_string(flow_dir.join("Cargo.toml")).unwrap();
    let flow_lib = std::fs::read_to_string(flow_dir.join("src/lib.rs")).unwrap();
    for required_dep in ["arkhe-core", "usf-contracts", "arkhe-verify-core"] {
        assert!(
            flow_cargo.contains(required_dep),
            "arkhe-flow/Cargo.toml deve importar diretamente `{required_dep}`"
        );
    }
    assert!(
        !flow_cargo.contains("sha2.workspace"),
        "arkhe-flow/Cargo.toml não deve depender diretamente de sha2 após unificação"
    );
    for forbidden_local_impl in [
        "fn labeled_sha(",
        "fn merkle_leaf_node(",
        "fn rfc6962_mth(",
        "fn largest_power_of_two_less_than(",
        "Sha256::new(",
        "Sha256::digest(",
    ] {
        assert!(
            !flow_lib.contains(forbidden_local_impl),
            "arkhe-flow/src/lib.rs não pode redefinir primitiva local `{forbidden_local_impl}`"
        );
    }
}
