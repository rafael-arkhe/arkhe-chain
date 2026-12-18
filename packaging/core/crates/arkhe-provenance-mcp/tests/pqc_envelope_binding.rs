//! Testes de integração adversariais para vinculação fail-closed de `PqcProofEnvelope`
//! a `Trust`, `Receipt`, `AnchorCheckpoint` e `TenantRosters::suite_policy_for`.

use arkhe_flow::{
    admission_body, policy_bytes, secret_from_seed, sha256_hex, sign_body, trust_from_secrets,
    AnchorCheckpoint, Receipt, SolanaPdaCheckpoint, Trust, ANCHOR_CHECKPOINT_SCHEMA,
    SOLANA_CHECKPOINT_PDA_TRANSPORT, SOLANA_CHECKPOINT_PROFILE, SOLANA_MMR_PROFILE_DIGEST_HEX,
};
use arkhe_l10n::Locale;
use arkhe_provenance_mcp::{
    canonical_receipt_cbor, canonical_receipt_digest, judge_with_rosters_localized, router_with,
    AppState, PqcProofEnvelope, TenantRosters, VerifyRequest, TENANT_ROSTERS_SCHEMA,
};
use arkhe_verify_core::mmr::Mmr;
use fips204::traits::{KeyGen, SerDes, Signer};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PQC_CONTEXT: &str = "arkhe-afir-v2";

async fn spawn_test_server(state: AppState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router_with(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("{addr}")
}

async fn post_verify(addr: &str, accept_language: Option<&str>, body: &Value) -> (u16, Value) {
    let payload = serde_json::to_string(body).unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut raw = format!(
        "POST /v1/verify HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(lang) = accept_language {
        raw.push_str(&format!("Accept-Language: {lang}\r\n"));
    }
    raw.push_str("\r\n");
    raw.push_str(&payload);
    stream.write_all(raw.as_bytes()).await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8(resp).unwrap();
    let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json_val: Value =
        serde_json::from_str(body_str.trim()).unwrap_or_else(|_| json!({ "raw": body_str.trim() }));
    (status, json_val)
}

fn fixture_receipt_and_trust(tenant: &str, seed_base: u8) -> (Receipt, Trust, String, String) {
    let flow = secret_from_seed("flow", [seed_base; 32]).unwrap();
    let storage = secret_from_seed("storage", [seed_base + 1; 32]).unwrap();
    let anchor = secret_from_seed("anchor", [seed_base + 2; 32]).unwrap();
    let trust = trust_from_secrets(
        &format!("{tenant}-purpose"),
        &[flow.clone(), storage, anchor],
    )
    .unwrap();
    let subj = sha256_hex(format!("subject-{tenant}").as_bytes());
    let pol = sha256_hex(&policy_bytes());
    let receipt = sign_body(&flow, &admission_body(tenant, "emit", &subj, &pol).unwrap()).unwrap();
    (receipt, trust, subj, pol)
}

fn build_verify_request(
    receipt: Receipt,
    trust: Trust,
    tenant: Option<&str>,
    subj: String,
    pol: String,
    anchor_checkpoint: Option<AnchorCheckpoint>,
    pqc_envelope: Option<PqcProofEnvelope>,
) -> VerifyRequest {
    VerifyRequest {
        expect_purpose: Some(trust.purpose.clone()),
        receipt,
        trust,
        tenant: tenant.map(str::to_string),
        subject_sha256: Some(subj),
        policy_sha256: Some(pol),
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
        anchor_checkpoint,
        anchor_inclusion: None,
        pqc_envelope,
    }
}

fn make_signed_pqc_envelope(
    sk: &fips204::ml_dsa_65::PrivateKey,
    pk_hex: &str,
    msg: &[u8],
    mmr_proof: Option<arkhe_verify_core::mmr::InclusionProof>,
    mmr_leaf_hex: Option<String>,
    mmr_root_hex: Option<String>,
) -> PqcProofEnvelope {
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, PQC_CONTEXT.as_bytes())
        .expect("ml-dsa-65 sign");
    PqcProofEnvelope {
        public_key_hex: pk_hex.to_string(),
        signature_hex: hex::encode(sig),
        context_ascii: PQC_CONTEXT.to_string(),
        message_hex: Some(hex::encode(msg)),
        payload_json: None,
        mmr_proof,
        mmr_leaf_hex,
        mmr_root_hex,
    }
}

#[tokio::test]
async fn judge_rejects_untrusted_mldsa65_pubkey_on_verify() {
    let (receipt, mut trust, subj, pol) = fixture_receipt_and_trust("tenant-pin", 0x40);

    // Legitimate ML-DSA-65 key pinned in Trust.
    let (trusted_pk, _trusted_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0xA1; 32]);
    trust.keys.insert(
        "pqc_mldsa65".to_string(),
        hex::encode(trusted_pk.into_bytes()),
    );

    // Attacker generates their own ML-DSA-65 keypair and signs the real canonical receipt digest.
    let (attacker_pk, attacker_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0xEE; 32]);
    let attacker_pk_hex = hex::encode(attacker_pk.into_bytes());
    let bound_digest = canonical_receipt_digest(&receipt).unwrap();
    let forged_env = make_signed_pqc_envelope(
        &attacker_sk,
        &attacker_pk_hex,
        &bound_digest.0,
        None,
        None,
        None,
    );

    let req = build_verify_request(
        receipt.clone(),
        trust.clone(),
        Some("tenant-pin"),
        subj.clone(),
        pol.clone(),
        None,
        Some(forged_env.clone()),
    );

    // Direct judge check in pt-BR and en-US must fail closed.
    let verdict_pt = judge_with_rosters_localized(&req, None, Locale::PtBr);
    assert_eq!(
        verdict_pt.components.get("pqc_mldsa65").map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(verdict_pt.overall, "FAIL");
    assert!(
        verdict_pt
            .notes
            .iter()
            .any(|n| n.contains("não está autorizada no catálogo de confiança")),
        "expected pt-BR untrusted key note, got: {:?}",
        verdict_pt.notes
    );

    let verdict_en = judge_with_rosters_localized(&req, None, Locale::EnUs);
    assert_eq!(
        verdict_en.components.get("pqc_mldsa65").map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(verdict_en.overall, "FAIL");
    assert!(
        verdict_en
            .notes
            .iter()
            .any(|n| n.contains("not authorized in the trust roster")),
        "expected en-US untrusted key note, got: {:?}",
        verdict_en.notes
    );

    // HTTP POST /v1/verify must also fail closed.
    let addr = spawn_test_server(AppState::default()).await;
    let body = json!({
        "receipt": receipt,
        "trust": trust,
        "expect_purpose": trust.purpose,
        "tenant": "tenant-pin",
        "subject_sha256": subj,
        "policy_sha256": pol,
        "pqc_envelope": forged_env,
    });
    let (status, resp) = post_verify(&addr, Some("en-US"), &body).await;
    assert_eq!(status, 200, "resp={resp}");
    assert_eq!(resp["components"]["pqc_mldsa65"], "FAIL", "resp={resp}");
    assert_eq!(resp["overall"], "FAIL", "resp={resp}");
}

#[tokio::test]
async fn judge_rejects_unbound_pqc_payload_and_forged_mmr_root() {
    let (receipt, mut trust, subj, pol) = fixture_receipt_and_trust("tenant-bind", 0x50);
    let (trusted_pk, trusted_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0xB1; 32]);
    let trusted_pk_hex = hex::encode(trusted_pk.into_bytes());
    trust
        .keys
        .insert("pqc_mldsa65".to_string(), trusted_pk_hex.clone());

    let bound_digest = canonical_receipt_digest(&receipt).unwrap();

    // 1. Valid trusted ML-DSA-65 signature over an UNRELATED payload -> FAIL.
    let unrelated_env = make_signed_pqc_envelope(
        &trusted_sk,
        &trusted_pk_hex,
        b"arbitrary-unrelated-attacker-message",
        None,
        None,
        None,
    );
    let req_unrelated = build_verify_request(
        receipt.clone(),
        trust.clone(),
        Some("tenant-bind"),
        subj.clone(),
        pol.clone(),
        None,
        Some(unrelated_env),
    );
    let v_unrelated = judge_with_rosters_localized(&req_unrelated, None, Locale::PtBr);
    assert_eq!(
        v_unrelated
            .components
            .get("pqc_mldsa65")
            .map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(v_unrelated.overall, "FAIL");
    assert!(
        v_unrelated
            .notes
            .iter()
            .any(|n| n.contains("não corresponde ao digest canônico")),
        "expected pt-BR payload mismatch note, got: {:?}",
        v_unrelated.notes
    );

    // Build a forged 1-leaf MMR proof over the bound digest.
    let mut forged_mmr = Mmr::new();
    let forged_idx = forged_mmr.append(bound_digest.0);
    let forged_proof = forged_mmr.generate_proof(forged_idx as usize).unwrap();
    let forged_root_hex = hex::encode(forged_mmr.root());

    let env_with_forged_mmr = make_signed_pqc_envelope(
        &trusted_sk,
        &trusted_pk_hex,
        &bound_digest.0,
        Some(forged_proof),
        Some(hex::encode(bound_digest.0)),
        Some(forged_root_hex),
    );

    // 2. MMR proof supplied WITHOUT AnchorCheckpoint -> FAIL closed.
    let req_no_cp = build_verify_request(
        receipt.clone(),
        trust.clone(),
        Some("tenant-bind"),
        subj.clone(),
        pol.clone(),
        None,
        Some(env_with_forged_mmr.clone()),
    );
    let v_no_cp = judge_with_rosters_localized(&req_no_cp, None, Locale::EnUs);
    assert_eq!(
        v_no_cp.components.get("pqc_mldsa65").map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(v_no_cp.overall, "FAIL");
    assert!(
        v_no_cp
            .notes
            .iter()
            .any(|n| n.contains("requires a trusted anchor_checkpoint")),
        "expected en-US missing checkpoint note, got: {:?}",
        v_no_cp.notes
    );

    // 3. Forged 1-leaf MMR root does not match trusted AnchorCheckpoint -> FAIL closed.
    let mut real_mmr = Mmr::new();
    real_mmr.append_bytes(b"other-leaf-0");
    let real_idx = real_mmr.append(bound_digest.0);
    let real_proof = real_mmr.generate_proof(real_idx as usize).unwrap();
    let real_root_hex = hex::encode(real_mmr.root());

    let trusted_cp = AnchorCheckpoint {
        schema: ANCHOR_CHECKPOINT_SCHEMA.to_string(),
        transport: SOLANA_CHECKPOINT_PDA_TRANSPORT.to_string(),
        origin: "solana:devnet:arkhe-log".to_string(),
        tree_size: real_proof.total_leaves,
        root_sha256: real_root_hex.clone(),
        log_public_key_hex: None,
        checkpoint_signature: None,
        solana_checkpoint: Some(SolanaPdaCheckpoint {
            profile: SOLANA_CHECKPOINT_PROFILE.to_string(),
            log_id: "arkhe-log".to_string(),
            mmr_profile_digest: SOLANA_MMR_PROFILE_DIGEST_HEX.to_string(),
            root_hex: real_root_hex.clone(),
            leaf_count: real_proof.total_leaves as u32,
            issued_at: "2026-12-18T00:00:00Z".to_string(),
        }),
    };

    let req_forged_root = build_verify_request(
        receipt.clone(),
        trust.clone(),
        Some("tenant-bind"),
        subj.clone(),
        pol.clone(),
        Some(trusted_cp.clone()),
        Some(env_with_forged_mmr),
    );
    let v_forged_root = judge_with_rosters_localized(&req_forged_root, None, Locale::PtBr);
    assert_eq!(
        v_forged_root
            .components
            .get("pqc_mldsa65")
            .map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(v_forged_root.overall, "FAIL");

    // 4. MMR proof with matching root/tree_size but UNBOUND mmr_leaf_hex -> FAIL closed.
    let wrong_leaf = [0x99u8; 32];
    let mut wrong_leaf_mmr = Mmr::new();
    wrong_leaf_mmr.append_bytes(b"other-leaf-0");
    let wrong_idx = wrong_leaf_mmr.append(wrong_leaf);
    let wrong_proof = wrong_leaf_mmr.generate_proof(wrong_idx as usize).unwrap();
    let wrong_root_hex = hex::encode(wrong_leaf_mmr.root());
    let wrong_cp = AnchorCheckpoint {
        schema: ANCHOR_CHECKPOINT_SCHEMA.to_string(),
        transport: "akg-mmr-v2".to_string(),
        origin: "arkhe:test".to_string(),
        tree_size: wrong_proof.total_leaves,
        root_sha256: wrong_root_hex.clone(),
        log_public_key_hex: None,
        checkpoint_signature: None,
        solana_checkpoint: None,
    };
    let env_wrong_leaf = make_signed_pqc_envelope(
        &trusted_sk,
        &trusted_pk_hex,
        &bound_digest.0,
        Some(wrong_proof),
        Some(hex::encode(wrong_leaf)),
        Some(wrong_root_hex),
    );
    let req_wrong_leaf = build_verify_request(
        receipt.clone(),
        trust.clone(),
        Some("tenant-bind"),
        subj.clone(),
        pol.clone(),
        Some(wrong_cp),
        Some(env_wrong_leaf),
    );
    let v_wrong_leaf = judge_with_rosters_localized(&req_wrong_leaf, None, Locale::EnUs);
    assert_eq!(
        v_wrong_leaf
            .components
            .get("pqc_mldsa65")
            .map(String::as_str),
        Some("FAIL")
    );
    assert_eq!(v_wrong_leaf.overall, "FAIL");
    assert!(
        v_wrong_leaf
            .notes
            .iter()
            .any(|n| n.contains("does not match the bound canonical receipt digest")),
        "expected en-US leaf mismatch note, got: {:?}",
        v_wrong_leaf.notes
    );

    // 5. Valid bound AKG-CBOR-v1 payload + matching MMR leaf + matching Solana AnchorCheckpoint -> PASS.
    let receipt_cbor = canonical_receipt_cbor(&receipt).unwrap();
    let valid_env = make_signed_pqc_envelope(
        &trusted_sk,
        &trusted_pk_hex,
        &receipt_cbor,
        Some(real_proof),
        Some(hex::encode(bound_digest.0)),
        Some(real_root_hex),
    );
    let req_valid = build_verify_request(
        receipt,
        trust,
        Some("tenant-bind"),
        subj,
        pol,
        Some(trusted_cp),
        Some(valid_env),
    );
    let v_valid = judge_with_rosters_localized(&req_valid, None, Locale::PtBr);
    assert_eq!(
        v_valid.components.get("pqc_mldsa65").map(String::as_str),
        Some("PASS"),
        "notes={:?}",
        v_valid.notes
    );
    assert_eq!(v_valid.overall, "PASS", "notes={:?}", v_valid.notes);
}

#[tokio::test]
async fn verify_http_enforces_mldsa65_only_suite_policy_per_tenant() {
    let (strict_receipt, mut strict_trust, strict_subj, strict_pol) =
        fixture_receipt_and_trust("tenant-strict", 0x60);
    let (legacy_receipt, legacy_trust, legacy_subj, legacy_pol) =
        fixture_receipt_and_trust("tenant-legacy", 0x70);

    let (strict_pk, strict_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0xC1; 32]);
    let strict_pk_hex = hex::encode(strict_pk.into_bytes());
    strict_trust
        .keys
        .insert("pqc_mldsa65".to_string(), strict_pk_hex.clone());

    let mut tenants = BTreeMap::new();
    tenants.insert("tenant-strict".to_string(), vec![strict_trust.clone()]);
    tenants.insert("tenant-legacy".to_string(), vec![legacy_trust.clone()]);

    let rosters = TenantRosters {
        schema: TENANT_ROSTERS_SCHEMA.to_string(),
        tenants,
        ed25519_legacy_tenants: BTreeSet::from(["tenant-legacy".to_string()]),
    };

    let state = AppState {
        tenant_rosters: Some(rosters),
        ..AppState::default()
    };
    let addr = spawn_test_server(state).await;

    // 1. Strict tenant WITHOUT pqc_envelope -> FAIL closed on POST /v1/verify (pt-BR and en-US).
    let strict_legacy_only = json!({
        "receipt": strict_receipt,
        "trust": strict_trust,
        "expect_purpose": strict_trust.purpose,
        "tenant": "tenant-strict",
        "subject_sha256": strict_subj,
        "policy_sha256": strict_pol,
    });
    let (status_pt, resp_pt) = post_verify(&addr, Some("pt-BR"), &strict_legacy_only).await;
    assert_eq!(status_pt, 200, "resp={resp_pt}");
    assert_eq!(
        resp_pt["components"]["pqc_mldsa65"], "FAIL",
        "resp={resp_pt}"
    );
    assert_eq!(resp_pt["overall"], "FAIL", "resp={resp_pt}");
    assert!(
        resp_pt["notes"].as_array().unwrap().iter().any(|n| n
            .as_str()
            .unwrap_or("")
            .contains("exige envelope PQC ML-DSA-65")),
        "expected pt-BR suite policy note, got: {resp_pt}"
    );

    let (status_en, resp_en) = post_verify(&addr, Some("en-US"), &strict_legacy_only).await;
    assert_eq!(status_en, 200, "resp={resp_en}");
    assert_eq!(
        resp_en["components"]["pqc_mldsa65"], "FAIL",
        "resp={resp_en}"
    );
    assert_eq!(resp_en["overall"], "FAIL", "resp={resp_en}");
    assert!(
        resp_en["notes"].as_array().unwrap().iter().any(|n| n
            .as_str()
            .unwrap_or("")
            .contains("requires a verified ML-DSA-65 PQC envelope")),
        "expected en-US suite policy note, got: {resp_en}"
    );

    // 2. Allowlisted legacy tenant WITHOUT pqc_envelope -> PASS.
    let legacy_req = json!({
        "receipt": legacy_receipt,
        "trust": legacy_trust,
        "expect_purpose": legacy_trust.purpose,
        "tenant": "tenant-legacy",
        "subject_sha256": legacy_subj,
        "policy_sha256": legacy_pol,
    });
    let (status_legacy, resp_legacy) = post_verify(&addr, Some("pt-BR"), &legacy_req).await;
    assert_eq!(status_legacy, 200, "resp={resp_legacy}");
    assert_eq!(resp_legacy["overall"], "PASS", "resp={resp_legacy}");

    // 3. Strict tenant WITH valid bound pqc_envelope -> PASS with pqc_mldsa65=PASS.
    let strict_digest = canonical_receipt_digest(&strict_receipt).unwrap();
    let valid_strict_env = make_signed_pqc_envelope(
        &strict_sk,
        &strict_pk_hex,
        &strict_digest.0,
        None,
        None,
        None,
    );
    let strict_with_pqc = json!({
        "receipt": strict_receipt,
        "trust": strict_trust,
        "expect_purpose": strict_trust.purpose,
        "tenant": "tenant-strict",
        "subject_sha256": strict_subj,
        "policy_sha256": strict_pol,
        "pqc_envelope": valid_strict_env,
    });
    let (status_ok, resp_ok) = post_verify(&addr, Some("pt-BR"), &strict_with_pqc).await;
    assert_eq!(status_ok, 200, "resp={resp_ok}");
    assert_eq!(
        resp_ok["components"]["pqc_mldsa65"], "PASS",
        "resp={resp_ok}"
    );
    assert_eq!(resp_ok["overall"], "PASS", "resp={resp_ok}");
}
