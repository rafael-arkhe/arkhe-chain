//! Testes consumidores de integração CLI para `arkhe-provenance-mcp verify-zkagent`.
//!
//! Valida a execução real do binário offline contra `trust.json` e provas
//! `AKG-MMR-v2` do kit de auditoria, garantindo fechamento *fail-closed* em
//! divergências de raiz MMR, provas adulteradas, chaves não confiáveis e
//! adulteração de recibos com envelope PQC.

use arkhe_flow::{
    admission_body, policy_bytes, secret_from_seed, sha256_hex, sign_body, trust_from_secrets,
    write_json, AnchorCheckpoint, Receipt, SolanaPdaCheckpoint, Trust, ANCHOR_CHECKPOINT_SCHEMA,
    GATE0_ANCHOR_SEED, GATE0_FLOW_SEED, GATE0_PURPOSE, GATE0_STORAGE_SEED, GATE0_SUBJECT,
    SOLANA_CHECKPOINT_PDA_TRANSPORT, SOLANA_CHECKPOINT_PROFILE, SOLANA_MMR_PROFILE_DIGEST_HEX,
};
use arkhe_provenance_mcp::{
    canonical_receipt_payload_digest, Fips204Context, MmrProofRef, OperatorSigningSeed,
    ReceiptEnvelope, TenantRosters, ZkAgentBundle, MAX_SIGNING_SEED_BYTES,
    MAX_TENANT_ROSTERS_BYTES, TENANT_ROSTERS_SCHEMA, ZKAGENT_BUNDLE_SCHEMA,
    ZKAGENT_ENVELOPE_MAX_BYTES, ZKAGENT_ENVELOPE_SCHEMA, ZKAGENT_MAGIC,
};
use arkhe_verify_core::afir::{AfirV2Receipt, AFIR_RECEIPT_VERSION, AFIR_V2_FIPS204_CONTEXT};
use arkhe_verify_core::mmr::{InclusionProof, Mmr};
use arkhe_verify_core::zkagent::{
    encode_zkagent_bytes, AgentExecutionMetadata, AgentIoCommitments, SnarkScheme, ZkAgentPackager,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio do sistema")
        .as_nanos();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-verify-zkagent-{label}-{}-{stamp}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir
}

struct ZkAgentTestFixture {
    dir: PathBuf,
    bundle_path: PathBuf,
    trust_path: PathBuf,
    subject_path: PathBuf,
    policy_path: PathBuf,
    mmr_proof_path: PathBuf,
    checkpoint_path: PathBuf,
    bundle: ZkAgentBundle,
    mmr_root_hex: String,
    mmr_proof: InclusionProof,
    receipt: Receipt,
    trust: Trust,
    mldsa_sk: arkhe_pqc_core::MlDsa65PrivateKey,
}

impl Drop for ZkAgentTestFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn build_fixture(label: &str) -> ZkAgentTestFixture {
    let dir = unique_temp_dir(label);
    let flow = secret_from_seed("flow", GATE0_FLOW_SEED).expect("flow secret");
    let storage = secret_from_seed("storage", GATE0_STORAGE_SEED).expect("storage secret");
    let anchor = secret_from_seed("anchor", GATE0_ANCHOR_SEED).expect("anchor secret");
    let mut trust =
        trust_from_secrets(GATE0_PURPOSE, &[flow.clone(), storage, anchor]).expect("trust roster");
    let (mldsa_pk, mldsa_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
    trust.keys.insert(
        "flow:ml-dsa-65".to_string(),
        hex::encode(mldsa_pk.to_bytes()),
    );

    let policy = policy_bytes();
    let subject_sha256 = sha256_hex(GATE0_SUBJECT);
    let policy_sha256 = sha256_hex(&policy);
    let receipt = sign_body(
        &flow,
        &admission_body("gate0", "record", &subject_sha256, &policy_sha256)
            .expect("admission body"),
    )
    .expect("assinar recibo");

    let payload_digest = canonical_receipt_payload_digest(&receipt);
    let mut mmr = Mmr::new();
    mmr.append([0xAAu8; 32]);
    let leaf_index = mmr.append(payload_digest);
    mmr.append([0xBBu8; 32]);
    let root = mmr.root();
    let mmr_root_hex = hex::encode(root);
    let mmr_proof = mmr
        .generate_proof(leaf_index as usize)
        .expect("gerar prova AKG-MMR-v2");

    let bundle = ZkAgentBundle {
        schema: ZKAGENT_BUNDLE_SCHEMA.to_string(),
        agent_id: "arkhe.agent.gate0-auditor".to_string(),
        receipt: receipt.clone(),
        receipt_envelope: None,
        mmr_root_hex: mmr_root_hex.clone(),
        mmr_proof: Some(mmr_proof.clone()),
        workload_identity: None,
    };

    let checkpoint = AnchorCheckpoint {
        schema: ANCHOR_CHECKPOINT_SCHEMA.to_string(),
        transport: SOLANA_CHECKPOINT_PDA_TRANSPORT.to_string(),
        origin: "solana:devnet".to_string(),
        tree_size: mmr_proof.total_leaves,
        root_sha256: mmr_root_hex.clone(),
        log_public_key_hex: None,
        checkpoint_signature: None,
        solana_checkpoint: Some(SolanaPdaCheckpoint {
            profile: SOLANA_CHECKPOINT_PROFILE.to_string(),
            log_id: "gate0-audit-kit".to_string(),
            mmr_profile_digest: SOLANA_MMR_PROFILE_DIGEST_HEX.to_string(),
            root_hex: mmr_root_hex.clone(),
            leaf_count: mmr_proof.total_leaves as u32,
            issued_at: "2026-12-23T00:00:00Z".to_string(),
        }),
    };

    let bundle_path = dir.join("agent.zkagent");
    let trust_path = dir.join("trust.json");
    let subject_path = dir.join("subject.bin");
    let policy_path = dir.join("policy.json");
    let mmr_proof_path = dir.join("mmr_proof.json");
    let checkpoint_path = dir.join("anchor_checkpoint.json");

    write_json(&bundle_path, &bundle).expect("gravar .zkagent");
    write_json(&trust_path, &trust).expect("gravar trust.json");
    std::fs::write(&subject_path, GATE0_SUBJECT).expect("gravar subject.bin");
    std::fs::write(&policy_path, &policy).expect("gravar policy.json");
    write_json(&mmr_proof_path, &mmr_proof).expect("gravar mmr_proof.json");
    write_json(&checkpoint_path, &checkpoint).expect("gravar checkpoint.json");

    ZkAgentTestFixture {
        dir,
        bundle_path,
        trust_path,
        subject_path,
        policy_path,
        mmr_proof_path,
        checkpoint_path,
        bundle,
        mmr_root_hex,
        mmr_proof,
        receipt,
        trust,
        mldsa_sk,
    }
}

fn run_verify_zkagent(args: &[&str]) -> (i32, Value, String) {
    let bin = env!("CARGO_BIN_EXE_arkhe-provenance-mcp");
    let output = Command::new(bin)
        .arg("verify-zkagent")
        .args(args)
        .output()
        .expect("executar binário arkhe-provenance-mcp verify-zkagent");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let verdict: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "stdout não é JSON válido ({err}); exit={code}, stdout={stdout:?}, stderr={stderr:?}"
        )
    });
    (code, verdict, stderr)
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("caminho UTF-8 válido")
}

#[test]
fn cli_verify_zkagent_accepts_valid_bundle_with_trust_and_mmr() {
    let fx = build_fixture("valid");
    let (code, verdict, _stderr) = run_verify_zkagent(&[
        "--bundle",
        path_str(&fx.bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--expect-mmr-root",
        &fx.mmr_root_hex,
        "--mmr-proof",
        path_str(&fx.mmr_proof_path),
        "--anchor-checkpoint",
        path_str(&fx.checkpoint_path),
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);

    assert_eq!(code, 0, "veredito esperado PASS: {verdict}");
    assert_eq!(verdict["overall"], "PASS");
    assert_eq!(verdict["components"]["zkagent_schema"], "PASS");
    assert_eq!(verdict["components"]["mmr"], "PASS");
    assert_eq!(verdict["components"]["signature"], "PASS");
    assert_eq!(verdict["components"]["signer"], "PASS");
    assert_eq!(verdict["components"]["purpose"], "PASS");
    assert_eq!(verdict["components"]["subject"], "PASS");
    assert_eq!(verdict["components"]["policy"], "PASS");
}

#[test]
fn cli_verify_zkagent_rejects_mmr_mismatch() {
    let fx = build_fixture("mmr-mismatch");

    // 1. Raiz MMR fixada pelo auditor (--expect-mmr-root) diverge da raiz do .zkagent.
    let wrong_root_hex = hex::encode([0x99u8; 32]);
    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&fx.bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--expect-mmr-root",
        &wrong_root_hex,
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(
        code, 1,
        "divergência de expect-mmr-root deve falhar: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["mmr"], "FAIL");

    // 2. Prova de inclusão AKG-MMR-v2 adulterada dentro do pacote .zkagent.
    let mut tampered_bundle = fx.bundle.clone();
    let tampered_proof = tampered_bundle
        .mmr_proof
        .as_mut()
        .expect("prova MMR embarcada");
    tampered_proof.hashes[0][0] ^= 0xFF;
    let tampered_path = fx.dir.join("tampered-proof.zkagent");
    write_json(&tampered_path, &tampered_bundle).expect("gravar .zkagent adulterado");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&tampered_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(code, 1, "prova MMR adulterada deve falhar: {verdict}");
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["mmr"], "FAIL");

    // 3. Divergência entre anchor_checkpoint do kit de auditoria e raiz MMR do .zkagent.
    let wrong_checkpoint = AnchorCheckpoint {
        schema: ANCHOR_CHECKPOINT_SCHEMA.to_string(),
        transport: SOLANA_CHECKPOINT_PDA_TRANSPORT.to_string(),
        origin: "solana:devnet".to_string(),
        tree_size: fx.mmr_proof.total_leaves,
        root_sha256: wrong_root_hex.clone(),
        log_public_key_hex: None,
        checkpoint_signature: None,
        solana_checkpoint: Some(SolanaPdaCheckpoint {
            profile: SOLANA_CHECKPOINT_PROFILE.to_string(),
            log_id: "gate0-audit-kit".to_string(),
            mmr_profile_digest: SOLANA_MMR_PROFILE_DIGEST_HEX.to_string(),
            root_hex: wrong_root_hex,
            leaf_count: fx.mmr_proof.total_leaves as u32,
            issued_at: "2026-12-23T00:00:00Z".to_string(),
        }),
    };
    let wrong_cp_path = fx.dir.join("wrong_checkpoint.json");
    write_json(&wrong_cp_path, &wrong_checkpoint).expect("gravar checkpoint divergente");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&fx.bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--anchor-checkpoint",
        path_str(&wrong_cp_path),
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(code, 1, "checkpoint MMR divergente deve falhar: {verdict}");
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["mmr"], "FAIL");
}

#[test]
fn cli_verify_zkagent_rejects_untrusted_signer_and_purpose_mismatch() {
    let fx = build_fixture("trust-mismatch");

    // 1. Propósito divergente em --expect-purpose -> FAIL.
    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&fx.bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        "producao-divergente",
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(code, 1, "propósito divergente deve falhar: {verdict}");
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["purpose"], "FAIL");

    // 2. trust.json com chave pública de outro emissor -> FAIL em signer.
    let attacker_flow = secret_from_seed("flow", [0xEEu8; 32]).expect("attacker flow");
    let attacker_storage = secret_from_seed("storage", [0xEDu8; 32]).expect("attacker storage");
    let attacker_anchor = secret_from_seed("anchor", [0xECu8; 32]).expect("attacker anchor");
    let untrusted = trust_from_secrets(
        GATE0_PURPOSE,
        &[attacker_flow, attacker_storage, attacker_anchor],
    )
    .expect("untrusted roster");
    let untrusted_path = fx.dir.join("untrusted.json");
    write_json(&untrusted_path, &untrusted).expect("gravar trust divergente");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&fx.bundle_path),
        "--trust",
        path_str(&untrusted_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(
        code, 1,
        "assinante fora do trust.json deve falhar: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["signer"], "FAIL");
}

#[test]
fn cli_verify_zkagent_verifies_pqc_envelope_and_rejects_tampered_receipt() {
    let fx = build_fixture("pqc-envelope");
    let payload_digest = canonical_receipt_payload_digest(&fx.receipt);
    let root_bytes: [u8; 32] = hex::decode(&fx.mmr_root_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let mmr_ref = MmrProofRef {
        root: root_bytes,
        leaf_index: fx.mmr_proof.leaf_index,
        total_leaves: fx.mmr_proof.total_leaves,
    };
    let mut env = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        Some(mmr_ref),
        Vec::new(),
    );
    let digest = env.canonical_digest();
    env.signature = fx
        .mldsa_sk
        .sign_deterministic(&digest, env.context.as_bytes())
        .expect("assinar envelope ML-DSA-65")
        .to_vec();

    let mut pqc_bundle = fx.bundle.clone();
    pqc_bundle.receipt_envelope = Some(env);
    let pqc_bundle_path = fx.dir.join("pqc.zkagent");
    write_json(&pqc_bundle_path, &pqc_bundle).expect("gravar pqc.zkagent");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&pqc_bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--anchor-checkpoint",
        path_str(&fx.checkpoint_path),
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(
        code, 0,
        "pacote .zkagent com ML-DSA-65 deve passar: {verdict}"
    );
    assert_eq!(verdict["overall"], "PASS");
    assert_eq!(verdict["components"]["mmr"], "PASS");
    assert_eq!(verdict["components"]["receipt_envelope"], "PASS");

    // Se o envelope PQC estiver vinculado a um recibo diferente, deve falhar em MMR e envelope.
    let mut tampered = pqc_bundle;
    tampered.receipt.id = hex::encode([0x11u8; 32]);
    let tampered_path = fx.dir.join("pqc-tampered.zkagent");
    write_json(&tampered_path, &tampered).expect("gravar pqc-tampered.zkagent");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&tampered_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--anchor-checkpoint",
        path_str(&fx.checkpoint_path),
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(code, 1, "recibo adulterado deve falhar: {verdict}");
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["mmr"], "FAIL");
    assert_eq!(verdict["components"]["receipt_envelope"], "FAIL");
    let _ = &fx.trust;
}

#[test]
fn cli_verify_zkagent_dispatches_canonical_wire_fixture_via_verify_core() {
    assert_eq!(ZKAGENT_ENVELOPE_SCHEMA, "arkhe-zkagent/v1");
    assert_eq!(ZKAGENT_BUNDLE_SCHEMA, "arkhe-zkagent-bundle/v1");

    let fx = build_fixture("canonical-wire-fixture");
    let golden_json =
        include_str!("../../../../../python/arkhe-attestation/tests/fixtures/zkagent_wire_v1.json")
            .trim();
    let mut golden_wire = ZKAGENT_MAGIC.to_vec();
    golden_wire.extend_from_slice(golden_json.as_bytes());
    let wire_path = fx.dir.join("golden_wire_v1.zkagent");
    std::fs::write(&wire_path, &golden_wire).expect("gravar fixture canônico wire");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&wire_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);

    assert_eq!(
        code, 1,
        "fixture wire sintético deve falhar fechado em AFiR/MMR/SNARK: {verdict}"
    );
    assert_eq!(verdict["kind"], "zkagent-wire");
    assert_eq!(verdict["receipt_id"], hex::encode([0x77u8; 32]));
    assert_eq!(verdict["components"]["zkagent_schema"], "PASS");
    assert_eq!(verdict["components"]["purpose"], "PASS");
    assert_eq!(verdict["components"]["zkagent_statement"], "PASS");
    assert_eq!(verdict["components"]["afir_signature"], "FAIL");
    assert_eq!(verdict["components"]["mmr"], "FAIL");
    assert_eq!(verdict["components"]["snark"], "FAIL");
    assert_eq!(verdict["overall"], "FAIL");
}

#[test]
fn cli_verify_zkagent_verifies_signed_canonical_wire_afir_and_mmr_with_fail_closed_snark() {
    let fx = build_fixture("signed-canonical-wire");
    let (mldsa_pk, mldsa_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);

    let mut afir_receipt = AfirV2Receipt {
        version: AFIR_RECEIPT_VERSION,
        session_id: "sess-cli-wire-001".to_string(),
        sequence_number: 1,
        timestamp: 1_800_000_123,
        nonce: [0x5Au8; 16],
        model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
            .to_string(),
        input_digest: [0x33u8; 32],
        output_digest: [0x44u8; 32],
        inference_root: [0x99u8; 32],
        signer_public_key: mldsa_pk.to_bytes().to_vec(),
        signature: Vec::new(),
    };
    let signing_payload = afir_receipt
        .compute_signing_payload()
        .expect("payload de assinatura AFiR v2");
    afir_receipt.signature = mldsa_sk
        .sign_deterministic(&signing_payload, AFIR_V2_FIPS204_CONTEXT)
        .expect("assinar AFiR v2 em ML-DSA-65")
        .to_vec();

    let metadata = AgentExecutionMetadata {
        agent_id: "arkhe.agent.canonical-wire".to_string(),
        session_id: afir_receipt.session_id.clone(),
        sequence_number: afir_receipt.sequence_number,
        model_weights_cid: afir_receipt.model_weights_cid.clone(),
        executed_at_unix_secs: afir_receipt.timestamp,
        policy_digest: [0x11u8; 32],
        trace_digest: [0x22u8; 32],
    };
    let io_commitments = AgentIoCommitments {
        input_digest: afir_receipt.input_digest,
        output_digest: afir_receipt.output_digest,
        state_before_digest: [0x55u8; 32],
        state_after_digest: [0x66u8; 32],
    };
    let mut mmr = Mmr::new();
    mmr.append([0x10u8; 32]);
    let pkg = ZkAgentPackager::package_with_mmr(
        metadata,
        io_commitments,
        afir_receipt,
        &mut mmr,
        SnarkScheme::Bn254Groth16,
        "vk:bn254:groth16:agent-exec:v1".to_string(),
        [0xAAu8; 32],
        vec![0xDE, 0xAD, 0xBE, 0xEF],
    )
    .expect("empacotar ZkAgentPackage canônico");

    let wire_bytes = encode_zkagent_bytes(&pkg).expect("codificar wire canônico");
    let wire_path = fx.dir.join("signed_wire.zkagent");
    let mmr_root_hex = hex::encode(pkg.afir_mmr.mmr_root);
    let proof_path = fx.dir.join("signed_wire_mmr_proof.json");
    std::fs::write(&wire_path, &wire_bytes).expect("gravar wire assinado");
    write_json(&proof_path, &pkg.afir_mmr.mmr_inclusion_proof).expect("gravar prova MMR");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&wire_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--expect-mmr-root",
        &mmr_root_hex,
        "--mmr-proof",
        path_str(&proof_path),
    ]);

    assert_eq!(
        code, 1,
        "sem backend SNARK configurado, o veredito deve permanecer fail-closed: {verdict}"
    );
    assert_eq!(verdict["kind"], "zkagent-wire");
    assert_eq!(verdict["receipt_id"], hex::encode(pkg.afir_mmr.receipt_id));
    assert_eq!(verdict["components"]["zkagent_schema"], "PASS");
    assert_eq!(verdict["components"]["purpose"], "PASS");
    assert_eq!(verdict["components"]["zkagent_statement"], "PASS");
    assert_eq!(verdict["components"]["afir_signature"], "PASS");
    assert_eq!(verdict["components"]["mmr"], "PASS");
    assert_eq!(verdict["components"]["snark"], "FAIL");
    assert_eq!(verdict["overall"], "FAIL");
}

#[test]
fn cli_verify_zkagent_rejects_mixed_schema_payloads_fail_closed() {
    let fx = build_fixture("mixed-schemas");
    let golden_json =
        include_str!("../../../../../python/arkhe-attestation/tests/fixtures/zkagent_wire_v1.json")
            .trim();

    // 1. Bundle interno (7 chaves) declarando o schema colidente antigo `"arkhe-zkagent/v1"` (JSON puro).
    let mut legacy_bundle = fx.bundle.clone();
    legacy_bundle.schema = ZKAGENT_ENVELOPE_SCHEMA.to_string();
    let legacy_bundle_path = fx.dir.join("bundle_with_wire_schema.json");
    write_json(&legacy_bundle_path, &legacy_bundle).expect("gravar bundle com schema colidente");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&legacy_bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "bundle interno com schema wire deve falhar: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 2. Bundle interno (7 chaves) enquadrado com o prefixo mágico `ARKHE:ZKAGENT:v1`.
    let mut magic_bundle = ZKAGENT_MAGIC.to_vec();
    magic_bundle.extend_from_slice(&serde_json::to_vec(&legacy_bundle).expect("serializar bundle"));
    let magic_bundle_path = fx.dir.join("magic_with_bundle_fields.zkagent");
    std::fs::write(&magic_bundle_path, &magic_bundle).expect("gravar bundle com magic");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&magic_bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "bundle interno enquadrado com magic wire deve falhar: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 3. Payload wire canônico (6 chaves) com `"schema": "arkhe-zkagent-bundle/v1"` em JSON puro.
    let mut wire_as_bundle: Value =
        serde_json::from_str(golden_json).expect("parse golden wire JSON");
    wire_as_bundle["schema"] = Value::String(ZKAGENT_BUNDLE_SCHEMA.to_string());
    let wire_as_bundle_path = fx.dir.join("wire_with_bundle_schema.json");
    std::fs::write(
        &wire_as_bundle_path,
        serde_json::to_vec(&wire_as_bundle).expect("serializar wire com schema de bundle"),
    )
    .expect("gravar wire com schema de bundle");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&wire_as_bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "payload wire com schema de bundle interno deve falhar: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 4. Payload wire canônico (6 chaves) com prefixo mágico mas `"schema": "arkhe-zkagent-bundle/v1"`.
    let mut magic_wire_wrong_schema = ZKAGENT_MAGIC.to_vec();
    magic_wire_wrong_schema
        .extend_from_slice(&serde_json::to_vec(&wire_as_bundle).expect("serializar"));
    let magic_wire_wrong_schema_path = fx.dir.join("magic_wire_bundle_schema.zkagent");
    std::fs::write(&magic_wire_wrong_schema_path, &magic_wire_wrong_schema)
        .expect("gravar wire com magic e schema de bundle");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&magic_wire_wrong_schema_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "wire com magic e schema de bundle deve falhar: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 5. Payload wire canônico com campo extra de `ZkAgentBundle` injetado (`mmr_root_hex`).
    let mut wire_with_extra: Value =
        serde_json::from_str(golden_json).expect("parse golden wire JSON");
    wire_with_extra
        .as_object_mut()
        .expect("objeto JSON")
        .insert(
            "mmr_root_hex".to_string(),
            Value::String(fx.mmr_root_hex.clone()),
        );
    let mut magic_wire_extra = ZKAGENT_MAGIC.to_vec();
    magic_wire_extra.extend_from_slice(&serde_json::to_vec(&wire_with_extra).expect("serializar"));
    let magic_wire_extra_path = fx.dir.join("wire_with_bundle_extra_field.zkagent");
    std::fs::write(&magic_wire_extra_path, &magic_wire_extra).expect("gravar wire com campo extra");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&magic_wire_extra_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "wire com campo extra de bundle deve ser rejeitado por deny_unknown_fields: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 6. Fixture wire canônico em JSON puro sem prefixo mágico `ARKHE:ZKAGENT:v1`.
    let unframed_wire_path = fx.dir.join("unframed_wire_v1.json");
    std::fs::write(&unframed_wire_path, golden_json).expect("gravar wire sem magic");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&unframed_wire_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "wire arkhe-zkagent/v1 sem prefixo mágico ARKHE:ZKAGENT:v1 deve falhar fechado: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 7. Campo extra desconhecido aninhado em `afir_mmr.afir_receipt` (F0.1).
    let mut wire_extra_afir: Value =
        serde_json::from_str(golden_json).expect("parse golden wire JSON");
    wire_extra_afir["afir_mmr"]["afir_receipt"]
        .as_object_mut()
        .expect("objeto afir_receipt")
        .insert("campo_extra_afir_f01".to_string(), Value::Bool(true));
    let mut magic_wire_extra_afir = ZKAGENT_MAGIC.to_vec();
    magic_wire_extra_afir
        .extend_from_slice(&serde_json::to_vec(&wire_extra_afir).expect("serializar"));
    let magic_wire_extra_afir_path = fx.dir.join("wire_with_extra_afir_field.zkagent");
    std::fs::write(&magic_wire_extra_afir_path, &magic_wire_extra_afir)
        .expect("gravar wire com campo extra em afir_receipt");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&magic_wire_extra_afir_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "wire com campo extra em afir_mmr.afir_receipt deve ser rejeitado por deny_unknown_fields: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 8. Campo extra desconhecido aninhado em `afir_mmr.mmr_inclusion_proof` (F0.1).
    let mut wire_extra_mmr: Value =
        serde_json::from_str(golden_json).expect("parse golden wire JSON");
    wire_extra_mmr["afir_mmr"]["mmr_inclusion_proof"]
        .as_object_mut()
        .expect("objeto mmr_inclusion_proof")
        .insert("campo_extra_mmr_f01".to_string(), Value::Bool(true));
    let mut magic_wire_extra_mmr = ZKAGENT_MAGIC.to_vec();
    magic_wire_extra_mmr
        .extend_from_slice(&serde_json::to_vec(&wire_extra_mmr).expect("serializar"));
    let magic_wire_extra_mmr_path = fx.dir.join("wire_with_extra_mmr_field.zkagent");
    std::fs::write(&magic_wire_extra_mmr_path, &magic_wire_extra_mmr)
        .expect("gravar wire com campo extra em mmr_inclusion_proof");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&magic_wire_extra_mmr_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "wire com campo extra em afir_mmr.mmr_inclusion_proof deve ser rejeitado por deny_unknown_fields: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");
}

#[test]
fn cli_verify_zkagent_rejects_unknown_fields_in_afir_receipt_and_mmr_inclusion_proof() {
    let fx = build_fixture("unknown-nested-fields");
    let golden_json =
        include_str!("../../../../../python/arkhe-attestation/tests/fixtures/zkagent_wire_v1.json")
            .trim();

    // 1. Envelope wire canônico com campo extra em `afir_mmr.afir_receipt`.
    let mut wire_extra_afir: Value =
        serde_json::from_str(golden_json).expect("parse golden wire JSON");
    wire_extra_afir["afir_mmr"]["afir_receipt"]
        .as_object_mut()
        .expect("objeto afir_receipt")
        .insert("campo_extra_afir".to_string(), Value::Bool(true));
    let mut magic_extra_afir = ZKAGENT_MAGIC.to_vec();
    magic_extra_afir
        .extend_from_slice(&serde_json::to_vec(&wire_extra_afir).expect("serializar wire"));
    let extra_afir_path = fx.dir.join("wire_extra_afir_field.zkagent");
    std::fs::write(&extra_afir_path, &magic_extra_afir).expect("gravar wire com campo extra afir");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&extra_afir_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "wire com campo extra em afir_receipt deve falhar fechado: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");

    // 2. Envelope wire canônico com campo extra em `afir_mmr.mmr_inclusion_proof`.
    let mut wire_extra_mmr: Value =
        serde_json::from_str(golden_json).expect("parse golden wire JSON");
    wire_extra_mmr["afir_mmr"]["mmr_inclusion_proof"]
        .as_object_mut()
        .expect("objeto mmr_inclusion_proof")
        .insert(
            "campo_extra_mmr_proof".to_string(),
            Value::String("injetado".to_string()),
        );
    let mut magic_extra_mmr = ZKAGENT_MAGIC.to_vec();
    magic_extra_mmr
        .extend_from_slice(&serde_json::to_vec(&wire_extra_mmr).expect("serializar wire"));
    let extra_mmr_path = fx.dir.join("wire_extra_mmr_proof_field.zkagent");
    std::fs::write(&extra_mmr_path, &magic_extra_mmr).expect("gravar wire com campo extra mmr");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&extra_mmr_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);
    assert_eq!(
        code, 1,
        "wire com campo extra em mmr_inclusion_proof deve falhar fechado: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");
}

#[test]
fn cli_verify_zkagent_rejects_unsupported_flags_on_canonical_wire_fail_closed() {
    let fx = build_fixture("canonical-wire-unsupported-flags");
    let golden_json =
        include_str!("../../../../../python/arkhe-attestation/tests/fixtures/zkagent_wire_v1.json")
            .trim();
    let mut golden_wire = ZKAGENT_MAGIC.to_vec();
    golden_wire.extend_from_slice(golden_json.as_bytes());
    let wire_path = fx.dir.join("golden_wire_flags.zkagent");
    std::fs::write(&wire_path, &golden_wire).expect("gravar fixture canônico wire");

    let subject_str = path_str(&fx.subject_path);
    let policy_str = path_str(&fx.policy_path);
    let internal_only_flags: [(&str, &str); 15] = [
        ("--subject", subject_str),
        ("--policy", policy_str),
        ("--admission", subject_str),
        ("--commit", subject_str),
        ("--artifact", subject_str),
        ("--model", subject_str),
        ("--data", subject_str),
        ("--pipeline", subject_str),
        ("--plan", subject_str),
        ("--output", subject_str),
        ("--action", subject_str),
        ("--invariant", subject_str),
        ("--expect-invariant", "INV-ARKHE-01"),
        ("--expect-invariant-version", "1.0.0"),
        ("--workload-identity", "{}"),
    ];

    for (flag, value) in internal_only_flags {
        let (code, verdict, _) = run_verify_zkagent(&[
            "--bundle",
            path_str(&wire_path),
            "--trust",
            path_str(&fx.trust_path),
            "--expect-purpose",
            GATE0_PURPOSE,
            flag,
            value,
        ]);

        assert_eq!(
            code, 1,
            "flag incompatível {flag} em CanonicalWire deve falhar fechado: {verdict}"
        );
        assert_eq!(verdict["overall"], "FAIL", "flag={flag}: {verdict}");
        assert_eq!(
            verdict["components"]["zkagent_schema"], "FAIL",
            "flag incompatível {flag} deve retornar fail_closed_parse_verdict: {verdict}"
        );
        let notes = verdict["notes"]
            .as_array()
            .expect("notes como array")
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            notes.contains("FAIL_CLOSED:") && notes.contains(flag),
            "nota deve citar FAIL_CLOSED e a flag {flag}; obtido: {notes}"
        );
    }
}

#[test]
fn cli_verify_zkagent_rejects_oversized_file_above_envelope_max_bytes_fail_closed() {
    let fx = build_fixture("oversized-zkagent-file");
    let oversized_path = fx.dir.join("oversized.zkagent");
    let mut payload = vec![b'0'; ZKAGENT_ENVELOPE_MAX_BYTES + 64];
    payload[..ZKAGENT_MAGIC.len()].copy_from_slice(ZKAGENT_MAGIC);
    std::fs::write(&oversized_path, &payload).expect("gravar arquivo .zkagent acima do limite");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&oversized_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
    ]);

    assert_eq!(
        code, 1,
        "arquivo acima de ZKAGENT_ENVELOPE_MAX_BYTES deve falhar fechado: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");
    let notes = verdict["notes"]
        .as_array()
        .expect("notes como array")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" | ");
    let expected_bounded_cap = format!(
        "{} > {}",
        ZKAGENT_ENVELOPE_MAX_BYTES + 1,
        ZKAGENT_ENVELOPE_MAX_BYTES
    );
    assert!(
        notes.contains("FAIL_CLOSED:") && notes.contains(&expected_bounded_cap),
        "leitura deve ser limitada a ZKAGENT_ENVELOPE_MAX_BYTES + 1 bytes ({expected_bounded_cap}); obtido: {notes}"
    );
}

#[test]
fn provenance_mcp_bounded_config_loads_and_streaming_sha256_parity() {
    let dir = unique_temp_dir("bounded-io-streaming-sha256");

    // 1. TenantRosters::load deve rejeitar fail-closed arquivo válido JSON acima de MAX_TENANT_ROSTERS_BYTES.
    let oversized_rosters_path = dir.join("oversized_tenant_rosters.json");
    let mut rosters_payload =
        format!(r#"{{"schema":"{TENANT_ROSTERS_SCHEMA}","tenants":{{}}}}"#).into_bytes();
    rosters_payload.resize(MAX_TENANT_ROSTERS_BYTES + 1, b' ');
    std::fs::write(&oversized_rosters_path, &rosters_payload)
        .expect("gravar tenant rosters acima do limite");
    let rosters_err = TenantRosters::load(&oversized_rosters_path)
        .expect_err("TenantRosters::load deve rejeitar arquivo acima de MAX_TENANT_ROSTERS_BYTES");
    assert!(
        rosters_err.to_string().contains("FAIL_CLOSED:"),
        "erro de TenantRosters oversized deve sinalizar FAIL_CLOSED: {rosters_err}"
    );

    // 2. OperatorSigningSeed::load_file deve aceitar arquivo regular 0o600 e rejeitar
    //    permissão insegura (0o644), symlink e excesso de tamanho (> MAX_SIGNING_SEED_BYTES).
    let valid_seed_hex = "11".repeat(32);
    let valid_seed_path = dir.join("operator_seed_0600.hex");
    std::fs::write(&valid_seed_path, format!("{valid_seed_hex}\n")).expect("gravar semente válida");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        std::fs::set_permissions(&valid_seed_path, std::fs::Permissions::from_mode(0o600))
            .expect("aplicar chmod 0600 na semente válida");

        let loaded = OperatorSigningSeed::load_file(&valid_seed_path)
            .expect("semente regular 0o600 dentro do limite deve carregar");
        assert_eq!(loaded.as_bytes(), [0x11u8; 32]);

        // Rejeita permissão 0o644 (world/group readable).
        let insecure_seed_path = dir.join("operator_seed_0644.hex");
        std::fs::write(&insecure_seed_path, format!("{valid_seed_hex}\n"))
            .expect("gravar semente insegura");
        std::fs::set_permissions(&insecure_seed_path, std::fs::Permissions::from_mode(0o644))
            .expect("aplicar chmod 0644");
        let perm_err = OperatorSigningSeed::load_file(&insecure_seed_path)
            .expect_err("semente com permissão 0o644 deve ser rejeitada fail-closed");
        assert!(
            perm_err.to_string().contains("FAIL_CLOSED:"),
            "erro de permissão insegura deve sinalizar FAIL_CLOSED: {perm_err}"
        );

        // Rejeita symlink mesmo apontando para arquivo 0o600 válido.
        let symlink_seed_path = dir.join("operator_seed_link.hex");
        symlink(&valid_seed_path, &symlink_seed_path).expect("criar symlink da semente");
        let symlink_err = OperatorSigningSeed::load_file(&symlink_seed_path)
            .expect_err("symlink de semente deve ser rejeitado fail-closed");
        assert!(
            symlink_err.to_string().contains("FAIL_CLOSED:"),
            "erro de symlink deve sinalizar FAIL_CLOSED: {symlink_err}"
        );

        // Rejeita arquivo 0o600 acima de MAX_SIGNING_SEED_BYTES (mesmo sendo hex válido com espaços).
        let oversized_seed_path = dir.join("operator_seed_oversized.hex");
        let mut oversized_seed = valid_seed_hex.as_bytes().to_vec();
        oversized_seed.resize(MAX_SIGNING_SEED_BYTES + 1, b' ');
        std::fs::write(&oversized_seed_path, &oversized_seed)
            .expect("gravar semente acima do limite");
        std::fs::set_permissions(&oversized_seed_path, std::fs::Permissions::from_mode(0o600))
            .expect("aplicar chmod 0600 na semente oversized");
        let size_err = OperatorSigningSeed::load_file(&oversized_seed_path)
            .expect_err("semente acima de MAX_SIGNING_SEED_BYTES deve ser rejeitada fail-closed");
        assert!(
            size_err.to_string().contains("FAIL_CLOSED:"),
            "erro de tamanho da semente deve sinalizar FAIL_CLOSED: {size_err}"
        );
    }

    // 3. Paridade SHA-256 em streaming multi-chunk (> 64 KiB) via CLI verify-zkagent --subject.
    let large_subject: Vec<u8> = (0..(3 * 64 * 1024 + 137))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let expected_subject_sha256 = sha256_hex(&large_subject);

    let flow = secret_from_seed("flow", GATE0_FLOW_SEED).expect("flow secret");
    let storage = secret_from_seed("storage", GATE0_STORAGE_SEED).expect("storage secret");
    let anchor = secret_from_seed("anchor", GATE0_ANCHOR_SEED).expect("anchor secret");
    let trust =
        trust_from_secrets(GATE0_PURPOSE, &[flow.clone(), storage, anchor]).expect("trust roster");
    let policy = policy_bytes();
    let policy_sha256 = sha256_hex(&policy);
    let receipt = sign_body(
        &flow,
        &admission_body("gate0", "record", &expected_subject_sha256, &policy_sha256)
            .expect("admission body"),
    )
    .expect("assinar recibo");

    let payload_digest = canonical_receipt_payload_digest(&receipt);
    let mut mmr = Mmr::new();
    let leaf_index = mmr.append(payload_digest);
    let mmr_root_hex = hex::encode(mmr.root());
    let mmr_proof = mmr
        .generate_proof(leaf_index as usize)
        .expect("gerar prova AKG-MMR-v2");
    let bundle = ZkAgentBundle {
        schema: ZKAGENT_BUNDLE_SCHEMA.to_string(),
        agent_id: "arkhe.agent.streaming-sha256".to_string(),
        receipt,
        receipt_envelope: None,
        mmr_root_hex: mmr_root_hex.clone(),
        mmr_proof: Some(mmr_proof),
        workload_identity: None,
    };

    let bundle_path = dir.join("streaming.zkagent");
    let trust_path = dir.join("trust.json");
    let subject_path = dir.join("large_subject.bin");
    let policy_path = dir.join("policy.json");
    write_json(&bundle_path, &bundle).expect("gravar bundle");
    write_json(&trust_path, &trust).expect("gravar trust");
    std::fs::write(&subject_path, &large_subject).expect("gravar subject multi-chunk");
    std::fs::write(&policy_path, &policy).expect("gravar policy");

    let (code, verdict, stderr) = run_verify_zkagent(&[
        "--bundle",
        path_str(&bundle_path),
        "--trust",
        path_str(&trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--expect-mmr-root",
        &mmr_root_hex,
        "--subject",
        path_str(&subject_path),
        "--policy",
        path_str(&policy_path),
    ]);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        code, 0,
        "verify-zkagent com subject multi-chunk (>64 KiB) deve ter paridade SHA-256 exata: verdict={verdict}, stderr={stderr}"
    );
    assert_eq!(verdict["overall"], "PASS");
}
