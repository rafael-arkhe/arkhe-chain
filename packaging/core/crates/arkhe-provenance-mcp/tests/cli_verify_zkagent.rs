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
    canonical_receipt_payload_digest, Fips204Context, MmrProofRef, ReceiptEnvelope, ZkAgentBundle,
    ZKAGENT_BUNDLE_SCHEMA,
};
use arkhe_verify_core::mmr::{InclusionProof, Mmr};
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
fn cli_verify_zkagent_rejects_canonical_zkagent_v1_wire_and_directs_to_verify_core() {
    assert_eq!(ZKAGENT_BUNDLE_SCHEMA, "arkhe-zkagent-bundle/v1");
    assert_ne!(ZKAGENT_BUNDLE_SCHEMA, "arkhe-zkagent/v1");

    let fx = build_fixture("reject-canonical-v1");

    // 1. Pacote ZkAgentBundle declarando o schema colidente "arkhe-zkagent/v1" -> FAIL_CLOSED.
    let mut legacy_schema_bundle = fx.bundle.clone();
    legacy_schema_bundle.schema = "arkhe-zkagent/v1".to_string();
    let legacy_bundle_path = fx.dir.join("legacy-schema.zkagent");
    write_json(&legacy_bundle_path, &legacy_schema_bundle)
        .expect("gravar .zkagent com schema arkhe-zkagent/v1");

    let (code, verdict, _) = run_verify_zkagent(&[
        "--bundle",
        path_str(&legacy_bundle_path),
        "--trust",
        path_str(&fx.trust_path),
        "--expect-purpose",
        GATE0_PURPOSE,
        "--subject",
        path_str(&fx.subject_path),
        "--policy",
        path_str(&fx.policy_path),
    ]);
    assert_eq!(
        code, 1,
        "schema arkhe-zkagent/v1 deve ser rejeitado em verify-zkagent: {verdict}"
    );
    assert_eq!(verdict["overall"], "FAIL");
    assert_eq!(verdict["components"]["zkagent_schema"], "FAIL");
    let notes = verdict["notes"]
        .as_array()
        .expect("verdict.notes deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        notes.contains("arkhe-zkagent/v1")
            && notes.contains("arkhe-verify-core")
            && notes.contains(ZKAGENT_BUNDLE_SCHEMA),
        "notas devem direcionar explicitamente a arkhe-verify-core: {notes}"
    );

    // 2. Wire JSON canônico de 6 chaves ("arkhe-zkagent/v1") -> erro explícito direcionando a arkhe-verify-core.
    let canonical_wire_json = br#"{"schema":"arkhe-zkagent/v1","version":1,"metadata":{"agent_id":"agent-01"},"io_commitments":{},"afir_mmr":{},"snark":{}}"#;
    let canonical_json_path = fx.dir.join("canonical-wire.zkagent");
    std::fs::write(&canonical_json_path, canonical_wire_json)
        .expect("gravar wire JSON canônico arkhe-zkagent/v1");

    let bin = env!("CARGO_BIN_EXE_arkhe-provenance-mcp");
    let json_output = Command::new(bin)
        .arg("verify-zkagent")
        .args([
            "--bundle",
            path_str(&canonical_json_path),
            "--trust",
            path_str(&fx.trust_path),
            "--expect-purpose",
            GATE0_PURPOSE,
        ])
        .output()
        .expect("executar verify-zkagent com wire JSON canônico");
    assert!(
        !json_output.status.success(),
        "wire JSON canônico arkhe-zkagent/v1 não pode passar"
    );
    let json_stderr = String::from_utf8_lossy(&json_output.stderr);
    assert!(
        json_stderr.contains("arkhe-zkagent/v1")
            && json_stderr.contains("arkhe-verify-core")
            && json_stderr.contains(ZKAGENT_BUNDLE_SCHEMA),
        "stderr deve direcionar explicitamente a arkhe-verify-core: {json_stderr}"
    );

    // 3. Wire binário canônico com prefixo mágico ARKHE:ZKAGENT:v1 -> erro explícito direcionando a arkhe-verify-core.
    let mut framed_wire = b"ARKHE:ZKAGENT:v1".to_vec();
    framed_wire.extend_from_slice(canonical_wire_json);
    let framed_wire_path = fx.dir.join("canonical-framed.zkagent");
    std::fs::write(&framed_wire_path, &framed_wire).expect("gravar wire binário ARKHE:ZKAGENT:v1");

    let framed_output = Command::new(bin)
        .arg("verify-zkagent")
        .args([
            "--bundle",
            path_str(&framed_wire_path),
            "--trust",
            path_str(&fx.trust_path),
            "--expect-purpose",
            GATE0_PURPOSE,
        ])
        .output()
        .expect("executar verify-zkagent com wire binário ARKHE:ZKAGENT:v1");
    assert!(
        !framed_output.status.success(),
        "wire binário ARKHE:ZKAGENT:v1 não pode passar"
    );
    let framed_stderr = String::from_utf8_lossy(&framed_output.stderr);
    assert!(
        framed_stderr.contains("arkhe-zkagent/v1")
            && framed_stderr.contains("arkhe-verify-core")
            && framed_stderr.contains(ZKAGENT_BUNDLE_SCHEMA),
        "stderr deve direcionar explicitamente a arkhe-verify-core: {framed_stderr}"
    );
}
