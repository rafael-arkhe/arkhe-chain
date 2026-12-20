use ark_bn254::{Fr, G1Affine, G2Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use bn254_groth16_verifier::bn254::Groth16ProofHex;
use bn254_groth16_verifier::contract::{
    compute_wavs_signing_hash, derive_tee_report_data, execute, instantiate, query,
};
use bn254_groth16_verifier::error::{
    CODE_REJECTED_MISSING_WORKLOAD_ID, CODE_REJECTED_SELF_REPLICATION,
    CODE_REJECTED_WORKLOAD_ID_MISMATCH,
};
use bn254_groth16_verifier::msg::{
    ExecuteMsg, InstantiateMsg, QueryMsg, TeeAttestationMsg, VerifiedDigestResponse,
    VerifyProofEnvelopeResponse, WavsSignatureMsg, PUBLIC_INPUTS_LEN,
};
use bn254_groth16_verifier::state::{
    G1PointHex, G2PointHex, TeePolicy, VerifyingKeyHex, DEFAULT_JUNO_BN254_GAS_BUDGET,
    PROOF_SCHEME_BN254_GROTH16_TEE_V1,
};
use cosmwasm_std::{to_json_binary, Binary, Timestamp};
use cw_multi_test::{App, ContractWrapper, Executor};
use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};

fn fq_to_hex(f: ark_bn254::Fq) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

fn fr_to_hex(f: Fr) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

fn g1_to_hex(p: G1Affine) -> G1PointHex {
    G1PointHex {
        x: fq_to_hex(p.x),
        y: fq_to_hex(p.y),
    }
}

fn g2_to_hex(p: G2Affine) -> G2PointHex {
    G2PointHex {
        x: [fq_to_hex(p.x.c1), fq_to_hex(p.x.c0)],
        y: [fq_to_hex(p.y.c1), fq_to_hex(p.y.c0)],
    }
}

fn deterministic_groth16_fixture(
    digest: &[u8; 32],
    workload_id: &[u8; 32],
    publisher_id_hash: &[u8; 32],
    replicator_id_hash: &[u8; 32],
) -> (
    VerifyingKeyHex,
    Groth16ProofHex,
    [String; PUBLIC_INPUTS_LEN],
) {
    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();

    let tau_alpha = Fr::from(7u64);
    let tau_beta = Fr::from(11u64);
    let tau_gamma = Fr::from(13u64);
    let tau_delta = Fr::from(17u64);

    let c0 = Fr::from(19u64);
    let c1 = Fr::from(23u64);
    let c2 = Fr::from(29u64);
    let c3 = Fr::from(31u64);
    let c4 = Fr::from(43u64);

    let vk = VerifyingKeyHex {
        alpha1: g1_to_hex((g1 * tau_alpha).into_affine()),
        beta2: g2_to_hex((g2 * tau_beta).into_affine()),
        gamma2: g2_to_hex((g2 * tau_gamma).into_affine()),
        delta2: g2_to_hex((g2 * tau_delta).into_affine()),
        ic: [
            g1_to_hex((g1 * c0).into_affine()),
            g1_to_hex((g1 * c1).into_affine()),
            g1_to_hex((g1 * c2).into_affine()),
            g1_to_hex((g1 * c3).into_affine()),
            g1_to_hex((g1 * c4).into_affine()),
        ],
    };

    let in0 = Fr::from_be_bytes_mod_order(digest);
    let in1 = Fr::from_be_bytes_mod_order(workload_id);
    let in2 = Fr::from_be_bytes_mod_order(publisher_id_hash);
    let in3 = Fr::from_be_bytes_mod_order(replicator_id_hash);
    let a_scalar = Fr::from(37u64);
    let b_scalar = Fr::from(41u64);
    let vk_x_scalar = c0 + c1 * in0 + c2 * in1 + c3 * in2 + c4 * in3;
    let c_scalar = (a_scalar * b_scalar - tau_alpha * tau_beta - vk_x_scalar * tau_gamma)
        * tau_delta.inverse().unwrap();

    let proof = Groth16ProofHex {
        a: g1_to_hex((g1 * a_scalar).into_affine()),
        b: g2_to_hex((g2 * b_scalar).into_affine()),
        c: g1_to_hex((g1 * c_scalar).into_affine()),
    };

    (
        vk,
        proof,
        [
            fr_to_hex(in0),
            fr_to_hex(in1),
            fr_to_hex(in2),
            fr_to_hex(in3),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_wavs(
    signing_key: &SigningKey,
    chain_id: &str,
    contract_addr: &str,
    digest: &[u8; 32],
    workload_id: &[u8; 32],
    report_data: &[u8; 64],
    enclave_measurement: &str,
    collateral_fetched_at: u64,
    tcb_status: &str,
) -> WavsSignatureMsg {
    let hash = compute_wavs_signing_hash(
        chain_id,
        contract_addr,
        digest,
        workload_id,
        report_data,
        enclave_measurement,
        collateral_fetched_at,
        tcb_status,
    );
    let sig: Signature = signing_key.sign_prehash(&hash).unwrap();
    let sig = sig.normalize_s();
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_sec1_point(true).as_bytes());
    WavsSignatureMsg {
        signer_pubkey_hex: pubkey_hex,
        signature: Binary::from(sig.to_bytes().to_vec()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_valid_tee_attestation(
    sk1: &SigningKey,
    sk2: &SigningKey,
    chain_id: &str,
    contract_addr: &str,
    digest: &[u8; 32],
    workload_id: &[u8; 32],
    measurement: &str,
    fetched_at: u64,
) -> TeeAttestationMsg {
    let report_data = derive_tee_report_data(digest, workload_id);
    TeeAttestationMsg {
        digest: format!("0x{}", hex::encode(digest)),
        workload_id: format!("0x{}", hex::encode(workload_id)),
        report_data: Binary::from(report_data.to_vec()),
        enclave_measurement: measurement.to_string(),
        collateral_fetched_at: fetched_at,
        tcb_status: "UpToDate".to_string(),
        signatures: vec![
            sign_wavs(
                sk1,
                chain_id,
                contract_addr,
                digest,
                workload_id,
                &report_data,
                measurement,
                fetched_at,
                "UpToDate",
            ),
            sign_wavs(
                sk2,
                chain_id,
                contract_addr,
                digest,
                workload_id,
                &report_data,
                measurement,
                fetched_at,
                "UpToDate",
            ),
        ],
    }
}

#[test]
fn rejects_valid_bn254_for_workload_a_with_valid_tee_for_workload_b_and_accepts_matching_pair() {
    let mut app = App::default();
    app.update_block(|b| {
        b.chain_id = "juno-1".to_string();
        b.time = Timestamp::from_seconds(1_797_156_960);
    });

    let code = ContractWrapper::new(execute, instantiate, query);
    let code_id = app.store_code(Box::new(code));

    let gov = app.api().addr_make("governance");
    let relayer = app.api().addr_make("relayer");

    let sk1 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
    let sk2 = SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
    let pk1_hex = hex::encode(sk1.verifying_key().to_sec1_point(true).as_bytes());
    let pk2_hex = hex::encode(sk2.verifying_key().to_sec1_point(true).as_bytes());
    let pinned_measurement = "aa".repeat(64);
    let fetched_at = 1_797_156_900u64;

    let contract_addr = app
        .instantiate_contract(
            code_id,
            gov.clone(),
            &InstantiateMsg {
                governance: Some(gov.to_string()),
                max_bn254_gas_budget: Some(DEFAULT_JUNO_BN254_GAS_BUDGET),
                tee_policy: TeePolicy {
                    quorum_threshold: 2,
                    max_collateral_age_secs: 3600,
                    pinned_measurements: vec![pinned_measurement.clone()],
                    wavs_signers: vec![pk1_hex, pk2_hex],
                    allowed_tcb_statuses: vec!["UpToDate".to_string()],
                },
            },
            &[],
            "bn254-workload-binding-consumer",
            None,
        )
        .unwrap();

    let digest = [0x42u8; 32];
    let digest_hex = format!("0x{}", hex::encode(digest));
    let workload_a = [0x0au8; 32];
    let workload_b = [0x0bu8; 32];
    let publisher_id_hash = [0x1au8; 32];
    let replicator_id_hash = [0x2bu8; 32];
    let workload_a_hex = format!("0x{}", hex::encode(workload_a));
    let workload_b_hex = format!("0x{}", hex::encode(workload_b));

    let (vk, proof_a, public_inputs_a) = deterministic_groth16_fixture(
        &digest,
        &workload_a,
        &publisher_id_hash,
        &replicator_id_hash,
    );
    app.execute_contract(
        gov,
        contract_addr.clone(),
        &ExecuteMsg::SetVerifyingKey { vk },
        &[],
    )
    .unwrap();

    let tee_for_b = build_valid_tee_attestation(
        &sk1,
        &sk2,
        "juno-1",
        contract_addr.as_str(),
        &digest,
        &workload_b,
        &pinned_measurement,
        fetched_at,
    );

    // 1. Prova BN254 válida para workload_A + atestação TEE válida para workload_B
    //    (mensagem declarando workload_A): deve ser rejeitada deterministicamente (fail-closed).
    let err_a_vs_b = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_a_hex.clone(),
                proof: proof_a.clone(),
                public_inputs: public_inputs_a.clone(),
                tee_attestation: Some(tee_for_b.clone()),
            },
            &[],
        )
        .unwrap_err();
    assert!(
        err_a_vs_b
            .root_cause()
            .to_string()
            .contains(CODE_REJECTED_WORKLOAD_ID_MISMATCH),
        "esperado {CODE_REJECTED_WORKLOAD_ID_MISMATCH}, obtido: {err_a_vs_b:#}"
    );

    // 2. Mesma combinação declarando workload_B na mensagem externa:
    //    public_inputs[1] da prova BN254 compromete workload_A != workload_B -> fail-closed.
    let err_msg_b = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_b_hex,
                proof: proof_a.clone(),
                public_inputs: public_inputs_a.clone(),
                tee_attestation: Some(tee_for_b.clone()),
            },
            &[],
        )
        .unwrap_err();
    assert!(
        err_msg_b
            .root_cause()
            .to_string()
            .contains(CODE_REJECTED_WORKLOAD_ID_MISMATCH),
        "esperado {CODE_REJECTED_WORKLOAD_ID_MISMATCH}, obtido: {err_msg_b:#}"
    );

    // 3. Ataque de substituição do campo `tee.workload_id` para workload_A mantendo
    //    `report_data` e assinaturas emitidas para workload_B -> rejeitado em report_data.
    let mut spoofed_field_att = tee_for_b.clone();
    spoofed_field_att.workload_id = workload_a_hex.clone();
    let err_spoofed_field = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_a_hex.clone(),
                proof: proof_a.clone(),
                public_inputs: public_inputs_a.clone(),
                tee_attestation: Some(spoofed_field_att),
            },
            &[],
        )
        .unwrap_err();
    assert!(
        err_spoofed_field
            .root_cause()
            .to_string()
            .contains(CODE_REJECTED_WORKLOAD_ID_MISMATCH),
        "esperado {CODE_REJECTED_WORKLOAD_ID_MISMATCH}, obtido: {err_spoofed_field:#}"
    );

    // 4. Ataque de substituição de `tee.workload_id` E `report_data` para workload_A
    //    reaproveitando assinaturas WAVS emitidas para workload_B -> rejeitado na assinatura.
    let mut spoofed_rd_att = tee_for_b;
    spoofed_rd_att.workload_id = workload_a_hex.clone();
    spoofed_rd_att.report_data =
        Binary::from(derive_tee_report_data(&digest, &workload_a).to_vec());
    let err_spoofed_sig = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_a_hex.clone(),
                proof: proof_a.clone(),
                public_inputs: public_inputs_a.clone(),
                tee_attestation: Some(spoofed_rd_att),
            },
            &[],
        )
        .unwrap_err();
    assert!(
        err_spoofed_sig
            .root_cause()
            .to_string()
            .contains("REJECTED_INVALID_TEE_ATTESTATION"),
        "esperado REJECTED_INVALID_TEE_ATTESTATION, obtido: {err_spoofed_sig:#}"
    );

    // 5. `workload_id` ausente/zerado é rejeitado fail-closed com REJECTED_MISSING_WORKLOAD_ID.
    let tee_for_a = build_valid_tee_attestation(
        &sk1,
        &sk2,
        "juno-1",
        contract_addr.as_str(),
        &digest,
        &workload_a,
        &pinned_measurement,
        fetched_at,
    );
    let err_zero_workload = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: format!("0x{}", "00".repeat(32)),
                proof: proof_a.clone(),
                public_inputs: public_inputs_a.clone(),
                tee_attestation: Some(tee_for_a.clone()),
            },
            &[],
        )
        .unwrap_err();
    assert!(
        err_zero_workload
            .root_cause()
            .to_string()
            .contains(CODE_REJECTED_MISSING_WORKLOAD_ID),
        "esperado {CODE_REJECTED_MISSING_WORKLOAD_ID}, obtido: {err_zero_workload:#}"
    );

    // Confirma que nenhuma tentativa rejeitada marcou o digest como verificado.
    let not_verified: VerifiedDigestResponse = app
        .wrap()
        .query_wasm_smart(
            contract_addr.clone(),
            &QueryMsg::VerifiedDigest {
                digest: digest_hex.clone(),
            },
        )
        .unwrap();
    assert!(!not_verified.verified);
    assert_eq!(not_verified.workload_id, None);

    // 6. Caso positivo: prova BN254 e atestação TEE comprometendo o mesmo `workload_A` são aceitas.
    let res = app
        .execute_contract(
            relayer,
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_a_hex,
                proof: proof_a,
                public_inputs: public_inputs_a,
                tee_attestation: Some(tee_for_a),
            },
            &[],
        )
        .unwrap();
    assert!(res
        .events
        .iter()
        .flat_map(|e| &e.attributes)
        .any(|a| a.key == "workload_id" && a.value == hex::encode(workload_a)));

    let verified: VerifiedDigestResponse = app
        .wrap()
        .query_wasm_smart(
            contract_addr,
            &QueryMsg::VerifiedDigest { digest: digest_hex },
        )
        .unwrap();
    assert!(verified.verified);
    assert_eq!(
        verified.scheme_id.as_deref(),
        Some(PROOF_SCHEME_BN254_GROTH16_TEE_V1)
    );
    assert_eq!(
        verified.workload_id.as_deref(),
        Some(hex::encode(workload_a).as_str())
    );
    assert_eq!(
        verified.publisher_id_hash.as_deref(),
        Some(hex::encode(publisher_id_hash).as_str())
    );
    assert_eq!(
        verified.replicator_id_hash.as_deref(),
        Some(hex::encode(replicator_id_hash).as_str())
    );
}

#[test]
fn rejects_self_replication_and_legacy_two_input_proofs_end_to_end() {
    let mut app = App::default();
    app.update_block(|b| {
        b.chain_id = "juno-1".to_string();
        b.time = Timestamp::from_seconds(1_797_156_960);
    });

    let code = ContractWrapper::new(execute, instantiate, query);
    let code_id = app.store_code(Box::new(code));

    let gov = app.api().addr_make("governance");
    let relayer = app.api().addr_make("relayer");

    let sk1 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
    let sk2 = SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
    let pk1_hex = hex::encode(sk1.verifying_key().to_sec1_point(true).as_bytes());
    let pk2_hex = hex::encode(sk2.verifying_key().to_sec1_point(true).as_bytes());
    let pinned_measurement = "aa".repeat(64);
    let fetched_at = 1_797_156_900u64;

    let contract_addr = app
        .instantiate_contract(
            code_id,
            gov.clone(),
            &InstantiateMsg {
                governance: Some(gov.to_string()),
                max_bn254_gas_budget: Some(DEFAULT_JUNO_BN254_GAS_BUDGET),
                tee_policy: TeePolicy {
                    quorum_threshold: 2,
                    max_collateral_age_secs: 3600,
                    pinned_measurements: vec![pinned_measurement.clone()],
                    wavs_signers: vec![pk1_hex, pk2_hex],
                    allowed_tcb_statuses: vec!["UpToDate".to_string()],
                },
            },
            &[],
            "bn254-self-replication-e2e",
            None,
        )
        .unwrap();

    let digest = [0x55u8; 32];
    let digest_hex = format!("0x{}", hex::encode(digest));
    let workload_id = [0x66u8; 32];
    let workload_hex = format!("0x{}", hex::encode(workload_id));
    let publisher_id_hash = [0x1du8; 32];
    let distinct_replicator_hash = [0x2eu8; 32];

    let (vk, self_rep_proof, self_rep_inputs) = deterministic_groth16_fixture(
        &digest,
        &workload_id,
        &publisher_id_hash,
        &publisher_id_hash,
    );
    app.execute_contract(
        gov,
        contract_addr.clone(),
        &ExecuteMsg::SetVerifyingKey { vk },
        &[],
    )
    .unwrap();

    let valid_tee = build_valid_tee_attestation(
        &sk1,
        &sk2,
        "juno-1",
        contract_addr.as_str(),
        &digest,
        &workload_id,
        &pinned_measurement,
        fetched_at,
    );

    // 1. Auto-atestação (publisher_id_hash == replicator_id_hash) falha fechado em VerifyDualFactor.
    let err_self_rep = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyDualFactor {
                scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                digest: digest_hex.clone(),
                workload_id: workload_hex.clone(),
                proof: self_rep_proof.clone(),
                public_inputs: self_rep_inputs.clone(),
                tee_attestation: Some(valid_tee.clone()),
            },
            &[],
        )
        .unwrap_err();
    assert!(
        err_self_rep
            .root_cause()
            .to_string()
            .contains(CODE_REJECTED_SELF_REPLICATION),
        "esperado {CODE_REJECTED_SELF_REPLICATION}, obtido: {err_self_rep:#}"
    );

    // 2. VerifyProofEnvelope rejeita auto-atestação com REJECTED_SELF_REPLICATION.
    let self_rep_envelope: VerifyProofEnvelopeResponse = app
        .wrap()
        .query_wasm_smart(
            contract_addr.clone(),
            &QueryMsg::VerifyProofEnvelope {
                proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                proof_envelope: to_json_binary(&self_rep_proof).unwrap(),
                public_inputs_hex: self_rep_inputs.to_vec(),
            },
        )
        .unwrap();
    assert!(!self_rep_envelope.valid);
    assert_eq!(
        self_rep_envelope.reason_code,
        CODE_REJECTED_SELF_REPLICATION
    );

    // 3. Layout legado de 2 sinais públicos (sem replicator_id_hash) é rejeitado fail-closed.
    let legacy_envelope: VerifyProofEnvelopeResponse = app
        .wrap()
        .query_wasm_smart(
            contract_addr.clone(),
            &QueryMsg::VerifyProofEnvelope {
                proof_scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
                proof_envelope: to_json_binary(&self_rep_proof).unwrap(),
                public_inputs_hex: vec![self_rep_inputs[0].clone(), self_rep_inputs[1].clone()],
            },
        )
        .unwrap();
    assert!(!legacy_envelope.valid);
    assert_eq!(legacy_envelope.reason_code, "REJECTED_INVALID_PROOF");

    // 4. Digest não foi marcado como verificado após rejeições.
    let not_verified: VerifiedDigestResponse = app
        .wrap()
        .query_wasm_smart(
            contract_addr.clone(),
            &QueryMsg::VerifiedDigest {
                digest: digest_hex.clone(),
            },
        )
        .unwrap();
    assert!(!not_verified.verified);

    // 5. Replicação independente válida (publisher_id_hash != replicator_id_hash) é aceita.
    let (_, independent_proof, independent_inputs) = deterministic_groth16_fixture(
        &digest,
        &workload_id,
        &publisher_id_hash,
        &distinct_replicator_hash,
    );
    app.execute_contract(
        relayer,
        contract_addr.clone(),
        &ExecuteMsg::VerifyDualFactor {
            scheme_id: PROOF_SCHEME_BN254_GROTH16_TEE_V1.to_string(),
            digest: digest_hex.clone(),
            workload_id: workload_hex,
            proof: independent_proof,
            public_inputs: independent_inputs,
            tee_attestation: Some(valid_tee),
        },
        &[],
    )
    .unwrap();

    let verified: VerifiedDigestResponse = app
        .wrap()
        .query_wasm_smart(
            contract_addr,
            &QueryMsg::VerifiedDigest { digest: digest_hex },
        )
        .unwrap();
    assert!(verified.verified);
    assert_eq!(
        verified.publisher_id_hash.as_deref(),
        Some(hex::encode(publisher_id_hash).as_str())
    );
    assert_eq!(
        verified.replicator_id_hash.as_deref(),
        Some(hex::encode(distinct_replicator_hash).as_str())
    );
}
