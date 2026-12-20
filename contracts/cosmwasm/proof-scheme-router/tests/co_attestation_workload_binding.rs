use ark_bn254::{Bn254, Fr as BnFr};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use cosmwasm_std::{Binary, Timestamp};
use cw_multi_test::{App, ContractWrapper, Executor};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use proof_scheme_router::contract::{compute_policy_snapshot_digest, execute, instantiate, query};
use proof_scheme_router::error::CODE_REJECTED_WORKLOAD_ID_MISMATCH;
use proof_scheme_router::msg::{
    EvmProofPolicySnapshot, ExecuteMsg, InstantiateMsg, ModelSchemeBinding, TeeAttestationEnvelope,
};
use proof_scheme_router::state::{
    ProofSchemePolicy, ProofSchemeStatus, VerifierBackend, SCHEME_BN254_GROTH16,
};
use proof_scheme_router::verifiers::{compute_tee_signing_hash, derive_co_attestation_report_data};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

const EVM_HUB_CHAIN_ID: u64 = 42161;
const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
const MEASUREMENT_HEX: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(Clone)]
struct WorkloadActionCircuit {
    witness: Option<BnFr>,
    x0: Option<BnFr>,
    x1: Option<BnFr>,
}

impl ConstraintSynthesizer<BnFr> for WorkloadActionCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<BnFr>) -> Result<(), SynthesisError> {
        let w_val = self.witness.ok_or(SynthesisError::AssignmentMissing)?;
        let x0_val = self.x0.ok_or(SynthesisError::AssignmentMissing)?;
        let x1_val = self.x1.ok_or(SynthesisError::AssignmentMissing)?;

        let w = cs.new_witness_variable(|| Ok(w_val))?;
        let w_sq = cs.new_witness_variable(|| Ok(w_val * w_val))?;
        let w_cube = cs.new_witness_variable(|| Ok(w_val * w_val * w_val))?;

        let x0 = cs.new_input_variable(|| Ok(x0_val))?;
        let x1 = cs.new_input_variable(|| Ok(x1_val))?;

        cs.enforce_constraint(lc!() + w, lc!() + w, lc!() + w_sq)?;
        cs.enforce_constraint(lc!() + w_sq, lc!() + w, lc!() + w_cube)?;
        cs.enforce_constraint(lc!() + w_cube + x1, lc!() + Variable::One, lc!() + x0)?;
        Ok(())
    }
}

fn scalar_to_be32(s: BnFr) -> [u8; 32] {
    let be = s.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let offset = 32usize.saturating_sub(be.len());
    out[offset..].copy_from_slice(&be[be.len().saturating_sub(32)..]);
    out
}

fn setup_bn254_ceremony() -> (ProvingKey<Bn254>, Binary) {
    let mut rng = ChaCha20Rng::from_seed([0xA5u8; 32]);
    let circuit = WorkloadActionCircuit {
        witness: Some(BnFr::from(1u64)),
        x0: Some(BnFr::from(2u64)),
        x1: Some(BnFr::from(1u64)),
    };
    let (pk, vk): (ProvingKey<Bn254>, VerifyingKey<Bn254>) =
        Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng).unwrap();
    let mut vk_bytes = Vec::new();
    vk.serialize_compressed(&mut vk_bytes).unwrap();
    (pk, Binary::from(vk_bytes))
}

fn prove_bn254_for_workload(
    pk: &ProvingKey<Bn254>,
    witness: u64,
    workload_id: &[u8; 32],
) -> (Binary, [u8; 32], [u8; 32]) {
    let mut rng = ChaCha20Rng::from_seed([0x5Au8; 32]);
    let w = BnFr::from(witness);
    let x1 = BnFr::from_be_bytes_mod_order(workload_id);
    let x0 = w * w * w + x1;
    let circuit = WorkloadActionCircuit {
        witness: Some(w),
        x0: Some(x0),
        x1: Some(x1),
    };
    let proof = Groth16::<Bn254>::prove(pk, circuit, &mut rng).unwrap();
    let mut out = Vec::with_capacity(128);
    proof.a.serialize_compressed(&mut out).unwrap();
    proof.b.serialize_compressed(&mut out).unwrap();
    proof.c.serialize_compressed(&mut out).unwrap();
    (Binary::from(out), scalar_to_be32(x0), scalar_to_be32(x1))
}

fn tee_pubkey_hex(sk: &SigningKey) -> String {
    hex::encode(sk.verifying_key().to_sec1_point(true).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn build_valid_tee_envelope(
    sk: &SigningKey,
    chain_id: &str,
    contract_addr: &str,
    scheme_id: &str,
    action_digest: &[u8; 32],
    workload_id: &[u8; 32],
    proof_bytes: &[u8],
    issued_at: u64,
) -> TeeAttestationEnvelope {
    let proof_digest: [u8; 32] = *blake3::hash(proof_bytes).as_bytes();
    let report_data =
        derive_co_attestation_report_data(scheme_id, action_digest, workload_id, &proof_digest);
    let signing_digest = compute_tee_signing_hash(
        chain_id,
        contract_addr,
        MEASUREMENT_HEX,
        &report_data,
        issued_at,
    );
    let sig: Signature = sk.sign_prehash(&signing_digest).unwrap();
    let normalized = sig.normalize_s();
    TeeAttestationEnvelope {
        workload_id: format!("0x{}", hex::encode(workload_id)),
        measurement_hex: MEASUREMENT_HEX.to_string(),
        report_data: Binary::from(report_data.to_vec()),
        issued_at,
        attestor_pubkey_hex: tee_pubkey_hex(sk),
        signature: Binary::from(normalized.to_bytes().to_vec()),
    }
}

#[test]
fn test_rejects_mismatched_workload_id_between_zk_and_tee() {
    let mut app = App::default();
    let now = 1_800_000_000u64;
    app.update_block(|b| {
        b.chain_id = "juno-1".to_string();
        b.time = Timestamp::from_seconds(now);
    });

    let code = ContractWrapper::new(execute, instantiate, query);
    let code_id = app.store_code(Box::new(code));

    let gov = app.api().addr_make("governance");
    let relayer = app.api().addr_make("relayer");
    let hub_sk = EdSigningKey::from_bytes(&[0x55u8; 32]);
    let tee_sk = SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();

    let contract_addr = app
        .instantiate_contract(
            code_id,
            gov.clone(),
            &InstantiateMsg {
                governance: Some(gov.to_string()),
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hub_sk.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tee_sk)],
            },
            &[],
            "proof-scheme-router-workload-binding",
            None,
        )
        .unwrap();

    let (bn_pk, bn_vk) = setup_bn254_ceremony();
    let snapshot = EvmProofPolicySnapshot {
        evm_hub_chain_id: EVM_HUB_CHAIN_ID,
        evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
        target_chain_id: "juno-1".to_string(),
        snapshot_nonce: 1,
        issued_at: now,
        expires_at: now + 3600,
        scheme_policies: vec![ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(bn_vk),
            stark_params: None,
        }],
        model_bindings: vec![ModelSchemeBinding {
            model_id: "model-bn254-bound".to_string(),
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
        }],
    };
    let snap_digest = compute_policy_snapshot_digest(&snapshot);
    let snap_sig = Binary::from(hub_sk.sign(&snap_digest).to_bytes().to_vec());

    app.execute_contract(
        relayer.clone(),
        contract_addr.clone(),
        &ExecuteMsg::SyncProofPolicySnapshot {
            snapshot,
            signature: snap_sig,
        },
        &[],
    )
    .unwrap();

    let action_digest = [0x55u8; 32];
    let action_digest_hex = format!("0x{}", hex::encode(action_digest));
    let workload_a = [0x0au8; 32];
    let workload_b = [0x0bu8; 32];
    let workload_a_hex = format!("0x{}", hex::encode(workload_a));
    let workload_b_hex = format!("0x{}", hex::encode(workload_b));

    let (proof_a, x0_a, x1_a) = prove_bn254_for_workload(&bn_pk, 7, &workload_a);
    let public_inputs_a = vec![hex::encode(x0_a), hex::encode(x1_a)];

    let tee_for_b = build_valid_tee_envelope(
        &tee_sk,
        "juno-1",
        contract_addr.as_str(),
        SCHEME_BN254_GROTH16,
        &action_digest,
        &workload_b,
        proof_a.as_slice(),
        now,
    );

    // 1. Prova BN254 válida para workload_A + atestação TEE válida para workload_B
    //    (ação declarando workload_A): deve falhar fechado com REJECTED_WORKLOAD_ID_MISMATCH.
    let err_a_vs_b = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254-bound".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                workload_id: workload_a_hex.clone(),
                proof_envelope: proof_a.clone(),
                public_inputs_hex: public_inputs_a.clone(),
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

    // 2. Mesma combinação declarando workload_B na ação:
    //    public_inputs[1] da prova ZK compromete workload_A != workload_B -> REJECTED_WORKLOAD_ID_MISMATCH.
    let err_zk_mismatch = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254-bound".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                workload_id: workload_b_hex,
                proof_envelope: proof_a.clone(),
                public_inputs_hex: public_inputs_a.clone(),
                tee_attestation: Some(tee_for_b.clone()),
            },
            &[],
        )
        .unwrap_err();
    assert!(
        err_zk_mismatch
            .root_cause()
            .to_string()
            .contains(CODE_REJECTED_WORKLOAD_ID_MISMATCH),
        "esperado {CODE_REJECTED_WORKLOAD_ID_MISMATCH}, obtido: {err_zk_mismatch:#}"
    );

    // 3. Ataque de substituição do campo `tee.workload_id` para workload_A mantendo
    //    `report_data` e assinatura emitidos para workload_B -> REJECTED_WORKLOAD_ID_MISMATCH.
    let mut spoofed_field_tee = tee_for_b.clone();
    spoofed_field_tee.workload_id = workload_a_hex.clone();
    let err_spoofed_field = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254-bound".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                workload_id: workload_a_hex.clone(),
                proof_envelope: proof_a.clone(),
                public_inputs_hex: public_inputs_a.clone(),
                tee_attestation: Some(spoofed_field_tee),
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
    //    reaproveitando assinatura WAVS emitida para workload_B -> REJECTED_INVALID_TEE_ATTESTATION.
    let proof_digest_a: [u8; 32] = *blake3::hash(proof_a.as_slice()).as_bytes();
    let mut spoofed_rd_tee = tee_for_b;
    spoofed_rd_tee.workload_id = workload_a_hex.clone();
    spoofed_rd_tee.report_data = Binary::from(
        derive_co_attestation_report_data(
            SCHEME_BN254_GROTH16,
            &action_digest,
            &workload_a,
            &proof_digest_a,
        )
        .to_vec(),
    );
    let err_spoofed_sig = app
        .execute_contract(
            relayer.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254-bound".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                workload_id: workload_a_hex.clone(),
                proof_envelope: proof_a.clone(),
                public_inputs_hex: public_inputs_a.clone(),
                tee_attestation: Some(spoofed_rd_tee),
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

    // 5. `workload_id` ausente/vazio/zerado é rejeitado fail-closed com REJECTED_WORKLOAD_ID_MISMATCH.
    let tee_for_a = build_valid_tee_envelope(
        &tee_sk,
        "juno-1",
        contract_addr.as_str(),
        SCHEME_BN254_GROTH16,
        &action_digest,
        &workload_a,
        proof_a.as_slice(),
        now,
    );
    for bad_workload in [String::new(), format!("0x{}", "00".repeat(32))] {
        let err_missing = app
            .execute_contract(
                relayer.clone(),
                contract_addr.clone(),
                &ExecuteMsg::VerifyCoAttestedAction {
                    model_id: "model-bn254-bound".to_string(),
                    proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    action_digest_hex: action_digest_hex.clone(),
                    workload_id: bad_workload,
                    proof_envelope: proof_a.clone(),
                    public_inputs_hex: public_inputs_a.clone(),
                    tee_attestation: Some(tee_for_a.clone()),
                },
                &[],
            )
            .unwrap_err();
        assert!(
            err_missing
                .root_cause()
                .to_string()
                .contains(CODE_REJECTED_WORKLOAD_ID_MISMATCH),
            "esperado {CODE_REJECTED_WORKLOAD_ID_MISMATCH}, obtido: {err_missing:#}"
        );
    }

    // 6. Caso positivo: prova BN254 e atestação TEE comprometendo o mesmo `workload_A` são aprovadas.
    let res = app
        .execute_contract(
            relayer,
            contract_addr,
            &ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn254-bound".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex,
                workload_id: workload_a_hex,
                proof_envelope: proof_a,
                public_inputs_hex: public_inputs_a,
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
    assert!(res
        .events
        .iter()
        .flat_map(|e| &e.attributes)
        .any(|a| a.key == "decision" && a.value == "APPROVED"));
}
