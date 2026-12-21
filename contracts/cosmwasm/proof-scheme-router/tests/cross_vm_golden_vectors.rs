use ark_bls12_381::{Bls12_381, G1Affine as BlsG1, G2Affine as BlsG2};
use ark_bn254::{Bn254, G1Affine as BnG1, G2Affine as BnG2};
use ark_ec::AffineRepr;
use ark_groth16::VerifyingKey;
use ark_serialize::CanonicalSerialize;
use cosmwasm_schema::cw_serde;
use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
use cosmwasm_std::{from_json, Binary, Timestamp};
use ed25519_dalek::{Signer, SigningKey};
use proof_scheme_router::contract::{compute_policy_snapshot_digest, execute, instantiate, query};
use proof_scheme_router::msg::{
    EvaluateSchemeResponse, EvmProofPolicySnapshot, ExecuteMsg, InstantiateMsg, QueryMsg,
};
use proof_scheme_router::state::{
    scheme_id_to_keccak_hex, ProofSchemePolicy, ProofSchemeStatus, VerifierBackend,
};
use proof_scheme_router::verifiers::{
    decode_hex, decode_hex32, derive_co_attestation_report_data, CO_ATTESTATION_DOMAIN,
};
use std::collections::BTreeMap;

const EVM_HUB_CHAIN_ID: u64 = 42161;
const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";

#[cw_serde]
struct GoldenVectorsRoot {
    proof_scheme_router: ProofSchemeRouterVectors,
}

#[cw_serde]
struct ProofSchemeRouterVectors {
    canonical_scheme_ids: BTreeMap<String, String>,
    lifecycle_vectors: Vec<LifecycleVector>,
    tee_co_attestation_v2_vectors: Vec<TeeCoAttestationV2Vector>,
}

#[cw_serde]
struct TeeCoAttestationV2Vector {
    name: String,
    domain: String,
    scheme_name: String,
    scheme_id_hex: String,
    action_digest_hex: String,
    proof_digest_hex: String,
    workload_id_hex: String,
    expected_report_data_digest_sha256: String,
    expected_report_data_hex: String,
}

#[cw_serde]
struct LifecycleVector {
    name: String,
    scheme_name: String,
    scheme_id_hex: String,
    status: String,
    sunset_timestamp: u64,
    now_timestamp: u64,
    requires_tee_co_attestation: bool,
    expected_active: bool,
    expected_reason: String,
}

fn make_valid_bn254_vk() -> Binary {
    let vk = VerifyingKey::<Bn254> {
        alpha_g1: BnG1::generator(),
        beta_g2: BnG2::generator(),
        gamma_g2: BnG2::generator(),
        delta_g2: BnG2::generator(),
        gamma_abc_g1: vec![BnG1::generator(), BnG1::generator(), BnG1::generator()],
    };
    let mut bytes = Vec::new();
    vk.serialize_compressed(&mut bytes).unwrap();
    Binary::from(bytes)
}

fn make_valid_bls12_381_vk() -> Binary {
    let vk = VerifyingKey::<Bls12_381> {
        alpha_g1: BlsG1::generator(),
        beta_g2: BlsG2::generator(),
        gamma_g2: BlsG2::generator(),
        delta_g2: BlsG2::generator(),
        gamma_abc_g1: vec![BlsG1::generator(), BlsG1::generator(), BlsG1::generator()],
    };
    let mut bytes = Vec::new();
    vk.serialize_compressed(&mut bytes).unwrap();
    Binary::from(bytes)
}

fn parse_status(s: &str) -> ProofSchemeStatus {
    match s {
        "Active" => ProofSchemeStatus::Active,
        "Deprecated" => ProofSchemeStatus::Deprecated,
        "Revoked" => ProofSchemeStatus::Revoked,
        other => panic!("status desconhecido: {other}"),
    }
}

fn backend_for(name: &str) -> VerifierBackend {
    match name {
        "PROOF_SCHEME_BN254_GROTH16" => VerifierBackend::Bn254Groth16,
        "PROOF_SCHEME_BLS12_381_GROTH16" => VerifierBackend::Bls12381Groth16,
        "PROOF_SCHEME_PQ_STARK_HASH" => VerifierBackend::PqHashStark,
        other => panic!("esquema desconhecido: {other}"),
    }
}

#[test]
fn cosmwasm_proof_scheme_router_matches_shared_golden_vectors() {
    let raw = include_str!("../../../golden-vectors/cross-vm-vectors.json");
    let root: GoldenVectorsRoot =
        from_json(raw.as_bytes()).expect("JSON de vetores dourados válido");

    // 1. Verifica mapeamento exato de nomes simbólicos para IDs keccak256 da EVM.
    for (name, expected_hex) in &root.proof_scheme_router.canonical_scheme_ids {
        assert_eq!(
            scheme_id_to_keccak_hex(name),
            Some(expected_hex.as_str()),
            "digest keccak256 divergente para {name}"
        );
    }

    // 2. Executa todos os vetores de ciclo de vida sincronizando snapshot assinado pelo hub EVM
    //    com o hex keccak256 e consultando tanto pelo nome quanto pelo hex.
    let hub_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let hub_pk = Binary::from(hub_sk.verifying_key().to_bytes().to_vec());

    for v in &root.proof_scheme_router.lifecycle_vectors {
        let mut deps = mock_dependencies();
        let relayer = deps.api.addr_make("relayer");
        let mut env = mock_env();
        env.block.time = Timestamp::from_seconds(v.now_timestamp);

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            InstantiateMsg {
                governance: Some(relayer.to_string()),
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: hub_pk.clone(),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![],
                authorized_tee_pubkeys_hex: vec![],
            },
        )
        .unwrap();

        let backend = backend_for(&v.scheme_name);
        let status = parse_status(&v.status);
        let verifying_key = if status == ProofSchemeStatus::Active {
            match backend {
                VerifierBackend::Bn254Groth16 => Some(make_valid_bn254_vk()),
                VerifierBackend::Bls12381Groth16 => Some(make_valid_bls12_381_vk()),
                VerifierBackend::PqHashStark => None,
            }
        } else {
            None
        };

        let snapshot = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: v.now_timestamp,
            expires_at: v.now_timestamp + 3600,
            scheme_policies: vec![ProofSchemePolicy {
                scheme_id: v.scheme_id_hex.clone(),
                backend,
                status,
                sunset_timestamp: v.sunset_timestamp,
                requires_tee_co_attestation: v.requires_tee_co_attestation,
                pinned_image_id_hex: "00".repeat(32),
                verifying_key,
                stark_params: None,
            }],
            model_bindings: vec![],
        };
        let digest = compute_policy_snapshot_digest(&snapshot);
        let sig = Binary::from(hub_sk.sign(&digest).to_bytes().to_vec());

        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&relayer, &[]),
            ExecuteMsg::SyncProofPolicySnapshot {
                snapshot,
                signature: sig,
            },
        )
        .unwrap();

        for query_key in [&v.scheme_name, &v.scheme_id_hex] {
            let bin = query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::EvaluateScheme {
                    scheme_id: query_key.clone(),
                },
            )
            .unwrap();
            let resp: EvaluateSchemeResponse = from_json(&bin).unwrap();
            assert_eq!(
                resp.active, v.expected_active,
                "active divergente em {} ({query_key})",
                v.name
            );
            assert_eq!(
                resp.reason_code, v.expected_reason,
                "reason_code divergente em {} ({query_key})",
                v.name
            );
        }
    }

    // 3. Verifica paridade byte-a-byte da derivação `ARKHE-TEE-COATTEST-V2` com `workload_id`
    //    entre CosmWasm (`proof-scheme-router`), Rust canônico (`arkhe-tee`) e EVM (`WavsSgxTeeVerifier.sol`).
    assert!(
        root.proof_scheme_router.tee_co_attestation_v2_vectors.len() >= 2,
        "cross-vm-vectors.json deve conter ao menos 2 vetores tee_co_attestation_v2_vectors"
    );
    for v in &root.proof_scheme_router.tee_co_attestation_v2_vectors {
        assert_eq!(
            v.domain.as_bytes(),
            CO_ATTESTATION_DOMAIN,
            "domínio divergente em {}",
            v.name
        );
        assert_eq!(
            scheme_id_to_keccak_hex(&v.scheme_name),
            Some(v.scheme_id_hex.as_str()),
            "scheme_id_hex divergente em {}",
            v.name
        );

        let action_digest = decode_hex32(&v.action_digest_hex).expect("action_digest_hex válido");
        let proof_digest = decode_hex32(&v.proof_digest_hex).expect("proof_digest_hex válido");
        let workload_id = decode_hex32(&v.workload_id_hex).expect("workload_id_hex válido");
        let expected_digest = decode_hex32(&v.expected_report_data_digest_sha256)
            .expect("expected_report_data_digest_sha256 válido");
        let expected_report_data =
            decode_hex(&v.expected_report_data_hex).expect("expected_report_data_hex válido");

        let actual = derive_co_attestation_report_data(
            &v.scheme_name,
            &action_digest,
            &workload_id,
            &proof_digest,
        );
        assert_eq!(
            &actual[..32],
            &expected_digest,
            "digest report_data V2 divergente em {}",
            v.name
        );
        assert_eq!(&actual[32..], &[0u8; 32]);
        assert_eq!(
            actual.as_slice(),
            expected_report_data.as_slice(),
            "report_data completo de 64 bytes divergente em {}",
            v.name
        );
        assert_eq!(
            actual,
            arkhe_tee::co_attestation::derive_co_attestation_report_data_with_workload_bytes(
                v.scheme_name.as_bytes(),
                &action_digest,
                &proof_digest,
                &workload_id,
            ),
            "divergência entre proof-scheme-router e arkhe-tee em {}",
            v.name
        );

        // Garante que a ordem invertida legada (`workload_id || proof_digest`) não colide.
        let swapped = derive_co_attestation_report_data(
            &v.scheme_name,
            &action_digest,
            &proof_digest,
            &workload_id,
        );
        assert_ne!(
            &swapped[..32],
            &expected_digest,
            "inversão workload_id/proof_digest não deveria coincidir em {}",
            v.name
        );
    }
}
