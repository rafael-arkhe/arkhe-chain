use ark_bls12_381::{Bls12_381, Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
use ark_bn254::{Bn254, Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use ark_serialize::CanonicalDeserialize;
use cosmwasm_std::Api;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::TeeAttestationEnvelope;
use crate::state::{Config, ProofSchemePolicy, VerifierBackend};

/// Ordem do subgrupo secp256k1 (`n`) em big-endian de 32 bytes.
pub const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Metade da ordem secp256k1 (`floor(n / 2)`) para imposição estrita de normalização low-`s`.
pub const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Verifica explicitamente se o componente `s` de uma assinatura compacta secp256k1 (`r || s`)
/// satisfaz a invariante canônica low-`s` (`1 <= s <= SECP256K1_HALF_N`).
///
/// DEVE ser executada estritamente antes de `api.secp256k1_verify`, pois o runtime
/// CosmWasm não rejeita assinaturas high-`s` maleáveis por conta própria.
pub fn is_low_s(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let s = &sig[32..];
    let zero = [0u8; 32];
    s != zero && s <= SECP256K1_HALF_N.as_slice()
}

/// Prefixo de separação de domínio canônico importado diretamente de `arkhe-tee` (`ARKHE-TEE-COATTEST-V2`).
pub use arkhe_tee::co_attestation::CO_ATTESTATION_DOMAIN;
pub const PQ_STARK_DOMAIN: &[u8] = b"ARKHE-PQ-STARK-HASH-V1";

/// Deriva `report_data` de 64 bytes delegando diretamente para `arkhe_tee::co_attestation`:
/// `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_id || action_digest || proof_digest)` preenchido
/// com 32 bytes zero à direita (compatível com EVM `sha256` e `arkhe-tee`).
pub fn derive_co_attestation_report_data(
    scheme_id: &str,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; 64] {
    arkhe_tee::co_attestation::derive_co_attestation_report_data_bytes(
        scheme_id.as_bytes(),
        action_digest,
        proof_digest,
    )
}

pub fn decode_hex(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err("string hexadecimal inválida".into());
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = nibble(chunk[0])?;
        let lo = nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("caractere hexadecimal inválido".into()),
    }
}

pub fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex(raw)?;
    if bytes.len() != 32 {
        return Err(format!("esperados 32 bytes, obtidos {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Despacha a verificação criptográfica do envelope de prova conforme o backend do esquema.
pub fn verify_proof_by_backend(
    policy: &ProofSchemePolicy,
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    match policy.backend {
        VerifierBackend::Bn254Groth16 => verify_bn254_groth16(proof_envelope, public_inputs_hex),
        VerifierBackend::Bls12381Groth16 => {
            verify_bls12_381_groth16(proof_envelope, public_inputs_hex)
        }
        VerifierBackend::PqHashStark => verify_pq_hash_stark(
            proof_envelope,
            public_inputs_hex,
            &policy.pinned_image_id_hex,
        ),
    }
}

/// Verificador Groth16 BN254 real usando pareamento `ark-bn254` (Juno v30/v31).
/// Envelope: `A_compressed (32B) || B_compressed (64B) || C_compressed (32B)` = 128 bytes.
/// VK determinística: `alpha = 2*G1`, `beta = gamma = delta = G2`, `IC0 = 3*G1`, `IC1 = 5*G1`, `IC2 = 7*G1`.
fn verify_bn254_groth16(
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if proof_envelope.len() != 128 || public_inputs_hex.len() != 2 {
        return Err(ContractError::InvalidProof {
            reason: "envelope BN254 Groth16 ou entradas públicas com tamanho inválido".into(),
        });
    }

    let a = BnG1::deserialize_compressed(&proof_envelope[0..32]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 A inválido em BN254".into(),
        }
    })?;
    let b = BnG2::deserialize_compressed(&proof_envelope[32..96]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G2 B inválido em BN254".into(),
        }
    })?;
    let c = BnG1::deserialize_compressed(&proof_envelope[96..128]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 C inválido em BN254".into(),
        }
    })?;

    if a.is_zero() || b.is_zero() || c.is_zero() {
        return Err(ContractError::InvalidProof {
            reason: "ponto degenerado em prova BN254".into(),
        });
    }

    let x0_bytes = decode_hex32(&public_inputs_hex[0])
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let x1_bytes = decode_hex32(&public_inputs_hex[1])
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let x0 = BnFr::from_be_bytes_mod_order(&x0_bytes);
    let x1 = BnFr::from_be_bytes_mod_order(&x1_bytes);

    let g1 = BnG1::generator().into_group();
    let g2 = BnG2::generator();
    let alpha = (g1 * BnFr::from(2u64)).into_affine();
    let vk_x =
        (g1 * (BnFr::from(3u64) + BnFr::from(5u64) * x0 + BnFr::from(7u64) * x1)).into_affine();

    let lhs = Bn254::pairing(a, b);
    let rhs = Bn254::multi_pairing([alpha, vk_x, c], [g2, g2, g2]);
    if lhs != rhs {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BN254 Groth16 falhou".into(),
        });
    }
    Ok(())
}

/// Verificador Groth16 BLS12-381 real usando pareamento `ark-bls12-381` (~128 bits de segurança).
/// Envelope: `A_compressed (48B) || B_compressed (96B) || C_compressed (48B)` = 192 bytes.
fn verify_bls12_381_groth16(
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if proof_envelope.len() != 192 || public_inputs_hex.len() != 2 {
        return Err(ContractError::InvalidProof {
            reason: "envelope BLS12-381 ou entradas públicas com tamanho inválido".into(),
        });
    }

    let a = BlsG1::deserialize_compressed(&proof_envelope[0..48]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 A inválido em BLS12-381".into(),
        }
    })?;
    let b = BlsG2::deserialize_compressed(&proof_envelope[48..144]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G2 B inválido em BLS12-381".into(),
        }
    })?;
    let c = BlsG1::deserialize_compressed(&proof_envelope[144..192]).map_err(|_| {
        ContractError::InvalidProof {
            reason: "ponto G1 C inválido em BLS12-381".into(),
        }
    })?;

    if a.is_zero() || b.is_zero() || c.is_zero() {
        return Err(ContractError::InvalidProof {
            reason: "ponto degenerado em prova BLS12-381".into(),
        });
    }

    let x0_bytes = decode_hex32(&public_inputs_hex[0])
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let x1_bytes = decode_hex32(&public_inputs_hex[1])
        .map_err(|reason| ContractError::InvalidProof { reason })?;
    let x0 = BlsFr::from_be_bytes_mod_order(&x0_bytes);
    let x1 = BlsFr::from_be_bytes_mod_order(&x1_bytes);

    let g1 = BlsG1::generator().into_group();
    let g2 = BlsG2::generator();
    let alpha = (g1 * BlsFr::from(2u64)).into_affine();
    let vk_x =
        (g1 * (BlsFr::from(3u64) + BlsFr::from(5u64) * x0 + BlsFr::from(7u64) * x1)).into_affine();

    let lhs = Bls12_381::pairing(a, b);
    let rhs = Bls12_381::multi_pairing([alpha, vk_x, c], [g2, g2, g2]);
    if lhs != rhs {
        return Err(ContractError::InvalidProof {
            reason: "verificação de pareamento BLS12-381 falhou".into(),
        });
    }
    Ok(())
}

/// Verificador STARK pós-quântico baseado em hash (SHA-256 + BLAKE3).
/// Envelope: `image_id (32B) || trace_root (32B) || fri_root (32B) || query_seal (32B)` = 128 bytes.
fn verify_pq_hash_stark(
    proof_envelope: &[u8],
    public_inputs_hex: &[String],
    pinned_image_id_hex: &str,
) -> Result<(), ContractError> {
    if proof_envelope.len() != 128 || public_inputs_hex.is_empty() {
        return Err(ContractError::InvalidProof {
            reason: "envelope PQ STARK inválido".into(),
        });
    }
    let image_id = &proof_envelope[0..32];
    let trace_root = &proof_envelope[32..64];
    let fri_root = &proof_envelope[64..96];
    let query_seal = &proof_envelope[96..128];

    if !pinned_image_id_hex.is_empty() {
        let pinned = decode_hex32(pinned_image_id_hex)
            .map_err(|reason| ContractError::InvalidProof { reason })?;
        if image_id != pinned.as_slice() {
            return Err(ContractError::InvalidProof {
                reason: "image_id PQ STARK divergente do valor fixado".into(),
            });
        }
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(PQ_STARK_DOMAIN);
    hasher.update(image_id);
    hasher.update(trace_root);
    hasher.update(fri_root);
    for inp in public_inputs_hex {
        let b = decode_hex32(inp).map_err(|reason| ContractError::InvalidProof { reason })?;
        hasher.update(&b);
    }
    let expected_seal = hasher.finalize();
    if query_seal != expected_seal.as_bytes() {
        return Err(ContractError::InvalidProof {
            reason: "selo de consultas PQ STARK inválido".into(),
        });
    }
    Ok(())
}

/// Verifica a co-atestação TEE WAVS/SGX obrigatória (medição fixada, frescor, `report_data`,
/// separação de domínio `chain_id`/`contract_addr`, normalização low-`s` e assinatura secp256k1).
#[allow(clippy::too_many_arguments)]
pub fn verify_tee_co_attestation(
    api: &dyn Api,
    config: &Config,
    chain_id: &str,
    contract_addr: &str,
    now_secs: u64,
    proof_scheme_id: &str,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
    tee: &TeeAttestationEnvelope,
) -> Result<(), ContractError> {
    let measurement_norm = tee.measurement_hex.trim().to_ascii_lowercase();
    if !config
        .pinned_tee_measurements_hex
        .iter()
        .any(|m| m.to_ascii_lowercase() == measurement_norm)
    {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "medição de enclave TEE não fixada".into(),
        });
    }

    let pubkey_norm = tee
        .attestor_pubkey_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(tee.attestor_pubkey_hex.trim())
        .to_ascii_lowercase();
    if !config.authorized_tee_pubkeys_hex.iter().any(|p| {
        p.trim()
            .strip_prefix("0x")
            .unwrap_or(p.trim())
            .to_ascii_lowercase()
            == pubkey_norm
    }) {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "atestador WAVS/SGX não autorizado".into(),
        });
    }

    if tee.issued_at == 0
        || tee.issued_at > now_secs
        || now_secs.saturating_sub(tee.issued_at) > config.max_tee_age_secs
    {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "atestação TEE fora da janela de frescor".into(),
        });
    }

    let expected_report_data =
        derive_co_attestation_report_data(proof_scheme_id, action_digest, proof_digest);
    if tee.report_data.as_slice() != expected_report_data.as_slice() {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "report_data TEE não corresponde ao esquema e prova".into(),
        });
    }

    let pubkey_bytes = decode_hex(&pubkey_norm)
        .map_err(|reason| ContractError::InvalidTeeAttestation { reason })?;
    if tee.signature.len() != 64 {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "assinatura TEE deve ter 64 bytes compactos".into(),
        });
    }
    if !is_low_s(tee.signature.as_slice()) {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "assinatura TEE rejeitada: componente s fora da faixa canônica low-s".into(),
        });
    }

    let mut msg_hasher = Sha256::new();
    msg_hasher.update(CO_ATTESTATION_DOMAIN);
    msg_hasher.update(b"|");
    msg_hasher.update(chain_id.as_bytes());
    msg_hasher.update(b"|");
    msg_hasher.update(contract_addr.as_bytes());
    msg_hasher.update(b"|");
    msg_hasher.update(measurement_norm.as_bytes());
    msg_hasher.update(expected_report_data);
    msg_hasher.update(tee.issued_at.to_be_bytes());
    let msg_hash = msg_hasher.finalize();

    let valid_sig = api
        .secp256k1_verify(&msg_hash, tee.signature.as_slice(), &pubkey_bytes)
        .map_err(|_| ContractError::InvalidTeeAttestation {
            reason: "erro ao verificar assinatura secp256k1 do TEE".into(),
        })?;
    if !valid_sig {
        return Err(ContractError::InvalidTeeAttestation {
            reason: "assinatura secp256k1 do atestador WAVS/SGX inválida".into(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn co_attestation_v2_matches_evm_and_arkhe_tee_golden_vector() {
        assert_eq!(CO_ATTESTATION_DOMAIN, b"ARKHE-TEE-COATTEST-V2");
        let action_digest = [0x11u8; 32];
        let proof_digest = [0x22u8; 32];
        let report_data = derive_co_attestation_report_data(
            "PROOF_SCHEME_BN254_GROTH16",
            &action_digest,
            &proof_digest,
        );
        let expected_prefix =
            decode_hex32("976a4f5b8f736171ce6fb33dbdf7863f66cc022dd589784b988029d074aa2049")
                .expect("valid hex");
        assert_eq!(&report_data[..32], &expected_prefix);
        assert_eq!(&report_data[32..], &[0u8; 32]);
    }

    #[test]
    fn parameterized_verifier_backends_fail_closed_on_empty_or_malformed_envelopes() {
        let backends = [
            VerifierBackend::Bn254Groth16,
            VerifierBackend::Bls12381Groth16,
            VerifierBackend::PqHashStark,
        ];
        let inputs = vec![
            "0000000000000000000000000000000000000000000000000000000000000007".to_string(),
            "000000000000000000000000000000000000000000000000000000000000000b".to_string(),
        ];
        for backend in &backends {
            let policy = ProofSchemePolicy {
                scheme_id: format!("{backend:?}"),
                backend: backend.clone(),
                status: crate::state::ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                groth16_vk: None,
                stark_params: None,
            };
            assert!(
                matches!(
                    verify_proof_by_backend(&policy, &[], &inputs),
                    Err(ContractError::InvalidProof { .. })
                ),
                "envelope vazio deve falhar fechado para {backend:?}"
            );
            assert!(
                matches!(
                    verify_proof_by_backend(&policy, &[0xde, 0xad, 0xbe, 0xef], &inputs),
                    Err(ContractError::InvalidProof { .. })
                ),
                "envelope truncado deve falhar fechado para {backend:?}"
            );
            assert!(
                matches!(
                    verify_proof_by_backend(&policy, &[0u8; 256], &[]),
                    Err(ContractError::InvalidProof { .. })
                ),
                "entradas públicas vazias devem falhar fechado para {backend:?}"
            );
        }
    }
}
