use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Api, Binary, QuerierWrapper};
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::TeeAttestationEnvelope;
use crate::state::Config;

/// Mensagem padrão de consulta (`WasmQuery::Smart`) enviada a contratos verificadores plugáveis.
#[cw_serde]
pub enum VerifierQueryMsg {
    VerifyProofEnvelope {
        proof_scheme_id: String,
        proof_envelope: Binary,
        public_inputs_hex: Vec<String>,
    },
}

/// Resposta padrão retornada por contratos verificadores plugáveis.
#[cw_serde]
pub struct VerifyProofEnvelopeResponse {
    pub valid: bool,
    pub reason_code: String,
}

/// Delega a verificação criptográfica de um envelope de prova para o contrato verificador
/// registrado via `deps.querier.query_wasm_smart`, falhando fechado em qualquer erro ou `valid == false`.
pub fn verify_proof_via_contract(
    querier: &QuerierWrapper,
    verifier_addr: &Addr,
    proof_scheme_id: &str,
    proof_envelope: &Binary,
    public_inputs_hex: &[String],
) -> Result<(), ContractError> {
    if proof_envelope.is_empty() {
        return Err(ContractError::InvalidProof {
            reason: "envelope de prova vazio".into(),
        });
    }

    let query_msg = VerifierQueryMsg::VerifyProofEnvelope {
        proof_scheme_id: proof_scheme_id.to_string(),
        proof_envelope: proof_envelope.clone(),
        public_inputs_hex: public_inputs_hex.to_vec(),
    };

    let resp: VerifyProofEnvelopeResponse = querier
        .query_wasm_smart(verifier_addr.as_str(), &query_msg)
        .map_err(|err| ContractError::InvalidProof {
            reason: format!("falha ao consultar contrato verificador: {err}"),
        })?;

    if !resp.valid {
        let reason = if resp.reason_code.trim().is_empty() {
            "REJECTED_INVALID_PROOF".to_string()
        } else {
            resp.reason_code
        };
        return Err(ContractError::InvalidProof { reason });
    }

    Ok(())
}

/// Prefixo de separação de domínio canônico importado diretamente de `arkhe-tee` (`ARKHE-TEE-COATTEST-V2`).
pub use arkhe_tee::co_attestation::CO_ATTESTATION_DOMAIN;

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

/// Verifica a co-atestação TEE WAVS/SGX obrigatória (medição fixada, frescor, `report_data` e assinatura secp256k1).
pub fn verify_tee_co_attestation(
    api: &dyn Api,
    config: &Config,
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

    let mut msg_hasher = Sha256::new();
    msg_hasher.update(CO_ATTESTATION_DOMAIN);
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
    fn verifier_query_seam_wire_format_and_fail_closed_behavior() {
        let payload = VerifierQueryMsg::VerifyProofEnvelope {
            proof_scheme_id: "PROOF_SCHEME_BN254_GROTH16".to_string(),
            proof_envelope: Binary::from(b"{\"a\":{\"x\":\"0x01\",\"y\":\"0x02\"}}".as_slice()),
            public_inputs_hex: vec!["0x01".to_string(), "0x02".to_string()],
        };
        let encoded = cosmwasm_std::to_json_binary(&payload).expect("serialização JSON da junta");
        let decoded: VerifierQueryMsg =
            cosmwasm_std::from_json(&encoded).expect("desserialização JSON da junta");
        assert_eq!(decoded, payload);

        // Valida que erros de consulta e envelopes vazios falham fechado.
        let deps = cosmwasm_std::testing::mock_dependencies();
        let verifier = Addr::unchecked("verifier-contract");
        let empty_err = verify_proof_via_contract(
            &deps.as_ref().querier,
            &verifier,
            "PROOF_SCHEME_BN254_GROTH16",
            &Binary::default(),
            &[],
        )
        .unwrap_err();
        assert!(matches!(empty_err, ContractError::InvalidProof { .. }));

        let query_err = verify_proof_via_contract(
            &deps.as_ref().querier,
            &verifier,
            "PROOF_SCHEME_BN254_GROTH16",
            &Binary::from(vec![1u8, 2, 3]),
            &["0x01".to_string()],
        )
        .unwrap_err();
        assert!(matches!(query_err, ContractError::InvalidProof { .. }));
    }
}
