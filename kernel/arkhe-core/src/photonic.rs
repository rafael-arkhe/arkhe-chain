//! Contrato canônico `PhotonicH5BundleV1` para recibos fotônicos de *Execution Finality*
//! (Perfis IETF 204 / 205 / Optical-Lane), encadeamento Ring 6 de *bias drift* e
//! reconciliação de *fingerprints* de I/O em H5.
//!
//! Este módulo define apenas o contrato de dados, as constantes de separação de domínio
//! e a derivação determinística de digests BLAKE3 sobre JSON canônico, sem depender de
//! estado mutável do runtime ou de `arkhe-kernel`.

use crate::Digest32;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Identificador canônico de esquema do bundle H5 fotônico v1.
pub const PHOTONIC_H5_BUNDLE_SCHEMA_V1: &str = "arkhe-photonic-h5-bundle/v1";

/// Identificador canônico de esquema do veredito emitido pelo verificador externo.
pub const PHOTONIC_H5_VERDICT_SCHEMA_V1: &str = "arkhe-photonic-h5-verdict/v1";

/// Caminho canônico de escalonamento Ring 6 para execução fotônica governada.
pub const RING6_PHOTONIC_ESCALATION_PATH: &str =
    "L4 -> RING 6 (R1-R9) [OPTICAL->R5, BIAS_DRIFT->R6, H5->R8, FINALITY->G0]";

/// Rota canônica de reconciliação de *fingerprints* de I/O em H5.
pub const PHOTONIC_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + OPTICAL_IO + V1";

/// Estado canônico de consumo no *finality sink* fotônico.
pub const PHOTONIC_FS_STATE_CONSUMED: &str = "consumed";

/// Decisão G0 canônica exigida para autorização fotônica.
pub const PHOTONIC_G0_DECISION_ALLOW: &str = "allow";

/// Teto máximo permitido (em ppm) para desvio de polarização (*bias drift*) no Ring 6.
pub const MAX_ALLOWED_BIAS_DRIFT_CEILING_PPM: u64 = 10_000;

/// Digest gênese (32 bytes nulos em hex) para o primeiro elo da cadeia Ring 6.
pub const RING6_GENESIS_PREV_DIGEST_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Separador de domínio BLAKE3 para `OpticalCandidateAct`.
pub const DOMAIN_OPTICAL_CANDIDATE_ACT: &[u8] = b"ARKHE:PHOTONIC:CANDIDATE_ACT:v1\0";

/// Separador de domínio BLAKE3 para cada entrada de `Ring6BiasDriftChain`.
pub const DOMAIN_RING6_BIAS_DRIFT: &[u8] = b"ARKHE:PHOTONIC:RING6_BIAS_DRIFT:v1\0";

/// Separador de domínio BLAKE3 para reconciliação de *fingerprints* de I/O em H5.
pub const DOMAIN_H5_IO_RECONCILIATION: &[u8] = b"ARKHE:PHOTONIC:H5_IO_RECONCILIATION:v1\0";

/// Separador de domínio BLAKE3 para o corpo não assinado de `FinalityReceipt`.
pub const DOMAIN_FINALITY_RECEIPT: &[u8] = b"ARKHE:PHOTONIC:FINALITY_RECEIPT:v1\0";

/// Separador de domínio BLAKE3 para re-derivação independente da autorização.
pub const DOMAIN_AUTHORIZATION_DERIVATION: &[u8] = b"ARKHE:PHOTONIC:AUTHORIZATION:v1\0";

/// Separador de domínio da mensagem assinada em Ed25519 pelo emissor de finalidade.
pub const DOMAIN_FINALITY_SIGNING: &[u8] = b"ARKHE:PHOTONIC:FINALITY_SIG:v1\0";

/// Perfis fotônicos suportados para *Execution Finality*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhotonicProfile {
    #[serde(rename = "IETF-204")]
    Ietf204,
    #[serde(rename = "IETF-205")]
    Ietf205,
    #[serde(rename = "Optical-Lane")]
    OpticalLane,
}

impl PhotonicProfile {
    /// Retorna o identificador canônico em texto do perfil.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ietf204 => "IETF-204",
            Self::Ietf205 => "IETF-205",
            Self::OpticalLane => "Optical-Lane",
        }
    }
}

/// Ato candidato óptico submetido à finalidade de execução.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpticalCandidateAct {
    pub act_id: String,
    pub profile: PhotonicProfile,
    pub lane_id: String,
    pub wavelength_nm: u32,
    pub input_fingerprint_blake3: String,
    pub output_fingerprint_blake3: String,
    pub single_use_nonce_hex: String,
    pub issued_at_unix: u64,
    pub candidate_act_digest: String,
}

/// Entrada individual encadeada de desvio de polarização (*bias drift*) no Ring 6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ring6BiasDriftEntry {
    pub sequence: u64,
    pub prev_entry_digest: String,
    pub bias_drift_ppm: i64,
    pub observed_at_unix: u64,
    pub entry_digest: String,
}

/// Cadeia Ring 6 de telemetria de *bias drift* vinculada ao bundle H5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ring6BiasDriftChain {
    pub escalation_path: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub max_bias_drift_ppm: u64,
    pub entries: Vec<Ring6BiasDriftEntry>,
    pub chain_head_digest: String,
}

/// Registro de reconciliação de *fingerprints* de I/O em H5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H5IoReconciliation {
    pub reconciliation_route: String,
    pub fs_state: String,
    pub candidate_act_digest: String,
    pub input_fingerprint_blake3: String,
    pub output_fingerprint_blake3: String,
    pub ring6_chain_head_digest: String,
    pub single_use_nonce_hex: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub h5_anchor_digest: String,
}

/// Recibo fotônico de *Execution Finality* assinado em Ed25519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityReceipt {
    pub receipt_id: String,
    pub profile: PhotonicProfile,
    pub fs_state: String,
    pub g0_decision: String,
    pub candidate_act_digest: String,
    pub ring6_chain_head_digest: String,
    pub h5_anchor_digest: String,
    pub single_use_nonce_hex: String,
    pub issued_at_unix: u64,
    pub signer_key_id: String,
    pub receipt_digest: String,
    pub authorization_digest: String,
    pub signature_hex: String,
}

/// Bundle completo `H5` v1 consumido pelo verificador externo independente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5BundleV1 {
    pub schema: String,
    pub candidate_act: OpticalCandidateAct,
    pub ring6_bias_drift: Ring6BiasDriftChain,
    pub h5_reconciliation: H5IoReconciliation,
    pub finality_receipt: FinalityReceipt,
}

/// Normaliza recursivamente um [`Value`] JSON com chaves ordenadas lexicograficamente
/// e retorna os bytes UTF-8 compactos canônicos.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let normalized = sort_json_value(value);
    serde_json::to_vec(&normalized).expect("serialização JSON canônica não pode falhar")
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, Value> = map
                .iter()
                .map(|(k, v)| (k.as_str(), sort_json_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

/// Calcula o digest BLAKE3 separado por domínio sobre o JSON canônico do payload.
pub fn blake3_domain_json(domain: &[u8], payload: &Value) -> Digest32 {
    Digest32::blake3(domain, &canonical_json_bytes(payload))
}

/// Deriva o `candidate_act_digest` canônico de um [`OpticalCandidateAct`].
pub fn derive_candidate_act_digest(act: &OpticalCandidateAct) -> Digest32 {
    let payload = serde_json::json!({
        "act_id": act.act_id,
        "input_fingerprint_blake3": act.input_fingerprint_blake3,
        "issued_at_unix": act.issued_at_unix,
        "lane_id": act.lane_id,
        "output_fingerprint_blake3": act.output_fingerprint_blake3,
        "profile": act.profile.as_str(),
        "single_use_nonce_hex": act.single_use_nonce_hex,
        "wavelength_nm": act.wavelength_nm,
    });
    blake3_domain_json(DOMAIN_OPTICAL_CANDIDATE_ACT, &payload)
}

/// Deriva o `entry_digest` canônico de um elo [`Ring6BiasDriftEntry`].
pub fn derive_bias_drift_entry_digest(entry: &Ring6BiasDriftEntry) -> Digest32 {
    let payload = serde_json::json!({
        "bias_drift_ppm": entry.bias_drift_ppm,
        "observed_at_unix": entry.observed_at_unix,
        "prev_entry_digest": entry.prev_entry_digest,
        "sequence": entry.sequence,
    });
    blake3_domain_json(DOMAIN_RING6_BIAS_DRIFT, &payload)
}

/// Deriva o `h5_anchor_digest` canônico de um [`H5IoReconciliation`].
pub fn derive_h5_anchor_digest(reconciliation: &H5IoReconciliation) -> Digest32 {
    let payload = serde_json::json!({
        "candidate_act_digest": reconciliation.candidate_act_digest,
        "fs_state": reconciliation.fs_state,
        "input_fingerprint_blake3": reconciliation.input_fingerprint_blake3,
        "output_fingerprint_blake3": reconciliation.output_fingerprint_blake3,
        "policy_epoch": reconciliation.policy_epoch,
        "reconciliation_route": reconciliation.reconciliation_route,
        "ring6_chain_head_digest": reconciliation.ring6_chain_head_digest,
        "safety_plane_epoch": reconciliation.safety_plane_epoch,
        "single_use_nonce_hex": reconciliation.single_use_nonce_hex,
    });
    blake3_domain_json(DOMAIN_H5_IO_RECONCILIATION, &payload)
}

/// Deriva o `receipt_digest` canônico de um [`FinalityReceipt`].
pub fn derive_receipt_digest(receipt: &FinalityReceipt) -> Digest32 {
    let payload = serde_json::json!({
        "candidate_act_digest": receipt.candidate_act_digest,
        "fs_state": receipt.fs_state,
        "g0_decision": receipt.g0_decision,
        "h5_anchor_digest": receipt.h5_anchor_digest,
        "issued_at_unix": receipt.issued_at_unix,
        "profile": receipt.profile.as_str(),
        "ring6_chain_head_digest": receipt.ring6_chain_head_digest,
        "signer_key_id": receipt.signer_key_id,
        "single_use_nonce_hex": receipt.single_use_nonce_hex,
    });
    blake3_domain_json(DOMAIN_FINALITY_RECEIPT, &payload)
}

/// Deriva o `authorization_digest` canônico vinculando ato, cadeia Ring 6, âncora H5,
/// recibo de finalidade e chave pública Ed25519 (em hex minúsculo de 64 caracteres).
pub fn derive_authorization_digest(
    profile: PhotonicProfile,
    candidate_act_digest: &str,
    ring6_chain_head_digest: &str,
    h5_anchor_digest: &str,
    receipt_digest: &str,
    signer_public_key_hex: &str,
) -> Digest32 {
    let payload = serde_json::json!({
        "candidate_act_digest": candidate_act_digest,
        "h5_anchor_digest": h5_anchor_digest,
        "profile": profile.as_str(),
        "receipt_digest": receipt_digest,
        "ring6_chain_head_digest": ring6_chain_head_digest,
        "signer_public_key_hex": signer_public_key_hex,
    });
    blake3_domain_json(DOMAIN_AUTHORIZATION_DERIVATION, &payload)
}

/// Constrói a mensagem exata assinada em Ed25519:
/// `DOMAIN_FINALITY_SIGNING || receipt_digest (32 bytes) || authorization_digest (32 bytes)`.
pub fn finality_signing_message(
    receipt_digest: &Digest32,
    authorization_digest: &Digest32,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN_FINALITY_SIGNING.len() + 64);
    msg.extend_from_slice(DOMAIN_FINALITY_SIGNING);
    msg.extend_from_slice(receipt_digest.as_bytes());
    msg.extend_from_slice(authorization_digest.as_bytes());
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_keys_deterministically() {
        let a = serde_json::json!({"z": 1, "a": {"d": 4, "b": 2}});
        let b = serde_json::json!({"a": {"b": 2, "d": 4}, "z": 1});
        assert_eq!(canonical_json_bytes(&a), canonical_json_bytes(&b));
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&a)).unwrap(),
            r#"{"a":{"b":2,"d":4},"z":1}"#
        );
    }

    #[test]
    fn authorization_digest_changes_when_pubkey_or_profile_changes() {
        let base = derive_authorization_digest(
            PhotonicProfile::Ietf204,
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            &"d".repeat(64),
            &"1".repeat(64),
        );
        let diff_key = derive_authorization_digest(
            PhotonicProfile::Ietf204,
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            &"d".repeat(64),
            &"2".repeat(64),
        );
        let diff_profile = derive_authorization_digest(
            PhotonicProfile::OpticalLane,
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            &"d".repeat(64),
            &"1".repeat(64),
        );
        assert_ne!(base, diff_key);
        assert_ne!(base, diff_profile);
    }

    #[test]
    fn finality_signing_message_binds_domain_receipt_and_authorization() {
        let r = Digest32::new([0x11; 32]);
        let a = Digest32::new([0x22; 32]);
        let msg = finality_signing_message(&r, &a);
        assert_eq!(msg.len(), DOMAIN_FINALITY_SIGNING.len() + 64);
        assert!(msg.starts_with(DOMAIN_FINALITY_SIGNING));
        assert_eq!(
            &msg[DOMAIN_FINALITY_SIGNING.len()..DOMAIN_FINALITY_SIGNING.len() + 32],
            &[0x11; 32]
        );
        assert_eq!(&msg[DOMAIN_FINALITY_SIGNING.len() + 32..], &[0x22; 32]);
    }
}
