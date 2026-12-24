//! Esquema canônico `PhotonicH5BundleV1` para recibos fotônicos de
//! *Execution Finality* (Perfis IETF 204, IETF 205 e OpticalLane) encadeados
//! em `H5` + `Ring 6`.
//!
//! Este módulo define exclusivamente o contrato de dados, domínios criptográficos
//! e serialização JSON canônica determinística para exportação de bundles
//! auditáveis por verificadores externos independentes.

use crate::Digest32;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Identificador canônico de esquema do bundle fotônico V1/H5.
pub const PHOTONIC_H5_BUNDLE_SCHEMA: &str = "arkhe-photonic-receipt-v1-h5/v1";

/// Domínio BLAKE3 para o digest do descritor candidato óptico.
pub const DOMAIN_OPTICAL_ACT: &[u8] = b"ARKHE:PHOTONIC:OPTICAL_ACT:v1\0";
/// Domínio BLAKE3 para o digest da evidência gNMI óptica.
pub const DOMAIN_GNMI_EVIDENCE: &[u8] = b"ARKHE:PHOTONIC:GNMI_EVIDENCE:v1\0";
/// Domínio BLAKE3 para a reconciliação de fingerprint de I/O.
pub const DOMAIN_IO_FINGERPRINT: &[u8] = b"ARKHE:PHOTONIC:IO_FINGERPRINT:v1\0";
/// Domínio BLAKE3 para o hash gênese não-zero da cadeia Ring 6.
pub const DOMAIN_RING6_GENESIS: &[u8] = b"ARKHE:PHOTONIC:RING6_GENESIS:v1\0";
/// Domínio BLAKE3 para cada elo encadeado da cadeia Ring 6.
pub const DOMAIN_RING6_LINK: &[u8] = b"ARKHE:PHOTONIC:RING6_LINK:v1\0";
/// Domínio SHA-256 para o digest canônico do recibo de finalidade fotônica.
pub const DOMAIN_FINALITY_RECEIPT: &[u8] = b"ARKHE:PHOTONIC:FINALITY_RECEIPT:v1\0";
/// Domínio para o payload assinado em Ed25519 do recibo de finalidade fotônica.
pub const DOMAIN_FINALITY_SIG: &[u8] = b"ARKHE:PHOTONIC:FINALITY_SIG:v1\0";
/// Domínio SHA-256 para a raiz consolidada `h5_root`.
pub const DOMAIN_H5_ROOT: &[u8] = b"ARKHE:PHOTONIC:H5_ROOT:v1\0";

/// Limite inferior e superior de comprimento de onda suportado (bandas O/E/S/C/L/U em nm).
pub const MIN_WAVELENGTH_NM: u64 = 1260;
pub const MAX_WAVELENGTH_NM: u64 = 1675;

/// Limite absoluto aceito de desvio de bias óptico (em picômetros).
pub const MAX_ABS_BIAS_DRIFT_PM: i64 = 500;

/// OSNR mínimo aceito para admissão fotônica (em mili-dB, equivalente a 10.000 dB).
pub const MIN_OSNR_MDBM: u64 = 10_000;

/// Perfil de finalidade fotônica conforme IETF 204, IETF 205 e OpticalLane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhotonicProfile {
    #[serde(rename = "ietf_204")]
    Ietf204,
    #[serde(rename = "ietf_205")]
    Ietf205,
    #[serde(rename = "optical_lane")]
    OpticalLane,
}

impl PhotonicProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ietf204 => "ietf_204",
            Self::Ietf205 => "ietf_205",
            Self::OpticalLane => "optical_lane",
        }
    }
}

/// Descritor canônico do ato candidato óptico (`OpticalCandidateAct`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpticalCandidateDescriptor {
    pub act_id: String,
    pub channel_id: String,
    pub wavelength_nm: u64,
    pub modulation_format: String,
    pub tx_power_mdbm: i64,
    pub policy_epoch: u64,
    pub nonce: String,
    pub candidate_act_digest_blake3: String,
}

impl OpticalCandidateDescriptor {
    /// Calcula o digest BLAKE3 canônico sobre os campos não-derivados do descritor.
    pub fn compute_digest_blake3(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("act_id", Value::String(self.act_id.clone()));
        map.insert("channel_id", Value::String(self.channel_id.clone()));
        map.insert(
            "modulation_format",
            Value::String(self.modulation_format.clone()),
        );
        map.insert("nonce", Value::String(self.nonce.clone()));
        map.insert("policy_epoch", Value::from(self.policy_epoch));
        map.insert("tx_power_mdbm", Value::from(self.tx_power_mdbm));
        map.insert("wavelength_nm", Value::from(self.wavelength_nm));
        blake3_domain_json_hex(DOMAIN_OPTICAL_ACT, &btreemap_to_value(map))
    }
}

/// Recibo de finalidade fotônica emitido pelo sink de execução.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicFinalityReceipt {
    pub receipt_id: String,
    pub candidate_act_digest_blake3: String,
    pub nonce: String,
    pub policy_epoch: u64,
    pub fs_state: String,
    pub decision: String,
    pub issued_at_unix: u64,
    pub receipt_digest_sha256: String,
    pub signature_hex: String,
}

impl PhotonicFinalityReceipt {
    /// Calcula o digest SHA-256 canônico do corpo do recibo.
    pub fn compute_receipt_digest_sha256(&self, profile: PhotonicProfile) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "candidate_act_digest_blake3",
            Value::String(self.candidate_act_digest_blake3.clone()),
        );
        map.insert("decision", Value::String(self.decision.clone()));
        map.insert("fs_state", Value::String(self.fs_state.clone()));
        map.insert("issued_at_unix", Value::from(self.issued_at_unix));
        map.insert("nonce", Value::String(self.nonce.clone()));
        map.insert("policy_epoch", Value::from(self.policy_epoch));
        map.insert("profile", Value::String(profile.as_str().to_string()));
        sha256_domain_json_hex(DOMAIN_FINALITY_RECEIPT, &btreemap_to_value(map))
    }
}

/// Evidência de telemetria óptica gNMI coletada no plano óptico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GnmiOpticalEvidence {
    pub target_node: String,
    pub path: String,
    pub observed_wavelength_nm: u64,
    pub osnr_mdbm: u64,
    pub bias_drift_pm: i64,
    pub observed_at_unix: u64,
    pub telemetry_digest_blake3: String,
}

impl GnmiOpticalEvidence {
    /// Calcula o digest BLAKE3 canônico sobre a evidência gNMI.
    pub fn compute_telemetry_digest_blake3(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("bias_drift_pm", Value::from(self.bias_drift_pm));
        map.insert("observed_at_unix", Value::from(self.observed_at_unix));
        map.insert(
            "observed_wavelength_nm",
            Value::from(self.observed_wavelength_nm),
        );
        map.insert("osnr_mdbm", Value::from(self.osnr_mdbm));
        map.insert("path", Value::String(self.path.clone()));
        map.insert("target_node", Value::String(self.target_node.clone()));
        blake3_domain_json_hex(DOMAIN_GNMI_EVIDENCE, &btreemap_to_value(map))
    }
}

/// Reconciliação de fingerprint de I/O entre descritor de entrada e evidência gNMI de saída.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoFingerprintReconciliation {
    pub input_digest_blake3: String,
    pub output_digest_blake3: String,
    pub reconciled_digest_blake3: String,
    pub reconciliation_status: String,
}

impl IoFingerprintReconciliation {
    /// Re-deriva o digest BLAKE3 de reconciliação de fingerprint de I/O.
    pub fn compute_reconciled_digest_blake3(
        profile: PhotonicProfile,
        policy_epoch: u64,
        nonce: &str,
        input_digest_blake3: &str,
        output_digest_blake3: &str,
    ) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "input_digest_blake3",
            Value::String(input_digest_blake3.to_string()),
        );
        map.insert("nonce", Value::String(nonce.to_string()));
        map.insert(
            "output_digest_blake3",
            Value::String(output_digest_blake3.to_string()),
        );
        map.insert("policy_epoch", Value::from(policy_epoch));
        map.insert("profile", Value::String(profile.as_str().to_string()));
        blake3_domain_json_hex(DOMAIN_IO_FINGERPRINT, &btreemap_to_value(map))
    }
}

/// Elo individual da cadeia hash-chained `Ring 6` (incluindo rastreamento de bias drift).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ring6ChainLink {
    pub seq: u64,
    pub stage: String,
    pub prev_hash_blake3: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub bias_drift_pm: i64,
    pub payload_digest_blake3: String,
    pub verdict: String,
    pub link_hash_blake3: String,
}

impl Ring6ChainLink {
    /// Hash gênese determinístico e não-zero da cadeia Ring 6.
    pub fn genesis_prev_hash_blake3() -> String {
        Digest32::blake3(DOMAIN_RING6_GENESIS, b"genesis").to_hex()
    }

    /// Calcula o hash BLAKE3 canônico deste elo da cadeia Ring 6.
    pub fn compute_link_hash_blake3(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("bias_drift_pm", Value::from(self.bias_drift_pm));
        map.insert(
            "payload_digest_blake3",
            Value::String(self.payload_digest_blake3.clone()),
        );
        map.insert("policy_epoch", Value::from(self.policy_epoch));
        map.insert(
            "prev_hash_blake3",
            Value::String(self.prev_hash_blake3.clone()),
        );
        map.insert("safety_plane_epoch", Value::from(self.safety_plane_epoch));
        map.insert("seq", Value::from(self.seq));
        map.insert("stage", Value::String(self.stage.clone()));
        map.insert("verdict", Value::String(self.verdict.clone()));
        blake3_domain_json_hex(DOMAIN_RING6_LINK, &btreemap_to_value(map))
    }
}

/// Bundle JSON canônico `PhotonicH5BundleV1` exportado para verificação externa offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5BundleV1 {
    pub schema: String,
    pub profile: PhotonicProfile,
    pub descriptor: OpticalCandidateDescriptor,
    pub finality_receipt: PhotonicFinalityReceipt,
    pub gnmi_evidence: GnmiOpticalEvidence,
    pub io_fingerprint: IoFingerprintReconciliation,
    pub ring6_chain: Vec<Ring6ChainLink>,
    pub h5_root: String,
    pub public_key_hex: String,
}

impl PhotonicH5BundleV1 {
    /// Calcula a raiz `h5_root` (SHA-256 separado por domínio) consolidando todos
    /// os compromissos criptográficos do bundle.
    pub fn compute_h5_root_sha256(&self) -> Option<String> {
        let ring6_tip = self.ring6_chain.last()?.link_hash_blake3.clone();
        let mut map = BTreeMap::new();
        map.insert(
            "candidate_act_digest_blake3",
            Value::String(self.descriptor.candidate_act_digest_blake3.clone()),
        );
        map.insert(
            "io_fingerprint_digest_blake3",
            Value::String(self.io_fingerprint.reconciled_digest_blake3.clone()),
        );
        map.insert("nonce", Value::String(self.descriptor.nonce.clone()));
        map.insert("policy_epoch", Value::from(self.descriptor.policy_epoch));
        map.insert("profile", Value::String(self.profile.as_str().to_string()));
        map.insert("public_key_hex", Value::String(self.public_key_hex.clone()));
        map.insert(
            "receipt_digest_sha256",
            Value::String(self.finality_receipt.receipt_digest_sha256.clone()),
        );
        map.insert("ring6_tip_hash_blake3", Value::String(ring6_tip));
        Some(sha256_domain_json_hex(
            DOMAIN_H5_ROOT,
            &btreemap_to_value(map),
        ))
    }

    /// Constrói os bytes canônicos assinados em Ed25519 para `finality_receipt.signature_hex`.
    pub fn signing_payload_bytes(&self) -> Vec<u8> {
        let mut map = BTreeMap::new();
        map.insert(
            "candidate_act_digest_blake3",
            Value::String(self.descriptor.candidate_act_digest_blake3.clone()),
        );
        map.insert("h5_root", Value::String(self.h5_root.clone()));
        map.insert(
            "io_fingerprint_digest_blake3",
            Value::String(self.io_fingerprint.reconciled_digest_blake3.clone()),
        );
        map.insert("nonce", Value::String(self.descriptor.nonce.clone()));
        map.insert("policy_epoch", Value::from(self.descriptor.policy_epoch));
        map.insert("profile", Value::String(self.profile.as_str().to_string()));
        map.insert(
            "receipt_digest_sha256",
            Value::String(self.finality_receipt.receipt_digest_sha256.clone()),
        );
        map.insert("schema", Value::String(self.schema.clone()));

        let mut payload = Vec::with_capacity(DOMAIN_FINALITY_SIG.len() + 512);
        payload.extend_from_slice(DOMAIN_FINALITY_SIG);
        payload.extend_from_slice(&canonical_json_bytes(&btreemap_to_value(map)));
        payload
    }
}

/// Serializa um [`serde_json::Value`] em JSON UTF-8 compacto com chaves ordenadas
/// lexicograficamente, garantindo paridade bit-a-bit com Python
/// `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let normalized = sort_json_value(value);
    serde_json::to_vec(&normalized).expect("canonical JSON serialization cannot fail")
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut sorted = Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k.clone(), sort_json_value(v));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

fn btreemap_to_value(map: BTreeMap<&str, Value>) -> Value {
    let mut obj = Map::with_capacity(map.len());
    for (k, v) in map {
        obj.insert(k.to_string(), v);
    }
    Value::Object(obj)
}

/// Calcula BLAKE3 separado por domínio sobre o JSON canônico e retorna 64 hex minúsculos.
pub fn blake3_domain_json_hex(domain: &[u8], value: &Value) -> String {
    let payload = canonical_json_bytes(value);
    Digest32::blake3(domain, &payload).to_hex()
}

/// Calcula SHA-256 (FIPS 180-4) separado por domínio sobre o JSON canônico e retorna 64 hex minúsculos.
pub fn sha256_domain_json_hex(domain: &[u8], value: &Value) -> String {
    let payload = canonical_json_bytes(value);
    let mut bytes = Vec::with_capacity(domain.len() + payload.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&payload);
    let digest = sha256_bytes(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Implementação pura FIPS 180-4 SHA-256 em Rust seguro para manter `arkhe-core`
/// livre de dependências adicionais no manifesto.
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let offset = i * 4;
            *word = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        let empty_hex: String = sha256_bytes(b"")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            empty_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let abc_hex: String = sha256_bytes(b"abc")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            abc_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn ring6_genesis_hash_is_non_zero_and_deterministic() {
        let g1 = Ring6ChainLink::genesis_prev_hash_blake3();
        let g2 = Ring6ChainLink::genesis_prev_hash_blake3();
        assert_eq!(g1, g2);
        assert_eq!(g1.len(), 64);
        assert_ne!(g1, "0".repeat(64));
    }

    #[test]
    fn photonic_profile_serde_matches_canonical_str() {
        for profile in [
            PhotonicProfile::Ietf204,
            PhotonicProfile::Ietf205,
            PhotonicProfile::OpticalLane,
        ] {
            let serialized = serde_json::to_string(&profile).expect("serialize profile");
            assert_eq!(serialized, format!("\"{}\"", profile.as_str()));
        }
    }

    #[test]
    fn blake3_multi_chunk_vector_matches_python_verifier() {
        let multi_chunk: Vec<u8> = (0..2049).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3::hash(&multi_chunk).to_hex().as_str(),
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
        );
    }
}
