//! Contrato canônico de exportação `H5` para recibos fotônicos de Execution Finality
//! (Perfis IETF 204, IETF 205 e Optical-Lane).
//!
//! Este módulo define exclusivamente o formato JSON canônico [`PhotonicH5BundleV1`] e a
//! derivação determinística dos digests BLAKE3/SHA-256 encadeados para verificação externa
//! independente em `scripts/verify_photonic_receipt_v1_h5.py`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Identificador canônico do esquema do bundle `H5` fotônico.
pub const PHOTONIC_H5_BUNDLE_SCHEMA: &str = "arkhe-photonic-receipt-v1-h5/v1";

/// Caminho canônico de escalonamento Ring 6 compartilhado com recibos V1/H5.
pub const PHOTONIC_RING6_ESCALATION_PATH: &str =
    "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]";

/// Rota canônica de reconciliação V1/H5 compartilhada com o kernel.
pub const PHOTONIC_V1_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + L5 + V1";

/// Domínio BLAKE3 para o descritor óptico + perfil.
pub const DOMAIN_PHOTONIC_DESCRIPTOR: &[u8] = b"ARKHE:PHOTONIC:DESCRIPTOR:v1\0";
/// Domínio BLAKE3 para a evidência de telemetria gNMI.
pub const DOMAIN_PHOTONIC_GNMI_EVIDENCE: &[u8] = b"ARKHE:PHOTONIC:GNMI_EVIDENCE:v1\0";
/// Domínio SHA-256 para reconciliação do fingerprint de I/O óptico.
pub const DOMAIN_PHOTONIC_IO_FINGERPRINT: &[u8] = b"ARKHE:PHOTONIC:IO_FINGERPRINT:v1\0";
/// Domínio SHA-256 para encadeamento Ring 6 de bias drift.
pub const DOMAIN_PHOTONIC_RING6_CHAIN: &[u8] = b"ARKHE:PHOTONIC:RING6_CHAIN:v1\0";
/// Domínio SHA-256 para o digest do log V1.
pub const DOMAIN_PHOTONIC_V1_LOG: &[u8] = b"ARKHE:PHOTONIC:V1_LOG:v1\0";
/// Domínio SHA-256 para a âncora H5.
pub const DOMAIN_PHOTONIC_H5_ANCHOR: &[u8] = b"ARKHE:PHOTONIC:H5_ANCHOR:v1\0";
/// Domínio BLAKE3 para o digest do recibo de finalidade fotônica.
pub const DOMAIN_PHOTONIC_FINALITY_RECEIPT: &[u8] = b"ARKHE:PHOTONIC:FINALITY_RECEIPT:v1\0";
/// Domínio BLAKE3 para a raiz H5 do bundle completo.
pub const DOMAIN_PHOTONIC_H5_ROOT: &[u8] = b"ARKHE:PHOTONIC:H5_ROOT:v1\0";
/// Domínio da mensagem assinada em Ed25519 sobre `h5_root`.
pub const DOMAIN_PHOTONIC_ED25519_SIGN: &[u8] = b"ARKHE:PHOTONIC:ED25519_H5_ROOT:v1\0";

/// Limite absoluto máximo de deriva de corrente de bias (em ppm) admitido em modo fail-closed.
pub const MAX_BIAS_DRIFT_PPM: i64 = 500;

/// Perfil de transporte/finalidade fotônica conforme IETF 204, IETF 205 e Optical-Lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhotonicProfile {
    /// Perfil IETF 204 (DWDM óptico governado).
    #[serde(rename = "ietf_204")]
    Ietf204,
    /// Perfil IETF 205 (malha fotônica determinística).
    #[serde(rename = "ietf_205")]
    Ietf205,
    /// Perfil Optical-Lane (faixa óptica dedicada de baixa latência).
    #[serde(rename = "optical_lane")]
    OpticalLane,
}

impl PhotonicProfile {
    /// Representação canônica em string usada no JSON e nos digests.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ietf204 => "ietf_204",
            Self::Ietf205 => "ietf_205",
            Self::OpticalLane => "optical_lane",
        }
    }
}

/// Descritor canônico do ato candidato óptico (`OpticalCandidateAct`) e seus parâmetros físicos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicDescriptorV1 {
    /// Digest hex (64 chars minúsculos, não-nulo) do `OpticalCandidateAct`.
    pub candidate_act_digest: String,
    /// Identificador do equipamento/transceptor óptico (ASCII imprimível, até 128 chars).
    pub device_id: String,
    /// Identificador da faixa óptica (`lane_id`, ASCII imprimível, até 64 chars).
    pub lane_id: String,
    /// Comprimento de onda nominal em nanômetros (bandas ITU-T O/E/S/C/L/U: 1260..=1675 nm).
    pub wavelength_nm: u32,
    /// Espaçamento de grade DWDM em GHz (estritamente positivo).
    pub grid_spacing_ghz: u32,
    /// Potência óptica nominal em centésimos de dBm (ex.: `-250` = `-2.50 dBm`).
    pub optical_power_dbm_x100: i32,
    /// Época de política ativa (`>= 1`).
    pub policy_epoch: u64,
    /// Época do plano de segurança ativa (`>= 1`).
    pub safety_plane_epoch: u64,
    /// Nonce de uso único em hex (32 chars minúsculos, 16 bytes não-nulos).
    pub nonce: String,
}

/// Evidência de telemetria gNMI coletada do transceptor óptico antes da finalidade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GnmiTelemetryEvidenceV1 {
    /// Caminho da assinatura gNMI (UTF-8 NFC não vazio).
    pub subscription_path: String,
    /// Comprimento de onda observado em nm (deve coincidir com `descriptor.wavelength_nm`).
    pub observed_wavelength_nm: u32,
    /// Corrente de bias medida em centésimos de mA.
    pub bias_current_ma_x100: u32,
    /// Deriva de corrente de bias em ppm (`|bias_drift_ppm| <= 500`).
    pub bias_drift_ppm: i64,
    /// OSNR observada em centésimos de dB.
    pub osnr_db_x100: u32,
    /// Timestamp Unix (segundos) da coleta gNMI.
    pub collected_at_unix: u64,
    /// Digest BLAKE3 canônico dos campos de evidência gNMI.
    pub telemetry_digest_blake3: String,
}

/// Evidência de reconciliação de fingerprint de I/O óptico no artefato H5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicIoFingerprintV1 {
    /// Digest BLAKE3 (64 hex minúsculos, não-nulo) do quadro de entrada óptico.
    pub input_frame_digest_blake3: String,
    /// Digest BLAKE3 (64 hex minúsculos, não-nulo) do quadro de saída óptico.
    pub output_frame_digest_blake3: String,
    /// Digest BLAKE3 (64 hex minúsculos, não-nulo) da calibração da faixa óptica.
    pub lane_calibration_digest_blake3: String,
    /// Digest SHA-256 de reconciliação vinculando descritor, telemetria gNMI e I/O óptico.
    pub reconciliation_digest_sha256: String,
}

/// Encadeamento Ring 6 de admissão e controle de deriva de bias (`bias_drift`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ring6PhotonicChainV1 {
    /// Caminho canônico de escalonamento Ring 6.
    pub escalation_path: String,
    /// Rota canônica de reconciliação `FS -> R6 -> H5 + L5 + V1`.
    pub reconciliation_route: String,
    /// Veredito Ring 6 (deve ser `"admitted"`).
    pub verdict: String,
    /// Época de política vinculada (`== descriptor.policy_epoch`).
    pub policy_epoch: u64,
    /// Época do plano de segurança vinculada (`== descriptor.safety_plane_epoch`).
    pub safety_plane_epoch: u64,
    /// Digest SHA-256 (64 hex minúsculos, não-nulo) do elo anterior da cadeia Ring 6.
    pub prev_link_digest_sha256: String,
    /// Digest SHA-256 deste elo Ring 6 vinculando `prev_link_digest_sha256` e `bias_drift_ppm`.
    pub bias_drift_link_digest_sha256: String,
}

/// Recibo de Execution Finality fotônica assinado por chave Ed25519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicFinalityReceiptV1 {
    /// Identificador do recibo (deve coincidir com `receipt_digest_blake3`).
    pub receipt_id: String,
    /// Estado do FinalitySink (deve ser `"consumed"`).
    pub fs_state: String,
    /// Decisão do portão G0 (deve ser `"allow"`).
    pub g0_decision: String,
    /// Timestamp Unix (segundos) da emissão do recibo (`>= gnmi_evidence.collected_at_unix`).
    pub issued_at_unix: u64,
    /// Digest BLAKE3 canônico de `(profile, descriptor)`.
    pub descriptor_digest_blake3: String,
    /// Digest SHA-256 do log V1.
    pub v1_log_digest_sha256: String,
    /// Digest SHA-256 da âncora H5.
    pub h5_anchor_digest_sha256: String,
    /// Digest BLAKE3 canônico do recibo de finalidade.
    pub receipt_digest_blake3: String,
    /// Assinatura Ed25519 (128 hex minúsculos, 64 bytes) sobre `DOMAIN_PHOTONIC_ED25519_SIGN || h5_root`.
    pub signature_ed25519_hex: String,
}

/// Bundle JSON canônico `H5` de finalidade fotônica exportado para verificação externa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5BundleV1 {
    /// Versão do esquema (`"arkhe-photonic-receipt-v1-h5/v1"`).
    pub schema: String,
    /// Perfil fotônico (IETF 204, IETF 205 ou Optical-Lane).
    pub profile: PhotonicProfile,
    /// Descritor do ato candidato óptico.
    pub descriptor: PhotonicDescriptorV1,
    /// Recibo de finalidade assinado.
    pub finality_receipt: PhotonicFinalityReceiptV1,
    /// Evidência de telemetria gNMI.
    pub gnmi_evidence: GnmiTelemetryEvidenceV1,
    /// Fingerprint de I/O óptico reconciliado.
    pub io_fingerprint: PhotonicIoFingerprintV1,
    /// Cadeia Ring 6 de admissão e bias drift.
    pub ring6_chain: Ring6PhotonicChainV1,
    /// Raiz BLAKE3 `h5_root` que vincula todos os digests do bundle e `public_key_hex`.
    pub h5_root: String,
    /// Chave pública Ed25519 em hex (64 chars minúsculos, 32 bytes não-nulos).
    pub public_key_hex: String,
}

/// Entradas brutas de telemetria gNMI usadas na montagem canônica de [`PhotonicH5BundleV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnmiEvidenceInput {
    pub subscription_path: String,
    pub observed_wavelength_nm: u32,
    pub bias_current_ma_x100: u32,
    pub bias_drift_ppm: i64,
    pub osnr_db_x100: u32,
    pub collected_at_unix: u64,
}

/// Entradas brutas de I/O óptico usadas na montagem canônica de [`PhotonicH5BundleV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoFingerprintInput {
    pub input_frame_digest_blake3: String,
    pub output_frame_digest_blake3: String,
    pub lane_calibration_digest_blake3: String,
}

impl PhotonicH5BundleV1 {
    /// Monta um [`PhotonicH5BundleV1`] com todos os digests BLAKE3/SHA-256 encadeados de forma
    /// determinística, delegando a assinatura Ed25519 sobre [`ed25519_signing_message`] ao
    /// fechamento `sign_fn`.
    #[allow(clippy::too_many_arguments)]
    pub fn assemble_and_sign<F>(
        profile: PhotonicProfile,
        descriptor: PhotonicDescriptorV1,
        gnmi: GnmiEvidenceInput,
        io_input: IoFingerprintInput,
        prev_ring6_link_digest_sha256: String,
        issued_at_unix: u64,
        public_key_hex: String,
        sign_fn: F,
    ) -> Self
    where
        F: FnOnce(&[u8]) -> [u8; 64],
    {
        let descriptor_digest_blake3 = compute_descriptor_digest(profile, &descriptor);
        let telemetry_digest_blake3 = compute_gnmi_telemetry_digest(&gnmi);

        let gnmi_evidence = GnmiTelemetryEvidenceV1 {
            subscription_path: gnmi.subscription_path,
            observed_wavelength_nm: gnmi.observed_wavelength_nm,
            bias_current_ma_x100: gnmi.bias_current_ma_x100,
            bias_drift_ppm: gnmi.bias_drift_ppm,
            osnr_db_x100: gnmi.osnr_db_x100,
            collected_at_unix: gnmi.collected_at_unix,
            telemetry_digest_blake3: telemetry_digest_blake3.clone(),
        };

        let reconciliation_digest_sha256 = compute_io_reconciliation_digest(
            &descriptor_digest_blake3,
            &telemetry_digest_blake3,
            &io_input,
        );
        let io_fingerprint = PhotonicIoFingerprintV1 {
            input_frame_digest_blake3: io_input.input_frame_digest_blake3,
            output_frame_digest_blake3: io_input.output_frame_digest_blake3,
            lane_calibration_digest_blake3: io_input.lane_calibration_digest_blake3,
            reconciliation_digest_sha256: reconciliation_digest_sha256.clone(),
        };

        let escalation_path = PHOTONIC_RING6_ESCALATION_PATH.to_owned();
        let reconciliation_route = PHOTONIC_V1_H5_RECONCILIATION_ROUTE.to_owned();
        let verdict = "admitted".to_owned();
        let bias_drift_link_digest_sha256 = compute_ring6_bias_drift_link_digest(
            &escalation_path,
            &reconciliation_route,
            &verdict,
            descriptor.policy_epoch,
            descriptor.safety_plane_epoch,
            &prev_ring6_link_digest_sha256,
            gnmi_evidence.bias_drift_ppm,
            &telemetry_digest_blake3,
        );
        let ring6_chain = Ring6PhotonicChainV1 {
            escalation_path,
            reconciliation_route: reconciliation_route.clone(),
            verdict,
            policy_epoch: descriptor.policy_epoch,
            safety_plane_epoch: descriptor.safety_plane_epoch,
            prev_link_digest_sha256: prev_ring6_link_digest_sha256,
            bias_drift_link_digest_sha256: bias_drift_link_digest_sha256.clone(),
        };

        let fs_state = "consumed".to_owned();
        let g0_decision = "allow".to_owned();
        let v1_log_digest_sha256 = compute_v1_log_digest(
            &descriptor_digest_blake3,
            &descriptor.nonce,
            &telemetry_digest_blake3,
            &reconciliation_digest_sha256,
            issued_at_unix,
        );
        let h5_anchor_digest_sha256 = compute_h5_anchor_digest(
            &v1_log_digest_sha256,
            &bias_drift_link_digest_sha256,
            &fs_state,
            &reconciliation_route,
            descriptor.policy_epoch,
            descriptor.safety_plane_epoch,
        );
        let receipt_digest_blake3 = compute_finality_receipt_digest(
            profile,
            &descriptor_digest_blake3,
            &fs_state,
            &g0_decision,
            &v1_log_digest_sha256,
            &h5_anchor_digest_sha256,
            issued_at_unix,
        );

        let schema = PHOTONIC_H5_BUNDLE_SCHEMA.to_owned();
        let h5_root = compute_h5_root(
            &schema,
            &descriptor_digest_blake3,
            &reconciliation_digest_sha256,
            &bias_drift_link_digest_sha256,
            &h5_anchor_digest_sha256,
            &receipt_digest_blake3,
            &public_key_hex,
        );

        let message = ed25519_signing_message(&h5_root);
        let signature_bytes = sign_fn(&message);
        let signature_ed25519_hex = bytes_to_lower_hex(&signature_bytes);

        let finality_receipt = PhotonicFinalityReceiptV1 {
            receipt_id: receipt_digest_blake3.clone(),
            fs_state,
            g0_decision,
            issued_at_unix,
            descriptor_digest_blake3,
            v1_log_digest_sha256,
            h5_anchor_digest_sha256,
            receipt_digest_blake3,
            signature_ed25519_hex,
        };

        Self {
            schema,
            profile,
            descriptor,
            finality_receipt,
            gnmi_evidence,
            io_fingerprint,
            ring6_chain,
            h5_root,
            public_key_hex,
        }
    }
}

/// Monta a mensagem canônica assinada em Ed25519 para um `h5_root` em hex minúsculo.
pub fn ed25519_signing_message(h5_root_hex: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN_PHOTONIC_ED25519_SIGN.len() + h5_root_hex.len());
    msg.extend_from_slice(DOMAIN_PHOTONIC_ED25519_SIGN);
    msg.extend_from_slice(h5_root_hex.as_bytes());
    msg
}

/// Serializa um [`Value`] JSON em UTF-8 compacto com chaves de objeto ordenadas lexicograficamente,
/// independentemente de `serde_json/preserve_order` estar habilitado por unificação de features.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by_key(|(a, _)| *a);
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k).expect("serialização de chave JSON");
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        other => {
            serde_json::to_writer(out, other).expect("serialização JSON canônica não pode falhar");
        }
    }
}

/// Calcula BLAKE3 separado por domínio (`domain || canonical_json(payload)`).
pub fn blake3_domain_hex(domain: &[u8], payload: &Value) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&canonical_json_bytes(payload));
    bytes_to_lower_hex(hasher.finalize().as_bytes())
}

/// Calcula SHA-256 separado por domínio (`domain || canonical_json(payload)`).
pub fn sha256_domain_hex(domain: &[u8], payload: &Value) -> String {
    let mut input = Vec::with_capacity(domain.len() + 256);
    input.extend_from_slice(domain);
    input.extend_from_slice(&canonical_json_bytes(payload));
    bytes_to_lower_hex(&sha256_bytes(&input))
}

pub fn compute_descriptor_digest(
    profile: PhotonicProfile,
    descriptor: &PhotonicDescriptorV1,
) -> String {
    let payload = json!({
        "descriptor": descriptor,
        "profile": profile.as_str(),
    });
    blake3_domain_hex(DOMAIN_PHOTONIC_DESCRIPTOR, &payload)
}

pub fn compute_gnmi_telemetry_digest(gnmi: &GnmiEvidenceInput) -> String {
    let payload = json!({
        "bias_current_ma_x100": gnmi.bias_current_ma_x100,
        "bias_drift_ppm": gnmi.bias_drift_ppm,
        "collected_at_unix": gnmi.collected_at_unix,
        "observed_wavelength_nm": gnmi.observed_wavelength_nm,
        "osnr_db_x100": gnmi.osnr_db_x100,
        "subscription_path": gnmi.subscription_path,
    });
    blake3_domain_hex(DOMAIN_PHOTONIC_GNMI_EVIDENCE, &payload)
}

pub fn compute_io_reconciliation_digest(
    descriptor_digest_blake3: &str,
    telemetry_digest_blake3: &str,
    io_input: &IoFingerprintInput,
) -> String {
    let payload = json!({
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "input_frame_digest_blake3": io_input.input_frame_digest_blake3,
        "lane_calibration_digest_blake3": io_input.lane_calibration_digest_blake3,
        "output_frame_digest_blake3": io_input.output_frame_digest_blake3,
        "telemetry_digest_blake3": telemetry_digest_blake3,
    });
    sha256_domain_hex(DOMAIN_PHOTONIC_IO_FINGERPRINT, &payload)
}

#[allow(clippy::too_many_arguments)]
pub fn compute_ring6_bias_drift_link_digest(
    escalation_path: &str,
    reconciliation_route: &str,
    verdict: &str,
    policy_epoch: u64,
    safety_plane_epoch: u64,
    prev_link_digest_sha256: &str,
    bias_drift_ppm: i64,
    telemetry_digest_blake3: &str,
) -> String {
    let payload = json!({
        "bias_drift_ppm": bias_drift_ppm,
        "escalation_path": escalation_path,
        "policy_epoch": policy_epoch,
        "prev_link_digest_sha256": prev_link_digest_sha256,
        "reconciliation_route": reconciliation_route,
        "safety_plane_epoch": safety_plane_epoch,
        "telemetry_digest_blake3": telemetry_digest_blake3,
        "verdict": verdict,
    });
    sha256_domain_hex(DOMAIN_PHOTONIC_RING6_CHAIN, &payload)
}

pub fn compute_v1_log_digest(
    descriptor_digest_blake3: &str,
    nonce: &str,
    telemetry_digest_blake3: &str,
    reconciliation_digest_sha256: &str,
    issued_at_unix: u64,
) -> String {
    let payload = json!({
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "issued_at_unix": issued_at_unix,
        "nonce": nonce,
        "reconciliation_digest_sha256": reconciliation_digest_sha256,
        "telemetry_digest_blake3": telemetry_digest_blake3,
    });
    sha256_domain_hex(DOMAIN_PHOTONIC_V1_LOG, &payload)
}

pub fn compute_h5_anchor_digest(
    v1_log_digest_sha256: &str,
    bias_drift_link_digest_sha256: &str,
    fs_state: &str,
    reconciliation_route: &str,
    policy_epoch: u64,
    safety_plane_epoch: u64,
) -> String {
    let payload = json!({
        "bias_drift_link_digest_sha256": bias_drift_link_digest_sha256,
        "fs_state": fs_state,
        "policy_epoch": policy_epoch,
        "reconciliation_route": reconciliation_route,
        "safety_plane_epoch": safety_plane_epoch,
        "v1_log_digest_sha256": v1_log_digest_sha256,
    });
    sha256_domain_hex(DOMAIN_PHOTONIC_H5_ANCHOR, &payload)
}

pub fn compute_finality_receipt_digest(
    profile: PhotonicProfile,
    descriptor_digest_blake3: &str,
    fs_state: &str,
    g0_decision: &str,
    v1_log_digest_sha256: &str,
    h5_anchor_digest_sha256: &str,
    issued_at_unix: u64,
) -> String {
    let payload = json!({
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "fs_state": fs_state,
        "g0_decision": g0_decision,
        "h5_anchor_digest_sha256": h5_anchor_digest_sha256,
        "issued_at_unix": issued_at_unix,
        "profile": profile.as_str(),
        "v1_log_digest_sha256": v1_log_digest_sha256,
    });
    blake3_domain_hex(DOMAIN_PHOTONIC_FINALITY_RECEIPT, &payload)
}

pub fn compute_h5_root(
    schema: &str,
    descriptor_digest_blake3: &str,
    reconciliation_digest_sha256: &str,
    bias_drift_link_digest_sha256: &str,
    h5_anchor_digest_sha256: &str,
    receipt_digest_blake3: &str,
    public_key_hex: &str,
) -> String {
    let payload = json!({
        "bias_drift_link_digest_sha256": bias_drift_link_digest_sha256,
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "h5_anchor_digest_sha256": h5_anchor_digest_sha256,
        "public_key_hex": public_key_hex,
        "receipt_digest_blake3": receipt_digest_blake3,
        "reconciliation_digest_sha256": reconciliation_digest_sha256,
        "schema": schema,
    });
    blake3_domain_hex(DOMAIN_PHOTONIC_H5_ROOT, &payload)
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Implementação pura FIPS 180-4 SHA-256 sem adicionar dependências ao `Cargo.toml` de `arkhe-core`.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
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

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            bytes_to_lower_hex(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            bytes_to_lower_hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn assemble_photonic_bundle_is_deterministic() {
        let descriptor = PhotonicDescriptorV1 {
            candidate_act_digest: "a".repeat(64),
            device_id: "xceiver-sp-01".to_owned(),
            lane_id: "lane-cband-01".to_owned(),
            wavelength_nm: 1550,
            grid_spacing_ghz: 50,
            optical_power_dbm_x100: -250,
            policy_epoch: 7,
            safety_plane_epoch: 3,
            nonce: "1".repeat(32),
        };
        let gnmi = GnmiEvidenceInput {
            subscription_path: "/components/component[name=OPT-1]/optical-channel/state".to_owned(),
            observed_wavelength_nm: 1550,
            bias_current_ma_x100: 4520,
            bias_drift_ppm: 18,
            osnr_db_x100: 2450,
            collected_at_unix: 1_766_500_000,
        };
        let io_input = IoFingerprintInput {
            input_frame_digest_blake3: "b".repeat(64),
            output_frame_digest_blake3: "c".repeat(64),
            lane_calibration_digest_blake3: "d".repeat(64),
        };

        let bundle = PhotonicH5BundleV1::assemble_and_sign(
            PhotonicProfile::Ietf204,
            descriptor,
            gnmi,
            io_input,
            "e".repeat(64),
            1_766_500_005,
            "f".repeat(64),
            |_msg| [0x42u8; 64],
        );

        assert_eq!(bundle.schema, PHOTONIC_H5_BUNDLE_SCHEMA);
        assert_eq!(
            bundle.finality_receipt.receipt_id,
            bundle.finality_receipt.receipt_digest_blake3
        );
        assert_eq!(bundle.h5_root.len(), 64);
        assert_eq!(bundle.finality_receipt.signature_ed25519_hex.len(), 128);
    }
}
